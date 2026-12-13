#!/usr/bin/env python3
"""Controlador retomável das 90 reextrações NTLFlowLyzer L2/L3 do catálogo v2."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path
from typing import Any, Optional, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
ATTACKZOO_ROOT = WORKSPACE_ROOT / "attackzoo-sbseg26"
CAMPAIGN_DIR = ATTACKZOO_ROOT / "experiments/all_5runs_4levels"
PLAN = OVERLEAF_ROOT / "analises/preparacao_qp4/plano_extensao_niveis_desenvolvimento_catalogo_v2.json"
INVENTORY = OVERLEAF_ROOT / "analises/preparacao_qp4/inventario_fontes_extensao_niveis_catalogo_v2.json"
INVENTORY_AUDIT = OVERLEAF_ROOT / "analises/preparacao_qp4/resultado_auditoria_inventario_extensao_niveis_catalogo_v2.json"
EVALUATOR = SCRIPT_DIR / "avaliar_ntlflowlyzer.py"
NTL_SOURCE = ATTACKZOO_ROOT / "NTLFlowLyzer"
NTL_PYTHON = ATTACKZOO_ROOT / ".venv/bin/python"
OUTPUT_DIR = SCRIPT_DIR / "execucoes/ntlflowlyzer_l2_l3_catalog_v2_development"
EXPECTED_HASHES = {
    "plan": "7057d0ea000a099d703147f8be89346c01b850e9d218bf932702de6bb9552e50",
    "inventory": "b0b460a0f29eef8c2d1a4ca936b2b8e404a1b1d3d7dcb618060933078a274149",
    "inventory_audit": "9ab3d7dc87add521072d9b8432f57d30b6e98cdea883dba508d5584ca6068b5d",
}
LEVELS = ("L2", "L3")
RUNS = ("run01", "run02", "run03")
PARTIAL_ATTACKS = {
    "recon_port_scanner_aggressive",
    "recon_port_scanner_os",
    "recon_smb_enum",
}
THREADS = 8
GIB = 1024**3
ACTIVE: Optional[subprocess.Popen[Any]] = None
STOP_SIGNAL = signal.SIGINT


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Executa o escopo congelado de 90 casos L2/L3 e run01-run03; "
            "não existe seletor para validação ou teste."
        )
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--fail-fast", action="store_true")
    return parser.parse_args(argv)


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(8 * 1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_hash(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"objeto JSON esperado: {path}")
    return value


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + f".tmp.{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def append_attempt(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(value, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def source_tree_hash(path: Path) -> str:
    digest = hashlib.sha256()
    files = sorted((path / "NTLFlowLyzer").rglob("*.py"))
    if not files:
        raise FileNotFoundError(f"código NTLFlowLyzer ausente: {path}")
    for item in files:
        digest.update(item.relative_to(path).as_posix().encode())
        digest.update(b"\0")
        digest.update(sha256_file(item).encode())
        digest.update(b"\n")
    return digest.hexdigest()


def campaign_relative(inventory_path: str) -> str:
    source = (OVERLEAF_ROOT / inventory_path).resolve()
    try:
        relative = source.relative_to(CAMPAIGN_DIR.resolve())
    except ValueError as exc:
        raise ValueError(f"PCAP fora da campanha permitida: {inventory_path}") from exc
    parts = relative.parts
    if any(part in {"run04", "run05"} for part in parts):
        raise ValueError(f"split protegido resolvido: {inventory_path}")
    return relative.as_posix()


def load_cases(inventory: dict[str, Any]) -> list[dict[str, Any]]:
    pairs = inventory.get("attack_pairs")
    if not isinstance(pairs, list):
        raise ValueError("inventário sem attack_pairs")
    selected: dict[str, dict[str, Any]] = {}
    attack_ids: set[str] = set()
    for pair in pairs:
        if not isinstance(pair, dict) or pair.get("extractor") != "ntlflowlyzer":
            continue
        attack = pair.get("attack_id")
        if not isinstance(attack, str):
            raise ValueError("par NTL sem attack_id")
        attack_ids.add(attack)
        eligibility = pair.get("eligibility_decision")
        expected_interpretation = (
            "tcp_subset_only" if attack in PARTIAL_ATTACKS else "full_declared_transport_support"
        )
        expected_eligibility = (
            "partial_protocol_after_reextraction_and_aggregation"
            if attack in PARTIAL_ATTACKS
            else None
        )
        if expected_eligibility and eligibility != expected_eligibility:
            raise ValueError(f"decisão parcial divergente: {attack}")
        if not expected_eligibility and eligibility not in {"eligible_direct", "eligible_after_aggregation"}:
            raise ValueError(f"decisão integral divergente: {attack}")
        for entry in pair.get("cases", []):
            if not isinstance(entry, dict):
                continue
            level, run_id = entry.get("level"), entry.get("run_id")
            if level not in LEVELS or run_id not in RUNS:
                continue
            feature, pcap = entry.get("feature", {}), entry.get("pcap", {})
            if feature.get("status") != "reextraction_required":
                raise ValueError(f"fonte NTL não marcada para reextração: {attack}/{level}/{run_id}")
            if feature.get("required_interpretation") != expected_interpretation:
                raise ValueError(f"interpretação congelada divergente: {attack}/{level}/{run_id}")
            source_inventory_path = pcap.get("path")
            if not isinstance(source_inventory_path, str):
                raise ValueError(f"PCAP ausente: {attack}/{level}/{run_id}")
            key = f"{level}-{run_id}-{attack}"
            if key in selected:
                raise ValueError(f"caso duplicado: {key}")
            selected[key] = {
                "case_id": key,
                "attack_id": attack,
                "level": level,
                "run_id": run_id,
                "source_pcap": campaign_relative(source_inventory_path),
                "source_inventory_path": source_inventory_path,
                "source_bytes": pcap.get("bytes"),
                "source_sha256": pcap.get("sha256"),
                "required_interpretation": expected_interpretation,
                "operational_interpretation": "tcp_subset_only",
            }
    expected = {
        f"{level}-{run_id}-{attack}"
        for level in LEVELS for run_id in RUNS for attack in attack_ids
    }
    if len(attack_ids) != 15 or len(selected) != 90 or set(selected) != expected:
        raise ValueError(
            f"escopo NTL divergente: attacks={len(attack_ids)} cases={len(selected)} "
            f"symmetric_difference={sorted(set(selected) ^ expected)}"
        )
    cases = [selected[key] for key in sorted(selected)]
    if sum(case["required_interpretation"] == "tcp_subset_only" for case in cases) != 18:
        raise ValueError("cardinalidade parcial divergente")
    return cases


def verify_inputs() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    paths = {"plan": PLAN, "inventory": INVENTORY, "inventory_audit": INVENTORY_AUDIT}
    for name, path in paths.items():
        actual = sha256_file(path)
        if actual != EXPECTED_HASHES[name]:
            raise ValueError(f"hash congelado divergente ({name}): {actual}")
    plan, inventory, audit = read_json(PLAN), read_json(INVENTORY), read_json(INVENTORY_AUDIT)
    protection = plan.get("test_protection", {})
    if (
        protection.get("allowed_levels") != list(LEVELS)
        or protection.get("allowed_runs") != list(RUNS)
        or protection.get("interface_exposes_run_selector") is not False
        or protection.get("validation_run04_accessed") is not False
        or protection.get("protected_test_run05_accessed") is not False
    ):
        raise ValueError("proteção de splits do plano divergiu")
    ntl_contract = plan.get("ntlflowlyzer_reextraction", {})
    if (
        ntl_contract.get("required_cases") != 90
        or ntl_contract.get("packet_filter") != "ipv4_tcp_only"
        or ntl_contract.get("output_directory")
        != "analises/ntlflowlyzer/execucoes/ntlflowlyzer_l2_l3_catalog_v2_development"
        or ntl_contract.get("no_cross_protocol_imputation") is not True
    ):
        raise ValueError("contrato NTL congelado divergiu")
    guards = plan.get("guardrails", {})
    expected_guards = {
        "max_reextraction_output_gib": 200,
        "max_materialization_output_gib": 200,
        "min_free_gib": 1024,
        "max_load1": 30,
        "min_available_memory_gib": 8,
        "max_used_memory_percent": 85,
        "max_process_rss_gib": 4,
    }
    if guards != expected_guards:
        raise ValueError("guardrails congelados divergiram")
    if (
        audit.get("status") != "approved"
        or audit.get("inventory_sha256") != EXPECTED_HASHES["inventory"]
        or audit.get("plan_sha256") != EXPECTED_HASHES["plan"]
        or audit.get("physical_sources") != 666
        or audit.get("approved_sources") != 666
        or audit.get("errors") != []
        or audit.get("logical_summary", {}).get("ntl_required") != 90
    ):
        raise ValueError("auditoria do inventário não constitui gate aprovado")
    cases = load_cases(inventory)
    for case in cases:
        source = CAMPAIGN_DIR / str(case["source_pcap"])
        if not source.is_file() or source.stat().st_size != case["source_bytes"]:
            raise ValueError(f"PCAP ausente ou tamanho divergente: {case['case_id']}")
        if sha256_file(source) != case["source_sha256"]:
            raise ValueError(f"hash do PCAP divergiu: {case['case_id']}")
    code = {
        "controller_sha256": sha256_file(Path(__file__).resolve()),
        "evaluator_sha256": sha256_file(EVALUATOR),
        "ntlflowlyzer_source_sha256": source_tree_hash(NTL_SOURCE),
    }
    config = {
        "schema_version": "1.0",
        "levels": list(LEVELS),
        "runs": list(RUNS),
        "attacks": sorted({str(case["attack_id"]) for case in cases}),
        "threads": THREADS,
        "packet_filter": "ipv4_tcp_only",
        "campaign_linktype_scan": "not_performed",
        "process_rss_guard_scope": "maximum_individual_process_in_tree",
        "scientific_interpretations": {
            "full_declared_transport_support": 72,
            "tcp_subset_only": 18,
        },
        "no_cross_protocol_imputation": True,
        "plan_sha256": EXPECTED_HASHES["plan"],
        "inventory_sha256": EXPECTED_HASHES["inventory"],
        "inventory_audit_sha256": EXPECTED_HASHES["inventory_audit"],
        **code,
    }
    return cases, {
        "guards": guards,
        "code": code,
        "config": config,
        "configuration_sha256": canonical_hash(config),
    }


def report_path(output: Path, case: dict[str, Any]) -> Path:
    return output / "cases" / str(case["level"]) / str(case["run_id"]) / f"{case['attack_id']}.json"


def validate_report(
    path: Path,
    case: dict[str, Any],
    context: dict[str, Any],
    output: Path,
    hash_outputs: bool = True,
) -> Optional[dict[str, Any]]:
    try:
        report = read_json(path)
        if report.get("status") != "completed" or report.get("case") != case:
            return None
        if report.get("required_interpretation") != case["required_interpretation"]:
            return None
        if report.get("configuration_sha256") != context["configuration_sha256"]:
            return None
        if report.get("code_hashes") != context["code"]:
            return None
        results = report.get("evaluator_report", {}).get("results", [])
        campaign_scan = report.get("evaluator_report", {}).get("campaign_linktype_scan", {})
        if (
            campaign_scan.get("status") != "not_performed"
            or campaign_scan.get("reason") != "explicitly_disabled_for_split_protection"
            or campaign_scan.get("pcap_count") != 0
        ):
            return None
        result = results[0] if isinstance(results, list) and len(results) == 1 else None
        if not isinstance(result, dict) or result.get("interpretation") != "tcp_subset_only":
            return None
        if (
            result.get("attack_id") != case["attack_id"]
            or result.get("level") != case["level"]
            or result.get("run_id") != case["run_id"]
            or result.get("source_pcap") != case["source_pcap"]
            or result.get("source_bytes") != case["source_bytes"]
            or result.get("source_sha256") != case["source_sha256"]
        ):
            return None
        conversion = result.get("conversion", {})
        counts = conversion.get("packet_counts", {})
        if (
            conversion.get("packet_filter") != "ipv4_tcp_only"
            or conversion.get("source_linktype") != 276
            or conversion.get("destination_linktype") != 1
            or counts.get("packets") != counts.get("source_ipv4_tcp")
            or counts.get("packets", 0) < 1
        ):
            return None
        extraction = result.get("ntlflowlyzer", {})
        logical = extraction.get("logical_configuration")
        if (
            not isinstance(logical, dict)
            or logical.get("number_of_threads") != THREADS
            or canonical_hash(logical) != extraction.get("logical_configuration_sha256")
        ):
            return None
        parts = extraction.get("persistent_csv_parts", [])
        if (
            extraction.get("returncode") != 0
            or not parts
            or extraction.get("csv_schema_consistent") is not True
            or extraction.get("csv_rows") != extraction.get("persistent_csv_rows")
            or extraction.get("csv_rows") != extraction.get("stdout_summary", {}).get("reported_flows")
        ):
            return None
        observed = []
        for part in parts:
            csv_path = (OVERLEAF_ROOT / part["path"]).resolve()
            if not csv_path.is_relative_to(output) or not csv_path.is_file():
                return None
            if csv_path.stat().st_size != part["csv_bytes"]:
                return None
            actual = sha256_file(csv_path) if hash_outputs else part["csv_sha256"]
            if actual != part["csv_sha256"]:
                return None
            observed.append({"path": part["path"], "bytes": part["csv_bytes"], "sha256": actual})
        if observed != report.get("outputs"):
            return None
        return report
    except (OSError, ValueError, KeyError, IndexError, TypeError, json.JSONDecodeError):
        return None


def memory_status() -> tuple[float, float]:
    values: dict[str, int] = {}
    with Path("/proc/meminfo").open() as handle:
        for line in handle:
            key, raw = line.split(":", 1)
            values[key] = int(raw.strip().split()[0]) * 1024
    total, available = values["MemTotal"], values["MemAvailable"]
    return available / GIB, 100.0 * (total - available) / total


def guard_status(output: Path, guards: dict[str, Any]) -> dict[str, Any]:
    available, used = memory_status()
    disk_anchor = output if output.exists() else OVERLEAF_ROOT
    free = shutil.disk_usage(disk_anchor).free / GIB
    load1 = os.getloadavg()[0]
    output_gib = directory_bytes(output) / GIB
    violations = []
    if free < guards["min_free_gib"]:
        violations.append("min_free_gib")
    if load1 > guards["max_load1"]:
        violations.append("max_load1")
    if available < guards["min_available_memory_gib"]:
        violations.append("min_available_memory_gib")
    if used > guards["max_used_memory_percent"]:
        violations.append("max_used_memory_percent")
    if output_gib > guards["max_reextraction_output_gib"]:
        violations.append("max_reextraction_output_gib")
    return {
        "checked_at_utc": now(),
        "free_gib": round(free, 3),
        "load1": round(load1, 3),
        "available_memory_gib": round(available, 3),
        "used_memory_percent": round(used, 3),
        "reextraction_output_gib": round(output_gib, 3),
        "violations": violations,
    }


def tree_rss_metrics(root_pid: int) -> dict[str, int]:
    parents: dict[int, int] = {}
    rss: dict[int, int] = {}
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            fields = (proc / "stat").read_text().split()
            parents[int(proc.name)] = int(fields[3])
            for line in (proc / "status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    rss[int(proc.name)] = int(line.split()[1]) * 1024
                    break
        except (OSError, ValueError, IndexError):
            continue
    descendants = {root_pid}
    changed = True
    while changed:
        changed = False
        for pid, parent in parents.items():
            if parent in descendants and pid not in descendants:
                descendants.add(pid)
                changed = True
    observed = [rss.get(pid, 0) for pid in descendants]
    return {
        "process_count": len(descendants),
        "maximum_individual_process_rss_bytes": max(observed, default=0),
        "summed_process_tree_rss_bytes": sum(observed),
    }


def directory_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    total = 0
    for item in path.rglob("*"):
        try:
            if item.is_file():
                total += item.stat().st_size
        except FileNotFoundError:
            continue
    return total


def stop_handler(signum: int, _frame: Any) -> None:
    global STOP_SIGNAL
    STOP_SIGNAL = signum
    raise KeyboardInterrupt


def acquire_lock(output: Path) -> Any:
    output.mkdir(parents=True, exist_ok=True)
    handle = (output / "runner.lock").open("a+")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        handle.close()
        raise RuntimeError("outro controlador detém o lock exclusivo") from exc
    handle.seek(0)
    handle.truncate()
    handle.write(f"pid={os.getpid()} started_at_utc={now()}\n")
    handle.flush()
    return handle


def execute_case(output: Path, case: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    global ACTIVE
    attempt_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    root = output / "artifacts" / str(case["level"]) / str(case["run_id"]) / str(case["attack_id"]) / attempt_id
    csv_dir = root / "csvs"
    root.mkdir(parents=True)
    # multiprocessing.Manager usa um socket AF_UNIX abaixo de TMPDIR. Este
    # caminho precisa ser curto para não exceder o limite do Linux.
    temp_dir = Path(tempfile.mkdtemp(prefix="ntlcv2-", dir="/tmp"))
    raw_report, log_path = root / "evaluator.json", root / "evaluator.log"
    command = [
        str(NTL_PYTHON), "-B", str(EVALUATOR),
        "--campaign-dir", str(CAMPAIGN_DIR),
        "--ntlflowlyzer-python", str(NTL_PYTHON),
        "--ntlflowlyzer-source", str(NTL_SOURCE),
        "--attack", str(case["attack_id"]),
        "--level", str(case["level"]),
        "--run-id", str(case["run_id"]),
        "--threads", str(THREADS),
        "--ipv4-tcp-only",
        "--skip-campaign-linktype-scan",
        "--output", str(raw_report),
        "--keep-csv-dir", str(csv_dir),
        "--overwrite",
    ]
    started, wall = now(), time.monotonic()
    environment = dict(os.environ)
    environment.update({"LC_ALL": "C", "TMPDIR": str(temp_dir)})
    reason: Optional[str] = None
    peak_individual_rss = 0
    peak_tree_rss = 0
    peak_process_count = 0
    trigger_snapshot: Optional[dict[str, Any]] = None
    returncode = 1
    try:
        with log_path.open("w", encoding="utf-8") as log:
            log.write("command=" + json.dumps(command) + "\n")
            log.flush()
            ACTIVE = subprocess.Popen(
                command,
                stdout=log,
                stderr=subprocess.STDOUT,
                env=environment,
                start_new_session=True,
            )
            try:
                while ACTIVE.poll() is None:
                    rss = tree_rss_metrics(ACTIVE.pid)
                    peak_individual_rss = max(
                        peak_individual_rss,
                        rss["maximum_individual_process_rss_bytes"],
                    )
                    peak_tree_rss = max(
                        peak_tree_rss,
                        rss["summed_process_tree_rss_bytes"],
                    )
                    peak_process_count = max(peak_process_count, rss["process_count"])
                    if rss["maximum_individual_process_rss_bytes"] > int(
                        context["guards"]["max_process_rss_gib"] * GIB
                    ):
                        reason = "max_process_rss_gib"
                    status = guard_status(output, context["guards"])
                    if directory_bytes(temp_dir) / GIB > context["guards"]["max_reextraction_output_gib"]:
                        reason = "max_reextraction_output_gib"
                    if status["violations"]:
                        reason = status["violations"][0]
                    if reason:
                        trigger_snapshot = {
                            "reason": reason,
                            "rss": rss,
                            "host_and_output": status,
                        }
                        os.killpg(ACTIVE.pid, signal.SIGTERM)
                        try:
                            ACTIVE.wait(timeout=30)
                        except subprocess.TimeoutExpired:
                            os.killpg(ACTIVE.pid, signal.SIGKILL)
                            ACTIVE.wait()
                        break
                    time.sleep(5)
                returncode = ACTIVE.wait()
            except KeyboardInterrupt:
                if ACTIVE.poll() is None:
                    os.killpg(ACTIVE.pid, STOP_SIGNAL)
                    try:
                        ACTIVE.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        os.killpg(ACTIVE.pid, signal.SIGKILL)
                        ACTIVE.wait()
                raise
            finally:
                ACTIVE = None
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
    attempt = {
        "attempt_id": attempt_id,
        "case_id": case["case_id"],
        "started_at_utc": started,
        "finished_at_utc": now(),
        "wall_seconds": round(time.monotonic() - wall, 3),
        "returncode": returncode,
        "peak_individual_process_rss_bytes": peak_individual_rss,
        "peak_summed_process_tree_rss_bytes": peak_tree_rss,
        "peak_process_count": peak_process_count,
        "process_rss_guard_scope": "maximum_individual_process_in_tree",
        "guardrail_pause": reason,
        "guardrail_trigger": trigger_snapshot,
        "log": str(log_path.relative_to(OVERLEAF_ROOT)),
    }
    if reason:
        attempt["status"] = "paused_guardrail"
        return attempt
    if returncode != 0 or not raw_report.is_file():
        attempt["status"] = "failed"
        return attempt
    evaluator_report = read_json(raw_report)
    result = evaluator_report.get("results", [{}])[0]
    parts = result.get("ntlflowlyzer", {}).get("persistent_csv_parts", [])
    outputs = [
        {"path": item["path"], "bytes": item["csv_bytes"], "sha256": item["csv_sha256"]}
        for item in parts
    ]
    completed = {
        "schema_version": "1.0",
        "status": "completed",
        "completed_at_utc": now(),
        "case": case,
        "required_interpretation": case["required_interpretation"],
        "operational_interpretation": "tcp_subset_only",
        "configuration": context["config"],
        "configuration_sha256": context["configuration_sha256"],
        "code_hashes": context["code"],
        "outputs": outputs,
        "evaluator_report": evaluator_report,
        "attempt": attempt,
    }
    path = report_path(output, case)
    atomic_json(path, completed)
    if not validate_report(path, case, context, output):
        path.unlink(missing_ok=True)
        attempt["status"] = "failed"
        attempt["error"] = "relatório concluído falhou na autovalidação"
        return attempt
    attempt["status"] = "completed"
    return attempt


def make_summary(
    output: Path,
    cases: list[dict[str, Any]],
    context: dict[str, Any],
    state: str,
    attempts: list[dict[str, Any]],
    guard: dict[str, Any],
) -> dict[str, Any]:
    items, completed = [], 0
    interpretations = {"full_declared_transport_support": 0, "tcp_subset_only": 0}
    for case in cases:
        valid = validate_report(
            report_path(output, case), case, context, output, hash_outputs=False
        )
        interpretations[case["required_interpretation"]] += 1
        items.append(
            {
                **case,
                "status": "completed" if valid else "pending",
                "report": str(report_path(output, case).relative_to(OVERLEAF_ROOT)),
            }
        )
        completed += bool(valid)
    return {
        "schema_version": "1.0",
        "state": state,
        "updated_at_utc": now(),
        "pid": os.getpid(),
        "configuration_sha256": context["configuration_sha256"],
        "plan_sha256": EXPECTED_HASHES["plan"],
        "inventory_sha256": EXPECTED_HASHES["inventory"],
        "inventory_audit_sha256": EXPECTED_HASHES["inventory_audit"],
        "development_levels": list(LEVELS),
        "development_runs": list(RUNS),
        "validation_accessed": False,
        "test_accessed": False,
        "guardrails": context["guards"],
        "last_guardrail_check": guard,
        "counts": {
            "planned": len(cases),
            "completed": completed,
            "pending": len(cases) - completed,
            "required_interpretations": interpretations,
            "attempts": len(attempts),
            "failed_attempts": sum(a.get("status") == "failed" for a in attempts),
            "guardrail_pauses": sum(a.get("status") == "paused_guardrail" for a in attempts),
        },
        "cases": items,
    }


def load_attempts(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def historical_estimate(cases: list[dict[str, Any]]) -> dict[str, Any]:
    observations = []
    for base in (
        SCRIPT_DIR / "execucoes/ntlflowlyzer_l1_development/cases",
        SCRIPT_DIR / "execucoes/ntlflowlyzer_partial_catalog_v2_development/cases",
    ):
        if not base.is_dir():
            continue
        for path in base.rglob("*.json"):
            try:
                report = read_json(path)
                if "evaluator_report" in report:
                    result = report["evaluator_report"]["results"][0]
                    seconds = report.get("attempt", {}).get("wall_seconds")
                else:
                    result = report["results"][0]
                    seconds = result.get("timing_seconds", {}).get("total")
                source_bytes = result.get("source_bytes")
                if source_bytes and seconds and float(seconds) > 0:
                    observations.append((int(source_bytes), float(seconds)))
            except (OSError, ValueError, KeyError, IndexError, TypeError, json.JSONDecodeError):
                continue
    total_bytes = sum(item[0] for item in observations)
    if not total_bytes:
        return {"available": False, "note": "sem histórico compatível"}
    planned_bytes = sum(int(case["source_bytes"]) for case in cases)
    seconds = sum(item[1] for item in observations) * planned_bytes / total_bytes
    return {
        "available": True,
        "estimated_seconds": round(seconds),
        "estimated_hours": round(seconds / 3600, 2),
        "method": "linear_by_input_bytes",
        "historical_cases": len(observations),
        "historical_source_bytes": total_bytes,
        "note": "heurística operacional; não é prazo garantido",
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    output = OUTPUT_DIR.resolve()
    try:
        cases, context = verify_inputs()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    guard = guard_status(output, context["guards"])
    if args.dry_run:
        print(
            json.dumps(
                {
                    "dry_run": True,
                    "planned_cases": len(cases),
                    "planned_source_bytes": sum(int(case["source_bytes"]) for case in cases),
                    "required_interpretations": {
                        "full_declared_transport_support": 72,
                        "tcp_subset_only": 18,
                    },
                    "configuration_sha256": context["configuration_sha256"],
                    "guardrail_check": guard,
                    "estimated_runtime": historical_estimate(cases),
                    "cases": cases,
                    "validation_accessed": False,
                    "test_accessed": False,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0
    try:
        lock = acquire_lock(output)
        attempts_path = output / "attempts.jsonl"
        attempts = load_attempts(attempts_path)
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    signal.signal(signal.SIGINT, stop_handler)
    signal.signal(signal.SIGTERM, stop_handler)
    state, interrupted, fatal_error = "running", False, None
    atomic_json(output / "summary.json", make_summary(output, cases, context, state, attempts, guard))
    try:
        for index, case in enumerate(cases, 1):
            if validate_report(report_path(output, case), case, context, output):
                print(f"[runner] {index}/90 skip {case['case_id']}", flush=True)
                continue
            guard = guard_status(output, context["guards"])
            if guard["violations"]:
                state = "paused_guardrail"
                print(f"[runner] pause guardrail={guard['violations']}", flush=True)
                break
            print(f"[runner] {index}/90 start {case['case_id']}", flush=True)
            attempt = execute_case(output, case, context)
            attempts.append(attempt)
            append_attempt(attempts_path, attempt)
            guard = guard_status(output, context["guards"])
            atomic_json(output / "summary.json", make_summary(output, cases, context, "running", attempts, guard))
            print(f"[runner] {index}/90 {attempt['status']} {case['case_id']}", flush=True)
            if attempt["status"] == "paused_guardrail":
                state = "paused_guardrail"
                break
            if attempt["status"] == "failed" and args.fail_fast:
                state = "failed"
                break
    except KeyboardInterrupt:
        interrupted = True
        state = "interrupted"
    except Exception as exc:  # Preserve checkpoints and an explicit terminal state.
        state = "failed"
        fatal_error = f"{type(exc).__name__}: {exc}"
        traceback.print_exc()
    finally:
        summary = make_summary(output, cases, context, state, attempts, guard)
        if not interrupted and state == "running":
            state = "complete" if summary["counts"]["pending"] == 0 else "failed"
        summary = make_summary(output, cases, context, state, attempts, guard)
        if fatal_error:
            summary["fatal_error"] = fatal_error
        atomic_json(output / "summary.json", summary)
        atomic_json(
            output / "manifest.json",
            {
                key: summary[key]
                for key in (
                    "schema_version", "state", "updated_at_utc", "configuration_sha256",
                    "plan_sha256", "inventory_sha256", "inventory_audit_sha256",
                    "development_levels", "development_runs", "validation_accessed",
                    "test_accessed", "counts", "cases",
                )
            },
        )
        lock.close()
    print(f"[runner] state={state} completed={summary['counts']['completed']}/90", flush=True)
    if state == "complete":
        return 0
    if state == "paused_guardrail":
        return 75
    if interrupted:
        return 130
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
