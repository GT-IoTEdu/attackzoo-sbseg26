#!/usr/bin/env python3
"""Controlador retomável das seis reextrações NTLFlowLyzer parciais do catálogo v2."""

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
from pathlib import Path
from typing import Any, Optional, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
ATTACKZOO_ROOT = WORKSPACE_ROOT / "attackzoo-sbseg26"
CAMPAIGN_DIR = ATTACKZOO_ROOT / "experiments" / "all_5runs_4levels"
PLAN = OVERLEAF_ROOT / "analises/preparacao_qp4/plano_regras_parametros_restritivos_catalogo_v2.json"
INVENTORY = OVERLEAF_ROOT / "analises/preparacao_qp4/inventario_fontes_regras_parametros_catalogo_v2.json"
EVALUATOR = SCRIPT_DIR / "avaliar_ntlflowlyzer.py"
NTL_SOURCE = ATTACKZOO_ROOT / "NTLFlowLyzer"
NTL_PYTHON = ATTACKZOO_ROOT / ".venv/bin/python"
OUTPUT_DIR = SCRIPT_DIR / "execucoes/ntlflowlyzer_partial_catalog_v2_development"
EXPECTED_HASHES = {
    "plan": "f95fd491f80a96b957effb8d0c651205bbd959d3ad64eb07ac9f06b4fb4bc7e4",
    "inventory": "70c85bfc932fff3ff2a50d7b361b7448638bfc04b74f8b12799058c98db4229a",
}
ATTACKS = ("recon_port_scanner_os", "recon_smb_enum")
RUNS = ("run01", "run02", "run03")
LEVEL = "L1"
INTERPRETATION = "tcp_subset_only"
THREADS = 8
GIB = 1024**3
ACTIVE: Optional[subprocess.Popen[Any]] = None
STOP_SIGNAL = signal.SIGINT


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Executa somente os seis casos L1/run01-run03 congelados; não há seleção de runs."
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


def load_cases(inventory: dict[str, Any]) -> list[dict[str, Any]]:
    pairs = inventory.get("attack_pairs")
    if not isinstance(pairs, list):
        raise ValueError("inventário sem attack_pairs")
    selected: dict[str, dict[str, Any]] = {}
    for pair in pairs:
        if not isinstance(pair, dict):
            continue
        attack = pair.get("attack_id")
        if attack not in ATTACKS or pair.get("extractor") != "ntlflowlyzer":
            continue
        if pair.get("eligibility_decision") != "partial_protocol_after_reextraction_and_aggregation":
            raise ValueError(f"decisão inesperada para {attack}/ntlflowlyzer")
        for entry in pair.get("cases", []):
            run_id = entry.get("run_id") if isinstance(entry, dict) else None
            feature = entry.get("feature", {}) if isinstance(entry, dict) else {}
            if run_id not in RUNS or feature.get("status") != "partial_reextraction_required":
                continue
            if feature.get("required_interpretation") != INTERPRETATION:
                raise ValueError(f"interpretação não congelada em {attack}/{run_id}")
            if (
                feature.get("artifact_kind") != "planned_tcp_subset_reextraction"
                or feature.get("transport_eligibility") != "partial"
                or feature.get("planned_output_directory")
                != "analises/ntlflowlyzer/execucoes/ntlflowlyzer_partial_catalog_v2_development"
            ):
                raise ValueError(f"contrato de saída parcial divergente em {attack}/{run_id}")
            key = f"{attack}/{run_id}"
            if key in selected:
                raise ValueError(f"caso duplicado: {key}")
            pcap = entry.get("pcap", {})
            selected[key] = {
                "case_id": f"{LEVEL}-{run_id}-{attack}",
                "attack_id": attack,
                "level": LEVEL,
                "run_id": run_id,
                "source_pcap": pcap.get("path"),
                "source_bytes": pcap.get("bytes"),
                "source_sha256": pcap.get("sha256"),
                "required_interpretation": INTERPRETATION,
            }
    expected = {f"{attack}/{run_id}" for run_id in RUNS for attack in ATTACKS}
    if set(selected) != expected:
        raise ValueError(f"escopo dos seis casos divergiu: {sorted(set(selected) ^ expected)}")
    return [selected[f"{attack}/{run_id}"] for run_id in RUNS for attack in ATTACKS]


def verify_inputs() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    for name, path in (("plan", PLAN), ("inventory", INVENTORY)):
        actual = sha256_file(path)
        if actual != EXPECTED_HASHES[name]:
            raise ValueError(f"hash congelado divergente ({name}): {actual}")
    plan = read_json(PLAN)
    inventory = read_json(INVENTORY)
    if plan.get("protection", {}).get("allowed_source_runs") != list(RUNS):
        raise ValueError("runs permitidos no plano divergiram")
    partial = plan.get("partial_ntlflowlyzer", {})
    if partial.get("new_reextraction_cases") != 6 or partial.get("required_interpretation") != INTERPRETATION:
        raise ValueError("contrato parcial do plano divergiu")
    guards = plan.get("guardrails", {})
    required_guards = {
        "max_output_gib": 2.0, "min_free_gib": 256.0, "max_load1": 30.0,
        "min_available_memory_gib": 8.0, "max_used_memory_percent": 85.0,
        "max_process_rss_gib": 4.0, "checkpoint_after_each_case": True,
    }
    if guards != required_guards:
        raise ValueError("guardrails congelados divergiram")
    cases = load_cases(inventory)
    for case in cases:
        source = CAMPAIGN_DIR / str(case["source_pcap"])
        if source.stat().st_size != case["source_bytes"] or sha256_file(source) != case["source_sha256"]:
            raise ValueError(f"PCAP divergiu do inventário: {case['case_id']}")
    code = {
        "controller_sha256": sha256_file(Path(__file__).resolve()),
        "evaluator_sha256": sha256_file(EVALUATOR),
        "ntlflowlyzer_source_sha256": source_tree_hash(NTL_SOURCE),
    }
    config = {
        "schema_version": "1.0", "level": LEVEL, "runs": list(RUNS),
        "attacks": list(ATTACKS), "threads": THREADS, "packet_filter": "ipv4_tcp_only",
        "required_interpretation": INTERPRETATION, "plan_sha256": EXPECTED_HASHES["plan"],
        "inventory_sha256": EXPECTED_HASHES["inventory"], **code,
    }
    return cases, {"plan": plan, "guards": guards, "code": code, "config": config,
                   "configuration_sha256": canonical_hash(config)}


def report_path(output: Path, case: dict[str, Any]) -> Path:
    return output / "cases" / str(case["run_id"]) / f"{case['attack_id']}.json"


def validate_report(path: Path, case: dict[str, Any], context: dict[str, Any]) -> Optional[dict[str, Any]]:
    try:
        report = read_json(path)
        if report.get("status") != "completed" or report.get("case") != case:
            return None
        if report.get("configuration_sha256") != context["configuration_sha256"]:
            return None
        if report.get("code_hashes") != context["code"]:
            return None
        result = report.get("evaluator_report", {}).get("results", [None])[0]
        if not isinstance(result, dict) or result.get("interpretation") != INTERPRETATION:
            return None
        if (
            result.get("source_pcap") != case["source_pcap"]
            or result.get("source_bytes") != case["source_bytes"]
            or result.get("source_sha256") != case["source_sha256"]
        ):
            return None
        conversion = result.get("conversion", {})
        counts = conversion.get("packet_counts", {})
        if conversion.get("packet_filter") != "ipv4_tcp_only":
            return None
        if counts.get("packets") != counts.get("source_ipv4_tcp") or counts.get("packets", 0) < 1:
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
        if extraction.get("returncode") != 0 or not parts or extraction.get("csv_schema_consistent") is not True:
            return None
        if extraction.get("csv_rows") != extraction.get("persistent_csv_rows"):
            return None
        if extraction.get("csv_rows") != extraction.get("stdout_summary", {}).get("reported_flows"):
            return None
        observed = []
        for part in parts:
            csv_path = (OVERLEAF_ROOT / part["path"]).resolve()
            if not csv_path.is_file() or csv_path.stat().st_size != part["csv_bytes"]:
                return None
            actual = sha256_file(csv_path)
            if actual != part["csv_sha256"]:
                return None
            observed.append({"path": part["path"], "bytes": part["csv_bytes"], "sha256": actual})
        if observed != report.get("outputs"):
            return None
        if sum(item["bytes"] for item in observed) > int(context["guards"]["max_output_gib"] * GIB):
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
    free = shutil.disk_usage(output.parent if output.parent.exists() else OVERLEAF_ROOT).free / GIB
    load1 = os.getloadavg()[0]
    violations = []
    if free < guards["min_free_gib"]: violations.append("min_free_gib")
    if load1 > guards["max_load1"]: violations.append("max_load1")
    if available < guards["min_available_memory_gib"]: violations.append("min_available_memory_gib")
    if used > guards["max_used_memory_percent"]: violations.append("max_used_memory_percent")
    return {"checked_at_utc": now(), "free_gib": round(free, 3), "load1": round(load1, 3),
            "available_memory_gib": round(available, 3), "used_memory_percent": round(used, 3),
            "violations": violations}


def tree_rss_bytes(root_pid: int) -> int:
    parents: dict[int, int] = {}
    rss: dict[int, int] = {}
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit(): continue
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
                descendants.add(pid); changed = True
    return sum(rss.get(pid, 0) for pid in descendants)


def directory_bytes(path: Path) -> int:
    return sum(item.stat().st_size for item in path.rglob("*") if item.is_file()) if path.exists() else 0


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
        handle.close(); raise RuntimeError("outro controlador detém o lock exclusivo") from exc
    handle.seek(0); handle.truncate(); handle.write(f"pid={os.getpid()} started_at_utc={now()}\n"); handle.flush()
    return handle


def execute_case(output: Path, case: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    global ACTIVE
    attempt_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    root = output / "artifacts" / str(case["run_id"]) / str(case["attack_id"]) / attempt_id
    csv_dir = root / "csvs"
    root.mkdir(parents=True)
    # multiprocessing.Manager creates an AF_UNIX socket below TMPDIR.  Keep
    # this path deliberately short; the case artifact path exceeds the socket
    # address limit on Linux.
    temp_dir = Path(tempfile.mkdtemp(prefix="ntlcv2-", dir="/tmp"))
    raw_report, log_path = root / "evaluator.json", root / "evaluator.log"
    command = [str(NTL_PYTHON), "-B", str(EVALUATOR), "--campaign-dir", str(CAMPAIGN_DIR),
               "--ntlflowlyzer-python", str(NTL_PYTHON), "--ntlflowlyzer-source", str(NTL_SOURCE),
               "--attack", str(case["attack_id"]), "--level", LEVEL, "--run-id", str(case["run_id"]),
               "--threads", str(THREADS), "--ipv4-tcp-only", "--output", str(raw_report),
               "--keep-csv-dir", str(csv_dir), "--overwrite"]
    started, wall = now(), time.monotonic()
    environment = dict(os.environ); environment.update({"LC_ALL": "C", "TMPDIR": str(temp_dir)})
    reason: Optional[str] = None
    peak_rss = 0
    try:
        with log_path.open("w") as log:
            log.write("command=" + json.dumps(command) + "\n"); log.flush()
            ACTIVE = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=environment,
                                      start_new_session=True)
            try:
                while ACTIVE.poll() is None:
                    rss = tree_rss_bytes(ACTIVE.pid); peak_rss = max(peak_rss, rss)
                    if rss > int(context["guards"]["max_process_rss_gib"] * GIB): reason = "max_process_rss_gib"
                    transient_and_persistent_bytes = directory_bytes(root) + directory_bytes(temp_dir)
                    if transient_and_persistent_bytes > int(context["guards"]["max_output_gib"] * GIB):
                        reason = "max_output_gib"
                    status = guard_status(output, context["guards"])
                    if status["violations"]: reason = status["violations"][0]
                    if reason:
                        os.killpg(ACTIVE.pid, signal.SIGTERM)
                        try: ACTIVE.wait(timeout=30)
                        except subprocess.TimeoutExpired:
                            os.killpg(ACTIVE.pid, signal.SIGKILL); ACTIVE.wait()
                        break
                    time.sleep(2)
                returncode = ACTIVE.wait()
            except KeyboardInterrupt:
                if ACTIVE.poll() is None:
                    os.killpg(ACTIVE.pid, STOP_SIGNAL)
                    try: ACTIVE.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        os.killpg(ACTIVE.pid, signal.SIGKILL); ACTIVE.wait()
                raise
            finally:
                ACTIVE = None
    finally:
        shutil.rmtree(temp_dir)
    attempt = {"attempt_id": attempt_id, "case_id": case["case_id"], "started_at_utc": started,
               "finished_at_utc": now(), "wall_seconds": round(time.monotonic() - wall, 3),
               "returncode": returncode, "peak_process_tree_rss_bytes": peak_rss,
               "guardrail_pause": reason, "log": str(log_path.relative_to(OVERLEAF_ROOT))}
    if reason:
        attempt["status"] = "paused_guardrail"; return attempt
    if returncode != 0 or not raw_report.is_file():
        attempt["status"] = "failed"; return attempt
    evaluator_report = read_json(raw_report)
    result = evaluator_report.get("results", [{}])[0]
    parts = result.get("ntlflowlyzer", {}).get("persistent_csv_parts", [])
    outputs = [{"path": item["path"], "bytes": item["csv_bytes"], "sha256": item["csv_sha256"]} for item in parts]
    completed = {"schema_version": "1.0", "status": "completed", "completed_at_utc": now(), "case": case,
                 "interpretation": INTERPRETATION, "configuration": context["config"],
                 "configuration_sha256": context["configuration_sha256"], "code_hashes": context["code"],
                 "outputs": outputs, "evaluator_report": evaluator_report, "attempt": attempt}
    atomic_json(report_path(output, case), completed)
    if not validate_report(report_path(output, case), case, context):
        report_path(output, case).unlink(missing_ok=True)
        attempt["status"] = "failed"; attempt["error"] = "relatório concluído falhou na autovalidação"
        return attempt
    attempt["status"] = "completed"
    return attempt


def make_summary(output: Path, cases: list[dict[str, Any]], context: dict[str, Any], state: str,
                 attempts: list[dict[str, Any]], guard: dict[str, Any]) -> dict[str, Any]:
    items, completed = [], 0
    for case in cases:
        valid = validate_report(report_path(output, case), case, context)
        items.append({**case, "status": "completed" if valid else "pending",
                      "report": str(report_path(output, case).relative_to(OVERLEAF_ROOT))})
        completed += bool(valid)
    return {"schema_version": "1.0", "state": state, "updated_at_utc": now(), "pid": os.getpid(),
            "interpretation": INTERPRETATION, "configuration_sha256": context["configuration_sha256"],
            "plan_sha256": EXPECTED_HASHES["plan"], "inventory_sha256": EXPECTED_HASHES["inventory"],
            "development_runs": list(RUNS), "validation_accessed": False, "test_accessed": False,
            "guardrails": context["guards"], "last_guardrail_check": guard,
            "counts": {"planned": 6, "completed": completed, "pending": 6 - completed,
                       "attempts": len(attempts), "failed_attempts": sum(a.get("status") == "failed" for a in attempts),
                       "guardrail_pauses": sum(a.get("status") == "paused_guardrail" for a in attempts)},
            "cases": items}


def load_attempts(path: Path) -> list[dict[str, Any]]:
    if not path.is_file(): return []
    with path.open() as handle: return [json.loads(line) for line in handle if line.strip()]


def historical_estimate(cases: list[dict[str, Any]]) -> dict[str, Any]:
    old = SCRIPT_DIR / "execucoes/ntlflowlyzer_partial_l1_development/summary.json"
    if not old.is_file(): return {"available": False}
    observations = [{"bytes": c.get("source_bytes"), "seconds": c.get("ntlflowlyzer_seconds")}
                    for c in read_json(old).get("cases", []) if c.get("ntlflowlyzer_seconds")]
    total_bytes = sum(int(x["bytes"]) for x in observations)
    if not total_bytes: return {"available": False}
    seconds = sum(float(x["seconds"]) for x in observations) * sum(int(c["source_bytes"]) for c in cases) / total_bytes
    return {"available": True, "estimated_seconds": round(seconds), "method": "linear_by_input_bytes",
            "historical_cases": len(observations), "note": "heurística; não é prazo garantido"}


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv); output = OUTPUT_DIR.resolve()
    try: cases, context = verify_inputs()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr); return 2
    guard = guard_status(output, context["guards"])
    if args.dry_run:
        print(json.dumps({"dry_run": True, "planned_cases": 6,
                          "planned_source_bytes": sum(int(c["source_bytes"]) for c in cases),
                          "configuration_sha256": context["configuration_sha256"], "guardrail_check": guard,
                          "estimated_runtime": historical_estimate(cases), "cases": cases,
                          "validation_accessed": False, "test_accessed": False}, indent=2, sort_keys=True))
        return 0
    try:
        lock = acquire_lock(output); attempts_path = output / "attempts.jsonl"; attempts = load_attempts(attempts_path)
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr); return 2
    signal.signal(signal.SIGINT, stop_handler); signal.signal(signal.SIGTERM, stop_handler)
    state, interrupted = "running", False
    atomic_json(output / "summary.json", make_summary(output, cases, context, state, attempts, guard))
    try:
        for index, case in enumerate(cases, 1):
            if validate_report(report_path(output, case), case, context):
                print(f"[runner] {index}/6 skip {case['case_id']}", flush=True); continue
            guard = guard_status(output, context["guards"])
            if guard["violations"]:
                state = "paused_guardrail"; print(f"[runner] pause guardrail={guard['violations']}", flush=True); break
            print(f"[runner] {index}/6 start {case['case_id']}", flush=True)
            attempt = execute_case(output, case, context); attempts.append(attempt); append_attempt(attempts_path, attempt)
            atomic_json(output / "summary.json", make_summary(output, cases, context, "running", attempts, guard))
            print(f"[runner] {index}/6 {attempt['status']} {case['case_id']}", flush=True)
            if attempt["status"] == "paused_guardrail": state = "paused_guardrail"; break
            if attempt["status"] == "failed" and args.fail_fast: state = "failed"; break
    except KeyboardInterrupt:
        interrupted = True; state = "interrupted"
    finally:
        summary = make_summary(output, cases, context, state, attempts, guard)
        if not interrupted and state == "running": state = "complete" if summary["counts"]["pending"] == 0 else "failed"
        summary = make_summary(output, cases, context, state, attempts, guard)
        atomic_json(output / "summary.json", summary)
        atomic_json(output / "manifest.json", {k: summary[k] for k in ("schema_version", "state", "updated_at_utc",
                    "interpretation", "configuration_sha256", "plan_sha256", "inventory_sha256",
                    "development_runs", "validation_accessed", "test_accessed", "counts", "cases")})
        lock.close()
    print(f"[runner] state={state} completed={summary['counts']['completed']}/6", flush=True)
    return 0 if state == "complete" else (75 if state == "paused_guardrail" else 130 if interrupted else 1)


if __name__ == "__main__":
    raise SystemExit(main())
