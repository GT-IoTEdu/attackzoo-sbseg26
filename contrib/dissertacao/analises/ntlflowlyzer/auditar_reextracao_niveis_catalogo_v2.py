#!/usr/bin/env python3
"""Auditoria independente e retomável das 90 reextrações NTL L2/L3."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import fcntl
import hashlib
import io
import json
import os
import sys
from pathlib import Path
from typing import Any, Optional, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
CAMPAIGN = WORKSPACE_ROOT / "attackzoo-sbseg26/experiments/all_5runs_4levels"
PLAN = OVERLEAF_ROOT / "analises/preparacao_qp4/plano_extensao_niveis_desenvolvimento_catalogo_v2.json"
INVENTORY = OVERLEAF_ROOT / "analises/preparacao_qp4/inventario_fontes_extensao_niveis_catalogo_v2.json"
INVENTORY_AUDIT = OVERLEAF_ROOT / "analises/preparacao_qp4/resultado_auditoria_inventario_extensao_niveis_catalogo_v2.json"
CONTROLLER = SCRIPT_DIR / "executar_reextracao_niveis_catalogo_v2.py"
EVALUATOR = SCRIPT_DIR / "avaliar_ntlflowlyzer.py"
NTL_SOURCE = WORKSPACE_ROOT / "attackzoo-sbseg26/NTLFlowLyzer"
DEFAULT_EXECUTION = SCRIPT_DIR / "execucoes/ntlflowlyzer_l2_l3_catalog_v2_development"
DEFAULT_CHECKPOINTS = SCRIPT_DIR / "execucoes/auditoria_reextracao_niveis_catalogo_v2/checkpoints"
DEFAULT_OUTPUT = OVERLEAF_ROOT / "analises/preparacao_qp4/resultado_auditoria_reextracao_niveis_catalogo_v2.json"
HASHES = {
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
GIB = 1024**3


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Audita escopo, proveniência, cobertura TCP e CSVs.")
    parser.add_argument("--execution-dir", type=Path, default=DEFAULT_EXECUTION)
    parser.add_argument("--checkpoint-dir", type=Path, default=DEFAULT_CHECKPOINTS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--dry-run", action="store_true", help="Valida o contrato sem abrir saídas.")
    return parser.parse_args(argv)


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(8 * 1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def tree_sha(path: Path) -> str:
    digest = hashlib.sha256()
    files = sorted((path / "NTLFlowLyzer").rglob("*.py"))
    if not files:
        raise FileNotFoundError("árvore de código NTLFlowLyzer ausente")
    for item in files:
        digest.update(item.relative_to(path).as_posix().encode())
        digest.update(b"\0")
        digest.update(sha(item).encode())
        digest.update(b"\n")
    return digest.hexdigest()


def read(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"objeto JSON esperado: {path}")
    return value


def canon(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def write_atomic(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + f".tmp.{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def acquire_lock(checkpoints: Path) -> Any:
    checkpoints.mkdir(parents=True, exist_ok=True)
    handle = (checkpoints.parent / "auditor.lock").open("a+")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        handle.close()
        raise RuntimeError("outro auditor detém o lock exclusivo") from exc
    handle.seek(0)
    handle.truncate()
    handle.write(f"pid={os.getpid()} started_at_utc={now()}\n")
    handle.flush()
    return handle


def campaign_relative(path: str) -> str:
    source = (OVERLEAF_ROOT / path).resolve()
    try:
        relative = source.relative_to(CAMPAIGN.resolve())
    except ValueError as exc:
        raise ValueError(f"PCAP fora da campanha: {path}") from exc
    if any(part in {"run04", "run05"} for part in relative.parts):
        raise ValueError(f"split protegido: {path}")
    return relative.as_posix()


def inventory_cases(inventory: dict[str, Any]) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    attacks: set[str] = set()
    for pair in inventory.get("attack_pairs", []):
        if not isinstance(pair, dict) or pair.get("extractor") != "ntlflowlyzer":
            continue
        attack = pair.get("attack_id")
        if not isinstance(attack, str):
            raise ValueError("par NTL sem ataque")
        attacks.add(attack)
        required = "tcp_subset_only" if attack in PARTIAL_ATTACKS else "full_declared_transport_support"
        for case in pair.get("cases", []):
            level, run = case.get("level"), case.get("run_id")
            if level not in LEVELS or run not in RUNS:
                continue
            feature, pcap = case.get("feature", {}), case.get("pcap", {})
            if feature.get("status") != "reextraction_required" or feature.get("required_interpretation") != required:
                raise ValueError(f"contrato do caso divergiu: {attack}/{level}/{run}")
            key = f"{level}-{run}-{attack}"
            found[key] = {
                "case_id": key,
                "attack_id": attack,
                "level": level,
                "run_id": run,
                "source_pcap": campaign_relative(pcap["path"]),
                "source_inventory_path": pcap["path"],
                "source_bytes": pcap["bytes"],
                "source_sha256": pcap["sha256"],
                "required_interpretation": required,
                "operational_interpretation": "tcp_subset_only",
            }
    expected = {f"{level}-{run}-{attack}" for level in LEVELS for run in RUNS for attack in attacks}
    if len(attacks) != 15 or len(found) != 90 or set(found) != expected:
        raise ValueError(f"escopo esperado de 90 casos divergiu: {len(attacks)} ataques, {len(found)} casos")
    return found


class HashingRawReader(io.RawIOBase):
    def __init__(self, raw: io.BufferedReader, digest: Any) -> None:
        self.raw = raw
        self.digest = digest

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        size = self.raw.readinto(buffer)
        if size:
            self.digest.update(memoryview(buffer)[:size])
        return size

    def close(self) -> None:
        self.raw.close()
        super().close()


def inspect_csv(path: Path) -> tuple[int, int, str, str, int]:
    digest = hashlib.sha256()
    with path.open("rb", buffering=0) as raw:
        hashing = HashingRawReader(raw, digest)
        with io.BufferedReader(hashing, buffer_size=8 * 1024 * 1024) as buffered:
            with io.TextIOWrapper(buffered, encoding="utf-8", errors="replace", newline="") as text:
                reader = csv.reader(text)
                header = next(reader, [])
                rows = sum(1 for _ in reader)
    schema = hashlib.sha256(",".join(header).encode()).hexdigest()
    return rows, len(header), schema, digest.hexdigest(), path.stat().st_size


def report_fingerprint(
    report_path: Path,
    report: dict[str, Any],
    code: dict[str, str],
    execution: Path,
) -> dict[str, Any]:
    outputs = []
    for item in report.get("outputs", []):
        path = (OVERLEAF_ROOT / item["path"]).resolve()
        if not path.is_relative_to(execution):
            raise ValueError(f"saída fora do diretório de execução: {path}")
        stat = path.stat()
        outputs.append({"path": item["path"], "bytes": stat.st_size, "mtime_ns": stat.st_mtime_ns})
    stat = report_path.stat()
    return {
        "report_sha256": sha(report_path),
        "report_bytes": stat.st_size,
        "report_mtime_ns": stat.st_mtime_ns,
        "outputs": outputs,
        "code": code,
        "plan_sha256": HASHES["plan"],
        "inventory_sha256": HASHES["inventory"],
        "inventory_audit_sha256": HASHES["inventory_audit"],
    }


def audit_case(
    report_path: Path,
    expected: dict[str, Any],
    current_code: dict[str, str],
    execution: Path,
) -> dict[str, Any]:
    failures: list[str] = []
    report = read(report_path)
    case = report.get("case", {})
    results = report.get("evaluator_report", {}).get("results", [])
    result = results[0] if isinstance(results, list) and len(results) == 1 else {}
    extraction, conversion = result.get("ntlflowlyzer", {}), result.get("conversion", {})
    counts = conversion.get("packet_counts", {})
    campaign_scan = report.get("evaluator_report", {}).get("campaign_linktype_scan", {})
    if report.get("status") != "completed" or case != expected:
        failures.append("case_contract")
    if report.get("required_interpretation") != expected["required_interpretation"]:
        failures.append("scientific_interpretation")
    if report.get("operational_interpretation") != "tcp_subset_only" or result.get("interpretation") != "tcp_subset_only":
        failures.append("operational_interpretation")
    if (
        campaign_scan.get("status") != "not_performed"
        or campaign_scan.get("reason") != "explicitly_disabled_for_split_protection"
        or campaign_scan.get("pcap_count") != 0
    ):
        failures.append("campaign_linktype_scan_not_disabled")
    if conversion.get("packet_filter") != "ipv4_tcp_only":
        failures.append("packet_filter")
    if conversion.get("source_linktype") != 276 or conversion.get("destination_linktype") != 1:
        failures.append("linktype_conversion")
    if counts.get("packets", 0) < 1 or counts.get("packets") != counts.get("source_ipv4_tcp"):
        failures.append("tcp_coverage")
    if extraction.get("returncode") != 0:
        failures.append("extractor_returncode")
    if extraction.get("csv_schema_consistent") is not True:
        failures.append("schema_consistency")
    if extraction.get("csv_rows") != extraction.get("persistent_csv_rows"):
        failures.append("row_cardinality")
    if extraction.get("csv_rows") != extraction.get("stdout_summary", {}).get("reported_flows"):
        failures.append("reported_flow_cardinality")
    if (
        result.get("attack_id") != expected["attack_id"]
        or result.get("level") != expected["level"]
        or result.get("run_id") != expected["run_id"]
        or result.get("source_pcap") != expected["source_pcap"]
        or result.get("source_bytes") != expected["source_bytes"]
        or result.get("source_sha256") != expected["source_sha256"]
    ):
        failures.append("evaluator_source")
    source = CAMPAIGN / expected["source_pcap"]
    source_observed = {"path": expected["source_pcap"], "bytes": None, "sha256": None}
    if source.is_file():
        source_observed["bytes"] = source.stat().st_size
        source_observed["sha256"] = sha(source)
    if (
        source_observed["bytes"] != expected["source_bytes"]
        or source_observed["sha256"] != expected["source_sha256"]
    ):
        failures.append("physical_source")
    if report.get("code_hashes") != current_code:
        failures.append("code_hashes")
    config = report.get("configuration")
    if not isinstance(config, dict) or canon(config) != report.get("configuration_sha256"):
        failures.append("configuration_hash")
    if isinstance(config, dict) and (
        config.get("levels") != list(LEVELS)
        or config.get("runs") != list(RUNS)
        or config.get("threads") != 8
        or config.get("packet_filter") != "ipv4_tcp_only"
        or config.get("campaign_linktype_scan") != "not_performed"
        or config.get("process_rss_guard_scope")
        != "maximum_individual_process_in_tree"
        or config.get("no_cross_protocol_imputation") is not True
        or config.get("plan_sha256") != HASHES["plan"]
        or config.get("inventory_sha256") != HASHES["inventory"]
        or config.get("inventory_audit_sha256") != HASHES["inventory_audit"]
        or any(config.get(key) != value for key, value in current_code.items())
    ):
        failures.append("configuration_contract")
    logical = extraction.get("logical_configuration")
    if not isinstance(logical, dict) or logical.get("number_of_threads") != 8 or canon(logical) != extraction.get("logical_configuration_sha256"):
        failures.append("extractor_configuration")
    parts = extraction.get("persistent_csv_parts", [])
    physical_rows = physical_bytes = 0
    schemas: set[tuple[int, str]] = set()
    observed_outputs = []
    observed_parts = []
    if not parts:
        failures.append("missing_csv_parts")
    for part in parts:
        try:
            path = (OVERLEAF_ROOT / part["path"]).resolve()
            if not path.is_relative_to(execution):
                raise ValueError("saída fora do diretório de execução")
            rows, columns, schema, actual_sha, size = inspect_csv(path)
            physical_rows += rows
            physical_bytes += size
            schemas.add((columns, schema))
            observed_outputs.append({"path": part["path"], "bytes": size, "sha256": actual_sha})
            observed_parts.append({
                "part_index": part.get("part_index"),
                "path": part["path"],
                "rows": rows,
                "columns": columns,
                "schema_sha256": schema,
                "bytes": size,
                "sha256": actual_sha,
            })
            if (
                rows != part.get("csv_rows")
                or columns != part.get("csv_columns")
                or schema != part.get("csv_schema_sha256")
                or size != part.get("csv_bytes")
                or actual_sha != part.get("csv_sha256")
            ):
                failures.append(f"csv_part:{part.get('part_index')}")
        except (OSError, KeyError, ValueError):
            failures.append(f"csv_unreadable:{part.get('part_index')}")
    if physical_rows != extraction.get("csv_rows") or physical_bytes != extraction.get("persistent_csv_bytes"):
        failures.append("physical_totals")
    if len(schemas) != 1:
        failures.append("physical_schema_set")
    if observed_outputs != report.get("outputs"):
        failures.append("output_hash_set")
    return {
        "case_id": expected["case_id"],
        "status": "approved" if not failures else "rejected",
        "required_interpretation": expected["required_interpretation"],
        "report_sha256": sha(report_path),
        "source": source_observed,
        "source_ipv4_tcp_packets": counts.get("source_ipv4_tcp"),
        "flows": extraction.get("csv_rows"),
        "csv_bytes": physical_bytes,
        "csv_parts": len(parts),
        "outputs": observed_parts,
        "failures": failures,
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


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    execution, checkpoints, output = args.execution_dir.resolve(), args.checkpoint_dir.resolve(), args.output.resolve()
    checks: list[dict[str, Any]] = []
    try:
        for name, path in (("plan", PLAN), ("inventory", INVENTORY), ("inventory_audit", INVENTORY_AUDIT)):
            actual = sha(path)
            checks.append({"check": f"{name}_hash", "passed": actual == HASHES[name], "actual": actual})
        plan, inventory, inventory_audit = read(PLAN), read(INVENTORY), read(INVENTORY_AUDIT)
        expected = inventory_cases(inventory)
        protection = plan.get("test_protection", {})
        checks.append({"check": "exact_90_inventory_cases", "passed": len(expected) == 90, "count": len(expected)})
        checks.append({
            "check": "approved_inventory_gate",
            "passed": inventory_audit.get("status") == "approved"
            and inventory_audit.get("approved_sources") == 666
            and inventory_audit.get("errors") == [],
        })
        checks.append({
            "check": "development_only",
            "passed": protection.get("allowed_levels") == list(LEVELS)
            and protection.get("allowed_runs") == list(RUNS)
            and protection.get("interface_exposes_run_selector") is False,
            "validation_accessed": False,
            "test_accessed": False,
        })
        current_code = {
            "controller_sha256": sha(CONTROLLER),
            "evaluator_sha256": sha(EVALUATOR),
            "ntlflowlyzer_source_sha256": tree_sha(NTL_SOURCE),
        }
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    if args.dry_run:
        result = {
            "schema_version": "1.0",
            "mode": "dry_run",
            "generated_at_utc": now(),
            "status": "approved" if all(item["passed"] for item in checks) else "rejected",
            "checks": checks,
            "planned_cases": sorted(expected),
            "planned_interpretations": {"full_declared_transport_support": 72, "tcp_subset_only": 18},
            "output_files_opened": 0,
            "validation_accessed": False,
            "test_accessed": False,
        }
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["status"] == "approved" else 1
    try:
        lock = acquire_lock(checkpoints)
    except (OSError, RuntimeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    cases = []
    try:
        for index, case_id in enumerate(sorted(expected), 1):
            case = expected[case_id]
            report_path = execution / "cases" / case["level"] / case["run_id"] / f"{case['attack_id']}.json"
            try:
                report = read(report_path)
                fingerprint = report_fingerprint(report_path, report, current_code, execution)
                checkpoint_path = checkpoints / f"{case_id}.json"
                checkpoint = read(checkpoint_path) if checkpoint_path.is_file() else None
                if checkpoint and checkpoint.get("fingerprint") == fingerprint:
                    detail = checkpoint["detail"]
                    reused = True
                else:
                    detail = audit_case(report_path, case, current_code, execution)
                    write_atomic(checkpoint_path, {
                        "schema_version": "1.0", "audited_at_utc": now(),
                        "fingerprint": fingerprint, "detail": detail,
                    })
                    reused = False
            except (OSError, ValueError, KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
                detail = {
                    "case_id": case_id,
                    "status": "rejected",
                    "required_interpretation": case["required_interpretation"],
                    "report_sha256": None,
                    "source": None,
                    "source_ipv4_tcp_packets": None,
                    "flows": None,
                    "csv_bytes": 0,
                    "csv_parts": 0,
                    "outputs": [],
                    "failures": [f"unreadable:{exc}"],
                }
                reused = False
            cases.append(detail)
            print(f"[audit] {index}/90 {'reuse' if reused else 'check'} {case_id} {detail['status']}", flush=True)
    finally:
        lock.close()
    for detail in cases:
        checks.append({
            "check": f"case:{detail['case_id']}",
            "passed": detail["status"] == "approved",
            "failures": detail["failures"],
        })
    total_csv_bytes = sum(int(detail.get("csv_bytes") or 0) for detail in cases)
    execution_bytes = directory_bytes(execution)
    checks.append({
        "check": "max_reextraction_output_gib",
        "passed": execution_bytes <= 200 * GIB,
        "csv_bytes": total_csv_bytes,
        "execution_bytes": execution_bytes,
    })
    status = "approved" if all(item["passed"] for item in checks) else "rejected"
    result = {
        "schema_version": "1.0",
        "audit_id": "qp4_ntlflowlyzer_l2_l3_catalog_v2_audit",
        "generated_at_utc": now(),
        "status": status,
        "checks_passed": sum(bool(item["passed"]) for item in checks),
        "checks_total": len(checks),
        "plan_sha256": HASHES["plan"],
        "inventory_sha256": HASHES["inventory"],
        "inventory_audit_sha256": HASHES["inventory_audit"],
        "code_hashes": current_code,
        "counts": {
            "planned": 90,
            "approved": sum(detail["status"] == "approved" for detail in cases),
            "rejected": sum(detail["status"] != "approved" for detail in cases),
            "required_interpretations": {"full_declared_transport_support": 72, "tcp_subset_only": 18},
            "flows": sum(int(detail.get("flows") or 0) for detail in cases),
            "csv_bytes": total_csv_bytes,
            "execution_bytes": execution_bytes,
        },
        "checks": checks,
        "cases": cases,
        "validation_accessed": False,
        "test_accessed": False,
    }
    write_atomic(output, result)
    print(json.dumps({
        "status": status,
        "approved": result["counts"]["approved"],
        "planned": 90,
        "output": str(output),
    }, sort_keys=True))
    return 0 if status == "approved" else 1


if __name__ == "__main__":
    raise SystemExit(main())
