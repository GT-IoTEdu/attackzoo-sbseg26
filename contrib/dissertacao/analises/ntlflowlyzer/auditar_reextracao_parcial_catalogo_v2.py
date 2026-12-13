#!/usr/bin/env python3
"""Auditoria independente das seis saídas NTLFlowLyzer TCP do catálogo v2."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Optional, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
CAMPAIGN = WORKSPACE_ROOT / "attackzoo-sbseg26/experiments/all_5runs_4levels"
PLAN = OVERLEAF_ROOT / "analises/preparacao_qp4/plano_regras_parametros_restritivos_catalogo_v2.json"
INVENTORY = OVERLEAF_ROOT / "analises/preparacao_qp4/inventario_fontes_regras_parametros_catalogo_v2.json"
CONTROLLER = SCRIPT_DIR / "executar_reextracao_parcial_catalogo_v2.py"
EVALUATOR = SCRIPT_DIR / "avaliar_ntlflowlyzer.py"
NTL_SOURCE = WORKSPACE_ROOT / "attackzoo-sbseg26/NTLFlowLyzer"
DEFAULT_EXECUTION = SCRIPT_DIR / "execucoes/ntlflowlyzer_partial_catalog_v2_development"
HASHES = {
    "plan": "f95fd491f80a96b957effb8d0c651205bbd959d3ad64eb07ac9f06b4fb4bc7e4",
    "inventory": "70c85bfc932fff3ff2a50d7b361b7448638bfc04b74f8b12799058c98db4229a",
}
ATTACKS = ("recon_port_scanner_os", "recon_smb_enum")
RUNS = ("run01", "run02", "run03")


def args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Audita escopo, proveniência, cobertura TCP e CSVs.")
    parser.add_argument("--execution-dir", type=Path, default=DEFAULT_EXECUTION)
    parser.add_argument("--dry-run", action="store_true", help="Valida o contrato sem exigir saídas.")
    parser.add_argument("--output", type=Path)
    return parser.parse_args(argv)


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(8 * 1024 * 1024): digest.update(chunk)
    return digest.hexdigest()


def tree_sha(path: Path) -> str:
    digest = hashlib.sha256()
    files = sorted((path / "NTLFlowLyzer").rglob("*.py"))
    if not files: raise FileNotFoundError("árvore de código NTLFlowLyzer ausente")
    for item in files:
        digest.update(item.relative_to(path).as_posix().encode()); digest.update(b"\0")
        digest.update(sha(item).encode()); digest.update(b"\n")
    return digest.hexdigest()


def read(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle: value = json.load(handle)
    if not isinstance(value, dict): raise ValueError(f"objeto JSON esperado: {path}")
    return value


def canon(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def write_atomic(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + f".tmp.{os.getpid()}")
    with temporary.open("w") as handle:
        json.dump(value, handle, indent=2, sort_keys=True); handle.write("\n"); handle.flush(); os.fsync(handle.fileno())
    temporary.replace(path)


def inventory_cases(inventory: dict[str, Any]) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for pair in inventory.get("attack_pairs", []):
        if pair.get("attack_id") not in ATTACKS or pair.get("extractor") != "ntlflowlyzer": continue
        for case in pair.get("cases", []):
            feature, run = case.get("feature", {}), case.get("run_id")
            if run in RUNS and feature.get("status") == "partial_reextraction_required":
                key = f"L1-{run}-{pair['attack_id']}"
                pcap = case.get("pcap", {})
                found[key] = {"path": pcap.get("path"), "bytes": pcap.get("bytes"), "sha256": pcap.get("sha256")}
    return found


def count_csv(path: Path) -> tuple[int, int, str]:
    with path.open(newline="", encoding="utf-8", errors="replace") as handle:
        reader = csv.reader(handle); header = next(reader, []); rows = sum(1 for _ in reader)
    schema = hashlib.sha256(",".join(header).encode()).hexdigest()
    return rows, len(header), schema


def audit_case(report_path: Path, expected: dict[str, Any], current_code: dict[str, str]) -> tuple[list[str], dict[str, Any]]:
    failures: list[str] = []
    try: report = read(report_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc: return [f"report_unreadable:{exc}"], {}
    case = report.get("case", {}); evaluator = report.get("evaluator_report", {})
    results = evaluator.get("results", [])
    result = results[0] if isinstance(results, list) and len(results) == 1 else {}
    extraction, conversion = result.get("ntlflowlyzer", {}), result.get("conversion", {})
    counts = conversion.get("packet_counts", {})
    if report.get("status") != "completed": failures.append("status_not_completed")
    if report.get("interpretation") != "tcp_subset_only" or result.get("interpretation") != "tcp_subset_only": failures.append("interpretation")
    if conversion.get("packet_filter") != "ipv4_tcp_only": failures.append("packet_filter")
    if counts.get("packets", 0) < 1 or counts.get("packets") != counts.get("source_ipv4_tcp"): failures.append("tcp_coverage")
    if extraction.get("returncode") != 0: failures.append("extractor_returncode")
    if extraction.get("csv_schema_consistent") is not True: failures.append("schema_consistency")
    if extraction.get("csv_rows") != extraction.get("persistent_csv_rows"): failures.append("row_cardinality")
    if extraction.get("csv_rows") != extraction.get("stdout_summary", {}).get("reported_flows"): failures.append("reported_flow_cardinality")
    if case.get("source_sha256") != expected["sha256"] or case.get("source_bytes") != expected["bytes"]: failures.append("pcap_manifest")
    if (result.get("source_pcap") != expected["path"] or result.get("source_sha256") != expected["sha256"]
            or result.get("source_bytes") != expected["bytes"]): failures.append("evaluator_pcap")
    source = CAMPAIGN / expected["path"]
    if not source.is_file() or source.stat().st_size != expected["bytes"] or sha(source) != expected["sha256"]: failures.append("pcap_physical")
    if report.get("code_hashes") != current_code: failures.append("code_hashes")
    config = report.get("configuration")
    if not isinstance(config, dict) or canon(config) != report.get("configuration_sha256"): failures.append("configuration_hash")
    if isinstance(config, dict) and (config.get("runs") != list(RUNS) or config.get("attacks") != list(ATTACKS)): failures.append("configuration_scope")
    if isinstance(config, dict) and (
        config.get("plan_sha256") != HASHES["plan"]
        or config.get("inventory_sha256") != HASHES["inventory"]
        or config.get("packet_filter") != "ipv4_tcp_only"
        or config.get("required_interpretation") != "tcp_subset_only"
        or config.get("threads") != 8
        or any(config.get(key) != value for key, value in current_code.items())
    ): failures.append("configuration_contract")
    logical = extraction.get("logical_configuration")
    if not isinstance(logical, dict) or logical.get("number_of_threads") != 8 or canon(logical) != extraction.get("logical_configuration_sha256"):
        failures.append("evaluator_logical_configuration")
    parts = extraction.get("persistent_csv_parts", [])
    physical_rows = physical_bytes = 0; schemas: set[tuple[int, str]] = set(); observed_outputs = []
    if not parts: failures.append("missing_csv_parts")
    for part in parts:
        try:
            path = (OVERLEAF_ROOT / part["path"]).resolve()
            rows, columns, schema = count_csv(path); actual_sha = sha(path); size = path.stat().st_size
            physical_rows += rows; physical_bytes += size; schemas.add((columns, schema))
            observed_outputs.append({"path": part["path"], "bytes": size, "sha256": actual_sha})
            if (rows != part.get("csv_rows") or columns != part.get("csv_columns") or
                    schema != part.get("csv_schema_sha256") or size != part.get("csv_bytes") or
                    actual_sha != part.get("csv_sha256")): failures.append(f"csv_part:{part.get('part_index')}")
        except (OSError, KeyError, ValueError): failures.append(f"csv_unreadable:{part.get('part_index')}")
    if physical_rows != extraction.get("csv_rows") or physical_bytes != extraction.get("persistent_csv_bytes"): failures.append("physical_totals")
    if physical_bytes > 2 * 1024**3: failures.append("max_output_gib")
    if len(schemas) != 1: failures.append("physical_schema_set")
    if observed_outputs != report.get("outputs"): failures.append("output_hash_set")
    return failures, {"case_id": case.get("case_id"), "source_ipv4_tcp_packets": counts.get("source_ipv4_tcp"),
                      "flows": extraction.get("csv_rows"), "csv_bytes": physical_bytes,
                      "csv_parts": len(parts), "failures": failures}


def main(argv: Optional[Sequence[str]] = None) -> int:
    parsed = args(argv); execution = parsed.execution_dir.resolve()
    checks: list[dict[str, Any]] = []
    try:
        for name, path in (("plan", PLAN), ("inventory", INVENTORY)):
            actual = sha(path); checks.append({"check": f"{name}_hash", "passed": actual == HASHES[name], "actual": actual})
        plan, inventory = read(PLAN), read(INVENTORY)
        expected = inventory_cases(inventory)
        required = {f"L1-{run}-{attack}" for run in RUNS for attack in ATTACKS}
        checks.append({"check": "exact_six_inventory_cases", "passed": set(expected) == required, "count": len(expected)})
        checks.append({"check": "development_only", "passed": plan.get("protection", {}).get("allowed_source_runs") == list(RUNS),
                       "validation_accessed": False, "test_accessed": False})
        current_code = {"controller_sha256": sha(CONTROLLER), "evaluator_sha256": sha(EVALUATOR),
                        "ntlflowlyzer_source_sha256": tree_sha(NTL_SOURCE)}
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr); return 2
    if parsed.dry_run:
        result = {"schema_version": "1.0", "mode": "dry_run", "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                  "status": "approved" if all(c["passed"] for c in checks) else "rejected", "checks": checks,
                  "planned_cases": sorted(required), "output_files_opened": 0, "validation_accessed": False, "test_accessed": False}
        print(json.dumps(result, indent=2, sort_keys=True)); return 0 if result["status"] == "approved" else 1
    cases = []
    for case_id in sorted(required):
        _, run, attack = case_id.split("-", 2)
        failures, detail = audit_case(execution / "cases" / run / f"{attack}.json", expected[case_id], current_code)
        cases.append(detail); checks.append({"check": f"case:{case_id}", "passed": not failures, "failures": failures})
    status = "approved" if all(c["passed"] for c in checks) else "rejected"
    result = {"schema_version": "1.0", "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
              "status": status, "checks_passed": sum(c["passed"] for c in checks), "checks_total": len(checks),
              "checks": checks, "cases": cases, "validation_accessed": False, "test_accessed": False}
    output = parsed.output.resolve() if parsed.output else execution / "audit.json"
    write_atomic(output, result); print(json.dumps({"status": status, "checks_passed": result["checks_passed"],
                                                   "checks_total": result["checks_total"], "output": str(output)}, sort_keys=True))
    return 0 if status == "approved" else 1


if __name__ == "__main__":
    raise SystemExit(main())
