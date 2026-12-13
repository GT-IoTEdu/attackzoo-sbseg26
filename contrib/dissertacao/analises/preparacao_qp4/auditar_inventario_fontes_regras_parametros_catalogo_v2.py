#!/usr/bin/env python3
"""Audit the development-source inventory for catalog v2 rule characterization."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_INVENTORY = SCRIPT_DIR / "inventario_fontes_regras_parametros_catalogo_v2.json"
DEFAULT_OUTPUT = SCRIPT_DIR / "resultado_auditoria_inventario_fontes_regras_parametros_catalogo_v2.json"
RUNS = ("run01", "run02", "run03")
PROFILES = ("low", "medium", "high")
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    return parser.parse_args(argv)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def resolve(path: str) -> Path:
    return (OVERLEAF_ROOT / path).resolve()


def portable(path: Path) -> str:
    return Path(os.path.relpath(path.resolve(), OVERLEAF_ROOT)).as_posix()


def csv_shape(path: Path) -> tuple[int, int, str]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader, None)
        rows = sum(1 for _ in reader)
    if header is None:
        return 0, 0, hashlib.sha256(b"").hexdigest()
    return rows, len(header), hashlib.sha256((",".join(header) + "\n").encode()).hexdigest()


def add(checks: list[dict[str, Any]], name: str, ok: bool, detail: Any = None) -> None:
    item: dict[str, Any] = {"check": name, "ok": bool(ok)}
    if detail is not None:
        item["detail"] = detail
    checks.append(item)


def groups_from_plan(plan: dict[str, Any]) -> dict[tuple[str, str], str]:
    result = {}
    for attack_id in plan["decision_partition"]["direct_rule_attacks"]:
        for extractor in EXTRACTORS:
            result[(attack_id, extractor)] = "direct_tcp_flag_signature"
    for name, group in plan["aggregation"]["groups"].items():
        for attack_id in group.get("attacks", []):
            for extractor in group.get("extractors", []):
                result[(attack_id, extractor)] = name
        for attack_id, extractors in group.get("attack_extractors", {}).items():
            for extractor in extractors:
                result[(attack_id, extractor)] = name
    return result


def expected_feature(case: dict[str, Any], extractor: str) -> dict[str, Any]:
    source = case["extractors"][extractor]
    if extractor != "ntlflowlyzer":
        return {"status": "ready", "artifact_kind": source["artifact_kind"], "path": source["path"], "sha256": source["sha256"], "bytes": source["bytes"], "data_rows": source["data_rows"], "column_count": source["column_count"], "schema_sha256": source["schema_sha256"], "integrity_source": "frozen_attack_evidence_inventory"}
    recovered = source.get("recovered_artifact")
    if recovered:
        return {"status": "ready", "artifact_kind": recovered["artifact_kind"], "paths": [item["path"] for item in recovered.get("parts", [])] or [recovered["path"]], "sha256": [item["sha256"] for item in recovered.get("parts", [])] or [recovered["sha256"]], "bytes": recovered["bytes"], "data_rows": recovered["data_rows"], "column_count": recovered["column_count"], "schema_sha256": recovered["schema_sha256"], "report": recovered.get("report"), "report_sha256": recovered.get("report_sha256"), "transport_eligibility": source["transport_eligibility"], "integrity_source": "frozen_attack_evidence_inventory"}
    original = source["original_campaign_artifact"]
    return {"status": "partial_reextraction_required", "artifact_kind": "planned_tcp_subset_reextraction", "existing_original": {"path": original["path"], "sha256": original["sha256"], "bytes": original["bytes"], "data_rows": original["data_rows"]}, "planned_output_directory": "analises/ntlflowlyzer/execucoes/ntlflowlyzer_partial_catalog_v2_development", "transport_eligibility": source["transport_eligibility"], "required_interpretation": "tcp_subset_only", "integrity_source": "frozen_attack_evidence_inventory"}


def audit(inventory_path: Path) -> dict[str, Any]:
    inventory = read_json(inventory_path)
    checks: list[dict[str, Any]] = []
    add(checks, "inventory_identity", inventory.get("inventory_id") == "qp4_restrictive_rules_parameters_sources_catalog_v2")
    add(checks, "inventory_status", inventory.get("status") == "complete_with_planned_partial_reextractions")
    add(checks, "development_scope", inventory.get("scope") == {"level": "L1", "development_runs": list(RUNS), "benign_profiles": list(PROFILES), "materializable_pairs": 63})
    add(checks, "protected_splits_untouched", inventory.get("test_protection") == {"allowed_observational_runs": list(RUNS), "validation_run_accessed": False, "protected_test_run_accessed": False, "protected_artifacts_opened": 0})
    loaded = {}
    for name, source in inventory["sources"].items():
        path = resolve(source["path"])
        ok = path.is_file() and sha256_file(path) == source["sha256"]
        add(checks, f"source_{name}_sha256", ok)
        if ok:
            loaded[name] = read_json(path) if path.suffix == ".json" else path
    mechanism = inventory["mechanism"]
    mechanism_path = resolve(mechanism["path"])
    add(checks, "mechanism_sha256", mechanism_path.is_file() and sha256_file(mechanism_path) == mechanism["sha256"])

    plan = loaded["plan"]
    attack_inventory_doc = loaded["attack_evidence_inventory"]
    attacks = {item["attack_id"]: item for item in attack_inventory_doc["attacks"]}
    matrix_path: Path = loaded["matrix"]
    with matrix_path.open(encoding="utf-8", newline="") as handle:
        matrix = {(row["attack_id"], row["extractor"]): row for row in csv.DictReader(handle) if row["decision"] != "structurally_unavailable_current_schema"}
    groups = groups_from_plan(plan)
    pairs = inventory["attack_pairs"]
    identities = {(item["attack_id"], item["extractor"]) for item in pairs}
    add(checks, "sixty_three_unique_pairs", len(pairs) == len(identities) == 63)
    add(checks, "matrix_pair_coverage", identities == set(matrix))
    add(checks, "plan_group_coverage", identities == set(groups))
    readiness = Counter()
    for item in pairs:
        key = (item["attack_id"], item["extractor"])
        source_row = matrix[key]
        identity = item["identity"]
        add(checks, f"{identity}_matrix_binding", item["family_id"] == source_row["family_id"] and item["sample_unit"] == source_row["sample_unit"] and item["eligibility_decision"] == source_row["decision"])
        add(checks, f"{identity}_plan_binding", item["rule_group"] == groups[key] and item["matched_benign_service"] == plan["matched_benign_controls"]["service_mapping"][item["attack_id"]])
        cases = item["cases"]
        add(checks, f"{identity}_three_attack_runs", [case["run_id"] for case in cases] == list(RUNS))
        original_runs = {case["run_id"]: case for case in attacks[item["attack_id"]]["runs"]}
        cases_ok = True
        for case in cases:
            original = original_runs[case["run_id"]]
            expected = {
                "run_id": case["run_id"],
                "timing": {"path": original["meta"]["path"], "sha256": original["meta"]["sha256"], "started_at_utc": original["meta"]["started_at_utc"], "warmup_s": original["meta"]["warmup_s"], "attack_s": original["meta"]["attack_s"], "cooldown_s": original["meta"]["cooldown_s"]},
                "target": {"attack_start_hook": original["meta"]["attack_start_hook"], "probe_endpoints": original["meta"]["probe_endpoints"], "bpf": original["meta"]["bpf"]},
                "pcap": {"path": original["pcap"]["path"], "sha256": original["pcap"]["sha256"], "bytes": original["pcap"]["bytes"], "integrity_source": "frozen_attack_evidence_inventory"},
                "feature": expected_feature(original, item["extractor"]),
            }
            cases_ok &= case == expected
            readiness[case["feature"]["status"]] += 1
        add(checks, f"{identity}_attack_provenance", cases_ok)

    service_extractors: dict[str, set[str]] = defaultdict(set)
    for item in pairs:
        service_extractors[item["matched_benign_service"]].add(item["extractor"])
    benign = inventory["benign_cases"]
    expected_benign = {(service, profile, run) for service in service_extractors for profile in PROFILES for run in RUNS}
    observed_benign = {(item["service"], item["profile"], item["run_id"]) for item in benign}
    add(checks, "seventy_two_unique_benign_cases", len(benign) == len(observed_benign) == 72 and observed_benign == expected_benign)
    benign_feature_count = 0
    for item in benign:
        identity = item["identity"]
        expected_extractors = service_extractors[item["service"]]
        add(checks, f"{identity}_feature_coverage", set(item["features"]) == expected_extractors)
        report_path = resolve(item["report"]["path"])
        report_ok = report_path.is_file() and sha256_file(report_path) == item["report"]["sha256"]
        report = read_json(report_path) if report_ok else {}
        add(checks, f"{identity}_report_integrity", report_ok and report.get("status") == "completed" and report.get("service") == item["service"] and report.get("profile") == item["profile"] and report.get("run_id") == item["run_id"])
        pcap_path = resolve(item["pcap"]["path"])
        add(checks, f"{identity}_pcap_integrity", pcap_path.is_file() and sha256_file(pcap_path) == item["pcap"]["sha256"] == report.get("pcap", {}).get("sha256"))
        features_ok = True
        for feature in item["features"].values():
            path = resolve(feature["path"])
            if not path.is_file():
                features_ok = False
                continue
            shape = csv_shape(path)
            features_ok &= sha256_file(path) == feature["sha256"] and path.stat().st_size == feature["bytes"] and shape == (feature["data_rows"], feature["column_count"], feature["schema_sha256"])
            benign_feature_count += 1
        add(checks, f"{identity}_feature_integrity", features_ok)

    serialized = json.dumps({"attack_pairs": pairs, "benign_cases": benign}, ensure_ascii=False)
    add(checks, "protected_paths_absent", re.search(r"(?:^|/)run0[45](?:/|$)", serialized) is None)
    expected_summary = {"materializable_pairs": 63, "attack_pair_run_cases": 189, "attack_feature_status_counts": dict(sorted(readiness.items())), "benign_services": len(service_extractors), "benign_cases": 72, "benign_feature_artifacts": benign_feature_count, "partial_reextraction_ready_cases": 3, "partial_reextraction_missing_cases": 6}
    add(checks, "summary_reproduced", inventory["summary"] == expected_summary, {"observed": inventory["summary"], "expected": expected_summary})
    missing = {(item["attack_id"], case["run_id"]) for item in pairs if item["extractor"] == "ntlflowlyzer" for case in item["cases"] if case["feature"]["status"] == "partial_reextraction_required"}
    expected_missing = {(attack, run) for attack in ("recon_port_scanner_os", "recon_smb_enum") for run in RUNS}
    add(checks, "six_partial_reextractions_identified", missing == expected_missing)

    failures = [item["check"] for item in checks if not item["ok"]]
    return {
        "schema_version": 1,
        "audit_id": "qp4_restrictive_rules_parameters_sources_catalog_v2_audit",
        "audited_at_utc": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "status": "approved" if not failures else "rejected",
        "inventory": portable(inventory_path),
        "inventory_sha256": sha256_file(inventory_path),
        "mechanism": portable(Path(__file__)),
        "mechanism_sha256": sha256_file(Path(__file__)),
        "checks": checks,
        "summary": {"materializable_pairs": len(pairs), "attack_pair_run_cases": sum(len(item["cases"]) for item in pairs), "benign_cases": len(benign), "benign_feature_artifacts": benign_feature_count, "partial_reextractions_missing": len(missing), "checks_total": len(checks), "checks_passed": len(checks) - len(failures), "checks_failed": len(failures), "failures": failures},
        "test_protection": {"allowed_observational_runs": list(RUNS), "validation_run_accessed": False, "protected_test_run_accessed": False, "protected_artifacts_opened": 0},
    }


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        result = audit(args.inventory.resolve())
        summary = result["summary"]
        print(f"[source-inventory-audit] status={result['status']} checks={summary['checks_passed']}/{summary['checks_total']} pairs={summary['materializable_pairs']} benign_features={summary['benign_feature_artifacts']}")
        if result["status"] != "approved":
            print(f"[failures] {summary['failures']}", file=sys.stderr)
            return 1
        if args.dry_run:
            return 0
        output = args.output.resolve()
        if output.exists() and not args.overwrite:
            raise FileExistsError(f"output exists; use --overwrite: {output}")
        atomic_json(output, result)
        print(f"[complete] output={output} sha256={sha256_file(output)}")
        return 0
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, csv.Error) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
