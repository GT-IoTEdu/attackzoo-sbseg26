#!/usr/bin/env python3
"""Build the development-source inventory for catalog v2 rule characterization."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
ATTACKZOO_ROOT = WORKSPACE_ROOT / "attackzoo-sbseg26"
BENIGN_ROOT = ATTACKZOO_ROOT / "experiments" / "benign_campaign_v1"
PLAN = SCRIPT_DIR / "plano_regras_parametros_restritivos_catalogo_v2.json"
MATRIX = SCRIPT_DIR / "matriz_elegibilidade_rotulagem_restritiva_catalogo_v2.csv"
ATTACK_INVENTORY = SCRIPT_DIR / "inventario_evidencias_elegibilidade_catalogo_v2.json"
DEFAULT_OUTPUT = SCRIPT_DIR / "inventario_fontes_regras_parametros_catalogo_v2.json"
RUNS = ("run01", "run02", "run03")
PROFILES = ("low", "medium", "high")
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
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


def portable(path: Path) -> str:
    return Path(os.path.relpath(path.resolve(), OVERLEAF_ROOT)).as_posix()


def csv_shape(path: Path) -> tuple[int, int, str]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader, None)
        rows = sum(1 for _ in reader)
    if header is None:
        return 0, 0, hashlib.sha256(b"").hexdigest()
    schema = hashlib.sha256((",".join(header) + "\n").encode("utf-8")).hexdigest()
    return rows, len(header), schema


def rule_groups(plan: dict[str, Any]) -> dict[tuple[str, str], str]:
    result: dict[tuple[str, str], str] = {}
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


def attack_feature(case: dict[str, Any], extractor: str) -> dict[str, Any]:
    source = case["extractors"][extractor]
    if extractor != "ntlflowlyzer":
        return {
            "status": "ready",
            "artifact_kind": source["artifact_kind"],
            "path": source["path"],
            "sha256": source["sha256"],
            "bytes": source["bytes"],
            "data_rows": source["data_rows"],
            "column_count": source["column_count"],
            "schema_sha256": source["schema_sha256"],
            "integrity_source": "frozen_attack_evidence_inventory",
        }
    recovered = source.get("recovered_artifact")
    if recovered:
        return {
            "status": "ready",
            "artifact_kind": recovered["artifact_kind"],
            "paths": [item["path"] for item in recovered.get("parts", [])] or [recovered["path"]],
            "sha256": [item["sha256"] for item in recovered.get("parts", [])] or [recovered["sha256"]],
            "bytes": recovered["bytes"],
            "data_rows": recovered["data_rows"],
            "column_count": recovered["column_count"],
            "schema_sha256": recovered["schema_sha256"],
            "report": recovered.get("report"),
            "report_sha256": recovered.get("report_sha256"),
            "transport_eligibility": source["transport_eligibility"],
            "integrity_source": "frozen_attack_evidence_inventory",
        }
    original = source["original_campaign_artifact"]
    return {
        "status": "partial_reextraction_required",
        "artifact_kind": "planned_tcp_subset_reextraction",
        "existing_original": {
            "path": original["path"],
            "sha256": original["sha256"],
            "bytes": original["bytes"],
            "data_rows": original["data_rows"],
        },
        "planned_output_directory": "analises/ntlflowlyzer/execucoes/ntlflowlyzer_partial_catalog_v2_development",
        "transport_eligibility": source["transport_eligibility"],
        "required_interpretation": "tcp_subset_only",
        "integrity_source": "frozen_attack_evidence_inventory",
    }


def build() -> dict[str, Any]:
    plan = read_json(PLAN)
    matrix_hash = sha256_file(MATRIX)
    expected_matrix = next(item["sha256"] for item in plan["normative_inputs"] if item["path"] == portable(MATRIX))
    if matrix_hash != expected_matrix:
        raise ValueError("matrix differs from the frozen rules plan")
    expected_attack_inventory = "ecb7f17c870e190cf7f4af5efb53c5cc672d6dea32e4cc330919638b322af946"
    if sha256_file(ATTACK_INVENTORY) != expected_attack_inventory:
        raise ValueError("attack evidence inventory mismatch")

    with MATRIX.open(encoding="utf-8", newline="") as handle:
        rows = [row for row in csv.DictReader(handle) if row["decision"] != "structurally_unavailable_current_schema"]
    if len(rows) != 63:
        raise ValueError("matrix does not contain 63 materializable pairs")
    attack_doc = read_json(ATTACK_INVENTORY)
    attacks = {item["attack_id"]: item for item in attack_doc["attacks"]}
    groups = rule_groups(plan)
    if set(groups) != {(row["attack_id"], row["extractor"]) for row in rows}:
        raise ValueError("plan rule groups do not partition the materializable matrix")

    attack_pairs = []
    readiness = Counter()
    for row in rows:
        attack = attacks[row["attack_id"]]
        cases = []
        for case in attack["runs"]:
            if case["run_id"] not in RUNS:
                raise ValueError("attack inventory exposed a forbidden run")
            feature = attack_feature(case, row["extractor"])
            readiness[feature["status"]] += 1
            cases.append({
                "run_id": case["run_id"],
                "timing": {"path": case["meta"]["path"], "sha256": case["meta"]["sha256"], "started_at_utc": case["meta"]["started_at_utc"], "warmup_s": case["meta"]["warmup_s"], "attack_s": case["meta"]["attack_s"], "cooldown_s": case["meta"]["cooldown_s"]},
                "target": {"attack_start_hook": case["meta"]["attack_start_hook"], "probe_endpoints": case["meta"]["probe_endpoints"], "bpf": case["meta"]["bpf"]},
                "pcap": {"path": case["pcap"]["path"], "sha256": case["pcap"]["sha256"], "bytes": case["pcap"]["bytes"], "integrity_source": "frozen_attack_evidence_inventory"},
                "feature": feature,
            })
        attack_pairs.append({
            "identity": f"{row['attack_id']}/{row['extractor']}",
            "attack_id": row["attack_id"],
            "family_id": row["family_id"],
            "extractor": row["extractor"],
            "sample_unit": row["sample_unit"],
            "eligibility_decision": row["decision"],
            "rule_group": groups[(row["attack_id"], row["extractor"])],
            "matched_benign_service": plan["matched_benign_controls"]["service_mapping"][row["attack_id"]],
            "cases": cases,
        })

    service_extractors: dict[str, set[str]] = defaultdict(set)
    for item in attack_pairs:
        service_extractors[item["matched_benign_service"]].add(item["extractor"])
    benign_cases = []
    benign_features = 0
    for service in sorted(service_extractors):
        for profile in PROFILES:
            for run_id in RUNS:
                report_path = BENIGN_ROOT / service / profile / run_id / "report.json"
                report = read_json(report_path)
                if report.get("status") != "completed" or report.get("run_id") != run_id or report.get("profile") != profile or report.get("service") != service:
                    raise ValueError(f"invalid benign report: {report_path}")
                pcap_path = Path(report["pcap"]["path"])
                if not pcap_path.is_absolute():
                    pcap_path = report_path.parent / pcap_path
                if not pcap_path.is_file() or sha256_file(pcap_path) != report["pcap"]["sha256"]:
                    raise ValueError(f"benign PCAP mismatch: {pcap_path}")
                features = {}
                for extractor in sorted(service_extractors[service]):
                    path = BENIGN_ROOT / "features_v1" / extractor / service / profile / f"{run_id}.csv"
                    if not path.is_file():
                        raise ValueError(f"missing benign feature: {path}")
                    data_rows, columns, schema_hash = csv_shape(path)
                    if columns == 0:
                        raise ValueError(f"empty benign schema: {path}")
                    features[extractor] = {"path": portable(path), "sha256": sha256_file(path), "bytes": path.stat().st_size, "data_rows": data_rows, "column_count": columns, "schema_sha256": schema_hash}
                    benign_features += 1
                benign_cases.append({
                    "identity": f"{service}/{profile}/{run_id}",
                    "service": service,
                    "profile": profile,
                    "run_id": run_id,
                    "report": {"path": portable(report_path), "sha256": sha256_file(report_path)},
                    "timing": {"started_at_utc": report["started_at_utc"], "client_started_at_utc": report.get("client_started_at_utc"), "client_finished_at_utc": report.get("client_finished_at_utc"), **report["timing_seconds"]},
                    "target": {"ip": report["target"]["ip"], "server_port": report["server_port"], "capture_filter": report["capture_filter"]},
                    "pcap": {"path": portable(pcap_path), "sha256": report["pcap"]["sha256"], "bytes": report["pcap"]["size_bytes"], "packet_count": report["pcap"]["packet_count"]},
                    "features": features,
                })

    if len(benign_cases) != 72 or benign_features != 189:
        raise ValueError(f"unexpected benign inventory cardinality: {len(benign_cases)} cases, {benign_features} features")
    return {
        "schema_version": 1,
        "inventory_id": "qp4_restrictive_rules_parameters_sources_catalog_v2",
        "status": "complete_with_planned_partial_reextractions",
        "generated_on": "2026-09-12",
        "scope": {"level": "L1", "development_runs": list(RUNS), "benign_profiles": list(PROFILES), "materializable_pairs": 63},
        "sources": {
            "plan": {"path": portable(PLAN), "sha256": sha256_file(PLAN)},
            "matrix": {"path": portable(MATRIX), "sha256": matrix_hash},
            "attack_evidence_inventory": {"path": portable(ATTACK_INVENTORY), "sha256": expected_attack_inventory},
        },
        "mechanism": {"path": portable(Path(__file__)), "sha256": sha256_file(Path(__file__))},
        "attack_pairs": attack_pairs,
        "benign_cases": benign_cases,
        "summary": {"materializable_pairs": len(attack_pairs), "attack_pair_run_cases": sum(len(item["cases"]) for item in attack_pairs), "attack_feature_status_counts": dict(sorted(readiness.items())), "benign_services": len(service_extractors), "benign_cases": len(benign_cases), "benign_feature_artifacts": benign_features, "partial_reextraction_ready_cases": 3, "partial_reextraction_missing_cases": 6},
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
        result = build()
        summary = result["summary"]
        print(f"[source-inventory] pairs={summary['materializable_pairs']} attack_cases={summary['attack_pair_run_cases']} benign_cases={summary['benign_cases']} benign_features={summary['benign_feature_artifacts']} ready={summary['attack_feature_status_counts'].get('ready', 0)} partial_missing={summary['partial_reextraction_missing_cases']}")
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
