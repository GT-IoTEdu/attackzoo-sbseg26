#!/usr/bin/env python3
"""Compare permissive and restrictive QP4 pilot labels row by row."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
from pathlib import Path
from typing import Any, Sequence

import pyarrow.parquet as pq

import executar_piloto_preparacao as common


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_PLAN = SCRIPT_DIR / "plano_comparacao_rotulagens_piloto_v1.json"
DEFAULT_MATRIX = SCRIPT_DIR / "matriz_elegibilidade_rotulagem_restritiva_v1.csv"
DEFAULT_PERMISSIVE = SCRIPT_DIR / "execucoes" / "piloto_run01_v1"
DEFAULT_RESTRICTIVE = SCRIPT_DIR / "execucoes" / "piloto_restritivo_run01_v1"
DEFAULT_OUTPUT = SCRIPT_DIR / "comparacao_rotulagens_piloto_v1.json"
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")
PACKET_EXTRACTORS = ("tshark", "scapy")
AVAILABLE = {
    "eligible_direct",
    "eligible_after_aggregation",
    "partial_protocol_after_reextraction_and_aggregation",
}
EXPECTED_REMOVED = {
    "tshark": {
        "_ws.col.protocol",
        "ip.proto",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
    },
    "scapy": {"ip_proto", "l4", "src_port", "dst_port"},
}


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, default=DEFAULT_PLAN)
    parser.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX)
    parser.add_argument("--permissive-dir", type=Path, default=DEFAULT_PERMISSIVE)
    parser.add_argument("--restrictive-dir", type=Path, default=DEFAULT_RESTRICTIVE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def report_path(root: Path, identity: str) -> Path:
    return root / "reports" / f"{identity}.json"


def portable_path(path: Path) -> str:
    return Path(os.path.relpath(path.resolve(), OVERLEAF_ROOT)).as_posix()


def read_report(root: Path, identity: str) -> dict[str, Any]:
    path = report_path(root, identity)
    value = common.load_json(path)
    if value.get("identity") != identity:
        raise ValueError(f"report identity mismatch: {path}")
    return value


def parquet_metadata(report: dict[str, Any]) -> dict[str, list[Any]]:
    path = Path(str(report["output"]["path"]))
    columns = ["source_row_number", "phase", "row_label", "analysis_included"]
    return pq.ParquetFile(path).read(columns=columns).to_pydict()


def positive_rows(metadata: dict[str, list[Any]], label: str) -> set[int]:
    return {
        int(row_number)
        for row_number, row_label, included in zip(
            metadata["source_row_number"],
            metadata["row_label"],
            metadata["analysis_included"],
        )
        if included is True and row_label == label
    }


def compare_materialized_pair(
    permissive: dict[str, Any], restrictive: dict[str, Any], condition: str
) -> tuple[dict[str, Any], list[str]]:
    identity = str(restrictive["identity"])
    errors: list[str] = []
    if permissive.get("status") != "completed" or restrictive.get("status") != "completed":
        return {"status": "invalid", "identity": identity}, [f"{identity}: incomplete source report"]
    if permissive["source"]["sha256"] != restrictive["source"]["sha256"]:
        errors.append(f"{identity}: source hashes differ")
    if permissive["output"]["rows"] != restrictive["output"]["rows"]:
        errors.append(f"{identity}: row counts differ")
    permissive_data = parquet_metadata(permissive)
    restrictive_data = parquet_metadata(restrictive)
    if permissive_data["source_row_number"] != restrictive_data["source_row_number"]:
        errors.append(f"{identity}: source-row identities differ")
    if permissive_data["phase"] != restrictive_data["phase"]:
        errors.append(f"{identity}: phase assignments differ")

    permissive_features = set(permissive["output"]["feature_columns"])
    restrictive_features = set(restrictive["output"]["feature_columns"])
    if not restrictive_features <= permissive_features:
        errors.append(f"{identity}: restrictive predictors are not a permissive subset")
    removed = permissive_features - restrictive_features
    extractor = str(restrictive["extractor"])
    expected_removed = EXPECTED_REMOVED.get(extractor, set()) & permissive_features
    if not expected_removed <= removed:
        errors.append(f"{identity}: required port/protocol predictors were not removed")

    if condition == "attack_present":
        permissive_positive = positive_rows(permissive_data, "attack")
        restrictive_positive = positive_rows(restrictive_data, "attack")
        if not restrictive_positive <= permissive_positive:
            errors.append(f"{identity}: restrictive positives are not a permissive subset")
        if not permissive_positive or not restrictive_positive:
            errors.append(f"{identity}: paired attack set is empty")
        retained = len(restrictive_positive)
        baseline = len(permissive_positive)
        comparison = {
            "status": "coherent" if not errors else "invalid",
            "identity": identity,
            "condition": condition,
            "extractor": extractor,
            "attack_id": restrictive["attack_id"],
            "eligibility_decision": restrictive["eligibility_decision"],
            "rows": restrictive["output"]["rows"],
            "permissive_positive_rows": baseline,
            "restrictive_positive_rows": retained,
            "removed_positive_rows": baseline - retained,
            "retention_ratio": round(retained / baseline, 8),
            "positive_sets_equal": permissive_positive == restrictive_positive,
            "permissive_parquet_sha256": permissive["output"]["sha256"],
            "restrictive_parquet_sha256": restrictive["output"]["sha256"],
            "predictors": {
                "permissive": len(permissive_features),
                "restrictive": len(restrictive_features),
                "removed": sorted(removed),
            },
        }
    else:
        permissive_benign = positive_rows(permissive_data, "benign")
        restrictive_benign = positive_rows(restrictive_data, "benign")
        if permissive_benign != restrictive_benign:
            errors.append(f"{identity}: benign included-label sets differ")
        comparison = {
            "status": "coherent" if not errors else "invalid",
            "identity": identity,
            "condition": condition,
            "extractor": extractor,
            "service_id": restrictive["service_id"],
            "rows": restrictive["output"]["rows"],
            "permissive_benign_rows": len(permissive_benign),
            "restrictive_benign_rows": len(restrictive_benign),
            "benign_sets_equal": permissive_benign == restrictive_benign,
            "permissive_parquet_sha256": permissive["output"]["sha256"],
            "restrictive_parquet_sha256": restrictive["output"]["sha256"],
            "predictors": {
                "permissive": len(permissive_features),
                "restrictive": len(restrictive_features),
                "removed": sorted(removed),
            },
        }
    return comparison, errors


def configure_guard(plan: dict[str, Any]) -> argparse.Namespace:
    values = plan["guardrails"]
    return argparse.Namespace(**{key: float(value) for key, value in values.items()})


def validate_plan(plan: dict[str, Any]) -> None:
    scope = plan.get("scope", {})
    expected = {
        "level": "L1",
        "run_id": "run01",
        "attack_pairs_total": 21,
        "paired_attack_artifacts": 6,
        "restrictive_unavailable_pairs": 8,
        "missing_permissive_ntl_pairs": 7,
        "paired_benign_controls": 4,
        "missing_permissive_ntl_controls": 2,
    }
    if scope != expected:
        raise ValueError("comparison plan scope differs from the frozen pilot")
    if plan.get("protection") != {
        "development_only": True,
        "validation_accessed": False,
        "protected_test_accessed": False,
    }:
        raise ValueError("comparison plan test protection changed")


def compute(args: argparse.Namespace) -> dict[str, Any]:
    plan = common.load_json(args.plan.resolve())
    validate_plan(plan)
    guard_args = configure_guard(plan)
    snapshot = common.enforce_guard(guard_args, args.output.resolve().parent)
    with args.matrix.resolve().open(encoding="utf-8", newline="") as handle:
        import csv

        matrix = list(csv.DictReader(handle))
    if len(matrix) != 21:
        raise ValueError("restrictive matrix does not contain 21 pairs")
    attacks = list(dict.fromkeys(row["attack_id"] for row in matrix))
    permissive_root = args.permissive_dir.resolve()
    restrictive_root = args.restrictive_dir.resolve()
    errors: list[str] = []
    attack_results: list[dict[str, Any]] = []
    for extractor in EXTRACTORS:
        for attack_id in attacks:
            common.enforce_guard(guard_args, args.output.resolve().parent)
            row = next(
                item
                for item in matrix
                if item["attack_id"] == attack_id and item["extractor"] == extractor
            )
            restrictive_identity = f"attack/{extractor}/{attack_id}/L1/run01"
            restrictive = read_report(restrictive_root, restrictive_identity)
            if extractor == "ntlflowlyzer":
                attack_results.append(
                    {
                        "status": "not_comparable_missing_permissive_track",
                        "extractor": extractor,
                        "attack_id": attack_id,
                        "restrictive_status": restrictive["status"],
                        "eligibility_decision": row["decision"],
                    }
                )
                continue
            permissive_identity = f"{extractor}/attack/{attack_id}/L1/run01"
            permissive = read_report(permissive_root, permissive_identity)
            if row["decision"] not in AVAILABLE:
                if restrictive.get("status") != "structurally_unavailable":
                    errors.append(f"{restrictive_identity}: expected structural unavailability")
                attack_results.append(
                    {
                        "status": "not_comparable_restrictive_unavailable",
                        "extractor": extractor,
                        "attack_id": attack_id,
                        "permissive_positive_rows": permissive["output"]["label_counts"].get("attack", 0),
                        "restrictive_status": restrictive["status"],
                        "eligibility_decision": row["decision"],
                    }
                )
                continue
            comparison, pair_errors = compare_materialized_pair(
                permissive, restrictive, "attack_present"
            )
            attack_results.append(comparison)
            errors.extend(pair_errors)

    benign_results: list[dict[str, Any]] = []
    for extractor in EXTRACTORS:
        for service in ("http", "ssh"):
            common.enforce_guard(guard_args, args.output.resolve().parent)
            restrictive_identity = f"benign/{extractor}/{service}/medium/run01"
            restrictive = read_report(restrictive_root, restrictive_identity)
            if extractor == "ntlflowlyzer":
                benign_results.append(
                    {
                        "status": "not_comparable_missing_permissive_track",
                        "extractor": extractor,
                        "service_id": service,
                        "restrictive_status": restrictive["status"],
                    }
                )
                continue
            permissive_identity = f"{extractor}/benign/{service}/medium/run01"
            permissive = read_report(permissive_root, permissive_identity)
            comparison, pair_errors = compare_materialized_pair(
                permissive, restrictive, "benign_control"
            )
            benign_results.append(comparison)
            errors.extend(pair_errors)

    statuses: dict[str, int] = {}
    for item in attack_results:
        status = str(item["status"])
        statuses[status] = statuses.get(status, 0) + 1
    benign_statuses: dict[str, int] = {}
    for item in benign_results:
        status = str(item["status"])
        benign_statuses[status] = benign_statuses.get(status, 0) + 1
    expected_attack_statuses = {
        "coherent": 6,
        "not_comparable_restrictive_unavailable": 8,
        "not_comparable_missing_permissive_track": 7,
    }
    expected_benign_statuses = {"coherent": 4, "not_comparable_missing_permissive_track": 2}
    if statuses != expected_attack_statuses:
        errors.append(f"attack comparison denominators differ: {statuses}")
    if benign_statuses != expected_benign_statuses:
        errors.append(f"benign comparison denominators differ: {benign_statuses}")

    artifacts = {}
    for name, root in (("permissive", permissive_root), ("restrictive", restrictive_root)):
        artifacts[name] = {
            "manifest": portable_path(root / "manifest.json"),
            "manifest_sha256": common.sha256_file(root / "manifest.json"),
            "summary": portable_path(root / "summary.json"),
            "summary_sha256": common.sha256_file(root / "summary.json"),
        }
    return {
        "schema_version": 1,
        "comparison_id": "qp4_permissive_restrictive_paired_comparison_pilot_v1",
        "generated_at_utc": common.utc_now(),
        "status": "approved" if not errors else "rejected",
        "plan": portable_path(args.plan.resolve()),
        "plan_sha256": common.sha256_file(args.plan.resolve()),
        "mechanism_sha256": common.sha256_file(Path(__file__)),
        "matrix": portable_path(args.matrix.resolve()),
        "matrix_sha256": common.sha256_file(args.matrix.resolve()),
        "artifacts": artifacts,
        "attack_status_counts": statuses,
        "benign_status_counts": benign_statuses,
        "attack_comparisons": attack_results,
        "benign_comparisons": benign_results,
        "errors": errors,
        "guard_snapshot": dataclasses.asdict(snapshot),
        "test_protection": plan["protection"],
    }


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.dry_run:
            plan = common.load_json(args.plan.resolve())
            validate_plan(plan)
            for root in (args.permissive_dir.resolve(), args.restrictive_dir.resolve()):
                if not (root / "manifest.json").is_file() or not (root / "summary.json").is_file():
                    raise FileNotFoundError(f"pilot manifest/summary missing under {root}")
            print(json.dumps({"plan_id": plan["plan_id"], "scope": plan["scope"]}, indent=2))
            return 0
        result = compute(args)
        common.atomic_json(args.output.resolve(), result)
    except common.GuardrailTriggered as exc:
        print(f"[PAUSED] {exc.snapshot.reason}", file=sys.stderr)
        return common.PAUSED_EXIT_CODE
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        print(f"[ERROR] comparison: {exc}", file=sys.stderr)
        return 2
    print(
        f"Paired comparison {result['status']}: attacks={result['attack_status_counts']} "
        f"benign={result['benign_status_counts']} errors={len(result['errors'])}."
    )
    return 0 if result["status"] == "approved" else 1


if __name__ == "__main__":
    raise SystemExit(main())
