#!/usr/bin/env python3
"""Verify that the 21 frozen pilot decisions can seed the catalog v2 contract."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_PLAN = SCRIPT_DIR / "plano_matriz_elegibilidade_restritiva_catalogo_v2.json"
DEFAULT_INVENTORY = SCRIPT_DIR / "inventario_evidencias_elegibilidade_catalogo_v2.json"
DEFAULT_PILOT = SCRIPT_DIR / "matriz_elegibilidade_rotulagem_restritiva_v1.csv"
DEFAULT_OUTPUT = SCRIPT_DIR / "resultado_compatibilidade_piloto_catalogo_v2.json"
DEVELOPMENT_RUNS = ("run01", "run02", "run03")
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")
EXPECTED_DECISION_COUNTS = {
    "eligible_direct": 3,
    "eligible_after_aggregation": 5,
    "partial_protocol_after_reextraction_and_aggregation": 1,
    "structurally_unavailable_current_schema": 12,
}


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, default=DEFAULT_PLAN)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--pilot", type=Path, default=DEFAULT_PILOT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    return parser.parse_args(argv)


def read_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def portable(path: Path) -> str:
    return path.resolve().relative_to(OVERLEAF_ROOT).as_posix()


def strict_bool(value: str, field: str) -> bool:
    normalized = value.strip().lower()
    if normalized not in {"true", "false"}:
        raise ValueError(f"invalid boolean in pilot field {field}: {value!r}")
    return normalized == "true"


def load_pilot(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    if len(rows) != 21:
        raise ValueError(f"pilot has {len(rows)} rows instead of 21")
    pairs = [(row["attack_id"], row["extractor"]) for row in rows]
    if len(set(pairs)) != 21:
        raise ValueError("pilot contains duplicate attack-extractor pairs")
    attack_ids = {row["attack_id"] for row in rows}
    if len(attack_ids) != 7:
        raise ValueError("pilot does not contain exactly seven attacks")
    if any(row["extractor"] not in EXTRACTORS for row in rows):
        raise ValueError("pilot contains an unexpected extractor")
    if any({row["extractor"] for row in rows if row["attack_id"] == attack_id} != set(EXTRACTORS) for attack_id in attack_ids):
        raise ValueError("pilot does not contain all three extractors for each attack")
    return rows


def check_source_scope(path: str | None, expected_run: str) -> bool:
    if not path:
        return False
    normalized = Path(path).as_posix()
    return (
        "run04" not in normalized
        and "run05" not in normalized
        and expected_run in normalized
    )


def preferred_source(run: dict[str, Any], extractor: str) -> dict[str, Any]:
    evidence = run["extractors"][extractor]
    if extractor != "ntlflowlyzer":
        return {
            "artifact_kind": evidence["artifact_kind"],
            "path": evidence["path"],
            "sha256": evidence["sha256"],
            "data_rows": evidence["data_rows"],
            "column_count": evidence["column_count"],
            "schema_sha256": evidence["schema_sha256"],
        }
    recovered = evidence["recovered_artifact"]
    if recovered is not None:
        return {
            "artifact_kind": recovered["artifact_kind"],
            "path": recovered["parts"][0]["path"],
            "sha256": recovered["parts"][0]["sha256"],
            "data_rows": recovered["data_rows"],
            "column_count": recovered["column_count"],
            "schema_sha256": recovered["schema_sha256"],
            "report": recovered["report"],
            "report_sha256": recovered["report_sha256"],
            "part_count": recovered["part_count"],
        }
    original = evidence["original_campaign_artifact"]
    return {
        "artifact_kind": "structural_absence_no_recovered_ntl_artifact",
        "path": original["path"],
        "sha256": original["sha256"],
        "data_rows": original["data_rows"],
        "column_count": original["column_count"],
        "schema_sha256": original["schema_sha256"],
    }


def add_check(checks: list[dict[str, Any]], name: str, ok: bool, detail: Any = None) -> None:
    item: dict[str, Any] = {"check": name, "ok": bool(ok)}
    if detail is not None:
        item["detail"] = detail
    checks.append(item)


def pair_seed(
    row: dict[str, str],
    attack: dict[str, Any],
    extractor_contract: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    extractor = row["extractor"]
    decision = row["decision"]
    aggregation = strict_bool(row["aggregation_required"], "aggregation_required")
    enrichment = strict_bool(row["enrichment_required"], "enrichment_required")
    reextraction = decision == "partial_protocol_after_reextraction_and_aggregation"
    runs = {run["run_id"]: run for run in attack["runs"]}
    sources = [
        {"run_id": run_id, **preferred_source(runs[run_id], extractor)}
        for run_id in DEVELOPMENT_RUNS
    ]
    checks: list[dict[str, Any]] = []
    identity = f"{row['attack_id']}/{extractor}"
    add_check(checks, "family_matches_inventory", row["family_id"] == attack["family_id"])
    add_check(
        checks,
        "sample_unit_matches_inventory",
        row["sample_unit"] == extractor_contract["sample_unit"],
    )
    add_check(checks, "three_development_runs_present", set(runs) == set(DEVELOPMENT_RUNS))
    add_check(
        checks,
        "source_scope_development_only",
        all(check_source_scope(source["path"], source["run_id"]) for source in sources),
    )
    add_check(
        checks,
        "source_hashes_recorded",
        all(isinstance(source.get("sha256"), str) and len(source["sha256"]) == 64 for source in sources),
    )
    add_check(
        checks,
        "source_rows_recorded",
        all(isinstance(source.get("data_rows"), int) for source in sources),
    )
    add_check(
        checks,
        "run01_row_count_compatible",
        int(row["current_rows"]) == sources[0]["data_rows"]
        or (
            int(row["current_rows"]) == 0
            and sources[0]["artifact_kind"] == "partial_protocol_reextraction"
        ),
        {"pilot": int(row["current_rows"]), "inventory": sources[0]["data_rows"]},
    )
    expected_aggregation = decision in {
        "eligible_after_aggregation",
        "partial_protocol_after_reextraction_and_aggregation",
    }
    add_check(checks, "aggregation_flag_matches_decision", aggregation == expected_aggregation)
    if extractor == "ntlflowlyzer":
        expected_transport = {
            "eligible": "full",
            "partial": "partial",
            "ineligible": "none",
        }[attack["ntl_transport_eligibility"]]
        add_check(
            checks,
            "ntl_transport_support_matches_frozen_matrix",
            row["transport_support"] == expected_transport,
            {"pilot": row["transport_support"], "inventory": expected_transport},
        )
        recovered_count = sum(
            runs[run_id]["extractors"]["ntlflowlyzer"]["recovered_artifact"] is not None
            for run_id in DEVELOPMENT_RUNS
        )
        expected_recovered = 3 if row["transport_support"] in {"full", "partial"} else 0
        add_check(
            checks,
            "ntl_recovery_matches_transport_support",
            recovered_count == expected_recovered,
            {"recovered_runs": recovered_count, "expected": expected_recovered},
        )
    add_check(
        checks,
        "v1_decision_supported_by_v2_domain",
        decision in EXPECTED_DECISION_COUNTS,
    )
    # Keep the v1 text normative. The inventory links below demonstrate that the
    # corresponding development evidence is present; no new decision is inferred.
    evidence_files_v1 = [
        part.strip() for part in row["evidence_files"].split(";") if part.strip()
    ]
    seed = {
        "attack_id": row["attack_id"],
        "family_id": row["family_id"],
        "extractor": extractor,
        "sample_unit": row["sample_unit"],
        "transport_support": row["transport_support"],
        "development_runs_checked": 3,
        "available_evidence": row["available_evidence"],
        "missing_evidence": row["missing_evidence"],
        "decision": decision,
        "aggregation_required": aggregation,
        "reextraction_required": reextraction,
        "enrichment_required": enrichment,
        "candidate_rule": row["candidate_rule"],
        "limitations": row["missing_evidence"],
        "evidence_files": evidence_files_v1 + [source["path"] for source in sources],
        "evidence_files_v1": evidence_files_v1,
        "development_sources": sources,
        "seed_provenance": "copied_from_frozen_pilot_v1_and_linked_to_catalog_v2_inventory",
    }
    if any(not item["ok"] for item in checks):
        seed["compatibility_error"] = identity
    return seed, checks


def build_result(args: argparse.Namespace) -> dict[str, Any]:
    plan_path = args.plan.resolve()
    inventory_path = args.inventory.resolve()
    pilot_path = args.pilot.resolve()
    plan = read_json(plan_path)
    inventory = read_json(inventory_path)
    pilot = load_pilot(pilot_path)

    if plan.get("status") != "frozen_before_evidence_inventory":
        raise ValueError("v2 plan is not frozen")
    if inventory.get("status") != "complete":
        raise ValueError("v2 evidence inventory is not complete")
    if inventory.get("scope", {}).get("development_runs") != list(DEVELOPMENT_RUNS):
        raise ValueError("inventory is not restricted to run01-run03")
    if inventory.get("test_protection") != {
        "allowed_observational_runs": list(DEVELOPMENT_RUNS),
        "protected_artifacts_opened": 0,
        "protected_test_run_accessed": False,
        "validation_run_accessed": False,
    }:
        raise ValueError("inventory test protection differs from the frozen contract")
    if inventory["method"]["plan_sha256"] != sha256_file(plan_path):
        raise ValueError("inventory does not reference the current frozen plan")

    planned_pilot = next(
        item for item in plan["normative_inputs"] if item["path"].endswith("matriz_elegibilidade_rotulagem_restritiva_v1.csv")
    )
    if planned_pilot["sha256"] != sha256_file(pilot_path):
        raise ValueError("pilot hash differs from the frozen v2 plan")

    attacks = {attack["attack_id"]: attack for attack in inventory["attacks"]}
    contracts = inventory["extractor_contracts"]
    pair_results: list[dict[str, Any]] = []
    all_checks: list[dict[str, Any]] = []
    for row in pilot:
        attack_id = row["attack_id"]
        if attack_id not in attacks:
            raise ValueError(f"pilot attack absent from inventory: {attack_id}")
        seed, checks = pair_seed(row, attacks[attack_id], contracts[row["extractor"]])
        pair_results.append(
            {
                "identity": f"{attack_id}/{row['extractor']}",
                "status": "compatible" if all(item["ok"] for item in checks) else "incompatible",
                "checks": checks,
                "v2_seed": seed,
            }
        )
        all_checks.extend(checks)

    decision_counts = Counter(item["v2_seed"]["decision"] for item in pair_results)
    if decision_counts != Counter(EXPECTED_DECISION_COUNTS):
        raise ValueError(f"pilot decision counts changed: {dict(decision_counts)}")
    failures = [
        f"{item['identity']}:{check['check']}"
        for item in pair_results
        for check in item["checks"]
        if not check["ok"]
    ]
    return {
        "schema_version": 1,
        "result_id": "qp4_restrictive_eligibility_pilot_compatibility_catalog_v2",
        "status": "approved" if not failures else "rejected",
        "generated_at_utc": utc_now(),
        "method": {
            "plan": portable(plan_path),
            "plan_sha256": sha256_file(plan_path),
            "inventory": portable(inventory_path),
            "inventory_sha256": sha256_file(inventory_path),
            "pilot_matrix": portable(pilot_path),
            "pilot_matrix_sha256": sha256_file(pilot_path),
            "mechanism": portable(Path(__file__)),
            "mechanism_sha256": sha256_file(Path(__file__)),
        },
        "scope": {
            "pilot_attacks": len({row["attack_id"] for row in pilot}),
            "extractors": list(EXTRACTORS),
            "pilot_pairs": len(pair_results),
            "development_runs": list(DEVELOPMENT_RUNS),
            "new_catalog_pairs_classified": 0,
        },
        "summary": {
            "compatible_pairs": sum(item["status"] == "compatible" for item in pair_results),
            "incompatible_pairs": sum(item["status"] != "compatible" for item in pair_results),
            "checks": len(all_checks),
            "checks_passed": sum(item["ok"] for item in all_checks),
            "checks_failed": sum(not item["ok"] for item in all_checks),
            "failures": failures,
            "decision_counts": dict(sorted(decision_counts.items())),
        },
        "test_protection": {
            "allowed_observational_runs": list(DEVELOPMENT_RUNS),
            "validation_run_accessed": False,
            "protected_test_run_accessed": False,
            "protected_artifacts_opened": 0,
        },
        "pairs": pair_results,
    }


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        result = build_result(args)
        summary = result["summary"]
        print(
            f"[compatibility] status={result['status']} "
            f"pairs={summary['compatible_pairs']}/{result['scope']['pilot_pairs']} "
            f"checks={summary['checks_passed']}/{summary['checks']}",
            flush=True,
        )
        if result["status"] != "approved":
            for failure in summary["failures"]:
                print(f"[FAIL] {failure}", file=sys.stderr)
            return 1
        if args.dry_run:
            print("[dry-run] compatibility verified; output not written", flush=True)
            return 0
        output = args.output.resolve()
        if output.exists() and not args.overwrite:
            raise FileExistsError(f"output exists; use --overwrite: {output}")
        atomic_json(output, result)
        print(f"[complete] output={output} sha256={sha256_file(output)}", flush=True)
        return 0
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
