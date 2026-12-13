#!/usr/bin/env python3
"""Audit one family review for the catalog v2 restrictive eligibility matrix."""

from __future__ import annotations

import argparse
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
DEFAULT_REVIEW = SCRIPT_DIR / "revisao_elegibilidade_reconnaissance_discovery_v2.json"
DEFAULT_OUTPUT = SCRIPT_DIR / "resultado_auditoria_revisao_reconnaissance_discovery_v2.json"
RUNS = ("run01", "run02", "run03")
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")
PAIR_FIELDS = {
    "sample_unit", "transport_support", "available_evidence", "missing_evidence",
    "decision", "aggregation_required", "reextraction_required",
    "enrichment_required", "candidate_rule", "limitations",
}


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review", type=Path, default=DEFAULT_REVIEW)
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


def portable(path: Path) -> str:
    return path.resolve().relative_to(OVERLEAF_ROOT).as_posix()


def add(checks: list[dict[str, Any]], name: str, ok: bool, detail: Any = None) -> None:
    item: dict[str, Any] = {"check": name, "ok": bool(ok)}
    if detail is not None:
        item["detail"] = detail
    checks.append(item)


def audit(review_path: Path) -> dict[str, Any]:
    review = read_json(review_path)
    checks: list[dict[str, Any]] = []
    sources: dict[str, dict[str, str]] = review["sources"]
    loaded: dict[str, dict[str, Any]] = {}
    for name, source in sources.items():
        path = (OVERLEAF_ROOT / source["path"]).resolve()
        ok = path.is_file() and sha256_file(path) == source["sha256"]
        add(checks, f"source_{name}_sha256", ok)
        if ok:
            loaded[name] = read_json(path)

    scope = review["scope"]
    add(checks, "review_status", review.get("status") == "reviewed")
    add(checks, "development_scope", scope.get("level") == "L1" and scope.get("development_runs") == list(RUNS))
    add(
        checks,
        "family_cardinality",
        scope.get("family_pairs") == scope.get("family_attacks", 0) * len(EXTRACTORS),
    )
    add(
        checks,
        "new_review_cardinality",
        scope.get("newly_reviewed_attacks") == len(review.get("reviews", []))
        and scope.get("newly_reviewed_pairs")
        == scope.get("newly_reviewed_attacks", 0) * len(EXTRACTORS),
    )
    protection = review["test_protection"]
    add(
        checks,
        "protected_splits_untouched",
        protection == {
            "allowed_observational_runs": list(RUNS),
            "validation_run_accessed": False,
            "protected_test_run_accessed": False,
            "protected_artifacts_opened": 0,
        },
    )

    inventory = loaded.get("inventory", {})
    family_attacks = {
        item["attack_id"]: item
        for item in inventory.get("attacks", [])
        if item.get("family_id") == review.get("family_id")
    }
    add(
        checks,
        "inventory_family_cardinality",
        len(family_attacks) == scope.get("family_attacks"),
    )
    reviewed = {item["attack_id"]: item for item in review["reviews"]}
    inherited = set(scope["inherited_pilot_attacks"])
    add(checks, "review_ids_partition_family", set(reviewed).isdisjoint(inherited) and set(reviewed) | inherited == set(family_attacks))
    add(checks, "review_ids_unique", len(reviewed) == len(review["reviews"]))

    plan = loaded.get("plan", {})
    states = set(plan.get("decision_model", {}).get("states", {}))
    transport_values = set(plan.get("decision_model", {}).get("transport_support_values", []))
    new_decisions: list[str] = []
    pair_checks = 0
    for attack_id, item in reviewed.items():
        extractors = item.get("extractors", {})
        add(checks, f"{attack_id}_three_extractors", set(extractors) == set(EXTRACTORS))
        for extractor, decision in extractors.items():
            pair_checks += 1
            identity = f"{attack_id}/{extractor}"
            add(checks, f"{identity}_fields_complete", PAIR_FIELDS <= set(decision) and all(decision[field] != "" for field in PAIR_FIELDS))
            add(checks, f"{identity}_decision_domain", decision.get("decision") in states)
            add(checks, f"{identity}_transport_domain", decision.get("transport_support") in transport_values)
            expected_aggregation = decision.get("decision") in {
                "eligible_after_aggregation",
                "partial_protocol_after_reextraction_and_aggregation",
            }
            add(checks, f"{identity}_aggregation_consistent", decision.get("aggregation_required") is expected_aggregation)
            expected_reextraction = decision.get("decision") == "partial_protocol_after_reextraction_and_aggregation"
            add(checks, f"{identity}_reextraction_consistent", decision.get("reextraction_required") is expected_reextraction)
            if extractor == "ntlflowlyzer":
                expected_transport = {"eligible": "full", "partial": "partial", "ineligible": "none"}[
                    family_attacks[attack_id]["ntl_transport_eligibility"]
                ]
                add(checks, f"{identity}_ntl_transport_consistent", decision.get("transport_support") == expected_transport)
            new_decisions.append(decision["decision"])

    compatibility = loaded.get("pilot_compatibility", {})
    inherited_rows = [
        pair for pair in compatibility.get("pairs", [])
        if pair["v2_seed"]["attack_id"] in inherited
    ]
    expected = review["inherited_pilot_pairs"]["expected_decisions"]
    observed = {pair["v2_seed"]["extractor"]: pair["v2_seed"]["decision"] for pair in inherited_rows}
    add(checks, "inherited_pilot_pairs_approved", compatibility.get("status") == "approved" and len(inherited_rows) == 3)
    add(checks, "inherited_decisions_match", observed == expected, {"observed": observed})

    all_decisions = new_decisions + list(observed.values())
    counts = Counter(all_decisions)
    failures = [item["check"] for item in checks if not item["ok"]]
    return {
        "schema_version": 1,
        "audit_id": f"{review['review_id']}_audit",
        "audited_at_utc": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "status": "approved" if not failures else "rejected",
        "review": portable(review_path),
        "review_sha256": sha256_file(review_path),
        "mechanism": portable(Path(__file__)),
        "mechanism_sha256": sha256_file(Path(__file__)),
        "checks": checks,
        "summary": {
            "family_attacks": len(family_attacks),
            "family_pairs": len(all_decisions),
            "new_pairs_reviewed": pair_checks,
            "inherited_pairs": len(inherited_rows),
            "decision_counts": dict(sorted(counts.items())),
            "checks_total": len(checks),
            "checks_passed": len(checks) - len(failures),
            "checks_failed": len(failures),
            "failures": failures,
        },
        "test_protection": protection,
    }


def atomic_json(path: Path, value: dict[str, Any]) -> None:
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
        result = audit(args.review.resolve())
        summary = result["summary"]
        print(
            f"[family-audit] status={result['status']} pairs={summary['family_pairs']} "
            f"checks={summary['checks_passed']}/{summary['checks_total']} "
            f"decisions={summary['decision_counts']}",
            flush=True,
        )
        if result["status"] != "approved":
            return 1
        if args.dry_run:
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
