#!/usr/bin/env python3
"""Audit completeness and provenance of the catalog v2 eligibility matrix."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_MANIFEST = SCRIPT_DIR / "manifesto_matriz_elegibilidade_restritiva_catalogo_v2.json"
DEFAULT_OUTPUT = SCRIPT_DIR / "resultado_auditoria_matriz_elegibilidade_restritiva_catalogo_v2.json"
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")
RUNS = ("run01", "run02", "run03")
PAIR_FIELDS = {
    "attack_id", "family_id", "extractor", "sample_unit", "transport_support",
    "development_runs_checked", "available_evidence", "missing_evidence", "decision",
    "aggregation_required", "reextraction_required", "enrichment_required",
    "candidate_rule", "limitations", "evidence_files", "decision_provenance",
    "source_record", "source_record_sha256", "family_review", "family_review_sha256",
    "family_audit", "family_audit_sha256",
}
SOURCE_FIELDS = (
    "sample_unit", "transport_support", "available_evidence", "missing_evidence",
    "decision", "aggregation_required", "reextraction_required", "enrichment_required",
    "candidate_rule", "limitations",
)
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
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
    return path.resolve().relative_to(OVERLEAF_ROOT).as_posix()


def add(checks: list[dict[str, Any]], name: str, ok: bool, detail: Any = None) -> None:
    item: dict[str, Any] = {"check": name, "ok": bool(ok)}
    if detail is not None:
        item["detail"] = detail
    checks.append(item)


def parse_bool(value: str) -> bool:
    if value not in {"true", "false"}:
        raise ValueError(f"invalid boolean cell: {value!r}")
    return value == "true"


def read_matrix(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        fields = reader.fieldnames or []
        rows = list(reader)
    for row in rows:
        row["development_runs_checked"] = int(row["development_runs_checked"])
        for name in ("aggregation_required", "reextraction_required", "enrichment_required"):
            row[name] = parse_bool(row[name])
        row["evidence_files"] = json.loads(row["evidence_files"])
    return rows, fields


def inventory_paths(attack: dict[str, Any], extractor: str) -> set[str]:
    paths = {attack["attack_yaml"]}
    paths.update(item["path"] for item in attack["generator_evidence"]["files"])
    for run in attack["runs"]:
        paths.update((run["meta"]["path"], run["pcap"]["path"]))
        evidence = run["extractors"][extractor]
        if extractor == "ntlflowlyzer":
            artifact = evidence.get("recovered_artifact") or evidence["original_campaign_artifact"]
            if artifact.get("path"):
                paths.add(artifact["path"])
            paths.update(part["path"] for part in artifact.get("parts", []))
            if artifact.get("report"):
                paths.add(artifact["report"])
        else:
            paths.add(evidence["path"])
    return paths


def normalized_source_value(name: str, value: Any) -> Any:
    if name == "missing_evidence" and value == "":
        return "none for the proposed direct rule"
    if name == "limitations" and value == "":
        return "The direct signature remains scoped to the recorded target direction and service endpoint."
    return value


def audit(manifest_path: Path) -> dict[str, Any]:
    manifest = read_json(manifest_path)
    checks: list[dict[str, Any]] = []
    add(checks, "manifest_identity", manifest.get("matrix_id") == "qp4_restrictive_label_eligibility_catalog_v2")
    add(checks, "manifest_status", manifest.get("status") == "consolidated")
    add(checks, "protected_splits_untouched", manifest.get("test_protection") == {"allowed_observational_runs": list(RUNS), "validation_run_accessed": False, "protected_test_run_accessed": False, "protected_artifacts_opened": 0})

    inputs: dict[str, dict[str, str]] = manifest["inputs"]
    loaded: dict[str, dict[str, Any]] = {}
    for name, source in inputs.items():
        path = resolve(source["path"])
        valid = path.is_file() and HEX64.fullmatch(source["sha256"]) is not None and sha256_file(path) == source["sha256"]
        add(checks, f"input_{name}_sha256", valid)
        if valid and path.suffix == ".json":
            loaded[name] = read_json(path)

    matrix_source = manifest["artifacts"]["matrix"]
    report_source = manifest["artifacts"]["report"]
    matrix_path = resolve(matrix_source["path"])
    report_path = resolve(report_source["path"])
    add(checks, "matrix_sha256", matrix_path.is_file() and sha256_file(matrix_path) == matrix_source["sha256"])
    add(checks, "report_sha256", report_path.is_file() and sha256_file(report_path) == report_source["sha256"])
    mechanism = manifest["mechanism"]
    mechanism_path = resolve(mechanism["path"])
    add(checks, "consolidator_sha256", mechanism_path.is_file() and sha256_file(mechanism_path) == mechanism["sha256"])
    add(checks, "report_binds_matrix", matrix_source["sha256"] in report_path.read_text(encoding="utf-8"))

    plan = loaded["plan"]
    inventory_doc = loaded["inventory"]
    compatibility = loaded["pilot_compatibility"]
    inventory = {item["attack_id"]: item for item in inventory_doc["attacks"]}
    with resolve(inputs["taxonomy"]["path"]).open(encoding="utf-8", newline="") as handle:
        taxonomy_rows = list(csv.DictReader(handle))
    taxonomy = {item["attack_id"]: item for item in taxonomy_rows}
    rows, fields = read_matrix(matrix_path)
    add(checks, "required_csv_fields", set(plan["decision_model"]["required_matrix_fields"]) <= set(fields) and PAIR_FIELDS <= set(fields))
    add(checks, "taxonomy_60_unique", len(taxonomy_rows) == len(taxonomy) == 60)
    identities = [(row["attack_id"], row["extractor"]) for row in rows]
    add(checks, "matrix_180_unique_pairs", len(rows) == len(set(identities)) == 180)
    add(checks, "matrix_attack_coverage", {row["attack_id"] for row in rows} == set(taxonomy) == set(inventory))
    attack_counts = Counter(row["attack_id"] for row in rows)
    extractor_counts = Counter(row["extractor"] for row in rows)
    add(checks, "three_extractors_per_attack", set(attack_counts.values()) == {3})
    add(checks, "sixty_pairs_per_extractor", extractor_counts == Counter({name: 60 for name in EXTRACTORS}), dict(extractor_counts))

    family_sources = manifest["family_reviews"]
    family_index: dict[str, dict[str, Any]] = {}
    review_docs: dict[str, dict[str, Any]] = {}
    add(checks, "seven_unique_family_sources", len(family_sources) == len({item["family_id"] for item in family_sources}) == 7)
    for item in family_sources:
        family = item["family_id"]
        review_path = resolve(item["review"]["path"])
        audit_path = resolve(item["audit"]["path"])
        review_ok = review_path.is_file() and sha256_file(review_path) == item["review"]["sha256"]
        audit_ok = audit_path.is_file() and sha256_file(audit_path) == item["audit"]["sha256"]
        review = read_json(review_path) if review_ok else {}
        family_audit = read_json(audit_path) if audit_ok else {}
        add(checks, f"{family}_review_sha256", review_ok)
        add(checks, f"{family}_audit_sha256", audit_ok)
        add(checks, f"{family}_audit_approves_review", review_ok and audit_ok and family_audit.get("status") == "approved" and family_audit.get("review_sha256") == item["review"]["sha256"])
        add(checks, f"{family}_scope_consistent", review.get("family_id") == family and review.get("scope", {}).get("family_pairs") == item["family_pairs"] and review.get("scope", {}).get("development_runs") == list(RUNS))
        family_index[family] = item
        review_docs[family] = review
    add(checks, "family_pair_total", sum(item["family_pairs"] for item in family_sources) == 180)

    pilot = {(item["v2_seed"]["attack_id"], item["v2_seed"]["extractor"]): item["v2_seed"] for item in compatibility["pairs"]}
    states = set(plan["decision_model"]["states"])
    transports = set(plan["decision_model"]["transport_support_values"])
    decision_counts: Counter[str] = Counter()
    provenance_counts: Counter[str] = Counter()
    for row in rows:
        identity = f"{row['attack_id']}/{row['extractor']}"
        family = row["family_id"]
        review = review_docs.get(family, {})
        review_items = {item["attack_id"]: item for item in review.get("reviews", [])}
        inherited = set(review.get("scope", {}).get("inherited_pilot_attacks", []))
        is_inherited = row["attack_id"] in inherited
        source = pilot.get((row["attack_id"], row["extractor"])) if is_inherited else review_items.get(row["attack_id"], {}).get("extractors", {}).get(row["extractor"])
        add(checks, f"{identity}_fields_complete", PAIR_FIELDS <= set(row) and all(row[name] != "" for name in PAIR_FIELDS))
        add(checks, f"{identity}_taxonomy_family", row["attack_id"] in taxonomy and taxonomy[row["attack_id"]]["family_id"] == family)
        add(checks, f"{identity}_domains", row["extractor"] in EXTRACTORS and row["decision"] in states and row["transport_support"] in transports)
        add(checks, f"{identity}_development_scope", row["development_runs_checked"] == 3)
        expected_aggregation = row["decision"] in {"eligible_after_aggregation", "partial_protocol_after_reextraction_and_aggregation"}
        expected_reextraction = row["decision"] == "partial_protocol_after_reextraction_and_aggregation"
        full_required = row["decision"] in {"eligible_direct", "eligible_after_aggregation"}
        partial_required = row["decision"].startswith("partial_protocol_")
        add(checks, f"{identity}_decision_consistency", row["aggregation_required"] is expected_aggregation and row["reextraction_required"] is expected_reextraction and (not full_required or row["transport_support"] == "full") and (not partial_required or row["transport_support"] == "partial"))
        if row["extractor"] == "ntlflowlyzer":
            expected_transport = {"eligible": "full", "partial": "partial", "ineligible": "none"}[inventory[row["attack_id"]]["ntl_transport_eligibility"]]
            add(checks, f"{identity}_ntl_transport", row["transport_support"] == expected_transport)
        add(checks, f"{identity}_source_decision", source is not None and all(row[name] == normalized_source_value(name, source[name]) for name in SOURCE_FIELDS))
        expected_provenance = "inherited_compatible_pilot_v1" if is_inherited else "reviewed_in_catalog_v2_family_pass"
        add(checks, f"{identity}_provenance_class", row["decision_provenance"] == expected_provenance)
        source_path = resolve(row["source_record"])
        family_source = family_index.get(family, {})
        add(checks, f"{identity}_source_hash", source_path.is_file() and sha256_file(source_path) == row["source_record_sha256"])
        add(checks, f"{identity}_family_chain", row["family_review"] == family_source.get("review", {}).get("path") and row["family_review_sha256"] == family_source.get("review", {}).get("sha256") and row["family_audit"] == family_source.get("audit", {}).get("path") and row["family_audit_sha256"] == family_source.get("audit", {}).get("sha256"))
        evidence = row["evidence_files"]
        common = {row["source_record"], row["family_review"], row["family_audit"], inputs["inventory"]["path"]}
        evidence_ok = isinstance(evidence, list) and common <= set(evidence)
        if is_inherited:
            concrete = {item["path"] for item in source.get("development_sources", [])} if source else set()
        else:
            concrete = inventory_paths(inventory[row["attack_id"]], row["extractor"])
        add(checks, f"{identity}_evidence_chain", evidence_ok and concrete <= set(evidence))
        forbidden = any(re.search(r"(?:^|/)run0[45](?:/|$)", path) for path in evidence if isinstance(path, str))
        add(checks, f"{identity}_protected_paths_absent", not forbidden)
        decision_counts[row["decision"]] += 1
        provenance_counts[row["decision_provenance"]] += 1

    add(checks, "pilot_compatibility_21_pairs", compatibility.get("status") == "approved" and provenance_counts["inherited_compatible_pilot_v1"] == len(pilot) == 21)
    add(checks, "new_review_159_pairs", provenance_counts["reviewed_in_catalog_v2_family_pass"] == 159)
    summary = manifest["summary"]
    add(checks, "manifest_summary_counts", summary.get("attacks") == 60 and summary.get("pairs") == 180 and summary.get("pairs_per_extractor") == {name: 60 for name in EXTRACTORS} and summary.get("decision_counts") == dict(sorted(decision_counts.items())) and summary.get("inherited_pilot_pairs") == 21 and summary.get("newly_reviewed_pairs") == 159)
    expected_order = [(item["attack_id"], extractor) for item in taxonomy_rows for extractor in EXTRACTORS]
    add(checks, "canonical_row_order", identities == expected_order)

    failures = [item["check"] for item in checks if not item["ok"]]
    return {
        "schema_version": 1,
        "audit_id": "qp4_restrictive_label_eligibility_catalog_v2_global_audit",
        "audited_at_utc": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "status": "approved" if not failures else "rejected",
        "manifest": portable(manifest_path),
        "manifest_sha256": sha256_file(manifest_path),
        "mechanism": portable(Path(__file__)),
        "mechanism_sha256": sha256_file(Path(__file__)),
        "checks": checks,
        "summary": {"attacks": len(attack_counts), "pairs": len(rows), "families": len(family_sources), "decision_counts": dict(sorted(decision_counts.items())), "provenance_counts": dict(sorted(provenance_counts.items())), "checks_total": len(checks), "checks_passed": len(checks) - len(failures), "checks_failed": len(failures), "failures": failures},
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
        result = audit(args.manifest.resolve())
        summary = result["summary"]
        print(f"[global-audit] status={result['status']} pairs={summary['pairs']} checks={summary['checks_passed']}/{summary['checks_total']} decisions={summary['decision_counts']}")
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
