#!/usr/bin/env python3
"""Validate the frozen analytical protocol without modifying any artifact."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parent
DEFAULT_CONFIG = SCRIPT_DIR / "configuracao_analitica_v1.json"

EXPECTED_COLUMNS = [
    "attack_id",
    "name",
    "family_id",
    "family_order",
    "catalog_category",
    "catalog_subcategory",
    "campaign_service",
    "declared_protocols",
    "target_services",
    "mitre_tactics",
    "mitre_techniques",
    "attack_yaml",
]

EXPECTED_FAMILIES = {
    "1) Reconnaissance and Discovery": ("reconnaissance_discovery", 1, 9),
    "2) Network Interception and Exploitation": (
        "network_interception_exploitation",
        2,
        8,
    ),
    "3) Web Application Attacks": ("web_application_attacks", 3, 10),
    "4) Brute Force Against Remote Access Applications": (
        "remote_access_brute_force",
        4,
        2,
    ),
    "5) Exfiltration and Tunneling": ("exfiltration_tunneling", 5, 2),
    "6) Denial of Service and Impact": ("denial_of_service_impact", 6, 8),
    "7) IoT": ("iot_protocol_attacks", 7, 21),
}


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument(
        "--attackzoo-root",
        type=Path,
        help="Optional AttackZoo checkout used for provenance checks.",
    )
    parser.add_argument(
        "--strict-provenance",
        action="store_true",
        help="Require the frozen AttackZoo commits and all 1,200 campaign cases.",
    )
    return parser.parse_args(argv)


def read_object(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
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


def resolve_overleaf_path(value: str) -> Path:
    return (OVERLEAF_ROOT / value).resolve()


def validate_splits(config: dict[str, Any], errors: list[str]) -> None:
    splits = config.get("splits")
    if not isinstance(splits, dict):
        errors.append("splits must be an object")
        return
    if list(splits) != ["run01", "run02", "run03", "run04", "run05"]:
        errors.append("splits must contain run01-run05 in canonical order")
        return
    expected_roles = {
        "run01": "development",
        "run02": "development",
        "run03": "development",
        "run04": "validation",
        "run05": "final_test",
    }
    for run_id, role in expected_roles.items():
        if splits[run_id].get("role") != role:
            errors.append(f"{run_id} role is not {role}")
    test = splits["run05"]
    if test.get("protected") is not True or test.get("one_shot_after_freeze") is not True:
        errors.append("run05 must be protected and one-shot")
    for operation in (
        "model_fit",
        "feature_selection",
        "threshold_selection",
        "rule_development",
    ):
        if test.get(operation) is not False:
            errors.append(f"run05 unexpectedly allows {operation}")


def validate_sources(config: dict[str, Any], errors: list[str]) -> dict[str, Any]:
    extractor = config.get("extractors", {}).get("ntlflowlyzer", {})
    checked: dict[str, Any] = {}
    for path_key, hash_key in (
        ("eligibility_matrix", "eligibility_matrix_sha256"),
        ("protocol_rules", "protocol_rules_sha256"),
    ):
        value = extractor.get(path_key)
        expected_hash = extractor.get(hash_key)
        if not isinstance(value, str) or not isinstance(expected_hash, str):
            errors.append(f"missing NTLFlowLyzer source reference: {path_key}")
            continue
        path = resolve_overleaf_path(value)
        if not path.is_file():
            errors.append(f"missing source file: {value}")
            continue
        actual_hash = sha256_file(path)
        if actual_hash != expected_hash:
            errors.append(f"hash mismatch: {value}")
        checked[path_key] = {"path": path, "value": read_object(path)}

    restrictive = config.get("labels", {}).get("restrictive_artifacts", {})
    for path_key, hash_key in (
        ("eligibility_matrix", "eligibility_matrix_sha256"),
        ("aggregation_plan", "aggregation_plan_sha256"),
        ("aggregation_thresholds", "aggregation_thresholds_sha256"),
    ):
        value = restrictive.get(path_key)
        expected_hash = restrictive.get(hash_key)
        if not isinstance(value, str) or not isinstance(expected_hash, str):
            errors.append(f"missing restrictive-label artifact reference: {path_key}")
            continue
        path = resolve_overleaf_path(value)
        if not path.is_file():
            errors.append(f"missing restrictive-label artifact: {value}")
        elif sha256_file(path) != expected_hash:
            errors.append(f"hash mismatch: {value}")
    return checked


def validate_taxonomy(
    config: dict[str, Any],
    sources: dict[str, Any],
    errors: list[str],
) -> list[dict[str, str]]:
    taxonomy_value = config.get("taxonomy", {}).get("path")
    if not isinstance(taxonomy_value, str):
        errors.append("taxonomy.path is missing")
        return []
    taxonomy_path = resolve_overleaf_path(taxonomy_value)
    if not taxonomy_path.is_file():
        errors.append(f"missing taxonomy: {taxonomy_value}")
        return []
    with taxonomy_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != EXPECTED_COLUMNS:
            errors.append("taxonomy columns differ from the frozen schema")
        rows = list(reader)

    if len(rows) != 60:
        errors.append(f"taxonomy has {len(rows)} rows instead of 60")
    ids = [row.get("attack_id", "") for row in rows]
    duplicates = sorted(key for key, count in Counter(ids).items() if count > 1)
    if duplicates:
        errors.append(f"duplicate attack IDs: {duplicates}")
    if ids != sorted(ids):
        errors.append("taxonomy attack IDs are not sorted")

    category_counts = Counter(row.get("catalog_category", "") for row in rows)
    for category, (family_id, family_order, expected_count) in EXPECTED_FAMILIES.items():
        if category_counts[category] != expected_count:
            errors.append(
                f"category {category!r} has {category_counts[category]} rows, "
                f"expected {expected_count}"
            )
        for row in (item for item in rows if item.get("catalog_category") == category):
            if row.get("family_id") != family_id:
                errors.append(f"wrong family_id for {row.get('attack_id')}")
            if row.get("family_order") != str(family_order):
                errors.append(f"wrong family_order for {row.get('attack_id')}")

    matrix_info = sources.get("eligibility_matrix")
    if matrix_info:
        results = matrix_info["value"].get("results", [])
        matrix = {item["attack_id"]: item for item in results if isinstance(item, dict)}
        if set(ids) != set(matrix):
            errors.append("taxonomy attack IDs differ from the eligibility matrix")
        for row in rows:
            attack_id = row.get("attack_id", "")
            item = matrix.get(attack_id)
            if not item:
                continue
            expected = {
                "name": str(item.get("name", "")),
                "catalog_category": str(item.get("category", "")),
                "catalog_subcategory": str(item.get("subcategory", "")),
                "declared_protocols": ";".join(item.get("declared_attack_protocols", [])),
                "target_services": ";".join(item.get("target_services", [])),
                "attack_yaml": str(item.get("attack_yaml", "")),
            }
            for field, value in expected.items():
                if row.get(field) != value:
                    errors.append(f"{attack_id}: {field} differs from eligibility matrix")
    return rows


def validate_parameters(config: dict[str, Any], errors: list[str]) -> None:
    if config.get("schema_version") != "1.1":
        errors.append("protocol schema version is not 1.1")
    if config.get("protocol_id") != "dissertacao-qp4-qp5-v1.1":
        errors.append("unexpected protocol identifier")

    corpus = config.get("corpus", {})
    if corpus.get("attacks") != 60 or corpus.get("cases") != 1200:
        errors.append("canonical corpus denominator is not 60 attacks / 1,200 cases")
    if corpus.get("campaign_id") != "all_5runs_4levels":
        errors.append("unexpected canonical campaign")
    if corpus.get("excluded_campaigns", {}).get("rule") != (
        "exclude_every_campaign_started_before_2026-07-13"
    ):
        errors.append("preliminary-campaign exclusion rule changed")

    benign = config.get("benign_campaign", {})
    if benign.get("attackzoo_commit") != corpus.get("operational_checkout_commit"):
        errors.append("benign campaign and operational AttackZoo checkout commits differ")
    planned = len(benign.get("services", [])) * len(benign.get("profiles", {})) * int(
        benign.get("repetitions", 0)
    )
    if planned != 135 or benign.get("planned_cases") != planned:
        errors.append("benign campaign does not total 135 cases")
    environment_path = benign.get("operational_environment_path")
    if not isinstance(environment_path, str):
        errors.append("benign operational environment path is missing")
    else:
        try:
            benign_environment = read_object(resolve_overleaf_path(environment_path))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f"cannot read benign operational environment: {exc}")
        else:
            if benign_environment.get("campaign_id") != "benign_campaign_v1":
                errors.append("unexpected benign operational campaign ID")
            if benign_environment.get("planned_cases") != planned:
                errors.append("benign protocol and operational denominator differ")
            if list(benign_environment.get("services", {})) != benign.get("services"):
                errors.append("benign protocol and operational services differ")
            if set(benign_environment.get("profiles", {})) != set(benign.get("profiles", {})):
                errors.append("benign protocol and operational profiles differ")
    for field in ("controller_path", "auditor_path"):
        value = benign.get(field)
        if not isinstance(value, str) or not resolve_overleaf_path(value).is_file():
            errors.append(f"benign {field} is missing")

    preprocessing = config.get("preprocessing", {})
    if preprocessing.get("fit_scope") != "development_only":
        errors.append("preprocessing is not restricted to development")
    if preprocessing.get("training_sampling") != "deterministic_without_replacement":
        errors.append("training sampling is not deterministic")

    qp5 = config.get("qp5", {})
    if qp5.get("baseline_environment_id") != "ids_clean_upstream_environment_v1":
        errors.append("QP5 clean baseline environment is not frozen")
    if qp5.get("only_clean_environment_is_admissible") is not True:
        errors.append("QP5 does not exclusively require the clean environment")
    if qp5.get("iot_edu_ids_artifacts_excluded") is not True:
        errors.append("IoTEdu IDS artifacts are not explicitly excluded")
    if qp5.get("hybrid_profile_rejected") is not True:
        errors.append("hybrid IDS profile is not explicitly rejected")
    if qp5.get("adjusted_rules_may_reuse_iot_edu_artifacts") is not False:
        errors.append("adjusted rules could reuse IoTEdu artifacts")
    if qp5.get("adjusted_selection_uses_run05") is not False:
        errors.append("QP5 adjusted selection can access run05")
    if qp5.get("zeek_protocol_logs_count_as_detection") is not False:
        errors.append("Zeek protocol logs are incorrectly counted as detection")

    environment_path = qp5.get("baseline_environment_path")
    if not isinstance(environment_path, str):
        errors.append("QP5 baseline environment path is missing")
    else:
        try:
            environment = read_object(resolve_overleaf_path(environment_path))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f"cannot read QP5 baseline environment: {exc}")
        else:
            if environment.get("inventory_id") != qp5.get("baseline_environment_id"):
                errors.append("QP5 environment inventory ID differs from protocol")
            frozen_engines = environment.get("engines", {})
            for engine, expected in qp5.get("engines", {}).items():
                observed = frozen_engines.get(engine, {})
                if observed.get("version") != expected.get("version"):
                    errors.append(f"QP5 {engine} version differs from environment inventory")
                if observed.get("image_id") != expected.get("image_id"):
                    errors.append(f"QP5 {engine} image ID differs from environment inventory")


def validate_attackzoo(
    config: dict[str, Any],
    rows: list[dict[str, str]],
    attackzoo_root: Path,
    strict: bool,
    errors: list[str],
    warnings: list[str],
) -> None:
    root = attackzoo_root.resolve()
    if not root.is_dir():
        errors.append(f"AttackZoo root does not exist: {root}")
        return
    try:
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as exc:
        errors.append(f"cannot determine AttackZoo commit: {exc}")
        return
    corpus_commit = config.get("corpus", {}).get("attackzoo_commit")
    expected_head = config.get("corpus", {}).get("operational_checkout_commit", corpus_commit)
    if head != expected_head:
        message = f"AttackZoo HEAD is {head}, frozen operational checkout is {expected_head}"
        (errors if strict else warnings).append(message)
    try:
        ancestry = subprocess.run(
            ["git", "merge-base", "--is-ancestor", str(corpus_commit), head],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        errors.append(f"cannot validate AttackZoo corpus ancestry: {exc}")
    else:
        if ancestry.returncode != 0:
            errors.append(
                f"frozen corpus commit {corpus_commit} is not an ancestor of operational checkout {head}"
            )

    campaign_rel = config.get("corpus", {}).get("campaign_relative_path")
    campaign = root / str(campaign_rel)
    if not campaign.is_dir():
        errors.append(f"canonical campaign does not exist: {campaign}")
        return
    observed = {
        "pcaps": len(list(campaign.rglob("*.pcap"))),
        "meta_files": len(list(campaign.rglob("meta.json"))),
        "feature_files": len(list(campaign.glob("*/features/*.csv"))),
        "dataset_files": len(list(campaign.glob("*/datasets/*.csv"))),
    }
    for field, count in observed.items():
        expected = config.get("corpus", {}).get(field)
        if count != expected:
            errors.append(f"campaign {field}: observed {count}, expected {expected}")

    for row in rows:
        yaml_path = root / row["attack_yaml"]
        if not yaml_path.is_file():
            errors.append(f"missing attack declaration: {row['attack_yaml']}")
        meta_dir = (
            campaign
            / row["attack_id"]
            / row["attack_id"]
            / "L0"
            / "run01"
        )
        meta_path = meta_dir / "meta.json"
        if not meta_path.is_file():
            errors.append(f"missing reference metadata: {meta_path}")
            continue
        meta = read_object(meta_path)
        if meta.get("attack_id") != row["attack_id"]:
            errors.append(f"metadata attack_id mismatch: {row['attack_id']}")
        if meta.get("service") != row["campaign_service"]:
            errors.append(f"campaign_service mismatch: {row['attack_id']}")


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    errors: list[str] = []
    warnings: list[str] = []
    try:
        config = read_object(args.config.resolve())
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.strict_provenance and args.attackzoo_root is None:
        errors.append("--strict-provenance requires --attackzoo-root")

    validate_splits(config, errors)
    sources = validate_sources(config, errors)
    rows = validate_taxonomy(config, sources, errors)
    validate_parameters(config, errors)
    if args.attackzoo_root is not None:
        validate_attackzoo(
            config,
            rows,
            args.attackzoo_root,
            args.strict_provenance,
            errors,
            warnings,
        )

    for warning in warnings:
        print(f"WARNING: {warning}", file=sys.stderr)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"Protocol validation failed with {len(errors)} error(s).", file=sys.stderr)
        return 1

    print(
        "Protocol OK: "
        f"{len(rows)} attacks, {len(EXPECTED_FAMILIES)} families, "
        "run01-run03 development, run04 validation, run05 protected test."
    )
    if args.attackzoo_root is not None:
        print("AttackZoo provenance and canonical campaign counts OK.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
