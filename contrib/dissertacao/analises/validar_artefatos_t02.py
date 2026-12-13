#!/usr/bin/env python3
"""Validate the compact T02 manifest and attribute-dictionary artifacts."""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parent
MANIFEST_DIR = SCRIPT_DIR / "manifesto_canonico"
DICTIONARY_DIR = SCRIPT_DIR / "dicionarios_atributos"


def read_object(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"expected object: {path}")
    return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def check(condition: bool, message: str, errors: list[str]) -> None:
    if not condition:
        errors.append(message)


def main() -> int:
    errors: list[str] = []
    interpreted = read_object(MANIFEST_DIR / "summary_interpretado.json")
    raw_summary = read_object(MANIFEST_DIR / "summary.json")
    manifest_path = MANIFEST_DIR / "manifest.csv"

    source = interpreted.get("source_audit", {})
    check(
        sha256_file(manifest_path) == source.get("manifest_sha256"),
        "manifest.csv hash differs from summary_interpretado.json",
        errors,
    )
    check(
        sha256_file(MANIFEST_DIR / "summary.json") == source.get("summary_sha256"),
        "summary.json hash differs from summary_interpretado.json",
        errors,
    )
    check(raw_summary.get("execution_count") == 1200, "raw summary is not 1,200 cases", errors)
    check(raw_summary.get("attack_count") == 60, "raw summary is not 60 attacks", errors)
    check(not raw_summary.get("duplicate_execution_keys"), "duplicate case keys found", errors)
    check(not raw_summary.get("missing_execution_keys"), "missing case keys found", errors)
    check(
        raw_summary.get("issue_counts")
        == {"empty_ntlflowlyzer": 1200, "reported_failure_ntlflowlyzer": 1200},
        "unexpected raw audit issue counts",
        errors,
    )

    with manifest_path.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    keys = {(row["attack_id"], row["level"], row["run_id"]) for row in rows}
    check(len(rows) == 1200 and len(keys) == 1200, "manifest case matrix is incomplete", errors)
    expected_issues = {"empty_ntlflowlyzer", "reported_failure_ntlflowlyzer"}
    unexpected = sorted(
        {
            code
            for row in rows
            for code in row["issue_codes"].split(";")
            if code and code not in expected_issues
        }
    )
    check(not unexpected, f"unexpected manifest issues: {unexpected}", errors)

    for prefix in ("meta", "pcap", "tshark", "scapy", "dataset"):
        check(
            all(row[f"{prefix}_exists"] == "True" for row in rows),
            f"missing {prefix} artifact",
            errors,
        )
        check(
            all(int(row[f"{prefix}_bytes"] or 0) > 0 for row in rows),
            f"empty {prefix} artifact",
            errors,
        )

    dictionary = read_object(DICTIONARY_DIR / "esquemas_atributos.json")
    expected_dictionary = {
        "ntlflowlyzer": (75, 347),
        "tshark": (1200, 14),
        "scapy": (1200, 12),
    }
    for extractor, (files, attributes) in expected_dictionary.items():
        item = dictionary.get("extractors", {}).get(extractor, {})
        check(item.get("source_file_count") == files, f"{extractor} source count changed", errors)
        check(item.get("files_with_header") == files, f"{extractor} header count changed", errors)
        check(item.get("empty_file_count") == 0, f"{extractor} has empty usable files", errors)
        check(item.get("unreadable_file_count") == 0, f"{extractor} has unreadable files", errors)
        check(item.get("schema_variant_count") == 1, f"{extractor} schema count changed", errors)
        check(item.get("attribute_union_count") == attributes, f"{extractor} attribute count changed", errors)

    with (DICTIONARY_DIR / "dicionario_atributos.csv").open(
        "r", encoding="utf-8", newline=""
    ) as handle:
        attribute_rows = list(csv.DictReader(handle))
    check(len(attribute_rows) == 373, "attribute dictionary does not have 373 rows", errors)

    ntl = interpreted.get("ntlflowlyzer_repaired_qualification", {})
    ntl_summary_path = OVERLEAF_ROOT / str(ntl.get("summary_path", ""))
    if ntl_summary_path.is_file():
        check(
            sha256_file(ntl_summary_path) == ntl.get("summary_sha256"),
            "local repaired NTLFlowLyzer summary hash changed",
            errors,
        )

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"T02 validation failed with {len(errors)} error(s).", file=sys.stderr)
        return 1
    print(
        "T02 artifacts OK: 1,200 canonical cases, no unexpected corpus issues, "
        "373 inventoried attributes across three separate extractor tracks."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
