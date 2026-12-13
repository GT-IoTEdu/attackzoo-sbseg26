#!/usr/bin/env python3
"""Audit integrity, schemas and cardinalities of benign feature extraction."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE_ROOT = SCRIPT_DIR.parents[2]
DEFAULT_CAMPAIGN = WORKSPACE_ROOT / "attackzoo-sbseg26" / "experiments" / "benign_campaign_v1"
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign-dir", type=Path, default=DEFAULT_CAMPAIGN)
    parser.add_argument("--features-dir", type=Path)
    parser.add_argument("--output", type=Path)
    return parser.parse_args(argv)


def load_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(8 * 1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, path)


def is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    campaign = args.campaign_dir.resolve()
    features = (args.features_dir or campaign / "features_v1").resolve()
    campaign_summary = load_json(campaign / "summary.json")
    extraction_summary = load_json(features / "summary.json")
    manifest = load_json(features / "extraction_manifest.json")
    errors: list[str] = []

    if campaign_summary.get("status") != "completed":
        errors.append("campaign summary is not completed")
    if extraction_summary.get("status") != "completed":
        errors.append("extraction summary is not completed")
    if manifest.get("campaign_audit_sha256") != sha256_file(campaign / "audit.json"):
        errors.append("campaign audit differs from extraction manifest")

    expected = {
        (extractor, str(task["service"]), str(task["profile"]), str(task["run_id"]))
        for extractor in EXTRACTORS
        for task in campaign_summary["tasks"]
    }
    report_paths = sorted((features / "reports").rglob("*.json"))
    identities: Counter[tuple[str, str, str, str]] = Counter()
    statuses: Counter[str] = Counter()
    statuses_by_extractor: dict[str, Counter[str]] = defaultdict(Counter)
    rows: Counter[str] = Counter()
    byte_counts: Counter[str] = Counter()
    schemas: dict[str, Counter[tuple[int, str | None]]] = defaultdict(Counter)
    sources_by_extractor: dict[str, set[str]] = defaultdict(set)
    output_paths: set[Path] = set()
    expected_empty_by_service: Counter[str] = Counter()

    for report_path in report_paths:
        try:
            report = load_json(report_path)
            extractor = str(report["extractor"])
            identity = (
                extractor,
                str(report["service"]),
                str(report["profile"]),
                str(report["run_id"]),
            )
        except (OSError, KeyError, TypeError, json.JSONDecodeError) as exc:
            errors.append(f"cannot read report {report_path}: {exc}")
            continue
        identity_text = "/".join(identity)
        identities[identity] += 1
        status = str(report.get("status"))
        statuses[status] += 1
        statuses_by_extractor[extractor][status] += 1
        if extractor not in EXTRACTORS:
            errors.append(f"unknown extractor: {identity_text}")
        if status not in ("completed", "expected_empty"):
            errors.append(f"invalid status {status}: {identity_text}")
        if report.get("error") is not None:
            errors.append(f"reported error: {identity_text}: {report['error']}")

        source = Path(str(report.get("source", {}).get("path", ""))).resolve()
        source_sha256 = str(report.get("source", {}).get("sha256", ""))
        if not source.is_file():
            errors.append(f"missing source: {identity_text}")
        elif sha256_file(source) != source_sha256:
            errors.append(f"source hash differs: {identity_text}")
        sources_by_extractor[extractor].add(source_sha256)

        report_rows = 0
        report_bytes = 0
        parts = report.get("output", {}).get("parts", [])
        if not isinstance(parts, list) or not parts:
            errors.append(f"missing output parts: {identity_text}")
            continue
        for part in parts:
            output = Path(str(part.get("path", ""))).resolve()
            if not is_within(output, features):
                errors.append(f"output outside feature root: {identity_text}")
            if output in output_paths:
                errors.append(f"output reused by more than one task: {output}")
            output_paths.add(output)
            if not output.is_file():
                errors.append(f"missing output: {identity_text}")
                continue
            if output.stat().st_size != int(part.get("bytes", -1)):
                errors.append(f"output size differs: {identity_text}")
            if sha256_file(output) != part.get("sha256"):
                errors.append(f"output hash differs: {identity_text}")
            with output.open(encoding="utf-8", errors="replace", newline="") as handle:
                reader = csv.reader(handle)
                header = next(reader, [])
                part_rows = sum(1 for _ in reader)
            schema_sha256 = (
                hashlib.sha256(",".join(header).encode()).hexdigest() if header else None
            )
            if part_rows != int(part.get("rows", -1)):
                errors.append(f"CSV row count differs: {identity_text}")
            if len(header) != int(part.get("columns", -1)):
                errors.append(f"CSV column count differs: {identity_text}")
            if schema_sha256 != part.get("schema_sha256"):
                errors.append(f"CSV schema differs: {identity_text}")
            report_rows += part_rows
            report_bytes += output.stat().st_size
            schemas[extractor][(len(header), schema_sha256)] += 1

        if report_rows != int(report.get("output", {}).get("rows", -1)):
            errors.append(f"aggregate row count differs: {identity_text}")
        if report_bytes != int(report.get("output", {}).get("bytes", -1)):
            errors.append(f"aggregate byte count differs: {identity_text}")
        source_packets = int(report.get("source", {}).get("packet_count", -1))
        if extractor in ("tshark", "scapy") and report_rows != source_packets:
            errors.append(f"packet/row cardinality differs: {identity_text}")
        if extractor == "ntlflowlyzer":
            result = report.get("extractor_result", {})
            conversion = result.get("conversion", {}).get("packet_counts", {})
            converted_packets = int(conversion.get("packets", 0))
            tcp_packets = int(conversion.get("tcp", 0))
            stdout = result.get("stdout_summary", {})
            if result.get("returncode") != 0 or not result.get("ok"):
                errors.append(f"NTLFlowLyzer execution invalid: {identity_text}")
            if converted_packets != source_packets:
                errors.append(f"NTL conversion packet count differs: {identity_text}")
            if stdout.get("reported_input_packets") != source_packets:
                errors.append(f"NTL input packet count differs: {identity_text}")
            if stdout.get("reported_analyzed_packets") != source_packets:
                errors.append(f"NTL analyzed packet count differs: {identity_text}")
            if status == "expected_empty":
                expected_empty_by_service[identity[1]] += 1
                if tcp_packets != 0 or report_rows != 0:
                    errors.append(f"invalid expected-empty classification: {identity_text}")
            elif tcp_packets > 0 and report_rows == 0:
                errors.append(f"no NTL flow despite TCP packets: {identity_text}")
        elif status == "expected_empty":
            errors.append(f"expected_empty outside NTLFlowLyzer: {identity_text}")

        rows[extractor] += report_rows
        byte_counts[extractor] += report_bytes

    missing = sorted(expected - set(identities))
    unexpected = sorted(set(identities) - expected)
    duplicates = sorted(identity for identity, count in identities.items() if count > 1)
    for identity in missing:
        errors.append(f"missing report identity: {'/'.join(identity)}")
    for identity in unexpected:
        errors.append(f"unexpected report identity: {'/'.join(identity)}")
    for identity in duplicates:
        errors.append(f"duplicate report identity: {'/'.join(identity)}")

    nonempty_schema_counts = {
        extractor: sum(1 for (columns, _), count in counter.items() if columns > 0 and count > 0)
        for extractor, counter in schemas.items()
    }
    for extractor in EXTRACTORS:
        if nonempty_schema_counts.get(extractor) != 1:
            errors.append(f"non-empty schema is not uniform for {extractor}")
        if len(sources_by_extractor[extractor]) != len(campaign_summary["tasks"]):
            errors.append(f"source coverage differs for {extractor}")

    result = {
        "schema_version": 1,
        "campaign_id": "benign_campaign_v1",
        "audited_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "features_dir": str(features),
        "expected_tasks": len(expected),
        "observed_reports": len(report_paths),
        "unique_output_files": len(output_paths),
        "status_counts": dict(sorted(statuses.items())),
        "status_counts_by_extractor": {
            extractor: dict(sorted(statuses_by_extractor[extractor].items()))
            for extractor in EXTRACTORS
        },
        "rows_by_extractor": dict(sorted(rows.items())),
        "bytes_by_extractor": dict(sorted(byte_counts.items())),
        "schemas_by_extractor": {
            extractor: [
                {"columns": columns, "schema_sha256": sha256, "files": count}
                for (columns, sha256), count in sorted(
                    schemas[extractor].items(), key=lambda item: (item[0][0], str(item[0][1]))
                )
            ]
            for extractor in EXTRACTORS
        },
        "unique_sources_by_extractor": {
            extractor: len(sources_by_extractor[extractor]) for extractor in EXTRACTORS
        },
        "expected_empty_ntlflowlyzer_by_service": dict(sorted(expected_empty_by_service.items())),
        "errors": errors,
        "status": "failed" if errors else "completed",
    }
    output = args.output or SCRIPT_DIR / "resultado_auditoria_atributos_v1.json"
    atomic_json(output.resolve(), result)
    print(
        f"Feature audit {result['status']}: {len(report_paths)}/{len(expected)} reports, "
        f"{len(output_paths)} outputs, {len(errors)} errors."
    )
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
