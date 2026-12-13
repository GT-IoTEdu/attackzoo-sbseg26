#!/usr/bin/env python3
"""Audit the frozen QP4 preparation pilot without loading full Parquet files."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any, Sequence

import pyarrow.parquet as pq


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUTPUT = SCRIPT_DIR / "execucoes" / "piloto_run01_v1"
DEFAULT_RESULT = SCRIPT_DIR / "resultado_auditoria_piloto_v1.json"
FORBIDDEN_COLUMNS = {
    "frame.number",
    "frame.time_epoch",
    "eth.src",
    "eth.dst",
    "ip.src",
    "ip.dst",
    "pkt_index",
    "time_epoch",
    "eth_src",
    "eth_dst",
    "ip_src",
    "ip_dst",
}
REQUIRED_COLUMNS = {
    "source_row_number",
    "time_relative_seconds",
    "phase",
    "condition",
    "provenance",
    "row_label",
    "label_scheme",
    "analysis_included",
    "attack_id",
    "family_id",
    "level",
    "run_id",
    "campaign_id",
    "service_id",
    "extractor",
}
DOMAINS = {
    "phase": {"warmup", "attack", "cooldown"},
    "condition": {"benign_control", "attack_present"},
    "provenance": {
        "attacker_generated",
        "target_response",
        "benign_probe_or_client",
        "indeterminate",
    },
    "row_label": {"attack", "benign", "indeterminate"},
    "label_scheme": {"permissive"},
    "run_id": {"run01"},
    "extractor": {"tshark", "scapy"},
}


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--result", type=Path, default=DEFAULT_RESULT)
    parser.add_argument("--allow-partial", action="store_true")
    parser.add_argument("--batch-rows", type=int, default=100000)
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


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def audit_report(report_path: Path, batch_rows: int) -> tuple[dict[str, Any], list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    report = load_json(report_path)
    identity = report.get("identity", str(report_path))
    if report.get("status") != "completed":
        return (
            {"identity": identity, "status": report.get("status")},
            [f"{identity}: report is not completed"],
            warnings,
        )
    if report.get("run_id") != "run01" or "run05" in json.dumps(report):
        errors.append(f"{identity}: protected split reference found")
    source = Path(report["source"]["path"])
    if not source.is_file() or sha256_file(source) != report["source"]["sha256"]:
        errors.append(f"{identity}: source hash mismatch")
    output = Path(report["output"]["path"])
    if not output.is_file():
        return (
            {"identity": identity, "status": "missing_output"},
            errors + [f"{identity}: missing Parquet output"],
            warnings,
        )
    if output.stat().st_size != report["output"]["bytes"] or sha256_file(output) != report["output"]["sha256"]:
        errors.append(f"{identity}: output size or hash mismatch")
    parquet = pq.ParquetFile(output)
    columns = set(parquet.schema_arrow.names)
    missing = REQUIRED_COLUMNS - columns
    forbidden = FORBIDDEN_COLUMNS & columns
    if missing:
        errors.append(f"{identity}: missing columns: {', '.join(sorted(missing))}")
    if forbidden:
        errors.append(f"{identity}: forbidden raw identifiers: {', '.join(sorted(forbidden))}")
    if parquet.metadata.num_rows != report["output"]["rows"]:
        errors.append(f"{identity}: Parquet/report row mismatch")

    observed = {column: Counter() for column in DOMAINS}
    if not missing:
        for batch in parquet.iter_batches(batch_size=batch_rows, columns=list(DOMAINS)):
            values = batch.to_pydict()
            for column, counter in observed.items():
                counter.update(str(value) for value in values[column])
    for column, allowed in DOMAINS.items():
        unexpected = set(observed[column]) - allowed
        if unexpected:
            errors.append(f"{identity}: invalid {column}: {', '.join(sorted(unexpected))}")
    included = 0
    if "analysis_included" in columns:
        for batch in parquet.iter_batches(batch_size=batch_rows, columns=["analysis_included"]):
            included += sum(value is True for value in batch.column(0).to_pylist())
    if "analysis_included" in columns and included == 0:
        warnings.append(
            f"{identity}: no analysis-included rows; extractor/protocol pair is structurally unavailable in this pilot"
        )
    return (
        {
            "identity": identity,
            "status": "valid" if not errors else "invalid",
            "rows": parquet.metadata.num_rows,
            "bytes": output.stat().st_size,
            "included_rows": included,
            "domains": {column: dict(sorted(counter.items())) for column, counter in observed.items()},
        },
        errors,
        warnings,
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if args.batch_rows < 1:
        print("[ERROR] --batch-rows must be at least 1")
        return 2
    output_root = args.output_dir.resolve()
    summary_path = output_root / "summary.json"
    manifest_path = output_root / "manifest.json"
    errors: list[str] = []
    warnings: list[str] = []
    if not summary_path.is_file() or not manifest_path.is_file():
        print(f"[ERROR] pilot manifest/summary not found under {output_root}")
        return 2
    summary = load_json(summary_path)
    manifest = load_json(manifest_path)
    if manifest.get("test_protection") != {"only_run": "run01", "run05_accessible": False}:
        errors.append("manifest does not enforce run01-only test protection")
    if summary.get("status") != "completed" and not args.allow_partial:
        errors.append(f"pilot summary is {summary.get('status')}, not completed")
    scope = manifest.get("task_scope", {})
    if not scope.get("full_frozen_selection") and not args.allow_partial:
        errors.append("manifest represents a filtered diagnostic, not the full frozen pilot")
    if summary.get("planned_tasks") != scope.get("planned_tasks"):
        errors.append("summary and manifest planned-task counts differ")

    reports: list[dict[str, Any]] = []
    completed_identities = [
        item["identity"]
        for item in summary.get("tasks", [])
        if item.get("status") in {"completed", "skipped_valid"}
    ]
    for identity in completed_identities:
        path = output_root / "reports" / f"{identity}.json"
        if not path.is_file():
            errors.append(f"{identity}: report missing")
            continue
        record, record_errors, record_warnings = audit_report(path, args.batch_rows)
        reports.append(record)
        errors.extend(record_errors)
        warnings.extend(record_warnings)
    if not completed_identities:
        errors.append("no completed task available for audit")

    result = {
        "schema_version": 1,
        "pipeline_id": manifest.get("pipeline_id"),
        "selection_id": manifest.get("selection_id"),
        "audited_at_utc": utc_now(),
        "pilot_status": summary.get("status"),
        "expected_tasks": summary.get("planned_tasks"),
        "audited_tasks": len(reports),
        "rows": sum(item.get("rows", 0) for item in reports),
        "bytes": sum(item.get("bytes", 0) for item in reports),
        "reports": reports,
        "errors": errors,
        "warnings": warnings,
        "status": "completed" if not errors else "failed",
    }
    atomic_json(args.result.resolve(), result)
    print(
        f"Audit {result['status']}: {len(reports)} tasks, {result['rows']} rows, "
        f"{len(errors)} errors, {len(warnings)} warnings."
    )
    for error in errors:
        print(f"[ERROR] {error}")
    for warning in warnings:
        print(f"[WARNING] {warning}")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
