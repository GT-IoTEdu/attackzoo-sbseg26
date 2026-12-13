#!/usr/bin/env python3
"""Audit the frozen restrictive-label materialization pilot."""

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
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_OUTPUT = SCRIPT_DIR / "execucoes" / "piloto_restritivo_run01_v1"
DEFAULT_RESULT = SCRIPT_DIR / "resultado_auditoria_materializacao_restritiva_v1.json"
MATERIALIZER = SCRIPT_DIR / "materializar_rotulagem_restritiva.py"
DEFAULT_PLAN = SCRIPT_DIR / "plano_materializacao_restritiva_v1.json"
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
    "eligibility_decision",
}
FORBIDDEN_COLUMNS = {
    "frame.number",
    "frame.time_epoch",
    "eth.src",
    "eth.dst",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "_ws.col.protocol",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "pkt_index",
    "time_epoch",
    "eth_src",
    "eth_dst",
    "ip_src",
    "ip_dst",
    "ip_proto",
    "l4",
    "src_port",
    "dst_port",
    "flow_id",
    "timestamp",
    "src_ip",
    "dst_ip",
    "protocol",
    "label",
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
    "label_scheme": {"restrictive"},
    "run_id": {"run01"},
    "extractor": {"tshark", "scapy", "ntlflowlyzer"},
}


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--result", type=Path, default=DEFAULT_RESULT)
    parser.add_argument("--allow-partial", action="store_true")
    parser.add_argument("--batch-rows", type=int, default=100000)
    return parser.parse_args(argv)


def load_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(8 * 1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, path)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def audit_unavailable(report: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    identity = str(report.get("identity", "unknown"))
    errors: list[str] = []
    if report.get("status") != "structurally_unavailable":
        errors.append(f"{identity}: unavailable report has wrong status")
    if report.get("source") is not None or report.get("output") is not None:
        errors.append(f"{identity}: unavailable pair unexpectedly has data artifacts")
    if report.get("eligibility_decision") != "structurally_unavailable_current_schema":
        errors.append(f"{identity}: unexpected unavailability decision")
    if not report.get("missing_evidence"):
        errors.append(f"{identity}: missing-evidence explanation is empty")
    return {
        "identity": identity,
        "status": "valid" if not errors else "invalid",
        "kind": "structurally_unavailable",
    }, errors


def audit_parquet(
    report: dict[str, Any], batch_rows: int
) -> tuple[dict[str, Any], list[str]]:
    identity = str(report.get("identity", "unknown"))
    errors: list[str] = []
    if report.get("status") != "completed":
        return {"identity": identity, "status": "invalid"}, [f"{identity}: report is not completed"]
    source = Path(str(report["source"]["path"]))
    if not source.is_file() or sha256_file(source) != report["source"]["sha256"]:
        errors.append(f"{identity}: source hash mismatch")
    timing = Path(str(report["source"]["timing_source"]))
    if not timing.is_file() or sha256_file(timing) != report["source"]["timing_source_sha256"]:
        errors.append(f"{identity}: timing-source hash mismatch")
    output = Path(str(report["output"]["path"]))
    if not output.is_file():
        return {"identity": identity, "status": "missing_output"}, errors + [f"{identity}: output missing"]
    if output.stat().st_size != report["output"]["bytes"] or sha256_file(output) != report["output"]["sha256"]:
        errors.append(f"{identity}: output size/hash mismatch")
    parquet = pq.ParquetFile(output)
    columns = set(parquet.schema_arrow.names)
    missing = REQUIRED_COLUMNS - columns
    forbidden = FORBIDDEN_COLUMNS & columns
    if missing:
        errors.append(f"{identity}: required columns missing: {sorted(missing)}")
    if forbidden:
        errors.append(f"{identity}: forbidden restrictive predictors present: {sorted(forbidden)}")
    if parquet.metadata.num_rows != report["output"]["rows"]:
        errors.append(f"{identity}: Parquet/report row mismatch")

    observed = {column: Counter() for column in DOMAINS}
    included = 0
    if not missing:
        requested = list(DOMAINS) + ["analysis_included"]
        for batch in parquet.iter_batches(batch_size=batch_rows, columns=requested):
            values = batch.to_pydict()
            for column, counter in observed.items():
                counter.update(str(value) for value in values[column])
            included += sum(value is True for value in values["analysis_included"])
    for column, allowed in DOMAINS.items():
        unexpected = set(observed[column]) - allowed
        if unexpected:
            errors.append(f"{identity}: invalid {column} domain: {sorted(unexpected)}")
    condition = report.get("condition")
    if condition == "attack_present":
        if observed["row_label"]["attack"] == 0 or observed["row_label"]["benign"]:
            errors.append(f"{identity}: attack task does not have a restrictive-only attack label set")
        if report.get("eligibility_decision") != "eligible_direct":
            aggregation = report.get("aggregation") or {}
            if not aggregation.get("positive_window_indexes"):
                errors.append(f"{identity}: aggregated rule has no positive window")
    elif condition == "benign_control":
        if observed["row_label"]["benign"] == 0 or observed["row_label"]["attack"]:
            errors.append(f"{identity}: benign control label set is invalid")
    else:
        errors.append(f"{identity}: invalid condition")
    if included == 0:
        errors.append(f"{identity}: no rows are analysis-included")
    if report.get("eligibility_decision") == "partial_protocol_after_reextraction_and_aggregation":
        if report.get("partial_protocol_interpretation") != "tcp_subset_only":
            errors.append(f"{identity}: partial NTL interpretation is missing")
    return {
        "identity": identity,
        "status": "valid" if not errors else "invalid",
        "kind": "materialized",
        "rows": parquet.metadata.num_rows,
        "bytes": output.stat().st_size,
        "included_rows": included,
        "label_counts": dict(sorted(observed["row_label"].items())),
        "provenance_counts": dict(sorted(observed["provenance"].items())),
    }, errors


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if args.batch_rows < 1:
        print("[ERROR] --batch-rows must be positive")
        return 2
    output_root = args.output_dir.resolve()
    try:
        manifest = load_json(output_root / "manifest.json")
        summary = load_json(output_root / "summary.json")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[ERROR] materialization manifest/summary unavailable: {exc}")
        return 2

    errors: list[str] = []
    scope = manifest.get("task_scope", {})
    expected_scope = {
        "planned_reports": 27,
        "materialized_tasks": 15,
        "unavailable_attack_pairs": 12,
        "attack_pairs": 21,
        "benign_controls": 6,
        "extractors": ["tshark", "scapy", "ntlflowlyzer"],
    }
    if scope != expected_scope:
        errors.append("manifest scope differs from the frozen 27-report plan")
    if manifest.get("test_protection") != {
        "only_development_run01": True,
        "validation_accessed": False,
        "protected_test_accessed": False,
    }:
        errors.append("manifest test protection differs from the frozen plan")
    if manifest.get("mechanism_sha256") != sha256_file(MATERIALIZER):
        errors.append("materializer hash mismatch")
    try:
        plan = load_json(DEFAULT_PLAN)
        normative = plan["normative_inputs"]
        matrix_path = (OVERLEAF_ROOT / normative["eligibility_matrix"]).resolve()
        thresholds_path = (OVERLEAF_ROOT / normative["aggregation_thresholds"]).resolve()
        protocol_path = (OVERLEAF_ROOT / normative["protocol"]).resolve()
        if manifest.get("plan_id") != plan.get("plan_id"):
            errors.append("materialization plan identifier mismatch")
        if manifest.get("plan_sha256") != sha256_file(DEFAULT_PLAN):
            errors.append("materialization plan hash mismatch")
        if manifest.get("matrix_sha256") != sha256_file(matrix_path):
            errors.append("restrictive matrix hash mismatch")
        if manifest.get("thresholds_sha256") != sha256_file(thresholds_path):
            errors.append("aggregation-threshold hash mismatch")
        if manifest.get("protocol_sha256") != sha256_file(protocol_path):
            errors.append("analytical-protocol hash mismatch")
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        errors.append(f"normative artifact verification failed: {exc}")
    if summary.get("status") != "completed" and not args.allow_partial:
        errors.append(f"summary status is {summary.get('status')}, not completed")
    if summary.get("planned_reports") != 27:
        errors.append("summary does not preserve the 27-report denominator")

    task_entries = summary.get("tasks", [])
    identities = [str(item.get("identity")) for item in task_entries]
    if len(identities) != 27 or len(set(identities)) != 27:
        errors.append("summary identities are not 27 unique planned reports")
    reports: list[dict[str, Any]] = []
    materialized_count = 0
    unavailable_count = 0
    statuses = {str(item.get("identity")): str(item.get("status")) for item in task_entries}
    auditable_identities = [
        identity
        for identity in identities
        if not args.allow_partial or statuses.get(identity) != "deferred"
    ]
    for identity in auditable_identities:
        path = output_root / "reports" / f"{identity}.json"
        if not path.is_file():
            errors.append(f"{identity}: report missing")
            continue
        report = load_json(path)
        if report.get("status") == "structurally_unavailable":
            record, report_errors = audit_unavailable(report)
            unavailable_count += 1
        elif report.get("status") == "completed":
            record, report_errors = audit_parquet(report, args.batch_rows)
            materialized_count += 1
        else:
            record = {"identity": identity, "status": "invalid", "kind": "unknown"}
            report_errors = [f"{identity}: unexpected report status {report.get('status')}"]
        reports.append(record)
        errors.extend(report_errors)
    if not args.allow_partial and materialized_count != 15:
        errors.append(f"audited {materialized_count} materialized tasks instead of 15")
    if unavailable_count != 12:
        errors.append(f"audited {unavailable_count} unavailable pairs instead of 12")

    result = {
        "schema_version": 1,
        "audit_id": "qp4_restrictive_label_materialization_audit_v1",
        "audited_at_utc": utc_now(),
        "status": "approved" if not errors else "rejected",
        "pipeline_id": manifest.get("pipeline_id"),
        "materialization_status": summary.get("status"),
        "expected_reports": 27,
        "audited_reports": len(reports),
        "materialized_tasks": materialized_count,
        "unavailable_attack_pairs": unavailable_count,
        "rows": sum(item.get("rows", 0) for item in reports),
        "bytes": sum(item.get("bytes", 0) for item in reports),
        "included_rows": sum(item.get("included_rows", 0) for item in reports),
        "manifest_sha256": sha256_file(output_root / "manifest.json"),
        "summary_sha256": sha256_file(output_root / "summary.json"),
        "reports": reports,
        "errors": errors,
    }
    atomic_json(args.result.resolve(), result)
    print(
        f"Restrictive audit {result['status']}: {len(reports)}/27 reports, "
        f"{result['rows']} rows, {result['included_rows']} included, {len(errors)} errors."
    )
    for error in errors:
        print(f"[ERROR] {error}")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
