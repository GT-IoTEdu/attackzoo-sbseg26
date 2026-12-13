#!/usr/bin/env python3
"""Summarize end-to-end replay throughput from a completed clean IDS pilot."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_EXECUTION = SCRIPT_DIR / "execucoes" / "comparacao_limpa_l1_run01"
DEFAULT_OUTPUT = SCRIPT_DIR / "resultado_vazao_replay_ids_v1.json"
ENGINES = ("snort", "suricata", "zeek")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execution-dir", type=Path, default=DEFAULT_EXECUTION)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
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


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    execution = args.execution_dir.resolve()
    summary = load_json(execution / "summary.json")
    errors: list[str] = []
    if summary.get("status") != "completed":
        errors.append("pilot summary is not completed")
    tasks = summary.get("tasks", [])
    if len(tasks) != 36:
        errors.append(f"pilot contains {len(tasks)} tasks, expected 36")

    records: dict[str, list[dict[str, Any]]] = defaultdict(list)
    identities: set[tuple[str, str]] = set()
    for task in tasks:
        identity = (str(task.get("engine")), str(task.get("attack_id")))
        if identity in identities:
            errors.append(f"duplicate task: {'/'.join(identity)}")
        identities.add(identity)
        report_path = execution / str(task.get("report", ""))
        try:
            report = load_json(report_path)
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"cannot read {'/'.join(identity)}: {exc}")
            continue
        if report.get("status") not in ("completed", "completed_with_warnings"):
            errors.append(f"incomplete task: {'/'.join(identity)}")
        source = Path(str(report.get("source", {}).get("path", "")))
        if not source.is_file():
            errors.append(f"missing source: {'/'.join(identity)}")
        elif sha256_file(source) != report.get("source", {}).get("sha256"):
            errors.append(f"source hash differs: {'/'.join(identity)}")
        elapsed = float(report.get("elapsed_seconds", 0))
        if elapsed <= 0:
            errors.append(f"invalid elapsed time: {'/'.join(identity)}")
            continue
        records[identity[0]].append(report)

    engine_results: dict[str, Any] = {}
    for engine in ENGINES:
        reports = records[engine]
        if len(reports) != 12:
            errors.append(f"{engine} contains {len(reports)} tasks, expected 12")
        if not reports:
            continue
        total_seconds = sum(float(report["elapsed_seconds"]) for report in reports)
        total_packets = sum(int(report["source"]["packet_count"]) for report in reports)
        total_bytes = sum(int(report["source"]["size_bytes"]) for report in reports)
        case_pps = [
            int(report["source"]["packet_count"]) / float(report["elapsed_seconds"])
            for report in reports
        ]
        memory_peaks = [
            int(value)
            for report in reports
            if (value := report.get("resource_telemetry", {}).get("peak_memory_bytes_observed"))
            is not None
        ]
        cpu_peaks = [
            float(value)
            for report in reports
            if (value := report.get("resource_telemetry", {}).get("peak_cpu_percent_observed"))
            is not None
        ]
        engine_results[engine] = {
            "cases": len(reports),
            "total_elapsed_seconds": round(total_seconds, 3),
            "total_packets": total_packets,
            "total_pcap_bytes": total_bytes,
            "aggregate_packets_per_second": round(total_packets / total_seconds, 3),
            "aggregate_mebibytes_per_second": round(total_bytes / total_seconds / (1024**2), 6),
            "case_packets_per_second": {
                "minimum": round(min(case_pps), 3),
                "median": round(statistics.median(case_pps), 3),
                "maximum": round(max(case_pps), 3),
            },
            "resource_sampling": {
                "cases_with_samples": len(memory_peaks),
                "peak_memory_bytes_observed": max(memory_peaks) if memory_peaks else None,
                "peak_cpu_percent_observed": max(cpu_peaks) if cpu_peaks else None,
            },
        }

    result = {
        "schema_version": 1,
        "measurement": "end_to_end_offline_replay_including_container_startup_and_output_validation",
        "execution_dir": str(execution),
        "measured_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "engines": engine_results,
        "interpretation_limits": [
            "The 12-PCAP pilot is a planning benchmark, not a hardware-neutral performance comparison.",
            "Aggregate throughput is dominated by the largest captures; case medians reflect fixed startup overhead.",
            "Resource sampling at approximately one-second intervals can miss short-lived peaks.",
        ],
        "errors": errors,
        "status": "failed" if errors else "completed",
    }
    atomic_json(args.output.resolve(), result)
    print(f"Replay throughput {result['status']}: {len(tasks)} tasks, {len(errors)} errors.")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
