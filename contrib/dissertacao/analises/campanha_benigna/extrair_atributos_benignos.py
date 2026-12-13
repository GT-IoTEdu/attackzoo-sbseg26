#!/usr/bin/env python3
"""Extract benign PCAP features with independent, resumable extractor tracks."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
ATTACKZOO_ROOT = WORKSPACE_ROOT / "attackzoo-sbseg26"
DEFAULT_CAMPAIGN = ATTACKZOO_ROOT / "experiments" / "benign_campaign_v1"
DEFAULT_PYTHON = ATTACKZOO_ROOT / ".venv" / "bin" / "python"
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign-dir", type=Path, default=DEFAULT_CAMPAIGN)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--extractor", action="append", choices=EXTRACTORS)
    parser.add_argument("--service", action="append")
    parser.add_argument("--profile", action="append", choices=("low", "medium", "high"))
    parser.add_argument("--run", action="append", dest="runs")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--threads", type=int, default=6)
    parser.add_argument("--python", type=Path, default=DEFAULT_PYTHON)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--fail-fast", action="store_true")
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


def command_version(command: list[str]) -> str | None:
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, errors="replace", check=False, timeout=30
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (completed.stdout or completed.stderr).strip()
    return text.splitlines()[0] if completed.returncode == 0 and text else None


def git_revision(repository: Path) -> str | None:
    return command_version(["git", "-C", str(repository), "rev-parse", "HEAD"])


def package_version(python: Path, distribution: str) -> str | None:
    return command_version(
        [str(python), "-c", f"from importlib.metadata import version; print(version({distribution!r}))"]
    )


def csv_summary(paths: list[Path]) -> dict[str, Any]:
    parts: list[dict[str, Any]] = []
    for path in paths:
        with path.open(encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.reader(handle)
            header = next(reader, [])
            rows = sum(1 for _ in reader)
        parts.append(
            {
                "path": str(path),
                "bytes": path.stat().st_size,
                "rows": rows,
                "columns": len(header),
                "schema_sha256": hashlib.sha256(",".join(header).encode()).hexdigest() if header else None,
                "sha256": sha256_file(path),
            }
        )
    return {
        "part_count": len(parts),
        "rows": sum(part["rows"] for part in parts),
        "bytes": sum(part["bytes"] for part in parts),
        "parts": parts,
    }


def completed_report_is_valid(report_path: Path, source_sha256: str) -> bool:
    try:
        report = load_json(report_path)
        if report.get("status") not in ("completed", "expected_empty"):
            return False
        if report.get("source", {}).get("sha256") != source_sha256:
            return False
        parts = report.get("output", {}).get("parts", [])
        if not parts:
            return False
        return all(
            (path := Path(part["path"])).is_file()
            and path.stat().st_size == part["bytes"]
            and sha256_file(path) == part["sha256"]
            for part in parts
        )
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return False


def extract_packet_track(extractor: str, source: Path, temporary_csv: Path) -> dict[str, Any]:
    sys.path.insert(0, str(ATTACKZOO_ROOT))
    from modules.features import extract_with_scapy, extract_with_tshark  # type: ignore

    function = extract_with_tshark if extractor == "tshark" else extract_with_scapy
    result = function(source, temporary_csv)
    return {"result": result, "parts": [temporary_csv] if result.get("ok") else []}


def extract_ntlflowlyzer(
    source: Path, temporary_dir: Path, python: Path, threads: int
) -> dict[str, Any]:
    sys.path.insert(0, str(OVERLEAF_ROOT))
    from analises.ntlflowlyzer.avaliar_ntlflowlyzer import (  # type: ignore
        convert_sll2_to_ethernet,
        extract_summary,
    )

    converted = temporary_dir / "ethernet.pcap"
    conversion = convert_sll2_to_ethernet(source, converted)
    output = temporary_dir / "features.csv"
    config = temporary_dir / "ntlflowlyzer.json"
    config.write_text(
        json.dumps(
            {
                "pcap_file_address": str(converted),
                "output_file_address": str(output),
                "label": "Benign",
                "number_of_threads": threads,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    environment = os.environ.copy()
    current_pythonpath = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = str(ATTACKZOO_ROOT / "NTLFlowLyzer") + (
        os.pathsep + current_pythonpath if current_pythonpath else ""
    )
    completed = subprocess.run(
        [str(python), "-m", "NTLFlowLyzer", "-c", str(config)],
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
        env=environment,
    )
    pattern = re.compile(rf"^{re.escape(output.name)}\d*$")
    parts = sorted(path for path in temporary_dir.iterdir() if path.is_file() and pattern.fullmatch(path.name))
    return {
        "result": {
            "ok": completed.returncode == 0 and bool(parts),
            "returncode": completed.returncode,
            "stdout_summary": extract_summary(completed.stdout),
            "stderr": completed.stderr[-4000:],
            "conversion": conversion,
        },
        "parts": parts,
    }


def persist_parts(parts: list[Path], destination: Path) -> list[Path]:
    destination.parent.mkdir(parents=True, exist_ok=True)
    persisted: list[Path] = []
    for index, source in enumerate(parts):
        target = destination if index == 0 else destination.with_name(f"{destination.name}{index}")
        temporary = target.with_name(f".{target.name}.tmp-{os.getpid()}")
        shutil.copyfile(source, temporary)
        os.replace(temporary, target)
        persisted.append(target.resolve())
    return persisted


def build_manifest(campaign: Path, python: Path) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "campaign_id": "benign_campaign_v1",
        "campaign_audit_sha256": sha256_file(campaign / "audit.json"),
        "overleaf_revision": git_revision(OVERLEAF_ROOT),
        "attackzoo_revision": git_revision(ATTACKZOO_ROOT),
        "extractor_versions": {
            "tshark": command_version(["tshark", "--version"]),
            "scapy": package_version(python, "scapy"),
            "ntlflowlyzer": package_version(python, "NTLFlowLyzer") or "vendored-source",
            "python": command_version([str(python), "--version"]),
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    campaign = args.campaign_dir.resolve()
    output_root = (args.output_dir or campaign / "features_v1").resolve()
    python = args.python.expanduser().absolute()
    audit = load_json(campaign / "audit.json")
    summary = load_json(campaign / "summary.json")
    if audit.get("status") != "completed" or summary.get("status") != "completed":
        raise SystemExit("campaign and audit must both have status=completed")

    services = set(args.service or [])
    profiles = set(args.profile or [])
    runs = set(args.runs or [])
    extractors = tuple(args.extractor or EXTRACTORS)
    selected = [
        task
        for task in summary["tasks"]
        if (not services or task["service"] in services)
        and (not profiles or task["profile"] in profiles)
        and (not runs or task["run_id"] in runs)
    ]
    tasks = [(extractor, task) for extractor in extractors for task in selected]
    print(f"Plan: {len(selected)} PCAPs x {len(extractors)} extractors = {len(tasks)} tasks.")
    if args.dry_run:
        return 0
    if not python.is_file():
        raise SystemExit(f"Python environment not found: {python}")

    output_root.mkdir(parents=True, exist_ok=True)
    lock_handle = (output_root / ".lock").open("w")
    try:
        fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit(f"another extraction is using {output_root}")

    manifest_path = output_root / "extraction_manifest.json"
    manifest = build_manifest(campaign, python)
    if manifest_path.exists() and load_json(manifest_path) != manifest and not args.overwrite:
        raise SystemExit("extractor environment differs from frozen manifest; use a new output directory")
    atomic_json(manifest_path, manifest)

    counts: Counter[str] = Counter()
    results: list[dict[str, str]] = []
    executed = 0
    for index, (extractor, task) in enumerate(tasks, 1):
        report = load_json(campaign / task["report"])
        source = Path(report["pcap"]["path"]).resolve()
        source_sha256 = str(report["pcap"]["sha256"])
        identity = f"{extractor}/{task['service']}/{task['profile']}/{task['run_id']}"
        report_path = output_root / "reports" / extractor / task["service"] / task["profile"] / f"{task['run_id']}.json"
        destination = output_root / extractor / task["service"] / task["profile"] / f"{task['run_id']}.csv"
        if not args.overwrite and completed_report_is_valid(report_path, source_sha256):
            counts["skipped_valid"] += 1
            results.append({"identity": identity, "status": "skipped_valid"})
            continue
        if args.limit is not None and executed >= args.limit:
            counts["deferred"] += 1
            results.append({"identity": identity, "status": "deferred"})
            continue
        executed += 1
        started = time.perf_counter()
        print(f"[{index}/{len(tasks)}] {identity}", flush=True)
        task_result: dict[str, Any] = {}
        status = "failed"
        error: str | None = None
        try:
            with tempfile.TemporaryDirectory(prefix="benign-features-") as temporary_name:
                temporary_dir = Path(temporary_name)
                if extractor == "ntlflowlyzer":
                    extraction = extract_ntlflowlyzer(source, temporary_dir, python, args.threads)
                else:
                    extraction = extract_packet_track(extractor, source, temporary_dir / "features.csv")
                task_result = extraction["result"]
                if not task_result.get("ok"):
                    raise RuntimeError(task_result.get("stderr") or "extractor failed")
                persisted = persist_parts(extraction["parts"], destination)
            output = csv_summary(persisted)
            source_packets = int(report["pcap"]["packet_count"])
            if extractor in ("tshark", "scapy") and output["rows"] != source_packets:
                raise ValueError(f"row/packet mismatch: {output['rows']} != {source_packets}")
            if extractor == "ntlflowlyzer":
                tcp_packets = int(task_result["conversion"]["packet_counts"].get("tcp", 0))
                status = "expected_empty" if tcp_packets == 0 and output["rows"] == 0 else "completed"
                if tcp_packets > 0 and output["rows"] == 0:
                    raise ValueError("NTLFlowLyzer produced no flow for a capture containing TCP")
            else:
                status = "completed"
        except Exception as exc:  # keep the other analytical tracks running
            error = str(exc)
            output = {"part_count": 0, "rows": 0, "bytes": 0, "parts": []}
        record = {
            "schema_version": 1,
            "identity": identity,
            "extractor": extractor,
            "service": task["service"],
            "profile": task["profile"],
            "run_id": task["run_id"],
            "status": status,
            "source": {
                "path": str(source),
                "sha256": source_sha256,
                "packet_count": report["pcap"]["packet_count"],
                "bytes": report["pcap"]["size_bytes"],
                "linktype": report["pcap"]["linktype"],
            },
            "output": output,
            "extractor_result": task_result,
            "error": error,
            "elapsed_seconds": round(time.perf_counter() - started, 6),
            "finished_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        }
        atomic_json(report_path, record)
        counts[status] += 1
        results.append({"identity": identity, "status": status})
        print(f"  -> {status}: {output['rows']} rows", flush=True)
        if status == "failed" and args.fail_fast:
            break

    final = {
        "schema_version": 1,
        "campaign_id": "benign_campaign_v1",
        "planned_tasks": len(tasks),
        "selected_pcaps": len(selected),
        "extractors": list(extractors),
        "status_counts": dict(sorted(counts.items())),
        "tasks": results,
        "updated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "status": "failed" if counts["failed"] else ("partial" if counts["deferred"] else "completed"),
    }
    atomic_json(output_root / "summary.json", final)
    print(f"Extraction {final['status']}: {dict(sorted(counts.items()))}")
    return 1 if counts["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
