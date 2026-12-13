#!/usr/bin/env python3
"""Run the frozen, resumable 9 x 3 x 5 benign traffic campaign."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import signal
import struct
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
ATTACKZOO_ROOT = WORKSPACE_ROOT / "attackzoo-sbseg26"
DEFAULT_CONFIG = SCRIPT_DIR / "ambiente_benigno_v1.json"
DEFAULT_OUTPUT = ATTACKZOO_ROOT / "experiments" / "benign_campaign_v1"
COMPLETED = {"completed"}
FINISHED_RE = re.compile(r"\[benign\] finished attempts=(\d+)/(\d+) ok=(\d+)")
PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">",
}


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds")


def load_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(temporary, path)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(8 * 1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def inspect_pcap(path: Path) -> dict[str, Any]:
    packets = 0
    captured_bytes = 0
    with path.open("rb") as handle:
        header = handle.read(24)
        if len(header) != 24 or header[:4] not in PCAP_MAGIC:
            raise ValueError(f"invalid or truncated classic PCAP: {path}")
        endian = PCAP_MAGIC[header[:4]]
        linktype = struct.unpack(f"{endian}I", header[20:24])[0]
        record = struct.Struct(f"{endian}IIII")
        while raw := handle.read(record.size):
            if len(raw) != record.size:
                raise ValueError(f"truncated packet header: {path}")
            _, _, included, _ = record.unpack(raw)
            data = handle.read(included)
            if len(data) != included:
                raise ValueError(f"truncated packet data: {path}")
            packets += 1
            captured_bytes += included
    return {
        "path": str(path), "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path), "packet_count": packets,
        "captured_bytes": captured_bytes, "linktype": linktype,
    }


def docker_inspect(reference: str) -> dict[str, Any]:
    result = subprocess.run(
        ["docker", "inspect", reference], text=True, capture_output=True, timeout=15
    )
    if result.returncode:
        raise ValueError(f"docker object unavailable: {reference}: {result.stderr.strip()}")
    values = json.loads(result.stdout)
    if len(values) != 1:
        raise ValueError(f"unexpected docker inspect result: {reference}")
    return values[0]


def validate_runtime(config: dict[str, Any]) -> dict[str, dict[str, str]]:
    source_files = {
        "dockerfile_sha256": ATTACKZOO_ROOT / "docker/clients/client-super/Dockerfile",
        "program_sha256": ATTACKZOO_ROOT / "docker/clients/client-super/super-client.py",
    }
    for field, path in source_files.items():
        if sha256_file(path) != config["client"][field]:
            raise ValueError(f"client source differs from manifest: {path}")
    image = docker_inspect(config["client"]["image_id"])
    if image["Id"] != config["client"]["image_id"]:
        raise ValueError("client image differs from frozen ID")
    runtime: dict[str, dict[str, str]] = {}
    for service, spec in config["services"].items():
        runtime[service] = resolve_target(config, spec)
    return runtime


def resolve_target(config: dict[str, Any], spec: dict[str, Any]) -> dict[str, str]:
    item = docker_inspect(spec["container"])
    if item["State"]["Status"] != "running":
        raise ValueError(f"server is not running: {spec['container']}")
    if item["Image"] != spec["image_id"]:
        raise ValueError(f"server image differs from manifest: {spec['container']}")
    network = item["NetworkSettings"]["Networks"].get(config["network"])
    if not network or not network.get("IPAddress"):
        raise ValueError(f"server has no address on {config['network']}: {spec['container']}")
    return {
        "container": spec["container"], "ip": network["IPAddress"],
        "image_id": item["Image"], "network": config["network"],
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--service", action="append")
    parser.add_argument("--profile", action="append")
    parser.add_argument("--run", action="append", help="run01 through run05")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--rerun-completed", action="store_true")
    parser.add_argument("--fail-fast", action="store_true")
    return parser.parse_args(argv)


def selected_tasks(config: dict[str, Any], args: argparse.Namespace) -> list[dict[str, Any]]:
    services = args.service or list(config["services"])
    profiles = args.profile or list(config["profiles"])
    runs = args.run or [f"run{x:02d}" for x in range(1, int(config["repetitions"]) + 1)]
    unknown_services = sorted(set(services) - set(config["services"]))
    unknown_profiles = sorted(set(profiles) - set(config["profiles"]))
    invalid_runs = [item for item in runs if not re.fullmatch(r"run0[1-5]", item)]
    if unknown_services or unknown_profiles or invalid_runs:
        raise ValueError(
            f"invalid selection: services={unknown_services}, profiles={unknown_profiles}, runs={invalid_runs}"
        )
    tasks = [
        {"service": service, "profile": profile, "run_id": run_id}
        for service in services for profile in profiles for run_id in runs
    ]
    return tasks[: args.limit] if args.limit is not None else tasks


def report_path(output: Path, task: dict[str, Any]) -> Path:
    return output / task["service"] / task["profile"] / task["run_id"] / "report.json"


def build_summary(output: Path, tasks: list[dict[str, Any]]) -> dict[str, Any]:
    rows = []
    counts: Counter[str] = Counter()
    for task in tasks:
        path = report_path(output, task)
        status = "pending"
        if path.is_file():
            try:
                status = str(load_json(path).get("status", "invalid"))
            except (OSError, json.JSONDecodeError):
                status = "invalid"
        counts[status] += 1
        rows.append({**task, "status": status, "report": str(path.relative_to(output))})
    status = "completed" if counts.get("completed") == len(tasks) else (
        "failed" if counts.get("failed") else "in_progress"
    )
    return {
        "schema_version": 1, "campaign_id": "benign_campaign_v1",
        "updated_at": now_iso(), "tasks_total": len(tasks),
        "status": status, "status_counts": dict(sorted(counts.items())), "tasks": rows,
    }


def stop_process(process: subprocess.Popen[Any] | None, timeout: float = 5.0) -> None:
    if process is None or process.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGTERM)
        process.wait(timeout=timeout)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        if process.poll() is None:
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            process.wait(timeout=2)


def execute_task(
    config: dict[str, Any], runtime: dict[str, dict[str, str]], output: Path,
    task: dict[str, Any], attempt: int,
) -> dict[str, Any]:
    service = task["service"]
    profile = config["profiles"][task["profile"]]
    spec = config["services"][service]
    target = resolve_target(config, spec)
    runtime[service] = target
    run_dir = report_path(output, task).parent
    attempt_dir = run_dir / "attempts" / f"attempt-{attempt:03d}"
    attempt_dir.mkdir(parents=True, exist_ok=False)
    pcap = attempt_dir / f"benign-{service}-{task['profile']}-{task['run_id']}.pcap"
    stdout_path = attempt_dir / "client.stdout.log"
    stderr_path = attempt_dir / "client.stderr.log"
    warmup = float(config["timing_seconds"]["warmup"])
    active = int(config["timing_seconds"]["active"])
    cooldown = float(config["timing_seconds"]["cooldown"])
    bpf = f"host {target['ip']} and port {int(spec['port'])}"
    capture_cmd = ["tcpdump", "-i", config["capture_interface"], "-U", "-s", "0", "-w", str(pcap), *bpf.split()]
    client_name = f"dissertacao-benign-{service.replace('-', '')}-{os.getpid()}-{attempt}"
    client_cmd = [
        "docker", "run", "--rm", "--init", "--network", config["network"],
        "--name", client_name, config["client"]["image_id"], spec["client_service"],
        target["ip"], str(spec["port"]), str(profile["max_accesses"]),
        str(profile["interval_seconds"]), str(active),
    ]
    started = now_iso()
    capture: subprocess.Popen[Any] | None = None
    client_started = ""
    client_finished = ""
    try:
        capture = subprocess.Popen(
            capture_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            text=True, preexec_fn=os.setsid,
        )
        time.sleep(0.5)
        if capture.poll() is not None:
            error = capture.stderr.read().strip() if capture.stderr else ""
            raise RuntimeError(f"tcpdump failed to start: {error}")
        time.sleep(warmup)
        client_started = now_iso()
        result = subprocess.run(client_cmd, text=True, capture_output=True, timeout=active + 15)
        client_finished = now_iso()
        stdout_path.write_text(result.stdout or "", encoding="utf-8")
        stderr_path.write_text(result.stderr or "", encoding="utf-8")
        time.sleep(cooldown)
    finally:
        stop_process(capture)
        subprocess.run(["docker", "rm", "-f", client_name], capture_output=True, timeout=10)

    match = FINISHED_RE.search(stdout_path.read_text(encoding="utf-8"))
    attempts = int(match.group(1)) if match else 0
    requested = int(match.group(2)) if match else int(profile["max_accesses"])
    successes = int(match.group(3)) if match else 0
    errors: list[str] = []
    if result.returncode != int(config["acceptance"]["client_returncode"]):
        errors.append(f"client return code {result.returncode}")
    if attempts < int(config["acceptance"]["minimum_attempts"]):
        errors.append(f"only {attempts} attempts")
    try:
        pcap_info = inspect_pcap(pcap)
        if pcap_info["packet_count"] < 1:
            errors.append("PCAP contains no packets")
    except (OSError, ValueError) as exc:
        pcap_info = {"path": str(pcap), "error": str(exc)}
        errors.append(str(exc))
    report = {
        "schema_version": 1, "campaign_id": config["campaign_id"],
        "condition": "benign_control", "attack_id": "", "family_id": "",
        **task, "status": "failed" if errors else "completed",
        "started_at_utc": started, "client_started_at_utc": client_started,
        "client_finished_at_utc": client_finished, "finished_at_utc": now_iso(),
        "timing_seconds": config["timing_seconds"], "target": target,
        "server_port": spec["port"], "client_image_id": config["client"]["image_id"],
        "capture_interface": config["capture_interface"], "capture_filter": bpf,
        "client_command": client_cmd, "client_returncode": result.returncode,
        "attempts": attempts, "requested_attempts": requested, "successful_attempts": successes,
        "pcap": pcap_info, "stdout_sha256": sha256_file(stdout_path),
        "stderr_sha256": sha256_file(stderr_path), "errors": errors,
    }
    atomic_json(attempt_dir / "report.json", report)
    atomic_json(run_dir / "report.json", {**report, "attempt_report": str((attempt_dir / "report.json").relative_to(run_dir))})
    return report


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    config_path = args.config.resolve()
    output = args.output_dir.resolve()
    config = load_json(config_path)
    if config.get("planned_cases") != 135:
        raise ValueError("manifest does not freeze exactly 135 cases")
    runtime = validate_runtime(config)
    tasks = selected_tasks(config, args)
    if args.dry_run:
        print(f"Dry-run OK: {len(tasks)} selected tasks; 10 frozen images; 9 running servers.")
        for task in tasks:
            print(f"{task['service']}/{task['profile']}/{task['run_id']} -> {runtime[task['service']]['ip']}")
        return 0

    output.mkdir(parents=True, exist_ok=True)
    lock = (output / ".campaign.lock").open("w", encoding="utf-8")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"ERROR: another campaign process owns {lock.name}", file=sys.stderr)
        return 2
    snapshot = output / "campaign_manifest_snapshot.json"
    if snapshot.is_file() and load_json(snapshot) != config:
        raise ValueError(f"existing campaign snapshot differs from {config_path}")
    atomic_json(snapshot, config)
    failures = 0
    for index, task in enumerate(tasks, start=1):
        path = report_path(output, task)
        if path.is_file() and load_json(path).get("status") in COMPLETED and not args.rerun_completed:
            print(f"[{index}/{len(tasks)}] SKIP {task['service']}/{task['profile']}/{task['run_id']}", flush=True)
            continue
        prior_attempts = list(path.parent.glob("attempts/attempt-*"))
        print(f"[{index}/{len(tasks)}] RUN  {task['service']}/{task['profile']}/{task['run_id']}", flush=True)
        try:
            report = execute_task(config, runtime, output, task, len(prior_attempts) + 1)
        except Exception as exc:
            report = {**task, "status": "failed", "errors": [repr(exc)]}
            path.parent.mkdir(parents=True, exist_ok=True)
            atomic_json(path, report)
        print(f"[{index}/{len(tasks)}] {report['status'].upper()} attempts={report.get('attempts', 0)} ok={report.get('successful_attempts', 0)}", flush=True)
        if report["status"] != "completed":
            failures += 1
            if args.fail_fast:
                break
        atomic_json(output / "summary.json", build_summary(output, tasks))
    atomic_json(output / "summary.json", build_summary(output, tasks))
    return 2 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
