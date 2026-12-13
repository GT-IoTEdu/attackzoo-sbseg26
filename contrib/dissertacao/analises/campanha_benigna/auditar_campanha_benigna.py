#!/usr/bin/env python3
"""Audit completed benign campaign reports and their immutable artifacts."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = SCRIPT_DIR / "ambiente_benigno_v1.json"


def load_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(8 * 1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign-dir", type=Path, required=True)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--expected-cases", type=int, default=135)
    parser.add_argument("--output", type=Path)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    campaign = args.campaign_dir.resolve()
    config = load_json(args.config.resolve())
    summary = load_json(campaign / "summary.json")
    errors: list[str] = []
    if load_json(campaign / "campaign_manifest_snapshot.json") != config:
        errors.append("campaign snapshot differs from frozen configuration")
    tasks = summary.get("tasks", [])
    if len(tasks) != args.expected_cases:
        errors.append(f"summary has {len(tasks)} tasks, expected {args.expected_cases}")
    outcomes: Counter[str] = Counter()
    attempts: Counter[str] = Counter()
    successes: Counter[str] = Counter()
    profile_attempts: Counter[str] = Counter()
    profile_successes: Counter[str] = Counter()
    profile_packets: Counter[str] = Counter()
    profile_bytes: Counter[str] = Counter()
    service_profile: dict[str, Counter[str]] = {}
    observed_identities: Counter[tuple[str, str, str]] = Counter()
    pcap_packets = 0
    pcap_bytes = 0
    source_hashes: set[str] = set()
    for item in tasks:
        identity = f"{item.get('service')}/{item.get('profile')}/{item.get('run_id')}"
        identity_tuple = (str(item.get("service")), str(item.get("profile")), str(item.get("run_id")))
        observed_identities[identity_tuple] += 1
        path = campaign / item["report"]
        try:
            report = load_json(path)
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"cannot read {identity}: {exc}")
            continue
        outcomes[report.get("status", "missing_status")] += 1
        if report.get("status") != "completed":
            errors.append(f"incomplete task: {identity}")
        spec = config["services"].get(report.get("service"), {})
        if report.get("client_image_id") != config["client"]["image_id"]:
            errors.append(f"client image differs: {identity}")
        if report.get("target", {}).get("image_id") != spec.get("image_id"):
            errors.append(f"server image differs: {identity}")
        if report.get("condition") != "benign_control" or report.get("attack_id") != "":
            errors.append(f"wrong analytical labels: {identity}")
        if identity_tuple != (
            str(report.get("service")), str(report.get("profile")), str(report.get("run_id"))
        ):
            errors.append(f"summary/report identity differs: {identity}")
        attempts[report["service"]] += int(report.get("attempts", 0))
        successes[report["service"]] += int(report.get("successful_attempts", 0))
        profile = str(report.get("profile"))
        service = str(report.get("service"))
        profile_attempts[profile] += int(report.get("attempts", 0))
        profile_successes[profile] += int(report.get("successful_attempts", 0))
        pcap = report.get("pcap", {})
        pcap_path = Path(str(pcap.get("path", "")))
        if not pcap_path.is_file():
            errors.append(f"missing PCAP: {identity}")
        elif sha256_file(pcap_path) != pcap.get("sha256"):
            errors.append(f"PCAP hash differs: {identity}")
        pcap_packets += int(pcap.get("packet_count", 0))
        pcap_bytes += int(pcap.get("size_bytes", 0))
        profile_packets[profile] += int(pcap.get("packet_count", 0))
        profile_bytes[profile] += int(pcap.get("size_bytes", 0))
        bucket = service_profile.setdefault(f"{service}/{profile}", Counter())
        bucket["cases"] += 1
        bucket["attempts"] += int(report.get("attempts", 0))
        bucket["successes"] += int(report.get("successful_attempts", 0))
        bucket["pcap_packets"] += int(pcap.get("packet_count", 0))
        bucket["pcap_bytes"] += int(pcap.get("size_bytes", 0))
        source_hash = str(pcap.get("sha256", ""))
        if source_hash in source_hashes:
            errors.append(f"duplicate PCAP hash: {identity}")
        source_hashes.add(source_hash)
        attempt_report = path.parent / report.get("attempt_report", "")
        if not attempt_report.is_file():
            errors.append(f"missing immutable attempt report: {identity}")
    expected_identities = {
        (service, profile, f"run{run:02d}")
        for service in config["services"]
        for profile in config["profiles"]
        for run in range(1, int(config["repetitions"]) + 1)
    }
    missing = sorted(expected_identities - set(observed_identities))
    unexpected = sorted(set(observed_identities) - expected_identities)
    duplicates = sorted(identity for identity, count in observed_identities.items() if count > 1)
    for identity in missing:
        errors.append(f"missing task identity: {'/'.join(identity)}")
    for identity in unexpected:
        errors.append(f"unexpected task identity: {'/'.join(identity)}")
    for identity in duplicates:
        errors.append(f"duplicate task identity: {'/'.join(identity)}")
    by_profile = {
        profile: {
            "attempts": profile_attempts[profile],
            "successes": profile_successes[profile],
            "pcap_packets": profile_packets[profile],
            "pcap_bytes": profile_bytes[profile],
        }
        for profile in config["profiles"]
    }
    result = {
        "schema_version": 1, "campaign_id": config["campaign_id"],
        "audited_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "campaign_dir": str(campaign), "expected_cases": args.expected_cases,
        "observed_cases": len(tasks), "status_counts": dict(sorted(outcomes.items())),
        "attempts_by_service": dict(sorted(attempts.items())),
        "successes_by_service": dict(sorted(successes.items())),
        "totals_by_profile": by_profile,
        "totals_by_service_profile": {
            key: dict(sorted(value.items())) for key, value in sorted(service_profile.items())
        },
        "pcap_packets": pcap_packets, "pcap_bytes": pcap_bytes,
        "unique_pcap_hashes": len(source_hashes), "errors": errors,
        "status": "failed" if errors else "completed",
    }
    output = args.output or (campaign / "audit.json")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(f".{output.name}.tmp-{os.getpid()}")
    temporary.write_text(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, output)
    print(
        f"Audit {result['status']}: {len(tasks)}/{args.expected_cases} cases, "
        f"{pcap_packets} packets, {len(errors)} errors."
    )
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
