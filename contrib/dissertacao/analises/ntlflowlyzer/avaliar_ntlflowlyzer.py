#!/usr/bin/env python3
"""Diagnose NTLFlowLyzer compatibility with the canonical AttackZoo PCAPs."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any, Optional, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
DEFAULT_CAMPAIGN_DIR = WORKSPACE_ROOT / "attackzoo-sbseg26" / "experiments" / "all_5runs_4levels"
DEFAULT_NTLFLOWLYZER_PYTHON = WORKSPACE_ROOT / "attackzoo-sbseg26" / ".venv" / "bin" / "python"
DEFAULT_NTLFLOWLYZER_SOURCE = WORKSPACE_ROOT / "attackzoo-sbseg26" / "NTLFlowLyzer"
DEFAULT_OUTPUT = SCRIPT_DIR / "resultado_piloto.json"
DEFAULT_ATTACKS = (
    "bf_ssh",
    "dos_udp_flood",
    "iot_coap_get_flood",
    "iot_mqtt_publisher",
    "recon_ping_sweep",
    "web_https_heartbleed",
)

DLT_EN10MB = 1
DLT_LINUX_SLL2 = 276
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", "microsecond"),
    b"\xa1\xb2\xc3\xd4": (">", "microsecond"),
    b"\x4d\x3c\xb2\xa1": ("<", "nanosecond"),
    b"\xa1\xb2\x3c\x4d": (">", "nanosecond"),
}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Convert selected SLL2 captures to temporary Ethernet PCAPs, run "
            "NTLFlowLyzer, and write a reproducible diagnostic report."
        ),
    )
    parser.add_argument("--campaign-dir", type=Path, default=DEFAULT_CAMPAIGN_DIR)
    parser.add_argument(
        "--ntlflowlyzer-python",
        type=Path,
        default=DEFAULT_NTLFLOWLYZER_PYTHON,
        help="Python interpreter containing the NTLFlowLyzer package.",
    )
    parser.add_argument(
        "--ntlflowlyzer-source",
        type=Path,
        default=DEFAULT_NTLFLOWLYZER_SOURCE,
        help=(
            "Local pinned NTLFlowLyzer source tree added to PYTHONPATH. This "
            "keeps extraction reproducible even when the package is not installed "
            "in the current virtual environment."
        ),
    )
    parser.add_argument(
        "--attack",
        action="append",
        dest="attacks",
        help="Attack ID to evaluate; repeat for multiple attacks. Defaults to a six-attack sample.",
    )
    parser.add_argument(
        "--selection-file",
        type=Path,
        help=(
            "JSON manifest containing level, run_id and an attacks array. "
            "Cannot be combined with --attack."
        ),
    )
    parser.add_argument("--level", default="L1")
    parser.add_argument("--run-id", default="run01")
    parser.add_argument("--threads", type=int, default=6)
    parser.add_argument(
        "--ipv4-tcp-only",
        action="store_true",
        help="Persist only IPv4/TCP packets in the temporary Ethernet PCAP.",
    )
    parser.add_argument(
        "--skip-campaign-linktype-scan",
        action="store_true",
        help=(
            "Do not recursively inspect PCAP headers outside the explicitly "
            "selected attack/level/run scope."
        ),
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--keep-csv-dir",
        type=Path,
        help="Persist extracted CSVs in this directory after successful temporary conversion.",
    )
    parser.add_argument("--overwrite", action="store_true")
    return parser.parse_args(argv)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(8 * 1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def source_tree_sha256(path: Path) -> str:
    """Hash the importable Python source with stable relative paths."""
    digest = hashlib.sha256()
    files = sorted((path / "NTLFlowLyzer").rglob("*.py"))
    if not files:
        raise FileNotFoundError(f"NTLFlowLyzer Python sources not found under {path}")
    for source in files:
        digest.update(source.relative_to(path).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(sha256_file(source).encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def portable_path(path: Path) -> str:
    return Path(os.path.relpath(path, OVERLEAF_ROOT)).as_posix()


def load_selection(path: Path, level: str, run_id: str) -> tuple[dict[str, Any], tuple[str, ...]]:
    with path.open("r", encoding="utf-8") as handle:
        selection = json.load(handle)
    if not isinstance(selection, dict):
        raise ValueError("selection file must contain a JSON object")
    if selection.get("level") != level or selection.get("run_id") != run_id:
        raise ValueError(
            "selection level/run_id do not match the command: "
            f"{selection.get('level')}/{selection.get('run_id')} != {level}/{run_id}"
        )
    entries = selection.get("attacks")
    if not isinstance(entries, list) or not entries:
        raise ValueError("selection file must contain a non-empty attacks array")
    attacks: list[str] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or not isinstance(entry.get("attack_id"), str):
            raise ValueError(f"invalid attack entry at index {index}")
        attacks.append(entry["attack_id"])
    if len(attacks) != len(set(attacks)):
        raise ValueError("selection file contains duplicate attack IDs")
    return selection, tuple(attacks)


def python_environment(source: Path) -> dict[str, str]:
    environment = dict(os.environ)
    current = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = str(source) + (os.pathsep + current if current else "")
    return environment


def package_version(python: Path, distribution: str, source: Path) -> Optional[str]:
    completed = subprocess.run(
        [
            str(python),
            "-c",
            "from importlib.metadata import version; "
            f"print(version({distribution!r}))",
        ],
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
        env=python_environment(source),
    )
    return completed.stdout.strip() if completed.returncode == 0 else None


def pcap_header(path: Path) -> tuple[str, str, bytes, int]:
    with path.open("rb") as handle:
        header = handle.read(24)
    if len(header) != 24 or header[:4] not in PCAP_MAGIC:
        raise ValueError(f"unsupported or truncated PCAP global header: {path}")
    endian, precision = PCAP_MAGIC[header[:4]]
    linktype = struct.unpack(f"{endian}I", header[20:24])[0]
    return endian, precision, header, linktype


def scan_campaign_linktypes(campaign_dir: Path) -> dict[str, Any]:
    pcaps = sorted(campaign_dir.rglob("*.pcap"))
    linktypes: Counter[str] = Counter()
    precisions: Counter[str] = Counter()
    errors: list[dict[str, str]] = []
    for path in pcaps:
        try:
            _, precision, _, linktype = pcap_header(path)
        except (OSError, ValueError) as exc:
            errors.append(
                {
                    "path": path.relative_to(campaign_dir).as_posix(),
                    "error": str(exc),
                }
            )
            continue
        linktypes[str(linktype)] += 1
        precisions[precision] += 1
    return {
        "pcap_count": len(pcaps),
        "readable_header_count": len(pcaps) - len(errors),
        "linktype_counts": dict(sorted(linktypes.items())),
        "timestamp_precision_counts": dict(sorted(precisions.items())),
        "errors": errors,
    }


def packet_protocol(payload: bytes, ethertype: int) -> Optional[int]:
    if ethertype == ETHERTYPE_IPV4 and len(payload) >= 20:
        return payload[9]
    if ethertype == ETHERTYPE_IPV6 and len(payload) >= 40:
        return payload[6]
    return None


def convert_sll2_to_ethernet(
    source: Path,
    destination: Path,
    ipv4_tcp_only: bool = False,
) -> dict[str, Any]:
    """Rewrite only the link-layer header while preserving packet timestamps."""
    endian, precision, global_header, linktype = pcap_header(source)
    if linktype != DLT_LINUX_SLL2:
        raise ValueError(f"expected DLT_LINUX_SLL2 ({DLT_LINUX_SLL2}), found {linktype}")

    destination.parent.mkdir(parents=True, exist_ok=True)
    packet_header = struct.Struct(f"{endian}IIII")
    counts: Counter[str] = Counter()
    with source.open("rb") as reader, destination.open("wb") as writer:
        reader.read(24)
        writer.write(global_header[:20])
        writer.write(struct.pack(f"{endian}I", DLT_EN10MB))
        while raw_packet_header := reader.read(packet_header.size):
            if len(raw_packet_header) != packet_header.size:
                raise ValueError("truncated per-packet header")
            ts_sec, ts_fraction, captured_length, original_length = packet_header.unpack(raw_packet_header)
            frame = reader.read(captured_length)
            if len(frame) != captured_length:
                raise ValueError("truncated packet payload")
            if len(frame) < 20:
                counts["short_sll2"] += 1
                continue

            ethertype_bytes = frame[:2]
            ethertype = int.from_bytes(ethertype_bytes, byteorder="big")
            payload = frame[20:]
            protocol = packet_protocol(payload, ethertype)
            counts["source_packets"] += 1
            if ethertype == ETHERTYPE_IPV4:
                counts["source_ipv4"] += 1
            elif ethertype == ETHERTYPE_IPV6:
                counts["source_ipv6"] += 1
            else:
                counts["source_other_ethertype"] += 1
            if protocol == 6:
                counts["source_tcp"] += 1
                if ethertype == ETHERTYPE_IPV4:
                    counts["source_ipv4_tcp"] += 1
            elif protocol == 17:
                counts["source_udp"] += 1
            elif protocol in (1, 58):
                counts["source_icmp"] += 1

            if ipv4_tcp_only and not (ethertype == ETHERTYPE_IPV4 and protocol == 6):
                counts["discarded_non_ipv4_tcp"] += 1
                continue

            # MAC addresses are synthetic and carry no analytical meaning here.
            ethernet_frame = (b"\x00" * 12) + ethertype_bytes + payload
            converted_captured_length = len(ethernet_frame)
            converted_original_length = max(converted_captured_length, original_length - 6)
            writer.write(
                packet_header.pack(
                    ts_sec,
                    ts_fraction,
                    converted_captured_length,
                    converted_original_length,
                )
            )
            writer.write(ethernet_frame)

            counts["packets"] += 1
            if ethertype == ETHERTYPE_IPV4:
                counts["ipv4"] += 1
            elif ethertype == ETHERTYPE_IPV6:
                counts["ipv6"] += 1
            else:
                counts["other_ethertype"] += 1
            if protocol == 6:
                counts["tcp"] += 1
            elif protocol == 17:
                counts["udp"] += 1
            elif protocol in (1, 58):
                counts["icmp"] += 1

    return {
        "source_linktype": linktype,
        "destination_linktype": DLT_EN10MB,
        "timestamp_precision": precision,
        "packet_filter": "ipv4_tcp_only" if ipv4_tcp_only else "none",
        "packet_counts": dict(sorted(counts.items())),
    }


def locate_pcap(campaign_dir: Path, attack_id: str, level: str, run_id: str) -> Path:
    run_dir = campaign_dir / attack_id / attack_id / level / run_id
    matches = sorted(run_dir.glob("*.pcap"))
    if len(matches) != 1:
        raise FileNotFoundError(f"expected one PCAP under {run_dir}, found {len(matches)}")
    return matches[0]


def count_csv(path: Path) -> tuple[int, list[str]]:
    if not path.is_file() or path.stat().st_size == 0:
        return 0, []
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader, [])
        return sum(1 for _ in reader), header


def discover_csv_parts(output_csv: Path) -> list[tuple[int, Path]]:
    """Return the base CSV and numeric shards created by NTLFlowLyzer."""
    pattern = re.compile(rf"^{re.escape(output_csv.name)}(\d*)$")
    parts: list[tuple[int, Path]] = []
    for candidate in output_csv.parent.iterdir():
        match = pattern.fullmatch(candidate.name)
        if match and candidate.is_file():
            suffix = match.group(1)
            parts.append((int(suffix) if suffix else 0, candidate))
    parts.sort(key=lambda item: item[0])
    return parts


def csv_set_sha256(parts: list[dict[str, Any]]) -> Optional[str]:
    if not parts:
        return None
    if len(parts) == 1:
        return str(parts[0]["csv_sha256"])
    digest = hashlib.sha256()
    for part in parts:
        record = (
            f"{part['part_index']}\0{part['csv_rows']}\0{part['csv_bytes']}\0"
            f"{part['csv_sha256']}\n"
        )
        digest.update(record.encode("ascii"))
    return digest.hexdigest()


def summarize_csv_parts(output_csv: Path) -> dict[str, Any]:
    parts: list[dict[str, Any]] = []
    for part_index, path in discover_csv_parts(output_csv):
        rows, header = count_csv(path)
        schema_sha256 = (
            hashlib.sha256(",".join(header).encode("utf-8")).hexdigest()
            if header
            else None
        )
        parts.append(
            {
                "part_index": part_index,
                "name": path.name,
                "csv_bytes": path.stat().st_size,
                "csv_rows": rows,
                "csv_columns": len(header),
                "csv_schema_sha256": schema_sha256,
                "csv_sha256": sha256_file(path),
            }
        )

    schema_hashes = {part["csv_schema_sha256"] for part in parts}
    column_counts = {part["csv_columns"] for part in parts}
    schema_consistent = bool(parts) and len(schema_hashes) == 1 and len(column_counts) == 1
    return {
        "csv_exists": bool(parts),
        "csv_part_count": len(parts),
        "csv_bytes": sum(int(part["csv_bytes"]) for part in parts),
        "csv_rows": sum(int(part["csv_rows"]) for part in parts),
        "csv_columns": parts[0]["csv_columns"] if schema_consistent else None,
        "csv_schema_sha256": parts[0]["csv_schema_sha256"] if schema_consistent else None,
        "csv_schema_consistent": schema_consistent,
        "csv_sha256": csv_set_sha256(parts),
        "csv_sha256_kind": "file" if len(parts) == 1 else "ordered_part_set",
        "csv_parts": parts,
    }


def extract_summary(stdout: str) -> dict[str, Optional[int]]:
    patterns = {
        "reported_input_packets": r"input PCAP file contains (\d+) packets",
        "reported_analyzed_packets": r">>> (\d+) packets analyzed",
        "reported_flows": r"and (\d+) flows created",
        "reported_ipv4_packets": r"Total IP packets:\s*(\d+)",
        "reported_tcp_packets": r"Total TCP packets:\s*(\d+)",
        "reported_udp_packets": r"Total UDP packets:\s*(\d+)",
    }
    result: dict[str, Optional[int]] = {}
    for name, pattern in patterns.items():
        matches = re.findall(pattern, stdout)
        result[name] = int(matches[-1]) if matches else None
    return result


def run_ntlflowlyzer(
    executable: Path,
    source: Path,
    converted_pcap: Path,
    output_csv: Path,
    threads: int,
) -> dict[str, Any]:
    config_path = output_csv.with_suffix(".json")
    config = {
        "pcap_file_address": str(converted_pcap),
        "output_file_address": str(output_csv),
        "label": "Unknown",
        "number_of_threads": threads,
    }
    config_bytes = (json.dumps(config, indent=2) + "\n").encode("utf-8")
    config_path.write_bytes(config_bytes)
    logical_config = {
        "label": config["label"],
        "number_of_threads": config["number_of_threads"],
        "input_role": "temporary_ethernet_pcap",
        "output_role": "temporary_csv_set",
    }
    completed = subprocess.run(
        [str(executable), "-m", "NTLFlowLyzer", "-c", str(config_path)],
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
        env=python_environment(source),
    )
    csv_summary = summarize_csv_parts(output_csv)
    return {
        "returncode": completed.returncode,
        "configuration_sha256": hashlib.sha256(config_bytes).hexdigest(),
        "logical_configuration": logical_config,
        "logical_configuration_sha256": hashlib.sha256(
            json.dumps(logical_config, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        **csv_summary,
        "stdout_summary": extract_summary(completed.stdout),
        "stderr": completed.stderr[-2000:],
    }


def persist_csv_parts(
    execution: dict[str, Any],
    temporary_root: Path,
    keep_csv_dir: Path,
) -> None:
    keep_csv_dir.mkdir(parents=True, exist_ok=True)
    persistent_parts: list[dict[str, Any]] = []
    for part in execution["csv_parts"]:
        source = temporary_root / str(part["name"])
        destination = keep_csv_dir / source.name
        temporary = destination.with_suffix(destination.suffix + ".tmp")
        shutil.copyfile(source, temporary)
        temporary.replace(destination)
        persisted_sha256 = sha256_file(destination)
        if persisted_sha256 != part["csv_sha256"]:
            raise OSError(f"persistent CSV hash mismatch: {destination}")
        persistent_parts.append(
            {
                "part_index": part["part_index"],
                "path": portable_path(destination),
                "csv_bytes": destination.stat().st_size,
                "csv_rows": part["csv_rows"],
                "csv_columns": part["csv_columns"],
                "csv_schema_sha256": part["csv_schema_sha256"],
                "csv_sha256": persisted_sha256,
            }
        )

    execution.update(
        {
            "persistent_csv_path": persistent_parts[0]["path"] if persistent_parts else None,
            "persistent_csv_part_count": len(persistent_parts),
            "persistent_csv_bytes": sum(part["csv_bytes"] for part in persistent_parts),
            "persistent_csv_rows": sum(part["csv_rows"] for part in persistent_parts),
            "persistent_csv_sha256": csv_set_sha256(persistent_parts),
            "persistent_csv_sha256_kind": (
                "file" if len(persistent_parts) == 1 else "ordered_part_set"
            ),
            "persistent_csv_parts": persistent_parts,
        }
    )


def evaluate_one(
    campaign_dir: Path,
    executable: Path,
    ntlflowlyzer_source: Path,
    attack_id: str,
    level: str,
    run_id: str,
    threads: int,
    temporary_root: Path,
    keep_csv_dir: Optional[Path],
    ipv4_tcp_only: bool = False,
) -> dict[str, Any]:
    evaluation_started = time.perf_counter()
    source = locate_pcap(campaign_dir, attack_id, level, run_id)
    converted = temporary_root / f"ethernet-{source.name}"
    output_csv = temporary_root / f"ntlflowlyzer-{source.stem}.csv"

    conversion_started = time.perf_counter()
    conversion = convert_sll2_to_ethernet(source, converted, ipv4_tcp_only)
    conversion_seconds = time.perf_counter() - conversion_started

    extraction_started = time.perf_counter()
    execution = run_ntlflowlyzer(
        executable, ntlflowlyzer_source, converted, output_csv, threads
    )
    extraction_seconds = time.perf_counter() - extraction_started

    persistence_started = time.perf_counter()
    if keep_csv_dir is not None and execution["csv_exists"] and execution["returncode"] == 0:
        persist_csv_parts(execution, output_csv.parent, keep_csv_dir)
    persistence_seconds = time.perf_counter() - persistence_started

    integrity_started = time.perf_counter()
    source_bytes = source.stat().st_size
    source_sha256 = sha256_file(source)
    integrity_seconds = time.perf_counter() - integrity_started

    tcp_packets = conversion["packet_counts"].get("tcp", 0)
    flows = execution["csv_rows"]
    non_tcp_packets = (
        conversion["packet_counts"].get("udp", 0)
        + conversion["packet_counts"].get("icmp", 0)
    )
    if execution["returncode"] != 0:
        interpretation = "ntlflowlyzer_execution_error"
    elif not execution["csv_schema_consistent"]:
        interpretation = "csv_shard_schema_mismatch_error"
    elif (
        execution["stdout_summary"]["reported_flows"] is not None
        and flows != execution["stdout_summary"]["reported_flows"]
    ):
        interpretation = "csv_shard_row_mismatch_error"
    elif tcp_packets == 0 and flows == 0:
        interpretation = "expected_no_flows_without_tcp"
    elif ipv4_tcp_only and tcp_packets > 0 and flows > 0:
        interpretation = "tcp_subset_only"
    elif tcp_packets > 0 and flows > 0:
        interpretation = (
            "tcp_subset_recovered_non_tcp_ignored"
            if non_tcp_packets
            else "tcp_flows_recovered_after_sll2_conversion"
        )
    else:
        interpretation = "unexpected_result_requires_investigation"
    return {
        "attack_id": attack_id,
        "level": level,
        "run_id": run_id,
        "source_pcap": source.relative_to(campaign_dir).as_posix(),
        "source_bytes": source_bytes,
        "source_sha256": source_sha256,
        "conversion": conversion,
        "ntlflowlyzer": execution,
        "interpretation": interpretation,
        "timing_seconds": {
            "conversion": round(conversion_seconds, 6),
            "ntlflowlyzer": round(extraction_seconds, 6),
            "csv_persistence": round(persistence_seconds, 6),
            "source_integrity": round(integrity_seconds, 6),
            "total": round(time.perf_counter() - evaluation_started, 6),
        },
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    campaign_dir = args.campaign_dir.resolve()
    # Do not resolve the virtualenv's Python symlink: its invoked path determines
    # the environment and therefore where NTLFlowLyzer is imported from.
    executable = args.ntlflowlyzer_python.expanduser().absolute()
    ntlflowlyzer_source = args.ntlflowlyzer_source.resolve()
    output = args.output.resolve()
    keep_csv_dir = args.keep_csv_dir.resolve() if args.keep_csv_dir else None
    selection_path = args.selection_file.resolve() if args.selection_file else None
    selection: Optional[dict[str, Any]] = None

    if selection_path and args.attacks:
        print("[ERROR] --selection-file cannot be combined with --attack", file=sys.stderr)
        return 2
    try:
        if selection_path:
            selection, attacks = load_selection(selection_path, args.level, args.run_id)
        else:
            attacks = tuple(args.attacks or DEFAULT_ATTACKS)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[ERROR] Invalid selection file: {exc}", file=sys.stderr)
        return 2

    if not campaign_dir.is_dir():
        print(f"[ERROR] Campaign directory not found: {campaign_dir}", file=sys.stderr)
        return 2
    if not executable.is_file():
        print(f"[ERROR] NTLFlowLyzer Python interpreter not found: {executable}", file=sys.stderr)
        return 2
    if not (ntlflowlyzer_source / "NTLFlowLyzer" / "__main__.py").is_file():
        print(f"[ERROR] NTLFlowLyzer source tree not found: {ntlflowlyzer_source}", file=sys.stderr)
        return 2
    if args.threads < 3:
        print("[ERROR] NTLFlowLyzer requires at least three threads", file=sys.stderr)
        return 2
    if output.exists() and not args.overwrite:
        print(f"[ERROR] Output already exists: {output}; use --overwrite", file=sys.stderr)
        return 2

    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="ntlflowlyzer-evaluation-") as temporary:
        temporary_root = Path(temporary)
        for index, attack_id in enumerate(attacks, start=1):
            print(f"[pilot] {index}/{len(attacks)} {attack_id}", file=sys.stderr, flush=True)
            try:
                result = evaluate_one(
                    campaign_dir,
                    executable,
                    ntlflowlyzer_source,
                    attack_id,
                    args.level,
                    args.run_id,
                    args.threads,
                    temporary_root,
                    keep_csv_dir,
                    args.ipv4_tcp_only,
                )
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                result = {
                    "attack_id": attack_id,
                    "level": args.level,
                    "run_id": args.run_id,
                    "interpretation": "evaluation_error",
                    "error": str(exc),
                }
            results.append(result)

    interpretations = Counter(str(result["interpretation"]) for result in results)
    report = {
        "schema_version": "1.2",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "campaign_id": campaign_dir.name,
        "campaign_dir": portable_path(campaign_dir),
        "ntlflowlyzer_python": portable_path(executable),
        "ntlflowlyzer_source": portable_path(ntlflowlyzer_source),
        "ntlflowlyzer_command": [portable_path(executable), "-m", "NTLFlowLyzer"],
        "versions": {
            "NTLFlowLyzer": package_version(executable, "NTLFlowLyzer", ntlflowlyzer_source),
            "dpkt": package_version(executable, "dpkt", ntlflowlyzer_source),
        },
        "level": args.level,
        "run_id": args.run_id,
        "threads": args.threads,
        "keep_csv_dir": portable_path(keep_csv_dir) if keep_csv_dir else None,
        "selection": {
            "file": portable_path(selection_path),
            "sha256": sha256_file(selection_path),
            "manifest": selection,
        } if selection_path and selection else None,
        "method": {
            "source_linktype": "DLT_LINUX_SLL2 (276)",
            "temporary_linktype": "DLT_EN10MB (1)",
            "source_artifacts_modified": False,
            "synthetic_mac_addresses_used_for_parsing_only": True,
            "extracted_csvs_persisted": keep_csv_dir is not None,
            "packet_filter": "ipv4_tcp_only" if args.ipv4_tcp_only else "none",
            "ntlflowlyzer_source_sha256": source_tree_sha256(ntlflowlyzer_source),
            "ntlflowlyzer_source_hash_kind": "relative_path_and_python_file_sha256_set",
        },
        "campaign_linktype_scan": (
            {
                "status": "not_performed",
                "reason": "explicitly_disabled_for_split_protection",
                "pcap_count": 0,
            }
            if args.skip_campaign_linktype_scan
            else scan_campaign_linktypes(campaign_dir)
        ),
        "interpretation_counts": dict(sorted(interpretations.items())),
        "results": results,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary_output = output.with_suffix(output.suffix + ".tmp")
    temporary_output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary_output.replace(output)
    print(f"Pilot report: {output}")
    print(json.dumps(report["interpretation_counts"], sort_keys=True))
    has_error = any(name.endswith("_error") for name in interpretations)
    return 1 if has_error else 0


if __name__ == "__main__":
    raise SystemExit(main())
