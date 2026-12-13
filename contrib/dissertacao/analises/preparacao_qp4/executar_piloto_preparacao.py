#!/usr/bin/env python3
"""Prepare the frozen run01 QP4 pilot as guarded, resumable Parquet tracks."""

from __future__ import annotations

import argparse
import csv
import dataclasses
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
ATTACKZOO_ROOT = WORKSPACE_ROOT / "attackzoo-sbseg26"
DEFAULT_CAMPAIGN = ATTACKZOO_ROOT / "experiments" / "all_5runs_4levels"
DEFAULT_BENIGN = ATTACKZOO_ROOT / "experiments" / "benign_campaign_v1"
DEFAULT_SELECTION = SCRIPT_DIR / "amostra_piloto_run01_v1.json"
DEFAULT_PROTOCOL = OVERLEAF_ROOT / "protocolo" / "configuracao_analitica_v1.json"
DEFAULT_TAXONOMY = OVERLEAF_ROOT / "protocolo" / "taxonomia_ataques.csv"
DEFAULT_OUTPUT = SCRIPT_DIR / "execucoes" / "piloto_run01_v1"
EXTRACTORS = ("tshark", "scapy")
REQUIRED_LABEL_COLUMNS = (
    "phase",
    "condition",
    "provenance",
    "attack_id",
    "family_id",
    "level",
    "run_id",
    "campaign_id",
)
METADATA_COLUMNS = (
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
)
RAW_EXCLUDED = {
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
NUMERIC_COLUMNS = {
    "frame.len",
    "ip.proto",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "frame_len",
    "ip_proto",
    "src_port",
    "dst_port",
}
IP_PROTOCOL_NUMBERS = {"ICMP": 1, "TCP": 6, "UDP": 17, "ICMPV6": 58}
PAUSED_EXIT_CODE = 75


@dataclasses.dataclass(frozen=True)
class Task:
    identity: str
    extractor: str
    condition: str
    attack_id: str
    family_id: str
    level: str
    run_id: str
    campaign_id: str
    service_id: str
    source: Path
    timing_source: Path
    capture_start_epoch: float
    active_start_epoch: float
    active_end_epoch: float
    declared_protocols: tuple[str, ...]
    target_ports: tuple[int, ...]


@dataclasses.dataclass(frozen=True)
class GuardSnapshot:
    timestamp_utc: str
    output_bytes: int
    output_gib: float
    max_output_gib: float
    free_gib: float
    min_free_gib: float
    load1: float
    load5: float
    load15: float
    max_load1: float
    available_memory_gib: float
    min_available_memory_gib: float
    used_memory_percent: float
    max_used_memory_percent: float
    process_rss_gib: float
    max_process_rss_gib: float
    ok: bool
    reason: str = ""


class GuardrailTriggered(RuntimeError):
    def __init__(self, snapshot: GuardSnapshot):
        super().__init__(snapshot.reason)
        self.snapshot = snapshot


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attackzoo-root", type=Path, default=ATTACKZOO_ROOT)
    parser.add_argument("--campaign-dir", type=Path, default=DEFAULT_CAMPAIGN)
    parser.add_argument("--benign-dir", type=Path, default=DEFAULT_BENIGN)
    parser.add_argument("--selection", type=Path, default=DEFAULT_SELECTION)
    parser.add_argument("--protocol", type=Path, default=DEFAULT_PROTOCOL)
    parser.add_argument("--taxonomy", type=Path, default=DEFAULT_TAXONOMY)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--extractor", action="append", choices=EXTRACTORS)
    parser.add_argument("--attack", action="append", help="Restrict attack IDs; controls remain service matched.")
    parser.add_argument("--limit", type=int, help="Execute at most this many non-completed tasks.")
    parser.add_argument("--chunk-rows", type=int, help="Override the protocol chunk size for an operational test.")
    parser.add_argument("--max-output-gib", type=float, default=100.0)
    parser.add_argument("--min-free-gib", type=float, default=256.0)
    parser.add_argument("--max-load1", type=float, default=30.0)
    parser.add_argument("--min-available-memory-gib", type=float, default=8.0)
    parser.add_argument("--max-used-memory-percent", type=float, default=85.0)
    parser.add_argument("--max-process-rss-gib", type=float, default=8.0)
    parser.add_argument("--rerun-completed", action="store_true")
    parser.add_argument("--fail-fast", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def parse_epoch(value: str) -> float:
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def load_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, path)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(8 * 1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def command_output(command: Sequence[str]) -> str | None:
    try:
        completed = subprocess.run(
            list(command), capture_output=True, text=True, errors="replace", timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    output = (completed.stdout or completed.stderr).strip()
    return output.splitlines()[0] if completed.returncode == 0 and output else None


def git_revision(repository: Path) -> str | None:
    return command_output(("git", "-C", str(repository), "rev-parse", "HEAD"))


def directory_size_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    total = 0
    for root, _directories, files in os.walk(path):
        for name in files:
            try:
                total += (Path(root) / name).stat().st_size
            except OSError:
                pass
    return total


def filesystem_anchor(path: Path) -> Path:
    candidate = path
    while not candidate.exists() and candidate != candidate.parent:
        candidate = candidate.parent
    return candidate


def host_memory() -> tuple[float, float]:
    values: dict[str, int] = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        match = re.search(r"\d+", rest)
        if match:
            values[key] = int(match.group()) * 1024
    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable", values.get("MemFree", 0))
    used_percent = 100.0 * max(0, total - available) / total if total else float("nan")
    return available / 1024**3, used_percent


def process_rss_gib() -> float:
    for line in Path(f"/proc/{os.getpid()}/status").read_text(encoding="utf-8").splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) * 1024 / 1024**3
    return float("nan")


def guard_snapshot(args: argparse.Namespace, output_root: Path) -> GuardSnapshot:
    output_bytes = directory_size_bytes(output_root)
    usage = shutil.disk_usage(filesystem_anchor(output_root))
    load1, load5, load15 = os.getloadavg()
    available_memory_gib, used_memory_percent = host_memory()
    rss_gib = process_rss_gib()
    values = {
        "timestamp_utc": utc_now(),
        "output_bytes": output_bytes,
        "output_gib": output_bytes / 1024**3,
        "max_output_gib": float(args.max_output_gib),
        "free_gib": usage.free / 1024**3,
        "min_free_gib": float(args.min_free_gib),
        "load1": float(load1),
        "load5": float(load5),
        "load15": float(load15),
        "max_load1": float(args.max_load1),
        "available_memory_gib": available_memory_gib,
        "min_available_memory_gib": float(args.min_available_memory_gib),
        "used_memory_percent": used_memory_percent,
        "max_used_memory_percent": float(args.max_used_memory_percent),
        "process_rss_gib": rss_gib,
        "max_process_rss_gib": float(args.max_process_rss_gib),
        "ok": True,
        "reason": "",
    }
    if values["output_gib"] > values["max_output_gib"]:
        values["ok"] = False
        values["reason"] = f"output exceeded {args.max_output_gib:g} GiB"
    elif values["free_gib"] < values["min_free_gib"]:
        values["ok"] = False
        values["reason"] = f"free filesystem space fell below {args.min_free_gib:g} GiB"
    elif values["load1"] > values["max_load1"]:
        values["ok"] = False
        values["reason"] = f"load1 exceeded {args.max_load1:g}"
    elif values["available_memory_gib"] < values["min_available_memory_gib"]:
        values["ok"] = False
        values["reason"] = f"available memory fell below {args.min_available_memory_gib:g} GiB"
    elif values["used_memory_percent"] > values["max_used_memory_percent"]:
        values["ok"] = False
        values["reason"] = f"used host memory exceeded {args.max_used_memory_percent:g}%"
    elif values["process_rss_gib"] > values["max_process_rss_gib"]:
        values["ok"] = False
        values["reason"] = f"process RSS exceeded {args.max_process_rss_gib:g} GiB"
    return GuardSnapshot(**values)


def enforce_guard(args: argparse.Namespace, output_root: Path) -> GuardSnapshot:
    snapshot = guard_snapshot(args, output_root)
    if not snapshot.ok:
        raise GuardrailTriggered(snapshot)
    return snapshot


def read_taxonomy(path: Path) -> dict[str, dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return {row["attack_id"]: row for row in csv.DictReader(handle)}


def feature_path_from_meta(campaign: Path, attack_id: str, extractor: str, meta: dict[str, Any]) -> Path:
    recorded = meta.get("features", {}).get(extractor, {}).get("output")
    if not recorded:
        raise ValueError(f"{attack_id}: metadata has no {extractor} output")
    return campaign / attack_id / "features" / Path(str(recorded)).name


def build_tasks(args: argparse.Namespace) -> tuple[list[Task], dict[str, Any], dict[str, Any]]:
    selection = load_json(args.selection.resolve())
    protocol = load_json(args.protocol.resolve())
    taxonomy = read_taxonomy(args.taxonomy.resolve())
    if selection.get("run_id") != "run01" or selection.get("level") != "L1":
        raise ValueError("pilot selection must be hard-locked to L1/run01")
    split = protocol.get("splits", {}).get(selection["run_id"], {})
    if split.get("role") != "development" or not split.get("model_fit"):
        raise ValueError("run01 is not an enabled development split in the frozen protocol")
    if not protocol.get("splits", {}).get("run05", {}).get("protected"):
        raise ValueError("frozen protocol does not mark run05 as protected")
    if selection.get("label_scheme") != "permissive":
        raise ValueError("the first pilot only admits the predeclared permissive label scheme")

    allowed_attacks = set(args.attack or [])
    declared_ids = {item["attack_id"] for item in selection["attacks"]}
    unknown = allowed_attacks - declared_ids
    if unknown:
        raise ValueError(f"attacks outside the frozen pilot: {', '.join(sorted(unknown))}")
    chosen = [item for item in selection["attacks"] if not allowed_attacks or item["attack_id"] in allowed_attacks]
    extractors = tuple(dict.fromkeys(args.extractor or selection["extractors"]))
    if any(extractor not in EXTRACTORS for extractor in extractors):
        raise ValueError("only TShark and Scapy are admitted in the first pilot")

    campaign = args.campaign_dir.resolve()
    benign = args.benign_dir.resolve()
    tasks: list[Task] = []
    services: set[str] = set()
    for extractor in extractors:
        for item in chosen:
            attack_id = item["attack_id"]
            row = taxonomy.get(attack_id)
            if row is None:
                raise ValueError(f"attack missing from taxonomy: {attack_id}")
            if row["family_id"] != item["family_id"]:
                raise ValueError(f"frozen family mismatch for {attack_id}")
            services.add(row["campaign_service"])
            meta_path = campaign / attack_id / attack_id / selection["level"] / selection["run_id"] / "meta.json"
            meta = load_json(meta_path)
            capture_start = parse_epoch(meta["started_at_utc"])
            active_start = capture_start + float(meta["warmup_s"])
            active_end = active_start + float(meta["attack_s"])
            target_ports = tuple(sorted({int(value) for value in re.findall(r"\bport\s+(\d+)\b", meta.get("bpf", ""))}))
            protocols = tuple(part.strip().upper().replace("-", "") for part in row["declared_protocols"].split(";") if part.strip())
            tasks.append(
                Task(
                    identity=f"{extractor}/attack/{attack_id}/L1/run01",
                    extractor=extractor,
                    condition="attack_present",
                    attack_id=attack_id,
                    family_id=row["family_id"],
                    level="L1",
                    run_id="run01",
                    campaign_id=selection["campaign_id"],
                    service_id=row["campaign_service"],
                    source=feature_path_from_meta(campaign, attack_id, extractor, meta).resolve(),
                    timing_source=meta_path.resolve(),
                    capture_start_epoch=capture_start,
                    active_start_epoch=active_start,
                    active_end_epoch=active_end,
                    declared_protocols=protocols,
                    target_ports=target_ports,
                )
            )
        for service in sorted(services):
            profile = selection["benign_profile"]
            report_path = benign / service / profile / "run01" / "report.json"
            report = load_json(report_path)
            timing = report["timing_seconds"]
            capture_start = parse_epoch(report["started_at_utc"])
            active_start = parse_epoch(report.get("client_started_at_utc")) if report.get("client_started_at_utc") else capture_start + float(timing["warmup"])
            active_end = parse_epoch(report.get("client_finished_at_utc")) if report.get("client_finished_at_utc") else active_start + float(timing["active"])
            tasks.append(
                Task(
                    identity=f"{extractor}/benign/{service}/{profile}/run01",
                    extractor=extractor,
                    condition="benign_control",
                    attack_id=f"benign_{service}_{profile}",
                    family_id="benign_control",
                    level="L0",
                    run_id="run01",
                    campaign_id="benign_campaign_v1",
                    service_id=service,
                    source=(benign / "features_v1" / extractor / service / profile / "run01.csv").resolve(),
                    timing_source=report_path.resolve(),
                    capture_start_epoch=capture_start,
                    active_start_epoch=active_start,
                    active_end_epoch=active_end,
                    declared_protocols=(),
                    target_ports=(),
                )
            )
    return tasks, selection, protocol


def validate_source_header(task: Task) -> list[str]:
    if not task.source.is_file():
        raise FileNotFoundError(task.source)
    with task.source.open(encoding="utf-8", errors="replace", newline="") as handle:
        header = next(csv.reader(handle), [])
    timestamp = "frame.time_epoch" if task.extractor == "tshark" else "time_epoch"
    if timestamp not in header:
        raise ValueError(f"{task.identity}: missing timestamp column {timestamp}")
    return header


def output_path(output_root: Path, task: Task) -> Path:
    return (
        output_root
        / "data"
        / f"extractor={task.extractor}"
        / f"condition={task.condition}"
        / f"attack_id={task.attack_id}"
        / f"level={task.level}"
        / f"run_id={task.run_id}"
        / "data.parquet"
    )


def report_path(output_root: Path, task: Task) -> Path:
    return output_root / "reports" / f"{task.identity}.json"


def completed_report_is_valid(path: Path, task: Task, source_sha256: str) -> bool:
    try:
        report = load_json(path)
        output = report["output"]
        artifact = Path(output["path"])
        return (
            report.get("status") == "completed"
            and report.get("identity") == task.identity
            and report.get("run_id") == "run01"
            and report.get("source", {}).get("sha256") == source_sha256
            and artifact.is_file()
            and artifact.stat().st_size == output["bytes"]
            and sha256_file(artifact) == output["sha256"]
            and pq.ParquetFile(artifact).metadata.num_rows == output["rows"]
        )
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return False


def protocol_mask(frame: pd.DataFrame, task: Task) -> pd.Series:
    if not task.declared_protocols:
        return pd.Series(True, index=frame.index, dtype=bool)
    mask = pd.Series(False, index=frame.index, dtype=bool)
    protocol_column = "_ws.col.protocol" if task.extractor == "tshark" else "l4"
    if protocol_column in frame:
        text = frame[protocol_column].astype("string").str.upper().str.replace("-", "", regex=False)
        for protocol in task.declared_protocols:
            mask |= text.str.contains(protocol, regex=False, na=False)
    number_column = "ip.proto" if task.extractor == "tshark" else "ip_proto"
    if number_column in frame:
        numbers = pd.to_numeric(frame[number_column], errors="coerce")
        for protocol in task.declared_protocols:
            if protocol in IP_PROTOCOL_NUMBERS:
                mask |= numbers.eq(IP_PROTOCOL_NUMBERS[protocol])
    return mask


def target_direction_masks(frame: pd.DataFrame, task: Task) -> tuple[pd.Series, pd.Series]:
    incoming = pd.Series(False, index=frame.index, dtype=bool)
    outgoing = pd.Series(False, index=frame.index, dtype=bool)
    if task.extractor == "tshark":
        source_columns = ("tcp.srcport", "udp.srcport")
        destination_columns = ("tcp.dstport", "udp.dstport")
    else:
        source_columns = ("src_port",)
        destination_columns = ("dst_port",)
    for column in destination_columns:
        if column in frame:
            incoming |= pd.to_numeric(frame[column], errors="coerce").isin(task.target_ports)
    for column in source_columns:
        if column in frame:
            outgoing |= pd.to_numeric(frame[column], errors="coerce").isin(task.target_ports)
    return incoming, outgoing


def normalize_features(frame: pd.DataFrame) -> pd.DataFrame:
    for column in list(frame.columns):
        if column in RAW_EXCLUDED:
            del frame[column]
        elif column in NUMERIC_COLUMNS:
            frame[column] = pd.to_numeric(frame[column], errors="coerce").replace([np.inf, -np.inf], np.nan).astype("float64")
        else:
            frame[column] = frame[column].astype("string").replace(
                {"": pd.NA, "nan": pd.NA, "NaN": pd.NA, "inf": pd.NA, "-inf": pd.NA}
            )
    return frame


def prepare_chunk(raw: pd.DataFrame, task: Task, row_offset: int) -> pd.DataFrame:
    timestamp_column = "frame.time_epoch" if task.extractor == "tshark" else "time_epoch"
    timestamps = pd.to_numeric(raw[timestamp_column], errors="coerce")
    if timestamps.isna().any():
        raise ValueError(f"{task.identity}: non-numeric or missing absolute timestamps")
    active = timestamps.ge(task.active_start_epoch) & timestamps.lt(task.active_end_epoch)
    phase = np.select(
        [timestamps.lt(task.active_start_epoch), active],
        ["warmup", "attack"],
        default="cooldown",
    )
    protocol_compatible = protocol_mask(raw, task)
    provenance = pd.Series("indeterminate", index=raw.index, dtype="string")
    row_label = pd.Series("indeterminate", index=raw.index, dtype="string")
    included = pd.Series(False, index=raw.index, dtype=bool)

    if task.condition == "benign_control":
        provenance.loc[active] = "benign_probe_or_client"
        row_label.loc[active] = "benign"
        included.loc[active] = True
    else:
        candidates = active & protocol_compatible
        if task.target_ports:
            incoming, outgoing = target_direction_masks(raw, task)
            attacker = candidates & incoming
            response = candidates & ~incoming & outgoing
            provenance.loc[attacker] = "attacker_generated"
            provenance.loc[response] = "target_response"
            positive = attacker | response
        else:
            provenance.loc[candidates] = "attacker_generated"
            positive = candidates
        row_label.loc[positive] = "attack"
        included.loc[positive] = True

    prepared = normalize_features(raw.copy())
    metadata: dict[str, Any] = {
        "source_row_number": pd.Series(np.arange(row_offset + 1, row_offset + len(raw) + 1), dtype="int64"),
        "time_relative_seconds": (timestamps - task.capture_start_epoch).astype("float64").reset_index(drop=True),
        "phase": pd.Series(phase, dtype="string"),
        "condition": pd.Series(task.condition, index=range(len(raw)), dtype="string"),
        "provenance": provenance.reset_index(drop=True),
        "row_label": row_label.reset_index(drop=True),
        "label_scheme": pd.Series("permissive", index=range(len(raw)), dtype="string"),
        "analysis_included": included.reset_index(drop=True),
        "attack_id": pd.Series(task.attack_id, index=range(len(raw)), dtype="string"),
        "family_id": pd.Series(task.family_id, index=range(len(raw)), dtype="string"),
        "level": pd.Series(task.level, index=range(len(raw)), dtype="string"),
        "run_id": pd.Series(task.run_id, index=range(len(raw)), dtype="string"),
        "campaign_id": pd.Series(task.campaign_id, index=range(len(raw)), dtype="string"),
        "service_id": pd.Series(task.service_id, index=range(len(raw)), dtype="string"),
        "extractor": pd.Series(task.extractor, index=range(len(raw)), dtype="string"),
    }
    prepared.reset_index(drop=True, inplace=True)
    return pd.concat([pd.DataFrame(metadata), prepared], axis=1)


def counter_update(counter: Counter[str], series: pd.Series) -> None:
    counter.update(str(value) for value in series.astype("string").fillna("<missing>"))


def prepare_task(
    args: argparse.Namespace,
    output_root: Path,
    task: Task,
    source_sha256: str,
    chunk_rows: int,
) -> tuple[dict[str, Any], list[GuardSnapshot]]:
    destination = output_path(output_root, task)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.tmp-{os.getpid()}")
    temporary.unlink(missing_ok=True)
    writer: pq.ParquetWriter | None = None
    rows = 0
    row_groups = 0
    labels: Counter[str] = Counter()
    phases: Counter[str] = Counter()
    provenance: Counter[str] = Counter()
    guard_log: list[GuardSnapshot] = []
    started = time.perf_counter()
    feature_columns: list[str] = []
    try:
        guard_log.append(enforce_guard(args, output_root))
        chunks: Iterable[pd.DataFrame] = pd.read_csv(
            task.source,
            dtype=str,
            keep_default_na=False,
            chunksize=chunk_rows,
            low_memory=False,
        )
        for raw in chunks:
            prepared = prepare_chunk(raw, task, rows)
            table = pa.Table.from_pandas(prepared, preserve_index=False)
            if writer is None:
                writer = pq.ParquetWriter(temporary, table.schema, compression="zstd")
                feature_columns = [name for name in table.schema.names if name not in METADATA_COLUMNS]
            elif table.schema != writer.schema:
                table = table.cast(writer.schema)
            writer.write_table(table, row_group_size=chunk_rows)
            rows += len(prepared)
            row_groups += 1
            counter_update(labels, prepared["row_label"])
            counter_update(phases, prepared["phase"])
            counter_update(provenance, prepared["provenance"])
            guard_log.append(enforce_guard(args, output_root))
        if writer is None:
            raise ValueError(f"{task.identity}: empty CSV source")
        writer.close()
        writer = None
        os.replace(temporary, destination)
    except Exception:
        if writer is not None:
            writer.close()
        temporary.unlink(missing_ok=True)
        raise

    output = {
        "path": str(destination.resolve()),
        "bytes": destination.stat().st_size,
        "sha256": sha256_file(destination),
        "rows": rows,
        "row_groups": row_groups,
        "schema": pq.ParquetFile(destination).schema_arrow.names,
        "feature_columns": feature_columns,
        "label_counts": dict(sorted(labels.items())),
        "phase_counts": dict(sorted(phases.items())),
        "provenance_counts": dict(sorted(provenance.items())),
        "quality_flags": ["no_analysis_included_rows"] if not (labels["attack"] or labels["benign"]) else [],
    }
    return (
        {
            "schema_version": 1,
            "identity": task.identity,
            "status": "completed",
            "extractor": task.extractor,
            "condition": task.condition,
            "attack_id": task.attack_id,
            "family_id": task.family_id,
            "service_id": task.service_id,
            "level": task.level,
            "run_id": task.run_id,
            "campaign_id": task.campaign_id,
            "label_scheme": "permissive",
            "declared_protocols": list(task.declared_protocols),
            "target_ports": list(task.target_ports),
            "source": {
                "path": str(task.source),
                "bytes": task.source.stat().st_size,
                "sha256": source_sha256,
                "timing_source": str(task.timing_source),
                "timing_source_sha256": sha256_file(task.timing_source),
            },
            "output": output,
            "elapsed_seconds": round(time.perf_counter() - started, 6),
            "finished_at_utc": utc_now(),
        },
        guard_log,
    )


def build_manifest(
    args: argparse.Namespace,
    selection: dict[str, Any],
    protocol: dict[str, Any],
    chunk_rows: int,
    tasks: Sequence[Task],
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "pipeline_id": "qp4_preparation_pilot_run01_v1",
        "selection_id": selection["selection_id"],
        "selection_sha256": sha256_file(args.selection.resolve()),
        "protocol_id": protocol["protocol_id"],
        "protocol_sha256": sha256_file(args.protocol.resolve()),
        "taxonomy_sha256": sha256_file(args.taxonomy.resolve()),
        "overleaf_revision": git_revision(OVERLEAF_ROOT),
        "attackzoo_revision": git_revision(args.attackzoo_root.resolve()),
        "versions": {
            "python": sys.version.split()[0],
            "pandas": pd.__version__,
            "pyarrow": pa.__version__,
            "numpy": np.__version__,
        },
        "chunk_rows": chunk_rows,
        "task_scope": {
            "full_frozen_selection": not args.attack and not args.extractor,
            "planned_tasks": len(tasks),
            "attacks": sorted(
                {task.attack_id for task in tasks if task.condition == "attack_present"}
            ),
            "extractors": sorted({task.extractor for task in tasks}),
        },
        "guardrails": {
            "max_output_gib": args.max_output_gib,
            "min_free_gib": args.min_free_gib,
            "max_load1": args.max_load1,
            "min_available_memory_gib": args.min_available_memory_gib,
            "max_used_memory_percent": args.max_used_memory_percent,
            "max_process_rss_gib": args.max_process_rss_gib,
        },
        "test_protection": {
            "only_run": "run01",
            "run05_accessible": False,
        },
    }


def validate_args(args: argparse.Namespace) -> None:
    positive = {
        "max-output-gib": args.max_output_gib,
        "min-free-gib": args.min_free_gib,
        "max-load1": args.max_load1,
        "min-available-memory-gib": args.min_available_memory_gib,
        "max-used-memory-percent": args.max_used_memory_percent,
        "max-process-rss-gib": args.max_process_rss_gib,
    }
    invalid = [name for name, value in positive.items() if value <= 0]
    if invalid:
        raise ValueError(f"guardrail limits must be positive: {', '.join(invalid)}")
    if args.limit is not None and args.limit < 1:
        raise ValueError("--limit must be at least 1")
    if args.chunk_rows is not None and args.chunk_rows < 1:
        raise ValueError("--chunk-rows must be at least 1")


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        validate_args(args)
        tasks, selection, protocol = build_tasks(args)
        chunk_rows = args.chunk_rows or int(protocol["preprocessing"]["chunk_rows"])
        for task in tasks:
            validate_source_header(task)
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        print(f"[ERROR] preflight: {exc}", file=sys.stderr)
        return 2

    input_bytes = sum(task.source.stat().st_size for task in tasks)
    print(
        f"Plan: {len(tasks)} tasks, {len({task.attack_id for task in tasks if task.condition == 'attack_present'})} "
        f"attacks, {len({task.service_id for task in tasks if task.condition == 'benign_control'})} benign controls, "
        f"{input_bytes / 1024**2:.1f} MiB of CSV input."
    )
    print("Protection: L1/run01 only; run05 is unreachable by this controller.")
    output_root = args.output_dir.resolve()
    initial_guard = guard_snapshot(args, output_root)
    print(
        "Guardrails: "
        f"output<={args.max_output_gib:g} GiB, free>={args.min_free_gib:g} GiB, "
        f"load1<={args.max_load1:g}, available-memory>={args.min_available_memory_gib:g} GiB, "
        f"used-memory<={args.max_used_memory_percent:g}%, RSS<={args.max_process_rss_gib:g} GiB."
    )
    if not initial_guard.ok:
        if not args.dry_run:
            output_root.mkdir(parents=True, exist_ok=True)
            atomic_json(
                output_root / "summary.json",
                {
                    "schema_version": 1,
                    "pipeline_id": "qp4_preparation_pilot_run01_v1",
                    "selection_id": selection["selection_id"],
                    "status": "paused_guardrail",
                    "planned_tasks": len(tasks),
                    "status_counts": {"paused_guardrail": 1},
                    "tasks": [],
                    "guard_snapshot": dataclasses.asdict(initial_guard),
                    "updated_at_utc": utc_now(),
                },
            )
        print(f"[PAUSED] {initial_guard.reason}", file=sys.stderr)
        return PAUSED_EXIT_CODE
    if args.dry_run:
        for task in tasks:
            print(f"[DRY-RUN] {task.identity}: {task.source} ({task.source.stat().st_size} bytes)")
        return 0

    output_root.mkdir(parents=True, exist_ok=True)
    lock_handle = (output_root / ".lock").open("w", encoding="utf-8")
    try:
        fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"[ERROR] another preparation process is using {output_root}", file=sys.stderr)
        return 2

    manifest = build_manifest(args, selection, protocol, chunk_rows, tasks)
    manifest_path = output_root / "manifest.json"
    if manifest_path.exists() and load_json(manifest_path) != manifest:
        print("[ERROR] frozen manifest differs; use a new output directory", file=sys.stderr)
        return 2
    atomic_json(manifest_path, manifest)

    counts: Counter[str] = Counter()
    task_summaries: list[dict[str, str]] = []
    executed = 0
    paused_snapshot: GuardSnapshot | None = None
    for index, task in enumerate(tasks, start=1):
        path = report_path(output_root, task)
        source_sha256 = sha256_file(task.source)
        if not args.rerun_completed and completed_report_is_valid(path, task, source_sha256):
            counts["skipped_valid"] += 1
            task_summaries.append({"identity": task.identity, "status": "skipped_valid"})
            print(f"[{index}/{len(tasks)}] SKIP valid {task.identity}", flush=True)
            continue
        if args.limit is not None and executed >= args.limit:
            counts["deferred"] += 1
            task_summaries.append({"identity": task.identity, "status": "deferred"})
            continue
        executed += 1
        print(f"[{index}/{len(tasks)}] RUN {task.identity}", flush=True)
        try:
            record, snapshots = prepare_task(args, output_root, task, source_sha256, chunk_rows)
            record["guard_snapshots"] = [dataclasses.asdict(snapshot) for snapshot in snapshots]
            atomic_json(path, record)
            counts["completed"] += 1
            task_summaries.append({"identity": task.identity, "status": "completed"})
            print(
                f"  -> completed: {record['output']['rows']} rows, "
                f"{record['output']['bytes'] / 1024**2:.2f} MiB",
                flush=True,
            )
        except GuardrailTriggered as exc:
            paused_snapshot = exc.snapshot
            record = {
                "schema_version": 1,
                "identity": task.identity,
                "status": "paused_guardrail",
                "run_id": task.run_id,
                "source": {"path": str(task.source), "sha256": source_sha256},
                "guard_snapshot": dataclasses.asdict(exc.snapshot),
                "finished_at_utc": utc_now(),
            }
            atomic_json(path, record)
            counts["paused_guardrail"] += 1
            task_summaries.append({"identity": task.identity, "status": "paused_guardrail"})
            print(f"  -> PAUSED: {exc.snapshot.reason}", file=sys.stderr, flush=True)
            break
        except Exception as exc:  # preserve independent tracks and a resumable failure report
            record = {
                "schema_version": 1,
                "identity": task.identity,
                "status": "failed",
                "run_id": task.run_id,
                "source": {"path": str(task.source), "sha256": source_sha256},
                "error": f"{type(exc).__name__}: {exc}",
                "finished_at_utc": utc_now(),
            }
            atomic_json(path, record)
            counts["failed"] += 1
            task_summaries.append({"identity": task.identity, "status": "failed"})
            print(f"  -> FAILED: {record['error']}", file=sys.stderr, flush=True)
            if args.fail_fast:
                break

    if paused_snapshot is not None:
        status = "paused_guardrail"
    elif counts["failed"]:
        status = "failed"
    elif counts["deferred"]:
        status = "partial"
    else:
        status = "completed"
    summary = {
        "schema_version": 1,
        "pipeline_id": manifest["pipeline_id"],
        "selection_id": selection["selection_id"],
        "status": status,
        "planned_tasks": len(tasks),
        "status_counts": dict(sorted(counts.items())),
        "tasks": task_summaries,
        "guard_snapshot": dataclasses.asdict(paused_snapshot) if paused_snapshot else None,
        "updated_at_utc": utc_now(),
    }
    atomic_json(output_root / "summary.json", summary)
    print(f"Preparation {status}: {dict(sorted(counts.items()))}")
    if status == "paused_guardrail":
        return PAUSED_EXIT_CODE
    return 1 if status == "failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())
