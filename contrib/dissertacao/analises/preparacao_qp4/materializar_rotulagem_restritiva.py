#!/usr/bin/env python3
"""Materialize the frozen run01 restrictive-label QP4 pilot."""

from __future__ import annotations

import argparse
import csv
import dataclasses
import fcntl
import json
import math
import os
import shlex
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

import caracterizar_limiares_agregados as threshold_tools
import executar_piloto_preparacao as common


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
ATTACKZOO_ROOT = WORKSPACE_ROOT / "attackzoo-sbseg26"
DEFAULT_PLAN = SCRIPT_DIR / "plano_materializacao_restritiva_v1.json"
DEFAULT_OUTPUT = SCRIPT_DIR / "execucoes" / "piloto_restritivo_run01_v1"
DEFAULT_NTL_FULL = (
    OVERLEAF_ROOT / "analises" / "ntlflowlyzer" / "execucoes" / "ntlflowlyzer_l1_development"
)
DEFAULT_NTL_PARTIAL = (
    OVERLEAF_ROOT
    / "analises"
    / "ntlflowlyzer"
    / "execucoes"
    / "ntlflowlyzer_partial_l1_development"
)
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")
MATERIALIZABLE = {
    "eligible_direct",
    "eligible_after_aggregation",
    "partial_protocol_after_reextraction_and_aggregation",
}
METADATA_COLUMNS = tuple(
    [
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
    ]
)
RESTRICTIVE_EXCLUDED = {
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
PACKET_NUMERIC = {"frame.len", "frame_len"}


@dataclasses.dataclass(frozen=True)
class Task:
    identity: str
    extractor: str
    condition: str
    attack_id: str
    family_id: str
    service_id: str
    level: str
    run_id: str
    campaign_id: str
    eligibility_decision: str
    source: Path | None
    timing_source: Path | None
    capture_start_epoch: float | None
    active_start_epoch: float | None
    active_end_epoch: float | None
    target_ip: str | None
    target_port: int | None
    matrix_row: dict[str, str] | None

    @property
    def materializable(self) -> bool:
        return self.eligibility_decision in MATERIALIZABLE or self.condition == "benign_control"


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attackzoo-root", type=Path, default=ATTACKZOO_ROOT)
    parser.add_argument("--plan", type=Path, default=DEFAULT_PLAN)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--ntl-full-dir", type=Path, default=DEFAULT_NTL_FULL)
    parser.add_argument("--ntl-partial-dir", type=Path, default=DEFAULT_NTL_PARTIAL)
    parser.add_argument("--limit", type=int, help="Materialize at most N pending available tasks.")
    parser.add_argument("--chunk-rows", type=int)
    parser.add_argument("--rerun-completed", action="store_true")
    parser.add_argument("--fail-fast", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--max-output-gib", type=float)
    parser.add_argument("--min-free-gib", type=float)
    parser.add_argument("--max-load1", type=float)
    parser.add_argument("--min-available-memory-gib", type=float)
    parser.add_argument("--max-used-memory-percent", type=float)
    parser.add_argument("--max-process-rss-gib", type=float)
    return parser.parse_args(argv)


def load_matrix(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    if len(rows) != 21:
        raise ValueError(f"restrictive matrix has {len(rows)} rows instead of 21")
    return rows


def taxonomy_map(path: Path) -> dict[str, dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return {row["attack_id"]: row for row in csv.DictReader(handle)}


def endpoint_from_meta(meta: dict[str, Any]) -> tuple[str, int | None]:
    tokens = shlex.split(str(meta.get("attack_start_hook", "")))
    if "--target" not in tokens:
        raise ValueError("attack metadata has no --target")
    target = tokens[tokens.index("--target") + 1]
    port = int(tokens[tokens.index("--port") + 1]) if "--port" in tokens else None
    return target, port


def resolve_plan_path(plan: dict[str, Any], key: str) -> Path:
    return (OVERLEAF_ROOT / str(plan["normative_inputs"][key])).resolve()


def threshold_map(result: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    if result.get("status") != "complete" or result.get("status_counts") != {"frozen": 6}:
        raise ValueError("aggregation thresholds are not complete and frozen")
    return {
        (str(rule["attack_id"]), str(rule["extractor"])): rule
        for rule in result.get("rules", [])
        if isinstance(rule, dict)
    }


def source_for_attack(
    attackzoo: Path,
    ntl_full: Path,
    ntl_partial: Path,
    attack_id: str,
    extractor: str,
    service: str,
    meta: dict[str, Any],
) -> Path:
    if extractor != "ntlflowlyzer":
        recorded = meta.get("features", {}).get(extractor, {}).get("output")
        if not recorded:
            raise ValueError(f"{attack_id}: metadata has no {extractor} output")
        return (
            attackzoo
            / "experiments"
            / "all_5runs_4levels"
            / attack_id
            / "features"
            / Path(str(recorded)).name
        ).resolve()
    root = ntl_partial if attack_id == "recon_port_scanner_aggressive" else ntl_full
    return (
        root
        / "csvs"
        / "run01"
        / f"ntlflowlyzer-{service}-{attack_id}-L1-run01.csv"
    ).resolve()


def build_tasks(
    args: argparse.Namespace,
) -> tuple[list[Task], dict[str, Any], dict[str, Any], list[dict[str, str]], dict[tuple[str, str], dict[str, Any]]]:
    plan = common.load_json(args.plan.resolve())
    scope = plan.get("scope", {})
    if scope.get("level") != "L1" or scope.get("run_id") != "run01":
        raise ValueError("materialization plan is not hard-locked to L1/run01")
    if scope.get("extractors") != list(EXTRACTORS):
        raise ValueError("materialization plan must contain the three frozen extractors")
    if plan.get("protection") != {
        "development_only": True,
        "validation_accessed": False,
        "protected_test_accessed": False,
    }:
        raise ValueError("materialization plan test protection changed")

    selection_path = (OVERLEAF_ROOT / str(scope["selection"])).resolve()
    selection = common.load_json(selection_path)
    if selection.get("run_id") != "run01" or selection.get("level") != "L1":
        raise ValueError("pilot selection is not L1/run01")
    selected_ids = [str(item["attack_id"]) for item in selection["attacks"]]
    if len(selected_ids) != 7 or len(set(selected_ids)) != 7:
        raise ValueError("pilot selection must contain seven unique attacks")

    matrix_path = resolve_plan_path(plan, "eligibility_matrix")
    threshold_path = resolve_plan_path(plan, "aggregation_thresholds")
    protocol_path = resolve_plan_path(plan, "protocol")
    taxonomy_path = resolve_plan_path(plan, "taxonomy")
    matrix = load_matrix(matrix_path)
    thresholds = threshold_map(common.load_json(threshold_path))
    protocol = common.load_json(protocol_path)
    taxonomy = taxonomy_map(taxonomy_path)
    frozen = protocol.get("labels", {}).get("restrictive_artifacts", {})
    for key, path in (
        ("eligibility_matrix", matrix_path),
        ("aggregation_thresholds", threshold_path),
    ):
        if frozen.get(key) != threshold_tools.portable_path(path):
            raise ValueError(f"protocol path mismatch for {key}")
        if frozen.get(f"{key}_sha256") != common.sha256_file(path):
            raise ValueError(f"protocol hash mismatch for {key}")

    pairs = {(row["attack_id"], row["extractor"]): row for row in matrix}
    expected_pairs = {(attack_id, extractor) for attack_id in selected_ids for extractor in EXTRACTORS}
    if set(pairs) != expected_pairs:
        raise ValueError("matrix pairs differ from the seven-attack, three-extractor pilot")
    available = sum(row["decision"] in MATERIALIZABLE for row in matrix)
    if available != int(scope["expected_materialized_attack_pairs"]):
        raise ValueError("materializable attack-pair count differs from the plan")
    if len(matrix) - available != int(scope["expected_unavailable_attack_pairs"]):
        raise ValueError("unavailable attack-pair count differs from the plan")

    attackzoo = args.attackzoo_root.resolve()
    campaign = attackzoo / "experiments" / "all_5runs_4levels"
    benign = attackzoo / "experiments" / "benign_campaign_v1"
    tasks: list[Task] = []
    benign_keys: set[tuple[str, str]] = set()
    for extractor in EXTRACTORS:
        for attack_id in selected_ids:
            row = pairs[(attack_id, extractor)]
            taxon = taxonomy[attack_id]
            decision = row["decision"]
            if decision not in MATERIALIZABLE:
                tasks.append(
                    Task(
                        identity=f"attack/{extractor}/{attack_id}/L1/run01",
                        extractor=extractor,
                        condition="attack_present",
                        attack_id=attack_id,
                        family_id=taxon["family_id"],
                        service_id=taxon["campaign_service"],
                        level="L1",
                        run_id="run01",
                        campaign_id=selection["campaign_id"],
                        eligibility_decision=decision,
                        source=None,
                        timing_source=None,
                        capture_start_epoch=None,
                        active_start_epoch=None,
                        active_end_epoch=None,
                        target_ip=None,
                        target_port=None,
                        matrix_row=row,
                    )
                )
                continue
            meta_path = campaign / attack_id / attack_id / "L1" / "run01" / "meta.json"
            meta = common.load_json(meta_path)
            capture_start = common.parse_epoch(str(meta["started_at_utc"]))
            active_start = capture_start + float(meta["warmup_s"])
            target, port = endpoint_from_meta(meta)
            source = source_for_attack(
                attackzoo,
                args.ntl_full_dir.resolve(),
                args.ntl_partial_dir.resolve(),
                attack_id,
                extractor,
                taxon["campaign_service"],
                meta,
            )
            task = Task(
                identity=f"attack/{extractor}/{attack_id}/L1/run01",
                extractor=extractor,
                condition="attack_present",
                attack_id=attack_id,
                family_id=taxon["family_id"],
                service_id=taxon["campaign_service"],
                level="L1",
                run_id="run01",
                campaign_id=selection["campaign_id"],
                eligibility_decision=decision,
                source=source,
                timing_source=meta_path.resolve(),
                capture_start_epoch=capture_start,
                active_start_epoch=active_start,
                active_end_epoch=active_start + float(meta["attack_s"]),
                target_ip=target,
                target_port=port,
                matrix_row=row,
            )
            tasks.append(task)
            benign_keys.add((extractor, taxon["campaign_service"]))
            if decision != "eligible_direct":
                evidence = thresholds.get((attack_id, extractor))
                if not evidence:
                    raise ValueError(f"missing threshold rule for {attack_id}/{extractor}")
                source_record = next(
                    (
                        item
                        for item in evidence["inputs"]
                        if item["condition"] == "attack_present" and item["run_id"] == "run01"
                    ),
                    None,
                )
                if source_record is None:
                    raise ValueError(f"missing threshold evidence for {attack_id}/{extractor}/run01")
                if source_record["source_sha256"] != common.sha256_file(source):
                    raise ValueError(f"threshold/source hash mismatch for {attack_id}/{extractor}")
                if source_record["timing_source_sha256"] != common.sha256_file(meta_path):
                    raise ValueError(f"threshold/timing hash mismatch for {attack_id}/{extractor}")

    profile = str(scope["benign_profile"])
    for extractor, service in sorted(benign_keys):
        report_path = benign / service / profile / "run01" / "report.json"
        report = common.load_json(report_path)
        capture_start = common.parse_epoch(str(report["started_at_utc"]))
        active_start = (
            common.parse_epoch(str(report["client_started_at_utc"]))
            if report.get("client_started_at_utc")
            else capture_start + float(report["timing_seconds"]["warmup"])
        )
        active_end = (
            common.parse_epoch(str(report["client_finished_at_utc"]))
            if report.get("client_finished_at_utc")
            else active_start + float(report["timing_seconds"]["active"])
        )
        tasks.append(
            Task(
                identity=f"benign/{extractor}/{service}/{profile}/run01",
                extractor=extractor,
                condition="benign_control",
                attack_id=f"benign_{service}_{profile}",
                family_id="benign_control",
                service_id=service,
                level="L0",
                run_id="run01",
                campaign_id="benign_campaign_v1",
                eligibility_decision="benign_control",
                source=(benign / "features_v1" / extractor / service / profile / "run01.csv").resolve(),
                timing_source=report_path.resolve(),
                capture_start_epoch=capture_start,
                active_start_epoch=active_start,
                active_end_epoch=active_end,
                target_ip=str(report["target"]["ip"]),
                target_port=int(report["server_port"]),
                matrix_row=None,
            )
        )
    if len(benign_keys) != int(scope["expected_deduplicated_benign_controls"]):
        raise ValueError("deduplicated benign-control count differs from the plan")
    return tasks, plan, protocol, matrix, thresholds


def validate_source(task: Task) -> list[str]:
    if not task.materializable or task.source is None:
        return []
    if not task.source.is_file() or task.source.stat().st_size == 0:
        raise FileNotFoundError(task.source)
    with task.source.open(encoding="utf-8", newline="", errors="replace") as handle:
        header = next(csv.reader(handle), [])
    required = {
        "tshark": {"frame.time_epoch", "ip.src", "ip.dst"},
        "scapy": {"time_epoch", "ip_src", "ip_dst"},
        "ntlflowlyzer": {"timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol"},
    }[task.extractor]
    missing = required - set(header)
    if missing:
        raise ValueError(f"{task.identity}: missing source columns {sorted(missing)}")
    return header


def timestamps(frame: pd.DataFrame, extractor: str) -> pd.Series:
    if extractor == "ntlflowlyzer":
        return frame["timestamp"].map(threshold_tools.parse_ntl_epoch).astype("float64")
    column = "frame.time_epoch" if extractor == "tshark" else "time_epoch"
    result = pd.to_numeric(frame[column], errors="coerce")
    if result.isna().any():
        raise ValueError(f"non-numeric or missing timestamp in {column}")
    return result.astype("float64")


def series(frame: pd.DataFrame, *columns: str) -> pd.Series:
    result = pd.Series("", index=frame.index, dtype="string")
    for column in columns:
        if column in frame:
            values = frame[column].astype("string")
            result = result.mask(result.eq("") & values.ne(""), values)
    return result


def numeric(frame: pd.DataFrame, *columns: str) -> pd.Series:
    return pd.to_numeric(series(frame, *columns), errors="coerce")


def syn_ack_masks(flags: pd.Series, extractor: str) -> tuple[pd.Series, pd.Series]:
    if extractor == "tshark":
        values = flags.map(lambda value: int(str(value), 0) if str(value) else 0)
        return values.map(lambda value: bool(value & 0x02)), values.map(lambda value: bool(value & 0x10))
    text = flags.astype("string").str.upper()
    return text.str.contains("S", regex=False, na=False), text.str.contains("A", regex=False, na=False)


def active_mask(epoch: pd.Series, task: Task) -> pd.Series:
    assert task.active_start_epoch is not None and task.active_end_epoch is not None
    return epoch.ge(task.active_start_epoch) & epoch.lt(task.active_end_epoch)


def bucket_series(epoch: pd.Series, task: Task, window_seconds: int) -> pd.Series:
    assert task.active_start_epoch is not None
    return np.floor((epoch - task.active_start_epoch) / window_seconds).astype("int64")


def direction_masks(frame: pd.DataFrame, task: Task) -> tuple[pd.Series, pd.Series]:
    if task.extractor == "tshark":
        source_ip = series(frame, "ip.src")
        destination_ip = series(frame, "ip.dst")
    elif task.extractor == "scapy":
        source_ip = series(frame, "ip_src")
        destination_ip = series(frame, "ip_dst")
    else:
        source_ip = series(frame, "src_ip")
        destination_ip = series(frame, "dst_ip")
    return destination_ip.eq(task.target_ip), source_ip.eq(task.target_ip)


def port_series(frame: pd.DataFrame, task: Task, direction: str) -> pd.Series:
    if task.extractor == "tshark":
        return numeric(frame, f"tcp.{direction}port", f"udp.{direction}port")
    return numeric(frame, f"{direction}_port")


def aggregation_context(
    task: Task,
    threshold_rule: dict[str, Any],
    args: argparse.Namespace,
    output_root: Path,
) -> dict[str, Any]:
    assert task.source is not None
    common.enforce_guard(args, output_root)
    frame = pd.read_csv(task.source, dtype=str, keep_default_na=False, low_memory=False)
    epoch = timestamps(frame, task.extractor)
    active = active_mask(epoch, task)
    incoming, _outgoing = direction_masks(frame, task)
    window_seconds = int(threshold_rule["window"]["value"])
    buckets = bucket_series(epoch, task, window_seconds)
    limits = {key: int(value) for key, value in threshold_rule["thresholds"].items()}
    positive: set[int] = set()
    observed: dict[str, dict[str, int]] = {}

    if task.attack_id == "recon_port_scanner_aggressive":
        candidate = active & incoming
        if task.extractor == "ntlflowlyzer":
            candidate &= series(frame, "protocol").str.upper().eq("TCP")
            candidate &= numeric(frame, "fwd_syn_flag_counts").ge(1)
        ports = port_series(frame, task, "dst")
        protocols = (
            series(frame, "protocol")
            if task.extractor == "ntlflowlyzer"
            else series(frame, "ip.proto", "ip_proto")
        )
        work = pd.DataFrame({"bucket": buckets[candidate], "port": ports[candidate], "protocol": protocols[candidate]})
        for bucket, group in work.groupby("bucket"):
            port_count = int(group["port"].dropna().nunique())
            protocol_count = int(group["protocol"].replace("", pd.NA).dropna().nunique())
            hit = port_count >= limits["distinct_destination_ports"]
            if task.extractor != "ntlflowlyzer":
                hit = hit or protocol_count >= limits["ip_protocol_diversity"]
            if hit:
                positive.add(int(bucket))
            observed[str(int(bucket))] = {
                "distinct_destination_ports": port_count,
                "ip_protocol_diversity": protocol_count,
            }
    elif task.attack_id == "bf_ssh":
        destination_port = port_series(frame, task, "dst")
        candidate = active & incoming & destination_port.eq(task.target_port)
        if task.extractor == "ntlflowlyzer":
            candidate &= series(frame, "protocol").str.upper().eq("TCP")
            candidate &= numeric(frame, "fwd_syn_flag_counts").ge(1)
            keys = pd.DataFrame({"bucket": buckets[candidate], "flow": series(frame, "flow_id")[candidate]})
            counts = keys.drop_duplicates().groupby("bucket").size()
        else:
            syn, ack = syn_ack_masks(series(frame, "tcp.flags", "tcp_flags"), task.extractor)
            candidate &= syn & ~ack
            keys = pd.DataFrame(
                {
                    "bucket": buckets[candidate],
                    "src_ip": series(frame, "ip.src", "ip_src")[candidate],
                    "src_port": port_series(frame, task, "src")[candidate],
                    "dst_ip": series(frame, "ip.dst", "ip_dst")[candidate],
                    "dst_port": destination_port[candidate],
                }
            )
            counts = keys.drop_duplicates().groupby("bucket").size()
        for bucket, count in counts.items():
            value = int(count)
            if value >= limits["connection_starts"]:
                positive.add(int(bucket))
            observed[str(int(bucket))] = {"connection_starts": value}
    else:
        raise ValueError(f"no aggregation implementation for {task.attack_id}")
    common.enforce_guard(args, output_root)
    return {
        "window_seconds": window_seconds,
        "thresholds": limits,
        "positive_window_indexes": sorted(positive),
        "active_window_statistics": observed,
        "source_rows": len(frame),
    }


def rule_masks(
    frame: pd.DataFrame,
    epoch: pd.Series,
    task: Task,
    context: dict[str, Any] | None,
) -> tuple[pd.Series, pd.Series]:
    active = active_mask(epoch, task)
    incoming, outgoing = direction_masks(frame, task)
    false = pd.Series(False, index=frame.index, dtype=bool)
    if task.attack_id in {"recon_port_scanner_aggressive", "bf_ssh"}:
        if context is None:
            raise ValueError(f"missing aggregation context for {task.attack_id}")
        bucket = bucket_series(epoch, task, int(context["window_seconds"]))
        positive_window = bucket.isin(context["positive_window_indexes"])
        if task.attack_id == "recon_port_scanner_aggressive":
            if task.extractor == "ntlflowlyzer":
                attacker = (
                    active
                    & positive_window
                    & incoming
                    & series(frame, "protocol").str.upper().eq("TCP")
                    & numeric(frame, "fwd_syn_flag_counts").ge(1)
                )
                return attacker, false
            return active & positive_window & incoming, active & positive_window & outgoing

        destination_port = port_series(frame, task, "dst")
        source_port = port_series(frame, task, "src")
        if task.extractor == "ntlflowlyzer":
            attacker = (
                active
                & positive_window
                & incoming
                & destination_port.eq(task.target_port)
                & series(frame, "protocol").str.upper().eq("TCP")
                & numeric(frame, "fwd_syn_flag_counts").ge(1)
            )
            return attacker, false
        return (
            active & positive_window & incoming & destination_port.eq(task.target_port),
            active & positive_window & outgoing & source_port.eq(task.target_port),
        )

    if task.attack_id != "dos_syn_flood":
        raise ValueError(f"no restrictive rule implementation for {task.attack_id}")
    destination_port = port_series(frame, task, "dst")
    source_port = port_series(frame, task, "src")
    if task.extractor == "ntlflowlyzer":
        attacker = (
            active
            & incoming
            & destination_port.eq(task.target_port)
            & series(frame, "protocol").str.upper().eq("TCP")
            & numeric(frame, "fwd_syn_flag_counts").ge(1)
            & numeric(frame, "fwd_ack_flag_counts").eq(0)
        )
        return attacker, false
    syn, ack = syn_ack_masks(series(frame, "tcp.flags", "tcp_flags"), task.extractor)
    attacker = active & incoming & destination_port.eq(task.target_port) & syn & ~ack
    response = active & outgoing & source_port.eq(task.target_port) & syn & ack
    return attacker, response


def normalize_restrictive(frame: pd.DataFrame, extractor: str) -> pd.DataFrame:
    result = frame.copy()
    for column in list(result.columns):
        if column in RESTRICTIVE_EXCLUDED:
            del result[column]
        elif extractor == "tshark" and column == "tcp.flags":
            result[column] = result[column].map(
                lambda value: float(int(str(value), 0)) if str(value) else np.nan
            )
        elif extractor == "ntlflowlyzer" or column in PACKET_NUMERIC:
            result[column] = (
                pd.to_numeric(result[column], errors="coerce")
                .replace([np.inf, -np.inf], np.nan)
                .astype("float64")
            )
        else:
            result[column] = result[column].astype("string").replace(
                {"": pd.NA, "nan": pd.NA, "NaN": pd.NA, "inf": pd.NA, "-inf": pd.NA}
            )
    return result


def prepare_chunk(
    raw: pd.DataFrame,
    task: Task,
    row_offset: int,
    context: dict[str, Any] | None,
) -> pd.DataFrame:
    epoch = timestamps(raw, task.extractor)
    active = active_mask(epoch, task)
    phase = np.select(
        [epoch.lt(task.active_start_epoch), active],
        ["warmup", "attack"],
        default="cooldown",
    )
    provenance = pd.Series("indeterminate", index=raw.index, dtype="string")
    labels = pd.Series("indeterminate", index=raw.index, dtype="string")
    included = pd.Series(False, index=raw.index, dtype=bool)
    if task.condition == "benign_control":
        provenance.loc[active] = "benign_probe_or_client"
        labels.loc[active] = "benign"
        included.loc[active] = True
    else:
        attacker, response = rule_masks(raw, epoch, task, context)
        provenance.loc[attacker] = "attacker_generated"
        provenance.loc[response] = "target_response"
        positive = attacker | response
        labels.loc[positive] = "attack"
        included.loc[positive] = True

    prepared = normalize_restrictive(raw, task.extractor)
    metadata: dict[str, Any] = {
        "source_row_number": pd.Series(np.arange(row_offset + 1, row_offset + len(raw) + 1), dtype="int64"),
        "time_relative_seconds": (epoch - float(task.capture_start_epoch)).astype("float64").reset_index(drop=True),
        "phase": pd.Series(phase, dtype="string"),
        "condition": pd.Series(task.condition, index=range(len(raw)), dtype="string"),
        "provenance": provenance.reset_index(drop=True),
        "row_label": labels.reset_index(drop=True),
        "label_scheme": pd.Series("restrictive", index=range(len(raw)), dtype="string"),
        "analysis_included": included.reset_index(drop=True),
        "attack_id": pd.Series(task.attack_id, index=range(len(raw)), dtype="string"),
        "family_id": pd.Series(task.family_id, index=range(len(raw)), dtype="string"),
        "level": pd.Series(task.level, index=range(len(raw)), dtype="string"),
        "run_id": pd.Series(task.run_id, index=range(len(raw)), dtype="string"),
        "campaign_id": pd.Series(task.campaign_id, index=range(len(raw)), dtype="string"),
        "service_id": pd.Series(task.service_id, index=range(len(raw)), dtype="string"),
        "extractor": pd.Series(task.extractor, index=range(len(raw)), dtype="string"),
        "eligibility_decision": pd.Series(task.eligibility_decision, index=range(len(raw)), dtype="string"),
    }
    prepared.reset_index(drop=True, inplace=True)
    return pd.concat([pd.DataFrame(metadata), prepared], axis=1)


def output_path(output_root: Path, task: Task) -> Path:
    return (
        output_root
        / "data"
        / f"extractor={task.extractor}"
        / f"condition={task.condition}"
        / f"attack_id={task.attack_id}"
        / f"level={task.level}"
        / "run_id=run01"
        / "data.parquet"
    )


def report_path(output_root: Path, task: Task) -> Path:
    return output_root / "reports" / f"{task.identity}.json"


def valid_report(path: Path, task: Task, source_sha256: str | None) -> bool:
    try:
        report = common.load_json(path)
        if report.get("identity") != task.identity or report.get("eligibility_decision") != task.eligibility_decision:
            return False
        if not task.materializable:
            return report.get("status") == "structurally_unavailable" and report.get("output") is None
        output = report["output"]
        artifact = Path(output["path"])
        return (
            report.get("status") == "completed"
            and report.get("source", {}).get("sha256") == source_sha256
            and artifact.is_file()
            and artifact.stat().st_size == output["bytes"]
            and common.sha256_file(artifact) == output["sha256"]
            and pq.ParquetFile(artifact).metadata.num_rows == output["rows"]
        )
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return False


def materialize_task(
    args: argparse.Namespace,
    output_root: Path,
    task: Task,
    threshold_rule: dict[str, Any] | None,
    chunk_rows: int,
) -> tuple[dict[str, Any], list[common.GuardSnapshot]]:
    assert task.source is not None and task.timing_source is not None
    context = (
        aggregation_context(task, threshold_rule, args, output_root)
        if task.eligibility_decision != "eligible_direct" and task.condition == "attack_present"
        else None
    )
    destination = output_path(output_root, task)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.tmp-{os.getpid()}")
    temporary.unlink(missing_ok=True)
    writer: pq.ParquetWriter | None = None
    rows = 0
    groups = 0
    labels: Counter[str] = Counter()
    provenance: Counter[str] = Counter()
    phases: Counter[str] = Counter()
    guard_log: list[common.GuardSnapshot] = []
    feature_columns: list[str] = []
    started = time.perf_counter()
    try:
        guard_log.append(common.enforce_guard(args, output_root))
        chunks: Iterable[pd.DataFrame] = pd.read_csv(
            task.source,
            dtype=str,
            keep_default_na=False,
            chunksize=chunk_rows,
            low_memory=False,
        )
        for raw in chunks:
            prepared = prepare_chunk(raw, task, rows, context)
            table = pa.Table.from_pandas(prepared, preserve_index=False)
            if writer is None:
                writer = pq.ParquetWriter(temporary, table.schema, compression="zstd")
                feature_columns = [name for name in table.schema.names if name not in METADATA_COLUMNS]
            elif table.schema != writer.schema:
                table = table.cast(writer.schema)
            writer.write_table(table, row_group_size=chunk_rows)
            rows += len(prepared)
            groups += 1
            labels.update(str(value) for value in prepared["row_label"])
            provenance.update(str(value) for value in prepared["provenance"])
            phases.update(str(value) for value in prepared["phase"])
            guard_log.append(common.enforce_guard(args, output_root))
        if writer is None:
            raise ValueError(f"empty source: {task.source}")
        if task.condition == "attack_present" and labels["attack"] == 0:
            raise ValueError(f"{task.identity}: restrictive rule produced no positive rows")
        writer.close()
        writer = None
        os.replace(temporary, destination)
    except Exception:
        if writer is not None:
            writer.close()
        temporary.unlink(missing_ok=True)
        raise
    output = {
        "path": str(destination),
        "bytes": destination.stat().st_size,
        "sha256": common.sha256_file(destination),
        "rows": rows,
        "row_groups": groups,
        "schema": pq.ParquetFile(destination).schema_arrow.names,
        "feature_columns": feature_columns,
        "label_counts": dict(sorted(labels.items())),
        "provenance_counts": dict(sorted(provenance.items())),
        "phase_counts": dict(sorted(phases.items())),
    }
    return (
        {
            "schema_version": 1,
            "identity": task.identity,
            "status": "completed",
            "label_scheme": "restrictive",
            "extractor": task.extractor,
            "condition": task.condition,
            "attack_id": task.attack_id,
            "family_id": task.family_id,
            "service_id": task.service_id,
            "level": task.level,
            "run_id": task.run_id,
            "campaign_id": task.campaign_id,
            "eligibility_decision": task.eligibility_decision,
            "partial_protocol_interpretation": (
                "tcp_subset_only"
                if task.eligibility_decision == "partial_protocol_after_reextraction_and_aggregation"
                else None
            ),
            "source": {
                "path": str(task.source),
                "bytes": task.source.stat().st_size,
                "sha256": common.sha256_file(task.source),
                "timing_source": str(task.timing_source),
                "timing_source_sha256": common.sha256_file(task.timing_source),
            },
            "aggregation": context,
            "output": output,
            "elapsed_seconds": round(time.perf_counter() - started, 6),
            "finished_at_utc": common.utc_now(),
        },
        guard_log,
    )


def unavailable_report(task: Task, matrix_sha256: str) -> dict[str, Any]:
    assert task.matrix_row is not None
    return {
        "schema_version": 1,
        "identity": task.identity,
        "status": "structurally_unavailable",
        "label_scheme": "restrictive",
        "extractor": task.extractor,
        "condition": task.condition,
        "attack_id": task.attack_id,
        "family_id": task.family_id,
        "service_id": task.service_id,
        "level": task.level,
        "run_id": task.run_id,
        "campaign_id": task.campaign_id,
        "eligibility_decision": task.eligibility_decision,
        "available_evidence": task.matrix_row["available_evidence"],
        "missing_evidence": task.matrix_row["missing_evidence"],
        "candidate_rule": task.matrix_row["candidate_rule"],
        "matrix_sha256": matrix_sha256,
        "source": None,
        "output": None,
        "finished_at_utc": common.utc_now(),
    }


def configure_guardrails(args: argparse.Namespace, plan: dict[str, Any]) -> None:
    for name in (
        "max_output_gib",
        "min_free_gib",
        "max_load1",
        "min_available_memory_gib",
        "max_used_memory_percent",
        "max_process_rss_gib",
    ):
        if getattr(args, name) is None:
            setattr(args, name, float(plan["guardrails"][name]))
        if getattr(args, name) <= 0:
            raise ValueError(f"--{name.replace('_', '-')} must be positive")


def build_manifest(
    args: argparse.Namespace,
    plan: dict[str, Any],
    protocol: dict[str, Any],
    matrix_path: Path,
    threshold_path: Path,
    tasks: list[Task],
    chunk_rows: int,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "pipeline_id": "qp4_restrictive_label_materialization_pilot_v1",
        "plan_id": plan["plan_id"],
        "plan_sha256": common.sha256_file(args.plan.resolve()),
        "mechanism_sha256": common.sha256_file(Path(__file__)),
        "protocol_id": protocol["protocol_id"],
        "protocol_sha256": common.sha256_file(resolve_plan_path(plan, "protocol")),
        "matrix_sha256": common.sha256_file(matrix_path),
        "thresholds_sha256": common.sha256_file(threshold_path),
        "attackzoo_revision": common.git_revision(args.attackzoo_root.resolve()),
        "versions": {
            "python": sys.version.split()[0],
            "pandas": pd.__version__,
            "pyarrow": pa.__version__,
            "numpy": np.__version__,
        },
        "chunk_rows": chunk_rows,
        "task_scope": {
            "planned_reports": len(tasks),
            "materialized_tasks": sum(task.materializable for task in tasks),
            "unavailable_attack_pairs": sum(not task.materializable for task in tasks),
            "attack_pairs": sum(task.condition == "attack_present" for task in tasks),
            "benign_controls": sum(task.condition == "benign_control" for task in tasks),
            "extractors": list(EXTRACTORS),
        },
        "guardrails": {
            name: getattr(args, name)
            for name in (
                "max_output_gib",
                "min_free_gib",
                "max_load1",
                "min_available_memory_gib",
                "max_used_memory_percent",
                "max_process_rss_gib",
            )
        },
        "test_protection": {
            "only_development_run01": True,
            "validation_accessed": False,
            "protected_test_accessed": False,
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.limit is not None and args.limit < 1:
            raise ValueError("--limit must be at least 1")
        tasks, plan, protocol, matrix, thresholds = build_tasks(args)
        configure_guardrails(args, plan)
        chunk_rows = args.chunk_rows or int(protocol["preprocessing"]["chunk_rows"])
        if chunk_rows < 1:
            raise ValueError("chunk rows must be positive")
        for task in tasks:
            validate_source(task)
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        print(f"[ERROR] preflight: {exc}", file=sys.stderr)
        return 2

    materialized = [task for task in tasks if task.materializable]
    unavailable = [task for task in tasks if not task.materializable]
    input_bytes = sum(task.source.stat().st_size for task in materialized if task.source)
    print(
        f"Plan: {len(tasks)} reports; {len(materialized)} Parquet tasks; "
        f"{len(unavailable)} unavailable pairs; {input_bytes / 1024**2:.1f} MiB input."
    )
    print("Protection: L1/run01 only; validation and protected test are unreachable.")
    output_root = args.output_dir.resolve()
    snapshot = common.guard_snapshot(args, output_root)
    if not snapshot.ok:
        print(f"[PAUSED] {snapshot.reason}", file=sys.stderr)
        return common.PAUSED_EXIT_CODE
    if args.dry_run:
        for task in tasks:
            suffix = str(task.source) if task.materializable else task.eligibility_decision
            print(f"[DRY-RUN] {task.identity}: {suffix}")
        return 0

    output_root.mkdir(parents=True, exist_ok=True)
    lock_handle = (output_root / ".lock").open("w", encoding="utf-8")
    try:
        fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"[ERROR] another materializer is using {output_root}", file=sys.stderr)
        return 2

    matrix_path = resolve_plan_path(plan, "eligibility_matrix")
    threshold_path = resolve_plan_path(plan, "aggregation_thresholds")
    manifest = build_manifest(
        args, plan, protocol, matrix_path, threshold_path, tasks, chunk_rows
    )
    manifest_path = output_root / "manifest.json"
    if manifest_path.exists() and common.load_json(manifest_path) != manifest:
        print("[ERROR] frozen manifest differs; use a new output directory", file=sys.stderr)
        return 2
    common.atomic_json(manifest_path, manifest)

    counts: Counter[str] = Counter()
    records: list[dict[str, str]] = []
    executed = 0
    paused: common.GuardSnapshot | None = None
    for index, task in enumerate(tasks, start=1):
        path = report_path(output_root, task)
        source_sha = common.sha256_file(task.source) if task.source else None
        if not args.rerun_completed and valid_report(path, task, source_sha):
            counts["skipped_valid"] += 1
            records.append({"identity": task.identity, "status": "skipped_valid"})
            print(f"[{index}/{len(tasks)}] SKIP {task.identity}", flush=True)
            continue
        if not task.materializable:
            record = unavailable_report(task, manifest["matrix_sha256"])
            common.atomic_json(path, record)
            counts["structurally_unavailable"] += 1
            records.append({"identity": task.identity, "status": "structurally_unavailable"})
            print(f"[{index}/{len(tasks)}] UNAVAILABLE {task.identity}", flush=True)
            continue
        if args.limit is not None and executed >= args.limit:
            counts["deferred"] += 1
            records.append({"identity": task.identity, "status": "deferred"})
            continue
        executed += 1
        print(f"[{index}/{len(tasks)}] RUN {task.identity}", flush=True)
        rule = thresholds.get((task.attack_id, task.extractor))
        try:
            record, guards = materialize_task(args, output_root, task, rule, chunk_rows)
            record["guard_snapshots"] = [dataclasses.asdict(item) for item in guards]
            common.atomic_json(path, record)
            counts["completed"] += 1
            records.append({"identity": task.identity, "status": "completed"})
            print(
                f"  -> {record['output']['rows']} rows; "
                f"labels={record['output']['label_counts']}",
                flush=True,
            )
        except common.GuardrailTriggered as exc:
            paused = exc.snapshot
            counts["paused_guardrail"] += 1
            records.append({"identity": task.identity, "status": "paused_guardrail"})
            print(f"  -> PAUSED: {exc.snapshot.reason}", file=sys.stderr, flush=True)
            break
        except Exception as exc:
            common.atomic_json(
                path,
                {
                    "schema_version": 1,
                    "identity": task.identity,
                    "status": "failed",
                    "eligibility_decision": task.eligibility_decision,
                    "source": {"path": str(task.source), "sha256": source_sha},
                    "error": f"{type(exc).__name__}: {exc}",
                    "finished_at_utc": common.utc_now(),
                },
            )
            counts["failed"] += 1
            records.append({"identity": task.identity, "status": "failed"})
            print(f"  -> FAILED: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            if args.fail_fast:
                break

    status = (
        "paused_guardrail"
        if paused
        else "failed"
        if counts["failed"]
        else "partial"
        if counts["deferred"]
        else "completed"
    )
    common.atomic_json(
        output_root / "summary.json",
        {
            "schema_version": 1,
            "pipeline_id": manifest["pipeline_id"],
            "plan_id": plan["plan_id"],
            "status": status,
            "planned_reports": len(tasks),
            "status_counts": dict(sorted(counts.items())),
            "tasks": records,
            "guard_snapshot": dataclasses.asdict(paused) if paused else None,
            "updated_at_utc": common.utc_now(),
        },
    )
    lock_handle.close()
    print(f"Restrictive materialization {status}: {dict(sorted(counts.items()))}")
    if paused:
        return common.PAUSED_EXIT_CODE
    return 1 if counts["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
