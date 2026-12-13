#!/usr/bin/env python3
"""Materializa, com retomada por tarefa, a rotulagem restritiva do catálogo v2."""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import fcntl
import hashlib
import ipaddress
import json
import os
import shutil
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

import caracterizar_regras_parametros_catalogo_v2 as characterize
import executar_piloto_preparacao as common


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WORKSPACE = ROOT.parent
CAMPAIGN = WORKSPACE / "attackzoo-sbseg26/experiments/all_5runs_4levels"
PLAN = HERE / "plano_materializacao_restritiva_catalogo_v2.json"
RULES = HERE / "regras_parametros_restritivos_catalogo_v2.json"
RULES_AUDIT = HERE / "resultado_auditoria_regras_parametros_catalogo_v2.json"
INVENTORY = HERE / "inventario_fontes_regras_parametros_catalogo_v2.json"
INVENTORY_AUDIT = HERE / "resultado_auditoria_inventario_fontes_regras_parametros_catalogo_v2.json"
CHARACTERIZER = HERE / "caracterizar_regras_parametros_catalogo_v2.py"
PARTIAL_DIR = ROOT / "analises/ntlflowlyzer/execucoes/ntlflowlyzer_partial_catalog_v2_development"
PARTIAL_AUDIT = PARTIAL_DIR / "audit.json"
DEFAULT_OUTPUT = HERE / "execucoes/materializacao_restritiva_catalogo_v2_development"
RUNS = ("run01", "run02", "run03")
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")
EXPECTED = {
    PLAN: "7c50db65cebc36754d28772d4d2d2bbe79e0ac09d709bc034ab7ce7786939db4",
    RULES: "1e5cf3f0a19a8dcab50d93deedcc35eeb3e93029602deed931d0c2b8723188df",
    RULES_AUDIT: "093655eea00028fde8408ce152cb2c2946b3a72ec3226b615b89936c335a09cf",
    INVENTORY: "70c85bfc932fff3ff2a50d7b361b7448638bfc04b74f8b12799058c98db4229a",
    INVENTORY_AUDIT: "2a3fb59a859fa6290645b90153c4170e96eb9d5296336e3904cef17b73d46de1",
    CHARACTERIZER: "505e3881dfa5bb59df5fdef91b2af0303c52ea73a4f6f64a3cd14a58166ca6d1",
    PARTIAL_AUDIT: "ff7a0b021cefefd591ee9d88f6879efac296cddaa7e2843d2b7c88557c2cdeb6",
}
COMPATIBLE_PREVIOUS_MECHANISMS = {
    "df2007159f4b382841c11e6d00476fcb0e6be5e4ef5f6168d4d02f7377fbb8ed",
}
METADATA = (
    "source_row_number", "source_part", "time_relative_seconds", "phase", "condition",
    "provenance", "row_label", "label_scheme", "analysis_included", "attack_id",
    "family_id", "level", "run_id", "campaign_id", "service_id", "benign_profile",
    "extractor", "eligibility_decision", "rule_group", "rule_identity", "rule_sha256",
)
FORBIDDEN = {
    "frame.number", "frame.time_epoch", "eth.src", "eth.dst", "ip.src", "ip.dst",
    "ip.proto", "_ws.col.protocol", "tcp.srcport", "tcp.dstport", "udp.srcport",
    "udp.dstport", "pkt_index", "time_epoch", "eth_src", "eth_dst", "ip_src",
    "ip_dst", "ip_proto", "l4", "src_port", "dst_port", "flow_id", "timestamp",
    "src_ip", "dst_ip", "protocol", "label",
}
PACKET_NUMERIC = {"frame.len", "frame_len", "tcp.flags", "tcp_flags"}


@dataclasses.dataclass(frozen=True)
class Source:
    path: Path
    bytes: int
    sha256: str


@dataclasses.dataclass(frozen=True)
class Task:
    identity: str
    condition: str
    extractor: str
    attack_id: str
    family_id: str
    service_id: str
    benign_profile: Optional[str]
    run_id: str
    eligibility_decision: str
    rule_group: str
    rule_identity: str
    rule_sha256: str
    sources: tuple[Source, ...]
    timing_path: Path
    timing_sha256: str
    capture_start: float
    active_start: float
    active_end: float
    target_ip: str
    target_port: Optional[int]
    pair: Optional[dict[str, Any]]
    rule: Optional[dict[str, Any]]


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--chunk-rows", type=int)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--rerun-completed", action="store_true")
    parser.add_argument("--fail-fast", action="store_true")
    for name in ("max_output_gib", "min_free_gib", "max_load1", "min_available_memory_gib",
                 "max_used_memory_percent", "max_process_rss_gib"):
        parser.add_argument(f"--{name.replace('_', '-')}", type=float)
    return parser.parse_args(argv)


def load(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"objeto JSON esperado: {path}")
    return value


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(8 * 1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def canonical_sha(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode()).hexdigest()


def portable(path: Path) -> str:
    return Path(os.path.relpath(path.resolve(), ROOT)).as_posix()


def resolve_portable(value: str, campaign_default: bool = False) -> Path:
    path = Path(value)
    if path.is_absolute():
        return path.resolve()
    if value.startswith(("analises/", "protocolo/", "../")):
        return (ROOT / path).resolve()
    return ((CAMPAIGN if campaign_default else ROOT) / path).resolve()


def source_records(feature: dict[str, Any], partial_report: Optional[Path] = None) -> tuple[Source, ...]:
    if partial_report is not None:
        wrapper = load(partial_report)
        if wrapper.get("status") != "completed" or wrapper.get("interpretation") != "tcp_subset_only":
            raise ValueError(f"reextração parcial inválida: {partial_report}")
        return tuple(Source(resolve_portable(item["path"]), int(item["bytes"]), item["sha256"])
                     for item in wrapper["outputs"])
    if "paths" in feature:
        hashes = feature["sha256"]
        return tuple(Source(resolve_portable(path), -1, digest) for path, digest in zip(feature["paths"], hashes))
    return (Source(resolve_portable(feature["path"], campaign_default=True), int(feature["bytes"]), feature["sha256"]),)


def verify_contract() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    for path, expected in EXPECTED.items():
        actual = sha(path)
        if actual != expected:
            raise ValueError(f"hash normativo divergente: {portable(path)} ({actual})")
    plan, rules, inventory = load(PLAN), load(RULES), load(INVENTORY)
    if load(RULES_AUDIT).get("status") != "approved":
        raise ValueError("auditoria das regras não aprovada")
    if load(INVENTORY_AUDIT).get("status") != "approved":
        raise ValueError("auditoria do inventário não aprovada")
    if load(PARTIAL_AUDIT).get("status") != "approved":
        raise ValueError("auditoria das reextrações parciais não aprovada")
    if tuple(plan["scope"]["development_runs"]) != RUNS:
        raise ValueError("split de desenvolvimento divergente")
    if rules.get("status") != "complete" or rules.get("status_counts") != {"frozen": 63}:
        raise ValueError("as 63 regras não estão congeladas")
    return plan, rules, inventory


def attack_task(pair: dict[str, Any], case: dict[str, Any], rule: dict[str, Any]) -> Task:
    run_id = case["run_id"]
    target_ip, target_port = characterize.hook_target(case["target"]["attack_start_hook"])
    capture = dt.datetime.fromisoformat(case["timing"]["started_at_utc"]).timestamp()
    active = capture + float(case["timing"]["warmup_s"])
    feature = case["feature"]
    partial = None
    if feature["status"] == "partial_reextraction_required":
        partial = PARTIAL_DIR / "cases" / run_id / f"{pair['attack_id']}.json"
    sources = source_records(feature, partial)
    timing = resolve_portable(case["timing"]["path"], campaign_default=True)
    return Task(
        identity=f"attack/{pair['extractor']}/{pair['attack_id']}/L1/{run_id}",
        condition="attack_present", extractor=pair["extractor"], attack_id=pair["attack_id"],
        family_id=pair["family_id"], service_id=pair["matched_benign_service"], benign_profile=None,
        run_id=run_id, eligibility_decision=pair["eligibility_decision"], rule_group=pair["rule_group"],
        rule_identity=rule["identity"], rule_sha256=canonical_sha(rule), sources=sources,
        timing_path=timing, timing_sha256=case["timing"]["sha256"], capture_start=capture,
        active_start=active, active_end=active + float(case["timing"]["attack_s"]),
        target_ip=target_ip, target_port=target_port, pair=pair, rule=rule,
    )


def benign_task(case: dict[str, Any], extractor: str) -> Task:
    feature = case["features"][extractor]
    capture = dt.datetime.fromisoformat(case["timing"]["started_at_utc"]).timestamp()
    active = (dt.datetime.fromisoformat(case["timing"]["client_started_at_utc"]).timestamp()
              if case["timing"].get("client_started_at_utc") else capture + float(case["timing"]["warmup"]))
    end = (dt.datetime.fromisoformat(case["timing"]["client_finished_at_utc"]).timestamp()
           if case["timing"].get("client_finished_at_utc") else active + float(case["timing"]["active"]))
    timing = resolve_portable(case["report"]["path"])
    return Task(
        identity=f"benign/{extractor}/{case['service']}/{case['profile']}/{case['run_id']}",
        condition="benign_control", extractor=extractor,
        attack_id=f"benign_{case['service']}_{case['profile']}", family_id="benign_control",
        service_id=case["service"], benign_profile=case["profile"], run_id=case["run_id"],
        eligibility_decision="benign_control", rule_group="benign_active_interval",
        rule_identity="benign_active_interval", rule_sha256=canonical_sha({"active": "recorded_client_interval"}),
        sources=source_records(feature), timing_path=timing, timing_sha256=case["report"]["sha256"],
        capture_start=capture, active_start=active, active_end=end, target_ip=case["target"]["ip"],
        target_port=int(case["target"]["server_port"]), pair=None, rule=None,
    )


def build_tasks(rules: dict[str, Any], inventory: dict[str, Any]) -> list[Task]:
    rule_index = {item["identity"]: item for item in rules["rules"]}
    attacks = [attack_task(pair, case, rule_index[pair["identity"]])
               for pair in inventory["attack_pairs"] for case in pair["cases"]]
    benign = [benign_task(case, extractor) for case in inventory["benign_cases"]
              for extractor in sorted(case["features"])]
    tasks = sorted(attacks, key=lambda task: task.identity) + sorted(benign, key=lambda task: task.identity)
    if len(attacks) != 189 or len(benign) != 189 or len(tasks) != 378:
        raise ValueError(f"cardinalidade de tarefas divergente: {len(attacks)}/{len(benign)}/{len(tasks)}")
    if len({task.identity for task in tasks}) != 378:
        raise ValueError("identidades de tarefa não são únicas")
    return tasks


def validate_task(task: Task, hash_sources: bool) -> None:
    protected = ("run04", "run05")
    for value in (task.identity, str(task.timing_path), *(str(item.path) for item in task.sources)):
        if any(token in value for token in protected):
            raise ValueError(f"caminho protegido recusado: {value}")
    if sha(task.timing_path) != task.timing_sha256:
        raise ValueError(f"hash de timing divergente: {task.identity}")
    for item in task.sources:
        if not item.path.is_file() or item.path.stat().st_size == 0:
            raise ValueError(f"fonte ausente/vazia: {item.path}")
        if item.bytes >= 0 and item.path.stat().st_size != item.bytes:
            raise ValueError(f"tamanho de fonte divergente: {task.identity}")
        if hash_sources and sha(item.path) != item.sha256:
            raise ValueError(f"hash de fonte divergente: {task.identity}/{item.path.name}")
        header = pd.read_csv(item.path, nrows=0).columns
        timestamp = "timestamp" if task.extractor == "ntlflowlyzer" else ("frame.time_epoch" if task.extractor == "tshark" else "time_epoch")
        if timestamp not in header:
            raise ValueError(f"timestamp ausente: {task.identity}/{item.path.name}")


def epoch_series(frame: pd.DataFrame, extractor: str) -> pd.Series:
    column = "timestamp" if extractor == "ntlflowlyzer" else ("frame.time_epoch" if extractor == "tshark" else "time_epoch")
    if extractor == "ntlflowlyzer":
        return frame[column].map(lambda value: characterize.epoch(str(value), True)).astype("float64")
    result = pd.to_numeric(frame[column], errors="coerce")
    if result.isna().any():
        raise ValueError(f"timestamp inválido em {column}")
    return result.astype("float64")


def text(frame: pd.DataFrame, *columns: str) -> pd.Series:
    result = pd.Series("", index=frame.index, dtype="string")
    for column in columns:
        if column in frame:
            values = frame[column].astype("string")
            result = result.mask(result.eq("") & values.ne(""), values)
    return result


def number(frame: pd.DataFrame, *columns: str) -> pd.Series:
    return pd.to_numeric(text(frame, *columns), errors="coerce")


def flag_values(frame: pd.DataFrame) -> pd.Series:
    return text(frame, "tcp.flags", "tcp_flags").map(lambda value: characterize.flags(str(value)))


def protocol(frame: pd.DataFrame) -> pd.Series:
    raw = text(frame, "protocol", "ip.proto", "ip_proto").str.upper()
    return raw.replace({"1": "ICMP", "6": "TCP", "17": "UDP"})


def addresses(frame: pd.DataFrame) -> tuple[pd.Series, pd.Series]:
    return text(frame, "src_ip", "ip.src", "ip_src"), text(frame, "dst_ip", "ip.dst", "ip_dst")


def ports(frame: pd.DataFrame) -> tuple[pd.Series, pd.Series]:
    return number(frame, "src_port", "tcp.srcport", "udp.srcport"), number(frame, "dst_port", "tcp.dstport", "udp.dstport")


def target_masks(frame: pd.DataFrame, target: str) -> tuple[pd.Series, pd.Series]:
    src, dst = addresses(frame)
    if "/" not in target:
        return dst.eq(target), src.eq(target)
    network = ipaddress.ip_network(target, strict=False)
    member = lambda value: bool(value) and ipaddress.ip_address(str(value)) in network
    return dst.map(member), src.map(member)


def active_phase(stamps: pd.Series, task: Task) -> pd.Series:
    return stamps.ge(task.active_start) & stamps.lt(task.active_end)


def positive_context(task: Task, plan: dict[str, Any]) -> Optional[dict[str, Any]]:
    if task.condition != "attack_present" or task.rule_group == "direct_tcp_flag_signature":
        return None
    assert task.pair is not None and task.rule is not None
    spec = {"id": f"attack:{task.run_id}", "condition": "attack", "run_id": task.run_id,
            "profile": None, "files": [item.path for item in task.sources], "start": task.active_start,
            "end": task.active_end, "target_ip": task.target_ip, "target_port": task.target_port,
            "timing_path": portable(task.timing_path), "timing_sha256": task.timing_sha256}
    scanned = characterize.scan_case(task.pair, spec, plan)
    seconds = int(task.rule["window"]["value"])
    thresholds = {key: int(value) for key, value in task.rule["thresholds"].items()}
    windows = scanned["metrics"][str(seconds)]
    metric_aliases = {"ip_protocol_diversity": "represented_protocol_diversity"}
    for values in windows:
        for legacy_name, current_name in metric_aliases.items():
            if legacy_name in thresholds and legacy_name not in values and current_name in values:
                values[legacy_name] = values[current_name]
    positive = [index for index, values in enumerate(windows)
                if any(int(values[name]) >= threshold for name, threshold in thresholds.items())]
    if not positive:
        raise ValueError(f"nenhuma janela positiva reproduzida: {task.identity}")
    context = {"window_seconds": seconds, "thresholds": thresholds,
               "positive_window_indexes": positive, "active_window_statistics": windows,
               "scan_rows": scanned["rows_read"], "scan_rows_active": scanned["rows_in_active_phase"]}
    if task.rule_group == "destination_host_diversity":
        destinations: dict[int, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        for source in task.sources:
            for frame in pd.read_csv(source.path, dtype=str, keep_default_na=False, chunksize=100000, low_memory=False):
                stamps = epoch_series(frame, task.extractor); active = active_phase(stamps, task); proto = protocol(frame)
                src, dst = addresses(frame); buckets = np.floor((stamps - task.active_start) / seconds).astype("int64")
                for bucket, origin, destination in zip(buckets[active & proto.eq("ICMP")], src[active & proto.eq("ICMP")], dst[active & proto.eq("ICMP")]):
                    if origin and destination: destinations[int(bucket)][str(origin)].add(str(destination))
        threshold = thresholds["distinct_destination_hosts"]
        context["positive_sources_by_window"] = {
            str(bucket): sorted(origin for origin, hosts in origins.items()
                                if len(hosts) == max((len(value) for value in origins.values()), default=0)
                                and len(hosts) >= threshold)
            for bucket, origins in destinations.items() if bucket in positive
        }
        if not any(context["positive_sources_by_window"].values()):
            raise ValueError(f"nenhuma origem diversa reproduzida: {task.identity}")
    return context


def contributor_masks(frame: pd.DataFrame, stamps: pd.Series, task: Task,
                      context: Optional[dict[str, Any]]) -> tuple[pd.Series, pd.Series]:
    active = active_phase(stamps, task)
    incoming, outgoing = target_masks(frame, task.target_ip)
    src_port, dst_port = ports(frame)
    proto = protocol(frame)
    false = pd.Series(False, index=frame.index, dtype=bool)
    if task.rule_group == "direct_tcp_flag_signature":
        flags = flag_values(frame) if task.extractor != "ntlflowlyzer" else None
        if task.extractor == "ntlflowlyzer":
            field = {"dos_syn_flood": "fwd_syn_flag_counts", "dos_fin_flood": "fwd_fin_flag_counts",
                     "dos_psh_flood": "fwd_psh_flag_counts", "dos_rst_flood": "fwd_rst_flag_counts"}[task.attack_id]
            attacker = active & incoming & dst_port.eq(task.target_port) & proto.eq("TCP") & number(frame, field).gt(0)
            if task.attack_id in {"dos_syn_flood", "dos_psh_flood", "dos_rst_flood"}:
                attacker &= number(frame, "fwd_ack_flag_counts").fillna(0).eq(0)
            if task.attack_id == "dos_fin_flood":
                for other in ("fwd_psh_flag_counts", "fwd_urg_flag_counts", "fwd_ece_flag_counts",
                              "fwd_syn_flag_counts", "fwd_ack_flag_counts", "fwd_cwr_flag_counts", "fwd_rst_flag_counts"):
                    attacker &= number(frame, other).fillna(0).eq(0)
            return attacker, false
        assert flags is not None
        if task.attack_id == "dos_syn_flood":
            return (active & incoming & dst_port.eq(task.target_port) & flags.eq(0x02),
                    active & outgoing & src_port.eq(task.target_port) & flags.map(lambda value: bool(value & 0x02) and bool(value & 0x10)))
        bit = {"dos_fin_flood": 0x01, "dos_psh_flood": 0x08, "dos_rst_flood": 0x04}[task.attack_id]
        attacker = active & incoming & dst_port.eq(task.target_port)
        attacker &= flags.eq(bit) if task.attack_id == "dos_fin_flood" else flags.map(lambda value: bool(value & bit) and not bool(value & 0x10))
        return attacker, false

    assert context is not None
    bucket = np.floor((stamps - task.active_start) / int(context["window_seconds"])).astype("int64")
    selected = active & bucket.isin(context["positive_window_indexes"])
    group = task.rule_group
    if group in {"connection_attempt_burst", "short_connection_activity", "slow_connection_pressure"}:
        attacker = selected & incoming & dst_port.eq(task.target_port) & proto.eq("TCP")
        response = selected & outgoing & src_port.eq(task.target_port) & proto.eq("TCP")
        if task.extractor == "ntlflowlyzer":
            return attacker & number(frame, "fwd_syn_flag_counts").gt(0), false
        return attacker, response
    if group == "volumetric_packet_rate":
        wanted = "ICMP" if task.attack_id == "dos_icmp_flood" else "UDP"
        attacker = selected & incoming & proto.eq(wanted)
        response = selected & outgoing & proto.eq(wanted)
        if wanted == "UDP" and task.target_port is not None:
            attacker &= dst_port.eq(task.target_port); response &= src_port.eq(task.target_port)
        return attacker, response
    if group in {"fixed_size_datagram_flood", "large_datagram_pressure"}:
        attacker = selected & incoming & proto.eq("UDP") & dst_port.eq(task.target_port)
        response = selected & outgoing & proto.eq("UDP") & src_port.eq(task.target_port)
        if group == "large_datagram_pressure":
            attacker &= number(frame, "frame.len", "frame_len").ge(1220)
        return attacker, response
    if group == "destination_host_diversity":
        src, dst = addresses(frame); source_map = context["positive_sources_by_window"]
        attacker_source = pd.Series(
            [str(origin) in source_map.get(str(int(index)), ()) for index, origin in zip(bucket, src)],
            index=frame.index, dtype=bool,
        )
        response_destination = pd.Series(
            [str(destination) in source_map.get(str(int(index)), ()) for index, destination in zip(bucket, dst)],
            index=frame.index, dtype=bool,
        )
        return selected & proto.eq("ICMP") & attacker_source, selected & proto.eq("ICMP") & response_destination
    if group == "destination_port_diversity":
        attacker = selected & incoming
        if task.extractor == "ntlflowlyzer":
            return attacker & proto.eq("TCP") & number(frame, "fwd_syn_flag_counts").gt(0), false
        return attacker, selected & outgoing
    if group == "service_enumeration_burst":
        endpoints = {137, 138, 139, 445}
        attacker = selected & incoming & dst_port.isin(endpoints)
        if task.extractor == "ntlflowlyzer":
            return attacker & proto.eq("TCP") & number(frame, "fwd_syn_flag_counts").gt(0), false
        return attacker, selected & outgoing & src_port.isin(endpoints)
    if group == "request_burst":
        return (selected & incoming & proto.eq("UDP") & dst_port.eq(161),
                selected & outgoing & proto.eq("UDP") & src_port.eq(161))
    raise ValueError(f"grupo não implementado: {group}")


def normalize(frame: pd.DataFrame, extractor: str) -> pd.DataFrame:
    result = frame.drop(columns=[column for column in frame.columns if column in FORBIDDEN]).copy()
    for column in result.columns:
        if extractor == "ntlflowlyzer" or column in PACKET_NUMERIC:
            result[column] = pd.to_numeric(result[column], errors="coerce").replace([np.inf, -np.inf], np.nan).astype("float64")
        else:
            result[column] = result[column].astype("string").replace({"": pd.NA, "nan": pd.NA, "NaN": pd.NA, "inf": pd.NA, "-inf": pd.NA})
    return result


def prepare(raw: pd.DataFrame, task: Task, context: Optional[dict[str, Any]], offset: int,
            part: int) -> pd.DataFrame:
    stamps = epoch_series(raw, task.extractor)
    active = active_phase(stamps, task)
    phase = np.select([stamps.lt(task.active_start), active], ["warmup", "attack"], default="cooldown")
    labels = pd.Series("indeterminate", index=raw.index, dtype="string")
    provenance = pd.Series("indeterminate", index=raw.index, dtype="string")
    included = pd.Series(False, index=raw.index, dtype=bool)
    if task.condition == "benign_control":
        labels.loc[active] = "benign"; provenance.loc[active] = "benign_probe_or_client"; included.loc[active] = True
    else:
        attacker, response = contributor_masks(raw, stamps, task, context)
        labels.loc[attacker | response] = "attack"
        provenance.loc[attacker] = "attacker_generated"; provenance.loc[response] = "target_response"
        included.loc[attacker | response] = True
    size = len(raw)
    metadata = {
        "source_row_number": pd.Series(np.arange(offset + 1, offset + size + 1), dtype="int64"),
        "source_part": pd.Series(part, index=range(size), dtype="int32"),
        "time_relative_seconds": (stamps - task.capture_start).astype("float64").reset_index(drop=True),
        "phase": pd.Series(phase, dtype="string"), "condition": task.condition,
        "provenance": provenance.reset_index(drop=True), "row_label": labels.reset_index(drop=True),
        "label_scheme": "restrictive", "analysis_included": included.reset_index(drop=True),
        "attack_id": task.attack_id, "family_id": task.family_id, "level": "L1", "run_id": task.run_id,
        "campaign_id": "benign_campaign_v1" if task.condition == "benign_control" else "all_5runs_4levels",
        "service_id": task.service_id, "benign_profile": task.benign_profile,
        "extractor": task.extractor, "eligibility_decision": task.eligibility_decision,
        "rule_group": task.rule_group, "rule_identity": task.rule_identity, "rule_sha256": task.rule_sha256,
    }
    clean = normalize(raw, task.extractor).reset_index(drop=True)
    return pd.concat([pd.DataFrame(metadata, index=range(size)), clean], axis=1)


def report_path(root: Path, task: Task) -> Path:
    return root / "reports" / f"{task.identity}.json"


def output_path(root: Path, task: Task) -> Path:
    profile = task.benign_profile or "none"
    return (root / "data" / f"extractor={task.extractor}" / f"condition={task.condition}"
            / f"attack_id={task.attack_id}" / f"profile={profile}" / "level=L1"
            / f"run_id={task.run_id}" / "data.parquet")


def source_manifest(task: Task) -> list[dict[str, Any]]:
    return [{"path": portable(item.path), "bytes": item.path.stat().st_size, "sha256": item.sha256}
            for item in task.sources]


def valid_report(path: Path, task: Task, mechanism_sha: str, plan_sha: str) -> bool:
    try:
        report = load(path); output = report["output"]; artifact = resolve_portable(output["path"])
        return (report.get("status") == "completed" and report.get("identity") == task.identity
                and report.get("mechanism_sha256") in ({mechanism_sha} | COMPATIBLE_PREVIOUS_MECHANISMS)
                and report.get("plan_sha256") == plan_sha
                and report.get("rule_sha256") == task.rule_sha256
                and report.get("sources") == source_manifest(task)
                and report.get("timing_sha256") == task.timing_sha256 and artifact.is_file()
                and artifact.stat().st_size == output["bytes"] and sha(artifact) == output["sha256"]
                and pq.ParquetFile(artifact).metadata.num_rows == output["rows"])
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return False


def guard(args: argparse.Namespace, root: Path) -> common.GuardSnapshot:
    return common.enforce_guard(args, root)


def materialize(args: argparse.Namespace, root: Path, task: Task, plan: dict[str, Any],
                chunk_rows: int, mechanism_sha: str, plan_sha: str) -> dict[str, Any]:
    context = positive_context(task, plan)
    destination = output_path(root, task); destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.tmp-{os.getpid()}"); temporary.unlink(missing_ok=True)
    writer: Optional[pq.ParquetWriter] = None
    rows = groups = 0; labels: Counter[str] = Counter(); provenances: Counter[str] = Counter(); phases: Counter[str] = Counter()
    snapshots = []; started = time.perf_counter(); feature_columns: list[str] = []
    try:
        for part, source in enumerate(task.sources, start=1):
            for raw in pd.read_csv(source.path, dtype=str, keep_default_na=False, chunksize=chunk_rows, low_memory=False):
                prepared = prepare(raw, task, context, rows, part); table = pa.Table.from_pandas(prepared, preserve_index=False)
                if writer is None:
                    writer = pq.ParquetWriter(temporary, table.schema, compression="zstd")
                    feature_columns = [name for name in table.schema.names if name not in METADATA]
                elif table.schema != writer.schema:
                    table = table.cast(writer.schema)
                writer.write_table(table, row_group_size=chunk_rows); rows += len(prepared); groups += 1
                labels.update(prepared["row_label"].astype(str)); provenances.update(prepared["provenance"].astype(str)); phases.update(prepared["phase"].astype(str))
                snapshots.append(dataclasses.asdict(guard(args, root)))
        if writer is None:
            raise ValueError("nenhuma linha de fonte")
        if task.condition == "attack_present" and labels["attack"] == 0:
            raise ValueError("regra restritiva não produziu linhas positivas")
        if task.condition == "benign_control" and labels["benign"] == 0:
            raise ValueError("intervalo benigno não produziu linhas incluídas")
        writer.close(); writer = None; os.replace(temporary, destination)
    except Exception:
        if writer is not None: writer.close()
        temporary.unlink(missing_ok=True); raise
    output = {"path": portable(destination), "bytes": destination.stat().st_size, "sha256": sha(destination),
              "rows": rows, "row_groups": groups, "schema": pq.ParquetFile(destination).schema_arrow.names,
              "feature_columns": feature_columns, "label_counts": dict(sorted(labels.items())),
              "provenance_counts": dict(sorted(provenances.items())), "phase_counts": dict(sorted(phases.items()))}
    return {"schema_version": 1, "identity": task.identity, "status": "completed", "condition": task.condition,
            "extractor": task.extractor, "attack_id": task.attack_id, "family_id": task.family_id,
            "service_id": task.service_id, "benign_profile": task.benign_profile, "level": "L1", "run_id": task.run_id,
            "eligibility_decision": task.eligibility_decision, "rule_group": task.rule_group,
            "rule_identity": task.rule_identity, "rule_sha256": task.rule_sha256,
            "interpretation": "tcp_subset_only" if task.eligibility_decision.startswith("partial_protocol") else "full_declared_transport_support",
            "plan_sha256": plan_sha, "rules_sha256": EXPECTED[RULES], "mechanism_sha256": mechanism_sha,
            "sources": source_manifest(task), "timing_path": portable(task.timing_path), "timing_sha256": task.timing_sha256,
            "aggregation": context, "output": output, "guard_snapshots": snapshots,
            "elapsed_seconds": round(time.perf_counter() - started, 6), "finished_at_utc": common.utc_now()}


def configure(args: argparse.Namespace, plan: dict[str, Any]) -> int:
    for name, value in plan["guardrails"].items():
        if getattr(args, name) is None: setattr(args, name, float(value))
        if getattr(args, name) <= 0: raise ValueError(f"--{name.replace('_', '-')} deve ser positivo")
    chunk = args.chunk_rows or int(plan["feature_policy"]["chunk_rows"])
    if chunk < 1 or (args.limit is not None and args.limit < 1): raise ValueError("chunk/limit inválido")
    return chunk


def write_summary(root: Path, manifest: dict[str, Any], tasks: list[dict[str, str]], counts: Counter[str],
                  status: str, paused: Optional[common.GuardSnapshot]) -> None:
    common.atomic_json(root / "summary.json", {"schema_version": 1, "pipeline_id": manifest["pipeline_id"],
        "status": status, "planned_tasks": 378, "status_counts": dict(sorted(counts.items())), "tasks": tasks,
        "guard_snapshot": dataclasses.asdict(paused) if paused else None, "updated_at_utc": common.utc_now()})


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try:
        plan, rules, inventory = verify_contract(); tasks = build_tasks(rules, inventory); chunk_rows = configure(args, plan)
        for task in tasks: validate_task(task, hash_sources=True)
    except Exception as exc:
        print(f"[ERROR] preflight: {type(exc).__name__}: {exc}", file=sys.stderr); return 2
    direct_bytes = sum(item.path.stat().st_size for task in tasks if task.condition == "attack_present" and task.rule_group == "direct_tcp_flag_signature" for item in task.sources)
    aggregate_bytes = sum(item.path.stat().st_size for task in tasks if task.condition == "attack_present" and task.rule_group != "direct_tcp_flag_signature" for item in task.sources)
    benign_bytes = sum(item.path.stat().st_size for task in tasks if task.condition == "benign_control" for item in task.sources)
    io_bytes = direct_bytes + 2 * aggregate_bytes + benign_bytes
    low_minutes = io_bytes / (100 * 1024**2) / 60; high_minutes = io_bytes / (20 * 1024**2) / 60
    print(f"Plan: 378 Parquets (189 ataques + 189 controles); entrada={((direct_bytes+aggregate_bytes+benign_bytes)/1024**3):.2f} GiB.")
    print(f"Estimativa de leitura/escrita: {io_bytes/1024**3:.2f} GiB; faixa de I/O bruto ~{low_minutes:.0f}-{high_minutes:.0f} min, sem incluir CPU/Parquet.")
    print("Proteção: somente L1/run01-run03; a interface não expõe validação nem teste.")
    root = args.output_dir.resolve(); snapshot = common.guard_snapshot(args, root)
    if not snapshot.ok: print(f"[PAUSED] {snapshot.reason}", file=sys.stderr); return common.PAUSED_EXIT_CODE
    if args.dry_run:
        print(f"[DRY-RUN] preflight aprovado; tarefas={len(tasks)}; livres={snapshot.free_gib:.1f} GiB; carga1={snapshot.load1:.2f}.")
        return 0
    root.mkdir(parents=True, exist_ok=True); lock_handle = (root / ".lock").open("w", encoding="utf-8")
    try: fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError: print(f"[ERROR] outro materializador usa {root}", file=sys.stderr); return 2
    mechanism_sha, plan_sha = sha(Path(__file__)), EXPECTED[PLAN]
    manifest = {"schema_version": 1, "pipeline_id": plan["plan_id"], "plan_sha256": plan_sha,
                "rules_sha256": EXPECTED[RULES], "inventory_sha256": EXPECTED[INVENTORY],
                "mechanism_sha256": mechanism_sha, "chunk_rows": chunk_rows, "planned_tasks": 378,
                "attack_tasks": 189, "benign_tasks": 189, "guardrails": plan["guardrails"],
                "test_protection": plan["test_protection"]}
    manifest_path = root / "manifest.json"
    if manifest_path.exists():
        previous_manifest = load(manifest_path)
        comparable_previous = {key: value for key, value in previous_manifest.items() if key != "mechanism_sha256"}
        comparable_current = {key: value for key, value in manifest.items() if key != "mechanism_sha256"}
        previous_mechanism = previous_manifest.get("mechanism_sha256")
        if comparable_previous != comparable_current or previous_mechanism not in ({mechanism_sha} | COMPATIBLE_PREVIOUS_MECHANISMS):
            print("[ERROR] manifesto divergente; use outro diretório ou restaure o mecanismo", file=sys.stderr); return 2
        if previous_mechanism != mechanism_sha:
            print(f"[migration] mecanismo compatível: {previous_mechanism} -> {mechanism_sha}", flush=True)
    common.atomic_json(manifest_path, manifest)
    counts: Counter[str] = Counter(); records: list[dict[str, str]] = []; executed = 0; paused = None
    for index, task in enumerate(tasks, start=1):
        path = report_path(root, task)
        if not args.rerun_completed and valid_report(path, task, mechanism_sha, plan_sha):
            counts["skipped_valid"] += 1; records.append({"identity": task.identity, "status": "skipped_valid"})
            print(f"[{index}/378] SKIP {task.identity}", flush=True); continue
        if args.limit is not None and executed >= args.limit:
            counts["deferred"] += 1; records.append({"identity": task.identity, "status": "deferred"}); continue
        executed += 1; print(f"[{index}/378] RUN {task.identity}", flush=True)
        try:
            record = materialize(args, root, task, plan, chunk_rows, mechanism_sha, plan_sha)
            common.atomic_json(path, record); counts["completed"] += 1
            records.append({"identity": task.identity, "status": "completed"})
            print(f"  -> rows={record['output']['rows']} labels={record['output']['label_counts']}", flush=True)
        except common.GuardrailTriggered as exc:
            paused = exc.snapshot; counts["paused_guardrail"] += 1
            records.append({"identity": task.identity, "status": "paused_guardrail"})
            print(f"  -> PAUSED: {paused.reason}", file=sys.stderr, flush=True); break
        except Exception as exc:
            common.atomic_json(path, {"schema_version": 1, "identity": task.identity, "status": "failed",
                "error": f"{type(exc).__name__}: {exc}", "plan_sha256": plan_sha,
                "mechanism_sha256": mechanism_sha, "finished_at_utc": common.utc_now()})
            counts["failed"] += 1; records.append({"identity": task.identity, "status": "failed"})
            print(f"  -> FAILED: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            if args.fail_fast: break
    status = "paused_guardrail" if paused else "failed" if counts["failed"] else "partial" if counts["deferred"] else "completed"
    write_summary(root, manifest, records, counts, status, paused)
    print(f"[runner] state={status} completed={counts['completed'] + counts['skipped_valid']}/378")
    return common.PAUSED_EXIT_CODE if paused else 1 if counts["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
