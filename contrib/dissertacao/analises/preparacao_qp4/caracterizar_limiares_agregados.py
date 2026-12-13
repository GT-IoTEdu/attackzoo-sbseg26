#!/usr/bin/env python3
"""Characterize frozen restrictive-label aggregation thresholds on development data."""

from __future__ import annotations

import argparse
import csv
import dataclasses
import datetime as dt
import fcntl
import hashlib
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Sequence
from zoneinfo import ZoneInfo


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
ATTACKZOO_ROOT = WORKSPACE_ROOT / "attackzoo-sbseg26"
DEFAULT_PLAN = SCRIPT_DIR / "plano_limiares_agregados_v1.json"
DEFAULT_MATRIX = SCRIPT_DIR / "matriz_elegibilidade_rotulagem_restritiva_v1.csv"
DEFAULT_OUTPUT = SCRIPT_DIR / "limiares_agregados_restritivos_v1.json"
DEFAULT_NTL_FULL = (
    OVERLEAF_ROOT / "analises" / "ntlflowlyzer" / "execucoes" / "ntlflowlyzer_l1_development"
)
DEFAULT_LOCK = SCRIPT_DIR / "execucoes" / ".caracterizacao_limiares.lock"
LOCAL_TIMEZONE = ZoneInfo("America/Sao_Paulo")
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")
ATTACKS = ("recon_port_scanner_aggressive", "bf_ssh")
PAUSED_EXIT_CODE = 75


@dataclasses.dataclass(frozen=True)
class GuardLimits:
    max_output_gib: float
    min_free_gib: float
    max_load1: float
    min_available_memory_gib: float
    max_used_memory_percent: float
    max_process_rss_gib: float


@dataclasses.dataclass(frozen=True)
class Case:
    case_id: str
    attack_id: str
    extractor: str
    condition: str
    run_id: str
    profile: str | None
    service: str
    source: Path
    timing_source: Path
    active_start_epoch: float
    active_end_epoch: float
    target_ip: str
    target_port: int | None


@dataclasses.dataclass
class Window:
    destination_ports: set[int] = dataclasses.field(default_factory=set)
    protocols: set[str] = dataclasses.field(default_factory=set)
    connection_starts: set[tuple[str, ...]] = dataclasses.field(default_factory=set)

    def metrics(self) -> dict[str, int]:
        return {
            "distinct_destination_ports": len(self.destination_ports),
            "ip_protocol_diversity": len(self.protocols),
            "connection_starts": len(self.connection_starts),
        }


class GuardrailTriggered(RuntimeError):
    def __init__(self, snapshot: dict[str, Any]):
        super().__init__(str(snapshot["reason"]))
        self.snapshot = snapshot


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attackzoo-root", type=Path, default=ATTACKZOO_ROOT)
    parser.add_argument("--plan", type=Path, default=DEFAULT_PLAN)
    parser.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--ntl-full-dir", type=Path, default=DEFAULT_NTL_FULL)
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def read_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def atomic_json(path: Path, value: dict[str, Any]) -> None:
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


def portable_path(path: Path) -> str:
    return Path(os.path.relpath(path.resolve(), OVERLEAF_ROOT)).as_posix()


def command_output(command: Sequence[str]) -> str | None:
    try:
        completed = subprocess.run(
            list(command), capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    output = (completed.stdout or completed.stderr).strip()
    return output.splitlines()[0] if completed.returncode == 0 and output else None


def parse_epoch(value: str) -> float:
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def parse_ntl_epoch(value: str) -> float:
    parsed = dt.datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=LOCAL_TIMEZONE)
    return parsed.timestamp()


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
    used = 100.0 * max(0, total - available) / total if total else float("nan")
    return available / 1024**3, used


def process_rss_gib() -> float:
    status = Path(f"/proc/{os.getpid()}/status")
    for line in status.read_text(encoding="utf-8").splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) * 1024 / 1024**3
    return float("nan")


def guard_snapshot(limits: GuardLimits, output: Path) -> dict[str, Any]:
    anchor = output.parent
    while not anchor.exists() and anchor != anchor.parent:
        anchor = anchor.parent
    usage = shutil.disk_usage(anchor)
    load1, load5, load15 = os.getloadavg()
    available, used = host_memory()
    output_bytes = output.stat().st_size if output.is_file() else 0
    snapshot: dict[str, Any] = {
        "timestamp_utc": utc_now(),
        "output_bytes": output_bytes,
        "output_gib": output_bytes / 1024**3,
        "max_output_gib": limits.max_output_gib,
        "free_gib": usage.free / 1024**3,
        "min_free_gib": limits.min_free_gib,
        "load1": load1,
        "load5": load5,
        "load15": load15,
        "max_load1": limits.max_load1,
        "available_memory_gib": available,
        "min_available_memory_gib": limits.min_available_memory_gib,
        "used_memory_percent": used,
        "max_used_memory_percent": limits.max_used_memory_percent,
        "process_rss_gib": process_rss_gib(),
        "max_process_rss_gib": limits.max_process_rss_gib,
        "ok": True,
        "reason": "",
    }
    checks = (
        (snapshot["output_gib"] > limits.max_output_gib, "output size limit exceeded"),
        (snapshot["free_gib"] < limits.min_free_gib, "minimum free space violated"),
        (snapshot["load1"] > limits.max_load1, "one-minute load limit exceeded"),
        (
            snapshot["available_memory_gib"] < limits.min_available_memory_gib,
            "minimum available memory violated",
        ),
        (snapshot["used_memory_percent"] > limits.max_used_memory_percent, "host memory limit exceeded"),
        (snapshot["process_rss_gib"] > limits.max_process_rss_gib, "process RSS limit exceeded"),
    )
    for violated, reason in checks:
        if violated:
            snapshot["ok"] = False
            snapshot["reason"] = reason
            break
    return snapshot


def enforce_guard(limits: GuardLimits, output: Path) -> dict[str, Any]:
    snapshot = guard_snapshot(limits, output)
    if not snapshot["ok"]:
        raise GuardrailTriggered(snapshot)
    return snapshot


def parse_hook_endpoint(meta: dict[str, Any]) -> tuple[str, int | None]:
    hook = str(meta.get("attack_start_hook", ""))
    tokens = shlex.split(hook)
    if "--target" not in tokens:
        raise ValueError("attack_start_hook has no --target")
    target = tokens[tokens.index("--target") + 1]
    port = int(tokens[tokens.index("--port") + 1]) if "--port" in tokens else None
    return target, port


def attack_case(
    attackzoo: Path,
    ntl_full: Path,
    ntl_partial: Path,
    attack_id: str,
    extractor: str,
    service: str,
    run_id: str,
) -> Case:
    campaign = attackzoo / "experiments" / "all_5runs_4levels"
    timing = campaign / attack_id / attack_id / "L1" / run_id / "meta.json"
    meta = read_json(timing)
    start = parse_epoch(str(meta["started_at_utc"])) + float(meta["warmup_s"])
    end = start + float(meta["attack_s"])
    target, port = parse_hook_endpoint(meta)
    if extractor == "ntlflowlyzer":
        root = ntl_partial if attack_id == "recon_port_scanner_aggressive" else ntl_full
        source = root / "csvs" / run_id / (
            f"ntlflowlyzer-{service}-{attack_id}-L1-{run_id}.csv"
        )
    else:
        source = campaign / attack_id / "features" / (
            f"{extractor}-{service}-{attack_id}-L1-{run_id}.csv"
        )
    return Case(
        case_id=f"attack:{attack_id}:{extractor}:L1:{run_id}",
        attack_id=attack_id,
        extractor=extractor,
        condition="attack_present",
        run_id=run_id,
        profile=None,
        service=service,
        source=source,
        timing_source=timing,
        active_start_epoch=start,
        active_end_epoch=end,
        target_ip=target,
        target_port=port,
    )


def benign_case(
    attackzoo: Path,
    attack_id: str,
    extractor: str,
    service: str,
    profile: str,
    run_id: str,
) -> Case:
    campaign = attackzoo / "experiments" / "benign_campaign_v1"
    timing = campaign / service / profile / run_id / "report.json"
    report = read_json(timing)
    timing_seconds = report["timing_seconds"]
    start = parse_epoch(str(report["started_at_utc"])) + float(timing_seconds["warmup"])
    end = start + float(timing_seconds["active"])
    target = report["target"]
    source = campaign / "features_v1" / extractor / service / profile / f"{run_id}.csv"
    return Case(
        case_id=f"benign:{service}:{profile}:{extractor}:{run_id}",
        attack_id=attack_id,
        extractor=extractor,
        condition="benign_control",
        run_id=run_id,
        profile=profile,
        service=service,
        source=source,
        timing_source=timing,
        active_start_epoch=start,
        active_end_epoch=end,
        target_ip=str(target["ip"]),
        target_port=int(report["server_port"]),
    )


def build_cases(
    attackzoo: Path,
    ntl_full: Path,
    ntl_partial: Path,
    plan: dict[str, Any],
    attack_id: str,
    extractor: str,
) -> list[Case]:
    scope = plan["scope"]
    service = str(plan["rules"][attack_id]["service"])
    cases = [
        attack_case(attackzoo, ntl_full, ntl_partial, attack_id, extractor, service, run_id)
        for run_id in scope["development_runs"]
    ]
    cases.extend(
        benign_case(attackzoo, attack_id, extractor, service, profile, run_id)
        for profile in scope["benign_profiles"]
        for run_id in scope["development_runs"]
    )
    return cases


def text_value(row: dict[str, str], *names: str) -> str:
    for name in names:
        value = row.get(name, "")
        if value != "":
            return value
    return ""


def protocol_name(value: str) -> str:
    return {"1": "ICMP", "6": "TCP", "17": "UDP", "58": "ICMPV6"}.get(value, f"IP_{value}")


def packet_is_syn_start(flags: str) -> bool:
    try:
        numeric = int(flags, 0)
        return bool(numeric & 0x02) and not bool(numeric & 0x10)
    except ValueError:
        symbolic = flags.upper()
        return "S" in symbolic and "A" not in symbolic


def window_count(case: Case, seconds: int) -> int:
    return max(1, int(math.ceil((case.active_end_epoch - case.active_start_epoch) / seconds)))


def bucket_index(case: Case, epoch: float, seconds: int, count: int) -> int | None:
    if epoch < case.active_start_epoch or epoch >= case.active_end_epoch:
        return None
    return min(int((epoch - case.active_start_epoch) // seconds), count - 1)


def characterize_case(case: Case, seconds: int) -> tuple[list[dict[str, int]], int, int]:
    count = window_count(case, seconds)
    windows = [Window() for _ in range(count)]
    rows_read = 0
    rows_active = 0
    with case.source.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise ValueError(f"CSV has no header: {case.source}")
        for row in reader:
            rows_read += 1
            if case.extractor == "ntlflowlyzer":
                epoch = parse_ntl_epoch(text_value(row, "timestamp"))
            else:
                epoch = float(text_value(row, "frame.time_epoch", "time_epoch"))
            index = bucket_index(case, epoch, seconds, count)
            if index is None:
                continue
            rows_active += 1
            window = windows[index]
            if case.extractor == "ntlflowlyzer":
                src_ip = text_value(row, "src_ip")
                dst_ip = text_value(row, "dst_ip")
                src_port = text_value(row, "src_port")
                dst_port = text_value(row, "dst_port")
                protocol = text_value(row, "protocol").upper()
                fwd_syn = float(text_value(row, "fwd_syn_flag_counts") or 0)
                if dst_ip != case.target_ip or protocol != "TCP" or fwd_syn < 1:
                    continue
                if case.attack_id == "recon_port_scanner_aggressive":
                    if dst_port:
                        window.destination_ports.add(int(float(dst_port)))
                elif case.target_port is not None and int(float(dst_port)) == case.target_port:
                    window.connection_starts.add(
                        (text_value(row, "flow_id"), src_ip, src_port, dst_ip, dst_port)
                    )
                continue

            src_ip = text_value(row, "ip.src", "ip_src")
            dst_ip = text_value(row, "ip.dst", "ip_dst")
            if dst_ip != case.target_ip:
                continue
            ip_protocol = text_value(row, "ip.proto", "ip_proto")
            if case.attack_id == "recon_port_scanner_aggressive":
                if ip_protocol:
                    window.protocols.add(protocol_name(ip_protocol))
                dst_port = text_value(row, "tcp.dstport", "udp.dstport", "dst_port")
                if dst_port:
                    window.destination_ports.add(int(float(dst_port)))
            else:
                dst_port = text_value(row, "tcp.dstport", "dst_port")
                flags = text_value(row, "tcp.flags", "tcp_flags")
                if (
                    case.target_port is not None
                    and dst_port
                    and int(float(dst_port)) == case.target_port
                    and packet_is_syn_start(flags)
                ):
                    window.connection_starts.add(
                        (src_ip, text_value(row, "tcp.srcport", "src_port"), dst_ip, dst_port)
                    )
    return [window.metrics() for window in windows], rows_read, rows_active


def component_names(attack_id: str, extractor: str) -> tuple[str, ...]:
    if attack_id == "bf_ssh":
        return ("connection_starts",)
    if extractor == "ntlflowlyzer":
        return ("distinct_destination_ports",)
    return ("distinct_destination_ports", "ip_protocol_diversity")


def is_positive(
    attack_id: str,
    extractor: str,
    metrics: dict[str, int],
    thresholds: dict[str, int],
) -> bool:
    if attack_id == "bf_ssh":
        return metrics["connection_starts"] >= thresholds["connection_starts"]
    port_positive = metrics["distinct_destination_ports"] >= thresholds["distinct_destination_ports"]
    if extractor == "ntlflowlyzer":
        return port_positive
    protocol_positive = metrics["ip_protocol_diversity"] >= thresholds["ip_protocol_diversity"]
    return port_positive or protocol_positive


def characterize_pair(
    cases: list[Case],
    attack_id: str,
    extractor: str,
    candidate_windows: Iterable[int],
    limits: GuardLimits,
    output: Path,
) -> dict[str, Any]:
    components = component_names(attack_id, extractor)
    missing = sorted(
        portable_path(case.source)
        for case in cases
        if not case.source.is_file() or case.source.stat().st_size == 0
    )
    inputs = [
        {
            "case_id": case.case_id,
            "condition": case.condition,
            "run_id": case.run_id,
            "profile": case.profile,
            "source": portable_path(case.source),
            "source_bytes": case.source.stat().st_size,
            "source_sha256": sha256_file(case.source),
            "timing_source": portable_path(case.timing_source),
            "timing_source_sha256": sha256_file(case.timing_source),
        }
        for case in cases
        if case.source.is_file() and case.source.stat().st_size > 0
    ]
    base = {
        "attack_id": attack_id,
        "extractor": extractor,
        "sample_unit": {
            "tshark": "captured_frame",
            "scapy": "parsed_packet",
            "ntlflowlyzer": "flow_record",
        }[extractor],
        "components": list(components),
        "inputs": inputs,
        "missing_inputs": missing,
    }
    if missing:
        return {
            **base,
            "status": "blocked_missing_input",
            "interpretation": (
                "TCP subset only; UDP/ICMP are structurally absent."
                if attack_id == "recon_port_scanner_aggressive" and extractor == "ntlflowlyzer"
                else None
            ),
        }

    candidates: list[dict[str, Any]] = []
    selected: dict[str, Any] | None = None
    for seconds in candidate_windows:
        windows_by_case: dict[str, list[dict[str, int]]] = {}
        row_counts: dict[str, dict[str, int]] = {}
        for case in cases:
            enforce_guard(limits, output)
            metrics, rows_read, rows_active = characterize_case(case, seconds)
            windows_by_case[case.case_id] = metrics
            row_counts[case.case_id] = {"rows_read": rows_read, "rows_in_active_phase": rows_active}

        benign_windows = [
            metrics
            for case in cases
            if case.condition == "benign_control"
            for metrics in windows_by_case[case.case_id]
        ]
        thresholds = {
            component: max((window[component] for window in benign_windows), default=0) + 1
            for component in components
        }
        benign_positive = sum(
            is_positive(attack_id, extractor, metrics, thresholds) for metrics in benign_windows
        )
        attack_case_maxima: dict[str, dict[str, int]] = {}
        detected_runs: list[str] = []
        positive_windows_by_run: dict[str, int] = {}
        for case in cases:
            if case.condition != "attack_present":
                continue
            case_windows = windows_by_case[case.case_id]
            attack_case_maxima[case.run_id] = {
                component: max(window[component] for window in case_windows)
                for component in components
            }
            positives = sum(
                is_positive(attack_id, extractor, metrics, thresholds) for metrics in case_windows
            )
            positive_windows_by_run[case.run_id] = positives
            if positives:
                detected_runs.append(case.run_id)
        attack_runs = [case.run_id for case in cases if case.condition == "attack_present"]
        viable = benign_positive == 0 and sorted(detected_runs) == sorted(attack_runs)
        candidate = {
            "window_seconds": seconds,
            "thresholds": thresholds,
            "benign_component_maxima": {
                component: max((window[component] for window in benign_windows), default=0)
                for component in components
            },
            "benign_windows": len(benign_windows),
            "benign_positive_windows": benign_positive,
            "attack_case_maxima": attack_case_maxima,
            "attack_positive_windows_by_run": positive_windows_by_run,
            "attack_runs_detected": sorted(detected_runs),
            "attack_runs_required": sorted(attack_runs),
            "viable": viable,
            "row_counts": row_counts,
        }
        candidates.append(candidate)
        if viable and selected is None:
            selected = candidate

    if selected is None:
        return {**base, "status": "no_separating_candidate", "candidates": candidates}

    if attack_id == "bf_ssh":
        predicate = "connection_starts >= connection_threshold"
        fields = {
            "tshark": ["frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.flags"],
            "scapy": ["time_epoch", "ip_src", "ip_dst", "src_port", "dst_port", "tcp_flags"],
            "ntlflowlyzer": ["timestamp", "flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "fwd_syn_flag_counts"],
        }[extractor]
        rationale = (
            "The smallest development-only threshold above every matched benign SSH window "
            "still identifies all three Hydra runs."
        )
    elif extractor == "ntlflowlyzer":
        predicate = "distinct_destination_ports >= port_threshold"
        fields = ["timestamp", "src_ip", "dst_ip", "dst_port", "protocol", "fwd_syn_flag_counts"]
        rationale = (
            "The TCP-only flow track separates multi-port scanning from matched HTTP controls; "
            "UDP/ICMP and protocol diversity remain explicitly unavailable."
        )
    else:
        predicate = (
            "distinct_destination_ports >= port_threshold OR "
            "ip_protocol_diversity >= protocol_threshold"
        )
        fields = {
            "tshark": ["frame.time_epoch", "ip.src", "ip.dst", "ip.proto", "tcp.dstport", "udp.dstport"],
            "scapy": ["time_epoch", "ip_src", "ip_dst", "ip_proto", "dst_port"],
        }[extractor]
        rationale = (
            "The multi-port trigger captures the main Nmap burst and the protocol-diversity "
            "trigger retains auxiliary probes; both limits are one above matched benign maxima."
        )
    return {
        **base,
        "status": "frozen",
        "window": {"type": "fixed_non_overlapping", "unit": "seconds", "value": selected["window_seconds"]},
        "thresholds": selected["thresholds"],
        "predicate": predicate,
        "fields": fields,
        "rationale": rationale,
        "interpretation": (
            "tcp_subset_only"
            if attack_id == "recon_port_scanner_aggressive" and extractor == "ntlflowlyzer"
            else "full_declared_transport_support"
        ),
        "selection_evidence": selected,
        "candidates": candidates,
    }


def validate_plan(plan: dict[str, Any]) -> None:
    scope = plan.get("scope", {})
    if scope.get("development_runs") != ["run01", "run02", "run03"]:
        raise ValueError("plan must use exactly run01-run03 as development runs")
    if tuple(scope.get("attacks", [])) != ATTACKS:
        raise ValueError(f"plan attacks must be {ATTACKS}")
    if tuple(scope.get("extractors", [])) != EXTRACTORS:
        raise ValueError(f"plan extractors must be {EXTRACTORS}")
    candidates = plan.get("aggregation", {}).get("candidate_window_seconds")
    if candidates != sorted(set(candidates or [])) or not candidates:
        raise ValueError("candidate windows must be a non-empty strictly ordered set")
    timestamps = plan.get("timestamp_interpretation", {})
    if timestamps.get("ntlflowlyzer_naive_timestamp_timezone") != LOCAL_TIMEZONE.key:
        raise ValueError(
            "plan NTLFlowLyzer timestamp timezone must match the frozen local timezone"
        )
    protection = plan.get("protection", {})
    if protection != {
        "development_only": True,
        "validation_run_used": False,
        "protected_test_run_used": False,
        "classifier_metrics_used": False,
    }:
        raise ValueError("test-protection block is not frozen as required")


def validate_matrix(matrix_path: Path) -> None:
    expected = {
        ("recon_port_scanner_aggressive", "tshark"): "eligible_after_aggregation",
        ("recon_port_scanner_aggressive", "scapy"): "eligible_after_aggregation",
        (
            "recon_port_scanner_aggressive",
            "ntlflowlyzer",
        ): "partial_protocol_after_reextraction_and_aggregation",
        ("bf_ssh", "tshark"): "eligible_after_aggregation",
        ("bf_ssh", "scapy"): "eligible_after_aggregation",
        ("bf_ssh", "ntlflowlyzer"): "eligible_after_aggregation",
    }
    with matrix_path.open(encoding="utf-8", newline="") as handle:
        observed = {
            (row["attack_id"], row["extractor"]): row["decision"]
            for row in csv.DictReader(handle)
            if row.get("attack_id") in ATTACKS and row.get("extractor") in EXTRACTORS
        }
    if observed != expected:
        raise ValueError("restrictive eligibility matrix does not admit the frozen six pairs")


def guard_limits(plan: dict[str, Any]) -> GuardLimits:
    guard = plan["guardrails"]
    limits = GuardLimits(**guard)
    if any(value <= 0 for value in dataclasses.astuple(limits)):
        raise ValueError("all guardrail values must be positive")
    return limits


def compute_result(args: argparse.Namespace, generated_at: str | None = None) -> dict[str, Any]:
    attackzoo = args.attackzoo_root.resolve()
    plan_path = args.plan.resolve()
    matrix_path = args.matrix.resolve()
    output = args.output.resolve()
    ntl_full = args.ntl_full_dir.resolve()
    plan = read_json(plan_path)
    validate_plan(plan)
    validate_matrix(matrix_path)
    limits = guard_limits(plan)
    ntl_partial = (
        OVERLEAF_ROOT / str(plan["ntlflowlyzer_partial_input"]["output_directory"])
    ).resolve()
    enforce_guard(limits, output)

    results: list[dict[str, Any]] = []
    candidate_windows = plan["aggregation"]["candidate_window_seconds"]
    for attack_id in ATTACKS:
        for extractor in EXTRACTORS:
            cases = build_cases(attackzoo, ntl_full, ntl_partial, plan, attack_id, extractor)
            results.append(
                characterize_pair(
                    cases, attack_id, extractor, candidate_windows, limits, output
                )
            )
    final_guard = enforce_guard(limits, output)
    statuses: dict[str, int] = defaultdict(int)
    for result in results:
        statuses[str(result["status"])] += 1
    complete = statuses.get("frozen", 0) == len(ATTACKS) * len(EXTRACTORS)
    return {
        "schema_version": 1,
        "result_id": "qp4_restrictive_aggregation_thresholds_v1",
        "status": "complete" if complete else "incomplete",
        "generated_at_utc": generated_at or utc_now(),
        "method": {
            "plan": portable_path(plan_path),
            "plan_sha256": sha256_file(plan_path),
            "mechanism": portable_path(Path(__file__)),
            "mechanism_sha256": sha256_file(Path(__file__)),
            "matrix": portable_path(matrix_path),
            "matrix_sha256": sha256_file(matrix_path),
            "attackzoo_revision": command_output(("git", "-C", str(attackzoo), "rev-parse", "HEAD")),
            "overleaf_parent_revision": command_output(("git", "-C", str(OVERLEAF_ROOT), "rev-parse", "HEAD")),
        },
        "scope": plan["scope"],
        "selection_policy": plan["aggregation"],
        "timestamp_interpretation": plan["timestamp_interpretation"],
        "status_counts": dict(sorted(statuses.items())),
        "rules": results,
        "guardrails": {
            "limits": dataclasses.asdict(limits),
            "final_snapshot": final_guard,
        },
        "test_protection": {
            "development_runs": ["run01", "run02", "run03"],
            "validation_run_accessed": False,
            "protected_test_run_accessed": False,
        },
    }


def acquire_lock() -> Any:
    DEFAULT_LOCK.parent.mkdir(parents=True, exist_ok=True)
    handle = DEFAULT_LOCK.open("a+", encoding="utf-8")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        handle.close()
        raise RuntimeError("another threshold characterization is already running") from exc
    return handle


def dry_run(args: argparse.Namespace) -> int:
    plan = read_json(args.plan.resolve())
    validate_plan(plan)
    validate_matrix(args.matrix.resolve())
    ntl_partial = (
        OVERLEAF_ROOT / str(plan["ntlflowlyzer_partial_input"]["output_directory"])
    ).resolve()
    pairs: list[dict[str, Any]] = []
    for attack_id in ATTACKS:
        for extractor in EXTRACTORS:
            cases = build_cases(
                args.attackzoo_root.resolve(),
                args.ntl_full_dir.resolve(),
                ntl_partial,
                plan,
                attack_id,
                extractor,
            )
            missing = [portable_path(case.source) for case in cases if not case.source.is_file()]
            pairs.append(
                {
                    "attack_id": attack_id,
                    "extractor": extractor,
                    "cases": len(cases),
                    "missing_inputs": missing,
                    "ready": not missing,
                }
            )
    print(json.dumps({"plan_id": plan["plan_id"], "pairs": pairs}, indent=2, sort_keys=True))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if args.dry_run:
        try:
            return dry_run(args)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2
    try:
        lock = acquire_lock()
    except (OSError, RuntimeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    try:
        result = compute_result(args)
        atomic_json(args.output.resolve(), result)
    except GuardrailTriggered as exc:
        atomic_json(
            args.output.resolve(),
            {
                "schema_version": 1,
                "result_id": "qp4_restrictive_aggregation_thresholds_v1",
                "status": "paused_guardrail",
                "generated_at_utc": utc_now(),
                "guardrail": exc.snapshot,
            },
        )
        print(f"[PAUSED] {exc}", file=sys.stderr)
        return PAUSED_EXIT_CODE
    except (OSError, ValueError, KeyError, csv.Error, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    finally:
        lock.close()
    print(
        f"[characterization] status={result['status']} "
        f"frozen={result['status_counts'].get('frozen', 0)}/6 output={args.output}",
        flush=True,
    )
    return 0 if result["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
