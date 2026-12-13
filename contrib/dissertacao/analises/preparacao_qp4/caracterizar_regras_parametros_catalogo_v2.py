#!/usr/bin/env python3
"""Caracteriza as 63 regras restritivas do catálogo v2 somente em desenvolvimento."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import fcntl
import hashlib
import ipaddress
import json
import math
import os
import re
import shlex
import shutil
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence
from zoneinfo import ZoneInfo


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WORKSPACE = ROOT.parent
CAMPAIGN = WORKSPACE / "attackzoo-sbseg26/experiments/all_5runs_4levels"
PLAN = HERE / "plano_regras_parametros_restritivos_catalogo_v2.json"
INVENTORY = HERE / "inventario_fontes_regras_parametros_catalogo_v2.json"
INVENTORY_AUDIT = HERE / "resultado_auditoria_inventario_fontes_regras_parametros_catalogo_v2.json"
LEGACY = HERE / "limiares_agregados_restritivos_v1.json"
PARTIAL_DIR = ROOT / "analises/ntlflowlyzer/execucoes/ntlflowlyzer_partial_catalog_v2_development"
OUTPUT = HERE / "regras_parametros_restritivos_catalogo_v2.json"
CACHE_DIR = HERE / "execucoes/caracterizacao_regras_parametros_catalogo_v2"
LOCK = CACHE_DIR / "runner.lock"
RUNS = ("run01", "run02", "run03")
PROFILES = ("low", "medium", "high")
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")
WINDOWS = (1, 2, 5, 10, 20)
TZ = ZoneInfo("America/Sao_Paulo")
EXPECTED = {
    PLAN: "f95fd491f80a96b957effb8d0c651205bbd959d3ad64eb07ac9f06b4fb4bc7e4",
    INVENTORY: "70c85bfc932fff3ff2a50d7b361b7448638bfc04b74f8b12799058c98db4229a",
    INVENTORY_AUDIT: "2a3fb59a859fa6290645b90153c4170e96eb9d5296336e3904cef17b73d46de1",
    LEGACY: "776eaf956293ad9dbcb931ab71735efc2becf84c6c5649a3cda6a9e405ed60f9",
}
GIB = 1024**3
DIRECT_FLAGS = {
    "dos_fin_flood": (0x01, "fwd_fin_flag_counts"),
    "dos_psh_flood": (0x08, "fwd_psh_flag_counts"),
    "dos_rst_flood": (0x04, "fwd_rst_flag_counts"),
}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def read_json(path: Path) -> dict[str, Any]:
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


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n"); handle.flush(); os.fsync(handle.fileno())
    temporary.replace(path)


def portable(path: Path) -> str:
    return Path(os.path.relpath(path.resolve(), ROOT)).as_posix()


def epoch(value: str, ntl: bool) -> float:
    if not ntl:
        return float(value)
    parsed = dt.datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=TZ)
    return parsed.timestamp()


def hook_target(hook: str) -> tuple[str, Optional[int]]:
    tokens = shlex.split(hook)
    target = tokens[tokens.index("--target") + 1]
    port = int(tokens[tokens.index("--port") + 1]) if "--port" in tokens else None
    return target, port


def guard(plan: dict[str, Any]) -> dict[str, Any]:
    limits = plan["guardrails"]
    mem: dict[str, int] = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        if ":" in line:
            key, value = line.split(":", 1); match = re.search(r"\d+", value)
            if match: mem[key] = int(match.group()) * 1024
    available = mem["MemAvailable"] / GIB
    used = 100 * (mem["MemTotal"] - mem["MemAvailable"]) / mem["MemTotal"]
    rss = 0
    for line in Path(f"/proc/{os.getpid()}/status").read_text().splitlines():
        if line.startswith("VmRSS:"): rss = int(line.split()[1]) * 1024 / GIB
    snapshot = {"checked_at_utc": now(), "free_gib": shutil.disk_usage(ROOT).free / GIB,
                "load1": os.getloadavg()[0], "available_memory_gib": available,
                "used_memory_percent": used, "process_rss_gib": rss, "violations": []}
    tests = ((snapshot["free_gib"] < limits["min_free_gib"], "min_free_gib"),
             (snapshot["load1"] > limits["max_load1"], "max_load1"),
             (available < limits["min_available_memory_gib"], "min_available_memory_gib"),
             (used > limits["max_used_memory_percent"], "max_used_memory_percent"),
             (rss > limits["max_process_rss_gib"], "max_process_rss_gib"),
             (OUTPUT.exists() and OUTPUT.stat().st_size > limits["max_output_gib"] * GIB, "max_output_gib"))
    snapshot["violations"] = [name for failed, name in tests if failed]
    if snapshot["violations"]: raise RuntimeError(f"guardrail: {snapshot['violations']}")
    return snapshot


def verify_contract() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    for path, expected in EXPECTED.items():
        actual = sha(path)
        if actual != expected: raise ValueError(f"hash congelado divergente: {path} ({actual})")
    plan, inventory, audit = read_json(PLAN), read_json(INVENTORY), read_json(INVENTORY_AUDIT)
    if audit.get("status") != "approved" or audit.get("summary", {}).get("checks_failed") != 0:
        raise ValueError("auditoria do inventário não aprovada")
    if tuple(plan["scope"]["development_runs"]) != RUNS or tuple(plan["scope"]["benign_profiles"]) != PROFILES:
        raise ValueError("split de desenvolvimento divergente")
    if tuple(plan["aggregation"]["candidate_window_seconds"]) != WINDOWS:
        raise ValueError("janelas candidatas divergentes")
    partial_audit = read_json(PARTIAL_DIR / "audit.json")
    if partial_audit.get("status") != "approved" or partial_audit.get("checks_passed") != 10:
        raise ValueError("seis reextrações parciais não estão auditadas")
    materializable = [p for p in inventory["attack_pairs"] if p["eligibility_decision"] != "structurally_unavailable_current_schema"]
    if len(materializable) != 63: raise ValueError("partição materializável não contém 63 pares")
    return plan, inventory, partial_audit


def resolve_attack_files(pair: dict[str, Any], case: dict[str, Any]) -> list[Path]:
    feature = case["feature"]
    if feature["status"] == "ready":
        paths = feature.get("paths") or [feature.get("path")]
        result = []
        for item in paths:
            path = Path(str(item))
            result.append((ROOT / path).resolve() if str(item).startswith(("analises/", "../")) else (CAMPAIGN / path).resolve())
        return result
    report = PARTIAL_DIR / "cases" / case["run_id"] / f"{pair['attack_id']}.json"
    wrapper = read_json(report)
    if wrapper.get("status") != "completed" or wrapper.get("interpretation") != "tcp_subset_only":
        raise ValueError(f"reextração parcial inválida: {pair['identity']}/{case['run_id']}")
    return [(ROOT / item["path"]).resolve() for item in wrapper["outputs"]]


def benign_index(inventory: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
    return {(case["service"], case["profile"], case["run_id"]): case for case in inventory["benign_cases"]}


def case_specs(pair: dict[str, Any], inventory: dict[str, Any]) -> list[dict[str, Any]]:
    specs = []
    for case in pair["cases"]:
        target_ip, target_port = hook_target(case["target"]["attack_start_hook"])
        start = dt.datetime.fromisoformat(case["timing"]["started_at_utc"]).timestamp() + case["timing"]["warmup_s"]
        specs.append({"id": f"attack:{case['run_id']}", "condition": "attack", "run_id": case["run_id"],
                      "profile": None, "files": resolve_attack_files(pair, case), "expected": case["feature"],
                      "start": start, "end": start + case["timing"]["attack_s"], "target_ip": target_ip,
                      "target_port": target_port, "timing_path": case["timing"]["path"],
                      "timing_sha256": case["timing"]["sha256"]})
    index = benign_index(inventory)
    for profile in PROFILES:
        for run_id in RUNS:
            case = index[(pair["matched_benign_service"], profile, run_id)]
            feature = case["features"].get(pair["extractor"])
            if not feature: raise ValueError(f"controle benigno ausente: {pair['identity']}/{profile}/{run_id}")
            start = dt.datetime.fromisoformat(case["timing"]["started_at_utc"]).timestamp() + case["timing"]["warmup"]
            specs.append({"id": f"benign:{profile}:{run_id}", "condition": "benign", "run_id": run_id,
                          "profile": profile, "files": [(ROOT / feature["path"]).resolve()], "expected": feature,
                          "start": start, "end": start + case["timing"]["active"],
                          "target_ip": case["target"]["ip"], "target_port": case["target"]["server_port"],
                          "timing_path": case["report"]["path"], "timing_sha256": case["report"]["sha256"]})
    return specs


def val(row: list[str], columns: dict[str, int], *names: str) -> str:
    for name in names:
        index = columns.get(name)
        if index is not None and index < len(row) and row[index] != "": return row[index]
    return ""


def integer(value: str) -> Optional[int]:
    try: return int(float(value))
    except (ValueError, TypeError): return None


def flags(value: str) -> int:
    try: return int(value, 0)
    except ValueError:
        result = 0
        for letter, bit in (("F", 1), ("S", 2), ("R", 4), ("P", 8), ("A", 16), ("U", 32), ("E", 64), ("C", 128)):
            if letter in value.upper(): result |= bit
        return result


def components(group: str, extractor: str) -> tuple[str, ...]:
    if group == "connection_attempt_burst": return ("connection_starts",)
    if group == "short_connection_activity": return ("short_connection_starts",)
    if group == "slow_connection_pressure": return ("peak_open_connections",)
    if group == "volumetric_packet_rate": return ("target_rows",)
    if group == "fixed_size_datagram_flood": return ("modal_length_rows",)
    if group == "large_datagram_pressure": return ("large_datagram_rows",)
    if group == "destination_host_diversity": return ("distinct_destination_hosts",)
    if group == "destination_port_diversity":
        return ("distinct_destination_ports",) if extractor == "ntlflowlyzer" else ("distinct_destination_ports", "represented_protocol_diversity")
    if group == "service_enumeration_burst": return ("distinct_service_endpoints", "connection_starts")
    if group == "request_burst": return ("request_rows",)
    raise ValueError(f"grupo desconhecido: {group}")


def empty_state(group: str) -> dict[str, Any]:
    return {str(seconds): [defaultdict(Counter) for _ in range(math.ceil(20 / seconds))] for seconds in WINDOWS}


def direct_match(row: list[str], cols: dict[str, int], extractor: str, attack: str,
                 target_ip: str, target_port: int) -> bool:
    dst_ip = val(row, cols, "dst_ip", "ip.dst", "ip_dst")
    dst_port = integer(val(row, cols, "dst_port", "tcp.dstport"))
    if dst_ip != target_ip or dst_port != target_port: return False
    bit, ntl_field = DIRECT_FLAGS[attack]
    if extractor != "ntlflowlyzer":
        observed = flags(val(row, cols, "tcp.flags", "tcp_flags"))
        if attack == "dos_fin_flood": return observed == bit
        return bool(observed & bit) and not bool(observed & 0x10)
    if val(row, cols, "protocol").upper() != "TCP" or float(val(row, cols, ntl_field) or 0) <= 0: return False
    if attack != "dos_fin_flood": return float(val(row, cols, "fwd_ack_flag_counts") or 0) == 0
    others = ("fwd_fin_flag_counts", "fwd_psh_flag_counts", "fwd_urg_flag_counts", "fwd_ece_flag_counts",
              "fwd_syn_flag_counts", "fwd_ack_flag_counts", "fwd_cwr_flag_counts", "fwd_rst_flag_counts")
    return all(float(val(row, cols, name) or 0) == 0 for name in others if name != ntl_field)


def scan_case(pair: dict[str, Any], spec: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
    extractor, group, attack = pair["extractor"], pair["rule_group"], pair["attack_id"]
    direct = pair["eligibility_decision"] == "eligible_direct"
    states = empty_state(group) if not direct else {}
    rows_read = rows_active = matches = 0
    intervals: list[tuple[float, float, str]] = []
    open_connections: dict[str, float] = {}
    sources = []
    for path in spec["files"]:
        if not path.is_file() or path.stat().st_size == 0: raise ValueError(f"fonte ausente/vazia: {path}")
        sources.append({"path": portable(path), "bytes": path.stat().st_size, "sha256": sha(path)})
        with path.open(encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.reader(handle); header = next(reader, []); cols = {name: i for i, name in enumerate(header)}
            timestamp_name = "timestamp" if extractor == "ntlflowlyzer" else ("frame.time_epoch" if extractor == "tshark" else "time_epoch")
            if timestamp_name not in cols: raise ValueError(f"timestamp ausente: {path}")
            for row in reader:
                rows_read += 1
                try: stamp = epoch(row[cols[timestamp_name]], extractor == "ntlflowlyzer")
                except (ValueError, IndexError): continue
                if stamp < spec["start"] or stamp >= spec["end"]: continue
                rows_active += 1
                if direct:
                    matches += direct_match(row, cols, extractor, attack, spec["target_ip"], int(spec["target_port"]))
                    continue
                src = val(row, cols, "src_ip", "ip.src", "ip_src")
                dst = val(row, cols, "dst_ip", "ip.dst", "ip_dst")
                sport = integer(val(row, cols, "src_port", "tcp.srcport", "udp.srcport"))
                dport = integer(val(row, cols, "dst_port", "tcp.dstport", "udp.dstport"))
                proto_raw = val(row, cols, "protocol", "ip.proto", "ip_proto").upper()
                proto = {"1": "ICMP", "6": "TCP", "17": "UDP"}.get(proto_raw, proto_raw)
                flg = flags(val(row, cols, "tcp.flags", "tcp_flags"))
                if extractor == "ntlflowlyzer":
                    syn_start = float(val(row, cols, "fwd_syn_flag_counts") or 0) > 0
                    duration = float(val(row, cols, "duration") or 0)
                    identity = val(row, cols, "flow_id") or f"{src}:{sport}>{dst}:{dport}"
                else:
                    syn_start = bool(flg & 2) and not bool(flg & 16)
                    duration = 0.0
                    identity = f"{src}:{sport}>{dst}:{dport}"
                incoming = dst == spec["target_ip"]
                outgoing = src == spec["target_ip"]
                if group in {"short_connection_activity", "slow_connection_pressure"}:
                    if extractor == "ntlflowlyzer":
                        if incoming and dport == spec["target_port"] and proto == "TCP" and syn_start:
                            intervals.append((stamp, min(spec["end"], stamp + max(0.0, duration)), identity))
                        continue
                    to_target = incoming and dport == spec["target_port"]
                    from_target = outgoing and sport == spec["target_port"]
                    if proto == "TCP" and (to_target or from_target):
                        key = identity if to_target else f"{dst}:{dport}>{src}:{sport}"
                        if to_target and syn_start: open_connections.setdefault(key, stamp)
                        if flg & (0x01 | 0x04) and key in open_connections:
                            intervals.append((open_connections.pop(key), stamp, key))
                    continue
                for seconds in WINDOWS:
                    bucket = min(int((stamp - spec["start"]) // seconds), len(states[str(seconds)]) - 1)
                    cell = states[str(seconds)][bucket]
                    if group == "connection_attempt_burst":
                        if incoming and dport == spec["target_port"] and proto == "TCP" and syn_start:
                            cell["sets"][identity] += 1
                    elif group == "volumetric_packet_rate":
                        wanted = "ICMP" if attack == "dos_icmp_flood" else "UDP"
                        if incoming and proto == wanted and (wanted == "ICMP" or dport == spec["target_port"]): cell["counts"]["target_rows"] += 1
                    elif group == "fixed_size_datagram_flood":
                        if incoming and proto == "UDP" and dport == spec["target_port"]:
                            length = val(row, cols, "frame.len", "frame_len"); cell["lengths"][length] += 1
                    elif group == "large_datagram_pressure":
                        if incoming and proto == "UDP" and dport == spec["target_port"]:
                            length = integer(val(row, cols, "frame.len", "frame_len"))
                            if length is not None and length >= 1220: cell["counts"]["large_datagram_rows"] += 1
                    elif group == "destination_host_diversity":
                        if proto == "ICMP" and src and dst: cell[f"hosts:{src}"][dst] += 1
                    elif group == "destination_port_diversity":
                        if incoming and src and dport is not None:
                            if extractor != "ntlflowlyzer" or (proto == "TCP" and syn_start):
                                cell[f"ports:{src}"][str(dport)] += 1; cell[f"protocols:{src}"][proto] += 1
                    elif group == "service_enumeration_burst":
                        endpoints = {137, 138, 139, 445}
                        if incoming and dport in endpoints:
                            cell["endpoints"][f"{proto}/{dport}"] += 1
                            if proto == "TCP" and syn_start: cell["starts"][identity] += 1
                    elif group == "request_burst":
                        if incoming and proto == "UDP" and dport == 161: cell["counts"]["request_rows"] += 1
                if rows_read % 500000 == 0: guard(plan)
    intervals.extend((start, spec["end"], key) for key, start in open_connections.items())
    if group == "short_connection_activity":
        for seconds in WINDOWS:
            cells = states[str(seconds)]
            for start, end, identity in intervals:
                if end < start or end - start > seconds or start < spec["start"] or start >= spec["end"]: continue
                bucket = min(int((start - spec["start"]) // seconds), len(cells) - 1)
                cells[bucket]["sets"][identity] += 1
    elif group == "slow_connection_pressure":
        for seconds in WINDOWS:
            for index, cell in enumerate(states[str(seconds)]):
                window_start = spec["start"] + index * seconds; window_end = min(spec["end"], window_start + seconds)
                events = []
                for start, end, _identity in intervals:
                    left, right = max(start, window_start), min(end, window_end)
                    if right > left: events.extend(((left, 1), (right, -1)))
                active = peak = 0
                for _stamp, delta in sorted(events, key=lambda item: (item[0], item[1])):
                    active += delta; peak = max(peak, active)
                cell["counts"]["peak_open_connections"] = peak
    metrics: dict[str, list[dict[str, int]]] = {}
    for seconds in WINDOWS:
        values = []
        for cell in states.get(str(seconds), []):
            if group == "connection_attempt_burst": item = {"connection_starts": len(cell["sets"])}
            elif group == "short_connection_activity": item = {"short_connection_starts": len(cell["sets"])}
            elif group == "slow_connection_pressure": item = {"peak_open_connections": int(cell["counts"]["peak_open_connections"])}
            elif group == "fixed_size_datagram_flood": item = {"modal_length_rows": max(cell["lengths"].values(), default=0)}
            elif group == "destination_host_diversity": item = {"distinct_destination_hosts": max((len(v) for k, v in cell.items() if k.startswith("hosts:")), default=0)}
            elif group == "destination_port_diversity":
                item = {"distinct_destination_ports": max((len(v) for k, v in cell.items() if k.startswith("ports:")), default=0)}
                if extractor != "ntlflowlyzer": item["represented_protocol_diversity"] = max((len(v) for k, v in cell.items() if k.startswith("protocols:")), default=0)
            elif group == "service_enumeration_burst": item = {"distinct_service_endpoints": len(cell["endpoints"]), "connection_starts": len(cell["starts"])}
            else: item = {name: int(cell["counts"][name]) for name in components(group, extractor)}
            values.append(item)
        metrics[str(seconds)] = values
    return {"schema_version": 1, "pair": pair["identity"], "case_id": spec["id"], "condition": spec["condition"],
            "run_id": spec["run_id"], "profile": spec["profile"], "rows_read": rows_read,
            "rows_in_active_phase": rows_active, "direct_matches": matches, "metrics": metrics,
            "sources": sources, "timing_source": spec["timing_path"], "timing_sha256": spec["timing_sha256"]}


def cache_path(pair: dict[str, Any], spec: dict[str, Any]) -> Path:
    return CACHE_DIR / "cases" / pair["attack_id"] / pair["extractor"] / f"{spec['id'].replace(':', '-')}.json"


def characterize_aggregation(pair: dict[str, Any], cached: list[dict[str, Any]]) -> dict[str, Any]:
    names = components(pair["rule_group"], pair["extractor"]); candidates = []; selected = None
    for seconds in WINDOWS:
        benign = [window for case in cached if case["condition"] == "benign" for window in case["metrics"][str(seconds)]]
        thresholds = {name: max((window[name] for window in benign), default=0) + 1 for name in names}
        def positive(window: dict[str, int]) -> bool: return any(window[name] >= thresholds[name] for name in names)
        benign_positive = sum(positive(window) for window in benign)
        maxima, positives, detected = {}, {}, []
        for case in cached:
            if case["condition"] != "attack": continue
            windows = case["metrics"][str(seconds)]
            maxima[case["run_id"]] = {name: max((w[name] for w in windows), default=0) for name in names}
            positives[case["run_id"]] = sum(positive(w) for w in windows)
            if positives[case["run_id"]] > 0: detected.append(case["run_id"])
        candidate = {"window_seconds": seconds, "thresholds": thresholds,
                     "benign_component_maxima": {name: thresholds[name] - 1 for name in names},
                     "benign_windows": len(benign), "benign_positive_windows": benign_positive,
                     "attack_case_maxima": maxima, "attack_positive_windows_by_run": positives,
                     "attack_runs_detected": sorted(detected), "attack_runs_required": list(RUNS),
                     "viable": benign_positive == 0 and tuple(sorted(detected)) == RUNS}
        candidates.append(candidate)
        if candidate["viable"] and selected is None: selected = candidate
    base = {"identity": pair["identity"], "attack_id": pair["attack_id"], "extractor": pair["extractor"],
            "family_id": pair["family_id"], "sample_unit": pair["sample_unit"], "rule_group": pair["rule_group"],
            "eligibility_decision": pair["eligibility_decision"], "source": "characterized_catalog_v2",
            "components": list(names), "predicate": " OR ".join(f"{name} >= {name}_threshold" for name in names),
            "interpretation": "tcp_subset_only" if pair["eligibility_decision"].startswith("partial_protocol") else "full_declared_transport_support",
            "proxy_control_limitation": pair["matched_benign_service"] == "http" and pair["rule_group"] in {
                "volumetric_packet_rate", "destination_host_diversity", "destination_port_diversity", "request_burst"},
            "inputs": [{k: case[k] for k in ("case_id", "condition", "run_id", "profile", "rows_read", "rows_in_active_phase", "sources", "timing_source", "timing_sha256")} for case in cached],
            "candidates": candidates}
    if selected is None: return {**base, "status": "not_characterizable_under_frozen_plan"}
    return {**base, "status": "frozen", "window": {"type": "fixed_non_overlapping", "unit": "seconds", "value": selected["window_seconds"]},
            "thresholds": selected["thresholds"], "selection_evidence": selected}


def direct_result(pair: dict[str, Any], cached: list[dict[str, Any]], plan: dict[str, Any]) -> dict[str, Any]:
    attack_counts = {case["run_id"]: case["direct_matches"] for case in cached if case["condition"] == "attack"}
    benign = sum(case["direct_matches"] for case in cached if case["condition"] == "benign")
    passed = all(attack_counts.get(run, 0) > 0 for run in RUNS) and benign == 0
    return {"identity": pair["identity"], "attack_id": pair["attack_id"], "extractor": pair["extractor"],
            "family_id": pair["family_id"], "sample_unit": pair["sample_unit"], "rule_group": pair["rule_group"],
            "eligibility_decision": pair["eligibility_decision"], "source": "formalized_catalog_v2",
            "status": "frozen" if passed else "not_characterizable_under_frozen_plan",
            "rule": plan["direct_rules"]["rules"][pair["attack_id"]][pair["extractor"]],
            "development_gate": {"attack_matches_by_run": attack_counts, "benign_matches": benign, "passed": passed},
            "inputs": [{k: case[k] for k in ("case_id", "condition", "run_id", "profile", "rows_read", "rows_in_active_phase", "sources", "timing_source", "timing_sha256")} for case in cached],
            "interpretation": "full_declared_transport_support"}


def imported_rules(plan: dict[str, Any]) -> list[dict[str, Any]]:
    legacy = read_json(LEGACY)
    results = []
    for extractor in EXTRACTORS:
        results.append({"identity": f"dos_syn_flood/{extractor}", "attack_id": "dos_syn_flood", "extractor": extractor,
                        "family_id": "denial_of_service_impact",
                        "sample_unit": {"tshark": "captured_frame", "scapy": "parsed_packet", "ntlflowlyzer": "flow_record"}[extractor],
                        "rule_group": "direct_tcp_flag_signature", "eligibility_decision": "eligible_direct",
                        "source": "imported_frozen_pilot", "status": "frozen", "rule": plan["direct_rules"]["rules"]["dos_syn_flood"][extractor],
                        "import_policy": "meaning preserved without reselection", "legacy_source_sha256": EXPECTED[LEGACY],
                        "interpretation": "full_declared_transport_support"})
    for item in legacy["rules"]:
        copied = json.loads(json.dumps(item)); copied["identity"] = f"{item['attack_id']}/{item['extractor']}"
        copied["family_id"] = "remote_access_brute_force" if item["attack_id"] == "bf_ssh" else "reconnaissance_discovery"
        copied["rule_group"] = "connection_attempt_burst" if item["attack_id"] == "bf_ssh" else "destination_port_diversity"
        copied["eligibility_decision"] = "partial_protocol_after_reextraction_and_aggregation" if (
            item["attack_id"] == "recon_port_scanner_aggressive" and item["extractor"] == "ntlflowlyzer"
        ) else "eligible_after_aggregation"
        copied["source"] = "imported_frozen_pilot"; copied["import_policy"] = "byte-for-byte meaning preserved without reselection"
        copied["legacy_source_sha256"] = EXPECTED[LEGACY]; results.append(copied)
    return results


def acquire_lock() -> Any:
    CACHE_DIR.mkdir(parents=True, exist_ok=True); handle = LOCK.open("a+")
    try: fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc: handle.close(); raise RuntimeError("outra caracterização detém o lock") from exc
    return handle


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try: plan, inventory, partial_audit = verify_contract(); snapshot = guard(plan)
    except (OSError, ValueError, KeyError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr); return 2
    pairs = [p for p in inventory["attack_pairs"] if p["eligibility_decision"] != "structurally_unavailable_current_schema"]
    inherited = set(plan["decision_partition"]["inherited_direct_pairs"] + plan["decision_partition"]["inherited_aggregation_pairs"])
    pending = [p for p in pairs if p["identity"] not in inherited]
    if args.dry_run:
        specs = sum(len(case_specs(pair, inventory)) for pair in pending)
        print(json.dumps({"dry_run": True, "materializable_pairs": len(pairs), "inherited_pairs": len(inherited),
                          "pairs_to_characterize": len(pending), "case_passes": specs, "candidate_windows": list(WINDOWS),
                          "guardrail": snapshot, "partial_audit_status": partial_audit["status"],
                          "validation_accessed": False, "test_accessed": False}, indent=2, sort_keys=True)); return 0
    try: lock = acquire_lock()
    except (OSError, RuntimeError) as exc: print(f"[ERROR] {exc}", file=sys.stderr); return 2
    results = imported_rules(plan)
    try:
        for index, pair in enumerate(pending, 1):
            cached = []
            for spec in case_specs(pair, inventory):
                path = cache_path(pair, spec)
                if path.is_file():
                    value = read_json(path)
                    if value.get("mechanism_sha256") == sha(Path(__file__)):
                        cached.append(value["result"]); continue
                print(f"[characterize] {index}/{len(pending)} {pair['identity']} {spec['id']}", flush=True)
                value = scan_case(pair, spec, plan)
                atomic_json(path, {"mechanism_sha256": sha(Path(__file__)), "result": value})
                cached.append(value); guard(plan)
            result = direct_result(pair, cached, plan) if pair["eligibility_decision"] == "eligible_direct" else characterize_aggregation(pair, cached)
            results.append(result)
            atomic_json(CACHE_DIR / "summary.json", {"state": "running", "updated_at_utc": now(),
                        "completed_pairs": len(results), "planned_pairs": 63, "last_pair": pair["identity"],
                        "validation_accessed": False, "test_accessed": False})
    except (OSError, ValueError, KeyError, RuntimeError, json.JSONDecodeError) as exc:
        atomic_json(CACHE_DIR / "summary.json", {"state": "failed", "updated_at_utc": now(), "error": str(exc),
                    "completed_pairs": len(results), "planned_pairs": 63, "validation_accessed": False, "test_accessed": False})
        print(f"[ERROR] {exc}", file=sys.stderr); lock.close(); return 1
    results.sort(key=lambda item: item["identity"])
    counts = Counter(item["status"] for item in results)
    output = {"schema_version": 1, "result_id": "qp4_restrictive_rules_and_parameters_catalog_v2",
              "status": "complete", "generated_at_utc": now(), "method": {"plan": portable(PLAN), "plan_sha256": EXPECTED[PLAN],
              "inventory": portable(INVENTORY), "inventory_sha256": EXPECTED[INVENTORY], "inventory_audit_sha256": EXPECTED[INVENTORY_AUDIT],
              "mechanism": portable(Path(__file__)), "mechanism_sha256": sha(Path(__file__)), "legacy_sha256": EXPECTED[LEGACY],
              "partial_audit": portable(PARTIAL_DIR / "audit.json"), "partial_audit_sha256": sha(PARTIAL_DIR / "audit.json")},
              "operational_definitions": {
                  "short_connection_activity": "TCP connections/flows initiated in the active phase and closed within, or having duration no greater than, the candidate window",
                  "slow_connection_pressure": "maximum simultaneous overlap of client-initiated TCP connection/flow intervals with each candidate window",
                  "large_datagram_pressure": "SLL2 captured-frame length >= 1220 bytes, exactly representing IPv4 total length >= 1200 bytes for these untagged captures",
                  "diversity_grouping": "maximum distinct destinations per source and window",
                  "service_endpoint_set": ["UDP/137", "UDP/138", "TCP/139", "TCP/445"],
              },
              "scope": plan["scope"], "selection_policy": plan["aggregation"], "direct_rule_policy": plan["direct_rules"],
              "status_counts": dict(sorted(counts.items())), "rules": results, "guardrails": {"limits": plan["guardrails"], "final_snapshot": guard(plan)},
              "test_protection": {"development_runs": list(RUNS), "validation_run_accessed": False, "protected_test_run_accessed": False}}
    atomic_json(OUTPUT, output)
    atomic_json(CACHE_DIR / "summary.json", {"state": "complete", "updated_at_utc": now(), "completed_pairs": 63,
                "planned_pairs": 63, "status_counts": output["status_counts"], "output": portable(OUTPUT),
                "output_sha256": sha(OUTPUT), "validation_accessed": False, "test_accessed": False})
    lock.close(); print(json.dumps({"status": "complete", "pairs": 63, "status_counts": output["status_counts"], "output": str(OUTPUT)}, sort_keys=True)); return 0


if __name__ == "__main__": raise SystemExit(main())
