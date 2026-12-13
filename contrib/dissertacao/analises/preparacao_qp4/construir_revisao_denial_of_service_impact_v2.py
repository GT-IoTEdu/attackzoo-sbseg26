#!/usr/bin/env python3
"""Materialize the semantic review of the denial-of-service family for matrix v2."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_OUTPUT = SCRIPT_DIR / "revisao_elegibilidade_denial_of_service_impact_v2.json"
SOURCES = {
    "plan": ("analises/preparacao_qp4/plano_matriz_elegibilidade_restritiva_catalogo_v2.json", "86dbb31bb90fe279d283e7aab24b838926a4e99bed2b6d2dd2683f23c46bb7d8"),
    "inventory": ("analises/preparacao_qp4/inventario_evidencias_elegibilidade_catalogo_v2.json", "ecb7f17c870e190cf7f4af5efb53c5cc672d6dea32e4cc330919638b322af946"),
    "pilot_compatibility": ("analises/preparacao_qp4/resultado_compatibilidade_piloto_catalogo_v2.json", "4b9b56b701e27dd894cdfac2b9f3cab0783443e8d01eda645c09b4e76eb971df"),
}
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    return parser.parse_args(argv)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def pair(
    sample_unit: str,
    transport: str,
    available: str,
    missing: str,
    decision: str,
    rule: str,
    limitation: str,
    *,
    enrichment: bool = False,
) -> dict[str, Any]:
    return {
        "sample_unit": sample_unit,
        "transport_support": transport,
        "available_evidence": available,
        "missing_evidence": missing,
        "decision": decision,
        "aggregation_required": decision == "eligible_after_aggregation",
        "reextraction_required": False,
        "enrichment_required": enrichment,
        "candidate_rule": rule,
        "limitations": limitation,
    }


def flag_flood(attack_id: str, flag: str, rows: str, ntl_rows: str) -> dict[str, Any]:
    flag_name = {"FIN": "FIN", "PSH": "PSH without ACK", "RST": "RST without ACK"}[flag]
    return {
        "attack_id": attack_id,
        "generator_semantics": f"hping3 sends a continuous TCP {flag}-flag flood to the target service on TCP/8080.",
        "development_observation": f"The target-directed TCP signature is present in all runs ({rows} active-window frames); recovered NTL artifacts contain {ntl_rows} flows.",
        "extractors": {
            "tshark": pair(
                "captured_frame", "full",
                "timestamp, IPv4 direction, TCP/8080 endpoints and exact TCP flag bits",
                "generator identity and a campaign-independent rate threshold",
                "eligible_direct",
                f"Select target-directed TCP/8080 frames with the {flag_name} signature; freeze any optional rate threshold later.",
                "Other anomalous or defensive TCP traffic can share the flag; source/destination scope remains mandatory.",
            ),
            "scapy": pair(
                "parsed_packet", "full",
                "timestamp, IPv4 direction, TCP/8080 endpoints and symbolic TCP flags",
                "generator identity and a campaign-independent rate threshold",
                "eligible_direct",
                f"Select target-directed TCP/8080 packets with the {flag_name} signature; freeze any optional rate threshold later.",
                "Other anomalous or defensive TCP traffic can share the flag; source/destination scope remains mandatory.",
            ),
            "ntlflowlyzer": pair(
                "flow_record", "full",
                f"three complete reextractions with endpoints, TCP/8080, direction and forward {flag.lower()}-flag counts",
                "generator identity and a campaign-independent rate threshold",
                "eligible_direct",
                f"Select client-to-target TCP/8080 flows whose forward flag counts express the {flag_name} signature.",
                "Bidirectional flow aggregation can include server replies; the forward-direction flag constraint is required.",
            ),
        },
    }


def http_flood(attack_id: str, semantics: str, observation: str, behavior: str, limitation: str) -> dict[str, Any]:
    return {
        "attack_id": attack_id,
        "generator_semantics": semantics,
        "development_observation": observation,
        "extractors": {
            "tshark": pair(
                "captured_frame", "full",
                "timestamps, target direction, TCP/8080 endpoints, TCP flags and generic HTTP display",
                "a frozen window and behavior threshold; URI and complete HTTP semantics are absent",
                "eligible_after_aggregation",
                f"Aggregate {behavior} at the target HTTP endpoint in a frozen window and apply a development-only threshold.",
                limitation,
            ),
            "scapy": pair(
                "parsed_packet", "full",
                "timestamps, target direction, TCP/8080 endpoints, flags, lengths and connection identity",
                "HTTP parsing plus a frozen window and behavior threshold",
                "eligible_after_aggregation",
                f"Aggregate {behavior} from TCP connection behavior in a frozen window and apply a development-only threshold.",
                limitation,
            ),
            "ntlflowlyzer": pair(
                "flow_record", "full",
                "three complete reextractions with endpoints, TCP/8080, duration, packet/byte totals, rates, inter-arrival times and flag counts",
                "HTTP request semantics plus a frozen window and behavior threshold",
                "eligible_after_aggregation",
                f"Aggregate {behavior} from client-to-target flow statistics in a frozen window and apply a development-only threshold.",
                limitation,
            ),
        },
    }


def datagram_flood(attack_id: str, protocol: str, rows: str) -> dict[str, Any]:
    is_icmp = protocol == "ICMP"
    port = "" if is_icmp else "/8080"
    endpoint = "target-directed ICMP packets" if is_icmp else "target-directed UDP/8080 datagrams"
    missing = "ICMP type/code and a frozen rate threshold" if is_icmp else "payload semantics and a frozen rate threshold"
    return {
        "attack_id": attack_id,
        "generator_semantics": f"hping3 sends a continuous {protocol} flood toward the target{' host' if is_icmp else ' service on UDP/8080'}.",
        "development_observation": f"The declared {protocol} traffic dominates every development run ({rows} active-window rows). NTLFlowLyzer has no supported {protocol} representation.",
        "extractors": {
            "tshark": pair(
                "captured_frame", "full",
                f"timestamps, IPv4 direction, protocol identity and {protocol}{port} observations",
                missing,
                "eligible_after_aggregation",
                f"Aggregate {endpoint} in a frozen window and apply a development-only rate threshold.",
                f"The rule identifies a volumetric {protocol} burst, not the hping3 generator.",
            ),
            "scapy": pair(
                "parsed_packet", "full",
                f"timestamps, IPv4 direction, L4 identity and {protocol}{port} observations",
                missing,
                "eligible_after_aggregation",
                f"Aggregate {endpoint} in a frozen window and apply a development-only rate threshold.",
                f"The rule identifies a volumetric {protocol} burst, not the hping3 generator.",
            ),
            "ntlflowlyzer": pair(
                "flow_record", "none",
                f"the frozen transport matrix records the attack as {protocol} and the protocol absence as structural",
                f"NTLFlowLyzer does not emit {protocol} records for this campaign",
                "structurally_unavailable_current_schema",
                f"Remain unavailable for {protocol}; do not infer the attack from unrelated TCP baseline flows.",
                f"Structural absence of {protocol} from the current flow representation.",
                enrichment=False,
            ),
        },
    }


def build() -> dict[str, Any]:
    sources: dict[str, dict[str, str]] = {}
    loaded: dict[str, dict[str, Any]] = {}
    for name, (relative, expected) in SOURCES.items():
        path = OVERLEAF_ROOT / relative
        if not path.is_file() or sha256_file(path) != expected:
            raise ValueError(f"frozen source mismatch: {relative}")
        sources[name] = {"path": relative, "sha256": expected}
        loaded[name] = json.loads(path.read_text(encoding="utf-8"))

    reviews = [
        flag_flood("dos_fin_flood", "FIN", "2,430,489, 2,196,399 and 2,104,153", "66,036, 65,863 and 65,856"),
        http_flood(
            "dos_http_simple",
            "A concurrent curl workload sends 200 randomized HTTP requests to TCP/8080 with 50 workers.",
            "All runs show a repeatable HTTP burst: 524, 522 and 528 HTTP-displayed frames, with 682, 678 and 680 recovered NTL flows.",
            "repeated short client connections and request activity",
            "The representation identifies a concentrated HTTP workload, not a particular URL or client tool; benign load tests must be controlled during threshold selection.",
        ),
        http_flood(
            "dos_http_slowloris",
            "Slowloris opens and maintains many incomplete HTTP connections against TCP/8080.",
            "All runs contain the TCP behavior (2,066, 2,038 and 2,042 active-window frames) and 325, 321 and 321 recovered NTL flows; only 21, 16 and 16 frames receive generic HTTP display.",
            "concurrent or persistent low-throughput client connections",
            "The current fields characterize slow connection exhaustion but do not prove incomplete HTTP headers; benign long-lived connections require development controls.",
        ),
        datagram_flood("dos_icmp_flood", "ICMP", "5,252,478, 4,810,251 and 5,140,631"),
        flag_flood("dos_psh_flood", "PSH", "2,378,869, 2,450,182 and 2,488,049", "65,999, 65,808 and 65,812"),
        flag_flood("dos_rst_flood", "RST", "2,446,728, 2,231,843 and 2,521,647", "2,446,728, 2,231,843 and 2,521,647"),
        datagram_flood("dos_udp_flood", "UDP", "1,592,026, 1,689,532 and 1,673,467"),
    ]
    inventory = {item["attack_id"]: item for item in loaded["inventory"]["attacks"]}
    expected_ids = {item["attack_id"] for item in reviews} | {"dos_syn_flood"}
    observed_ids = {attack_id for attack_id, item in inventory.items() if item["family_id"] == "denial_of_service_impact"}
    if expected_ids != observed_ids:
        raise ValueError("denial-of-service family IDs differ from the frozen inventory")
    for item in reviews:
        expected_transport = "ineligible" if item["attack_id"] in {"dos_icmp_flood", "dos_udp_flood"} else "eligible"
        if inventory[item["attack_id"]]["ntl_transport_eligibility"] != expected_transport:
            raise ValueError(f"NTL transport mismatch: {item['attack_id']}")

    return {
        "schema_version": 1,
        "review_id": "qp4_restrictive_eligibility_denial_of_service_impact_v2",
        "status": "reviewed",
        "reviewed_on": "2026-09-12",
        "family_id": "denial_of_service_impact",
        "scope": {"family_attacks": 8, "family_pairs": 24, "inherited_pilot_attacks": ["dos_syn_flood"], "inherited_pilot_pairs": 3, "newly_reviewed_attacks": 7, "newly_reviewed_pairs": 21, "level": "L1", "development_runs": ["run01", "run02", "run03"]},
        "sources": sources,
        "method": {"mechanism": "analises/preparacao_qp4/construir_revisao_denial_of_service_impact_v2.py", "mechanism_sha256": sha256_file(Path(__file__)), "review_unit": "all_three_extractors_for_one_attack", "decision_order": ["generator semantics", "declared and observed development protocols", "current extractor fields", "direct flag specificity or aggregation feasibility", "explicit structural limitations"], "thresholds_selected": False, "enrichment_performed": False, "reextraction_performed": False, "classifier_results_used": False, "ids_results_used": False},
        "inherited_pilot_pairs": {"source": "pilot_compatibility pairs whose attack_id is dos_syn_flood", "expected_decisions": {extractor: "eligible_direct" for extractor in EXTRACTORS}},
        "reviews": reviews,
        "test_protection": {"allowed_observational_runs": ["run01", "run02", "run03"], "validation_run_accessed": False, "protected_test_run_accessed": False, "protected_artifacts_opened": 0},
    }


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        result = build()
        print("[dos-review] attacks=8 pairs=24 inherited=3 new=21 decisions=direct:12 aggregation:10 unavailable:2")
        if args.dry_run:
            return 0
        output = args.output.resolve()
        if output.exists() and not args.overwrite:
            raise FileExistsError(f"output exists; use --overwrite: {output}")
        temporary = output.with_name(f".{output.name}.tmp-{os.getpid()}")
        try:
            with temporary.open("w", encoding="utf-8") as handle:
                json.dump(result, handle, ensure_ascii=False, indent=2, sort_keys=True)
                handle.write("\n")
            temporary.replace(output)
        finally:
            temporary.unlink(missing_ok=True)
        print(f"[complete] output={output} sha256={sha256_file(output)}")
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
