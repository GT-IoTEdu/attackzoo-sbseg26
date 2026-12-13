#!/usr/bin/env python3
"""Materialize the semantic review of the IoT-protocol family for matrix v2."""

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
DEFAULT_OUTPUT = SCRIPT_DIR / "revisao_elegibilidade_iot_protocol_attacks_v2.json"
SOURCES = {
    "plan": ("analises/preparacao_qp4/plano_matriz_elegibilidade_restritiva_catalogo_v2.json", "86dbb31bb90fe279d283e7aab24b838926a4e99bed2b6d2dd2683f23c46bb7d8"),
    "inventory": ("analises/preparacao_qp4/inventario_evidencias_elegibilidade_catalogo_v2.json", "ecb7f17c870e190cf7f4af5efb53c5cc672d6dea32e4cc330919638b322af946"),
    "pilot_compatibility": ("analises/preparacao_qp4/resultado_compatibilidade_piloto_catalogo_v2.json", "4b9b56b701e27dd894cdfac2b9f3cab0783443e8d01eda645c09b4e76eb971df"),
}
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")

# These attacks are defined by behavior retained in the current representation.
BEHAVIOR_SPECS = {
    "iot_coap_get_flood": {
        "protocol": "CoAP/UDP", "port": "UDP/5683", "transport": "UDP",
        "semantics": "The aiocoap client continuously sends randomized CoAP GET requests to the target.",
        "observation": "Each run contains exactly 12,240 active-window UDP frames, all displayed as CoAP.",
        "behavior": "a high-rate burst of target-directed CoAP/UDP traffic",
        "limitation": "The rule identifies a CoAP flood but cannot prove the GET code or requested URI.",
    },
    "iot_mqtt_bruteforce": {
        "protocol": "MQTT/TCP", "port": "TCP/1883", "transport": "TCP",
        "semantics": "RALMQTT repeatedly opens MQTT authentication attempts using a password list.",
        "observation": "The three runs contain 8,768, 8,770 and 8,767 active-window TCP frames, including 1,168 MQTT-displayed frames each; recovered NTL artifacts contain 1,319, 1,323 and 1,320 flows.",
        "behavior": "repeated client-initiated connections to the MQTT broker",
        "limitation": "The rule identifies a connection-attempt burst, not a tested password or authentication result.",
    },
    "iot_mqtt_publisher": {
        "protocol": "MQTT/TCP", "port": "TCP/1883", "transport": "TCP",
        "semantics": "mosquitto_pub repeatedly connects and publishes messages to changing MQTT topics.",
        "observation": "The three runs contain 31,244, 31,239 and 31,236 active-window TCP frames, including 4,160 MQTT-displayed frames each; recovered NTL artifacts contain 4,312, 4,314 and 4,304 flows.",
        "behavior": "a high-rate burst of short client connections and MQTT activity",
        "limitation": "The rule identifies a broker-directed publication flood but cannot prove topic or payload content.",
    },
    "iot_xrce_dds_udp_dos": {
        "protocol": "XRCE-DDS/UDP", "port": "UDP/8888", "transport": "UDP",
        "semantics": "Multiple workers repeatedly initialize UDPv4 transport and send XRCE-DDS ping traffic at denial-of-service rate.",
        "observation": "UDP dominates all runs with 5,361,239, 5,396,257 and 5,344,704 active-window frames.",
        "behavior": "a high-rate burst of target-directed UDP/8888 traffic",
        "limitation": "The rule identifies volumetric traffic at the XRCE-DDS endpoint, not individual XRCE ping fields.",
    },
    "iot_zenoh_pico_keepalive_flood": {
        "protocol": "Zenoh/UDP", "port": "UDP/7447", "transport": "UDP",
        "semantics": "Concurrent workers continuously send a fixed Zenoh-like keepalive datagram in bursts.",
        "observation": "UDP dominates all runs with 2,959,539, 2,562,326 and 2,879,022 active-window datagrams; roughly 925 TCP baseline frames remain per run.",
        "behavior": "a high-rate burst of fixed-size target-directed UDP/7447 datagrams",
        "limitation": "The rule captures keepalive-like flood behavior but does not decode the Zenoh message identifier.",
    },
    "iot_zenoh_pico_memory_exhaustion": {
        "protocol": "Zenoh/UDP", "port": "UDP/7447", "transport": "UDP",
        "semantics": "Concurrent workers send repeated near-maximum-size Zenoh-like frames to pressure memory allocation.",
        "observation": "The three runs contain 7,558, 7,635 and 7,599 active-window UDP datagrams, plus approximately 930 TCP baseline frames each.",
        "behavior": "repeated near-maximum-size target-directed UDP/7447 datagrams",
        "limitation": "Length and repetition characterize the pressure pattern but do not prove server-side memory exhaustion.",
    },
}

# These attacks require application fields that none of the current extractors retain.
SEMANTIC_SPECS = {
    "iot_coap_resource_exhaustion": {
        "protocol": "CoAP/UDP", "port": "UDP/5683", "transport": "UDP",
        "semantics": "The client discovers /.well-known/core, probes common URIs and accesses discovered CoAP resources.",
        "observation": "All frames are displayed as CoAP: 1,080, 1,104 and 1,104 active-window rows.",
        "missing": "CoAP method, URI path, response code and distinct-resource evidence",
        "limitation": "Generic CoAP volume cannot distinguish resource discovery from ordinary requests or the GET flood.",
    },
    "iot_coap_response_fuzz": {
        "protocol": "CoAP/UDP", "port": "UDP/5683", "transport": "UDP",
        "semantics": "The fuzzer varies CoAP method codes, options, URI paths, payload sizes and content formats.",
        "observation": "All 164, 124 and 124 active-window frames are displayed as CoAP.",
        "missing": "CoAP code, options, URI, content format, payload properties and response semantics",
        "limitation": "Protocol and port alone do not establish malformed or fuzzed messages.",
    },
    "iot_coap_token_collision": {
        "protocol": "CoAP/UDP", "port": "UDP/5683", "transport": "UDP",
        "semantics": "The client reuses fixed and empty CoAP tokens and then sweeps the one-byte token space.",
        "observation": "All three runs contain exactly 446 active-window frames displayed as CoAP.",
        "missing": "CoAP token length/value, message identifier, request code and response correlation",
        "limitation": "Request counts cannot prove token reuse or collision.",
    },
    "iot_mqtt_qos_amplification": {
        "protocol": "MQTT/TCP", "port": "TCP/1883", "transport": "TCP",
        "semantics": "Concurrent MQTT clients publish with QoS 2 to induce the four-message delivery exchange.",
        "observation": "The runs contain 41,569, 36,168 and 34,887 active-window TCP frames, of which 9,372, 8,193 and 7,896 receive generic MQTT display; NTL recovers 3,989, 3,461 and 3,335 flows.",
        "missing": "MQTT packet type, QoS level, packet identifier and PUBREC/PUBREL/PUBCOMP correlation",
        "limitation": "Traffic volume cannot distinguish QoS 2 amplification from a generic MQTT publication flood.",
    },
    "iot_xrce_dds_discovery_poison": {
        "protocol": "XRCE-DDS/UDP", "port": "UDP/6666 or UDP/8888", "transport": "UDP",
        "semantics": "A rogue discovery endpoint sends crafted XRCE-DDS discovery replies and fake acknowledgements.",
        "observation": "Each run contains 60 active-window UDP frames, with no XRCE-DDS application dissection.",
        "missing": "XRCE-DDS discovery message type, client key, representation and reply/acknowledgement semantics",
        "limitation": "A small UDP exchange on discovery ports does not prove poisoning.",
    },
    "iot_xrce_dds_entity_flood": {
        "protocol": "XRCE-DDS/UDP", "port": "UDP/8888", "transport": "UDP",
        "semantics": "Multiple clients repeatedly create XRCE-DDS sessions and entity objects.",
        "observation": "The runs contain 6,837, 13,284 and 11,999 active-window UDP frames without XRCE-DDS dissection.",
        "missing": "XRCE-DDS session and CREATE_ENTITY submessage fields, object identifiers and status replies",
        "limitation": "UDP rate alone cannot establish entity creation or separate it from other XRCE workloads.",
    },
    "iot_xrce_dds_fragment_abuse": {
        "protocol": "XRCE-DDS/UDP", "port": "UDP/8888", "transport": "UDP",
        "semantics": "The client sends crafted XRCE-DDS fragmented submessages to abuse reassembly.",
        "observation": "The runs contain 93, 96 and 96 active-window UDP frames without XRCE-DDS dissection.",
        "missing": "XRCE-DDS FRAGMENT submessage, stream/sequence identifiers, fragment position and reassembly state",
        "limitation": "Packet length and UDP endpoint do not prove application-layer fragmentation abuse.",
    },
    "iot_xrce_dds_malformed_inject": {
        "protocol": "XRCE-DDS/UDP", "port": "UDP/8888", "transport": "UDP",
        "semantics": "The generator injects deliberately malformed XRCE-DDS messages over UDPv4.",
        "observation": "Each run contains exactly 192 active-window UDP frames without XRCE-DDS dissection.",
        "missing": "XRCE-DDS header/submessage validation, malformed-field markers and response outcome",
        "limitation": "Generic UDP traffic cannot establish malformed protocol content.",
    },
    "iot_xrce_dds_session_hijack": {
        "protocol": "XRCE-DDS/UDP", "port": "UDP/8888", "transport": "UDP",
        "semantics": "Crafted XRCE-DDS messages reuse or manipulate session identity to impersonate a client.",
        "observation": "Each run contains exactly 216 active-window UDP frames without XRCE-DDS dissection.",
        "missing": "XRCE-DDS session/client keys, stream and sequence fields, message type and state correlation",
        "limitation": "Endpoints and counts cannot prove session identity reuse or hijacking.",
    },
    "iot_xrce_dds_time_desync": {
        "protocol": "XRCE-DDS/UDP", "port": "UDP/8888", "transport": "UDP",
        "semantics": "Multiple XRCE-DDS sessions repeatedly synchronize using a malicious time offset.",
        "observation": "Each run contains exactly 12,300 active-window UDP frames without XRCE-DDS dissection.",
        "missing": "XRCE-DDS time-sync submessage and transmit, receive, originate and offset values",
        "limitation": "Repeated UDP traffic cannot establish manipulated time values.",
    },
    "iot_zenoh_pico_fragments_reassembly": {
        "protocol": "Zenoh/UDP", "port": "UDP/7447", "transport": "UDP",
        "semantics": "Concurrent workers send incomplete Zenoh-like fragments that never complete reassembly.",
        "observation": "The runs contain 352,750, 364,850 and 364,800 active-window UDP datagrams plus about 900 TCP baseline frames, without Zenoh dissection.",
        "missing": "Zenoh fragment marker, sequence number, fragment position and reassembly completeness",
        "limitation": "High UDP volume does not prove incomplete application-layer fragments.",
    },
    "iot_zenoh_pico_proto_fuzzer": {
        "protocol": "Zenoh/UDP", "port": "UDP/7447", "transport": "UDP",
        "semantics": "The fuzzer mutates Zenoh-like headers, lengths and payloads before sending UDP datagrams.",
        "observation": "Only 190, 193 and 193 active-window UDP datagrams accompany about 900 TCP baseline frames per run; no Zenoh dissection is available.",
        "missing": "Zenoh header parsing, length validation, mutation/payload markers and response semantics",
        "limitation": "Port and packet length cannot establish protocol fuzzing.",
    },
    "iot_zenoh_pico_sequence_exhaustion": {
        "protocol": "Zenoh/UDP", "port": "UDP/7447", "transport": "UDP",
        "semantics": "Concurrent workers rapidly send Zenoh-like frames whose sequence values jump through the available space.",
        "observation": "The runs contain 5,699,324, 5,315,175 and 4,600,674 active-window UDP datagrams plus about 930 TCP baseline frames, without Zenoh dissection.",
        "missing": "Zenoh sequence-number field, progression/jump evidence and session correlation",
        "limitation": "Volumetric UDP traffic alone cannot prove sequence-space exhaustion.",
    },
    "iot_zenoh_pico_timestamp_mess": {
        "protocol": "Zenoh/UDP", "port": "UDP/7447", "transport": "UDP",
        "semantics": "The generator sends Zenoh-like messages carrying future, past, zero or maximum timestamp values.",
        "observation": "The runs contain 69,847, 70,748 and 70,494 active-window UDP datagrams plus about 930 TCP baseline frames; no Zenoh timestamp field is extracted.",
        "missing": "Zenoh message parsing, timestamp value and validation against capture time",
        "limitation": "Rate and frame time cannot reveal the application timestamp embedded in the payload.",
    },
}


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


def pair(sample: str, transport: str, available: str, missing: str, decision: str, rule: str, limitation: str, enrichment: bool) -> dict[str, Any]:
    return {
        "sample_unit": sample,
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


def behavior_review(attack_id: str, spec: dict[str, str]) -> dict[str, Any]:
    udp = spec["transport"] == "UDP"
    common_missing = "a frozen aggregation window and a development-only threshold"
    result = {
        "attack_id": attack_id,
        "generator_semantics": spec["semantics"],
        "development_observation": spec["observation"],
        "extractors": {
            "tshark": pair(
                "captured_frame", "full",
                f"timestamps, IPv4 direction, {spec['port']}, frame length and generic protocol display",
                common_missing,
                "eligible_after_aggregation",
                f"Aggregate {spec['behavior']} in a frozen window and apply a development-only threshold.",
                spec["limitation"], False,
            ),
            "scapy": pair(
                "parsed_packet", "full",
                f"timestamps, IPv4 direction, {spec['port']}, L4 identity, flags when TCP and packet length",
                common_missing,
                "eligible_after_aggregation",
                f"Aggregate {spec['behavior']} in a frozen window and apply a development-only threshold.",
                spec["limitation"], False,
            ),
        },
    }
    if udp:
        result["extractors"]["ntlflowlyzer"] = pair(
            "flow_record", "none",
            f"the frozen transport matrix records {spec['protocol']} and its structural absence",
            f"NTLFlowLyzer does not emit {spec['protocol']} records for this campaign",
            "structurally_unavailable_current_schema",
            f"Remain unavailable for {spec['protocol']}; do not infer it from unrelated TCP baseline flows.",
            "Structural protocol absence from the current flow representation.", False,
        )
    else:
        result["extractors"]["ntlflowlyzer"] = pair(
            "flow_record", "full",
            f"three complete reextractions with endpoints, {spec['port']}, direction, duration, volume, rates and TCP flags",
            common_missing,
            "eligible_after_aggregation",
            f"Aggregate {spec['behavior']} from client-to-broker flows in a frozen window and apply a development-only threshold.",
            spec["limitation"], False,
        )
    return result


def semantic_review(attack_id: str, spec: dict[str, str]) -> dict[str, Any]:
    udp = spec["transport"] == "UDP"
    no_rule = "No restrictive rule with the current representation; extract the missing application fields before reconsideration."
    extractors = {
        "tshark": pair(
            "captured_frame", "full",
            f"timestamps, IPv4 direction, {spec['port']}, frame length and generic protocol display",
            spec["missing"], "structurally_unavailable_current_schema", no_rule,
            spec["limitation"], True,
        ),
        "scapy": pair(
            "parsed_packet", "full",
            f"timestamps, IPv4 direction, {spec['port']}, L4 identity, flags when TCP and packet length",
            spec["missing"], "structurally_unavailable_current_schema", no_rule,
            spec["limitation"], True,
        ),
    }
    if udp:
        extractors["ntlflowlyzer"] = pair(
            "flow_record", "none",
            f"the frozen transport matrix records {spec['protocol']} and its structural absence",
            f"NTLFlowLyzer does not emit {spec['protocol']} records; {spec['missing']}",
            "structurally_unavailable_current_schema",
            f"Remain unavailable for {spec['protocol']}; adding application fields cannot repair absent transport support alone.",
            "Structural protocol absence compounded by missing application semantics.", False,
        )
    else:
        extractors["ntlflowlyzer"] = pair(
            "flow_record", "full",
            f"three complete TCP reextractions with endpoints, {spec['port']}, timing, volume and flag statistics",
            spec["missing"], "structurally_unavailable_current_schema", no_rule,
            spec["limitation"], True,
        )
    return {"attack_id": attack_id, "generator_semantics": spec["semantics"], "development_observation": spec["observation"], "extractors": extractors}


def build() -> dict[str, Any]:
    sources: dict[str, dict[str, str]] = {}
    loaded: dict[str, dict[str, Any]] = {}
    for name, (relative, expected) in SOURCES.items():
        path = OVERLEAF_ROOT / relative
        if not path.is_file() or sha256_file(path) != expected:
            raise ValueError(f"frozen source mismatch: {relative}")
        sources[name] = {"path": relative, "sha256": expected}
        loaded[name] = json.loads(path.read_text(encoding="utf-8"))

    reviews = [behavior_review(a, s) for a, s in BEHAVIOR_SPECS.items()]
    reviews += [semantic_review(a, s) for a, s in SEMANTIC_SPECS.items()]
    reviews.sort(key=lambda item: item["attack_id"])
    inventory = {item["attack_id"]: item for item in loaded["inventory"]["attacks"]}
    inherited = {"iot_mqtt_lwt_abuse"}
    expected_ids = {item["attack_id"] for item in reviews} | inherited
    observed_ids = {attack_id for attack_id, item in inventory.items() if item["family_id"] == "iot_protocol_attacks"}
    if expected_ids != observed_ids:
        raise ValueError("IoT family IDs differ from the frozen inventory")
    for item in reviews:
        expected = "eligible" if item["attack_id"].startswith("iot_mqtt_") else "ineligible"
        if inventory[item["attack_id"]]["ntl_transport_eligibility"] != expected:
            raise ValueError(f"NTL transport mismatch: {item['attack_id']}")

    return {
        "schema_version": 1,
        "review_id": "qp4_restrictive_eligibility_iot_protocol_attacks_v2",
        "status": "reviewed",
        "reviewed_on": "2026-09-12",
        "family_id": "iot_protocol_attacks",
        "scope": {"family_attacks": 21, "family_pairs": 63, "inherited_pilot_attacks": ["iot_mqtt_lwt_abuse"], "inherited_pilot_pairs": 3, "newly_reviewed_attacks": 20, "newly_reviewed_pairs": 60, "level": "L1", "development_runs": ["run01", "run02", "run03"]},
        "sources": sources,
        "method": {"mechanism": "analises/preparacao_qp4/construir_revisao_iot_protocol_attacks_v2.py", "mechanism_sha256": sha256_file(Path(__file__)), "review_unit": "all_three_extractors_for_one_attack", "decision_order": ["generator semantics", "declared and observed development protocols", "current extractor fields", "behavioral sufficiency or required application semantics", "explicit structural limitations"], "thresholds_selected": False, "enrichment_performed": False, "reextraction_performed": False, "classifier_results_used": False, "ids_results_used": False},
        "inherited_pilot_pairs": {"source": "pilot_compatibility pairs whose attack_id is iot_mqtt_lwt_abuse", "expected_decisions": {extractor: "structurally_unavailable_current_schema" for extractor in EXTRACTORS}},
        "reviews": reviews,
        "test_protection": {"allowed_observational_runs": ["run01", "run02", "run03"], "validation_run_accessed": False, "protected_test_run_accessed": False, "protected_artifacts_opened": 0},
    }


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        result = build()
        print("[iot-review] attacks=21 pairs=63 inherited=3 new=60 decisions=aggregation:14 unavailable:49")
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
