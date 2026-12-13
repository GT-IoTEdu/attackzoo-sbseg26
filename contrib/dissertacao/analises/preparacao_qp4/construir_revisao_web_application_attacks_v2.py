#!/usr/bin/env python3
"""Materialize the semantic review of the web-application family for matrix v2."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_OUTPUT = SCRIPT_DIR / "revisao_elegibilidade_web_application_attacks_v2.json"
SOURCES = {
    "plan": ("analises/preparacao_qp4/plano_matriz_elegibilidade_restritiva_catalogo_v2.json", "86dbb31bb90fe279d283e7aab24b838926a4e99bed2b6d2dd2683f23c46bb7d8"),
    "inventory": ("analises/preparacao_qp4/inventario_evidencias_elegibilidade_catalogo_v2.json", "ecb7f17c870e190cf7f4af5efb53c5cc672d6dea32e4cc330919638b322af946"),
    "pilot_compatibility": ("analises/preparacao_qp4/resultado_compatibilidade_piloto_catalogo_v2.json", "4b9b56b701e27dd894cdfac2b9f3cab0783443e8d01eda645c09b4e76eb971df"),
}
SPECS = {
    "php_lfi_enumeration": {
        "semantics": "The LFI enumerator sends a payload dictionary through HTTP requests.",
        "observation": "All runs contain a large HTTP/TCP burst, but no requested path or payload field is extracted.",
        "t_missing": "HTTP method, URI/path, response status and an LFI payload marker",
        "s_missing": "HTTP parsing, URI/path, response status and an LFI payload marker",
        "n_missing": "HTTP URI/content semantics; flow volume alone does not identify LFI",
        "limitation": "Traffic rate identifies generic web activity, not local-file inclusion.",
    },
    "web_dir_enumeration": {
        "semantics": "Gobuster enumerates a wordlist of HTTP paths.",
        "observation": "Hundreds of thousands of HTTP-displayed frames occur in every run, without URI or request fields.",
        "t_missing": "HTTP request marker, method, URI and distinct-path evidence",
        "s_missing": "HTTP parsing, request direction and distinct-path evidence",
        "n_missing": "request/URI semantics; flow counts do not establish directory enumeration",
        "limitation": "A high HTTP rate can also represent load or denial-of-service traffic.",
    },
    "web_https_heartbleed": {
        "semantics": "The generator sends crafted TLS heartbeat requests and tests for an over-read response.",
        "observation": "TLS versions are displayed in all three runs, but heartbeat type, length and payload are absent.",
        "t_missing": "TLS heartbeat message type, declared length, payload and over-read response evidence",
        "s_missing": "TLS record and heartbeat decoding",
        "n_missing": "TLS heartbeat semantics; TCP flow statistics cannot prove Heartbleed",
        "limitation": "TLS traffic on port 8443 does not identify exploitation.",
    },
    "web_idor_path_traversal": {
        "semantics": "Ffuf substitutes path-traversal/LFI payloads into HTTP paths.",
        "observation": "HTTP/TCP is consistent across runs, but paths and response semantics are absent.",
        "t_missing": "HTTP method, URI/path, traversal tokens and response status/body evidence",
        "s_missing": "HTTP parsing, traversal tokens and response semantics",
        "n_missing": "HTTP path/content semantics; flow behavior cannot prove traversal",
        "limitation": "Generic HTTP requests do not establish path traversal or IDOR.",
    },
    "web_idor_url_parameter": {
        "semantics": "Ffuf varies an HTTP URL parameter to enumerate object identifiers.",
        "observation": "HTTP/TCP is consistent across runs, but parameter names, values and responses are absent.",
        "t_missing": "HTTP URI/query parameters, request method and response status/content",
        "s_missing": "HTTP parsing, query parameters and response semantics",
        "n_missing": "HTTP query/content semantics; flow behavior cannot prove IDOR",
        "limitation": "Generic HTTP requests do not establish object enumeration.",
    },
    "web_post_bruteforce": {
        "semantics": "Ffuf sends repeated credential candidates in HTTP POST requests.",
        "observation": "A repeatable HTTP/TCP burst exists, but method, login endpoint and authentication result are absent.",
        "t_missing": "HTTP method, login URI, submitted credential field and authentication outcome",
        "s_missing": "HTTP parsing, POST/login semantics and authentication outcome",
        "n_missing": "HTTP authentication semantics; connection counts do not prove brute force",
        "limitation": "Unlike SSH connection attempts, generic HTTP traffic does not expose authentication attempts.",
    },
    "web_simple_scanner": {
        "semantics": "Nikto sends a catalog of web-server vulnerability probes.",
        "observation": "A large and deterministic HTTP/TCP trace exists, but individual probe semantics are absent.",
        "t_missing": "HTTP method, URI, headers/user-agent and response status/content",
        "s_missing": "HTTP parsing and application request/response fields",
        "n_missing": "HTTP probe semantics; flow volume cannot identify Nikto scanning",
        "limitation": "Request volume alone is not a vulnerability-scanner signature.",
    },
    "web_wide_scanner": {
        "semantics": "SpiderFoot combines web requests with auxiliary modules, including DNS/UDP.",
        "observation": "Every run contains exactly 800 baseline HTTP/TCP rows; the declared UDP component and additional adversarial traffic were not observed.",
        "t_missing": "observable attack traffic, HTTP request semantics, module identity and the declared UDP component",
        "s_missing": "observable attack traffic and application/module semantics",
        "n_missing": "a current partial reextraction and any observable SpiderFoot-specific evidence",
        "limitation": "No positive attack evidence can be separated from the baseline trace.",
        "ntl_transport": "partial",
    },
    "web_xss_scanner": {
        "semantics": "Dalfox injects XSS payloads through HTTP requests and interprets responses.",
        "observation": "HTTP/TCP is observed in all runs, but payloads, injection points and response evidence are absent.",
        "t_missing": "HTTP URI/query/body, XSS payload marker and response/reflection evidence",
        "s_missing": "HTTP parsing, XSS payload and response/reflection evidence",
        "n_missing": "HTTP/XSS semantics; flow behavior cannot prove an injection scan",
        "limitation": "Generic HTTP traffic does not establish XSS probing.",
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


def unavailable(sample_unit: str, transport: str, available: str, missing: str, limitation: str) -> dict[str, Any]:
    return {
        "sample_unit": sample_unit,
        "transport_support": transport,
        "available_evidence": available,
        "missing_evidence": missing,
        "decision": "structurally_unavailable_current_schema",
        "aggregation_required": False,
        "reextraction_required": False,
        "enrichment_required": True,
        "candidate_rule": "No restrictive rule with the current representation; add the missing application fields before reconsideration.",
        "limitations": limitation,
    }


def build() -> dict[str, Any]:
    sources = {}
    loaded = {}
    for name, (relative, expected) in SOURCES.items():
        path = OVERLEAF_ROOT / relative
        if not path.is_file() or sha256_file(path) != expected:
            raise ValueError(f"frozen source mismatch: {relative}")
        sources[name] = {"path": relative, "sha256": expected}
        loaded[name] = json.loads(path.read_text(encoding="utf-8"))
    inventory = {a["attack_id"]: a for a in loaded["inventory"]["attacks"]}
    expected_ids = set(SPECS) | {"web_sql_injection"}
    observed_ids = {a for a, value in inventory.items() if value["family_id"] == "web_application_attacks"}
    if expected_ids != observed_ids:
        raise ValueError("web family IDs differ from the frozen inventory")
    reviews = []
    for attack_id, spec in SPECS.items():
        ntl_transport = spec.get("ntl_transport", "full")
        if inventory[attack_id]["ntl_transport_eligibility"] != ("partial" if ntl_transport == "partial" else "eligible"):
            raise ValueError(f"NTL transport mismatch: {attack_id}")
        reviews.append({
            "attack_id": attack_id,
            "generator_semantics": spec["semantics"],
            "development_observation": spec["observation"],
            "extractors": {
                "tshark": unavailable("captured_frame", "full", "timestamps, IP direction, TCP/UDP ports, TCP flags and generic protocol display", spec["t_missing"], spec["limitation"]),
                "scapy": unavailable("parsed_packet", "full", "timestamps, IPv4 direction, L4 ports and TCP flags", spec["s_missing"], spec["limitation"]),
                "ntlflowlyzer": unavailable("flow_record", ntl_transport, "TCP flow endpoints, ports, timing, volume and flag statistics" if ntl_transport == "full" else "only a potential TCP subset is supported", spec["n_missing"], spec["limitation"]),
            },
        })
    return {
        "schema_version": 1,
        "review_id": "qp4_restrictive_eligibility_web_application_attacks_v2",
        "status": "reviewed",
        "reviewed_on": "2026-09-12",
        "family_id": "web_application_attacks",
        "scope": {"family_attacks": 10, "family_pairs": 30, "inherited_pilot_attacks": ["web_sql_injection"], "inherited_pilot_pairs": 3, "newly_reviewed_attacks": 9, "newly_reviewed_pairs": 27, "level": "L1", "development_runs": ["run01", "run02", "run03"]},
        "sources": sources,
        "method": {"mechanism": "analises/preparacao_qp4/construir_revisao_web_application_attacks_v2.py", "mechanism_sha256": sha256_file(Path(__file__)), "review_unit": "all_three_extractors_for_one_attack", "thresholds_selected": False, "enrichment_performed": False, "reextraction_performed": False, "classifier_results_used": False, "ids_results_used": False},
        "inherited_pilot_pairs": {"source": "pilot_compatibility pairs whose attack_id is web_sql_injection", "expected_decisions": {extractor: "structurally_unavailable_current_schema" for extractor in ("tshark", "scapy", "ntlflowlyzer")}},
        "reviews": reviews,
        "test_protection": {"allowed_observational_runs": ["run01", "run02", "run03"], "validation_run_accessed": False, "protected_test_run_accessed": False, "protected_artifacts_opened": 0},
    }


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        result = build()
        print("[web-review] attacks=10 pairs=30 inherited=3 new=27 decisions=unavailable:30")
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
