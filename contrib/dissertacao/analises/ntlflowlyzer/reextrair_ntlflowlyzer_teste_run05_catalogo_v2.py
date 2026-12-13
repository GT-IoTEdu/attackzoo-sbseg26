#!/usr/bin/env python3
"""Controla as 45 reextrações NTLFlowLyzer permitidas do teste run05."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import signal
import sys
import traceback
from pathlib import Path
from typing import Any, Optional, Sequence

import executar_reextracao_niveis_catalogo_v2 as engine


SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parents[1]
WORKSPACE = ROOT.parent
ATTACKZOO = WORKSPACE / "attackzoo-sbseg26"
CAMPAIGN = ATTACKZOO / "experiments/all_5runs_4levels"
PLAN = ROOT / "analises/preparacao_qp4/plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
PLAN_AUDIT = ROOT / "analises/preparacao_qp4/resultado_auditoria_plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
INVENTORY = ROOT / "analises/preparacao_qp4/inventario_fontes_teste_a2_run05_catalogo_v2.json"
INVENTORY_AUDIT = ROOT / "analises/preparacao_qp4/resultado_auditoria_inventario_fontes_teste_a2_run05_catalogo_v2.json"
CONFIRMATION_MANIFEST = ROOT / "analises/preparacao_qp4/manifesto_confirmacao_validacao_a2_run04_catalogo_v2.json"
CONFIRMATION_AUDIT = ROOT / "analises/preparacao_qp4/resultado_auditoria_confirmacao_validacao_a2_run04_catalogo_v2.json"
EVALUATOR = SCRIPT_DIR / "avaliar_ntlflowlyzer.py"
SHARED_ENGINE = SCRIPT_DIR / "executar_reextracao_niveis_catalogo_v2.py"
NTL_SOURCE = ATTACKZOO / "NTLFlowLyzer"
OUTPUT = SCRIPT_DIR / "execucoes/ntlflowlyzer_run05_catalog_v2_test"
EXPECTED = {
    PLAN: "6138b6b2b10fc7717de5fc90f59d804b588181e7bff942a90ad771043ecda0b9",
    PLAN_AUDIT: "6682b4c00c0bcd630a2956e048e71a1332d55fa471fef561e24265c845d6bfe7",
    INVENTORY: "ef2aad92087335427335d2865e20e92b2a7bf69026684c447ffad248c8ebbbf6",
    INVENTORY_AUDIT: "88591f5f2e5ff6f88d14a8faaaf64046dff85c398bd86495ad002e969c265c1f",
    CONFIRMATION_MANIFEST: "0606910b045e26643d10d447bfb40b31d6d7ade1fe670cfb0d704d2f96090d5f",
    CONFIRMATION_AUDIT: "5d9260d81d4c0b6154206ed555d362c0ff10a58cf0297c87ea480a3a776d1afd",
    EVALUATOR: "5ddc7a6a40389da86c02e1ab3c7f98ebfd26f65b6866b0673410a17408121891",
    SHARED_ENGINE: "9969204d474840bdcfcffee03c32aa6c84df93a2bd01c3c2b102374d048aeaaf",
}
LEVELS = ("L1", "L2", "L3")
RUN = "run05"
PARTIAL_ATTACKS = {
    "recon_port_scanner_aggressive",
    "recon_port_scanner_os",
    "recon_smb_enum",
}
THREADS = 8
GUARDS = {
    "max_reextraction_output_gib": 200,
    "min_free_gib": 256,
    "max_load1": 30,
    "min_available_memory_gib": 8,
    "max_used_memory_percent": 85,
    "max_process_rss_gib": 4,
}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Executa o escopo fechado de 45 casos NTLFlowLyzer run05; "
            "não existe seletor de run, nível ou ataque."
        )
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--fail-fast", action="store_true")
    return parser.parse_args(argv)


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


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
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def portable(path: Path) -> str:
    return Path(os.path.relpath(path.absolute(), ROOT)).as_posix()


def lexical_from_portable(value: str) -> Path:
    return Path(os.path.abspath(os.fspath(ROOT / value)))


def campaign_relative(value: str) -> str:
    source = lexical_from_portable(value)
    campaign = Path(os.path.abspath(os.fspath(CAMPAIGN)))
    try:
        relative = source.relative_to(campaign)
    except ValueError as exc:
        raise ValueError(f"PCAP fora da campanha permitida: {value}") from exc
    if RUN not in relative.parts or "run04" in relative.parts:
        raise ValueError(f"split divergente no PCAP: {value}")
    return relative.as_posix()


def cases_from_inventory(inventory: dict[str, Any]) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    attacks: set[str] = set()
    for record in inventory.get("sources", []):
        identity = str(record.get("identity", ""))
        parts = identity.split("/")
        if len(parts) != 5 or parts[0] != "attack" or parts[2] != "ntlflowlyzer":
            continue
        _, attack, extractor, level, run_id = parts
        if extractor != "ntlflowlyzer" or level not in LEVELS or run_id != RUN:
            raise ValueError(f"identidade NTL inválida: {identity}")
        if (
            record.get("exists") is not True
            or type(record.get("bytes")) is not int
            or int(record["bytes"]) <= 0
        ):
            raise ValueError(f"PCAP NTL indisponível: {identity}")
        if not isinstance(record.get("sha256"), str) or re.fullmatch(r"[0-9a-f]{64}", record["sha256"]) is None:
            raise ValueError(f"hash NTL ausente: {identity}")
        attacks.add(attack)
        required = "tcp_subset_only" if attack in PARTIAL_ATTACKS else "full_declared_transport_support"
        cases.append({
            "case_id": f"{level}-{RUN}-{attack}",
            "attack_id": attack,
            "level": level,
            "run_id": RUN,
            "source_pcap": campaign_relative(str(record["path"])),
            "source_inventory_path": record["path"],
            "source_bytes": record["bytes"],
            "source_sha256": record["sha256"],
            "required_interpretation": required,
            "operational_interpretation": "tcp_subset_only",
            "inventory_identity": identity,
        })
    cases.sort(key=lambda item: item["case_id"])
    expected = {
        f"{level}-{RUN}-{attack}"
        for level in LEVELS for attack in attacks
    }
    if len(attacks) != 15 or len(cases) != 45 or {item["case_id"] for item in cases} != expected:
        raise ValueError(f"escopo NTL divergente: attacks={len(attacks)} cases={len(cases)}")
    if sum(item["required_interpretation"] == "tcp_subset_only" for item in cases) != 9:
        raise ValueError("cardinalidade NTL parcial divergente")
    if len({item["source_pcap"] for item in cases}) != 45:
        raise ValueError("PCAPs NTL não são únicos")
    return cases


def verify_static() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    for path, expected in EXPECTED.items():
        if sha(path) != expected:
            raise ValueError(f"hash normativo divergente: {portable(path)}")
    plan, plan_audit = load(PLAN), load(PLAN_AUDIT)
    inventory, audit = load(INVENTORY), load(INVENTORY_AUDIT)
    confirmation, confirmation_audit = load(CONFIRMATION_MANIFEST), load(CONFIRMATION_AUDIT)
    if plan.get("status") != "frozen_before_run04_access":
        raise ValueError("plano de confirmação não está congelado")
    if plan_audit.get("status") != "approved" or plan_audit.get("run05_accessed") is not False:
        raise ValueError("auditoria do plano não aprovada")
    if (
        inventory.get("status") != "complete"
        or inventory.get("summary", {}).get("sources") != 234
        or len(inventory.get("sources", [])) != 234
        or inventory.get("split_protection", {}).get("test_run") != RUN
        or inventory.get("split_protection", {}).get("run05_accessed") is not True
        or inventory.get("split_protection", {}).get("run05_feature_values_parsed") is not False
        or inventory.get("split_protection", {}).get("run05_schemas_parsed") is not False
        or inventory.get("split_protection", {}).get("excluded_pair_paths_constructed") is not False
    ):
        raise ValueError("inventário run05 incompleto")
    if (
        audit.get("status") != "approved"
        or audit.get("summary", {}).get("approved_sources") != 234
        or audit.get("inventory", {}).get("sha256") != EXPECTED[INVENTORY]
        or audit.get("split_protection", {}).get("test_run") != RUN
        or audit.get("split_protection", {}).get("run05_accessed") is not True
        or audit.get("split_protection", {}).get("run05_feature_values_parsed") is not False
        or audit.get("split_protection", {}).get("run05_schemas_parsed") is not False
    ):
        raise ValueError("auditoria do inventário run05 não aprovada")
    if (
        confirmation.get("status") != "frozen"
        or confirmation.get("correction_round") != 1
        or confirmation.get("run05_accessed") is not False
        or confirmation.get("run04_model_fit") is not False
        or len(confirmation.get("pairs", [])) != 59
        or confirmation_audit.get("status") != "approved"
        or confirmation_audit.get("approved_pairs") != 59
        or confirmation_audit.get("rejected_pairs") != 0
        or confirmation_audit.get("confirmation_manifest_sha256") != EXPECTED[CONFIRMATION_MANIFEST]
        or confirmation_audit.get("run05_accessed") is not False
    ):
        raise ValueError("pipelines finais não estão congelados e auditados")
    contract = plan["validation_materialization_contract"]
    if contract.get("expected_unique_artifacts") != 234 or plan["split_protection"].get("protected_test_run") != "run05":
        raise ValueError("contrato de validação divergente")
    if (
        len(contract.get("allowed_pairs", [])) != 59
        or {item["pair_identity"] for item in confirmation["pairs"]}
        != set(contract["allowed_pairs"])
    ):
        raise ValueError("pares finais divergem do contrato congelado")
    cases = cases_from_inventory(inventory)
    planned_attacks = {
        identity.split("/", 1)[0]
        for identity in contract.get("allowed_pairs", [])
        if identity.endswith("/ntlflowlyzer")
    }
    if {item["attack_id"] for item in cases} != planned_attacks or len(planned_attacks) != 15:
        raise ValueError("ataques NTL divergem do plano congelado")
    code = {
        "controller_sha256": sha(Path(__file__)),
        "shared_engine_sha256": EXPECTED[SHARED_ENGINE],
        "evaluator_sha256": EXPECTED[EVALUATOR],
        "ntlflowlyzer_source_sha256": engine.source_tree_hash(NTL_SOURCE),
    }
    config = {
        "schema_version": 1,
        "test_run": RUN,
        "levels": list(LEVELS),
        "attacks": sorted({item["attack_id"] for item in cases}),
        "threads": THREADS,
        "packet_filter": "ipv4_tcp_only",
        "campaign_linktype_scan": "not_performed",
        "process_rss_guard_scope": "maximum_individual_process_in_tree",
        "scientific_interpretations": {
            "full_declared_transport_support": 36,
            "tcp_subset_only": 9,
        },
        "no_cross_protocol_imputation": True,
        "plan_sha256": EXPECTED[PLAN],
        "inventory_sha256": EXPECTED[INVENTORY],
        "inventory_audit_sha256": EXPECTED[INVENTORY_AUDIT],
        "confirmation_manifest_sha256": EXPECTED[CONFIRMATION_MANIFEST],
        "confirmation_audit_sha256": EXPECTED[CONFIRMATION_AUDIT],
        **code,
    }
    return cases, {
        "guards": GUARDS,
        "code": code,
        "config": config,
        "configuration_sha256": canonical_sha(config),
    }


def report_path(case: dict[str, Any]) -> Path:
    return OUTPUT / "cases" / str(case["level"]) / RUN / f"{case['attack_id']}.json"


def valid_report(case: dict[str, Any], context: dict[str, Any], hash_outputs: bool = True) -> Optional[dict[str, Any]]:
    report = engine.validate_report(
        report_path(case), case, context, OUTPUT.resolve(), hash_outputs=hash_outputs
    )
    if report is None or not hash_outputs:
        return report
    source = lexical_from_portable(str(case["source_inventory_path"]))
    if (
        not source.is_file()
        or source.stat().st_size != case["source_bytes"]
        or sha(source) != case["source_sha256"]
    ):
        return None
    return report


def make_summary(
    cases: list[dict[str, Any]], context: dict[str, Any], state: str,
    attempts: list[dict[str, Any]], guard: dict[str, Any], fatal_error: Optional[str] = None,
) -> dict[str, Any]:
    records = []
    completed = 0
    for case in cases:
        valid = valid_report(case, context, hash_outputs=False)
        status = "completed" if valid else "pending"
        completed += bool(valid)
        records.append({
            **case,
            "status": status,
            "report": portable(report_path(case)),
        })
    value = {
        "schema_version": 1,
        "pipeline_id": "qp4_ntlflowlyzer_run05_test_reextraction_catalog_v2",
        "state": state,
        "updated_at_utc": now(),
        "pid": os.getpid(),
        "configuration_sha256": context["configuration_sha256"],
        "plan_sha256": EXPECTED[PLAN],
        "inventory_sha256": EXPECTED[INVENTORY],
        "inventory_audit_sha256": EXPECTED[INVENTORY_AUDIT],
        "confirmation_manifest_sha256": EXPECTED[CONFIRMATION_MANIFEST],
        "confirmation_audit_sha256": EXPECTED[CONFIRMATION_AUDIT],
        "test_run": RUN,
        "levels": list(LEVELS),
        "test_source_values_accessed": state != "planned",
        "validation_accessed": False,
        "guardrails": context["guards"],
        "last_guardrail_check": guard,
        "counts": {
            "planned": 45,
            "completed": completed,
            "pending": 45 - completed,
            "required_interpretations": {
                "full_declared_transport_support": 36,
                "tcp_subset_only": 9,
            },
            "attempts": len(attempts),
            "failed_attempts": sum(item.get("status") == "failed" for item in attempts),
            "guardrail_pauses": sum(item.get("status") == "paused_guardrail" for item in attempts),
        },
        "cases": records,
    }
    if fatal_error:
        value["fatal_error"] = fatal_error
    return value


def write_manifest(summary: dict[str, Any]) -> None:
    engine.atomic_json(OUTPUT / "manifest.json", {
        key: summary[key]
        for key in (
            "schema_version", "pipeline_id", "state", "updated_at_utc",
            "configuration_sha256", "plan_sha256", "inventory_sha256",
            "inventory_audit_sha256", "confirmation_manifest_sha256",
            "confirmation_audit_sha256", "test_run", "levels",
            "test_source_values_accessed", "validation_accessed", "counts", "cases",
        )
    })


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try:
        cases, context = verify_static()
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    guard = engine.guard_status(OUTPUT.resolve(), context["guards"])
    if args.dry_run:
        estimate = engine.historical_estimate(cases)
        print(json.dumps({
            "dry_run": True,
            "planned_cases": 45,
            "planned_source_bytes": sum(int(case["source_bytes"]) for case in cases),
            "levels": list(LEVELS),
            "run": RUN,
            "required_interpretations": {"full_declared_transport_support": 36, "tcp_subset_only": 9},
            "configuration_sha256": context["configuration_sha256"],
            "guardrail_check": guard,
            "estimated_runtime": estimate,
            "run05_source_paths_opened": 0,
            "test_source_values_accessed": False,
            "validation_accessed": False,
        }, indent=2, sort_keys=True))
        return 0

    try:
        lock = engine.acquire_lock(OUTPUT.resolve())
        attempts_path = OUTPUT / "attempts.jsonl"
        attempts = engine.load_attempts(attempts_path)
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    signal.signal(signal.SIGINT, engine.stop_handler)
    signal.signal(signal.SIGTERM, engine.stop_handler)
    state = "running"
    interrupted = False
    fatal_error: Optional[str] = None
    engine.atomic_json(OUTPUT / "summary.json", make_summary(cases, context, state, attempts, guard))
    try:
        for index, case in enumerate(cases, start=1):
            if valid_report(case, context):
                print(f"[reextract] {index}/45 SKIP {case['case_id']}", flush=True)
                continue
            guard = engine.guard_status(OUTPUT.resolve(), context["guards"])
            if guard["violations"]:
                state = "paused_guardrail"
                print(f"[reextract] pause guardrail={guard['violations']}", flush=True)
                break
            print(f"[reextract] {index}/45 RUN {case['case_id']}", flush=True)
            attempt = engine.execute_case(OUTPUT.resolve(), case, context)
            attempts.append(attempt)
            engine.append_attempt(attempts_path, attempt)
            guard = engine.guard_status(OUTPUT.resolve(), context["guards"])
            engine.atomic_json(OUTPUT / "summary.json", make_summary(cases, context, "running", attempts, guard))
            print(f"[reextract] {index}/45 {attempt['status']} {case['case_id']}", flush=True)
            if attempt["status"] == "paused_guardrail":
                state = "paused_guardrail"
                break
            if attempt["status"] == "failed" and args.fail_fast:
                state = "failed"
                break
    except KeyboardInterrupt:
        interrupted = True
        state = "interrupted"
    except Exception as exc:
        state = "failed"
        fatal_error = f"{type(exc).__name__}: {exc}"
        traceback.print_exc()
    finally:
        summary = make_summary(cases, context, state, attempts, guard, fatal_error)
        if not interrupted and state == "running":
            state = "completed" if summary["counts"]["pending"] == 0 else "failed"
        summary = make_summary(cases, context, state, attempts, guard, fatal_error)
        engine.atomic_json(OUTPUT / "summary.json", summary)
        write_manifest(summary)
        lock.close()
    print(f"[reextract] state={state} completed={summary['counts']['completed']}/45", flush=True)
    if state == "completed":
        return 0
    if state == "paused_guardrail":
        return 75
    if interrupted:
        return 130
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
