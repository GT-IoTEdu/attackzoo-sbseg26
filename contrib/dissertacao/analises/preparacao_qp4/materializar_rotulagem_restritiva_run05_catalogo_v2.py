#!/usr/bin/env python3
"""Materializa os 234 artefatos restritivos congelados do teste run05."""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import signal
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Optional, Sequence

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

import caracterizar_regras_parametros_catalogo_v2 as characterize
import executar_piloto_preparacao as common
import materializar_rotulagem_restritiva_catalogo_v2 as base


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WORKSPACE = ROOT.parent
ATTACKZOO = WORKSPACE / "attackzoo-sbseg26"
CAMPAIGN = ATTACKZOO / "experiments/all_5runs_4levels"
BENIGN = ATTACKZOO / "experiments/benign_campaign_v1"
PLAN = HERE / "plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
PLAN_AUDIT = HERE / "resultado_auditoria_plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
BASE_PLAN = HERE / "plano_materializacao_restritiva_catalogo_v2.json"
RULES = HERE / "regras_parametros_restritivos_catalogo_v2.json"
RULES_AUDIT = HERE / "resultado_auditoria_regras_parametros_catalogo_v2.json"
INVENTORY = HERE / "inventario_fontes_teste_a2_run05_catalogo_v2.json"
INVENTORY_AUDIT = HERE / "resultado_auditoria_inventario_fontes_teste_a2_run05_catalogo_v2.json"
CONFIRMATION_MANIFEST = HERE / "manifesto_confirmacao_validacao_a2_run04_catalogo_v2.json"
CONFIRMATION_AUDIT = HERE / "resultado_auditoria_confirmacao_validacao_a2_run04_catalogo_v2.json"
LEVEL_INVENTORY = HERE / "inventario_fontes_extensao_niveis_catalogo_v2.json"
DEVELOPMENT_INVENTORY = HERE / "inventario_fontes_regras_parametros_catalogo_v2.json"
SHARED_MATERIALIZER = HERE / "materializar_rotulagem_restritiva_catalogo_v2.py"
CHARACTERIZER = HERE / "caracterizar_regras_parametros_catalogo_v2.py"
REEXTRACTOR = ROOT / "analises/ntlflowlyzer/reextrair_ntlflowlyzer_teste_run05_catalogo_v2.py"
REEXTRACTION = ROOT / "analises/ntlflowlyzer/execucoes/ntlflowlyzer_run05_catalog_v2_test"
OUTPUT = HERE / "execucoes/materializacao_restritiva_run05_catalogo_v2"
FINAL_MANIFEST = HERE / "manifesto_materializacao_restritiva_run05_catalogo_v2.json"
EXPECTED = {
    PLAN: "6138b6b2b10fc7717de5fc90f59d804b588181e7bff942a90ad771043ecda0b9",
    PLAN_AUDIT: "6682b4c00c0bcd630a2956e048e71a1332d55fa471fef561e24265c845d6bfe7",
    BASE_PLAN: "7c50db65cebc36754d28772d4d2d2bbe79e0ac09d709bc034ab7ce7786939db4",
    RULES: "1e5cf3f0a19a8dcab50d93deedcc35eeb3e93029602deed931d0c2b8723188df",
    RULES_AUDIT: "093655eea00028fde8408ce152cb2c2946b3a72ec3226b615b89936c335a09cf",
    INVENTORY: "ef2aad92087335427335d2865e20e92b2a7bf69026684c447ffad248c8ebbbf6",
    INVENTORY_AUDIT: "88591f5f2e5ff6f88d14a8faaaf64046dff85c398bd86495ad002e969c265c1f",
    CONFIRMATION_MANIFEST: "0606910b045e26643d10d447bfb40b31d6d7ade1fe670cfb0d704d2f96090d5f",
    CONFIRMATION_AUDIT: "5d9260d81d4c0b6154206ed555d362c0ff10a58cf0297c87ea480a3a776d1afd",
    LEVEL_INVENTORY: "b0b460a0f29eef8c2d1a4ca936b2b8e404a1b1d3d7dcb618060933078a274149",
    DEVELOPMENT_INVENTORY: "70c85bfc932fff3ff2a50d7b361b7448638bfc04b74f8b12799058c98db4229a",
    SHARED_MATERIALIZER: "4ad0959d5ab0618b5013531cc25853a320007f46b7e8570ad613cebaee5d1dc6",
    CHARACTERIZER: "505e3881dfa5bb59df5fdef91b2af0303c52ea73a4f6f64a3cd14a58166ca6d1",
}
LEVELS = ("L1", "L2", "L3")
PROFILES = ("low", "medium", "high")
RUN = "run05"
TERMINAL = {"completed", "no_positive_under_frozen_rule"}
COMPATIBLE_PREVIOUS_MATERIALIZERS = {
    # A versão inicial produziu corretamente somente os 45 artefatos NTL.
    # Ela falhava antes de abrir o primeiro CSV Scapy porque interpretava
    # `run05` como componente de diretório, embora o split esteja no nome.
    "41943028b74973b7654a0220c7b6791d4d89e18a221b696230a8c7cabf23cbb4",
}


@dataclasses.dataclass(frozen=True)
class TaskSpec:
    inventory_identity: str
    identity: str
    condition: str
    attack_id: str
    extractor: str
    level: str
    service: str
    profile: Optional[str]
    inventory_source: dict[str, Any]
    timing_path: Path
    pair: Optional[dict[str, Any]]
    rule: Optional[dict[str, Any]]


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Aplica regras congeladas às 234 fontes run05; não existe seletor "
            "de run, nível, ataque, extrator ou perfil."
        )
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--fail-fast", action="store_true")
    parser.add_argument("--rerun-completed", action="store_true")
    parser.add_argument("--chunk-rows", type=int)
    return parser.parse_args(argv)


def load(path: Path) -> dict[str, Any]:
    return base.load(path)


def sha(path: Path) -> str:
    return base.sha(path)


def lexical(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def portable(path: Path) -> str:
    return Path(os.path.relpath(lexical(path), ROOT)).as_posix()


def from_portable(value: str) -> Path:
    return lexical(ROOT / value)


def campaign_feature_path(value: str) -> Path:
    """Resolve a identidade interna da campanha, ignorando prefixo histórico."""
    parts = Path(value).parts
    markers = [
        index for index in range(len(parts) - 1)
        if parts[index:index + 2] == ("experiments", "all_5runs_4levels")
    ]
    if len(markers) != 1:
        raise ValueError(f"caminho de feature fora da campanha: {value}")
    relative = Path(*parts[markers[0] + 2:])
    split_tokens = set(re.findall(
        r"(?<![A-Za-z0-9])run\d{2}(?![A-Za-z0-9])",
        relative.as_posix(),
    ))
    if not relative.parts or ".." in relative.parts or split_tokens != {RUN}:
        raise ValueError(f"split inválido na feature: {value}")
    return lexical(CAMPAIGN / relative)


def replace_attack_path(value: str, level: str, suffix: str) -> str:
    if suffix == ".json":
        marker = "/L2/run01/"
        if value.count(marker) != 1:
            raise ValueError(f"template de timing inesperado: {value}")
        return value.replace(marker, f"/{level}/{RUN}/")
    if suffix == ".pcap":
        value = value.replace("/L2/run01/", f"/{level}/{RUN}/")
    pattern = rf"-L2-run01(?={re.escape(suffix)}$)"
    value, count = re.subn(pattern, f"-{level}-{RUN}", value)
    if count != 1:
        raise ValueError(f"template de fonte inesperado: {value}")
    return value


def replace_benign_path(value: str, report: bool = False) -> str:
    pattern = r"/run01/report\.json$" if report else r"/run01\.csv$"
    replacement = f"/{RUN}/report.json" if report else f"/{RUN}.csv"
    value, count = re.subn(pattern, replacement, value)
    if count != 1:
        raise ValueError(f"template benigno inesperado: {value}")
    return value


def code_hashes() -> dict[str, str]:
    return {
        "materializer_sha256": sha(Path(__file__)),
        "shared_materializer_sha256": EXPECTED[SHARED_MATERIALIZER],
        "characterizer_sha256": EXPECTED[CHARACTERIZER],
        "reextractor_sha256": sha(REEXTRACTOR),
    }


def compatible_code_hashes(
    observed: Any, current: dict[str, str], spec: TaskSpec,
) -> bool:
    if observed == current:
        return True
    if not isinstance(observed, dict):
        return False
    previous = observed.get("materializer_sha256")
    normalized = dict(observed)
    normalized["materializer_sha256"] = current["materializer_sha256"]
    return (
        spec.condition == "attack_present"
        and spec.extractor == "ntlflowlyzer"
        and previous in COMPATIBLE_PREVIOUS_MATERIALIZERS
        and normalized == current
    )


def compatible_runtime_manifest(
    observed: dict[str, Any], current: dict[str, Any],
) -> bool:
    if observed == current:
        return True
    observed_codes = observed.get("code_hashes")
    if not isinstance(observed_codes, dict):
        return False
    previous = observed_codes.get("materializer_sha256")
    normalized = json.loads(json.dumps(observed))
    normalized["code_hashes"]["materializer_sha256"] = current["code_hashes"]["materializer_sha256"]
    return previous in COMPATIBLE_PREVIOUS_MATERIALIZERS and normalized == current


def verify_static() -> tuple[dict[str, Any], dict[str, Any], list[TaskSpec], int]:
    for path, expected in EXPECTED.items():
        if sha(path) != expected:
            raise ValueError(f"hash normativo divergente: {portable(path)}")
    plan, materialization, rules = load(PLAN), load(BASE_PLAN), load(RULES)
    inventory, inventory_audit = load(INVENTORY), load(INVENTORY_AUDIT)
    confirmation, confirmation_audit = load(CONFIRMATION_MANIFEST), load(CONFIRMATION_AUDIT)
    if (
        plan.get("status") != "frozen_before_run04_access"
        or plan.get("scope", {}).get("validation_run") != "run04"
        or plan.get("split_protection", {}).get("protected_test_run") != "run05"
        or plan.get("split_protection", {}).get("run05_accessed") is not False
    ):
        raise ValueError("plano de confirmação divergente")
    if load(PLAN_AUDIT).get("status") != "approved":
        raise ValueError("auditoria do plano de confirmação não aprovada")
    if load(RULES_AUDIT).get("status") != "approved":
        raise ValueError("auditoria das regras não aprovada")
    if (
        inventory_audit.get("status") != "approved"
        or inventory_audit.get("summary", {}).get("approved_sources") != 234
        or inventory_audit.get("inventory", {}).get("sha256") != EXPECTED[INVENTORY]
        or inventory_audit.get("split_protection", {}).get("test_run") != RUN
        or inventory_audit.get("split_protection", {}).get("run05_feature_values_parsed") is not False
        or inventory_audit.get("split_protection", {}).get("run05_schemas_parsed") is not False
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
    if rules.get("status_counts") != {"frozen": 63}:
        raise ValueError("regras restritivas não estão congeladas")
    records = {item["identity"]: item for item in inventory["sources"]}
    if (
        inventory.get("status") != "complete"
        or inventory.get("summary", {}).get("sources") != 234
        or inventory.get("split_protection", {}).get("test_run") != RUN
        or inventory.get("split_protection", {}).get("run05_accessed") is not True
        or inventory.get("split_protection", {}).get("run05_feature_values_parsed") is not False
        or inventory.get("split_protection", {}).get("run05_schemas_parsed") is not False
        or inventory.get("split_protection", {}).get("excluded_pair_paths_constructed") is not False
        or len(records) != 234
        or len(inventory.get("sources", [])) != 234
        or any(
            set(item) != {"identity", "path", "exists", "bytes", "sha256"}
            or item.get("exists") is not True
            or type(item.get("bytes")) is not int
            or item["bytes"] <= 0
            or re.fullmatch(r"[0-9a-f]{64}", str(item.get("sha256", ""))) is None
            for item in records.values()
        )
    ):
        raise ValueError("fontes run05 incompletas")
    allowed = list(plan["validation_materialization_contract"]["allowed_pairs"])
    final_pairs = {item["pair_identity"] for item in confirmation["pairs"]}
    if len(allowed) != 59 or len(set(allowed)) != 59 or set(allowed) != final_pairs:
        raise ValueError("lista de pares permitidos divergente")
    level_pairs = {item["identity"]: item for item in load(LEVEL_INVENTORY)["attack_pairs"]}
    rule_index = {item["identity"]: item for item in rules["rules"]}
    specs: list[TaskSpec] = []
    strata: set[tuple[str, str]] = set()
    for pair_identity in allowed:
        pair = level_pairs[pair_identity]
        rule = rule_index[pair_identity]
        attack, extractor = pair_identity.split("/", 1)
        strata.add((pair["matched_benign_service"], extractor))
        template = next(case for case in pair["cases"] if case["level"] == "L2" and case["run_id"] == "run01")
        timing_template = str(template["timing"]["path"])
        source_template = str(template["pcap"]["path"] if extractor == "ntlflowlyzer" else template["feature"]["path"])
        suffix = ".pcap" if extractor == "ntlflowlyzer" else ".csv"
        for level in LEVELS:
            inventory_identity = f"attack/{attack}/{extractor}/{level}/{RUN}"
            record = records.get(inventory_identity)
            if record is None or record["path"] != portable(from_portable(replace_attack_path(source_template, level, suffix))):
                raise ValueError(f"fonte adversarial divergente: {inventory_identity}")
            specs.append(TaskSpec(
                inventory_identity=inventory_identity,
                identity=f"attack/{extractor}/{attack}/{level}/{RUN}",
                condition="attack_present",
                attack_id=attack,
                extractor=extractor,
                level=level,
                service=pair["matched_benign_service"],
                profile=None,
                inventory_source=record,
                timing_path=from_portable(replace_attack_path(timing_template, level, ".json")),
                pair=pair,
                rule=rule,
            ))
    declared_strata = {(item["service"], item["extractor"]) for item in plan["scope"]["service_extractor_strata"]}
    if strata != declared_strata or len(strata) != 19:
        raise ValueError("estratos benignos divergentes")
    benign_cases = {
        (item["service"], item["profile"], item["run_id"]): item
        for item in load(DEVELOPMENT_INVENTORY)["benign_cases"]
    }
    for service, extractor in sorted(strata):
        for profile in PROFILES:
            template = benign_cases[(service, profile, "run01")]
            inventory_identity = f"benign/{service}/{extractor}/{profile}/{RUN}"
            record = records.get(inventory_identity)
            source_path = replace_benign_path(str(template["features"][extractor]["path"]))
            if record is None or record["path"] != portable(from_portable(source_path)):
                raise ValueError(f"fonte benigna divergente: {inventory_identity}")
            specs.append(TaskSpec(
                inventory_identity=inventory_identity,
                identity=f"benign/{extractor}/{service}/{profile}/{RUN}",
                condition="benign_control",
                attack_id=f"benign_{service}_{profile}",
                extractor=extractor,
                level="L1",
                service=service,
                profile=profile,
                inventory_source=record,
                timing_path=from_portable(replace_benign_path(str(template["report"]["path"]), report=True)),
                pair=None,
                rule=None,
            ))
    specs.sort(key=lambda item: item.identity)
    if len(specs) != 234 or len({item.identity for item in specs}) != 234:
        raise ValueError(f"cardinalidade de tarefas divergente: {len(specs)}")
    if Counter(item.condition for item in specs) != {"attack_present": 177, "benign_control": 57}:
        raise ValueError("partição ataque/benigno divergente")
    if any(
        RUN not in item.identity
        or RUN not in item.timing_path.parts
        or "run04" in item.identity
        or "run04" in item.timing_path.parts
        for item in specs
    ):
        raise ValueError("split divergente nas tarefas run05")
    chunk_rows = int(materialization["feature_policy"]["chunk_rows"])
    return plan, rules, specs, chunk_rows


def reextraction_report(spec: TaskSpec) -> Path:
    return REEXTRACTION / "cases" / spec.level / RUN / f"{spec.attack_id}.json"


def ensure_reextraction_complete() -> None:
    summary = load(REEXTRACTION / "summary.json")
    manifest = load(REEXTRACTION / "manifest.json")
    for value in (summary, manifest):
        if (
            value.get("state") != "completed"
            or value.get("counts", {}).get("completed") != 45
            or value.get("counts", {}).get("pending") != 0
            or value.get("inventory_sha256") != EXPECTED[INVENTORY]
            or value.get("inventory_audit_sha256") != EXPECTED[INVENTORY_AUDIT]
            or value.get("confirmation_manifest_sha256") != EXPECTED[CONFIRMATION_MANIFEST]
            or value.get("confirmation_audit_sha256") != EXPECTED[CONFIRMATION_AUDIT]
            or value.get("test_run") != RUN
            or value.get("test_source_values_accessed") is not True
            or value.get("validation_accessed") is not False
        ):
            raise ValueError("reextração NTLFlowLyzer run05 não concluída")


def validate_reextraction(spec: TaskSpec) -> tuple[base.Source, ...]:
    wrapper = load(reextraction_report(spec))
    case = wrapper.get("case", {})
    required = "tcp_subset_only" if spec.pair and spec.pair["eligibility_decision"].startswith("partial_protocol") else "full_declared_transport_support"
    results = wrapper.get("evaluator_report", {}).get("results", [])
    campaign_scan = wrapper.get("evaluator_report", {}).get("campaign_linktype_scan", {})
    result = results[0] if isinstance(results, list) and len(results) == 1 else {}
    conversion = result.get("conversion", {})
    packet_counts = conversion.get("packet_counts", {})
    extraction = result.get("ntlflowlyzer", {})
    logical = extraction.get("logical_configuration", {})
    parts = extraction.get("persistent_csv_parts", [])
    expected_source = from_portable(spec.inventory_source["path"])
    try:
        expected_source_pcap = expected_source.relative_to(CAMPAIGN).as_posix()
    except ValueError as exc:
        raise ValueError(f"PCAP NTL fora da campanha: {spec.identity}") from exc
    if (
        wrapper.get("status") != "completed"
        or wrapper.get("required_interpretation") != required
        or wrapper.get("operational_interpretation") != "tcp_subset_only"
        or case.get("attack_id") != spec.attack_id
        or case.get("level") != spec.level
        or case.get("run_id") != RUN
        or case.get("inventory_identity") != spec.inventory_identity
        or case.get("source_bytes") != spec.inventory_source["bytes"]
        or case.get("source_sha256") != spec.inventory_source["sha256"]
        or wrapper.get("configuration", {}).get("plan_sha256") != EXPECTED[PLAN]
        or wrapper.get("configuration", {}).get("inventory_sha256") != EXPECTED[INVENTORY]
        or wrapper.get("configuration", {}).get("inventory_audit_sha256") != EXPECTED[INVENTORY_AUDIT]
        or wrapper.get("configuration", {}).get("confirmation_manifest_sha256") != EXPECTED[CONFIRMATION_MANIFEST]
        or wrapper.get("configuration", {}).get("confirmation_audit_sha256") != EXPECTED[CONFIRMATION_AUDIT]
        or wrapper.get("configuration", {}).get("test_run") != RUN
        or wrapper.get("configuration", {}).get("threads") != 8
        or wrapper.get("configuration", {}).get("packet_filter") != "ipv4_tcp_only"
        or wrapper.get("configuration", {}).get("no_cross_protocol_imputation") is not True
        or wrapper.get("code_hashes", {}).get("controller_sha256") != sha(REEXTRACTOR)
        or campaign_scan.get("status") != "not_performed"
        or campaign_scan.get("reason") != "explicitly_disabled_for_split_protection"
        or campaign_scan.get("pcap_count") != 0
        or result.get("interpretation") != "tcp_subset_only"
        or result.get("attack_id") != spec.attack_id
        or result.get("level") != spec.level
        or result.get("run_id") != RUN
        or result.get("source_pcap") != expected_source_pcap
        or result.get("source_bytes") != spec.inventory_source["bytes"]
        or result.get("source_sha256") != spec.inventory_source["sha256"]
        or conversion.get("packet_filter") != "ipv4_tcp_only"
        or conversion.get("source_linktype") != 276
        or conversion.get("destination_linktype") != 1
        or packet_counts.get("packets") != packet_counts.get("source_ipv4_tcp")
        or int(packet_counts.get("packets", 0)) < 1
        or logical.get("number_of_threads") != 8
        or base.canonical_sha(logical) != extraction.get("logical_configuration_sha256")
        or extraction.get("returncode") != 0
        or not parts
        or extraction.get("csv_schema_consistent") is not True
        or extraction.get("csv_rows") != extraction.get("persistent_csv_rows")
        or extraction.get("csv_rows") != extraction.get("stdout_summary", {}).get("reported_flows")
    ):
        raise ValueError(f"reextração NTL inválida: {spec.identity}")
    declared_outputs = [
        {"path": item["path"], "bytes": item["csv_bytes"], "sha256": item["csv_sha256"]}
        for item in parts
    ]
    if declared_outputs != wrapper.get("outputs"):
        raise ValueError(f"CSV persistente NTL divergente: {spec.identity}")
    sources = tuple(
        base.Source(from_portable(item["path"]), int(item["bytes"]), str(item["sha256"]))
        for item in wrapper.get("outputs", [])
    )
    if not sources:
        raise ValueError(f"reextração NTL sem CSV: {spec.identity}")
    return sources


def source_from_inventory(record: dict[str, Any]) -> tuple[base.Source, ...]:
    return (base.Source(from_portable(record["path"]), int(record["bytes"]), str(record["sha256"])),)


def build_task(spec: TaskSpec) -> tuple[base.Task, str]:
    timing = load(spec.timing_path)
    timing_sha = sha(spec.timing_path)
    if spec.condition == "attack_present":
        if (
            timing.get("attack_id") != spec.attack_id
            or timing.get("level") != spec.level
            or timing.get("run_id") != RUN
        ):
            raise ValueError(f"metadado temporal adversarial divergente: {spec.identity}")
        target_ip, target_port = characterize.hook_target(timing["attack_start_hook"])
        capture = dt.datetime.fromisoformat(timing["started_at_utc"]).timestamp()
        active = capture + float(timing["warmup_s"])
        if spec.extractor == "ntlflowlyzer":
            sources = validate_reextraction(spec)
            pcap = lexical(ATTACKZOO / timing["pcap"])
            if portable(pcap) != spec.inventory_source["path"]:
                raise ValueError(f"PCAP do meta diverge do inventário: {spec.identity}")
        else:
            sources = source_from_inventory(spec.inventory_source)
            feature = campaign_feature_path(str(timing["features"][spec.extractor]["output"]))
            if portable(feature) != spec.inventory_source["path"]:
                raise ValueError(f"CSV do meta diverge do inventário: {spec.identity}")
        assert spec.pair is not None and spec.rule is not None
        task = base.Task(
            identity=spec.identity,
            condition=spec.condition,
            extractor=spec.extractor,
            attack_id=spec.attack_id,
            family_id=spec.pair["family_id"],
            service_id=spec.service,
            benign_profile=None,
            run_id=RUN,
            eligibility_decision=spec.pair["eligibility_decision"],
            rule_group=spec.pair["rule_group"],
            rule_identity=spec.rule["identity"],
            rule_sha256=base.canonical_sha(spec.rule),
            sources=sources,
            timing_path=spec.timing_path,
            timing_sha256=timing_sha,
            capture_start=capture,
            active_start=active,
            active_end=active + float(timing["attack_s"]),
            target_ip=target_ip,
            target_port=target_port,
            pair=spec.pair,
            rule=spec.rule,
        )
    else:
        if (
            timing.get("status") != "completed"
            or timing.get("service") != spec.service
            or timing.get("profile") != spec.profile
            or timing.get("run_id") != RUN
        ):
            raise ValueError(f"metadado temporal benigno divergente: {spec.identity}")
        capture = dt.datetime.fromisoformat(timing["started_at_utc"]).timestamp()
        active = dt.datetime.fromisoformat(timing["client_started_at_utc"]).timestamp()
        end = dt.datetime.fromisoformat(timing["client_finished_at_utc"]).timestamp()
        task = base.Task(
            identity=spec.identity,
            condition=spec.condition,
            extractor=spec.extractor,
            attack_id=spec.attack_id,
            family_id="benign_control",
            service_id=spec.service,
            benign_profile=spec.profile,
            run_id=RUN,
            eligibility_decision="benign_control",
            rule_group="benign_active_interval",
            rule_identity="benign_active_interval",
            rule_sha256=base.canonical_sha({"active": "recorded_client_interval"}),
            sources=source_from_inventory(spec.inventory_source),
            timing_path=spec.timing_path,
            timing_sha256=timing_sha,
            capture_start=capture,
            active_start=active,
            active_end=end,
            target_ip=str(timing["target"]["ip"]),
            target_port=int(timing["server_port"]),
            pair=None,
            rule=None,
        )
    return task, timing_sha


def validate_sources(task: base.Task) -> None:
    timestamp = "timestamp" if task.extractor == "ntlflowlyzer" else ("frame.time_epoch" if task.extractor == "tshark" else "time_epoch")
    for source in task.sources:
        if not source.path.is_file() or source.path.stat().st_size != source.bytes or source.bytes <= 0:
            raise ValueError(f"fonte ausente ou tamanho divergente: {task.identity}")
        if sha(source.path) != source.sha256:
            raise ValueError(f"SHA-256 da fonte divergente: {task.identity}")
        if timestamp not in pd.read_csv(source.path, nrows=0).columns:
            raise ValueError(f"timestamp ausente: {task.identity}")


def positive_context(task: base.Task, plan: dict[str, Any], args: argparse.Namespace) -> Optional[dict[str, Any]]:
    if task.condition != "attack_present" or task.rule_group == "direct_tcp_flag_signature":
        return None
    assert task.pair is not None and task.rule is not None
    spec = {
        "id": f"attack:{task.identity}",
        "condition": "attack",
        "run_id": RUN,
        "profile": None,
        "files": [item.path for item in task.sources],
        "start": task.active_start,
        "end": task.active_end,
        "target_ip": task.target_ip,
        "target_port": task.target_port,
        "timing_path": portable(task.timing_path),
        "timing_sha256": task.timing_sha256,
    }
    original_guard = characterize.guard
    characterize.guard = lambda _plan: dataclasses.asdict(common.enforce_guard(args, OUTPUT))
    try:
        scanned = characterize.scan_case(task.pair, spec, plan)
    finally:
        characterize.guard = original_guard
    seconds = int(task.rule["window"]["value"])
    thresholds = {key: int(value) for key, value in task.rule["thresholds"].items()}
    windows = scanned["metrics"][str(seconds)]
    aliases = {"ip_protocol_diversity": "represented_protocol_diversity"}
    for values in windows:
        for legacy, current in aliases.items():
            if legacy in thresholds and legacy not in values and current in values:
                values[legacy] = values[current]
    positive = [
        index for index, values in enumerate(windows)
        if any(int(values[name]) >= threshold for name, threshold in thresholds.items())
    ]
    context: dict[str, Any] = {
        "window_seconds": seconds,
        "thresholds": thresholds,
        "positive_window_indexes": positive,
        "active_window_statistics": windows,
        "scan_rows": scanned["rows_read"],
        "scan_rows_active": scanned["rows_in_active_phase"],
        "no_positive_under_frozen_rule": not positive,
    }
    if task.rule_group == "destination_host_diversity":
        destinations: dict[int, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        for source in task.sources:
            for frame in pd.read_csv(source.path, dtype=str, keep_default_na=False, chunksize=100000, low_memory=False):
                stamps = base.epoch_series(frame, task.extractor)
                active = base.active_phase(stamps, task)
                proto = base.protocol(frame)
                src, dst = base.addresses(frame)
                buckets = np.floor((stamps - task.active_start) / seconds).astype("int64")
                mask = active & proto.eq("ICMP")
                for bucket, origin, destination in zip(buckets[mask], src[mask], dst[mask]):
                    if origin and destination:
                        destinations[int(bucket)][str(origin)].add(str(destination))
        threshold = thresholds["distinct_destination_hosts"]
        context["positive_sources_by_window"] = {
            str(bucket): sorted(
                origin for origin, hosts in origins.items()
                if len(hosts) == max((len(value) for value in origins.values()), default=0)
                and len(hosts) >= threshold
            )
            for bucket, origins in destinations.items() if bucket in positive
        }
        if positive and not any(context["positive_sources_by_window"].values()):
            raise ValueError(f"nenhuma origem diversa reproduzida: {task.identity}")
    return context


def prepare(raw: pd.DataFrame, task: base.Task, context: Optional[dict[str, Any]], offset: int, part: int, level: str) -> pd.DataFrame:
    result = base.prepare(raw, task, context, offset, part)
    result["level"] = level
    return result


def report_path(spec: TaskSpec) -> Path:
    return OUTPUT / "reports" / f"{spec.identity}.json"


def output_path(spec: TaskSpec) -> Path:
    profile = spec.profile or "none"
    return (
        OUTPUT / "data" / f"extractor={spec.extractor}" / f"condition={spec.condition}"
        / f"attack_id={spec.attack_id}" / f"profile={profile}" / f"level={spec.level}"
        / f"run_id={RUN}" / "data.parquet"
    )


def source_manifest(task: base.Task) -> list[dict[str, Any]]:
    return [
        {"path": portable(item.path), "bytes": item.bytes, "sha256": item.sha256}
        for item in task.sources
    ]


def valid_report(path: Path, spec: TaskSpec, codes: dict[str, str]) -> bool:
    try:
        report = load(path)
        output = report["output"]
        artifact = from_portable(output["path"])
        expected_source = {
            key: spec.inventory_source[key] for key in ("path", "bytes", "sha256")
        }
        inventory_path = from_portable(expected_source["path"])
        valid_inventory_source = (
            inventory_path.is_file()
            and inventory_path.stat().st_size == expected_source["bytes"]
            and sha(inventory_path) == expected_source["sha256"]
        )
        expected_sources = None
        if spec.extractor != "ntlflowlyzer" or spec.condition != "attack_present":
            expected_sources = [expected_source]
        reextraction = report.get("reextraction_report")
        declared_sources = report.get("sources")
        valid_material_sources = (
            valid_inventory_source
            if expected_sources is not None and declared_sources == expected_sources
            else isinstance(declared_sources, list) and bool(declared_sources)
        )
        if valid_material_sources and expected_sources is None:
            for source in declared_sources:
                source_path = from_portable(str(source.get("path", "")))
                if (
                    not source_path.is_file()
                    or source_path.stat().st_size != source.get("bytes")
                    or sha(source_path) != source.get("sha256")
                ):
                    valid_material_sources = False
                    break
        timing = report.get("timing", {})
        timing_path = from_portable(str(timing.get("path", "")))
        valid_timing = (
            timing.get("path") == portable(spec.timing_path)
            and timing_path.is_file()
            and sha(timing_path) == timing.get("sha256")
        )
        valid_reextraction = True
        if spec.extractor == "ntlflowlyzer" and spec.condition == "attack_present":
            expected_reextraction = reextraction_report(spec)
            valid_reextraction = (
                isinstance(reextraction, dict)
                and from_portable(str(reextraction.get("path", ""))) == expected_reextraction
                and expected_reextraction.is_file()
                and sha(expected_reextraction) == reextraction.get("sha256")
            )
        return (
            report.get("status") in TERMINAL
            and report.get("identity") == spec.identity
            and report.get("inventory_identity") == spec.inventory_identity
            and report.get("inventory_source") == spec.inventory_source
            and valid_inventory_source
            and report.get("plan_sha256") == EXPECTED[PLAN]
            and report.get("base_materialization_plan_sha256") == EXPECTED[BASE_PLAN]
            and report.get("inventory_sha256") == EXPECTED[INVENTORY]
            and report.get("inventory_audit_sha256") == EXPECTED[INVENTORY_AUDIT]
            and report.get("confirmation_manifest_sha256") == EXPECTED[CONFIRMATION_MANIFEST]
            and report.get("confirmation_audit_sha256") == EXPECTED[CONFIRMATION_AUDIT]
            and report.get("rules_sha256") == EXPECTED[RULES]
            and compatible_code_hashes(report.get("code_hashes"), codes, spec)
            and report.get("condition") == spec.condition
            and report.get("extractor") == spec.extractor
            and report.get("attack_id") == spec.attack_id
            and report.get("service_id") == spec.service
            and report.get("benign_profile") == spec.profile
            and report.get("level") == spec.level
            and report.get("run_id") == RUN
            and report.get("eligibility_decision") == (
                spec.pair["eligibility_decision"] if spec.pair else "benign_control"
            )
            and report.get("rule_identity") == (
                spec.rule["identity"] if spec.rule else "benign_active_interval"
            )
            and report.get("rule_sha256") == (
                base.canonical_sha(spec.rule) if spec.rule
                else base.canonical_sha({"active": "recorded_client_interval"})
            )
            and valid_timing
            and valid_material_sources
            and (expected_sources is None or declared_sources == expected_sources)
            and valid_reextraction
            and artifact.is_relative_to(OUTPUT.resolve())
            and artifact.is_file()
            and artifact.stat().st_size == output["bytes"]
            and sha(artifact) == output["sha256"]
            and pq.ParquetFile(artifact).metadata.num_rows == output["rows"]
        )
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return False


def materialize(
    args: argparse.Namespace, spec: TaskSpec, task: base.Task,
    plan: dict[str, Any], chunk_rows: int, codes: dict[str, str],
) -> dict[str, Any]:
    context = positive_context(task, plan, args)
    destination = output_path(spec)
    destination.parent.mkdir(parents=True, exist_ok=True)
    for stale in destination.parent.glob(f".{destination.name}.tmp-*"):
        stale.unlink(missing_ok=True)
    temporary = destination.with_name(f".{destination.name}.tmp-{os.getpid()}")
    temporary.unlink(missing_ok=True)
    writer: Optional[pq.ParquetWriter] = None
    rows = groups = 0
    labels: Counter[str] = Counter()
    provenances: Counter[str] = Counter()
    phases: Counter[str] = Counter()
    snapshots = []
    feature_columns: list[str] = []
    started = time.perf_counter()
    try:
        for part, source in enumerate(task.sources, start=1):
            for raw in pd.read_csv(source.path, dtype=str, keep_default_na=False, chunksize=chunk_rows, low_memory=False):
                prepared = prepare(raw, task, context, rows, part, spec.level)
                table = pa.Table.from_pandas(prepared, preserve_index=False)
                if writer is None:
                    writer = pq.ParquetWriter(temporary, table.schema, compression="zstd")
                    feature_columns = [name for name in table.schema.names if name not in base.METADATA]
                elif table.schema != writer.schema:
                    table = table.cast(writer.schema)
                writer.write_table(table, row_group_size=chunk_rows)
                rows += len(prepared)
                groups += 1
                labels.update(prepared["row_label"].astype(str))
                provenances.update(prepared["provenance"].astype(str))
                phases.update(prepared["phase"].astype(str))
                snapshots.append(dataclasses.asdict(common.enforce_guard(args, OUTPUT)))
        if writer is None:
            raise ValueError("nenhuma linha de fonte")
        if spec.condition == "benign_control" and labels["benign"] == 0:
            raise ValueError("controle benigno sem linha incluída")
        writer.close()
        writer = None
        os.replace(temporary, destination)
    except BaseException:
        try:
            if writer is not None:
                writer.close()
        finally:
            temporary.unlink(missing_ok=True)
        raise
    no_positive = spec.condition == "attack_present" and labels["attack"] == 0
    status = "no_positive_under_frozen_rule" if no_positive else "completed"
    output = {
        "path": portable(destination),
        "bytes": destination.stat().st_size,
        "sha256": sha(destination),
        "rows": rows,
        "row_groups": groups,
        "schema": pq.ParquetFile(destination).schema_arrow.names,
        "feature_columns": feature_columns,
        "label_counts": dict(sorted(labels.items())),
        "provenance_counts": dict(sorted(provenances.items())),
        "phase_counts": dict(sorted(phases.items())),
    }
    return {
        "schema_version": 1,
        "identity": spec.identity,
        "inventory_identity": spec.inventory_identity,
        "status": status,
        "condition": spec.condition,
        "extractor": spec.extractor,
        "attack_id": spec.attack_id,
        "family_id": task.family_id,
        "service_id": spec.service,
        "benign_profile": spec.profile,
        "level": spec.level,
        "run_id": RUN,
        "eligibility_decision": task.eligibility_decision,
        "rule_group": task.rule_group,
        "rule_identity": task.rule_identity,
        "rule_sha256": task.rule_sha256,
        "interpretation": (
            "tcp_subset_only" if task.eligibility_decision.startswith("partial_protocol")
            else "full_declared_transport_support"
        ),
        "plan_sha256": EXPECTED[PLAN],
        "base_materialization_plan_sha256": EXPECTED[BASE_PLAN],
        "rules_sha256": EXPECTED[RULES],
        "inventory_sha256": EXPECTED[INVENTORY],
        "inventory_audit_sha256": EXPECTED[INVENTORY_AUDIT],
        "confirmation_manifest_sha256": EXPECTED[CONFIRMATION_MANIFEST],
        "confirmation_audit_sha256": EXPECTED[CONFIRMATION_AUDIT],
        "code_hashes": codes,
        "inventory_source": spec.inventory_source,
        "sources": source_manifest(task),
        "timing": {
            "path": portable(spec.timing_path),
            "sha256": task.timing_sha256,
            "role": "supporting_interval_metadata_not_predictor",
        },
        "reextraction_report": (
            {"path": portable(reextraction_report(spec)), "sha256": sha(reextraction_report(spec))}
            if spec.extractor == "ntlflowlyzer" and spec.condition == "attack_present" else None
        ),
        "aggregation": context,
        "output": output,
        "guard_snapshots": snapshots,
        "elapsed_seconds": round(time.perf_counter() - started, 6),
        "finished_at_utc": common.utc_now(),
    }


def configure(args: argparse.Namespace, chunk_rows: int) -> int:
    guards = load(BASE_PLAN)["guardrails"]
    for key, value in guards.items():
        setattr(args, key, float(value))
    selected = args.chunk_rows or chunk_rows
    if selected != chunk_rows or selected < 1:
        raise ValueError(f"chunk_rows congelado em {chunk_rows}")
    return selected


def stop_handler(_signum: int, _frame: Any) -> None:
    raise KeyboardInterrupt


def write_summary(
    manifest: dict[str, Any], records: list[dict[str, str]], counts: Counter[str],
    status: str, paused: Optional[common.GuardSnapshot], error: Optional[str] = None,
) -> None:
    common.atomic_json(OUTPUT / "summary.json", {
        "schema_version": 1,
        "pipeline_id": manifest["pipeline_id"],
        "status": status,
        "phase": "finished" if status in {"completed", "failed"} else "materializing",
        "planned_tasks": 234,
        "completed_tasks": sum(item["status"] in TERMINAL for item in records),
        "status_counts": dict(sorted(counts.items())),
        "tasks": records,
        "guard_snapshot": dataclasses.asdict(paused) if paused else None,
        "error": error,
        "test_run": RUN,
        "test_values_accessed": True,
        "validation_accessed": False,
        "run04_accessed": False,
        "updated_at_utc": common.utc_now(),
    })


def write_final_manifest(runtime_manifest: dict[str, Any], specs: list[TaskSpec]) -> None:
    artifacts = []
    statuses: Counter[str] = Counter()
    mechanism_versions: Counter[str] = Counter()
    for spec in specs:
        path = report_path(spec)
        report = load(path)
        statuses[report["status"]] += 1
        report_materializer = report["code_hashes"]["materializer_sha256"]
        mechanism_versions[report_materializer] += 1
        artifacts.append({
            "identity": spec.identity,
            "inventory_identity": spec.inventory_identity,
            "status": report["status"],
            "materializer_sha256": report_materializer,
            "report": {"path": portable(path), "sha256": sha(path)},
            "output": report["output"],
        })
    common.atomic_json(FINAL_MANIFEST, {
        "schema_version": 1,
        "manifest_id": "qp4_restrictive_test_materialization_run05_catalog_v2",
        "status": "completed",
        "generated_at_utc": common.utc_now(),
        "plan_sha256": EXPECTED[PLAN],
        "rules_sha256": EXPECTED[RULES],
        "inventory_sha256": EXPECTED[INVENTORY],
        "inventory_audit_sha256": EXPECTED[INVENTORY_AUDIT],
        "confirmation_manifest_sha256": EXPECTED[CONFIRMATION_MANIFEST],
        "confirmation_audit_sha256": EXPECTED[CONFIRMATION_AUDIT],
        "runtime_manifest": {"path": portable(OUTPUT / "manifest.json"), "sha256": sha(OUTPUT / "manifest.json")},
        "code_hashes": runtime_manifest["code_hashes"],
        "summary": {
            "artifacts": 234,
            "attack_artifacts": 177,
            "benign_artifacts": 57,
            "status_counts": dict(sorted(statuses.items())),
            "materializer_sha256_counts": dict(sorted(mechanism_versions.items())),
        },
        "artifacts": artifacts,
        "mechanism_compatibility": {
            "accepted_previous_materializer_sha256": sorted(COMPATIBLE_PREVIOUS_MATERIALIZERS),
            "scope": "attack_present_ntlflowlyzer_only",
            "reason": "path_validation_fix_does_not_affect_ntlflowlyzer_materialization",
        },
        "split_protection": {
            "test_run": RUN,
            "test_values_accessed": True,
            "validation_accessed": False,
            "run04_accessed": False,
            "excluded_pairs_accessed": False,
        },
    })


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try:
        plan, _rules, specs, default_chunk = verify_static()
        chunk_rows = configure(args, default_chunk)
    except Exception as exc:
        print(f"[ERROR] preflight estático: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    counts = Counter(item.condition for item in specs)
    print(f"[plan] tasks=234 attack={counts['attack_present']} benign={counts['benign_control']} chunk_rows={chunk_rows}")
    print("[protection] test=run05 source_filesystem_consulted=false values_or_schemas_scanned=false excluded_pairs_accessed=false validation_accessed=false")
    if args.dry_run:
        print("[dry-run] nenhum caminho-fonte run05 foi consultado, aberto ou hasheado")
        return 0
    try:
        ensure_reextraction_complete()
    except Exception as exc:
        print(f"[ERROR] gate NTLFlowLyzer: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    OUTPUT.mkdir(parents=True, exist_ok=True)
    lock = (OUTPUT / ".lock").open("w", encoding="utf-8")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("[ERROR] outro materializador está em execução", file=sys.stderr)
        return 2
    codes = code_hashes()
    runtime_manifest = {
        "schema_version": 1,
        "pipeline_id": "qp4_restrictive_test_materialization_run05_catalog_v2",
        "plan_sha256": EXPECTED[PLAN],
        "base_materialization_plan_sha256": EXPECTED[BASE_PLAN],
        "rules_sha256": EXPECTED[RULES],
        "inventory_sha256": EXPECTED[INVENTORY],
        "inventory_audit_sha256": EXPECTED[INVENTORY_AUDIT],
        "confirmation_manifest_sha256": EXPECTED[CONFIRMATION_MANIFEST],
        "confirmation_audit_sha256": EXPECTED[CONFIRMATION_AUDIT],
        "code_hashes": codes,
        "chunk_rows": chunk_rows,
        "planned_tasks": 234,
        "attack_tasks": 177,
        "benign_tasks": 57,
        "ntlflowlyzer_attack_tasks": 45,
        "guardrails": load(BASE_PLAN)["guardrails"],
        "test_run": RUN,
        "test_values_accessed": True,
        "validation_accessed": False,
        "run04_accessed": False,
        "interface_exposes_run_selector": False,
        "excluded_pairs_accessed": False,
    }
    manifest_path = OUTPUT / "manifest.json"
    if manifest_path.is_file():
        previous_manifest = load(manifest_path)
        if not compatible_runtime_manifest(previous_manifest, runtime_manifest):
            print("[ERROR] manifesto de execução divergente; restaure o mecanismo ou use saída limpa", file=sys.stderr)
            return 2
    common.atomic_json(manifest_path, runtime_manifest)
    signal.signal(signal.SIGINT, stop_handler)
    signal.signal(signal.SIGTERM, stop_handler)
    records: list[dict[str, str]] = []
    status_counts: Counter[str] = Counter()
    paused: Optional[common.GuardSnapshot] = None
    fatal_error: Optional[str] = None
    for index, spec in enumerate(specs, start=1):
        path = report_path(spec)
        if not args.rerun_completed and valid_report(path, spec, codes):
            report = load(path)
            status = str(report["status"])
            status_counts[f"skipped_valid_{status}"] += 1
            records.append({"identity": spec.identity, "status": status})
            print(f"[{index}/234] SKIP {spec.identity} ({status})", flush=True)
            continue
        print(f"[{index}/234] RUN {spec.identity}", flush=True)
        try:
            common.enforce_guard(args, OUTPUT)
            task, _timing_sha = build_task(spec)
            validate_sources(task)
            report = materialize(args, spec, task, plan, chunk_rows, codes)
            common.atomic_json(path, report)
            status_counts[report["status"]] += 1
            records.append({"identity": spec.identity, "status": report["status"]})
            print(f"  -> status={report['status']} rows={report['output']['rows']} labels={report['output']['label_counts']}", flush=True)
        except common.GuardrailTriggered as exc:
            paused = exc.snapshot
            status_counts["paused_guardrail"] += 1
            records.append({"identity": spec.identity, "status": "paused_guardrail"})
            print(f"  -> PAUSED: {paused.reason}", file=sys.stderr, flush=True)
            break
        except KeyboardInterrupt:
            status_counts["interrupted"] += 1
            records.append({"identity": spec.identity, "status": "interrupted"})
            write_summary(runtime_manifest, records, status_counts, "interrupted", None, "signal")
            lock.close()
            print(
                f"[materialize] state=interrupted completed="
                f"{sum(item['status'] in TERMINAL for item in records)}/234",
                flush=True,
            )
            return 130
        except Exception as exc:
            fatal_error = f"{type(exc).__name__}: {exc}"
            common.atomic_json(path, {
                "schema_version": 1,
                "identity": spec.identity,
                "status": "failed",
                "error": fatal_error,
                "plan_sha256": EXPECTED[PLAN],
                "code_hashes": codes,
                "finished_at_utc": common.utc_now(),
            })
            status_counts["failed"] += 1
            records.append({"identity": spec.identity, "status": "failed"})
            print(f"  -> FAILED: {fatal_error}", file=sys.stderr, flush=True)
            if args.fail_fast:
                break
        write_summary(runtime_manifest, records, status_counts, "running", paused)
    terminal = sum(item["status"] in TERMINAL for item in records)
    state = "paused_guardrail" if paused else "failed" if status_counts["failed"] or terminal != 234 else "completed"
    write_summary(runtime_manifest, records, status_counts, state, paused, fatal_error)
    if state == "completed":
        write_final_manifest(runtime_manifest, specs)
    lock.close()
    print(f"[materialize] state={state} completed={terminal}/234", flush=True)
    if paused:
        return 75
    return 0 if state == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
