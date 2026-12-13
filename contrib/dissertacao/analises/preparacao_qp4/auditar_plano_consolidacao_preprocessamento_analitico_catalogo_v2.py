#!/usr/bin/env python3
"""Audita o plano congelado de consolidação e pré-processamento da QP4."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any, Optional, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PLAN = HERE / "plano_consolidacao_preprocessamento_analitico_catalogo_v2.json"
RESULT = HERE / "resultado_auditoria_plano_consolidacao_preprocessamento_analitico_catalogo_v2.json"
EXPECTED_INPUTS = {
    "protocolo/configuracao_analitica_v1.json": "f5cf164c78f2d839e3026d223e5ee2da2717e5b54f89400fc97a1e65293d79e9",
    "protocolo/taxonomia_ataques.csv": "d6259297e84a6dcbfecd388599625121fa53e61879afd2c035c8539e2b3d96fe",
    "analises/preparacao_qp4/regras_parametros_restritivos_catalogo_v2.json": "1e5cf3f0a19a8dcab50d93deedcc35eeb3e93029602deed931d0c2b8723188df",
    "analises/preparacao_qp4/inventario_fontes_regras_parametros_catalogo_v2.json": "70c85bfc932fff3ff2a50d7b361b7448638bfc04b74f8b12799058c98db4229a",
    "analises/preparacao_qp4/plano_materializacao_restritiva_catalogo_v2.json": "7c50db65cebc36754d28772d4d2d2bbe79e0ac09d709bc034ab7ce7786939db4",
    "analises/preparacao_qp4/resultado_auditoria_materializacao_restritiva_catalogo_v2.json": "0e2316510724834431e488447ac8606bcb6010ea63fc96344b6adc7b83d61211",
    "analises/preparacao_qp4/plano_extensao_niveis_desenvolvimento_catalogo_v2.json": "7057d0ea000a099d703147f8be89346c01b850e9d218bf932702de6bb9552e50",
    "analises/preparacao_qp4/resultado_auditoria_materializacao_restritiva_niveis_catalogo_v2.json": "4372de96a14cf5664b301efd874efd4856c80fbe4fe326114276f97349d11a1e",
}
RUNS = ("run01", "run02", "run03")
LEVELS = ("L1", "L2", "L3")
EXTRACTORS = ("ntlflowlyzer", "scapy", "tshark")
GLOBAL_NON_PREDICTORS = {
    "source_row_number", "source_part", "time_relative_seconds", "phase", "condition",
    "provenance", "row_label", "label_scheme", "analysis_included", "attack_id",
    "family_id", "level", "run_id", "campaign_id", "service_id", "benign_profile",
    "extractor", "eligibility_decision", "rule_group", "rule_identity", "rule_sha256",
}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=RESULT)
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


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    errors: list[str] = []
    checks: list[str] = []

    def require(condition: bool, message: str) -> None:
        if condition:
            checks.append(message)
        else:
            errors.append(message)

    try:
        plan = load(PLAN)
        declared = {item["path"]: item["sha256"] for item in plan["normative_inputs"]}
        require(declared == EXPECTED_INPUTS, "oito insumos normativos e hashes congelados")
        for relative, expected in EXPECTED_INPUTS.items():
            path = ROOT / relative
            require(path.is_file() and sha(path) == expected, f"integridade normativa: {relative}")

        config = load(ROOT / "protocolo/configuracao_analitica_v1.json")
        rules_doc = load(HERE / "regras_parametros_restritivos_catalogo_v2.json")
        source_inventory = load(HERE / "inventario_fontes_regras_parametros_catalogo_v2.json")
        l1_audit = load(HERE / "resultado_auditoria_materializacao_restritiva_catalogo_v2.json")
        extension_plan = load(HERE / "plano_extensao_niveis_desenvolvimento_catalogo_v2.json")
        levels_audit = load(HERE / "resultado_auditoria_materializacao_restritiva_niveis_catalogo_v2.json")

        require(plan.get("status") == "frozen_before_analytical_inventory", "estado anterior ao inventário analítico")
        require(config.get("status") == "frozen_after_advisor_authorized_methodological_decision", "protocolo analítico congelado")
        require(tuple(plan["scope"]["development_runs"]) == RUNS, "escopo limitado aos três runs de desenvolvimento")
        require(tuple(plan["scope"]["attack_levels"]) == LEVELS, "escopo limitado a L1-L3")
        require(tuple(plan["scope"]["extractors"]) == EXTRACTORS, "três extratores declarados separadamente")
        require(plan["scope"].get("sample_units_remain_separate") is True, "unidades amostrais não concatenadas entre extratores")

        for run_id in RUNS:
            split = config["splits"][run_id]
            require(split.get("role") == "development" and split.get("feature_selection") is True, f"permissão de desenvolvimento: {run_id}")
        require(config["splits"]["run04"].get("feature_selection") is False, "run04 não seleciona atributos")
        require(config["splits"]["run05"].get("protected") is True and config["splits"]["run05"].get("feature_selection") is False, "run05 protegido")

        rules = rules_doc["rules"]
        pairs = source_inventory["attack_pairs"]
        rule_ids = {item["identity"] for item in rules}
        pair_ids = {item["identity"] for item in pairs}
        require(len(rules) == len(rule_ids) == 63, "63 regras com identidades únicas")
        require(len(pairs) == len(pair_ids) == 63 and pair_ids == rule_ids, "63 pares inventariados iguais às regras")
        require(len({item["attack_id"] for item in rules}) == 24, "24 ataques materializáveis")
        require(Counter(item["extractor"] for item in rules) == Counter({"ntlflowlyzer": 15, "scapy": 24, "tshark": 24}), "partição 15/24/24 por extrator")

        with (ROOT / "protocolo/taxonomia_ataques.csv").open(encoding="utf-8", newline="") as handle:
            taxonomy = list(csv.DictReader(handle))
        require(len(taxonomy) == 60 and len({row["attack_id"] for row in taxonomy}) == 60, "taxonomia com 60 ataques únicos")
        require({item["attack_id"] for item in rules} <= {row["attack_id"] for row in taxonomy}, "24 ataques cobertos pela taxonomia")

        l1_records = l1_audit.get("reports", [])
        l1_ids = {item["identity"] for item in l1_records}
        require(l1_audit.get("status") == "approved" and not l1_audit.get("errors"), "auditoria L1 aprovada sem erros")
        require(len(l1_records) == len(l1_ids) == 378, "378 artefatos L1 auditados")
        require(Counter(identity.split("/", 1)[0] for identity in l1_ids) == Counter({"attack": 189, "benign": 189}), "189 ataques e 189 controles L1")

        level_records = levels_audit.get("records", [])
        level_ids = {item["identity"] for item in level_records}
        require(levels_audit.get("status") == "approved" and not levels_audit.get("errors"), "auditoria L2/L3 aprovada sem erros")
        require(len(level_records) == len(level_ids) == 378, "378 artefatos L2/L3 auditados")
        require(all(identity.startswith("attack/") and identity.split("/")[3] in {"L2", "L3"} for identity in level_ids), "somente ataques L2/L3 na extensão")
        require(levels_audit.get("validation_accessed") is False and levels_audit.get("test_accessed") is False, "extensão sem acesso a validação/teste")

        expected_l1 = {f"attack/{rule['extractor']}/{rule['attack_id']}/L1/{run_id}" for rule in rules for run_id in RUNS}
        expected_levels = {f"attack/{rule['extractor']}/{rule['attack_id']}/{level}/{run_id}" for rule in rules for level in ("L2", "L3") for run_id in RUNS}
        require(expected_l1 <= l1_ids and len(expected_l1) == 189, "189 identidades adversariais L1 esperadas")
        require(expected_levels == level_ids and len(expected_levels) == 378, "378 identidades adversariais L2/L3 esperadas")
        require(extension_plan["scope"].get("attack_tasks") == 378 and extension_plan["scope"].get("existing_benign_tasks_reused") == 189, "cardinalidades do plano de extensão")

        scope = plan["scope"]
        require(scope.get("physical_attack_parquets") == 567 and scope.get("physical_benign_parquets") == 189 and scope.get("physical_input_parquets") == 756, "756 Parquets físicos particionados em 567/189")
        require(scope.get("logical_individual_analysis_cells") == 567, "567 células analíticas individuais")
        require(scope.get("audited_input_rows") == l1_audit["rows"] + levels_audit["rows"], "total de linhas derivado das auditorias")
        require(scope.get("audited_included_rows") == l1_audit["included_rows"] + levels_audit["included_rows"], "total de linhas incluídas derivado das auditorias")
        require(scope.get("audited_input_bytes") == l1_audit["bytes"] + levels_audit["bytes"], "total de bytes derivado das auditorias")

        predictors = plan["predictor_contract"]
        require(set(predictors["global_non_predictor_columns"]) == GLOBAL_NON_PREDICTORS, "21 metadados excluídos dos preditores")
        exclusions = predictors["label_dependency_exclusions"]
        exclusion_keys = {(item["extractor"], item["rule_group"]) for item in exclusions}
        required_keys = {(item["extractor"], item["rule_group"]) for item in rules}
        require(len(exclusions) == len(exclusion_keys) and exclusion_keys == required_keys, "blacklist cobre cada combinação extrator/grupo")
        exclusion_index = {(item["extractor"], item["rule_group"]): set(item["patterns"]) for item in exclusions}
        require(exclusion_index[("ntlflowlyzer", "direct_tcp_flag_signature")] == {"*flag*"}, "família completa de flags NTL excluída nas regras diretas")
        require(exclusion_index[("scapy", "direct_tcp_flag_signature")] == {"tcp_flags"} and exclusion_index[("tshark", "direct_tcp_flag_signature")] == {"tcp.flags"}, "flags de pacote excluídas nas regras diretas")
        require(exclusion_index[("scapy", "large_datagram_pressure")] == {"frame_len"} and exclusion_index[("tshark", "large_datagram_pressure")] == {"frame.len"}, "comprimento excluído da regra de datagrama grande")
        require(predictors.get("empty_primary_view_policy") == "Record not_analyzable_after_leakage_control; never restore an excluded predictor.", "sem restauração silenciosa de preditor")

        preprocessing = plan["preprocessing_contract"]
        require(preprocessing.get("missing_fraction_drop_greater_or_equal") == 0.99, "limiar de ausência 0,99")
        require(preprocessing.get("dominant_fraction_drop_greater_or_equal") == 0.995, "limiar quase constante 0,995")
        require(preprocessing["sampling"].get("global_seed") == 20260901 and preprocessing["sampling"].get("maximum_rows_per_physical_case_phase_condition") == 100000 and preprocessing["sampling"].get("replacement") is False, "amostragem determinística congelada")
        require(preprocessing.get("no_silent_fallback") is True, "falhas sem fallback silencioso")

        protection = plan["test_protection"]
        require(tuple(protection.get("allowed_runs", [])) == RUNS, "interface limitada a run01-run03")
        require(protection.get("validation_run04_accessed") is False and protection.get("protected_test_run05_accessed") is False, "plano não acessou validação/teste")
        require(protection.get("interface_exposes_run_selector") is False and protection.get("inventory_may_resolve_unlisted_runs") is False, "sem seletor ou resolução de runs não listados")
    except Exception as exc:
        errors.append(f"falha estrutural: {type(exc).__name__}: {exc}")

    result = {
        "schema_version": 1,
        "audit_id": "qp4_restrictive_analytical_consolidation_preprocessing_catalog_v2_plan_audit",
        "audited_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "status": "approved" if not errors else "rejected",
        "plan_path": str(PLAN.relative_to(ROOT)),
        "plan_sha256": sha(PLAN) if PLAN.is_file() else None,
        "auditor_sha256": sha(Path(__file__).resolve()),
        "checks_passed": len(checks),
        "checks": checks,
        "errors": errors,
        "validation_accessed": False,
        "test_accessed": False,
    }
    atomic_json(args.output, result)
    print(f"[audit] status={result['status']} checks={len(checks)} errors={len(errors)} result={args.output}")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
