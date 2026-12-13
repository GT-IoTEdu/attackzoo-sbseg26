#!/usr/bin/env python3
"""Audita independentemente a consolidação final A2 da Frente C / QP6."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import io
import json
import math
import os
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Optional, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCRIPT = Path(__file__).resolve()
BUILDER = HERE / "consolidar_resultados_finais_a2_catalogo_v2.py"
SELECTION = HERE / "manifesto_selecao_atributos_a2_catalogo_v2.json"
SELECTION_AUDIT = HERE / "resultado_auditoria_selecao_atributos_a2_catalogo_v2.json"
PLAN = HERE / "plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
PLAN_AUDIT = HERE / "resultado_auditoria_plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
VALIDATION = HERE / "manifesto_confirmacao_validacao_a2_run04_catalogo_v2.json"
VALIDATION_AUDIT = HERE / "resultado_auditoria_confirmacao_validacao_a2_run04_catalogo_v2.json"
TEST = HERE / "manifesto_teste_final_a2_run05_catalogo_v2.json"
TEST_AUDIT = HERE / "resultado_auditoria_teste_final_a2_run05_catalogo_v2.json"
CONSOLIDATION = HERE / "consolidacao_resultados_finais_a2_catalogo_v2.json"
PAIR_CSV = HERE / "resultados_finais_a2_por_par_catalogo_v2.csv"
ATTRIBUTE_CSV = HERE / "catalogo_atributos_finais_a2_catalogo_v2.csv"
TEST_TABLE = HERE / "TABELA_RESULTADOS_TESTE_FINAL_A2_POR_EXTRATOR_CATALOGO_V2.tex"
DELTA_TABLE = HERE / "TABELA_DELTA_VALIDACAO_TESTE_A2_POR_EXTRATOR_CATALOGO_V2.tex"
ATTRIBUTE_TABLE = HERE / "TABELA_ATRIBUTOS_RECORRENTES_A2_CATALOGO_V2.tex"
REPORT = HERE / "RESULTADO_CONSOLIDACAO_FINAL_A2_CATALOGO_V2.md"
RESULT = HERE / "resultado_auditoria_consolidacao_resultados_finais_a2_catalogo_v2.json"

HASHES = {
    "selection_manifest": "cfc95e446f86a181d7a05b5b0409cdd7b0d7e78ac83911c3d8633bd5a72579ca",
    "selection_audit": "069fb5cacff6356575bc1d64d415ad0aa22e03db26b4e23205120bc532f4e154",
    "confirmation_plan": "6138b6b2b10fc7717de5fc90f59d804b588181e7bff942a90ad771043ecda0b9",
    "confirmation_plan_audit": "6682b4c00c0bcd630a2956e048e71a1332d55fa471fef561e24265c845d6bfe7",
    "validation_manifest": "0606910b045e26643d10d447bfb40b31d6d7ade1fe670cfb0d704d2f96090d5f",
    "validation_audit": "5d9260d81d4c0b6154206ed555d362c0ff10a58cf0297c87ea480a3a776d1afd",
    "test_manifest": "959596d0de6a16fc386707d5b813f7718668417dd86a107bed4f4a94a08ab5f9",
    "test_audit": "ce81d390151be2310da58fdbfe7117b0cbfeac7dc4f30094e0ef779b0d239697",
}
SOURCE_PATHS = {
    "selection_manifest": SELECTION,
    "selection_audit": SELECTION_AUDIT,
    "confirmation_plan": PLAN,
    "confirmation_plan_audit": PLAN_AUDIT,
    "validation_manifest": VALIDATION,
    "validation_audit": VALIDATION_AUDIT,
    "test_manifest": TEST,
    "test_audit": TEST_AUDIT,
}
ARTIFACT_PATHS = (
    PAIR_CSV, ATTRIBUTE_CSV, TEST_TABLE, DELTA_TABLE, ATTRIBUTE_TABLE, REPORT
)
METRICS = ("balanced_accuracy", "macro_f1", "mcc", "pr_auc")
EXTRACTORS = ("ntlflowlyzer", "scapy", "tshark")
EXTRACTOR_LABELS = {
    "ntlflowlyzer": "NTLFlowLyzer", "scapy": "Scapy", "tshark": "TShark"
}
CONTRACT = {
    "research_question_current_number": "QP6",
    "historical_directory_number": "qp4",
    "descriptive_only": True,
    "new_inference": False,
    "model_fit": False,
    "feature_selection": False,
    "threshold_recalibration": False,
    "test_based_decision": False,
    "cross_extractor_row_pooling": False,
    "cross_pair_model_fitting": False,
    "source_scope": "versioned_audited_manifests_only",
}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--smoke-test", action="store_true")
    return parser.parse_args(argv)


def load(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise ValueError(f"objeto JSON esperado: {path}")
    return value


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(8 * 1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def bytes_sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def portable(path: Path) -> str:
    return str(path.resolve().relative_to(ROOT.resolve()))


def json_bytes(value: dict[str, Any]) -> bytes:
    return (
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
        + "\n"
    ).encode()


def atomic_write(path: Path, value: bytes) -> None:
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("wb") as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def source_inputs() -> tuple[dict[str, Any], ...]:
    for name, path in SOURCE_PATHS.items():
        observed = sha(path)
        if observed != HASHES[name]:
            raise ValueError(f"hash normativo divergente: {name}: {observed}")
    selection = load(SELECTION)
    selection_audit = load(SELECTION_AUDIT)
    plan = load(PLAN)
    plan_audit = load(PLAN_AUDIT)
    validation = load(VALIDATION)
    validation_audit = load(VALIDATION_AUDIT)
    test = load(TEST)
    test_audit = load(TEST_AUDIT)
    if not (
        selection.get("status") == "completed"
        and selection.get("test_accessed") is False
        and selection.get("validation_accessed") is False
        and selection_audit.get("status") == "approved"
        and selection_audit.get("errors") == []
        and selection_audit.get("selection_manifest_sha256") == HASHES["selection_manifest"]
        and selection_audit.get("test_accessed") is False
        and selection_audit.get("validation_accessed") is False
    ):
        raise ValueError("seleção de desenvolvimento não aprovada")
    if not (
        plan.get("status") == "frozen_before_run04_access"
        and plan.get("scope", {}).get("analyzable_pairs") == 59
        and plan.get("scope", {}).get("analyzable_attacks") == 22
        and plan_audit.get("status") == "approved"
        and plan_audit.get("failures") == []
        and plan_audit.get("plan_sha256") == HASHES["confirmation_plan"]
        and plan_audit.get("run04_accessed") is False
        and plan_audit.get("run05_accessed") is False
    ):
        raise ValueError("plano pré-confirmação não aprovado")
    if not (
        validation.get("status") == "frozen"
        and len(validation.get("pairs", [])) == 59
        and validation.get("run04_model_fit") is False
        and validation.get("run05_accessed") is False
        and validation_audit.get("status") == "approved"
        and validation_audit.get("approved_pairs") == 59
        and validation_audit.get("rejected_pairs") == 0
        and validation_audit.get("errors") == 0
        and validation_audit.get("confirmation_manifest_sha256")
        == HASHES["validation_manifest"]
        and validation_audit.get("run05_accessed") is False
    ):
        raise ValueError("validação independente não aprovada")
    if not (
        test.get("status") == "completed"
        and len(test.get("pairs", [])) == 59
        and test.get("model_fit") is False
        and test.get("final_test_contract", {}).get("test_metrics_used_for_decisions") is False
        and test_audit.get("status") == "approved"
        and test_audit.get("approved_pairs") == 59
        and test_audit.get("rejected_pairs") == 0
        and test_audit.get("errors") == 0
        and test_audit.get("final_manifest_sha256") == HASHES["test_manifest"]
        and test_audit.get("model_fit") is False
    ):
        raise ValueError("teste final independente não aprovado")
    return plan, validation, validation_audit, test, test_audit


def metric_mean(records: list[dict[str, Any]], path: tuple[str, ...]) -> dict[str, float]:
    def metrics(record: dict[str, Any]) -> dict[str, float]:
        value = record
        for key in path:
            value = value[key]
        return value
    return {
        metric: float(math.fsum(metrics(record)[metric] for record in records) / len(records))
        for metric in METRICS
    }


def delta(final: dict[str, float], previous: dict[str, float]) -> dict[str, float]:
    return {metric: float(final[metric] - previous[metric]) for metric in METRICS}


def reconstruct_pairs(
    plan: dict[str, Any], validation: dict[str, Any], validation_audit: dict[str, Any],
    test: dict[str, Any], test_audit: dict[str, Any]
) -> list[dict[str, Any]]:
    registry = {
        item["pair_identity"]: item
        for item in plan["candidate_registry"] if item.get("status") == "completed"
    }
    validations = {item["pair_identity"]: item for item in validation["pairs"]}
    validation_checks = {
        item["pair_identity"]: item for item in validation_audit["records"]
    }
    tests = {item["pair_identity"]: item for item in test["pairs"]}
    test_checks = {item["pair_identity"]: item for item in test_audit["records"]}
    identities = set(registry)
    if len(identities) != 59 or any(
        set(group) != identities
        for group in (validations, validation_checks, tests, test_checks)
    ):
        raise ValueError("universo de 59 pares não é bijetivo entre os insumos")
    output = []
    for identity in sorted(identities):
        source = registry[identity]
        validation_record = validations[identity]
        validation_check = validation_checks[identity]
        test_record = tests[identity]
        test_check = test_checks[identity]
        choice = validation_record["final_choice"]
        candidates = [
            item for item in source["unique_candidates"]
            if item["candidate_id"] == choice["candidate_id"]
        ]
        if len(candidates) != 1:
            raise ValueError(f"candidato final não bijetivo: {identity}")
        candidate = candidates[0]
        expected_frozen = {key: choice[key] for key in test_record["frozen_pipeline"]}
        if not (
            choice.get("choice_type") == "reduced_candidate"
            and choice.get("feature_order") == candidate.get("model_feature_order")
            and choice.get("feature_set_sha256") == candidate.get("feature_set_sha256")
            and candidate.get("actual_feature_count") == len(choice.get("feature_order", []))
            and validation_record.get("status") == "completed"
            and validation_check.get("status") == "approved"
            and validation_check.get("errors") == []
            and validation_check.get("semantic_result_sha256")
            == validation_record.get("semantic_result_sha256")
            and test_record.get("status") == "completed"
            and test_record.get("frozen_pipeline") == expected_frozen
            and test_check.get("status") == "approved"
            and test_check.get("errors") == []
            and test_check.get("semantic_result_sha256")
            == test_record.get("semantic_result_sha256")
        ):
            raise ValueError(f"cadeia de proveniência divergente: {identity}")
        feature_details = {
            item["feature"]: item
            for item in candidate["representative_development_feature_details"]
        }
        if set(feature_details) != set(choice["feature_order"]):
            raise ValueError(f"evidências de atributos divergentes: {identity}")
        validation_metrics = choice["aggregate_metrics"]
        test_metrics = test_record["aggregate_metrics"]
        if not all(
            math.isfinite(value)
            for metric in METRICS
            for value in (validation_metrics[metric], test_metrics[metric])
        ):
            raise ValueError(f"métrica não finita: {identity}")
        output.append({
            "pair_identity": identity,
            "attack_id": source["attack_id"],
            "family_id": source["family_id"],
            "extractor": source["extractor"],
            "matched_benign_service": source["matched_benign_service"],
            "final_pipeline": {
                key: choice[key] for key in (
                    "choice_type", "candidate_id", "physical_model_id", "feature_order",
                    "feature_set_sha256", "model_sha256", "model_semantic_sha256"
                )
            },
            "selection_evidence": {
                "requested_k_tier": candidate["requested_k_tier"],
                "actual_feature_count": candidate["actual_feature_count"],
                "representative_origin": candidate["representative_origin"],
                "origin_aliases": candidate["origin_aliases"],
                "stability": candidate["stability_tie_break"],
                "feature_details": [
                    feature_details[name] for name in choice["feature_order"]
                ],
            },
            "validation": {"split": "run04", "aggregate_metrics": validation_metrics},
            "test": {
                "split": "run05",
                "level_metrics": test_record["level_metrics"],
                "aggregate_metrics": test_metrics,
                "bootstrap": test_record["bootstrap"],
            },
            "test_minus_validation": delta(test_metrics, validation_metrics),
            "perfect_on_all_test_metrics": all(
                test_metrics[metric] == 1.0 for metric in METRICS
            ),
        })
    return output


def grouped(pairs: list[dict[str, Any]], fields: tuple[str, ...]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    for pair in pairs:
        groups[tuple(str(pair[field]) for field in fields)].append(pair)
    result = []
    for key, records in sorted(groups.items()):
        validation_mean = metric_mean(records, ("validation", "aggregate_metrics"))
        test_mean = metric_mean(records, ("test", "aggregate_metrics"))
        item = {field: value for field, value in zip(fields, key)}
        item.update({
            "pairs": len(records),
            "attacks": len({record["attack_id"] for record in records}),
            "extractors": sorted({record["extractor"] for record in records}),
            "validation_macro_mean": validation_mean,
            "test_macro_mean": test_mean,
            "test_minus_validation": delta(test_mean, validation_mean),
            "perfect_test_pairs": sum(
                record["perfect_on_all_test_metrics"] for record in records
            ),
        })
        result.append(item)
    return result


def extractor_sections(pairs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result = []
    for extractor in EXTRACTORS:
        records = [pair for pair in pairs if pair["extractor"] == extractor]
        validation_mean = metric_mean(records, ("validation", "aggregate_metrics"))
        test_mean = metric_mean(records, ("test", "aggregate_metrics"))
        stability = [pair["selection_evidence"]["stability"] for pair in records]
        kuncheva = [
            value["mean_pairwise_kuncheva"]
            for value in stability if value["kuncheva_defined"]
        ]
        minima = {}
        for metric in METRICS:
            minimum = min(pair["test"]["aggregate_metrics"][metric] for pair in records)
            minima[metric] = {
                "value": minimum,
                "pairs": sorted(
                    pair["pair_identity"] for pair in records
                    if pair["test"]["aggregate_metrics"][metric] == minimum
                ),
            }
        result.append({
            "extractor": extractor,
            "pairs": len(records),
            "attacks": len({pair["attack_id"] for pair in records}),
            "families": sorted({pair["family_id"] for pair in records}),
            "services": sorted({pair["matched_benign_service"] for pair in records}),
            "actual_feature_count_distribution": dict(sorted(Counter(
                str(pair["selection_evidence"]["actual_feature_count"])
                for pair in records
            ).items())),
            "representative_origin_counts": dict(sorted(Counter(
                pair["selection_evidence"]["representative_origin"]
                for pair in records
            ).items())),
            "validation_macro_mean": validation_mean,
            "test_macro_mean": test_mean,
            "test_minus_validation": delta(test_mean, validation_mean),
            "perfect_test_pairs": sum(
                pair["perfect_on_all_test_metrics"] for pair in records
            ),
            "minimum_test_metric": minima,
            "selected_set_stability": {
                "mean_pairwise_jaccard": {
                    "minimum": min(value["mean_pairwise_jaccard"] for value in stability),
                    "maximum": max(value["mean_pairwise_jaccard"] for value in stability),
                    "mean": float(math.fsum(
                        value["mean_pairwise_jaccard"] for value in stability
                    ) / len(stability)),
                },
                "mean_pairwise_kuncheva": None if not kuncheva else {
                    "minimum": min(kuncheva), "maximum": max(kuncheva),
                    "mean": float(math.fsum(kuncheva) / len(kuncheva)),
                },
                "mean_selected_cell_fraction": {
                    "minimum": min(
                        value["mean_selected_cell_fraction"] for value in stability
                    ),
                    "maximum": max(
                        value["mean_selected_cell_fraction"] for value in stability
                    ),
                    "mean": float(math.fsum(
                        value["mean_selected_cell_fraction"] for value in stability
                    ) / len(stability)),
                },
            },
        })
    return result


def semantic_key(extractor: str, attribute: str) -> Optional[str]:
    if (extractor, attribute) in {("scapy", "frame_len"), ("tshark", "frame.len")}:
        return "frame_length"
    return None


def reconstruct_attributes(pairs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    accumulators: dict[tuple[str, str], dict[str, Any]] = {}
    pair_counts = Counter(pair["extractor"] for pair in pairs)
    family_sets = {
        extractor: {pair["family_id"] for pair in pairs if pair["extractor"] == extractor}
        for extractor in EXTRACTORS
    }
    for pair in pairs:
        detail_by_name = {
            detail["feature"]: detail
            for detail in pair["selection_evidence"]["feature_details"]
        }
        for attribute in pair["final_pipeline"]["feature_order"]:
            key = (pair["extractor"], attribute)
            value = accumulators.setdefault(key, {
                "pairs": [], "attacks": set(), "families": set(), "services": set(),
                "evidence": [],
            })
            detail = detail_by_name[attribute]
            value["pairs"].append(pair["pair_identity"])
            value["attacks"].add(pair["attack_id"])
            value["families"].add(pair["family_id"])
            value["services"].add(pair["matched_benign_service"])
            value["evidence"].append({
                "pair_identity": pair["pair_identity"],
                "representative_origin": pair["selection_evidence"]["representative_origin"],
                "selected_cells": detail["selected_cells"],
                "distinct_runs": detail["distinct_runs"],
                "distinct_levels": detail["distinct_levels"],
                "mean_reciprocal_rank": detail["mean_reciprocal_rank"],
            })
    output = []
    for (extractor, attribute), value in accumulators.items():
        evidence = value["evidence"]
        pair_count = len(value["pairs"])
        output.append({
            "extractor": extractor,
            "attribute": attribute,
            "cross_extractor_equivalence_key": semantic_key(extractor, attribute),
            "structural_context": (
                "only_eligible_predictor" if extractor in {"scapy", "tshark"}
                else "selected_from_multivariate_space"
            ),
            "pair_count": pair_count,
            "pair_fraction_within_extractor": float(pair_count / pair_counts[extractor]),
            "selected_in_all_pairs_for_extractor": pair_count == pair_counts[extractor],
            "attack_count": len(value["attacks"]),
            "family_count": len(value["families"]),
            "families": sorted(value["families"]),
            "spans_all_analyzed_families_for_extractor": (
                value["families"] == family_sets[extractor]
            ),
            "service_count": len(value["services"]),
            "services": sorted(value["services"]),
            "pair_identities": sorted(value["pairs"]),
            "development_evidence": {
                "mean_selected_cells_of_9": float(math.fsum(
                    item["selected_cells"] for item in evidence
                ) / len(evidence)),
                "minimum_selected_cells_of_9": min(
                    item["selected_cells"] for item in evidence
                ),
                "maximum_selected_cells_of_9": max(
                    item["selected_cells"] for item in evidence
                ),
                "mean_reciprocal_rank": float(math.fsum(
                    item["mean_reciprocal_rank"] for item in evidence
                ) / len(evidence)),
                "minimum_distinct_runs": min(item["distinct_runs"] for item in evidence),
                "minimum_distinct_levels": min(
                    item["distinct_levels"] for item in evidence
                ),
                "per_pair": sorted(evidence, key=lambda item: item["pair_identity"]),
            },
        })
    order = {extractor: position for position, extractor in enumerate(EXTRACTORS)}
    output.sort(key=lambda item: (
        order[item["extractor"]], -item["pair_count"], item["attribute"]
    ))
    return output


def reconstruct_cross_extractor(pairs: list[dict[str, Any]]) -> dict[str, Any]:
    by_identity = {pair["pair_identity"]: pair for pair in pairs}
    attacks = sorted(
        pair["attack_id"] for pair in pairs if pair["extractor"] == "scapy"
    )
    exact = []
    for attack in attacks:
        scapy = by_identity[f"{attack}/scapy"]
        tshark = by_identity[f"{attack}/tshark"]
        if (
            scapy["test"]["level_metrics"] == tshark["test"]["level_metrics"]
            and scapy["test"]["aggregate_metrics"]
            == tshark["test"]["aggregate_metrics"]
        ):
            exact.append(attack)
    return {
        "packet_extractors": {
            "shared_attacks": len(attacks),
            "exact_test_metric_matches": len(exact),
            "exact_test_metric_match_attacks": exact,
            "selected_attributes": {"scapy": "frame_len", "tshark": "frame.len"},
            "semantic_equivalence_key": "frame_length",
            "interpretation": "único preditor elegível em cada trilha por pacote",
        },
        "exact_attribute_name_intersection_all_three_extractors": [],
        "semantic_core_all_three_extractors": [],
        "claim_of_universal_catalog_core": False,
        "reason": (
            "Somente quatro das sete famílias são analisáveis; o conceito de comprimento "
            "de quadro não aparece nos subconjuntos NTLFlowLyzer selecionados e nenhum "
            "atributo exato abrange todas as trilhas."
        ),
    }


def expected_sections(inputs: tuple[dict[str, Any], ...]) -> dict[str, Any]:
    plan, validation, validation_audit, test, test_audit = inputs
    pairs = reconstruct_pairs(plan, validation, validation_audit, test, test_audit)
    attributes = reconstruct_attributes(pairs)
    validation_mean = metric_mean(pairs, ("validation", "aggregate_metrics"))
    test_mean = metric_mean(pairs, ("test", "aggregate_metrics"))
    return {
        "scope": {
            "catalog_attack_extractor_pairs": 180,
            "materializable_pairs": plan["scope"]["materializable_pairs"],
            "analyzable_pairs": len(pairs),
            "analyzable_attacks": len({pair["attack_id"] for pair in pairs}),
            "represented_families": sorted({pair["family_id"] for pair in pairs}),
            "represented_family_count": len({pair["family_id"] for pair in pairs}),
            "catalog_family_count": 7,
            "extractor_pair_counts": dict(sorted(Counter(
                pair["extractor"] for pair in pairs
            ).items())),
            "excluded_after_materialization_pairs": plan["scope"]["excluded_pairs"],
        },
        "summary": {
            "pairs": len(pairs),
            "selected_feature_assignments": sum(
                len(pair["final_pipeline"]["feature_order"]) for pair in pairs
            ),
            "unique_exact_attributes": len(attributes),
            "unique_exact_attributes_by_extractor": dict(sorted(Counter(
                item["extractor"] for item in attributes
            ).items())),
            "validation_macro_mean_across_pairs": validation_mean,
            "test_macro_mean_across_pairs": test_mean,
            "test_minus_validation": delta(test_mean, validation_mean),
            "perfect_test_pairs": sum(pair["perfect_on_all_test_metrics"] for pair in pairs),
            "final_choice_counts": dict(sorted(Counter(
                pair["final_pipeline"]["choice_type"] for pair in pairs
            ).items())),
            "requested_k_tier_counts": dict(sorted(Counter(
                str(pair["selection_evidence"]["requested_k_tier"])
                for pair in pairs
            ).items())),
        },
        "extractor_summaries": extractor_sections(pairs),
        "family_summaries": grouped(pairs, ("family_id",)),
        "family_extractor_summaries": grouped(pairs, ("family_id", "extractor")),
        "service_summaries": grouped(pairs, ("matched_benign_service",)),
        "service_extractor_summaries": grouped(
            pairs, ("matched_benign_service", "extractor")
        ),
        "cross_extractor_summary": reconstruct_cross_extractor(pairs),
        "pair_results": pairs,
        "attribute_catalog": attributes,
        "interpretation_limits": [
            "Os resultados cobrem 59 pares ataque-extrator, 22 ataques e quatro das sete famílias.",
            "As trilhas dos extratores têm unidades observacionais distintas e suas linhas não foram reunidas.",
            "Scapy e TShark conservaram apenas o comprimento do quadro; a recorrência é estruturalmente trivial.",
            "Os resultados do NTLFlowLyzer aplicam-se somente ao subconjunto IPv4/TCP elegível.",
            "Os rótulos derivam de regras de tráfego congeladas e não comprovam isoladamente o sucesso do ataque.",
            "As métricas de teste e os intervalos bootstrap são descritivos e não alteraram qualquer pipeline.",
            "Não se reivindica um núcleo universal de atributos nos três extratores e nas sete famílias.",
            "A interpretação SHAP e a comparação permissiva versus restritiva estão fora desta consolidação.",
        ],
    }


def float_text(value: Optional[float]) -> str:
    return "" if value is None else format(value, ".12g")


def csv_content(fields: list[str], rows: list[dict[str, Any]]) -> bytes:
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode()


def pair_csv(value: dict[str, Any]) -> bytes:
    fields = [
        "pair_identity", "attack_id", "family_id", "extractor", "matched_benign_service",
        "candidate_id", "features", "feature_count", "representative_origin",
        "requested_k_tier", "mean_pairwise_jaccard", "mean_pairwise_kuncheva",
        "mean_selected_cell_fraction",
    ]
    for split in ("validation", "test", "delta"):
        fields.extend(f"{split}_{metric}" for metric in METRICS)
    for metric in METRICS:
        fields.extend((f"test_{metric}_ci_low", f"test_{metric}_ci_high"))
    fields.append("perfect_on_all_test_metrics")
    rows = []
    for pair in value["pair_results"]:
        stability = pair["selection_evidence"]["stability"]
        row: dict[str, Any] = {
            "pair_identity": pair["pair_identity"], "attack_id": pair["attack_id"],
            "family_id": pair["family_id"], "extractor": pair["extractor"],
            "matched_benign_service": pair["matched_benign_service"],
            "candidate_id": pair["final_pipeline"]["candidate_id"],
            "features": "|".join(pair["final_pipeline"]["feature_order"]),
            "feature_count": pair["selection_evidence"]["actual_feature_count"],
            "representative_origin": pair["selection_evidence"]["representative_origin"],
            "requested_k_tier": pair["selection_evidence"]["requested_k_tier"],
            "mean_pairwise_jaccard": float_text(stability["mean_pairwise_jaccard"]),
            "mean_pairwise_kuncheva": float_text(stability["mean_pairwise_kuncheva"]),
            "mean_selected_cell_fraction": float_text(
                stability["mean_selected_cell_fraction"]
            ),
            "perfect_on_all_test_metrics": str(
                pair["perfect_on_all_test_metrics"]
            ).lower(),
        }
        for metric in METRICS:
            row[f"validation_{metric}"] = float_text(
                pair["validation"]["aggregate_metrics"][metric]
            )
            row[f"test_{metric}"] = float_text(pair["test"]["aggregate_metrics"][metric])
            row[f"delta_{metric}"] = float_text(pair["test_minus_validation"][metric])
            interval = pair["test"]["bootstrap"]["intervals"][metric]["percentile_interval"]
            row[f"test_{metric}_ci_low"] = float_text(interval[0])
            row[f"test_{metric}_ci_high"] = float_text(interval[1])
        rows.append(row)
    return csv_content(fields, rows)


def attribute_csv(value: dict[str, Any]) -> bytes:
    fields = [
        "extractor", "attribute", "cross_extractor_equivalence_key", "structural_context",
        "pair_count", "pair_fraction_within_extractor", "selected_in_all_pairs_for_extractor",
        "attack_count", "family_count", "families", "spans_all_analyzed_families_for_extractor",
        "service_count", "services", "pair_identities", "mean_selected_cells_of_9",
        "minimum_selected_cells_of_9", "maximum_selected_cells_of_9",
        "mean_reciprocal_rank", "minimum_distinct_runs", "minimum_distinct_levels",
    ]
    rows = []
    for item in value["attribute_catalog"]:
        evidence = item["development_evidence"]
        rows.append({
            "extractor": item["extractor"], "attribute": item["attribute"],
            "cross_extractor_equivalence_key": item["cross_extractor_equivalence_key"] or "",
            "structural_context": item["structural_context"], "pair_count": item["pair_count"],
            "pair_fraction_within_extractor": float_text(
                item["pair_fraction_within_extractor"]
            ),
            "selected_in_all_pairs_for_extractor": str(
                item["selected_in_all_pairs_for_extractor"]
            ).lower(),
            "attack_count": item["attack_count"], "family_count": item["family_count"],
            "families": "|".join(item["families"]),
            "spans_all_analyzed_families_for_extractor": str(
                item["spans_all_analyzed_families_for_extractor"]
            ).lower(),
            "service_count": item["service_count"], "services": "|".join(item["services"]),
            "pair_identities": "|".join(item["pair_identities"]),
            "mean_selected_cells_of_9": float_text(evidence["mean_selected_cells_of_9"]),
            "minimum_selected_cells_of_9": evidence["minimum_selected_cells_of_9"],
            "maximum_selected_cells_of_9": evidence["maximum_selected_cells_of_9"],
            "mean_reciprocal_rank": float_text(evidence["mean_reciprocal_rank"]),
            "minimum_distinct_runs": evidence["minimum_distinct_runs"],
            "minimum_distinct_levels": evidence["minimum_distinct_levels"],
        })
    return csv_content(fields, rows)


def tex_escape(value: str) -> str:
    replacements = {
        "\\": r"\textbackslash{}", "&": r"\&", "%": r"\%", "$": r"\$",
        "#": r"\#", "_": r"\_", "{": r"\{", "}": r"\}",
        "~": r"\textasciitilde{}", "^": r"\textasciicircum{}",
    }
    return "".join(replacements.get(character, character) for character in value)


def pt(value: float, signed: bool = False, precision: int = 4) -> str:
    return (
        f"{value:+.{precision}f}" if signed else f"{value:.{precision}f}"
    ).replace(".", ",")


def test_table(value: dict[str, Any]) -> bytes:
    lines = [
        "% Gerado por consolidar_resultados_finais_a2_catalogo_v2.py.",
        "\\begin{table}[htbp]", "\\centering",
        "\\caption{Métricas finais dos subconjuntos congelados em \\texttt{run05}.}",
        "\\label{tab:frente-c-resultados-teste-final}", "\\small",
        "\\begin{tabularx}{\\textwidth}{@{}Zrrrrr@{}}", "\\toprule",
        "\\textbf{Extrator} & \\textbf{Pares} & \\textbf{Acurácia} & \\textbf{Macro-F1} & \\textbf{MCC} & \\textbf{PR-AUC} \\\\",
        " & & \\textbf{balanceada} & & & \\\\", "\\midrule",
    ]
    for item in value["extractor_summaries"]:
        metrics = item["test_macro_mean"]
        lines.append(
            f"{EXTRACTOR_LABELS[item['extractor']]} & {item['pairs']} & "
            f"{pt(metrics['balanced_accuracy'])} & {pt(metrics['macro_f1'])} & "
            f"{pt(metrics['mcc'])} & {pt(metrics['pr_auc'])} \\\\"
        )
    lines.extend([
        "\\bottomrule", "\\end{tabularx}",
        "\\legend{Fonte: Elaborado pelo autor a partir do manifesto final e da auditoria independente. Primeiro foi calculada a média dos três níveis por par; em seguida, a macro média dos pares de cada extrator. Não há agregação de linhas entre extratores.}",
        "\\end{table}", "",
    ])
    return "\n".join(lines).encode()


def delta_table(value: dict[str, Any]) -> bytes:
    lines = [
        "% Gerado por consolidar_resultados_finais_a2_catalogo_v2.py.",
        "\\begin{table}[htbp]", "\\centering",
        "\\caption{Variação descritiva das métricas entre validação e teste final.}",
        "\\label{tab:frente-c-delta-validacao-teste}", "\\small",
        "\\begin{tabularx}{\\textwidth}{@{}Zrrrr@{}}", "\\toprule",
        "\\textbf{Extrator} & $\\Delta$ \\textbf{Acurácia balanceada} & $\\Delta$ \\textbf{Macro-F1} & $\\Delta$ \\textbf{MCC} & $\\Delta$ \\textbf{PR-AUC} \\\\",
        "\\midrule",
    ]
    for item in value["extractor_summaries"]:
        change = item["test_minus_validation"]
        lines.append(
            f"{EXTRACTOR_LABELS[item['extractor']]} & {pt(change['balanced_accuracy'], True, 6)} & "
            f"{pt(change['macro_f1'], True, 6)} & {pt(change['mcc'], True, 6)} & "
            f"{pt(change['pr_auc'], True, 6)} \\\\"
        )
    lines.extend([
        "\\bottomrule", "\\end{tabularx}",
        "\\legend{Fonte: Elaborado pelo autor. Cada diferença corresponde a \\texttt{run05} menos \\texttt{run04}, após macroagregação por par e extrator. Valores arredondados a seis casas decimais. As diferenças são descritivas e não foram usadas para alterar os pipelines.}",
        "\\end{table}", "",
    ])
    return "\n".join(lines).encode()


def attribute_table(value: dict[str, Any]) -> bytes:
    selected = []
    for extractor in EXTRACTORS:
        candidates = [
            item for item in value["attribute_catalog"] if item["extractor"] == extractor
        ]
        selected.extend(candidates[:5] if extractor == "ntlflowlyzer" else candidates[:1])
    lines = [
        "% Gerado por consolidar_resultados_finais_a2_catalogo_v2.py.",
        "\\begin{table}[htbp]", "\\centering",
        "\\caption{Atributos finais mais recorrentes por trilha de extração.}",
        "\\label{tab:frente-c-atributos-recorrentes}", "\\small",
        "\\begin{tabularx}{\\textwidth}{@{}P{0.18\\textwidth}Zrrr@{}}", "\\toprule",
        "\\textbf{Extrator} & \\textbf{Atributo} & \\textbf{Pares} & \\textbf{Famílias} & \\textbf{Serviços} \\\\",
        "\\midrule",
    ]
    for item in selected:
        lines.append(
            f"{EXTRACTOR_LABELS[item['extractor']]} & \\texttt{{{tex_escape(item['attribute'])}}} & "
            f"{item['pair_count']} & {item['family_count']} & {item['service_count']} \\\\"
        )
    lines.extend([
        "\\bottomrule", "\\end{tabularx}",
        "\\legend{Fonte: Elaborado pelo autor. Para NTLFlowLyzer, são mostrados os cinco atributos com maior cobertura de pares; o catálogo completo está no artefato CSV. Em Scapy e TShark, o comprimento do quadro era o único preditor elegível, portanto sua recorrência é estrutural.}",
        "\\end{table}", "",
    ])
    return "\n".join(lines).encode()


def report(value: dict[str, Any]) -> bytes:
    summary = value["summary"]
    packet = value["cross_extractor_summary"]["packet_extractors"]
    top = [
        item for item in value["attribute_catalog"] if item["extractor"] == "ntlflowlyzer"
    ][:5]
    lines = [
        "# Consolidação final A2 — Frente C / QP6", "",
        "Este relatório é uma projeção descritiva de manifestos versionados e auditados. Não houve nova inferência, ajuste, seleção ou decisão orientada pelo teste.", "",
        "## Escopo", "",
        f"- {summary['pairs']} pares analisáveis, 22 ataques e quatro das sete famílias do catálogo;",
        f"- {summary['selected_feature_assignments']} atribuições de atributos finais e {summary['unique_exact_attributes']} nomes exatos distintos;",
        f"- {summary['perfect_test_pairs']} pares com valor 1,0 nas quatro métricas agregadas de teste;",
        f"- {packet['exact_test_metric_matches']}/{packet['shared_attacks']} ataques com métricas idênticas entre Scapy e TShark.", "",
        "## Resultados por extrator", "",
        "| Extrator | Pares | BA | Macro-F1 | MCC | PR-AUC |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for item in value["extractor_summaries"]:
        metrics = item["test_macro_mean"]
        lines.append(
            f"| {EXTRACTOR_LABELS[item['extractor']]} | {item['pairs']} | "
            f"{pt(metrics['balanced_accuracy'])} | {pt(metrics['macro_f1'])} | "
            f"{pt(metrics['mcc'])} | {pt(metrics['pr_auc'])} |"
        )
    lines.extend(["", "## Atributos NTLFlowLyzer mais recorrentes", ""])
    for item in top:
        lines.append(
            f"- `{item['attribute']}`: {item['pair_count']}/15 pares, "
            f"{item['family_count']} famílias e {item['service_count']} serviços."
        )
    lines.extend([
        "", "Scapy e TShark conservaram somente `frame_len` e `frame.len`, respectivamente. A recorrência integral desses atributos decorre do espaço elegível unitário e não prova, isoladamente, generalidade discriminativa.",
        "", "## Limites", "",
    ])
    lines.extend(f"- {item}" for item in value["interpretation_limits"])
    lines.extend(["", f"Manifesto de teste: `{HASHES['test_manifest']}`.", ""])
    return "\n".join(lines).encode()


def expected_artifacts(value: dict[str, Any]) -> dict[Path, bytes]:
    return {
        PAIR_CSV: pair_csv(value), ATTRIBUTE_CSV: attribute_csv(value),
        TEST_TABLE: test_table(value), DELTA_TABLE: delta_table(value),
        ATTRIBUTE_TABLE: attribute_table(value), REPORT: report(value),
    }


def require_equal(label: str, observed: Any, expected: Any) -> None:
    if observed != expected:
        observed_hash = bytes_sha(json.dumps(
            observed, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode())
        expected_hash = bytes_sha(json.dumps(
            expected, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode())
        raise ValueError(
            f"seção divergente: {label}: observado={observed_hash} esperado={expected_hash}"
        )


def audit(inputs: tuple[dict[str, Any], ...], expected: dict[str, Any]) -> dict[str, Any]:
    value = load(CONSOLIDATION)
    if set(value) != {
        "schema_version", "consolidation_id", "status", "generated_at_utc", "builder",
        "normative_hashes", "contract", "scope", "summary", "extractor_summaries",
        "family_summaries", "family_extractor_summaries", "service_summaries",
        "service_extractor_summaries", "cross_extractor_summary", "pair_results",
        "attribute_catalog", "interpretation_limits", "artifacts",
    }:
        raise ValueError("campos de topo inesperados na consolidação")
    if not (
        value["schema_version"] == 1
        and value["consolidation_id"] == "qp6_a2_final_results_catalog_v2"
        and value["status"] == "completed"
        and isinstance(value["generated_at_utc"], str)
        and value["normative_hashes"] == HASHES
        and value["contract"] == CONTRACT
        and value["builder"] == {"path": portable(BUILDER), "sha256": sha(BUILDER)}
    ):
        raise ValueError("metadados ou mecanismo da consolidação divergentes")
    for section, expected_value in expected.items():
        require_equal(section, value[section], expected_value)
    artifacts = expected_artifacts(value)
    expected_manifest = [
        {"path": portable(path), "bytes": len(content), "sha256": bytes_sha(content)}
        for path, content in artifacts.items()
    ]
    require_equal("artifacts", value["artifacts"], expected_manifest)
    checked = []
    for path, expected_content in artifacts.items():
        observed_content = path.read_bytes()
        if observed_content != expected_content:
            raise ValueError(f"bytes divergentes no artefato: {portable(path)}")
        checked.append({
            "path": portable(path), "bytes": len(observed_content),
            "sha256": bytes_sha(observed_content),
        })
    return {
        "schema_version": 1,
        "audit_id": "qp6_a2_final_results_consolidation_audit_v2",
        "status": "approved",
        "generated_at_utc": now(),
        "auditor": {"path": portable(SCRIPT), "sha256": sha(SCRIPT)},
        "builder": {"path": portable(BUILDER), "sha256": sha(BUILDER)},
        "consolidation": {"path": portable(CONSOLIDATION), "sha256": sha(CONSOLIDATION)},
        "normative_hashes": HASHES,
        "contract": CONTRACT,
        "counts": {
            "pairs": len(expected["pair_results"]),
            "attributes": len(expected["attribute_catalog"]),
            "side_artifacts": len(checked),
            "semantic_sections": len(expected),
        },
        "checks": {
            "normative_source_hashes": True,
            "source_approval_chain": True,
            "builder_mechanism_hash": True,
            "independent_pair_reconstruction": True,
            "independent_group_reconstruction": True,
            "independent_attribute_reconstruction": True,
            "cross_extractor_reconciliation": True,
            "artifact_manifest": True,
            "artifact_exact_bytes": True,
            "no_new_inference": True,
            "no_test_based_decision": True,
        },
        "artifacts": checked,
        "errors": [],
    }


def smoke_test() -> int:
    records = [
        {"m": {metric: 0.25 for metric in METRICS}},
        {"m": {metric: 0.75 for metric in METRICS}},
    ]
    if metric_mean(records, ("m",)) != {metric: 0.5 for metric in METRICS}:
        raise ValueError("macro média sintética divergente")
    sample = csv_content(["a", "b"], [{"a": "x,y", "b": "z"}])
    if (
        sample != b'a,b\n"x,y",z\n'
        or tex_escape("a_b&c%#") != r"a\_b\&c\%\#"
        or pt(0.000031, signed=True, precision=6) != "+0,000031"
    ):
        raise ValueError("serializadores sintéticos divergentes")
    print(
        "[consolidation-audit-smoke-test] state=approved "
        f"sample_sha256={bytes_sha(sample)}"
    )
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try:
        if args.smoke_test:
            return smoke_test()
        inputs = source_inputs()
        expected = expected_sections(inputs)
        if args.dry_run:
            print(
                "[consolidation-audit-dry-run] state=ready "
                f"pairs={len(expected['pair_results'])} "
                f"attributes={len(expected['attribute_catalog'])} side_artifacts=6"
            )
            print(
                "[consolidation-audit-dry-run] independent_builder_import=false "
                "new_inference=false model_fit=false test_based_decision=false"
            )
            return 0
        result = audit(inputs, expected)
        atomic_write(RESULT, json_bytes(result))
        print(
            "[consolidation-audit] state=approved "
            f"pairs={result['counts']['pairs']} attributes={result['counts']['attributes']} "
            f"artifacts={result['counts']['side_artifacts'] + 1} "
            f"output_sha256={sha(RESULT)}"
        )
        return 0
    except Exception as exc:
        print(f"[consolidation-audit] ERROR {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
