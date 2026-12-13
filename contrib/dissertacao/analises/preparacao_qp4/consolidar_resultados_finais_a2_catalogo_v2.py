#!/usr/bin/env python3
"""Consolida resultados finais auditados da seleção A2, sem nova inferência."""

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
SELECTION = HERE / "manifesto_selecao_atributos_a2_catalogo_v2.json"
SELECTION_AUDIT = HERE / "resultado_auditoria_selecao_atributos_a2_catalogo_v2.json"
PLAN = HERE / "plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
PLAN_AUDIT = HERE / "resultado_auditoria_plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
VALIDATION = HERE / "manifesto_confirmacao_validacao_a2_run04_catalogo_v2.json"
VALIDATION_AUDIT = HERE / "resultado_auditoria_confirmacao_validacao_a2_run04_catalogo_v2.json"
TEST = HERE / "manifesto_teste_final_a2_run05_catalogo_v2.json"
TEST_AUDIT = HERE / "resultado_auditoria_teste_final_a2_run05_catalogo_v2.json"
OUTPUT = HERE / "consolidacao_resultados_finais_a2_catalogo_v2.json"
PAIR_CSV = HERE / "resultados_finais_a2_por_par_catalogo_v2.csv"
ATTRIBUTE_CSV = HERE / "catalogo_atributos_finais_a2_catalogo_v2.csv"
TEST_TABLE = HERE / "TABELA_RESULTADOS_TESTE_FINAL_A2_POR_EXTRATOR_CATALOGO_V2.tex"
DELTA_TABLE = HERE / "TABELA_DELTA_VALIDACAO_TESTE_A2_POR_EXTRATOR_CATALOGO_V2.tex"
ATTRIBUTE_TABLE = HERE / "TABELA_ATRIBUTOS_RECORRENTES_A2_CATALOGO_V2.tex"
REPORT = HERE / "RESULTADO_CONSOLIDACAO_FINAL_A2_CATALOGO_V2.md"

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
INPUT_PATHS = {
    "selection_manifest": SELECTION,
    "selection_audit": SELECTION_AUDIT,
    "confirmation_plan": PLAN,
    "confirmation_plan_audit": PLAN_AUDIT,
    "validation_manifest": VALIDATION,
    "validation_audit": VALIDATION_AUDIT,
    "test_manifest": TEST,
    "test_audit": TEST_AUDIT,
}
METRICS = ("balanced_accuracy", "macro_f1", "mcc", "pr_auc")
EXTRACTORS = ("ntlflowlyzer", "scapy", "tshark")
EXTRACTOR_LABELS = {
    "ntlflowlyzer": "NTLFlowLyzer",
    "scapy": "Scapy",
    "tshark": "TShark",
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


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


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


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def canonical_sha(value: Any) -> str:
    return bytes_sha(canonical_bytes(value))


def json_bytes(value: dict[str, Any]) -> bytes:
    return (
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
        + "\n"
    ).encode()


def portable(path: Path) -> str:
    return str(path.resolve().relative_to(ROOT.resolve()))


def atomic_write(path: Path, value: bytes) -> None:
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("wb") as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def validate_inputs() -> tuple[dict[str, Any], ...]:
    for name, path in INPUT_PATHS.items():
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
    if (
        selection.get("status") != "completed"
        or selection.get("test_accessed") is not False
        or selection.get("validation_accessed") is not False
        or selection_audit.get("status") != "approved"
        or selection_audit.get("errors") != []
        or selection_audit.get("selection_manifest_sha256") != HASHES["selection_manifest"]
        or selection_audit.get("test_accessed") is not False
        or selection_audit.get("validation_accessed") is not False
    ):
        raise ValueError("seleção de desenvolvimento não aprovada")
    if (
        plan.get("status") != "frozen_before_run04_access"
        or plan.get("scope", {}).get("analyzable_pairs") != 59
        or plan.get("scope", {}).get("analyzable_attacks") != 22
        or plan_audit.get("status") != "approved"
        or plan_audit.get("failures") != []
        or plan_audit.get("plan_sha256") != HASHES["confirmation_plan"]
        or plan_audit.get("run04_accessed") is not False
        or plan_audit.get("run05_accessed") is not False
    ):
        raise ValueError("plano congelado não aprovado")
    if (
        validation.get("status") != "frozen"
        or len(validation.get("pairs", [])) != 59
        or validation.get("run04_model_fit") is not False
        or validation.get("run05_accessed") is not False
        or validation_audit.get("status") != "approved"
        or validation_audit.get("approved_pairs") != 59
        or validation_audit.get("rejected_pairs") != 0
        or validation_audit.get("errors") != 0
        or validation_audit.get("confirmation_manifest_sha256")
        != HASHES["validation_manifest"]
        or validation_audit.get("run05_accessed") is not False
    ):
        raise ValueError("confirmação de validação não aprovada")
    if (
        test.get("status") != "completed"
        or len(test.get("pairs", [])) != 59
        or test.get("model_fit") is not False
        or test.get("final_test_contract", {}).get("test_metrics_used_for_decisions")
        is not False
        or test_audit.get("status") != "approved"
        or test_audit.get("approved_pairs") != 59
        or test_audit.get("rejected_pairs") != 0
        or test_audit.get("errors") != 0
        or test_audit.get("final_manifest_sha256") != HASHES["test_manifest"]
        or test_audit.get("model_fit") is not False
    ):
        raise ValueError("teste final não aprovado")
    return selection, plan, validation, validation_audit, test, test_audit


def metric_mean(records: list[dict[str, Any]], field: str) -> dict[str, float]:
    return {
        metric: float(math.fsum(record[field][metric] for record in records) / len(records))
        for metric in METRICS
    }


def metric_delta(
    test_metrics: dict[str, float], validation_metrics: dict[str, float]
) -> dict[str, float]:
    return {
        metric: float(test_metrics[metric] - validation_metrics[metric])
        for metric in METRICS
    }


def selected_candidate(pair: dict[str, Any], choice: dict[str, Any]) -> dict[str, Any]:
    matches = [
        item for item in pair["unique_candidates"]
        if item["candidate_id"] == choice["candidate_id"]
    ]
    if len(matches) != 1:
        raise ValueError(f"candidato final não resolvido: {pair['pair_identity']}")
    candidate = matches[0]
    if (
        choice.get("choice_type") != "reduced_candidate"
        or candidate.get("model_feature_order") != choice.get("feature_order")
        or candidate.get("feature_set_sha256") != choice.get("feature_set_sha256")
        or candidate.get("actual_feature_count") != len(choice.get("feature_order", []))
    ):
        raise ValueError(f"vínculo da escolha divergente: {pair['pair_identity']}")
    return candidate


def build_pair_records(
    plan: dict[str, Any],
    validation: dict[str, Any],
    validation_audit: dict[str, Any],
    test: dict[str, Any],
    test_audit: dict[str, Any],
) -> list[dict[str, Any]]:
    plan_pairs = {
        item["pair_identity"]: item
        for item in plan["candidate_registry"] if item["status"] == "completed"
    }
    validation_pairs = {item["pair_identity"]: item for item in validation["pairs"]}
    validation_audits = {
        item["pair_identity"]: item for item in validation_audit["records"]
    }
    test_pairs = {item["pair_identity"]: item for item in test["pairs"]}
    test_audits = {item["pair_identity"]: item for item in test_audit["records"]}
    identities = set(plan_pairs)
    if (
        len(identities) != 59
        or any(set(values) != identities for values in (
            validation_pairs, validation_audits, test_pairs, test_audits
        ))
    ):
        raise ValueError("universo de pares divergente")
    records = []
    for identity in sorted(identities):
        pair = plan_pairs[identity]
        validation_entry = validation_pairs[identity]
        validation_audit_entry = validation_audits[identity]
        test_entry = test_pairs[identity]
        test_audit_entry = test_audits[identity]
        choice = validation_entry["final_choice"]
        candidate = selected_candidate(pair, choice)
        expected_frozen = {
            key: choice[key] for key in test_entry["frozen_pipeline"]
        }
        if (
            validation_entry.get("status") != "completed"
            or validation_audit_entry.get("status") != "approved"
            or validation_audit_entry.get("errors") != []
            or validation_audit_entry.get("semantic_result_sha256")
            != validation_entry.get("semantic_result_sha256")
            or test_entry.get("status") != "completed"
            or test_entry.get("frozen_pipeline") != expected_frozen
            or test_audit_entry.get("status") != "approved"
            or test_audit_entry.get("errors") != []
            or test_audit_entry.get("semantic_result_sha256")
            != test_entry.get("semantic_result_sha256")
        ):
            raise ValueError(f"cadeia auditada divergente: {identity}")
        validation_metrics = choice["aggregate_metrics"]
        test_metrics = test_entry["aggregate_metrics"]
        for metric in METRICS:
            values = [validation_metrics[metric], test_metrics[metric]]
            if not all(math.isfinite(value) for value in values):
                raise ValueError(f"métrica não finita: {identity}/{metric}")
        details = {
            item["feature"]: item
            for item in candidate["representative_development_feature_details"]
        }
        if set(details) != set(choice["feature_order"]):
            raise ValueError(f"evidência de atributos divergente: {identity}")
        records.append({
            "pair_identity": identity,
            "attack_id": pair["attack_id"],
            "family_id": pair["family_id"],
            "extractor": pair["extractor"],
            "matched_benign_service": pair["matched_benign_service"],
            "final_pipeline": {
                "choice_type": choice["choice_type"],
                "candidate_id": choice["candidate_id"],
                "physical_model_id": choice["physical_model_id"],
                "feature_order": choice["feature_order"],
                "feature_set_sha256": choice["feature_set_sha256"],
                "model_sha256": choice["model_sha256"],
                "model_semantic_sha256": choice["model_semantic_sha256"],
            },
            "selection_evidence": {
                "requested_k_tier": candidate["requested_k_tier"],
                "actual_feature_count": candidate["actual_feature_count"],
                "representative_origin": candidate["representative_origin"],
                "origin_aliases": candidate["origin_aliases"],
                "stability": candidate["stability_tie_break"],
                "feature_details": [details[name] for name in choice["feature_order"]],
            },
            "validation": {
                "split": "run04",
                "aggregate_metrics": validation_metrics,
            },
            "test": {
                "split": "run05",
                "level_metrics": test_entry["level_metrics"],
                "aggregate_metrics": test_metrics,
                "bootstrap": test_entry["bootstrap"],
            },
            "test_minus_validation": metric_delta(test_metrics, validation_metrics),
            "perfect_on_all_test_metrics": all(test_metrics[m] == 1.0 for m in METRICS),
        })
    return records


def group_summaries(
    pairs: list[dict[str, Any]], fields: tuple[str, ...]
) -> list[dict[str, Any]]:
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    for pair in pairs:
        groups[tuple(str(pair[field]) for field in fields)].append(pair)
    output = []
    for key, records in sorted(groups.items()):
        validation_records = [
            {"metrics": item["validation"]["aggregate_metrics"]} for item in records
        ]
        test_records = [{"metrics": item["test"]["aggregate_metrics"]} for item in records]
        validation_mean = metric_mean(validation_records, "metrics")
        test_mean = metric_mean(test_records, "metrics")
        value = {field: item for field, item in zip(fields, key)}
        value.update({
            "pairs": len(records),
            "attacks": len({item["attack_id"] for item in records}),
            "extractors": sorted({item["extractor"] for item in records}),
            "validation_macro_mean": validation_mean,
            "test_macro_mean": test_mean,
            "test_minus_validation": metric_delta(test_mean, validation_mean),
            "perfect_test_pairs": sum(item["perfect_on_all_test_metrics"] for item in records),
        })
        output.append(value)
    return output


def minimum_metric(records: list[dict[str, Any]], metric: str) -> dict[str, Any]:
    minimum = min(item["test"]["aggregate_metrics"][metric] for item in records)
    return {
        "value": minimum,
        "pairs": sorted(
            item["pair_identity"] for item in records
            if item["test"]["aggregate_metrics"][metric] == minimum
        ),
    }


def extractor_summaries(pairs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    output = []
    for extractor in EXTRACTORS:
        records = [item for item in pairs if item["extractor"] == extractor]
        validation_records = [
            {"metrics": item["validation"]["aggregate_metrics"]} for item in records
        ]
        test_records = [{"metrics": item["test"]["aggregate_metrics"]} for item in records]
        validation_mean = metric_mean(validation_records, "metrics")
        test_mean = metric_mean(test_records, "metrics")
        stabilities = [item["selection_evidence"]["stability"] for item in records]
        output.append({
            "extractor": extractor,
            "pairs": len(records),
            "attacks": len({item["attack_id"] for item in records}),
            "families": sorted({item["family_id"] for item in records}),
            "services": sorted({item["matched_benign_service"] for item in records}),
            "actual_feature_count_distribution": dict(sorted(Counter(
                str(item["selection_evidence"]["actual_feature_count"])
                for item in records
            ).items())),
            "representative_origin_counts": dict(sorted(Counter(
                item["selection_evidence"]["representative_origin"]
                for item in records
            ).items())),
            "validation_macro_mean": validation_mean,
            "test_macro_mean": test_mean,
            "test_minus_validation": metric_delta(test_mean, validation_mean),
            "perfect_test_pairs": sum(item["perfect_on_all_test_metrics"] for item in records),
            "minimum_test_metric": {
                metric: minimum_metric(records, metric) for metric in METRICS
            },
            "selected_set_stability": {
                "mean_pairwise_jaccard": {
                    "minimum": min(item["mean_pairwise_jaccard"] for item in stabilities),
                    "maximum": max(item["mean_pairwise_jaccard"] for item in stabilities),
                    "mean": float(math.fsum(
                        item["mean_pairwise_jaccard"] for item in stabilities
                    ) / len(stabilities)),
                },
                "mean_pairwise_kuncheva": (
                    None if not any(item["kuncheva_defined"] for item in stabilities)
                    else {
                        "minimum": min(
                            item["mean_pairwise_kuncheva"] for item in stabilities
                            if item["kuncheva_defined"]
                        ),
                        "maximum": max(
                            item["mean_pairwise_kuncheva"] for item in stabilities
                            if item["kuncheva_defined"]
                        ),
                        "mean": float(math.fsum(
                            item["mean_pairwise_kuncheva"] for item in stabilities
                            if item["kuncheva_defined"]
                        ) / sum(item["kuncheva_defined"] for item in stabilities)),
                    }
                ),
                "mean_selected_cell_fraction": {
                    "minimum": min(item["mean_selected_cell_fraction"] for item in stabilities),
                    "maximum": max(item["mean_selected_cell_fraction"] for item in stabilities),
                    "mean": float(math.fsum(
                        item["mean_selected_cell_fraction"] for item in stabilities
                    ) / len(stabilities)),
                },
            },
        })
    return output


def equivalence_key(extractor: str, feature: str) -> Optional[str]:
    if (extractor, feature) in {("scapy", "frame_len"), ("tshark", "frame.len")}:
        return "frame_length"
    return None


def attribute_catalog(pairs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    accumulators: dict[tuple[str, str], dict[str, Any]] = {}
    extractor_pairs = Counter(item["extractor"] for item in pairs)
    extractor_families = {
        extractor: {item["family_id"] for item in pairs if item["extractor"] == extractor}
        for extractor in EXTRACTORS
    }
    for pair in pairs:
        details = {
            item["feature"]: item
            for item in pair["selection_evidence"]["feature_details"]
        }
        for feature in pair["final_pipeline"]["feature_order"]:
            key = (pair["extractor"], feature)
            value = accumulators.setdefault(key, {
                "extractor": pair["extractor"],
                "attribute": feature,
                "cross_extractor_equivalence_key": equivalence_key(pair["extractor"], feature),
                "pairs": [],
                "attacks": set(),
                "families": set(),
                "services": set(),
                "evidence": [],
            })
            value["pairs"].append(pair["pair_identity"])
            value["attacks"].add(pair["attack_id"])
            value["families"].add(pair["family_id"])
            value["services"].add(pair["matched_benign_service"])
            value["evidence"].append({
                "pair_identity": pair["pair_identity"],
                "representative_origin": pair["selection_evidence"]["representative_origin"],
                "selected_cells": details[feature]["selected_cells"],
                "distinct_runs": details[feature]["distinct_runs"],
                "distinct_levels": details[feature]["distinct_levels"],
                "mean_reciprocal_rank": details[feature]["mean_reciprocal_rank"],
            })
    output = []
    for (extractor, feature), value in accumulators.items():
        pair_count = len(value["pairs"])
        family_count = len(value["families"])
        evidence = value["evidence"]
        output.append({
            "extractor": extractor,
            "attribute": feature,
            "cross_extractor_equivalence_key": value["cross_extractor_equivalence_key"],
            "structural_context": (
                "only_eligible_predictor" if extractor in {"scapy", "tshark"}
                else "selected_from_multivariate_space"
            ),
            "pair_count": pair_count,
            "pair_fraction_within_extractor": float(pair_count / extractor_pairs[extractor]),
            "selected_in_all_pairs_for_extractor": pair_count == extractor_pairs[extractor],
            "attack_count": len(value["attacks"]),
            "family_count": family_count,
            "families": sorted(value["families"]),
            "spans_all_analyzed_families_for_extractor": (
                value["families"] == extractor_families[extractor]
            ),
            "service_count": len(value["services"]),
            "services": sorted(value["services"]),
            "pair_identities": sorted(value["pairs"]),
            "development_evidence": {
                "mean_selected_cells_of_9": float(math.fsum(
                    item["selected_cells"] for item in evidence
                ) / len(evidence)),
                "minimum_selected_cells_of_9": min(item["selected_cells"] for item in evidence),
                "maximum_selected_cells_of_9": max(item["selected_cells"] for item in evidence),
                "mean_reciprocal_rank": float(math.fsum(
                    item["mean_reciprocal_rank"] for item in evidence
                ) / len(evidence)),
                "minimum_distinct_runs": min(item["distinct_runs"] for item in evidence),
                "minimum_distinct_levels": min(item["distinct_levels"] for item in evidence),
                "per_pair": sorted(evidence, key=lambda item: item["pair_identity"]),
            },
        })
    order = {name: index for index, name in enumerate(EXTRACTORS)}
    output.sort(key=lambda item: (
        order[item["extractor"]], -item["pair_count"], item["attribute"]
    ))
    return output


def cross_extractor_summary(pairs: list[dict[str, Any]]) -> dict[str, Any]:
    by_identity = {item["pair_identity"]: item for item in pairs}
    packet_attacks = sorted(
        item["attack_id"] for item in pairs if item["extractor"] == "scapy"
    )
    exact = []
    for attack in packet_attacks:
        scapy = by_identity[f"{attack}/scapy"]
        tshark = by_identity[f"{attack}/tshark"]
        if (
            scapy["test"]["level_metrics"] == tshark["test"]["level_metrics"]
            and scapy["test"]["aggregate_metrics"] == tshark["test"]["aggregate_metrics"]
        ):
            exact.append(attack)
    return {
        "packet_extractors": {
            "shared_attacks": len(packet_attacks),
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


def build_consolidation(inputs: tuple[dict[str, Any], ...], generated_at: str) -> dict[str, Any]:
    _selection, plan, validation, validation_audit, test, test_audit = inputs
    pairs = build_pair_records(plan, validation, validation_audit, test, test_audit)
    attributes = attribute_catalog(pairs)
    validation_mean = metric_mean([
        {"metrics": item["validation"]["aggregate_metrics"]} for item in pairs
    ], "metrics")
    test_mean = metric_mean([
        {"metrics": item["test"]["aggregate_metrics"]} for item in pairs
    ], "metrics")
    return {
        "schema_version": 1,
        "consolidation_id": "qp6_a2_final_results_catalog_v2",
        "status": "completed",
        "generated_at_utc": generated_at,
        "builder": {"path": portable(SCRIPT), "sha256": sha(SCRIPT)},
        "normative_hashes": HASHES,
        "contract": CONTRACT,
        "scope": {
            "catalog_attack_extractor_pairs": 180,
            "materializable_pairs": plan["scope"]["materializable_pairs"],
            "analyzable_pairs": len(pairs),
            "analyzable_attacks": len({item["attack_id"] for item in pairs}),
            "represented_families": sorted({item["family_id"] for item in pairs}),
            "represented_family_count": len({item["family_id"] for item in pairs}),
            "catalog_family_count": 7,
            "extractor_pair_counts": dict(sorted(Counter(
                item["extractor"] for item in pairs
            ).items())),
            "excluded_after_materialization_pairs": plan["scope"]["excluded_pairs"],
        },
        "summary": {
            "pairs": len(pairs),
            "selected_feature_assignments": sum(
                len(item["final_pipeline"]["feature_order"]) for item in pairs
            ),
            "unique_exact_attributes": len(attributes),
            "unique_exact_attributes_by_extractor": dict(sorted(Counter(
                item["extractor"] for item in attributes
            ).items())),
            "validation_macro_mean_across_pairs": validation_mean,
            "test_macro_mean_across_pairs": test_mean,
            "test_minus_validation": metric_delta(test_mean, validation_mean),
            "perfect_test_pairs": sum(item["perfect_on_all_test_metrics"] for item in pairs),
            "final_choice_counts": dict(sorted(Counter(
                item["final_pipeline"]["choice_type"] for item in pairs
            ).items())),
            "requested_k_tier_counts": dict(sorted(Counter(
                str(item["selection_evidence"]["requested_k_tier"]) for item in pairs
            ).items())),
        },
        "extractor_summaries": extractor_summaries(pairs),
        "family_summaries": group_summaries(pairs, ("family_id",)),
        "family_extractor_summaries": group_summaries(
            pairs, ("family_id", "extractor")
        ),
        "service_summaries": group_summaries(pairs, ("matched_benign_service",)),
        "service_extractor_summaries": group_summaries(
            pairs, ("matched_benign_service", "extractor")
        ),
        "cross_extractor_summary": cross_extractor_summary(pairs),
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


def csv_bytes(fieldnames: list[str], rows: list[dict[str, Any]]) -> bytes:
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode()


def render_pair_csv(consolidation: dict[str, Any]) -> bytes:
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
    for pair in consolidation["pair_results"]:
        stability = pair["selection_evidence"]["stability"]
        row: dict[str, Any] = {
            "pair_identity": pair["pair_identity"],
            "attack_id": pair["attack_id"],
            "family_id": pair["family_id"],
            "extractor": pair["extractor"],
            "matched_benign_service": pair["matched_benign_service"],
            "candidate_id": pair["final_pipeline"]["candidate_id"],
            "features": "|".join(pair["final_pipeline"]["feature_order"]),
            "feature_count": pair["selection_evidence"]["actual_feature_count"],
            "representative_origin": pair["selection_evidence"]["representative_origin"],
            "requested_k_tier": pair["selection_evidence"]["requested_k_tier"],
            "mean_pairwise_jaccard": float_text(stability["mean_pairwise_jaccard"]),
            "mean_pairwise_kuncheva": float_text(stability["mean_pairwise_kuncheva"]),
            "mean_selected_cell_fraction": float_text(stability["mean_selected_cell_fraction"]),
            "perfect_on_all_test_metrics": str(pair["perfect_on_all_test_metrics"]).lower(),
        }
        for metric in METRICS:
            row[f"validation_{metric}"] = float_text(pair["validation"]["aggregate_metrics"][metric])
            row[f"test_{metric}"] = float_text(pair["test"]["aggregate_metrics"][metric])
            row[f"delta_{metric}"] = float_text(pair["test_minus_validation"][metric])
            interval = pair["test"]["bootstrap"]["intervals"][metric]["percentile_interval"]
            row[f"test_{metric}_ci_low"] = float_text(interval[0])
            row[f"test_{metric}_ci_high"] = float_text(interval[1])
        rows.append(row)
    return csv_bytes(fields, rows)


def render_attribute_csv(consolidation: dict[str, Any]) -> bytes:
    fields = [
        "extractor", "attribute", "cross_extractor_equivalence_key", "structural_context",
        "pair_count", "pair_fraction_within_extractor", "selected_in_all_pairs_for_extractor",
        "attack_count", "family_count", "families", "spans_all_analyzed_families_for_extractor",
        "service_count", "services", "pair_identities", "mean_selected_cells_of_9",
        "minimum_selected_cells_of_9", "maximum_selected_cells_of_9",
        "mean_reciprocal_rank", "minimum_distinct_runs", "minimum_distinct_levels",
    ]
    rows = []
    for item in consolidation["attribute_catalog"]:
        evidence = item["development_evidence"]
        rows.append({
            "extractor": item["extractor"],
            "attribute": item["attribute"],
            "cross_extractor_equivalence_key": item["cross_extractor_equivalence_key"] or "",
            "structural_context": item["structural_context"],
            "pair_count": item["pair_count"],
            "pair_fraction_within_extractor": float_text(item["pair_fraction_within_extractor"]),
            "selected_in_all_pairs_for_extractor": str(item["selected_in_all_pairs_for_extractor"]).lower(),
            "attack_count": item["attack_count"],
            "family_count": item["family_count"],
            "families": "|".join(item["families"]),
            "spans_all_analyzed_families_for_extractor": str(
                item["spans_all_analyzed_families_for_extractor"]
            ).lower(),
            "service_count": item["service_count"],
            "services": "|".join(item["services"]),
            "pair_identities": "|".join(item["pair_identities"]),
            "mean_selected_cells_of_9": float_text(evidence["mean_selected_cells_of_9"]),
            "minimum_selected_cells_of_9": evidence["minimum_selected_cells_of_9"],
            "maximum_selected_cells_of_9": evidence["maximum_selected_cells_of_9"],
            "mean_reciprocal_rank": float_text(evidence["mean_reciprocal_rank"]),
            "minimum_distinct_runs": evidence["minimum_distinct_runs"],
            "minimum_distinct_levels": evidence["minimum_distinct_levels"],
        })
    return csv_bytes(fields, rows)


def tex_escape(value: str) -> str:
    replacements = {
        "\\": r"\textbackslash{}", "&": r"\&", "%": r"\%", "$": r"\$",
        "#": r"\#", "_": r"\_", "{": r"\{", "}": r"\}",
        "~": r"\textasciitilde{}", "^": r"\textasciicircum{}",
    }
    return "".join(replacements.get(character, character) for character in value)


def pt(value: float, signed: bool = False, precision: int = 4) -> str:
    formatted = f"{value:+.{precision}f}" if signed else f"{value:.{precision}f}"
    return formatted.replace(".", ",")


def render_test_table(consolidation: dict[str, Any]) -> bytes:
    lines = [
        "% Gerado por consolidar_resultados_finais_a2_catalogo_v2.py.",
        "\\begin{table}[htbp]", "\\centering",
        "\\caption{Métricas finais dos subconjuntos congelados em \\texttt{run05}.}",
        "\\label{tab:frente-c-resultados-teste-final}", "\\small",
        "\\begin{tabularx}{\\textwidth}{@{}Zrrrrr@{}}", "\\toprule",
        "\\textbf{Extrator} & \\textbf{Pares} & \\textbf{Acurácia} & \\textbf{Macro-F1} & \\textbf{MCC} & \\textbf{PR-AUC} \\\\",
        " & & \\textbf{balanceada} & & & \\\\", "\\midrule",
    ]
    for item in consolidation["extractor_summaries"]:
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


def render_delta_table(consolidation: dict[str, Any]) -> bytes:
    lines = [
        "% Gerado por consolidar_resultados_finais_a2_catalogo_v2.py.",
        "\\begin{table}[htbp]", "\\centering",
        "\\caption{Variação descritiva das métricas entre validação e teste final.}",
        "\\label{tab:frente-c-delta-validacao-teste}", "\\small",
        "\\begin{tabularx}{\\textwidth}{@{}Zrrrr@{}}", "\\toprule",
        "\\textbf{Extrator} & $\\Delta$ \\textbf{Acurácia balanceada} & $\\Delta$ \\textbf{Macro-F1} & $\\Delta$ \\textbf{MCC} & $\\Delta$ \\textbf{PR-AUC} \\\\",
        "\\midrule",
    ]
    for item in consolidation["extractor_summaries"]:
        delta = item["test_minus_validation"]
        lines.append(
            f"{EXTRACTOR_LABELS[item['extractor']]} & {pt(delta['balanced_accuracy'], True, 6)} & "
            f"{pt(delta['macro_f1'], True, 6)} & {pt(delta['mcc'], True, 6)} & "
            f"{pt(delta['pr_auc'], True, 6)} \\\\"
        )
    lines.extend([
        "\\bottomrule", "\\end{tabularx}",
        "\\legend{Fonte: Elaborado pelo autor. Cada diferença corresponde a \\texttt{run05} menos \\texttt{run04}, após macroagregação por par e extrator. Valores arredondados a seis casas decimais. As diferenças são descritivas e não foram usadas para alterar os pipelines.}",
        "\\end{table}", "",
    ])
    return "\n".join(lines).encode()


def render_attribute_table(consolidation: dict[str, Any]) -> bytes:
    chosen = []
    for extractor in EXTRACTORS:
        candidates = [
            item for item in consolidation["attribute_catalog"]
            if item["extractor"] == extractor
        ]
        chosen.extend(candidates[:5] if extractor == "ntlflowlyzer" else candidates[:1])
    lines = [
        "% Gerado por consolidar_resultados_finais_a2_catalogo_v2.py.",
        "\\begin{table}[htbp]", "\\centering",
        "\\caption{Atributos finais mais recorrentes por trilha de extração.}",
        "\\label{tab:frente-c-atributos-recorrentes}", "\\small",
        "\\begin{tabularx}{\\textwidth}{@{}P{0.18\\textwidth}Zrrr@{}}", "\\toprule",
        "\\textbf{Extrator} & \\textbf{Atributo} & \\textbf{Pares} & \\textbf{Famílias} & \\textbf{Serviços} \\\\",
        "\\midrule",
    ]
    for item in chosen:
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


def render_report(consolidation: dict[str, Any]) -> bytes:
    summary = consolidation["summary"]
    packet = consolidation["cross_extractor_summary"]["packet_extractors"]
    ntl_attributes = [
        item for item in consolidation["attribute_catalog"]
        if item["extractor"] == "ntlflowlyzer"
    ]
    top = ntl_attributes[:5]
    lines = [
        "# Consolidação final A2 — Frente C / QP6", "",
        "Este relatório é uma projeção descritiva de manifestos versionados e auditados. Não houve nova inferência, ajuste, seleção ou decisão orientada pelo teste.", "",
        "## Escopo", "",
        f"- {summary['pairs']} pares analisáveis, 22 ataques e quatro das sete famílias do catálogo;",
        f"- {summary['selected_feature_assignments']} atribuições de atributos finais e {summary['unique_exact_attributes']} nomes exatos distintos;",
        f"- {summary['perfect_test_pairs']} pares com valor 1,0 nas quatro métricas agregadas de teste;",
        f"- {packet['exact_test_metric_matches']}/{packet['shared_attacks']} ataques com métricas idênticas entre Scapy e TShark.", "",
        "## Resultados por extrator", "",
        "| Extrator | Pares | BA | Macro-F1 | MCC | PR-AUC |", "|---|---:|---:|---:|---:|---:|",
    ]
    for item in consolidation["extractor_summaries"]:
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
    lines.extend(f"- {item}" for item in consolidation["interpretation_limits"])
    lines.extend(["", f"Manifesto de teste: `{HASHES['test_manifest']}`.", ""])
    return "\n".join(lines).encode()


def rendered_outputs(consolidation: dict[str, Any]) -> dict[Path, bytes]:
    return {
        PAIR_CSV: render_pair_csv(consolidation),
        ATTRIBUTE_CSV: render_attribute_csv(consolidation),
        TEST_TABLE: render_test_table(consolidation),
        DELTA_TABLE: render_delta_table(consolidation),
        ATTRIBUTE_TABLE: render_attribute_table(consolidation),
        REPORT: render_report(consolidation),
    }


def attach_artifact_manifest(
    consolidation: dict[str, Any], outputs: dict[Path, bytes]
) -> None:
    consolidation["artifacts"] = [
        {
            "path": portable(path),
            "bytes": len(value),
            "sha256": bytes_sha(value),
        }
        for path, value in outputs.items()
    ]


def smoke_test() -> int:
    escaped = tex_escape("a_b&c%#")
    if escaped != r"a\_b\&c\%\#":
        raise ValueError(f"escape LaTeX divergente: {escaped}")
    if pt(0.000031, signed=True, precision=6) != "+0,000031":
        raise ValueError("formatação de delta divergente")
    sample = csv_bytes(["a", "b"], [{"a": "x,y", "b": "z"}])
    if sample != b'a,b\n"x,y",z\n':
        raise ValueError("serialização CSV divergente")
    print(
        f"[consolidation-smoke-test] state=approved "
        f"sample_sha256={bytes_sha(sample)} latex={escaped}"
    )
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try:
        if args.smoke_test:
            return smoke_test()
        inputs = validate_inputs()
        consolidation = build_consolidation(inputs, now())
        outputs = rendered_outputs(consolidation)
        attach_artifact_manifest(consolidation, outputs)
        if args.dry_run:
            print(
                "[consolidation-dry-run] state=ready "
                f"pairs={len(consolidation['pair_results'])} "
                f"attributes={len(consolidation['attribute_catalog'])} "
                f"artifacts={len(outputs) + 1}"
            )
            print(
                "[consolidation-dry-run] source_scope=versioned_audited_manifests_only "
                "new_inference=false model_fit=false test_based_decision=false"
            )
            return 0
        for path, value in outputs.items():
            atomic_write(path, value)
        atomic_write(OUTPUT, json_bytes(consolidation))
        print(
            f"[consolidation] state=completed pairs={len(consolidation['pair_results'])} "
            f"attributes={len(consolidation['attribute_catalog'])} "
            f"output_sha256={sha(OUTPUT)}"
        )
        return 0
    except Exception as exc:
        print(f"[consolidation] ERROR {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
