#!/usr/bin/env python3
"""Audita o plano congelado de confirmação A2 sem acessar dados de run04/run05."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import os
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCRIPT = Path(__file__).resolve()
BUILDER = HERE / "construir_plano_confirmacao_validacao_a2_run04_catalogo_v2.py"
PLAN = HERE / "plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
RESULT = HERE / "resultado_auditoria_plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
BUILDER_SHA256 = "4505cdb68521e671af9c612d5ad98f12a3252012e845966086c29e459c45267f"
PLAN_SHA256 = "6138b6b2b10fc7717de5fc90f59d804b588181e7bff942a90ad771043ecda0b9"
METHODS = ("mutual_information", "mrmr", "random_forest_permutation_importance")
KS = (5, 10, 20)


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_sha(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()


def load(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise ValueError(f"objeto JSON esperado: {path}")
    return value


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def check(condition: bool, label: str, checks: list[str], failures: list[str]) -> None:
    checks.append(label)
    if not condition:
        failures.append(label)


def stability_key(origin: dict[str, Any]) -> tuple[float, int, float, float, str, str]:
    kuncheva = origin["mean_pairwise_kuncheva"]
    return (
        -float(origin["mean_pairwise_jaccard"]),
        -(1 if kuncheva is not None else 0),
        -(float(kuncheva) if kuncheva is not None else -math.inf),
        -float(origin["mean_selected_cell_fraction"]),
        origin["method"],
        origin["alias_id"],
    )


def audit_registry(plan: dict[str, Any], checks: list[str], failures: list[str]) -> None:
    selection_path = ROOT / "analises/preparacao_qp4/manifesto_selecao_atributos_a2_catalogo_v2.json"
    preprocessing_path = ROOT / "analises/preparacao_qp4/manifesto_preprocessamento_analitico_restritivo_catalogo_v2.json"
    selection = load(selection_path)
    preprocessing = load(preprocessing_path)
    entry_by_identity = {entry["identity"]: entry for entry in selection["pair_method_records"]}
    transformer_by_pair: dict[str, dict[str, Any]] = {}
    for item in preprocessing["transformers"]:
        attack, extractor, _level, _run = item["identity"].split("/")
        pair = f"{attack}/{extractor}"
        if pair in transformer_by_pair:
            continue
        path = ROOT / item["transformer_path"]
        check("run04" not in str(path) and "run05" not in str(path), f"development transformer path protected: {pair}", checks, failures)
        check(path.is_file() and sha(path) == item["transformer_sha256"], f"development transformer hash: {pair}", checks, failures)
        transformer_by_pair[pair] = load(path)

    registry = plan.get("candidate_registry", [])
    check(len(registry) == 63, "registry has 63 pairs", checks, failures)
    check(len({item.get("pair_identity") for item in registry}) == 63, "registry pair identities unique", checks, failures)
    check([item.get("pair_identity") for item in registry] == sorted(item.get("pair_identity") for item in registry), "registry sorted", checks, failures)
    total_aliases = 0
    candidate_aliases = 0
    excluded_aliases = 0
    unique_total = 0
    ready_pairs = 0
    excluded_pairs = 0
    unique_distribution: Counter[int] = Counter()
    effective_sizes: Counter[int] = Counter()
    underfilled = 0
    for pair_item in registry:
        pair = pair_item["pair_identity"]
        transformer = transformer_by_pair.get(pair, {})
        check(pair_item.get("attack_id") == transformer.get("attack_id"), f"registry attack: {pair}", checks, failures)
        check(pair_item.get("extractor") == transformer.get("extractor"), f"registry extractor: {pair}", checks, failures)
        check(pair_item.get("family_id") == transformer.get("family_id"), f"registry family: {pair}", checks, failures)
        check(pair_item.get("matched_benign_service") == transformer.get("matched_benign_service"), f"registry service: {pair}", checks, failures)
        aliases = pair_item.get("candidate_aliases", [])
        total_aliases += len(aliases)
        check(len(aliases) == 9, f"nine aliases: {pair}", checks, failures)
        check(
            {(alias.get("method"), alias.get("requested_k")) for alias in aliases}
            == {(method, k) for method in METHODS for k in KS},
            f"alias method-k grid: {pair}",
            checks,
            failures,
        )
        source_records: dict[tuple[str, int], tuple[dict[str, Any], dict[str, Any]]] = {}
        source_statuses: set[str] = set()
        for method in METHODS:
            identity = f"{pair}/{method}"
            entry = entry_by_identity.get(identity)
            check(entry is not None, f"selection source entry: {identity}", checks, failures)
            if entry is None:
                continue
            path = ROOT / entry["path"]
            check("run04" not in str(path) and "run05" not in str(path), f"selection source path protected: {identity}", checks, failures)
            check(path.is_file() and sha(path) == entry["sha256"], f"selection source hash: {identity}", checks, failures)
            record = load(path)
            source_statuses.add(record["status"])
            for stability in record["stability"]:
                source_records[(method, int(stability["requested_k"]))] = (entry, stability)
        check(len(source_statuses) == 1, f"uniform pair status: {pair}", checks, failures)
        expected_status = next(iter(source_statuses)) if len(source_statuses) == 1 else "invalid"
        check(pair_item.get("status") == expected_status, f"registry status: {pair}", checks, failures)
        if expected_status == "completed":
            ready_pairs += 1
            candidate_aliases += len(aliases)
            reconstructed_groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
            for alias in aliases:
                source = source_records.get((alias["method"], int(alias["requested_k"])))
                check(source is not None, f"alias source exists: {pair}/{alias['alias_id']}", checks, failures)
                if source is None:
                    continue
                entry, stability = source
                consensus = list(stability["consensus_features"])
                details = {item["feature"]: item for item in stability["stable_feature_details"]}
                feature_details = [details[name] for name in consensus]
                mean_frequency = sum(item["selected_cells"] / 9.0 for item in feature_details) / len(feature_details)
                expected = {
                    "alias_id": f"{alias['method']}:top{alias['requested_k']}",
                    "consensus_feature_order": consensus,
                    "development_feature_details": feature_details,
                    "effective_k": int(stability["consensus_effective_k"]),
                    "feature_set_sha256": canonical_sha(sorted(consensus)),
                    "mean_pairwise_jaccard": stability["stability_summary"]["all_pairs"]["jaccard"]["mean"],
                    "mean_pairwise_kuncheva": stability["stability_summary"]["all_pairs"]["kuncheva"]["mean"],
                    "mean_selected_cell_fraction": mean_frequency,
                    "method": alias["method"],
                    "model_feature_order": sorted(consensus),
                    "requested_k": alias["requested_k"],
                    "source_pair_method_path": entry["path"],
                    "source_pair_method_sha256": entry["sha256"],
                    "status": "candidate",
                    "underfilled": bool(stability["underfilled"]),
                }
                check(alias == expected, f"exact alias: {pair}/{alias['alias_id']}", checks, failures)
                reconstructed_groups[tuple(expected["model_feature_order"])].append(expected)
                effective_sizes[expected["effective_k"]] += 1
                underfilled += int(expected["underfilled"])

            expected_candidates: list[dict[str, Any]] = []
            for features, origins in reconstructed_groups.items():
                minimum_k = min(origin["requested_k"] for origin in origins)
                representative = sorted(
                    (origin for origin in origins if origin["requested_k"] == minimum_k),
                    key=stability_key,
                )[0]
                feature_hash = canonical_sha(list(features))
                expected_candidates.append(
                    {
                        "actual_feature_count": len(features),
                        "candidate_id": f"candidate-{feature_hash[:16]}",
                        "feature_set_sha256": feature_hash,
                        "model_feature_order": list(features),
                        "origin_aliases": sorted(origin["alias_id"] for origin in origins),
                        "representative_development_feature_details": representative[
                            "development_feature_details"
                        ],
                        "representative_origin": representative["alias_id"],
                        "requested_k_tier": minimum_k,
                        "stability_tie_break": {
                            "mean_pairwise_jaccard": representative["mean_pairwise_jaccard"],
                            "kuncheva_defined": representative["mean_pairwise_kuncheva"] is not None,
                            "mean_pairwise_kuncheva": representative["mean_pairwise_kuncheva"],
                            "mean_selected_cell_fraction": representative["mean_selected_cell_fraction"],
                        },
                        "status": "candidate",
                    }
                )
            expected_candidates.sort(key=lambda item: item["candidate_id"])
            check(pair_item.get("unique_candidates") == expected_candidates, f"exact unique candidates: {pair}", checks, failures)
            unique_count = len(expected_candidates)
            unique_total += unique_count
            unique_distribution[unique_count] += 1
        else:
            excluded_pairs += 1
            excluded_aliases += len(aliases)
            check(pair_item.get("unique_candidates") == [], f"no candidate for excluded pair: {pair}", checks, failures)
            for alias in aliases:
                check(
                    alias.get("status") == "not_analyzable_after_preprocessing"
                    and alias.get("features") == []
                    and alias.get("effective_k") == 0,
                    f"excluded alias propagated: {pair}/{alias['alias_id']}",
                    checks,
                    failures,
                )

    scope = plan.get("scope", {})
    check((ready_pairs, excluded_pairs) == (59, 4), "registry ready/excluded denominators", checks, failures)
    check((total_aliases, candidate_aliases, excluded_aliases) == (567, 531, 36), "registry alias denominators", checks, failures)
    check(unique_total == 174, "registry unique candidate denominator", checks, failures)
    check(dict(sorted(unique_distribution.items())) == {1: 44, 5: 1, 8: 1, 9: 13}, "registry unique distribution", checks, failures)
    check(dict(sorted(effective_sizes.items())) == {1: 396, 5: 45, 10: 45, 12: 3, 20: 42}, "registry effective feature counts", checks, failures)
    check(underfilled == 399, "registry underfilled aliases", checks, failures)
    check(scope.get("unique_candidate_sets") == unique_total, "scope unique candidate sets", checks, failures)
    check(scope.get("candidate_aliases") == candidate_aliases, "scope candidate aliases", checks, failures)
    check(scope.get("candidate_aliases_not_analyzable") == excluded_aliases, "scope excluded aliases", checks, failures)


def main() -> int:
    checks: list[str] = []
    failures: list[str] = []
    check(sha(BUILDER) == BUILDER_SHA256, "builder hash", checks, failures)
    check(sha(PLAN) == PLAN_SHA256, "plan hash", checks, failures)
    plan = load(PLAN)
    check(plan.get("schema_version") == 1, "schema version", checks, failures)
    check(plan.get("plan_id") == "qp4_a2_run04_confirmation_catalog_v2", "plan id", checks, failures)
    check(plan.get("status") == "frozen_before_run04_access", "plan frozen status", checks, failures)
    check(
        plan.get("builder")
        == {
            "path": "analises/preparacao_qp4/construir_plano_confirmacao_validacao_a2_run04_catalogo_v2.py",
            "sha256": BUILDER_SHA256,
        },
        "builder provenance",
        checks,
        failures,
    )
    normative = plan.get("normative_inputs", [])
    check(len(normative) == 17, "seventeen normative inputs", checks, failures)
    for item in normative:
        path = ROOT / item["path"]
        check(path.is_file(), f"normative exists: {item['path']}", checks, failures)
        check(path.is_file() and sha(path) == item["sha256"], f"normative hash: {item['path']}", checks, failures)
    audit_registry(plan, checks, failures)

    scope = plan.get("scope", {})
    check(scope.get("materializable_pairs") == 63, "scope materializable pairs", checks, failures)
    check(scope.get("analyzable_pairs") == 59, "scope analyzable pairs", checks, failures)
    check(scope.get("not_analyzable_pairs") == 4, "scope not-analyzable pairs", checks, failures)
    check(scope.get("analyzable_attacks") == 22, "scope analyzable attacks", checks, failures)
    check(scope.get("planned_validation_attack_artifacts") == 177, "scope attack artifacts", checks, failures)
    check(scope.get("planned_validation_benign_artifacts") == 57, "scope benign artifacts", checks, failures)
    check(scope.get("planned_validation_unique_physical_artifacts") == 234, "scope unique artifacts", checks, failures)
    check(scope.get("planned_validation_logical_pair_case_references") == 354, "scope logical case references", checks, failures)
    check(scope.get("planned_final_pair_decisions") == 59, "scope final pair decisions", checks, failures)
    check(scope.get("planned_acceptance_comparisons") == 174, "scope acceptance comparisons", checks, failures)
    check(len(scope.get("service_extractor_strata", [])) == 19, "scope service-extractor strata", checks, failures)

    split = plan.get("split_protection", {})
    check(split.get("development_runs") == ["run01", "run02", "run03"], "development runs", checks, failures)
    check(split.get("validation_run") == "run04", "validation run", checks, failures)
    check(split.get("protected_test_run") == "run05", "protected final test", checks, failures)
    check(split.get("builder_validation_accessed") is False, "builder did not access validation", checks, failures)
    check(split.get("builder_allowed_to_resolve_validation_paths") is False, "builder cannot resolve validation paths", checks, failures)
    check(split.get("run05_accessed") is False, "run05 not accessed", checks, failures)
    check(split.get("run04_model_fit") is False, "no run04 model fit", checks, failures)
    check(split.get("run04_feature_selection") is False, "no run04 feature selection", checks, failures)
    check(split.get("run04_rule_or_threshold_development") is False, "no run04 rule development", checks, failures)
    check(split.get("execution_interface_exposes_run_selector") is False, "no run selector", checks, failures)

    model = plan.get("model_contract", {})
    check(model.get("planned_full_reference_models") == 59, "full-reference model count", checks, failures)
    check(model.get("planned_unique_reduced_models") == 174, "reduced model count", checks, failures)
    check(model.get("planned_maximum_distinct_models") == 233, "maximum model count", checks, failures)
    check(model.get("validation_rows_used_for_fit") == 0, "zero validation fit rows", checks, failures)
    check(model.get("parameters") == {
        "bootstrap": True,
        "criterion": "gini",
        "max_depth": None,
        "max_features": "sqrt",
        "min_samples_leaf": 2,
        "min_samples_split": 2,
        "n_estimators": 300,
        "n_jobs": 4,
        "random_state": 20260901,
    }, "frozen random-forest parameters", checks, failures)

    metrics = plan.get("metric_contract", {})
    check(set(metrics.get("primary_metrics", {})) == {"balanced_accuracy", "macro_f1", "mcc", "pr_auc"}, "four primary metrics", checks, failures)
    check(metrics.get("reduced_subset_acceptance") == {"maximum_balanced_accuracy_loss": 0.02, "maximum_macro_f1_loss": 0.02}, "acceptance losses", checks, failures)
    check(metrics.get("decision_threshold") == 0.5, "classification threshold", checks, failures)
    check(metrics.get("primary_metrics_required_for_every_level") is True, "all levels and metrics required", checks, failures)

    uncertainty = plan.get("uncertainty_contract", {})
    check(uncertainty.get("resamples") == 2000, "bootstrap resamples", checks, failures)
    check(uncertainty.get("confidence_level") == 0.95, "bootstrap confidence", checks, failures)
    check(uncertainty.get("unit") == "physical execution case, never row", "bootstrap unit", checks, failures)
    check(uncertainty.get("selection_use", "").startswith("Confidence intervals are descriptive"), "bootstrap not selection gate", checks, failures)

    presence = plan.get("run04_presence_contract", {})
    check(presence.get("validation_presence_required") is True, "validation presence required", checks, failures)
    check(presence.get("minimum_total_runs_out_of_run01_to_run04") == 3, "three-of-four run presence", checks, failures)
    check(presence.get("new_validation_ranking") is False, "no validation ranking", checks, failures)
    correction = plan.get("correction_round_contract", {})
    check(correction.get("allowed_rounds") == 1, "one correction round", checks, failures)
    check(correction.get("analytical_changes_allowed") is False, "no analytical correction", checks, failures)
    check(len(correction.get("prohibited", [])) == 5, "correction prohibitions", checks, failures)
    final_choice = plan.get("final_choice_contract", {})
    check(final_choice.get("no_validation_performance_tie_break") is True, "no validation performance tie-break", checks, failures)
    check(len(final_choice.get("candidate_gate", [])) == 4, "four candidate gates", checks, failures)
    materialization = plan.get("validation_materialization_contract", {})
    check(len(materialization.get("allowed_pairs", [])) == 59, "materialization allowlist pairs", checks, failures)
    check(materialization.get("expected_unique_artifacts") == 234, "materialization artifact denominator", checks, failures)
    check(materialization.get("source_inventory_allowed_fields") == ["identity", "path", "exists", "bytes", "sha256"], "inventory metadata-only fields", checks, failures)
    check(materialization.get("source_inventory_may_scan_feature_values") is False, "inventory cannot scan values", checks, failures)
    check(materialization.get("no_rule_or_threshold_refit") is True, "no validation rule refit", checks, failures)

    result = {
        "audited_at_utc": now(),
        "auditor": {"path": str(SCRIPT.relative_to(ROOT)), "sha256": sha(SCRIPT)},
        "builder_sha256": BUILDER_SHA256,
        "checks_failed": len(failures),
        "checks_passed": len(checks) - len(failures),
        "checks_total": len(checks),
        "failures": failures,
        "plan_sha256": PLAN_SHA256,
        "run04_accessed": False,
        "run05_accessed": False,
        "schema_version": 1,
        "status": "approved" if not failures else "rejected",
    }
    atomic_json(RESULT, result)
    print(
        f"[audit] status={result['status']} checks={result['checks_total']} "
        f"failures={result['checks_failed']} run04_accessed=false run05_accessed=false"
    )
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
