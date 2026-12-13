#!/usr/bin/env python3
"""Constrói o plano congelado de confirmação A2 em run04 sem acessar run04."""

from __future__ import annotations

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
OUTPUT = HERE / "plano_confirmacao_validacao_a2_run04_catalogo_v2.json"

INPUTS = {
    "protocol_configuration": (
        ROOT / "protocolo/configuracao_analitica_v1.json",
        "f5cf164c78f2d839e3026d223e5ee2da2717e5b54f89400fc97a1e65293d79e9",
        "frozen analytical protocol",
    ),
    "protocol_document": (
        ROOT / "protocolo/PROTOCOLO_ANALITICO_V1.md",
        "47837ba59fa9bd855b95c722b2d7dbcef11100315f02cfb8a9c40bc36d2448a6",
        "human-readable frozen protocol",
    ),
    "taxonomy": (
        ROOT / "protocolo/taxonomia_ataques.csv",
        "d6259297e84a6dcbfecd388599625121fa53e61879afd2c035c8539e2b3d96fe",
        "frozen attack taxonomy",
    ),
    "materialization_plan": (
        HERE / "plano_materializacao_restritiva_catalogo_v2.json",
        "7c50db65cebc36754d28772d4d2d2bbe79e0ac09d709bc034ab7ce7786939db4",
        "frozen restrictive materialization contract",
    ),
    "restrictive_rules": (
        HERE / "regras_parametros_restritivos_catalogo_v2.json",
        "1e5cf3f0a19a8dcab50d93deedcc35eeb3e93029602deed931d0c2b8723188df",
        "development-frozen restrictive rules and parameters",
    ),
    "restrictive_rules_audit": (
        HERE / "resultado_auditoria_regras_parametros_catalogo_v2.json",
        "093655eea00028fde8408ce152cb2c2946b3a72ec3226b615b89936c335a09cf",
        "approved audit of restrictive rules and parameters",
    ),
    "analytical_inventory": (
        HERE / "inventario_analitico_restritivo_catalogo_v2.json",
        "d26aff1569114242ffda350c9fd75b9e9e3be068d83545b55fd491f242465e0c",
        "audited development analytical inventory",
    ),
    "analytical_inventory_audit": (
        HERE / "resultado_auditoria_inventario_analitico_restritivo_catalogo_v2.json",
        "26930bbd5a4d90db1f964c6b66af6735bffddbf1a5c20159e88f05bc618f9ae2",
        "approved audit of the analytical inventory",
    ),
    "preprocessing_plan": (
        HERE / "plano_consolidacao_preprocessamento_analitico_catalogo_v2.json",
        "1998a9ec10b94772a9809abb641e37ddbf039859cd260348a53003c02ad1bd91",
        "frozen preprocessing contract",
    ),
    "preprocessing_plan_audit": (
        HERE / "resultado_auditoria_plano_consolidacao_preprocessamento_analitico_catalogo_v2.json",
        "699a588d9233fd8e127c671139477ba4d7115426302c92e62b1bc87f23890cf7",
        "approved preprocessing-plan audit",
    ),
    "preprocessing_manifest": (
        HERE / "manifesto_preprocessamento_analitico_restritivo_catalogo_v2.json",
        "8cbf08dfe42bb4668300aac1366f05791e9bd90299b5157a6738e8b6fa4785a5",
        "completed and audited development preprocessing",
    ),
    "preprocessing_audit": (
        HERE / "resultado_auditoria_preprocessamento_analitico_restritivo_catalogo_v2.json",
        "dbed02b363bf78bfb8861706834e9cfbd5a302b67814569b7a3033a84fe56b3e",
        "approved independent preprocessing audit",
    ),
    "selection_plan": (
        HERE / "plano_selecao_atributos_a2_catalogo_v2.json",
        "0ff4ee58cc913504c037cef950424a89cd7edce33b1cd3d5764da0525f27cdc7",
        "frozen development feature-selection plan",
    ),
    "selection_plan_audit": (
        HERE / "resultado_auditoria_plano_selecao_atributos_a2_catalogo_v2.json",
        "7ac4194e8ddacc26d12da1274e5d3173be69ed01cd59189c3ec2cc5a8366df5f",
        "approved feature-selection-plan audit",
    ),
    "selection_environment": (
        HERE / "ambiente_selecao_atributos_a2_catalogo_v2.json",
        "a6ab3174ad3377a4918bce603f2c7f93c60237bb309dee3c9aa6f49ed3e1ca91",
        "frozen scientific software environment",
    ),
    "selection_manifest": (
        HERE / "manifesto_selecao_atributos_a2_catalogo_v2.json",
        "cfc95e446f86a181d7a05b5b0409cdd7b0d7e78ac83911c3d8633bd5a72579ca",
        "completed development rankings and stability",
    ),
    "selection_audit": (
        HERE / "resultado_auditoria_selecao_atributos_a2_catalogo_v2.json",
        "069fb5cacff6356575bc1d64d415ad0aa22e03db26b4e23205120bc532f4e154",
        "approved independent selection audit",
    ),
}

METHODS = ("mutual_information", "mrmr", "random_forest_permutation_importance")
KS = (5, 10, 20)
LEVELS = ("L1", "L2", "L3")
DEVELOPMENT_RUNS = ("run01", "run02", "run03")
PROFILES = ("low", "medium", "high")
SEED = 20260901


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


def portable(path: Path) -> str:
    return str(path.resolve().relative_to(ROOT.resolve()))


def validate_inputs() -> tuple[dict[str, Any], dict[str, Any]]:
    for name, (path, expected, _role) in INPUTS.items():
        observed = sha(path)
        if observed != expected:
            raise ValueError(f"hash normativo divergente: {name}: {observed}")
    selection = load(INPUTS["selection_manifest"][0])
    selection_audit = load(INPUTS["selection_audit"][0])
    preprocessing = load(INPUTS["preprocessing_manifest"][0])
    if selection.get("status") != "completed" or selection_audit.get("status") != "approved":
        raise ValueError("seleção de desenvolvimento não concluída e aprovada")
    if selection_audit.get("selection_manifest_sha256") != INPUTS["selection_manifest"][1]:
        raise ValueError("auditoria não corresponde ao manifesto da seleção")
    if preprocessing.get("status") != "completed":
        raise ValueError("pré-processamento de desenvolvimento incompleto")
    for document in (selection, selection_audit, preprocessing):
        if document.get("validation_accessed") is not False or document.get("test_accessed") is not False:
            raise ValueError("entrada normativa indica acesso a split protegido")
    return selection, preprocessing


def stability_vector(origin: dict[str, Any]) -> tuple[float, int, float, float]:
    jaccard = float(origin["mean_pairwise_jaccard"])
    kuncheva = origin["mean_pairwise_kuncheva"]
    return (
        jaccard,
        1 if kuncheva is not None else 0,
        float(kuncheva) if kuncheva is not None else -math.inf,
        float(origin["mean_selected_cell_fraction"]),
    )


def build_registry(selection: dict[str, Any], preprocessing: dict[str, Any]) -> list[dict[str, Any]]:
    pair_entries: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for entry in selection["pair_method_records"]:
        pair, method = entry["identity"].rsplit("/", 1)
        path = ROOT / entry["path"]
        if "run04" in str(path) or "run05" in str(path):
            raise ValueError(f"checkpoint protegido indevido: {path}")
        if sha(path) != entry["sha256"]:
            raise ValueError(f"hash de checkpoint divergente: {entry['identity']}")
        pair_entries[pair][method] = load(path)

    transformer_by_pair: dict[str, dict[str, Any]] = {}
    for item in preprocessing["transformers"]:
        attack, extractor, _level, _run = item["identity"].split("/")
        pair = f"{attack}/{extractor}"
        if pair in transformer_by_pair:
            continue
        path = ROOT / item["transformer_path"]
        if "run04" in str(path) or "run05" in str(path):
            raise ValueError(f"transformador protegido indevido: {path}")
        if sha(path) != item["transformer_sha256"]:
            raise ValueError(f"hash de transformador divergente: {pair}")
        transformer_by_pair[pair] = load(path)

    registry: list[dict[str, Any]] = []
    for pair in sorted(pair_entries):
        methods = pair_entries[pair]
        if set(methods) != set(METHODS):
            raise ValueError(f"métodos incompletos: {pair}")
        transformer = transformer_by_pair[pair]
        statuses = {record["status"] for record in methods.values()}
        pair_status = statuses.pop() if len(statuses) == 1 else "mixed_invalid"
        if pair_status not in {"completed", "not_analyzable_after_preprocessing"}:
            raise ValueError(f"status divergente: {pair}: {statuses}")
        aliases: list[dict[str, Any]] = []
        for method in METHODS:
            record = methods[method]
            source_entry = next(x for x in selection["pair_method_records"] if x["identity"] == record["identity"])
            for stability in record["stability"]:
                requested_k = int(stability["requested_k"])
                alias_id = f"{method}:top{requested_k}"
                if pair_status == "completed":
                    consensus = list(stability["consensus_features"])
                    details = {item["feature"]: item for item in stability["stable_feature_details"]}
                    feature_details = [details[name] for name in consensus]
                    mean_frequency = float(
                        sum(item["selected_cells"] / 9.0 for item in feature_details) / len(feature_details)
                    )
                    aliases.append(
                        {
                            "alias_id": alias_id,
                            "consensus_feature_order": consensus,
                            "development_feature_details": feature_details,
                            "effective_k": int(stability["consensus_effective_k"]),
                            "feature_set_sha256": canonical_sha(sorted(consensus)),
                            "mean_pairwise_jaccard": stability["stability_summary"]["all_pairs"]["jaccard"]["mean"],
                            "mean_pairwise_kuncheva": stability["stability_summary"]["all_pairs"]["kuncheva"]["mean"],
                            "mean_selected_cell_fraction": mean_frequency,
                            "method": method,
                            "model_feature_order": sorted(consensus),
                            "requested_k": requested_k,
                            "source_pair_method_path": source_entry["path"],
                            "source_pair_method_sha256": source_entry["sha256"],
                            "status": "candidate",
                            "underfilled": bool(stability["underfilled"]),
                        }
                    )
                else:
                    aliases.append(
                        {
                            "alias_id": alias_id,
                            "effective_k": 0,
                            "features": [],
                            "method": method,
                            "reason": "not_analyzable_after_preprocessing",
                            "requested_k": requested_k,
                            "source_pair_method_path": source_entry["path"],
                            "source_pair_method_sha256": source_entry["sha256"],
                            "status": "not_analyzable_after_preprocessing",
                        }
                    )

        unique_candidates: list[dict[str, Any]] = []
        if pair_status == "completed":
            groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
            for alias in aliases:
                groups[tuple(alias["model_feature_order"])].append(alias)
            for features, origins in groups.items():
                minimum_k = min(origin["requested_k"] for origin in origins)
                tier_origins = [origin for origin in origins if origin["requested_k"] == minimum_k]
                representative = sorted(
                    tier_origins,
                    key=lambda origin: (
                        -stability_vector(origin)[0],
                        -stability_vector(origin)[1],
                        -stability_vector(origin)[2],
                        -stability_vector(origin)[3],
                        origin["method"],
                        origin["alias_id"],
                    ),
                )[0]
                feature_hash = canonical_sha(list(features))
                unique_candidates.append(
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
            unique_candidates.sort(key=lambda item: item["candidate_id"])

        registry.append(
            {
                "attack_id": transformer["attack_id"],
                "candidate_aliases": aliases,
                "extractor": transformer["extractor"],
                "family_id": transformer["family_id"],
                "matched_benign_service": transformer["matched_benign_service"],
                "pair_identity": pair,
                "status": pair_status,
                "unique_candidates": unique_candidates,
            }
        )
    return registry


def build_plan() -> dict[str, Any]:
    selection, preprocessing = validate_inputs()
    registry = build_registry(selection, preprocessing)
    ready = [pair for pair in registry if pair["status"] == "completed"]
    excluded = [pair for pair in registry if pair["status"] != "completed"]
    aliases = [alias for pair in registry for alias in pair["candidate_aliases"]]
    candidate_aliases = [alias for alias in aliases if alias["status"] == "candidate"]
    unique_candidates = [candidate for pair in ready for candidate in pair["unique_candidates"]]
    service_extractors = sorted({(pair["matched_benign_service"], pair["extractor"]) for pair in ready})
    unique_per_pair = Counter(len(pair["unique_candidates"]) for pair in ready)
    alias_sizes = Counter(alias["effective_k"] for alias in candidate_aliases)
    underfilled = Counter(alias["underfilled"] for alias in candidate_aliases)
    if (
        len(registry) != 63
        or len(ready) != 59
        or len(excluded) != 4
        or len(aliases) != 567
        or len(candidate_aliases) != 531
        or len(unique_candidates) != 174
        or dict(sorted(unique_per_pair.items())) != {1: 44, 5: 1, 8: 1, 9: 13}
    ):
        raise ValueError("denominadores dos candidatos divergentes")

    normative_inputs = [
        {"path": portable(path), "role": role, "sha256": expected}
        for _name, (path, expected, role) in INPUTS.items()
    ]
    return {
        "builder": {"path": portable(SCRIPT), "sha256": sha(SCRIPT)},
        "candidate_registry": registry,
        "correction_round_contract": {
            "allowed_rounds": 1,
            "analytical_changes_allowed": False,
            "allowed_causes": [
                "implementation defect against this frozen plan",
                "corrupt or incomplete validation artifact repaired without changing a rule or threshold",
                "extractor or schema handling defect repaired without changing the feature universe",
            ],
            "failed_reduced_candidate_policy": "Freeze the full-feature reference for that pair; validation underperformance never authorizes a new feature, subset, hyperparameter, threshold or label rule.",
            "invalidated_results": "If the correction round is used, invalidate the affected first-pass validation checkpoints, document the exact defect and hashes, rerun all affected full and candidate pipelines once, and then freeze.",
            "prohibited": [
                "new feature or validation-derived ranking",
                "new subset or union/intersection not present in the frozen registry",
                "hyperparameter, decision-threshold or label-rule tuning",
                "dropping a difficult level, case, pair or metric",
                "more than one corrected validation pass",
            ],
        },
        "environment_contract": {
            "manifest_path": portable(INPUTS["selection_environment"][0]),
            "manifest_sha256": INPUTS["selection_environment"][1],
            "native_thread_limits": {"MKL_NUM_THREADS": 1, "OMP_NUM_THREADS": 1, "OPENBLAS_NUM_THREADS": 1},
            "outer_pair_parallelism": 1,
            "sklearn_n_jobs": 4,
        },
        "execution_order": [
            "Audit and commit this plan without resolving or opening any run04 or run05 artifact.",
            "Inventory only the exact allowed run04 sources by existence, size and hash; do not scan feature values during inventory.",
            "Materialize and independently audit the 234 unique restrictive validation artifacts using only frozen rules and parameters.",
            "Fit and checkpoint every pooled pair-level preprocessing pipeline and full/candidate random forest using development samples only, before reading validation feature values.",
            "Apply the frozen pipelines to all unsampled run04 rows in chunks and compute the predeclared metrics, presence gates and paired losses.",
            "Select a reduced candidate by the frozen rule or retain the full reference; optionally use the single correction round only for a documented technical defect.",
            "Independently audit validation inputs, transformations, predictions, metrics, bootstrap, acceptance and final choices.",
            "Freeze final development-trained pipelines before any run05 inventory or access.",
        ],
        "family_synthesis_contract": {
            "after_individual_pair_decisions": True,
            "aggregation": "Descriptive macro summaries of pair-level metrics and acceptance decisions by family, matched service and extractor.",
            "cross_extractor_pooling": False,
            "cross_pair_model_fitting": False,
            "families_with_analyzable_pairs": sorted({pair["family_id"] for pair in ready}),
            "mitre_synthesis": "exploratory_only",
            "service_stratification_required": True,
        },
        "final_choice_contract": {
            "candidate_gate": [
                "all six validation physical cases and all four primary metrics are valid",
                "every frozen feature passes the predeclared run04 presence gate",
                "aggregate balanced_accuracy loss versus the pair full reference is at most 0.02",
                "aggregate macro_f1 loss versus the pair full reference is at most 0.02",
            ],
            "choice_order_among_accepted_unique_candidates": [
                "ascending requested_k_tier",
                "descending representative development mean_pairwise_jaccard",
                "defined representative development mean_pairwise_kuncheva before undefined",
                "descending representative development mean_pairwise_kuncheva",
                "descending representative development mean_selected_cell_fraction",
                "ascending candidate_id",
            ],
            "duplicate_alias_policy": "Fit and evaluate each exact sorted feature set once, then propagate the same result to all 531 method/top-k aliases.",
            "full_reference_fallback": "If no reduced candidate passes, the full development-fitted feature space is the final choice; this is a valid outcome, not a correction.",
            "no_validation_performance_tie_break": True,
            "underfilled_candidate_policy": "Use the exact non-empty development consensus without padding; its selection tier remains requested_k, not actual_feature_count.",
        },
        "frozen_on": "2026-09-28",
        "metric_contract": {
            "aggregate": "Arithmetic macro mean of the three level-specific metrics; every level has equal weight.",
            "candidate_loss": "full_reference_aggregate_metric minus candidate_aggregate_metric",
            "decision_threshold": 0.5,
            "level_comparison": "One attack physical case for the level versus the three same-service benign profile cases, with every physical case receiving equal total weight.",
            "positive_class": "attack",
            "primary_metrics": {
                "balanced_accuracy": "sklearn.metrics.balanced_accuracy_score with equal-case row weights",
                "macro_f1": "sklearn.metrics.f1_score labels=[0,1], average=macro, zero_division=0, with equal-case row weights",
                "mcc": "sklearn.metrics.matthews_corrcoef with equal-case row weights",
                "pr_auc": "sklearn.metrics.average_precision_score on positive-class probabilities with equal-case row weights",
            },
            "primary_metrics_required_for_every_level": True,
            "probability": "RandomForestClassifier.predict_proba for class 1",
            "reduced_subset_acceptance": {"maximum_balanced_accuracy_loss": 0.02, "maximum_macro_f1_loss": 0.02},
            "undefined_metric_policy": "Mark the entire pair candidate non-evaluable; never omit a level or metric from the aggregate.",
        },
        "model_contract": {
            "candidate_feature_order": "ascending exact feature name, already persisted in each unique candidate",
            "class_weight": "balanced_subsample",
            "fit_scope": "One pooled model per attack-extractor and feature set using only the 18 unique development physical cases: nine attack level-run cases and nine same-service benign profile-run cases.",
            "full_reference": "All predictors retained by the pooled development-only pair transformer, reordered by ascending exact feature name so an identical reduced feature set yields the identical deterministic model input.",
            "full_and_reduced_exact_duplicate_policy": "If the canonical sorted full feature set equals a frozen reduced set, fit once and persist both logical identities as aliases of the same model and metrics.",
            "parameters": {
                "bootstrap": True,
                "criterion": "gini",
                "max_depth": None,
                "max_features": "sqrt",
                "min_samples_leaf": 2,
                "min_samples_split": 2,
                "n_estimators": 300,
                "n_jobs": 4,
                "random_state": SEED,
            },
            "planned_full_reference_models": 59,
            "planned_maximum_distinct_models": 233,
            "planned_unique_reduced_models": 174,
            "run04_model_fit": False,
            "validation_rows_used_for_fit": 0,
        },
        "normative_inputs": normative_inputs,
        "objective": "Confirm only development-frozen A2 candidate subsets on run04 against a full-feature reference, choose or reject reduced subsets by predeclared gates, and freeze development-trained final pipelines while keeping run05 unopened.",
        "output_contract": {
            "execution_root": "analises/preparacao_qp4/execucoes/confirmacao_validacao_a2_run04_catalogo_v2",
            "final_manifest": "analises/preparacao_qp4/manifesto_confirmacao_validacao_a2_run04_catalogo_v2.json",
            "independent_audit": "analises/preparacao_qp4/resultado_auditoria_confirmacao_validacao_a2_run04_catalogo_v2.json",
            "inventory": "analises/preparacao_qp4/inventario_fontes_validacao_a2_run04_catalogo_v2.json",
            "pair_checkpoint": "one atomic checkpoint per pair containing full reference, unique candidates, aliases, presence, metrics, uncertainty and final choice",
            "pooled_development_pipeline_checkpoint": "one immutable transformer plus model provenance per pair and feature set, completed before validation feature access",
            "validation_materialization_manifest": "analises/preparacao_qp4/manifesto_materializacao_restritiva_run04_catalogo_v2.json",
        },
        "plan_id": "qp4_a2_run04_confirmation_catalog_v2",
        "preprocessing_and_evaluation_contract": {
            "candidate_missing_from_pooled_development_transformer": "Mark that candidate non-evaluable; never restore, synthesize or intersect features.",
            "evaluation_case_weighting": "Within each level comparison, each of the four physical cases has equal total weight; normalize row weights to mean one without changing relative weights.",
            "evaluation_sampling": "None. Process every analysis-included validation row in deterministic chunks of 100000.",
            "fit_case_weighting": "Each of the 18 unique development physical cases has equal total weight, using the already sampled rows and normalized mean-one row weights.",
            "fit_input": "Only sample paths, hashes and keys from the audited development preprocessing manifest.",
            "operation_order": [
                "Pool the 18 unique development physical samples for the pair without duplicating benign cases across levels.",
                "Apply the frozen restrictive global and pair-specific leakage exclusions.",
                "Fit missingness, development medians/modes, missing indicators and all column drops only on those development rows.",
                "Persist the full output feature order and reject any reduced candidate whose exact features are absent.",
                "Fit full and unique reduced forests only on development rows.",
                "Read run04 only after every required development transformer/model checkpoint for the pair is complete.",
                "Apply the persisted transformation without refit to all run04 rows in chunks.",
            ],
            "pooled_transformer_thresholds": {
                "dominant_fraction_drop_greater_or_equal": 0.995,
                "missing_fraction_drop_greater_or_equal": 0.99,
                "zero_variance_drop": True,
            },
            "run04_absent_raw_source": "Mark the pair non-evaluable with schema_mismatch; do not create a column or use another extractor.",
            "run04_imputation_refit": False,
        },
        "run04_presence_contract": {
            "development_run_count": "Use the distinct development runs already persisted for each feature in the representative origin; never recompute or alter the development ranking.",
            "feature_gate": "A frozen output feature is present in run04 only if its raw source exists, the frozen transformer emits it for all six validation physical cases, and the transformed feature has at least two distinct values across the combined six cases.",
            "minimum_total_runs_out_of_run01_to_run04": 3,
            "missing_indicator": "Apply the same at-least-two-distinct-transformed-values gate; a constant all-zero or all-one indicator is not present.",
            "new_validation_ranking": False,
            "partial_candidate_policy": "If any candidate feature fails presence or total-run count, reject the whole exact candidate; never prune it into a new subset.",
            "validation_presence_required": True,
        },
        "schema_version": 1,
        "scope": {
            "analyzable_attacks": len({pair["attack_id"] for pair in ready}),
            "analyzable_pairs": len(ready),
            "benign_profiles": list(PROFILES),
            "candidate_aliases": len(candidate_aliases),
            "candidate_alias_effective_feature_counts": {
                str(key): value for key, value in sorted(alias_sizes.items())
            },
            "candidate_alias_underfilled": underfilled[True],
            "candidate_aliases_not_analyzable": len(aliases) - len(candidate_aliases),
            "development_runs": list(DEVELOPMENT_RUNS),
            "excluded_pairs": [pair["pair_identity"] for pair in excluded],
            "extractor_pair_counts": dict(sorted(Counter(pair["extractor"] for pair in ready).items())),
            "levels": list(LEVELS),
            "materializable_pairs": len(registry),
            "not_analyzable_pairs": len(excluded),
            "planned_acceptance_comparisons": len(unique_candidates),
            "planned_final_pair_decisions": len(ready),
            "planned_validation_attack_artifacts": len(ready) * len(LEVELS),
            "planned_validation_benign_artifacts": len(service_extractors) * len(PROFILES),
            "planned_validation_logical_pair_case_references": len(ready) * 6,
            "planned_validation_unique_physical_artifacts": len(ready) * len(LEVELS)
            + len(service_extractors) * len(PROFILES),
            "service_extractor_strata": [
                {"extractor": extractor, "service": service} for service, extractor in service_extractors
            ],
            "unique_candidate_sets": len(unique_candidates),
            "unique_candidate_sets_per_pair_distribution": {
                str(key): value for key, value in sorted(unique_per_pair.items())
            },
            "validation_run": "run04",
        },
        "split_protection": {
            "builder_allowed_to_resolve_validation_paths": False,
            "builder_validation_accessed": False,
            "development_runs": list(DEVELOPMENT_RUNS),
            "execution_interface_exposes_run_selector": False,
            "protected_test_run": "run05",
            "run04_feature_selection": False,
            "run04_model_fit": False,
            "run04_rule_or_threshold_development": False,
            "run05_accessed": False,
            "run05_inventory_allowed_before_final_pipeline_freeze": False,
            "validation_run": "run04",
        },
        "status": "frozen_before_run04_access",
        "uncertainty_contract": {
            "confidence_level": 0.95,
            "method": "paired stratified percentile bootstrap over physical validation cases",
            "percentiles": [0.025, 0.975],
            "quantile_method": "linear",
            "resamples": 2000,
            "resampling": "For each replicate, sample three attack level cases with replacement and three benign profile cases with replacement; use the same sampled case multiplicities for full and candidate metrics and for all four metrics.",
            "seed": "Unsigned first 64 bits of SHA-256 over UTF-8 '20260901\\0{pair_identity}\\0{candidate_id}'; NumPy Generator(PCG64).",
            "selection_use": "Confidence intervals are descriptive; the frozen point-estimate losses determine acceptance.",
            "unit": "physical execution case, never row",
        },
        "validation_materialization_contract": {
            "allowed_pairs": [pair["pair_identity"] for pair in ready],
            "analysis_included_and_labels": "Apply the committed restrictive rules and parameters exactly, with no validation recalibration.",
            "benign_artifact_identity": "{service}/{extractor}/{profile}/run04 for the 19 persisted service-extractor strata and three profiles",
            "expected_attack_artifacts": 177,
            "expected_benign_artifacts": 57,
            "expected_unique_artifacts": 234,
            "excluded_pair_policy": "Do not resolve or open run04 artifacts for the four development pairs that have no predictor after preprocessing.",
            "inventory_before_value_access": True,
            "labels": {"attack": 1, "benign": 0, "indeterminate": "excluded from supervised evaluation but retained in quality counts"},
            "no_rule_or_threshold_refit": True,
            "source_inventory_allowed_fields": ["identity", "path", "exists", "bytes", "sha256"],
            "source_inventory_may_scan_feature_values": False,
        },
    }


def main() -> int:
    plan = build_plan()
    atomic_json(OUTPUT, plan)
    print(
        "[plan] state=frozen_before_run04_access "
        f"pairs={plan['scope']['analyzable_pairs']}/63 "
        f"unique_candidates={plan['scope']['unique_candidate_sets']} "
        f"sha256={sha(OUTPUT)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
