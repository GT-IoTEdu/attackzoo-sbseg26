#!/usr/bin/env python3
"""Aplica uma única vez os 59 pipelines A2 congelados ao teste final run05."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Optional, Sequence

import joblib
import numpy as np
import pyarrow.parquet as pq
from threadpoolctl import threadpool_limits

import aplicar_pipelines_confirmacao_validacao_a2_run04_catalogo_v2 as shared


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCRIPT = Path(__file__).resolve()
SHARED_ENGINE = Path(shared.__file__).resolve()
CONFIRMATION_MANIFEST = HERE / "manifesto_confirmacao_validacao_a2_run04_catalogo_v2.json"
CONFIRMATION_AUDIT = HERE / "resultado_auditoria_confirmacao_validacao_a2_run04_catalogo_v2.json"
TEST_MANIFEST = HERE / "manifesto_materializacao_restritiva_run05_catalogo_v2.json"
TEST_MATERIALIZATION_AUDIT = HERE / "resultado_auditoria_materializacao_restritiva_run05_catalogo_v2.json"
EXECUTION_ROOT = HERE / "execucoes/teste_final_a2_run05_catalogo_v2"
PAIR_ROOT = EXECUTION_ROOT / "application/pairs"
WORK_ROOT = EXECUTION_ROOT / "application/.work"
SUMMARY = EXECUTION_ROOT / "application/summary.json"
LOCK = EXECUTION_ROOT / "application/.lock"
FINAL_MANIFEST = HERE / "manifesto_teste_final_a2_run05_catalogo_v2.json"

HASHES = {
    "plan": "6138b6b2b10fc7717de5fc90f59d804b588181e7bff942a90ad771043ecda0b9",
    "plan_audit": "6682b4c00c0bcd630a2956e048e71a1332d55fa471fef561e24265c845d6bfe7",
    "environment": "a6ab3174ad3377a4918bce603f2c7f93c60237bb309dee3c9aa6f49ed3e1ca91",
    "fit_manifest": "a2924f106ce82dd359d690f446a67e4d57e10d99481790bccd80639e40be26db",
    "fit_audit": "c2f579c8238198aff1bfe1bbf863fc9b99baf4c9c01dddb511077c7393391215",
    "confirmation_manifest": "0606910b045e26643d10d447bfb40b31d6d7ade1fe670cfb0d704d2f96090d5f",
    "confirmation_audit": "5d9260d81d4c0b6154206ed555d362c0ff10a58cf0297c87ea480a3a776d1afd",
    "test_materialization_manifest": "4b20b23f523fc3090a68db2cdd814931877edb31508ca4830475d58fc7444531",
    "test_materialization_audit": "89fc09079c2485a9a5dd48027df39ca17c2af51346a9b31fc15bca3224bb9520",
    "shared_application_engine": "017d9d37c9ed0dd19390b2cfe095a8eaad4f360700181b3e6a8f477a38c2f955",
}
LEVELS = shared.LEVELS
PROFILES = shared.PROFILES
METRICS = shared.METRICS
BATCH_ROWS = shared.BATCH_ROWS
BOOTSTRAP_RESAMPLES = shared.BOOTSTRAP_RESAMPLES
DECISION_THRESHOLD = shared.DECISION_THRESHOLD
SEED = shared.SEED
CORRECTION_ROUND = shared.CORRECTION_ROUND
PREDICTION_EXECUTION = dict(shared.PREDICTION_EXECUTION)
FINAL_TEST_CONTRACT = {
    "split": "run05",
    "single_application": True,
    "pipeline_selection_source": "run04_confirmed_final_choice",
    "model_refit": False,
    "feature_reselection": False,
    "threshold_recalibration": False,
    "fallback_or_correction_from_test": False,
    "test_metrics_used_for_decisions": False,
    "bootstrap_use": "descriptive_uncertainty_only",
}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--smoke-test", action="store_true")
    return parser.parse_args(argv)


def pair_checkpoint_path(pair_identity: str) -> Path:
    attack_id, extractor = pair_identity.split("/")
    return PAIR_ROOT / attack_id / f"{extractor}.json"


def validate_normative() -> tuple[
    dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]
]:
    paths = {
        "plan": shared.PLAN,
        "plan_audit": shared.PLAN_AUDIT,
        "environment": shared.ENVIRONMENT,
        "fit_manifest": shared.FIT_MANIFEST,
        "fit_audit": shared.FIT_AUDIT,
        "confirmation_manifest": CONFIRMATION_MANIFEST,
        "confirmation_audit": CONFIRMATION_AUDIT,
        "test_materialization_manifest": TEST_MANIFEST,
        "test_materialization_audit": TEST_MATERIALIZATION_AUDIT,
        "shared_application_engine": SHARED_ENGINE,
    }
    for name, path in paths.items():
        observed = shared.sha(path)
        if observed != HASHES[name]:
            raise ValueError(f"hash normativo divergente: {name}: {observed}")

    plan, _validation, fit_manifest, fit_audit = shared.validate_normative()
    confirmation = shared.load(CONFIRMATION_MANIFEST)
    confirmation_audit = shared.load(CONFIRMATION_AUDIT)
    test_manifest = shared.load(TEST_MANIFEST)
    test_audit = shared.load(TEST_MATERIALIZATION_AUDIT)
    if (
        confirmation.get("status") != "frozen"
        or len(confirmation.get("pairs", [])) != 59
        or confirmation.get("summary", {}).get("final_choice_counts")
        != {"reduced_candidate": 59}
        or confirmation.get("correction_round") != CORRECTION_ROUND
        or confirmation.get("prediction_execution") != PREDICTION_EXECUTION
        or confirmation.get("run04_model_fit") is not False
        or confirmation.get("run05_accessed") is not False
        or confirmation_audit.get("status") != "approved"
        or confirmation_audit.get("approved_pairs") != 59
        or confirmation_audit.get("rejected_pairs") != 0
        or confirmation_audit.get("confirmation_manifest_sha256")
        != HASHES["confirmation_manifest"]
        or confirmation_audit.get("run05_accessed") is not False
    ):
        raise ValueError("confirmação run04 congelada ou sua auditoria divergem")
    if (
        test_manifest.get("status") != "completed"
        or len(test_manifest.get("artifacts", [])) != 234
        or test_manifest.get("summary", {}).get("status_counts") != {"completed": 234}
        or test_manifest.get("confirmation_manifest_sha256")
        != HASHES["confirmation_manifest"]
        or test_manifest.get("confirmation_audit_sha256") != HASHES["confirmation_audit"]
        or test_manifest.get("split_protection", {}).get("test_run") != "run05"
        or test_manifest.get("split_protection", {}).get("validation_accessed") is not False
        or test_manifest.get("split_protection", {}).get("run04_accessed") is not False
        or test_manifest.get("split_protection", {}).get("excluded_pairs_accessed") is not False
        or test_manifest.get("split_protection", {}).get("test_values_accessed") is not True
        or test_audit.get("status") != "approved"
        or test_audit.get("approved_tasks") != 234
        or test_audit.get("rejected_tasks") != 0
        or test_audit.get("materialization_manifest_sha256")
        != HASHES["test_materialization_manifest"]
        or test_audit.get("confirmation_manifest_sha256")
        != HASHES["confirmation_manifest"]
        or test_audit.get("confirmation_audit_sha256") != HASHES["confirmation_audit"]
        or test_audit.get("split_protection", {}).get("test_run") != "run05"
        or test_audit.get("split_protection", {}).get("validation_accessed") is not False
        or test_audit.get("split_protection", {}).get("run04_accessed") is not False
        or test_audit.get("split_protection", {}).get("excluded_pairs_accessed") is not False
        or test_audit.get("split_protection", {}).get("test_values_accessed") is not True
    ):
        raise ValueError("materialização final run05 ou sua auditoria divergem")
    return plan, fit_manifest, fit_audit, confirmation, test_manifest


def expected_contexts(
    plan: dict[str, Any],
    fit_manifest: dict[str, Any],
    fit_audit: dict[str, Any],
    confirmation: dict[str, Any],
    test_manifest: dict[str, Any],
) -> list[dict[str, Any]]:
    artifacts = {item["identity"]: item for item in test_manifest["artifacts"]}
    fits = {item["pair_identity"]: item for item in fit_manifest["pairs"]}
    fit_audits = {item["pair_identity"]: item for item in fit_audit["records"]}
    choices = {item["pair_identity"]: item for item in confirmation["pairs"]}
    confirmation_audit = shared.load(CONFIRMATION_AUDIT)
    choice_audits = {
        item["pair_identity"]: item for item in confirmation_audit["records"]
    }
    if not all(len(value) == expected for value, expected in (
        (artifacts, 234), (fits, 59), (fit_audits, 59), (choices, 59), (choice_audits, 59)
    )):
        raise ValueError("identidades duplicadas nos insumos finais")

    contexts: list[dict[str, Any]] = []
    referenced: set[str] = set()
    for pair in plan["candidate_registry"]:
        if pair["status"] != "completed":
            continue
        identity = pair["pair_identity"]
        if identity not in fits or identity not in fit_audits or identity not in choices:
            raise ValueError(f"pipeline final não resolvido: {identity}")
        choice_entry = choices[identity]
        choice = choice_entry.get("final_choice")
        audit_entry = choice_audits.get(identity)
        if (
            choice_entry.get("status") != "completed"
            or not isinstance(choice, dict)
            or choice.get("choice_type") != "reduced_candidate"
            or choice.get("selected_by_validation_performance_tie_break") is not False
            or audit_entry is None
            or audit_entry.get("status") != "approved"
            or audit_entry.get("errors") != []
            or audit_entry.get("application_checkpoint_sha256")
            != choice_entry.get("checkpoint_sha256")
            or audit_entry.get("semantic_result_sha256")
            != choice_entry.get("semantic_result_sha256")
        ):
            raise ValueError(f"escolha final não aprovada: {identity}")
        cases: list[dict[str, Any]] = []
        for level in LEVELS:
            case_identity = f"attack/{pair['extractor']}/{pair['attack_id']}/{level}/run05"
            cases.append({
                "identity": case_identity,
                "kind": "attack",
                "stratum": level,
                "expected_label": "attack",
                "artifact": artifacts.get(case_identity),
            })
        for profile in PROFILES:
            case_identity = (
                f"benign/{pair['extractor']}/{pair['matched_benign_service']}/{profile}/run05"
            )
            cases.append({
                "identity": case_identity,
                "kind": "benign",
                "stratum": profile,
                "expected_label": "benign",
                "artifact": artifacts.get(case_identity),
            })
        if any(case["artifact"] is None for case in cases):
            raise ValueError(f"seis casos run05 não resolvidos: {identity}")
        for case in cases:
            artifact = case["artifact"]
            if (
                artifact.get("status") != "completed"
                or not case["identity"].endswith("/run05")
                or "/run_id=run05/" not in artifact["output"]["path"]
            ):
                raise ValueError(f"artefato final inválido: {case['identity']}")
            referenced.add(case["identity"])
        contexts.append({
            "pair": pair,
            "fit": fits[identity],
            "fit_audit": fit_audits[identity],
            "confirmation": choice_entry,
            "confirmation_audit": audit_entry,
            "final_choice": choice,
            "cases": cases,
        })
    contexts.sort(key=lambda item: item["pair"]["pair_identity"])
    if len(contexts) != 59 or len(referenced) != 234 or referenced != set(artifacts):
        raise ValueError("denominadores finais divergentes")
    return contexts


def load_selected_pipeline(
    context: dict[str, Any], verified: set[tuple[str, str]]
) -> dict[str, Any]:
    bundle = shared.load_pipeline_bundle(context, verified)
    pair_identity = context["pair"]["pair_identity"]
    choice = context["final_choice"]
    confirmation_path = shared.resolve(context["confirmation"]["checkpoint_path"])
    shared.verify_hashed_file(
        confirmation_path, context["confirmation"]["checkpoint_sha256"], None, verified
    )
    confirmation_checkpoint = shared.load(confirmation_path)
    confirmation_audit_path = shared.resolve(context["confirmation_audit"]["checkpoint_path"])
    shared.verify_hashed_file(
        confirmation_audit_path,
        context["confirmation_audit"]["checkpoint_sha256"],
        None,
        verified,
    )
    if (
        confirmation_checkpoint.get("pair_identity") != pair_identity
        or confirmation_checkpoint.get("status") != "completed"
        or confirmation_checkpoint.get("semantic_result_sha256")
        != context["confirmation"]["semantic_result_sha256"]
        or shared.canonical_sha(confirmation_checkpoint.get("semantic_result"))
        != context["confirmation"]["semantic_result_sha256"]
        or confirmation_checkpoint.get("semantic_result", {}).get("final_choice") != choice
        or confirmation_checkpoint.get("run05_accessed") is not False
    ):
        raise ValueError(f"checkpoint de confirmação divergente: {pair_identity}")
    candidate_id = choice["candidate_id"]
    physical_id = choice["physical_model_id"]
    if bundle["logical_to_physical"].get(candidate_id) != physical_id:
        raise ValueError(f"modelo físico da escolha divergente: {pair_identity}")
    logical_record = bundle["records"].get(candidate_id)
    physical_record = bundle["physical_records"].get(physical_id)
    if logical_record is None or physical_record is None:
        raise ValueError(f"registro final não resolvido: {pair_identity}")
    if (
        logical_record.get("status") == "completed"
        and logical_record != physical_record
    ) or (
        logical_record.get("status") == "alias_of_full_reference"
        and (
            logical_record.get("alias_of_model_id") != "full_reference"
            or physical_id != "full_reference"
            or logical_record.get("feature_order") != physical_record.get("feature_order")
            or logical_record.get("feature_set_sha256")
            != physical_record.get("feature_set_sha256")
        )
    ):
        raise ValueError(f"reuso físico do modelo divergente: {pair_identity}")
    expected_choice = {
        "feature_order": logical_record["feature_order"],
        "feature_set_sha256": logical_record["feature_set_sha256"],
        "model_path": physical_record["model_path"],
        "model_sha256": physical_record["model_sha256"],
        "model_semantic_sha256": physical_record["model_semantic_sha256"],
    }
    if any(choice.get(key) != value for key, value in expected_choice.items()):
        raise ValueError(f"artefato do pipeline final divergente: {pair_identity}")
    record_path = shared.resolve(choice["model_record_path"])
    shared.verify_hashed_file(record_path, choice["model_record_sha256"], None, verified)
    if shared.load(record_path) != logical_record:
        raise ValueError(f"registro final divergente: {pair_identity}")
    return {
        "bundle": bundle,
        "logical_record": logical_record,
        "record": physical_record,
        "transformer": bundle["transformer"],
        "input_paths": sorted(set([
            *bundle["input_paths"], confirmation_path, confirmation_audit_path, record_path
        ])),
    }


def selected_transformer(
    transformer: dict[str, Any], feature_order: list[str], pair_identity: str
) -> dict[str, Any]:
    by_name = {item["name"]: item for item in transformer["output_features"]}
    if len(by_name) != len(transformer["output_features"]):
        raise ValueError(f"saídas duplicadas no transformador: {pair_identity}")
    if any(name not in by_name for name in feature_order):
        raise ValueError(f"atributo final ausente do transformador: {pair_identity}")
    return {
        "output_features": [by_name[name] for name in feature_order],
        "feature_statistics": transformer["feature_statistics"],
    }


def descriptive_bootstrap(
    pair_identity: str, histograms: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    seed_material = f"{SEED}\0{pair_identity}\0final-test-selected-pipeline".encode()
    seed = int.from_bytes(hashlib.sha256(seed_material).digest()[:8], "big", signed=False)
    rng = np.random.Generator(np.random.PCG64(seed))
    attack_draws = rng.integers(0, 3, size=(BOOTSTRAP_RESAMPLES, 3), dtype=np.int8)
    benign_draws = rng.integers(0, 3, size=(BOOTSTRAP_RESAMPLES, 3), dtype=np.int8)
    values = {metric: np.empty(BOOTSTRAP_RESAMPLES, dtype=np.float64) for metric in METRICS}
    bases = {
        index: shared.comparison_basis(
            histograms[level], [histograms[profile] for profile in PROFILES]
        )
        for index, level in enumerate(LEVELS)
    }
    cache: dict[tuple[int, tuple[int, int, int]], dict[str, float]] = {}
    for replicate in range(BOOTSTRAP_RESAMPLES):
        attack_counts = np.bincount(attack_draws[replicate], minlength=3)
        benign_counts = tuple(
            int(item) for item in np.bincount(benign_draws[replicate], minlength=3)
        )
        for level_index in range(3):
            key = (level_index, benign_counts)
            if key not in cache:
                cache[key] = shared.metrics_from_basis(bases[level_index], benign_counts)
        for metric in METRICS:
            values[metric][replicate] = math.fsum(
                int(attack_counts[index]) * cache[(index, benign_counts)][metric]
                for index in range(3)
            ) / 3.0
    intervals = {}
    for metric in METRICS:
        bounds = np.quantile(values[metric], [0.025, 0.975], method="linear")
        intervals[metric] = {
            "percentile_interval": [float(bounds[0]), float(bounds[1])]
        }
    return {
        "method": "stratified_percentile_bootstrap_physical_cases",
        "resamples": BOOTSTRAP_RESAMPLES,
        "seed_uint64": seed,
        "percentiles": [0.025, 0.975],
        "quantile_method": "linear",
        "selection_use": False,
        "test_decision_use": False,
        "intervals": intervals,
    }


def valid_pair_checkpoint(
    path: Path, context: dict[str, Any], mechanism_sha: str
) -> Optional[dict[str, Any]]:
    try:
        value = shared.load(path)
        if (
            value.get("status") != "completed"
            or value.get("pair_identity") != context["pair"]["pair_identity"]
            or value.get("mechanism_sha256") != mechanism_sha
            or value.get("shared_application_engine_sha256")
            != HASHES["shared_application_engine"]
            or value.get("normative_hashes") != HASHES
            or value.get("final_choice_sha256")
            != shared.canonical_sha(context["final_choice"])
            or value.get("prediction_execution") != PREDICTION_EXECUTION
            or value.get("final_test_contract") != FINAL_TEST_CONTRACT
            or value.get("test_values_accessed") is not True
            or value.get("model_fit") is not False
            or shared.canonical_sha(value.get("semantic_result"))
            != value.get("semantic_result_sha256")
            or not all(shared.fingerprint_current(item) for item in value.get("file_fingerprints", []))
        ):
            return None
        return value
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def evaluate_pair(
    context: dict[str, Any], verified: set[tuple[str, str]]
) -> tuple[dict[str, Any], list[Path]]:
    pair = context["pair"]
    pair_identity = pair["pair_identity"]
    selected = load_selected_pipeline(context, verified)
    record = selected["record"]
    feature_order = list(selected["logical_record"]["feature_order"])
    reduced_transformer = selected_transformer(
        selected["transformer"], feature_order, pair_identity
    )
    sources = sorted({item["source"] for item in reduced_transformer["output_features"]})
    model = shared.prepare_model_for_inference(
        joblib.load(shared.resolve(record["model_path"])),
        record,
        pair_identity,
        record["model_id"],
    )
    if (
        int(model.n_features_in_) != len(feature_order)
        or np.asarray(model.classes_).tolist() != [0, 1]
    ):
        raise ValueError(f"modelo final incompatível: {pair_identity}")

    input_paths = list(selected["input_paths"])
    case_metadata: list[dict[str, Any]] = []
    for case in context["cases"]:
        artifact = case["artifact"]
        output = artifact["output"]
        path = shared.resolve(output["path"])
        shared.verify_hashed_file(path, output["sha256"], output["bytes"], verified)
        input_paths.append(path)
        parquet = pq.ParquetFile(path)
        names = parquet.schema_arrow.names
        absent = sorted(set(sources) - set(names))
        if absent:
            raise ValueError(f"fontes ausentes em {case['identity']}: {absent}")
        case_metadata.append({
            "identity": case["identity"],
            "kind": case["kind"],
            "stratum": case["stratum"],
            "expected_label": case["expected_label"],
            "path": output["path"],
            "sha256": output["sha256"],
            "bytes": output["bytes"],
            "rows": output["rows"],
            "included_rows_declared": sum(
                int(output["label_counts"].get(label, 0)) for label in ("attack", "benign")
            ),
            "schema_sha256": shared.canonical_sha(names),
            "row_groups": parquet.num_row_groups,
        })

    attack_id, extractor = pair_identity.split("/")
    work = WORK_ROOT / attack_id / extractor
    work.mkdir(parents=True, exist_ok=True)
    shared.clean_work_directory(work)
    maps: dict[str, np.memmap] = {}
    histograms: dict[str, dict[str, Any]] = {}
    predictions: dict[str, Any] = {}
    diagnostics = {
        item["name"]: {
            "feature": item["name"],
            "kind": item["kind"],
            "source": item["source"],
            "has_value": False,
            "first": None,
            "different": False,
            "cases": set(),
        }
        for item in reduced_transformer["output_features"]
    }
    try:
        for case_index, (case, metadata) in enumerate(zip(context["cases"], case_metadata)):
            shared.guard()
            included_expected = int(metadata["included_rows_declared"])
            if included_expected <= 0:
                raise ValueError(f"caso final sem linhas incluídas: {case['identity']}")
            probability_map = np.lib.format.open_memmap(
                work / f"case-{case_index:02d}.npy",
                mode="w+",
                dtype=np.dtype("<f8"),
                shape=(included_expected,),
            )
            maps[case["stratum"]] = probability_map
            probability_digest = shared.prediction_digest(record["model_id"], case["identity"])
            matrix_digest = shared.transformed_digest(
                pair_identity, case["identity"], feature_order
            )
            parquet = pq.ParquetFile(shared.resolve(case["artifact"]["output"]["path"]))
            columns = ["analysis_included", "row_label", *sources]
            positions = {name: index for index, name in enumerate(columns)}
            cursor = 0
            rows_seen = 0
            labels_all: Counter[str] = Counter()
            labels_included: Counter[str] = Counter()
            predicted_positive = 0
            probability_min = math.inf
            probability_max = -math.inf
            for batch in parquet.iter_batches(batch_size=BATCH_ROWS, columns=columns):
                rows_seen += batch.num_rows
                mask = np.asarray(
                    batch.column(positions["analysis_included"]).to_numpy(zero_copy_only=False),
                    dtype=bool,
                )
                labels = np.asarray(
                    batch.column(positions["row_label"]).to_pylist(), dtype=object
                )
                labels_all.update(str(item) for item in labels)
                included_labels = labels[mask]
                labels_included.update(str(item) for item in included_labels)
                if len(included_labels) and set(included_labels) != {case["expected_label"]}:
                    raise ValueError(f"rótulo incluído divergente: {case['identity']}")
                if not mask.any():
                    continue
                matrix = shared.transform_block(
                    batch,
                    mask,
                    reduced_transformer,
                    {source: positions[source] for source in sources},
                )
                count = len(matrix)
                matrix_digest.update(np.ascontiguousarray(matrix).tobytes(order="C"))
                for column, name in enumerate(feature_order):
                    values = matrix[:, column]
                    tracker = diagnostics[name]
                    tracker["cases"].add(case["identity"])
                    if not tracker["has_value"]:
                        tracker["has_value"] = True
                        tracker["first"] = float(values[0])
                    if not tracker["different"] and np.any(values != tracker["first"]):
                        tracker["different"] = True
                with threadpool_limits(limits=1, user_api="blas"):
                    probability = np.asarray(
                        model.predict_proba(matrix)[:, 1], dtype=np.dtype("<f8")
                    )
                if (
                    not np.isfinite(probability).all()
                    or np.any(probability < 0)
                    or np.any(probability > 1)
                ):
                    raise ValueError(f"probabilidade final inválida: {pair_identity}")
                probability_map[cursor : cursor + count] = probability
                probability_digest.update(np.ascontiguousarray(probability).tobytes(order="C"))
                predicted_positive += int(np.sum(probability >= DECISION_THRESHOLD))
                probability_min = min(probability_min, float(probability.min()))
                probability_max = max(probability_max, float(probability.max()))
                cursor += count
                if rows_seen % 1_000_000 < batch.num_rows:
                    shared.guard()
            if (
                rows_seen != int(metadata["rows"])
                or cursor != included_expected
                or labels_included != Counter({case["expected_label"]: included_expected})
            ):
                raise ValueError(f"contagens finais divergentes: {case['identity']}")
            probability_map.flush()
            histogram = shared.histogram(probability_map)
            histograms[case["stratum"]] = histogram
            metadata.update({
                "rows_observed": rows_seen,
                "included_rows_observed": cursor,
                "excluded_rows_observed": rows_seen - cursor,
                "label_counts_observed": dict(sorted(labels_all.items())),
                "included_label_counts_observed": dict(sorted(labels_included.items())),
                "transformed_selected_matrix_sha256": matrix_digest.hexdigest(),
            })
            predictions[case["stratum"]] = {
                "case_identity": case["identity"],
                "rows": cursor,
                "probability_sha256": probability_digest.hexdigest(),
                "probability_min": probability_min,
                "probability_max": probability_max,
                "distinct_probabilities": int(len(histogram["scores"])),
                "predicted_negative": cursor - predicted_positive,
                "predicted_positive": predicted_positive,
            }

        level_metrics = {
            level: shared.metrics_from_histograms(
                histograms[level], [histograms[profile] for profile in PROFILES], (1, 1, 1)
            )
            for level in LEVELS
        }
        aggregate_metrics = shared.aggregate_metrics(level_metrics)
        feature_diagnostics = [
            {
                "feature": diagnostics[name]["feature"],
                "kind": diagnostics[name]["kind"],
                "source": diagnostics[name]["source"],
                "emitted_in_all_six_cases": len(diagnostics[name]["cases"]) == 6,
                "at_least_two_distinct_transformed_values": bool(
                    diagnostics[name]["different"]
                ),
                "decision_use": False,
            }
            for name in feature_order
        ]
        semantic = {
            "schema_version": 1,
            "pair_identity": pair_identity,
            "attack_id": pair["attack_id"],
            "family_id": pair["family_id"],
            "extractor": pair["extractor"],
            "matched_benign_service": pair["matched_benign_service"],
            "status": "completed",
            "frozen_pipeline": {
                key: context["final_choice"][key]
                for key in (
                    "choice_type", "candidate_id", "physical_model_id", "feature_order",
                    "feature_set_sha256", "model_record_path", "model_record_sha256",
                    "model_path", "model_sha256", "model_semantic_sha256",
                )
            },
            "cases": case_metadata,
            "selected_feature_diagnostics": feature_diagnostics,
            "prediction_summaries": dict(sorted(predictions.items())),
            "metrics": {
                "level_metrics": level_metrics,
                "aggregate_metrics": aggregate_metrics,
                "aggregation": "arithmetic_mean_of_L1_L2_L3_with_equal_case_weighting",
                "decision_threshold": DECISION_THRESHOLD,
                "all_levels_and_metrics_valid": True,
            },
            "bootstrap": descriptive_bootstrap(pair_identity, histograms),
            "prediction_execution": PREDICTION_EXECUTION,
            "final_test_contract": FINAL_TEST_CONTRACT,
            "model_fit": False,
            "test_values_accessed": True,
        }
        return semantic, sorted(set(input_paths))
    finally:
        maps.clear()
        histograms.clear()
        shared.clean_work_directory(work)


def run_pair(
    context: dict[str, Any], mechanism_sha: str, verified: set[tuple[str, str]]
) -> dict[str, Any]:
    path = pair_checkpoint_path(context["pair"]["pair_identity"])
    existing = valid_pair_checkpoint(path, context, mechanism_sha)
    if existing is not None:
        return existing
    semantic, input_paths = evaluate_pair(context, verified)
    checkpoint = {
        "schema_version": 1,
        "status": "completed",
        "pair_identity": context["pair"]["pair_identity"],
        "mechanism_sha256": mechanism_sha,
        "shared_application_engine_sha256": HASHES["shared_application_engine"],
        "normative_hashes": HASHES,
        "final_choice_sha256": shared.canonical_sha(context["final_choice"]),
        "prediction_execution": PREDICTION_EXECUTION,
        "final_test_contract": FINAL_TEST_CONTRACT,
        "semantic_result": semantic,
        "semantic_result_sha256": shared.canonical_sha(semantic),
        "file_fingerprints": [shared.output_fingerprint(item) for item in input_paths],
        "completed_at_utc": shared.now(),
        "model_fit": False,
        "test_values_accessed": True,
    }
    shared.atomic_json(path, checkpoint)
    return checkpoint


def completed_checkpoints(
    contexts: list[dict[str, Any]], mechanism_sha: str
) -> list[dict[str, Any]]:
    return [
        value
        for context in contexts
        if (value := valid_pair_checkpoint(
            pair_checkpoint_path(context["pair"]["pair_identity"]), context, mechanism_sha
        )) is not None
    ]


def write_summary(
    status: str,
    phase: str,
    contexts: list[dict[str, Any]],
    mechanism_sha: str,
    current_pair: Optional[str] = None,
    error: Optional[str] = None,
    manifest_sha: Optional[str] = None,
) -> None:
    completed = completed_checkpoints(contexts, mechanism_sha)
    shared.atomic_json(SUMMARY, {
        "schema_version": 1,
        "status": status,
        "phase": phase,
        "planned_pairs": 59,
        "completed_pairs": len(completed),
        "current_pair": current_pair,
        "updated_at_utc": shared.now(),
        "error": error,
        "manifest_sha256": manifest_sha,
        "final_test_contract": FINAL_TEST_CONTRACT,
        "model_fit": False,
        "test_values_accessed": status != "not_started",
    })


def group_synthesis(
    semantics: list[dict[str, Any]], fields: tuple[str, ...]
) -> list[dict[str, Any]]:
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    for semantic in semantics:
        groups[tuple(str(semantic[field]) for field in fields)].append(semantic)
    result = []
    for key, values in sorted(groups.items()):
        item = {field: value for field, value in zip(fields, key)}
        item.update({
            "pairs": len(values),
            "macro_mean_test_metrics": {
                metric: float(
                    math.fsum(value["metrics"]["aggregate_metrics"][metric] for value in values)
                    / len(values)
                )
                for metric in METRICS
            },
        })
        result.append(item)
    return result


def build_manifest(
    contexts: list[dict[str, Any]], mechanism_sha: str
) -> dict[str, Any]:
    records = []
    semantics = []
    logical_rows = 0
    for context in contexts:
        path = pair_checkpoint_path(context["pair"]["pair_identity"])
        checkpoint = valid_pair_checkpoint(path, context, mechanism_sha)
        if checkpoint is None:
            raise ValueError(f"checkpoint final ausente: {context['pair']['pair_identity']}")
        semantic = checkpoint["semantic_result"]
        semantics.append(semantic)
        logical_rows += sum(item["included_rows_observed"] for item in semantic["cases"])
        records.append({
            "pair_identity": semantic["pair_identity"],
            "checkpoint_path": shared.portable(path),
            "checkpoint_sha256": shared.sha(path),
            "semantic_result_sha256": checkpoint["semantic_result_sha256"],
            "status": semantic["status"],
            "frozen_pipeline": semantic["frozen_pipeline"],
            "cases": semantic["cases"],
            "selected_feature_diagnostics": semantic["selected_feature_diagnostics"],
            "prediction_summaries": semantic["prediction_summaries"],
            "level_metrics": semantic["metrics"]["level_metrics"],
            "aggregate_metrics": semantic["metrics"]["aggregate_metrics"],
            "bootstrap": semantic["bootstrap"],
        })
    overall = {
        metric: float(
            math.fsum(item["metrics"]["aggregate_metrics"][metric] for item in semantics)
            / len(semantics)
        )
        for metric in METRICS
    }
    return {
        "schema_version": 1,
        "manifest_id": "qp4_a2_run05_final_test_catalog_v2",
        "status": "completed",
        "generated_at_utc": shared.now(),
        "mechanism": {"path": shared.portable(SCRIPT), "sha256": mechanism_sha},
        "shared_application_engine": {
            "path": shared.portable(SHARED_ENGINE),
            "sha256": HASHES["shared_application_engine"],
        },
        "normative_hashes": HASHES,
        "environment_packages": shared.VERSIONS,
        "prediction_execution": PREDICTION_EXECUTION,
        "final_test_contract": FINAL_TEST_CONTRACT,
        "pairs": records,
        "summary": {
            "pairs": len(records),
            "pair_status_counts": dict(sorted(Counter(item["status"] for item in records).items())),
            "frozen_reduced_pipelines": sum(
                item["frozen_pipeline"]["choice_type"] == "reduced_candidate"
                for item in records
            ),
            "unique_physical_test_artifacts": 234,
            "logical_test_case_references": 354,
            "logical_included_rows_across_pairs": logical_rows,
            "macro_mean_across_pairs": overall,
        },
        "descriptive_synthesis": {
            "cross_extractor_pooling": False,
            "cross_pair_model_fitting": False,
            "inferential_or_selection_use": False,
            "by_family": group_synthesis(semantics, ("family_id",)),
            "by_matched_service": group_synthesis(semantics, ("matched_benign_service",)),
            "by_extractor": group_synthesis(semantics, ("extractor",)),
            "by_family_service_extractor": group_synthesis(
                semantics, ("family_id", "matched_benign_service", "extractor")
            ),
        },
        "model_fit": False,
        "test_values_accessed": True,
    }


def dry_run(contexts: list[dict[str, Any]]) -> int:
    verified: set[tuple[str, str]] = set()
    selected_models = 0
    for context in contexts:
        selected = load_selected_pipeline(context, verified)
        feature_order = list(selected["logical_record"]["feature_order"])
        reduced = selected_transformer(
            selected["transformer"],
            feature_order,
            context["pair"]["pair_identity"],
        )
        sources = {item["source"] for item in reduced["output_features"]}
        for case in context["cases"]:
            output = case["artifact"]["output"]
            included = sum(
                int(output["label_counts"].get(label, 0))
                for label in ("attack", "benign")
            )
            if not sources.issubset(set(output["schema"])) or included <= 0:
                raise ValueError(
                    f"metadados do caso incompatíveis: {case['identity']}"
                )
        record = selected["record"]
        model = shared.prepare_model_for_inference(
            joblib.load(shared.resolve(record["model_path"])),
            record,
            context["pair"]["pair_identity"],
            record["model_id"],
        )
        if (
            int(model.n_features_in_) != len(feature_order)
            or np.asarray(model.classes_).tolist() != [0, 1]
        ):
            raise ValueError(
                f"modelo final incompatível no preflight: {context['pair']['pair_identity']}"
            )
        selected_models += 1
    print(
        "[test-dry-run] state=ready "
        f"pairs={len(contexts)} selected_models={selected_models} "
        "physical_artifacts=234 logical_case_references=354"
    )
    print(
        f"[test-dry-run] pipeline_files_verified={len(verified)} chunk_rows={BATCH_ROWS} "
        f"bootstrap_resamples={BOOTSTRAP_RESAMPLES} inference_n_jobs={shared.INFERENCE_N_JOBS}"
    )
    print("[test-dry-run] test_files_opened=0 test_values_accessed=false")
    return 0


def smoke_test() -> int:
    attack = {
        "scores": np.asarray([0.2, 0.6, 0.9]),
        "counts": np.asarray([1.0, 2.0, 3.0]),
        "rows": 6,
    }
    benign = {
        "low": {"scores": np.asarray([0.1, 0.7]), "counts": np.asarray([3.0, 1.0]), "rows": 4},
        "medium": {"scores": np.asarray([0.3, 0.8]), "counts": np.asarray([2.0, 1.0]), "rows": 3},
        "high": {"scores": np.asarray([0.4]), "counts": np.asarray([2.0]), "rows": 2},
    }
    histograms = {**benign, "L1": attack, "L2": attack, "L3": attack}
    levels = {
        level: shared.metrics_from_histograms(
            histograms[level], [histograms[profile] for profile in PROFILES], (1, 1, 1)
        )
        for level in LEVELS
    }
    aggregate = shared.aggregate_metrics(levels)
    first = descriptive_bootstrap("smoke/pair", histograms)
    second = descriptive_bootstrap("smoke/pair", histograms)
    if first != second or not all(math.isfinite(value) for value in aggregate.values()):
        raise ValueError("teste sintético final não determinístico")
    print(
        f"[test-smoke-test] state=approved metrics_sha256={shared.canonical_sha(aggregate)} "
        f"bootstrap_sha256={shared.canonical_sha(first)}"
    )
    print("[test-smoke-test] test_values_accessed=false")
    return 0


def execute(contexts: list[dict[str, Any]], mechanism_sha: str) -> int:
    SUMMARY.parent.mkdir(parents=True, exist_ok=True)
    verified: set[tuple[str, str]] = set()
    with LOCK.open("a+") as lock_stream:
        try:
            fcntl.flock(lock_stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("[test] outra execução mantém o lock", file=sys.stderr)
            return 2
        current_pair: Optional[str] = None
        try:
            write_summary("running", "final_test_application", contexts, mechanism_sha)
            for index, context in enumerate(contexts, start=1):
                current_pair = context["pair"]["pair_identity"]
                write_summary(
                    "running", "final_test_application", contexts, mechanism_sha, current_pair
                )
                shared.guard()
                checkpoint = run_pair(context, mechanism_sha, verified)
                print(
                    f"[{index}/59] COMPLETED {current_pair} "
                    f"model={checkpoint['semantic_result']['frozen_pipeline']['candidate_id']}",
                    flush=True,
                )
            manifest = build_manifest(contexts, mechanism_sha)
            shared.atomic_json(FINAL_MANIFEST, manifest)
            manifest_sha = shared.sha(FINAL_MANIFEST)
            write_summary(
                "completed", "finished", contexts, mechanism_sha, manifest_sha=manifest_sha
            )
            print(
                f"[test] status=completed pairs=59/59 manifest_sha256={manifest_sha}",
                flush=True,
            )
            return 0
        except shared.GuardrailPause as exc:
            write_summary(
                "paused_guardrail", "final_test_application", contexts, mechanism_sha,
                current_pair=current_pair, error=str(exc)
            )
            print(f"[test] guardrail_pause: {exc}", file=sys.stderr, flush=True)
            return 75
        except Exception as exc:
            write_summary(
                "failed", "final_test_application", contexts, mechanism_sha,
                current_pair=current_pair, error=f"{type(exc).__name__}: {exc}"
            )
            print(f"[test] ERROR {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try:
        contexts = expected_contexts(*validate_normative())
        if args.dry_run:
            return dry_run(contexts)
        if args.smoke_test:
            return smoke_test()
        return execute(contexts, shared.sha(SCRIPT))
    except Exception as exc:
        print(f"[test] ERROR {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
