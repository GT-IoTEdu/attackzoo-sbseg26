#!/usr/bin/env python3
"""Audita por recomputação independente a aplicação final A2 ao run05."""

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

import auditar_confirmacao_validacao_a2_run04_catalogo_v2 as independent


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCRIPT = Path(__file__).resolve()
INDEPENDENT_ENGINE = Path(independent.__file__).resolve()
APPLICATOR = HERE / "aplicar_pipelines_teste_final_a2_run05_catalogo_v2.py"
CONFIRMATION_MANIFEST = HERE / "manifesto_confirmacao_validacao_a2_run04_catalogo_v2.json"
CONFIRMATION_AUDIT = HERE / "resultado_auditoria_confirmacao_validacao_a2_run04_catalogo_v2.json"
TEST_MATERIALIZATION_MANIFEST = HERE / "manifesto_materializacao_restritiva_run05_catalogo_v2.json"
TEST_MATERIALIZATION_AUDIT = HERE / "resultado_auditoria_materializacao_restritiva_run05_catalogo_v2.json"
FINAL_MANIFEST = HERE / "manifesto_teste_final_a2_run05_catalogo_v2.json"
EXECUTION_ROOT = HERE / "execucoes/teste_final_a2_run05_catalogo_v2"
APPLICATION_PAIR_ROOT = EXECUTION_ROOT / "application/pairs"
AUDIT_ROOT = EXECUTION_ROOT / "audit"
AUDIT_CHECKPOINT_ROOT = AUDIT_ROOT / "checkpoints"
WORK_ROOT = AUDIT_ROOT / ".work"
SUMMARY = AUDIT_ROOT / "summary.json"
LOCK = AUDIT_ROOT / ".lock"
RESULT = HERE / "resultado_auditoria_teste_final_a2_run05_catalogo_v2.json"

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
INDEPENDENT_ENGINE_SHA256 = "d61236d9db4ae68d89d3c29488e19b6862fdea50469c8a5dc5f5d3c0bf4724a9"
LEVELS = independent.LEVELS
PROFILES = independent.PROFILES
METRICS = independent.METRICS
BATCH_ROWS = independent.BATCH_ROWS
BOOTSTRAP_RESAMPLES = independent.BOOTSTRAP_RESAMPLES
DECISION_THRESHOLD = independent.DECISION_THRESHOLD
SEED = independent.SEED
PREDICTION_EXECUTION = dict(independent.PREDICTION_EXECUTION)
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


def application_checkpoint_path(pair_identity: str) -> Path:
    attack_id, extractor = pair_identity.split("/")
    return APPLICATION_PAIR_ROOT / attack_id / f"{extractor}.json"


def audit_checkpoint_path(pair_identity: str) -> Path:
    attack_id, extractor = pair_identity.split("/")
    return AUDIT_CHECKPOINT_ROOT / attack_id / f"{extractor}.json"


def base_inputs() -> tuple[
    dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]
]:
    paths = {
        "plan": independent.PLAN,
        "plan_audit": independent.PLAN_AUDIT,
        "environment": independent.ENVIRONMENT,
        "fit_manifest": independent.FIT_MANIFEST,
        "fit_audit": independent.FIT_AUDIT,
        "confirmation_manifest": CONFIRMATION_MANIFEST,
        "confirmation_audit": CONFIRMATION_AUDIT,
        "test_materialization_manifest": TEST_MATERIALIZATION_MANIFEST,
        "test_materialization_audit": TEST_MATERIALIZATION_AUDIT,
    }
    for name, path in paths.items():
        observed = independent.sha(path)
        if observed != HASHES[name]:
            raise ValueError(f"hash normativo divergente: {name}: {observed}")
    if independent.sha(INDEPENDENT_ENGINE) != INDEPENDENT_ENGINE_SHA256:
        raise ValueError("motor independente compartilhado divergente")
    plan, _validation, fit, fit_audit = independent.base_inputs()
    confirmation = independent.load(CONFIRMATION_MANIFEST)
    confirmation_audit = independent.load(CONFIRMATION_AUDIT)
    test = independent.load(TEST_MATERIALIZATION_MANIFEST)
    test_audit = independent.load(TEST_MATERIALIZATION_AUDIT)
    if (
        confirmation.get("status") != "frozen"
        or len(confirmation.get("pairs", [])) != 59
        or confirmation.get("summary", {}).get("final_choice_counts")
        != {"reduced_candidate": 59}
        or confirmation.get("correction_round") != independent.CORRECTION_ROUND
        or confirmation.get("prediction_execution") != PREDICTION_EXECUTION
        or confirmation.get("run05_accessed") is not False
        or confirmation_audit.get("status") != "approved"
        or confirmation_audit.get("approved_pairs") != 59
        or confirmation_audit.get("rejected_pairs") != 0
        or confirmation_audit.get("confirmation_manifest_sha256")
        != HASHES["confirmation_manifest"]
        or confirmation_audit.get("run05_accessed") is not False
    ):
        raise ValueError("confirmação congelada divergente")
    if (
        test.get("status") != "completed"
        or len(test.get("artifacts", [])) != 234
        or test.get("summary", {}).get("status_counts") != {"completed": 234}
        or test.get("confirmation_manifest_sha256") != HASHES["confirmation_manifest"]
        or test.get("confirmation_audit_sha256") != HASHES["confirmation_audit"]
        or test.get("split_protection", {}).get("test_run") != "run05"
        or test.get("split_protection", {}).get("run04_accessed") is not False
        or test.get("split_protection", {}).get("validation_accessed") is not False
        or test.get("split_protection", {}).get("excluded_pairs_accessed") is not False
        or test.get("split_protection", {}).get("test_values_accessed") is not True
        or test_audit.get("status") != "approved"
        or test_audit.get("approved_tasks") != 234
        or test_audit.get("rejected_tasks") != 0
        or test_audit.get("materialization_manifest_sha256")
        != HASHES["test_materialization_manifest"]
        or test_audit.get("confirmation_manifest_sha256")
        != HASHES["confirmation_manifest"]
        or test_audit.get("confirmation_audit_sha256") != HASHES["confirmation_audit"]
        or test_audit.get("split_protection", {}).get("test_run") != "run05"
        or test_audit.get("split_protection", {}).get("run04_accessed") is not False
        or test_audit.get("split_protection", {}).get("validation_accessed") is not False
        or test_audit.get("split_protection", {}).get("excluded_pairs_accessed") is not False
        or test_audit.get("split_protection", {}).get("test_values_accessed") is not True
    ):
        raise ValueError("materialização final divergente")
    return plan, fit, fit_audit, confirmation, test


def build_contexts(
    plan: dict[str, Any],
    fit: dict[str, Any],
    fit_audit: dict[str, Any],
    confirmation: dict[str, Any],
    test: dict[str, Any],
    final_manifest: Optional[dict[str, Any]],
) -> list[dict[str, Any]]:
    artifacts = {item["identity"]: item for item in test["artifacts"]}
    fits = {item["pair_identity"]: item for item in fit["pairs"]}
    fit_audits = {item["pair_identity"]: item for item in fit_audit["records"]}
    confirmations = {item["pair_identity"]: item for item in confirmation["pairs"]}
    confirmation_audit = independent.load(CONFIRMATION_AUDIT)
    confirmation_audits = {
        item["pair_identity"]: item for item in confirmation_audit["records"]
    }
    applications = (
        {item["pair_identity"]: item for item in final_manifest["pairs"]}
        if final_manifest is not None
        else {}
    )
    if not all(len(value) == expected for value, expected in (
        (artifacts, 234), (fits, 59), (fit_audits, 59),
        (confirmations, 59), (confirmation_audits, 59)
    )):
        raise ValueError("identidades duplicadas nos insumos")
    contexts = []
    physical: set[str] = set()
    for pair in plan["candidate_registry"]:
        if pair["status"] != "completed":
            continue
        identity = pair["pair_identity"]
        choice_entry = confirmations.get(identity)
        choice_audit = confirmation_audits.get(identity)
        if (
            identity not in fits
            or identity not in fit_audits
            or choice_entry is None
            or choice_audit is None
            or choice_entry.get("status") != "completed"
            or choice_entry.get("final_choice", {}).get("choice_type") != "reduced_candidate"
            or choice_audit.get("status") != "approved"
            or choice_audit.get("errors") != []
        ):
            raise ValueError(f"pipeline congelado ausente: {identity}")
        if final_manifest is not None and identity not in applications:
            raise ValueError(f"resultado final ausente: {identity}")
        cases = []
        for level in LEVELS:
            case_identity = f"attack/{pair['extractor']}/{pair['attack_id']}/{level}/run05"
            cases.append({
                "identity": case_identity, "kind": "attack", "stratum": level,
                "expected_label": "attack", "artifact": artifacts.get(case_identity),
            })
        for profile in PROFILES:
            case_identity = (
                f"benign/{pair['extractor']}/{pair['matched_benign_service']}/{profile}/run05"
            )
            cases.append({
                "identity": case_identity, "kind": "benign", "stratum": profile,
                "expected_label": "benign", "artifact": artifacts.get(case_identity),
            })
        if any(case["artifact"] is None for case in cases):
            raise ValueError(f"casos finais ausentes: {identity}")
        for case in cases:
            if (
                case["artifact"].get("status") != "completed"
                or not case["identity"].endswith("/run05")
                or "/run_id=run05/" not in case["artifact"]["output"]["path"]
            ):
                raise ValueError(f"caso final inválido: {case['identity']}")
            physical.add(case["identity"])
        contexts.append({
            "pair": pair,
            "fit": fits[identity],
            "fit_audit": fit_audits[identity],
            "confirmation": choice_entry,
            "confirmation_audit": choice_audit,
            "final_choice": choice_entry["final_choice"],
            "cases": cases,
            "application": applications.get(identity),
        })
    contexts.sort(key=lambda item: item["pair"]["pair_identity"])
    if len(contexts) != 59 or len(physical) != 234 or physical != set(artifacts):
        raise ValueError("denominadores finais divergentes")
    return contexts


def load_final_manifest() -> Optional[dict[str, Any]]:
    if not FINAL_MANIFEST.is_file():
        return None
    value = independent.load(FINAL_MANIFEST)
    applicator_sha = independent.sha(APPLICATOR)
    if (
        value.get("status") != "completed"
        or len(value.get("pairs", [])) != 59
        or value.get("mechanism")
        != {"path": independent.portable(APPLICATOR), "sha256": applicator_sha}
        or value.get("shared_application_engine")
        != {
            "path": independent.portable(HERE / "aplicar_pipelines_confirmacao_validacao_a2_run04_catalogo_v2.py"),
            "sha256": HASHES["shared_application_engine"],
        }
        or value.get("normative_hashes") != HASHES
        or value.get("environment_packages") != independent.VERSIONS
        or value.get("prediction_execution") != PREDICTION_EXECUTION
        or value.get("final_test_contract") != FINAL_TEST_CONTRACT
        or value.get("model_fit") is not False
        or value.get("test_values_accessed") is not True
    ):
        raise ValueError("manifesto da aplicação final divergente")
    return value


def independently_load_selected_pipeline(
    context: dict[str, Any], verified: set[tuple[str, str]]
) -> dict[str, Any]:
    bundle = independent.independently_load_pipeline(context, verified)
    pair_identity = context["pair"]["pair_identity"]
    choice = context["final_choice"]
    confirmation_path = independent.resolve(context["confirmation"]["checkpoint_path"])
    independent.verify_file(
        confirmation_path, context["confirmation"]["checkpoint_sha256"], None, verified
    )
    confirmation_checkpoint = independent.load(confirmation_path)
    confirmation_audit_path = independent.resolve(
        context["confirmation_audit"]["checkpoint_path"]
    )
    independent.verify_file(
        confirmation_audit_path,
        context["confirmation_audit"]["checkpoint_sha256"],
        None,
        verified,
    )
    if (
        confirmation_checkpoint.get("status") != "completed"
        or confirmation_checkpoint.get("pair_identity") != pair_identity
        or confirmation_checkpoint.get("semantic_result_sha256")
        != context["confirmation"]["semantic_result_sha256"]
        or independent.canonical_sha(confirmation_checkpoint.get("semantic_result"))
        != context["confirmation"]["semantic_result_sha256"]
        or confirmation_checkpoint.get("semantic_result", {}).get("final_choice") != choice
        or confirmation_checkpoint.get("run05_accessed") is not False
    ):
        raise ValueError(f"checkpoint de confirmação divergente: {pair_identity}")
    candidate_id = choice["candidate_id"]
    physical_id = choice["physical_model_id"]
    logical_record = bundle["records"].get(candidate_id)
    physical_record = bundle["physical_records"].get(physical_id)
    if (
        bundle["logical_to_physical"].get(candidate_id) != physical_id
        or logical_record is None
        or physical_record is None
    ):
        raise ValueError(f"modelo selecionado divergente: {pair_identity}")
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
    expected = {
        "feature_order": logical_record["feature_order"],
        "feature_set_sha256": logical_record["feature_set_sha256"],
        "model_path": physical_record["model_path"],
        "model_sha256": physical_record["model_sha256"],
        "model_semantic_sha256": physical_record["model_semantic_sha256"],
    }
    if any(choice.get(key) != value for key, value in expected.items()):
        raise ValueError(f"vínculo do pipeline final divergente: {pair_identity}")
    record_path = independent.resolve(choice["model_record_path"])
    independent.verify_file(record_path, choice["model_record_sha256"], None, verified)
    if independent.load(record_path) != logical_record:
        raise ValueError(f"registro selecionado divergente: {pair_identity}")
    return {
        "logical_record": logical_record,
        "record": physical_record,
        "transformer": bundle["transformer"],
        "input_paths": sorted(set([
            *bundle["input_paths"], confirmation_path, confirmation_audit_path, record_path
        ])),
    }


def reduced_transformer(
    transformer: dict[str, Any], feature_order: list[str], pair_identity: str
) -> dict[str, Any]:
    outputs = {item["name"]: item for item in transformer["output_features"]}
    if len(outputs) != len(transformer["output_features"]):
        raise ValueError(f"saídas duplicadas: {pair_identity}")
    if any(name not in outputs for name in feature_order):
        raise ValueError(f"atributo final ausente: {pair_identity}")
    return {
        "output_features": [outputs[name] for name in feature_order],
        "feature_statistics": transformer["feature_statistics"],
    }


def independently_bootstrap(
    pair_identity: str, histograms: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    material = f"{SEED}\0{pair_identity}\0final-test-selected-pipeline".encode()
    seed = int.from_bytes(hashlib.sha256(material).digest()[:8], byteorder="big", signed=False)
    generator = np.random.Generator(np.random.PCG64(seed))
    attack_draws = generator.integers(0, 3, size=(BOOTSTRAP_RESAMPLES, 3), dtype=np.int8)
    benign_draws = generator.integers(0, 3, size=(BOOTSTRAP_RESAMPLES, 3), dtype=np.int8)
    distributions = {
        metric: np.empty(BOOTSTRAP_RESAMPLES, dtype=np.float64) for metric in METRICS
    }
    bases = {
        index: independent.independent_basis(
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
                cache[key] = independent.independent_compacted_metrics(
                    bases[level_index], benign_counts
                )
        for metric in METRICS:
            distributions[metric][replicate] = math.fsum(
                int(attack_counts[index]) * cache[(index, benign_counts)][metric]
                for index in range(3)
            ) / 3.0
    intervals = {}
    for metric in METRICS:
        bounds = np.quantile(distributions[metric], [0.025, 0.975], method="linear")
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


def recompute_semantic(
    context: dict[str, Any], verified: set[tuple[str, str]]
) -> tuple[dict[str, Any], list[Path]]:
    pair = context["pair"]
    pair_identity = pair["pair_identity"]
    selected = independently_load_selected_pipeline(context, verified)
    record = selected["record"]
    feature_order = list(selected["logical_record"]["feature_order"])
    transformer = reduced_transformer(selected["transformer"], feature_order, pair_identity)
    sources = sorted({item["source"] for item in transformer["output_features"]})
    model = independent.prepare_model_for_inference(
        joblib.load(independent.resolve(record["model_path"])),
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
    cases = []
    for case in context["cases"]:
        output = case["artifact"]["output"]
        path = independent.resolve(output["path"])
        independent.verify_file(path, output["sha256"], output["bytes"], verified)
        input_paths.append(path)
        parquet = pq.ParquetFile(path)
        names = parquet.schema_arrow.names
        absent = sorted(set(sources) - set(names))
        if absent:
            raise ValueError(f"fontes ausentes em {case['identity']}: {absent}")
        cases.append({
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
            "schema_sha256": independent.canonical_sha(names),
            "row_groups": parquet.num_row_groups,
        })

    attack_id, extractor = pair_identity.split("/")
    work = WORK_ROOT / attack_id / extractor
    work.mkdir(parents=True, exist_ok=True)
    independent.clean_work(work)
    maps: dict[str, np.memmap] = {}
    histograms: dict[str, dict[str, Any]] = {}
    predictions: dict[str, Any] = {}
    diagnostics = {
        item["name"]: {
            "feature": item["name"], "kind": item["kind"], "source": item["source"],
            "has_value": False, "first": None, "different": False, "cases": set(),
        }
        for item in transformer["output_features"]
    }
    try:
        for case_number, (case, metadata) in enumerate(zip(context["cases"], cases)):
            independent.guard()
            expected_rows = int(metadata["included_rows_declared"])
            if expected_rows <= 0:
                raise ValueError(f"caso final vazio: {case['identity']}")
            mapped = np.lib.format.open_memmap(
                work / f"case-{case_number:02d}.npy", mode="w+",
                dtype=np.dtype("<f8"), shape=(expected_rows,)
            )
            maps[case["stratum"]] = mapped
            prediction_digest = independent.new_prediction_digest(
                record["model_id"], case["identity"]
            )
            matrix_digest = independent.new_matrix_digest(
                pair_identity, case["identity"], feature_order
            )
            parquet = pq.ParquetFile(independent.resolve(case["artifact"]["output"]["path"]))
            columns = ["analysis_included", "row_label", *sources]
            positions = {name: index for index, name in enumerate(columns)}
            cursor = 0
            total_rows = 0
            all_labels: Counter[str] = Counter()
            included_labels: Counter[str] = Counter()
            positives = 0
            minimum = math.inf
            maximum = -math.inf
            for batch in parquet.iter_batches(batch_size=BATCH_ROWS, columns=columns):
                total_rows += batch.num_rows
                mask = np.asarray(
                    batch.column(positions["analysis_included"]).to_numpy(zero_copy_only=False),
                    dtype=bool,
                )
                labels = np.asarray(
                    batch.column(positions["row_label"]).to_pylist(), dtype=object
                )
                all_labels.update(str(item) for item in labels)
                selected_labels = labels[mask]
                included_labels.update(str(item) for item in selected_labels)
                if len(selected_labels) and set(selected_labels) != {case["expected_label"]}:
                    raise ValueError(f"rótulo final divergente: {case['identity']}")
                if not mask.any():
                    continue
                matrix = independent.independent_transform(
                    batch, mask, transformer, {source: positions[source] for source in sources}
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
                    probabilities = np.asarray(
                        model.predict_proba(matrix)[:, 1], dtype=np.dtype("<f8")
                    )
                if (
                    not np.isfinite(probabilities).all()
                    or np.any(probabilities < 0)
                    or np.any(probabilities > 1)
                ):
                    raise ValueError(f"probabilidade final inválida: {pair_identity}")
                mapped[cursor : cursor + count] = probabilities
                prediction_digest.update(
                    np.ascontiguousarray(probabilities).tobytes(order="C")
                )
                positives += int(np.sum(probabilities >= DECISION_THRESHOLD))
                minimum = min(minimum, float(probabilities.min()))
                maximum = max(maximum, float(probabilities.max()))
                cursor += count
                if total_rows % 1_000_000 < batch.num_rows:
                    independent.guard()
            if (
                total_rows != int(metadata["rows"])
                or cursor != expected_rows
                or included_labels != Counter({case["expected_label"]: expected_rows})
            ):
                raise ValueError(f"contagens finais divergentes: {case['identity']}")
            mapped.flush()
            histogram = independent.make_histogram(mapped)
            histograms[case["stratum"]] = histogram
            metadata.update({
                "rows_observed": total_rows,
                "included_rows_observed": cursor,
                "excluded_rows_observed": total_rows - cursor,
                "label_counts_observed": dict(sorted(all_labels.items())),
                "included_label_counts_observed": dict(sorted(included_labels.items())),
                "transformed_selected_matrix_sha256": matrix_digest.hexdigest(),
            })
            predictions[case["stratum"]] = {
                "case_identity": case["identity"],
                "rows": cursor,
                "probability_sha256": prediction_digest.hexdigest(),
                "probability_min": minimum,
                "probability_max": maximum,
                "distinct_probabilities": int(len(histogram["scores"])),
                "predicted_negative": cursor - positives,
                "predicted_positive": positives,
            }

        level_metrics = {
            level: independent.independent_metrics(
                histograms[level], [histograms[profile] for profile in PROFILES], (1, 1, 1)
            )
            for level in LEVELS
        }
        aggregate_metrics = independent.aggregate(level_metrics)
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
            "cases": cases,
            "selected_feature_diagnostics": feature_diagnostics,
            "prediction_summaries": dict(sorted(predictions.items())),
            "metrics": {
                "level_metrics": level_metrics,
                "aggregate_metrics": aggregate_metrics,
                "aggregation": "arithmetic_mean_of_L1_L2_L3_with_equal_case_weighting",
                "decision_threshold": DECISION_THRESHOLD,
                "all_levels_and_metrics_valid": True,
            },
            "bootstrap": independently_bootstrap(pair_identity, histograms),
            "prediction_execution": PREDICTION_EXECUTION,
            "final_test_contract": FINAL_TEST_CONTRACT,
            "model_fit": False,
            "test_values_accessed": True,
        }
        return semantic, sorted(set(input_paths))
    finally:
        maps.clear()
        histograms.clear()
        independent.clean_work(work)


def valid_audit_checkpoint(
    path: Path,
    context: dict[str, Any],
    auditor_sha: str,
    applicator_sha: str,
    final_sha: str,
) -> Optional[dict[str, Any]]:
    try:
        value = independent.load(path)
        if (
            value.get("status") not in {"approved", "rejected"}
            or value.get("pair_identity") != context["pair"]["pair_identity"]
            or value.get("auditor_sha256") != auditor_sha
            or value.get("independent_engine_sha256") != INDEPENDENT_ENGINE_SHA256
            or value.get("applicator_sha256") != applicator_sha
            or value.get("final_manifest_sha256") != final_sha
            or value.get("normative_hashes") != HASHES
            or value.get("final_test_contract") != FINAL_TEST_CONTRACT
            or value.get("test_values_accessed") is not True
            or not all(
                independent.fingerprint_current(item)
                for item in value.get("file_fingerprints", [])
            )
        ):
            return None
        return value
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def audit_pair(
    context: dict[str, Any],
    auditor_sha: str,
    applicator_sha: str,
    final_sha: str,
    verified: set[tuple[str, str]],
) -> dict[str, Any]:
    path = audit_checkpoint_path(context["pair"]["pair_identity"])
    existing = valid_audit_checkpoint(
        path, context, auditor_sha, applicator_sha, final_sha
    )
    if existing is not None:
        return existing
    entry = context["application"]
    application_path = independent.resolve(entry["checkpoint_path"])
    independent.verify_file(
        application_path, entry["checkpoint_sha256"], None, verified
    )
    application = independent.load(application_path)
    if (
        application.get("status") != "completed"
        or application.get("pair_identity") != context["pair"]["pair_identity"]
        or application.get("mechanism_sha256") != applicator_sha
        or application.get("shared_application_engine_sha256")
        != HASHES["shared_application_engine"]
        or application.get("normative_hashes") != HASHES
        or application.get("final_choice_sha256")
        != independent.canonical_sha(context["final_choice"])
        or application.get("prediction_execution") != PREDICTION_EXECUTION
        or application.get("final_test_contract") != FINAL_TEST_CONTRACT
        or application.get("semantic_result_sha256")
        != entry["semantic_result_sha256"]
        or independent.canonical_sha(application.get("semantic_result"))
        != entry["semantic_result_sha256"]
        or application.get("model_fit") is not False
        or application.get("test_values_accessed") is not True
        or entry.get("status") != application["semantic_result"].get("status")
        or entry.get("frozen_pipeline")
        != application["semantic_result"].get("frozen_pipeline")
        or entry.get("cases") != application["semantic_result"].get("cases")
        or entry.get("selected_feature_diagnostics")
        != application["semantic_result"].get("selected_feature_diagnostics")
        or entry.get("prediction_summaries")
        != application["semantic_result"].get("prediction_summaries")
        or entry.get("level_metrics")
        != application["semantic_result"].get("metrics", {}).get("level_metrics")
        or entry.get("aggregate_metrics")
        != application["semantic_result"].get("metrics", {}).get("aggregate_metrics")
        or entry.get("bootstrap") != application["semantic_result"].get("bootstrap")
    ):
        raise ValueError(f"checkpoint da aplicação divergente: {context['pair']['pair_identity']}")
    recomputed, input_paths = recompute_semantic(context, verified)
    recomputed_sha = independent.canonical_sha(recomputed)
    errors = []
    if recomputed_sha != application["semantic_result_sha256"]:
        errors.append("semantic_result_sha256_mismatch")
    if recomputed != application["semantic_result"]:
        errors.append("semantic_result_value_mismatch")
    status = "approved" if not errors else "rejected"
    checkpoint = {
        "schema_version": 1,
        "status": status,
        "pair_identity": context["pair"]["pair_identity"],
        "auditor_sha256": auditor_sha,
        "independent_engine_sha256": INDEPENDENT_ENGINE_SHA256,
        "applicator_sha256": applicator_sha,
        "final_manifest_sha256": final_sha,
        "normative_hashes": HASHES,
        "application_checkpoint_path": independent.portable(application_path),
        "application_checkpoint_sha256": entry["checkpoint_sha256"],
        "expected_semantic_result_sha256": application["semantic_result_sha256"],
        "recomputed_semantic_result_sha256": recomputed_sha,
        "errors": errors,
        "file_fingerprints": [
            independent.output_fingerprint(item)
            for item in sorted(set([application_path, *input_paths]))
        ],
        "audited_at_utc": independent.now(),
        "prediction_execution": PREDICTION_EXECUTION,
        "final_test_contract": FINAL_TEST_CONTRACT,
        "model_fit": False,
        "test_values_accessed": True,
    }
    independent.atomic_json(path, checkpoint)
    return checkpoint


def completed_audits(
    contexts: list[dict[str, Any]],
    auditor_sha: str,
    applicator_sha: str,
    final_sha: str,
) -> list[dict[str, Any]]:
    return [
        value
        for context in contexts
        if (value := valid_audit_checkpoint(
            audit_checkpoint_path(context["pair"]["pair_identity"]),
            context,
            auditor_sha,
            applicator_sha,
            final_sha,
        )) is not None
    ]


def write_summary(
    status: str,
    phase: str,
    contexts: list[dict[str, Any]],
    auditor_sha: str,
    applicator_sha: str,
    final_sha: str,
    current_pair: Optional[str] = None,
    error: Optional[str] = None,
    result_sha: Optional[str] = None,
) -> None:
    completed = completed_audits(
        contexts, auditor_sha, applicator_sha, final_sha
    )
    counts = Counter(item["status"] for item in completed)
    independent.atomic_json(SUMMARY, {
        "schema_version": 1,
        "status": status,
        "phase": phase,
        "planned_pairs": 59,
        "completed_pairs": len(completed),
        "approved_pairs": counts["approved"],
        "rejected_pairs": counts["rejected"],
        "current_pair": current_pair,
        "updated_at_utc": independent.now(),
        "error": error,
        "result_sha256": result_sha,
        "final_test_contract": FINAL_TEST_CONTRACT,
        "model_fit": False,
        "test_values_accessed": True,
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


def validate_final_aggregation(
    final_manifest: dict[str, Any], contexts: list[dict[str, Any]]
) -> None:
    semantics = []
    logical_rows = 0
    for context in contexts:
        entry = context["application"]
        path = independent.resolve(entry["checkpoint_path"])
        if not path.is_file() or independent.sha(path) != entry["checkpoint_sha256"]:
            raise ValueError(f"checkpoint final divergente: {entry['pair_identity']}")
        checkpoint = independent.load(path)
        semantic = checkpoint.get("semantic_result")
        if (
            not isinstance(semantic, dict)
            or independent.canonical_sha(semantic) != entry["semantic_result_sha256"]
            or entry.get("status") != semantic.get("status")
            or entry.get("frozen_pipeline") != semantic.get("frozen_pipeline")
            or entry.get("cases") != semantic.get("cases")
            or entry.get("selected_feature_diagnostics")
            != semantic.get("selected_feature_diagnostics")
            or entry.get("prediction_summaries") != semantic.get("prediction_summaries")
            or entry.get("level_metrics")
            != semantic.get("metrics", {}).get("level_metrics")
            or entry.get("aggregate_metrics")
            != semantic.get("metrics", {}).get("aggregate_metrics")
            or entry.get("bootstrap") != semantic.get("bootstrap")
        ):
            raise ValueError(f"registro final divergente: {entry['pair_identity']}")
        semantics.append(semantic)
        logical_rows += sum(item["included_rows_observed"] for item in semantic["cases"])
    overall = {
        metric: float(
            math.fsum(item["metrics"]["aggregate_metrics"][metric] for item in semantics)
            / len(semantics)
        )
        for metric in METRICS
    }
    expected_summary = {
        "pairs": 59,
        "pair_status_counts": {"completed": 59},
        "frozen_reduced_pipelines": 59,
        "unique_physical_test_artifacts": 234,
        "logical_test_case_references": 354,
        "logical_included_rows_across_pairs": logical_rows,
        "macro_mean_across_pairs": overall,
    }
    expected_synthesis = {
        "cross_extractor_pooling": False,
        "cross_pair_model_fitting": False,
        "inferential_or_selection_use": False,
        "by_family": group_synthesis(semantics, ("family_id",)),
        "by_matched_service": group_synthesis(semantics, ("matched_benign_service",)),
        "by_extractor": group_synthesis(semantics, ("extractor",)),
        "by_family_service_extractor": group_synthesis(
            semantics, ("family_id", "matched_benign_service", "extractor")
        ),
    }
    if final_manifest.get("summary") != expected_summary:
        raise ValueError("sumário da aplicação final divergente dos checkpoints")
    if final_manifest.get("descriptive_synthesis") != expected_synthesis:
        raise ValueError("síntese final divergente dos checkpoints")


def build_result(
    contexts: list[dict[str, Any]],
    auditor_sha: str,
    applicator_sha: str,
    final_sha: str,
) -> dict[str, Any]:
    records = []
    for context in contexts:
        path = audit_checkpoint_path(context["pair"]["pair_identity"])
        value = valid_audit_checkpoint(
            path, context, auditor_sha, applicator_sha, final_sha
        )
        if value is None:
            raise ValueError(f"auditoria ausente: {context['pair']['pair_identity']}")
        records.append({
            "pair_identity": value["pair_identity"],
            "status": value["status"],
            "checkpoint_path": independent.portable(path),
            "checkpoint_sha256": independent.sha(path),
            "application_checkpoint_sha256": value["application_checkpoint_sha256"],
            "semantic_result_sha256": value["recomputed_semantic_result_sha256"],
            "errors": value["errors"],
        })
    counts = Counter(item["status"] for item in records)
    error_count = sum(len(item["errors"]) for item in records)
    return {
        "schema_version": 1,
        "audit_id": "qp4_a2_run05_final_test_catalog_v2_audit",
        "status": "approved" if counts["approved"] == 59 and not error_count else "rejected",
        "audited_at_utc": independent.now(),
        "auditor": {"path": independent.portable(SCRIPT), "sha256": auditor_sha},
        "independent_engine": {
            "path": independent.portable(INDEPENDENT_ENGINE),
            "sha256": INDEPENDENT_ENGINE_SHA256,
        },
        "applicator": {"path": independent.portable(APPLICATOR), "sha256": applicator_sha},
        "final_manifest_sha256": final_sha,
        "normative_hashes": HASHES,
        "prediction_execution": PREDICTION_EXECUTION,
        "final_test_contract": FINAL_TEST_CONTRACT,
        "expected_pairs": 59,
        "audited_pairs": len(records),
        "approved_pairs": counts["approved"],
        "rejected_pairs": counts["rejected"],
        "errors": error_count,
        "records": records,
        "independent_recomputation": {
            "selected_transformations": True,
            "predictions": True,
            "metrics": True,
            "descriptive_bootstrap": True,
            "manifest_aggregation": True,
            "model_selection_or_test_decision": False,
        },
        "model_fit": False,
        "test_values_accessed": True,
    }


def dry_run(
    contexts: list[dict[str, Any]], final_manifest: Optional[dict[str, Any]]
) -> int:
    verified: set[tuple[str, str]] = set()
    for context in contexts:
        selected = independently_load_selected_pipeline(context, verified)
        feature_order = list(selected["logical_record"]["feature_order"])
        reduced = reduced_transformer(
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
        model = independent.prepare_model_for_inference(
            joblib.load(independent.resolve(record["model_path"])),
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
    print(
        f"[test-audit-dry-run] state=ready pairs={len(contexts)} selected_models=59 "
        f"final_manifest_present={str(final_manifest is not None).lower()}"
    )
    print(
        f"[test-audit-dry-run] pipeline_files_verified={len(verified)} "
        f"chunk_rows={BATCH_ROWS} bootstrap_resamples={BOOTSTRAP_RESAMPLES}"
    )
    print("[test-audit-dry-run] test_files_opened=0 test_values_accessed=false")
    return 0


def smoke_test() -> int:
    attack = {
        "scores": np.asarray([0.2, 0.6, 0.9]),
        "counts": np.asarray([1.0, 2.0, 3.0]),
        "rows": 6,
    }
    histograms = {
        "L1": attack, "L2": attack, "L3": attack,
        "low": {"scores": np.asarray([0.1, 0.7]), "counts": np.asarray([3.0, 1.0]), "rows": 4},
        "medium": {"scores": np.asarray([0.3, 0.8]), "counts": np.asarray([2.0, 1.0]), "rows": 3},
        "high": {"scores": np.asarray([0.4]), "counts": np.asarray([2.0]), "rows": 2},
    }
    levels = {
        level: independent.independent_metrics(
            histograms[level], [histograms[profile] for profile in PROFILES], (1, 1, 1)
        )
        for level in LEVELS
    }
    aggregate = independent.aggregate(levels)
    first = independently_bootstrap("smoke/pair", histograms)
    second = independently_bootstrap("smoke/pair", histograms)
    if first != second or not all(math.isfinite(value) for value in aggregate.values()):
        raise ValueError("recomputação sintética não determinística")
    print(
        f"[test-audit-smoke-test] state=approved "
        f"metrics_sha256={independent.canonical_sha(aggregate)} "
        f"bootstrap_sha256={independent.canonical_sha(first)}"
    )
    print("[test-audit-smoke-test] test_values_accessed=false")
    return 0


def execute(
    contexts: list[dict[str, Any]],
    final_manifest: dict[str, Any],
    auditor_sha: str,
    applicator_sha: str,
    final_sha: str,
) -> int:
    AUDIT_ROOT.mkdir(parents=True, exist_ok=True)
    verified: set[tuple[str, str]] = set()
    with LOCK.open("a+") as lock_stream:
        try:
            fcntl.flock(lock_stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("[test-audit] outra execução mantém o lock", file=sys.stderr)
            return 2
        current_pair: Optional[str] = None
        try:
            validate_final_aggregation(final_manifest, contexts)
            write_summary(
                "running", "independent_audit", contexts, auditor_sha,
                applicator_sha, final_sha
            )
            for index, context in enumerate(contexts, start=1):
                current_pair = context["pair"]["pair_identity"]
                write_summary(
                    "running", "independent_audit", contexts, auditor_sha,
                    applicator_sha, final_sha, current_pair=current_pair
                )
                independent.guard()
                checkpoint = audit_pair(
                    context, auditor_sha, applicator_sha, final_sha, verified
                )
                print(
                    f"[{index}/59] {checkpoint['status'].upper()} {current_pair}", flush=True
                )
                if checkpoint["status"] != "approved":
                    raise ValueError(
                        f"par rejeitado: {current_pair}: {checkpoint['errors']}"
                    )
            result = build_result(
                contexts, auditor_sha, applicator_sha, final_sha
            )
            independent.atomic_json(RESULT, result)
            result_sha = independent.sha(RESULT)
            write_summary(
                result["status"], "finished", contexts, auditor_sha,
                applicator_sha, final_sha, result_sha=result_sha
            )
            print(
                f"[test-audit] status={result['status']} pairs=59/59 "
                f"result_sha256={result_sha}",
                flush=True,
            )
            return 0 if result["status"] == "approved" else 1
        except independent.GuardrailPause as exc:
            write_summary(
                "paused_guardrail", "independent_audit", contexts, auditor_sha,
                applicator_sha, final_sha, current_pair=current_pair, error=str(exc)
            )
            print(f"[test-audit] guardrail_pause: {exc}", file=sys.stderr, flush=True)
            return 75
        except Exception as exc:
            write_summary(
                "failed", "independent_audit", contexts, auditor_sha,
                applicator_sha, final_sha, current_pair=current_pair,
                error=f"{type(exc).__name__}: {exc}"
            )
            print(
                f"[test-audit] ERROR {type(exc).__name__}: {exc}", file=sys.stderr, flush=True
            )
            return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try:
        base = base_inputs()
        final_manifest = load_final_manifest()
        contexts = build_contexts(*base, final_manifest)
        if args.dry_run:
            return dry_run(contexts, final_manifest)
        if args.smoke_test:
            return smoke_test()
        if final_manifest is None:
            raise ValueError("manifesto da aplicação final ainda não existe")
        return execute(
            contexts,
            final_manifest,
            independent.sha(SCRIPT),
            independent.sha(APPLICATOR),
            independent.sha(FINAL_MANIFEST),
        )
    except Exception as exc:
        print(f"[test-audit] ERROR {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
