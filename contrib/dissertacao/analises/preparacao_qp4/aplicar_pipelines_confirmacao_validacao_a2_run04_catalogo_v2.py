#!/usr/bin/env python3
"""Aplica pipelines A2 congelados à validação run04, sem qualquer reajuste."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import importlib.metadata
import json
import math
import os
import resource
import shutil
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Optional, Sequence

import joblib
import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
from sklearn.metrics import (
    average_precision_score,
    balanced_accuracy_score,
    f1_score,
    matthews_corrcoef,
)
from threadpoolctl import threadpool_limits


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCRIPT = Path(__file__).resolve()
PLAN = HERE / "plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
PLAN_AUDIT = HERE / "resultado_auditoria_plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
ENVIRONMENT = HERE / "ambiente_selecao_atributos_a2_catalogo_v2.json"
VALIDATION_MANIFEST = HERE / "manifesto_materializacao_restritiva_run04_catalogo_v2.json"
VALIDATION_AUDIT = HERE / "resultado_auditoria_materializacao_restritiva_run04_catalogo_v2.json"
EXECUTION_ROOT = HERE / "execucoes/confirmacao_validacao_a2_run04_catalogo_v2"
FIT_ROOT = EXECUTION_ROOT / "development_fit"
FIT_MANIFEST = FIT_ROOT / "manifest.json"
FIT_AUDIT = FIT_ROOT / "audit_result.json"
APPLICATION_ROOT = EXECUTION_ROOT / "validation_application"
PAIR_ROOT = APPLICATION_ROOT / "pairs"
WORK_ROOT = APPLICATION_ROOT / ".work"
SUMMARY = APPLICATION_ROOT / "summary.json"
LOCK = APPLICATION_ROOT / ".lock"
FINAL_MANIFEST = HERE / "manifesto_confirmacao_validacao_a2_run04_catalogo_v2.json"

HASHES = {
    "plan": "6138b6b2b10fc7717de5fc90f59d804b588181e7bff942a90ad771043ecda0b9",
    "plan_audit": "6682b4c00c0bcd630a2956e048e71a1332d55fa471fef561e24265c845d6bfe7",
    "environment": "a6ab3174ad3377a4918bce603f2c7f93c60237bb309dee3c9aa6f49ed3e1ca91",
    "validation_manifest": "7b5854d993bde9d5e22d8e242e841dfb57378ff2fc838743d9eeed17b6138b41",
    "validation_audit": "df32209d59110ee54d654e4ae81b88a6f4303e9c6b57939fbbadb7b6da9f504a",
    "fit_manifest": "a2924f106ce82dd359d690f446a67e4d57e10d99481790bccd80639e40be26db",
    "fit_audit": "c2f579c8238198aff1bfe1bbf863fc9b99baf4c9c01dddb511077c7393391215",
}
VERSIONS = {
    "cloudpickle": "3.1.2",
    "joblib": "1.6.0",
    "numpy": "2.5.0",
    "pandas": "3.0.4",
    "pyarrow": "24.0.0",
    "scikit-learn": "1.9.1",
    "scipy": "1.18.0",
    "threadpoolctl": "3.7.0",
}
LEVELS = ("L1", "L2", "L3")
PROFILES = ("low", "medium", "high")
METRICS = ("balanced_accuracy", "macro_f1", "mcc", "pr_auc")
BATCH_ROWS = 100_000
BOOTSTRAP_RESAMPLES = 2_000
DECISION_THRESHOLD = 0.5
SEED = 20260901
CORRECTION_ROUND = 1
FITTED_MODEL_N_JOBS = 4
INFERENCE_N_JOBS = 1
PREDICTION_EXECUTION = {
    "fitted_model_n_jobs": FITTED_MODEL_N_JOBS,
    "inference_n_jobs": INFERENCE_N_JOBS,
    "deterministic_tree_probability_reduction": True,
    "model_refit": False,
}
CORRECTION = {
    "round": CORRECTION_ROUND,
    "cause": "nondeterministic_random_forest_probability_reduction_with_parallel_inference",
    "invalidated_first_pass_manifest_sha256": "42141c6eff683fe1fabb9242261c113777c7edc500c7d2fedcc410cfef632d38",
    "invalidated_first_pass_applicator_sha256": "44523b7b7fcc7134877bf3e1938a7d90ec8da7bef81a945c4ebac59d4c920e58",
    "affected_pairs_rerun": 59,
    "fitted_model_hyperparameters_changed": False,
    "rules_thresholds_features_or_cases_changed": False,
}


class GuardrailPause(RuntimeError):
    """Pausa retomável causada por um guardrail operacional."""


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


def sha(path: Path, guarded: bool = False) -> str:
    digest = hashlib.sha256()
    checked = 0
    with path.open("rb") as stream:
        while block := stream.read(8 * 1024 * 1024):
            digest.update(block)
            checked += len(block)
            if guarded and checked >= 256 * 1024 * 1024:
                guard()
                checked = 0
    return digest.hexdigest()


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def canonical_sha(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def portable(path: Path) -> str:
    return str(path.resolve().relative_to(ROOT.resolve()))


def resolve(relative_or_absolute: str) -> Path:
    path = Path(relative_or_absolute)
    return path if path.is_absolute() else ROOT / path


def reject_run05(path_or_identity: str) -> None:
    if "run05" in path_or_identity:
        raise ValueError(f"caminho protegido run05: {path_or_identity}")


def output_fingerprint(path: Path) -> dict[str, Any]:
    stat = path.stat()
    return {"path": portable(path), "bytes": stat.st_size, "mtime_ns": stat.st_mtime_ns}


def fingerprint_current(value: dict[str, Any]) -> bool:
    try:
        path = resolve(value["path"])
        stat = path.stat()
        return stat.st_size == value["bytes"] and stat.st_mtime_ns == value["mtime_ns"]
    except (OSError, KeyError, TypeError):
        return False


def memory_snapshot() -> tuple[float, float]:
    values: dict[str, int] = {}
    with Path("/proc/meminfo").open(encoding="utf-8") as stream:
        for line in stream:
            key, raw = line.split(":", 1)
            values[key] = int(raw.strip().split()[0]) * 1024
    total, available = values["MemTotal"], values["MemAvailable"]
    return available / 1024**3, 100.0 * (total - available) / total


def guard() -> None:
    free = shutil.disk_usage(ROOT).free / 1024**3
    load1 = os.getloadavg()[0]
    available, used = memory_snapshot()
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024**2
    reasons: list[str] = []
    if free < 128:
        reasons.append(f"free_gib={free:.2f}<128")
    if load1 > 30:
        reasons.append(f"load1={load1:.2f}>30")
    if available < 12:
        reasons.append(f"available_memory_gib={available:.2f}<12")
    if used > 85:
        reasons.append(f"used_memory_percent={used:.2f}>85")
    if rss > 24:
        reasons.append(f"process_rss_gib={rss:.2f}>24")
    if reasons:
        raise GuardrailPause("; ".join(reasons))


def validate_normative() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    paths = {
        "plan": PLAN,
        "plan_audit": PLAN_AUDIT,
        "environment": ENVIRONMENT,
        "validation_manifest": VALIDATION_MANIFEST,
        "validation_audit": VALIDATION_AUDIT,
        "fit_manifest": FIT_MANIFEST,
        "fit_audit": FIT_AUDIT,
    }
    for name, path in paths.items():
        observed = sha(path)
        if observed != HASHES[name]:
            raise ValueError(f"hash normativo divergente: {name}: {observed}")
    plan = load(PLAN)
    validation = load(VALIDATION_MANIFEST)
    fit_manifest = load(FIT_MANIFEST)
    fit_audit = load(FIT_AUDIT)
    if load(PLAN_AUDIT).get("status") != "approved":
        raise ValueError("auditoria do plano não aprovada")
    environment = load(ENVIRONMENT)
    if environment.get("status") != "ready" or environment.get("packages") != VERSIONS:
        raise ValueError("ambiente congelado divergente")
    installed = {name: importlib.metadata.version(name) for name in VERSIONS}
    if installed != VERSIONS:
        raise ValueError(f"pacotes instalados divergentes: {installed}")
    validation_audit = load(VALIDATION_AUDIT)
    if (
        validation.get("status") != "completed"
        or len(validation.get("artifacts", [])) != 234
        or validation_audit.get("status") != "approved"
        or validation_audit.get("approved_tasks") != 234
        or validation_audit.get("materialization_manifest_sha256") != HASHES["validation_manifest"]
        or validation_audit.get("split_protection", {}).get("run05_accessed") is not False
    ):
        raise ValueError("materialização run04 não aprovada")
    if (
        fit_manifest.get("status") != "completed"
        or len(fit_manifest.get("pairs", [])) != 59
        or fit_manifest.get("validation_accessed") is not False
        or fit_manifest.get("test_accessed") is not False
        or fit_audit.get("status") != "approved"
        or fit_audit.get("approved_pairs") != 59
        or fit_audit.get("rejected_pairs") != 0
        or fit_audit.get("fit_manifest_sha256") != HASHES["fit_manifest"]
        or fit_audit.get("validation_values_accessed") is not False
        or fit_audit.get("run05_accessed") is not False
    ):
        raise ValueError("ajuste exclusivamente em desenvolvimento não aprovado")
    if (
        plan.get("status") != "frozen_before_run04_access"
        or plan.get("split_protection", {}).get("protected_test_run") != "run05"
        or plan.get("split_protection", {}).get("run04_model_fit") is not False
        or plan.get("scope", {}).get("analyzable_pairs") != 59
        or plan.get("scope", {}).get("planned_validation_unique_physical_artifacts") != 234
    ):
        raise ValueError("contrato congelado divergente")
    return plan, validation, fit_manifest, fit_audit


def expected_contexts(
    plan: dict[str, Any],
    validation: dict[str, Any],
    fit_manifest: dict[str, Any],
    fit_audit: dict[str, Any],
) -> list[dict[str, Any]]:
    artifacts = {item["identity"]: item for item in validation["artifacts"]}
    fit_pairs = {item["pair_identity"]: item for item in fit_manifest["pairs"]}
    audit_pairs = {item["pair_identity"]: item for item in fit_audit["records"]}
    if len(artifacts) != 234 or len(fit_pairs) != 59 or len(audit_pairs) != 59:
        raise ValueError("identidades duplicadas nos insumos")
    contexts: list[dict[str, Any]] = []
    referenced: set[str] = set()
    for pair in plan["candidate_registry"]:
        if pair["status"] != "completed":
            continue
        pair_identity = pair["pair_identity"]
        attack_id, extractor = pair["attack_id"], pair["extractor"]
        service = pair["matched_benign_service"]
        cases: list[dict[str, Any]] = []
        for level in LEVELS:
            identity = f"attack/{extractor}/{attack_id}/{level}/run04"
            cases.append(
                {
                    "identity": identity,
                    "kind": "attack",
                    "stratum": level,
                    "expected_label": "attack",
                    "artifact": artifacts.get(identity),
                }
            )
        for profile in PROFILES:
            identity = f"benign/{extractor}/{service}/{profile}/run04"
            cases.append(
                {
                    "identity": identity,
                    "kind": "benign",
                    "stratum": profile,
                    "expected_label": "benign",
                    "artifact": artifacts.get(identity),
                }
            )
        if any(item["artifact"] is None for item in cases):
            raise ValueError(f"seis casos run04 não resolvidos: {pair_identity}")
        for case in cases:
            artifact = case["artifact"]
            assert isinstance(artifact, dict)
            reject_run05(case["identity"])
            reject_run05(artifact["output"]["path"])
            if artifact.get("status") != "completed":
                raise ValueError(f"artefato run04 incompleto: {case['identity']}")
            referenced.add(case["identity"])
        if pair_identity not in fit_pairs or pair_identity not in audit_pairs:
            raise ValueError(f"ajuste não resolvido: {pair_identity}")
        contexts.append(
            {
                "pair": pair,
                "cases": cases,
                "fit": fit_pairs[pair_identity],
                "fit_audit": audit_pairs[pair_identity],
            }
        )
    contexts.sort(key=lambda item: item["pair"]["pair_identity"])
    if (
        len(contexts) != 59
        or sum(len(item["pair"]["unique_candidates"]) for item in contexts) != 174
        or sum(len(item["pair"]["candidate_aliases"]) for item in contexts) != 531
        or len(referenced) != 234
        or referenced != set(artifacts)
    ):
        raise ValueError("denominadores da aplicação divergentes")
    return contexts


def verify_hashed_file(
    path: Path,
    expected_sha: str,
    expected_bytes: Optional[int],
    verified: set[tuple[str, str]],
) -> None:
    key = (str(path.resolve()), expected_sha)
    if key in verified:
        return
    if not path.is_file() or (expected_bytes is not None and path.stat().st_size != expected_bytes):
        raise ValueError(f"arquivo ausente ou tamanho divergente: {path}")
    if sha(path, guarded=True) != expected_sha:
        raise ValueError(f"hash divergente: {path}")
    verified.add(key)


def load_pipeline_bundle(
    context: dict[str, Any], verified: set[tuple[str, str]]
) -> dict[str, Any]:
    pair = context["pair"]
    fit_entry = context["fit"]
    audit_entry = context["fit_audit"]
    checkpoint_path = resolve(fit_entry["checkpoint_path"])
    verify_hashed_file(checkpoint_path, fit_entry["checkpoint_sha256"], None, verified)
    audit_checkpoint_path = resolve(audit_entry["checkpoint_path"])
    verify_hashed_file(
        audit_checkpoint_path, audit_entry["checkpoint_sha256"], None, verified
    )
    audit_checkpoint = load(audit_checkpoint_path)
    if (
        audit_entry.get("status") != "approved"
        or audit_checkpoint.get("status") != "approved"
        or audit_checkpoint.get("pair_identity") != pair["pair_identity"]
        or audit_checkpoint.get("pair_checkpoint_sha256") != fit_entry["checkpoint_sha256"]
        or audit_checkpoint.get("errors") != []
        or audit_checkpoint.get("validation_values_accessed") is not False
        or audit_checkpoint.get("run05_accessed") is not False
    ):
        raise ValueError(f"auditoria do ajuste divergente: {pair['pair_identity']}")
    checkpoint = load(checkpoint_path)
    if (
        checkpoint.get("status") != "completed"
        or checkpoint.get("pair_identity") != pair["pair_identity"]
        or checkpoint.get("development_only_fit") is not True
        or checkpoint.get("validation_rows_used_for_fit") != 0
        or checkpoint.get("validation_accessed") is not False
        or checkpoint.get("test_accessed") is not False
    ):
        raise ValueError(f"checkpoint de ajuste inválido: {pair['pair_identity']}")
    transformer_path = resolve(checkpoint["transformer_path"])
    verify_hashed_file(transformer_path, checkpoint["transformer_sha256"], None, verified)
    transformer = load(transformer_path)
    if (
        transformer.get("status") != "ready"
        or transformer.get("pair_identity") != pair["pair_identity"]
        or transformer.get("output_feature_order") != sorted(transformer.get("output_feature_order", []))
        or transformer.get("validation_accessed") is not False
        or transformer.get("test_accessed") is not False
    ):
        raise ValueError(f"transformador inválido: {pair['pair_identity']}")
    record_paths = [resolve(checkpoint["full_reference_record_path"])] + [
        resolve(path) for path in checkpoint["candidate_record_paths"]
    ]
    record_hashes = {checkpoint["full_reference_record_path"]: checkpoint["full_reference_record_sha256"]}
    record_hashes.update(checkpoint["candidate_record_sha256"])
    records: dict[str, dict[str, Any]] = {}
    input_paths = [checkpoint_path, audit_checkpoint_path, transformer_path]
    for path in record_paths:
        expected = record_hashes[portable(path)]
        verify_hashed_file(path, expected, None, verified)
        record = load(path)
        model_id = record.get("model_id")
        if (
            not isinstance(model_id, str)
            or record.get("pair_identity") != pair["pair_identity"]
            or record.get("development_only_fit") is not True
            or record.get("validation_rows_used_for_fit") != 0
            or record.get("validation_accessed") is not False
            or record.get("test_accessed") is not False
        ):
            raise ValueError(f"registro de modelo inválido: {path}")
        records[model_id] = record
        input_paths.append(path)
    expected_ids = {"full_reference", *(item["candidate_id"] for item in pair["unique_candidates"])}
    if set(records) != expected_ids:
        raise ValueError(f"modelos lógicos divergentes: {pair['pair_identity']}")
    physical_records: dict[str, dict[str, Any]] = {}
    logical_to_physical: dict[str, str] = {}
    for model_id, record in records.items():
        status = record.get("status")
        if status == "completed":
            if record.get("model_parameters", {}).get("n_jobs") != FITTED_MODEL_N_JOBS:
                raise ValueError(
                    f"paralelismo ajustado divergente no registro: "
                    f"{pair['pair_identity']}/{model_id}"
                )
            physical_records[model_id] = record
            logical_to_physical[model_id] = model_id
            model_path = resolve(record["model_path"])
            verify_hashed_file(model_path, record["model_sha256"], record["model_bytes"], verified)
            input_paths.append(model_path)
        elif status == "alias_of_full_reference":
            if record.get("alias_of_model_id") != "full_reference":
                raise ValueError(f"alias inválido: {pair['pair_identity']}/{model_id}")
            logical_to_physical[model_id] = "full_reference"
        elif status == "non_evaluable_missing_from_pooled_transformer":
            logical_to_physical[model_id] = ""
        else:
            raise ValueError(f"status de modelo inválido: {pair['pair_identity']}/{model_id}")
    if "full_reference" not in physical_records:
        raise ValueError(f"referência completa ausente: {pair['pair_identity']}")
    return {
        "checkpoint": checkpoint,
        "checkpoint_path": checkpoint_path,
        "transformer": transformer,
        "transformer_path": transformer_path,
        "records": records,
        "physical_records": physical_records,
        "logical_to_physical": logical_to_physical,
        "input_paths": sorted(set(input_paths)),
    }


def pair_checkpoint_path(pair_identity: str) -> Path:
    attack_id, extractor = pair_identity.split("/")
    return PAIR_ROOT / attack_id / f"{extractor}.json"


def prepare_model_for_inference(
    model: Any, record: dict[str, Any], pair_identity: str, model_id: str
) -> Any:
    fitted_n_jobs = record.get("model_parameters", {}).get("n_jobs")
    if fitted_n_jobs != FITTED_MODEL_N_JOBS or getattr(model, "n_jobs", None) != fitted_n_jobs:
        raise ValueError(
            f"paralelismo ajustado divergente: {pair_identity}/{model_id}: "
            f"registro={fitted_n_jobs} modelo={getattr(model, 'n_jobs', None)}"
        )
    # RandomForestClassifier.predict_proba acumula as árvores concorrentes em
    # ordem não determinística quando n_jobs > 1. A alteração é apenas de
    # execução da inferência; o artefato ajustado não é regravado nem reajustado.
    model.n_jobs = INFERENCE_N_JOBS
    if model.n_jobs != INFERENCE_N_JOBS:
        raise ValueError(f"inferência serial não aplicada: {pair_identity}/{model_id}")
    return model


def valid_pair_checkpoint(
    path: Path, context: dict[str, Any], mechanism_sha: str
) -> Optional[dict[str, Any]]:
    try:
        value = load(path)
        if (
            value.get("status") != "completed"
            or value.get("pair_identity") != context["pair"]["pair_identity"]
            or value.get("mechanism_sha256") != mechanism_sha
            or value.get("plan_sha256") != HASHES["plan"]
            or value.get("validation_manifest_sha256") != HASHES["validation_manifest"]
            or value.get("fit_manifest_sha256") != HASHES["fit_manifest"]
            or value.get("fit_audit_sha256") != HASHES["fit_audit"]
            or value.get("correction_round") != CORRECTION_ROUND
            or value.get("correction") != CORRECTION
            or value.get("prediction_execution") != PREDICTION_EXECUTION
            or value.get("validation_values_accessed") is not True
            or value.get("run05_accessed") is not False
            or canonical_sha(value.get("semantic_result")) != value.get("semantic_result_sha256")
            or not all(fingerprint_current(item) for item in value.get("file_fingerprints", []))
        ):
            return None
        return value
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def numeric_values(array: pa.Array, name: str) -> np.ndarray:
    if not (
        pa.types.is_floating(array.type)
        or pa.types.is_integer(array.type)
        or pa.types.is_boolean(array.type)
    ):
        raise ValueError(f"preditor não numérico: {name}/{array.type}")
    return np.asarray(array.to_numpy(zero_copy_only=False), dtype=np.float64)


def transform_block(
    batch: pa.RecordBatch,
    included: np.ndarray,
    transformer: dict[str, Any],
    source_indices: dict[str, int],
) -> np.ndarray:
    features = transformer["output_features"]
    statistics = {item["name"]: item for item in transformer["feature_statistics"]}
    raw: dict[str, np.ndarray] = {}
    for source, index in source_indices.items():
        raw[source] = numeric_values(batch.column(index), source)[included]
    rows = int(included.sum())
    matrix = np.empty((rows, len(features)), dtype=np.dtype("<f4"))
    for column, feature in enumerate(features):
        values = raw[feature["source"]]
        missing = ~np.isfinite(values)
        if feature["kind"] == "missing_indicator":
            transformed = missing.astype(np.float64)
        elif feature["kind"] == "numeric":
            transformed = values.copy()
            imputation = statistics[feature["source"]].get("imputation")
            if not isinstance(imputation, dict) or imputation.get("strategy") != "median":
                raise ValueError(f"imputação congelada inválida: {feature['name']}")
            transformed[missing] = float(imputation["value"])
        else:
            raise ValueError(f"tipo transformado inválido: {feature['kind']}")
        cast = np.asarray(transformed, dtype=np.dtype("<f4"))
        if not np.isfinite(cast).all():
            raise ValueError(f"valor não finito após transformação: {feature['name']}")
        matrix[:, column] = cast
    return matrix


def prediction_digest(model_id: str, case_identity: str) -> hashlib._Hash:
    digest = hashlib.sha256()
    digest.update(
        canonical_bytes(
            {
                "model_id": model_id,
                "case_identity": case_identity,
                "probability_dtype": "<f8",
                "positive_class": 1,
                "prediction_execution": PREDICTION_EXECUTION,
            }
        )
    )
    digest.update(b"\0")
    return digest


def transformed_digest(pair_identity: str, case_identity: str, features: list[str]) -> hashlib._Hash:
    digest = hashlib.sha256()
    digest.update(
        canonical_bytes(
            {
                "pair_identity": pair_identity,
                "case_identity": case_identity,
                "feature_order": features,
                "matrix_dtype": "<f4",
            }
        )
    )
    digest.update(b"\0")
    return digest


def histogram(probabilities: np.ndarray) -> dict[str, Any]:
    scores, counts = np.unique(np.asarray(probabilities, dtype=np.float64), return_counts=True)
    return {
        "scores": scores,
        "counts": counts.astype(np.float64),
        "rows": int(len(probabilities)),
    }


def metrics_from_histograms(
    attack_histogram: dict[str, Any],
    benign_histograms: list[dict[str, Any]],
    benign_multiplicities: tuple[int, int, int],
) -> dict[str, float]:
    y_parts = [np.ones(len(attack_histogram["scores"]), dtype=np.int8)]
    score_parts = [attack_histogram["scores"]]
    weight_parts = [attack_histogram["counts"] / attack_histogram["rows"]]
    for value, multiplicity in zip(benign_histograms, benign_multiplicities):
        if multiplicity <= 0:
            continue
        y_parts.append(np.zeros(len(value["scores"]), dtype=np.int8))
        score_parts.append(value["scores"])
        weight_parts.append(multiplicity * value["counts"] / value["rows"])
    y_true = np.concatenate(y_parts)
    scores = np.concatenate(score_parts)
    weights = np.concatenate(weight_parts)
    if set(np.unique(y_true)) != {0, 1} or not np.isfinite(scores).all():
        raise ValueError("comparação de métricas sem as duas classes")
    y_pred = (scores >= DECISION_THRESHOLD).astype(np.int8)
    values = {
        "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred, sample_weight=weights)),
        "macro_f1": float(
            f1_score(
                y_true,
                y_pred,
                labels=[0, 1],
                average="macro",
                zero_division=0,
                sample_weight=weights,
            )
        ),
        "mcc": float(matthews_corrcoef(y_true, y_pred, sample_weight=weights)),
        "pr_auc": float(average_precision_score(y_true, scores, sample_weight=weights)),
    }
    if not all(math.isfinite(item) for item in values.values()):
        raise ValueError("métrica indefinida")
    return values


def comparison_basis(
    attack_histogram: dict[str, Any], benign_histograms: list[dict[str, Any]]
) -> dict[str, np.ndarray]:
    scores = np.unique(
        np.concatenate(
            [attack_histogram["scores"], *(item["scores"] for item in benign_histograms)]
        )
    )
    positive = np.zeros(len(scores), dtype=np.float64)
    positive[np.searchsorted(scores, attack_histogram["scores"])] = (
        attack_histogram["counts"] / attack_histogram["rows"]
    )
    negative = np.zeros((3, len(scores)), dtype=np.float64)
    for index, value in enumerate(benign_histograms):
        negative[index, np.searchsorted(scores, value["scores"])] = (
            value["counts"] / value["rows"]
        )
    return {"scores": scores, "positive": positive, "negative": negative}


def metrics_from_basis(
    basis: dict[str, np.ndarray], benign_multiplicities: tuple[int, int, int]
) -> dict[str, float]:
    scores = basis["scores"]
    positive = basis["positive"]
    negative = np.asarray(benign_multiplicities, dtype=np.float64) @ basis["negative"]
    positive_total = float(positive.sum())
    negative_total = float(negative.sum())
    predicted_positive = scores >= DECISION_THRESHOLD
    tp = float(positive[predicted_positive].sum())
    fn = positive_total - tp
    fp = float(negative[predicted_positive].sum())
    tn = negative_total - fp
    balanced = 0.5 * (tp / positive_total + tn / negative_total)
    positive_f1_denominator = 2.0 * tp + fp + fn
    negative_f1_denominator = 2.0 * tn + fp + fn
    positive_f1 = 0.0 if positive_f1_denominator == 0 else 2.0 * tp / positive_f1_denominator
    negative_f1 = 0.0 if negative_f1_denominator == 0 else 2.0 * tn / negative_f1_denominator
    mcc_denominator = math.sqrt(
        (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    )
    mcc = 0.0 if mcc_denominator == 0 else (tp * tn - fp * fn) / mcc_denominator
    positive_descending = positive[::-1]
    cumulative_positive = np.cumsum(positive_descending)
    cumulative_negative = np.cumsum(negative[::-1])
    precision = np.divide(
        cumulative_positive,
        cumulative_positive + cumulative_negative,
        out=np.zeros_like(cumulative_positive),
        where=(cumulative_positive + cumulative_negative) != 0,
    )
    pr_auc = float(np.sum((positive_descending / positive_total) * precision))
    result = {
        "balanced_accuracy": float(balanced),
        "macro_f1": float((positive_f1 + negative_f1) / 2.0),
        "mcc": float(mcc),
        "pr_auc": pr_auc,
    }
    if not all(math.isfinite(item) for item in result.values()):
        raise ValueError("métrica compactada indefinida")
    return result


def aggregate_metrics(level_metrics: dict[str, dict[str, float]]) -> dict[str, float]:
    if set(level_metrics) != set(LEVELS):
        raise ValueError("três níveis obrigatórios ausentes")
    return {
        metric: float(math.fsum(level_metrics[level][metric] for level in LEVELS) / 3.0)
        for metric in METRICS
    }


def bootstrap_seed(pair_identity: str, candidate_id: str) -> int:
    value = f"{SEED}\0{pair_identity}\0{candidate_id}".encode()
    return int.from_bytes(hashlib.sha256(value).digest()[:8], "big", signed=False)


def bootstrap_intervals(
    pair_identity: str,
    candidate_id: str,
    full_model_id: str,
    candidate_model_id: str,
    histograms: dict[str, dict[str, dict[str, Any]]],
    metric_cache: dict[tuple[str, int, tuple[int, int, int]], dict[str, float]],
    basis_cache: dict[tuple[str, int], dict[str, np.ndarray]],
) -> dict[str, Any]:
    seed = bootstrap_seed(pair_identity, candidate_id)
    rng = np.random.Generator(np.random.PCG64(seed))
    attack_draws = rng.integers(0, 3, size=(BOOTSTRAP_RESAMPLES, 3), dtype=np.int8)
    benign_draws = rng.integers(0, 3, size=(BOOTSTRAP_RESAMPLES, 3), dtype=np.int8)
    full_values = {metric: np.empty(BOOTSTRAP_RESAMPLES, dtype=np.float64) for metric in METRICS}
    candidate_values = {
        metric: np.empty(BOOTSTRAP_RESAMPLES, dtype=np.float64) for metric in METRICS
    }

    def cached(model_id: str, attack_index: int, benign_counts: tuple[int, int, int]) -> dict[str, float]:
        key = (model_id, attack_index, benign_counts)
        if key not in metric_cache:
            basis_key = (model_id, attack_index)
            if basis_key not in basis_cache:
                basis_cache[basis_key] = comparison_basis(
                    histograms[model_id][LEVELS[attack_index]],
                    [histograms[model_id][profile] for profile in PROFILES],
                )
            metric_cache[key] = metrics_from_basis(basis_cache[basis_key], benign_counts)
        return metric_cache[key]

    for index in range(BOOTSTRAP_RESAMPLES):
        attack_counts_array = np.bincount(attack_draws[index], minlength=3)
        benign_counts_array = np.bincount(benign_draws[index], minlength=3)
        benign_counts = tuple(int(item) for item in benign_counts_array)
        for metric in METRICS:
            full_values[metric][index] = math.fsum(
                int(attack_counts_array[level_index])
                * cached(full_model_id, level_index, benign_counts)[metric]
                for level_index in range(3)
            ) / 3.0
            candidate_values[metric][index] = math.fsum(
                int(attack_counts_array[level_index])
                * cached(candidate_model_id, level_index, benign_counts)[metric]
                for level_index in range(3)
            ) / 3.0
    intervals: dict[str, Any] = {}
    for metric in METRICS:
        full_ci = np.quantile(full_values[metric], [0.025, 0.975], method="linear")
        candidate_ci = np.quantile(candidate_values[metric], [0.025, 0.975], method="linear")
        loss = full_values[metric] - candidate_values[metric]
        loss_ci = np.quantile(loss, [0.025, 0.975], method="linear")
        intervals[metric] = {
            "full_reference_percentile_interval": [float(full_ci[0]), float(full_ci[1])],
            "candidate_percentile_interval": [float(candidate_ci[0]), float(candidate_ci[1])],
            "loss_percentile_interval": [float(loss_ci[0]), float(loss_ci[1])],
        }
    return {
        "method": "paired_stratified_percentile_bootstrap_physical_cases",
        "resamples": BOOTSTRAP_RESAMPLES,
        "seed_uint64": seed,
        "percentiles": [0.025, 0.975],
        "quantile_method": "linear",
        "selection_use": False,
        "intervals": intervals,
    }


def candidate_choice_key(candidate_result: dict[str, Any]) -> tuple[Any, ...]:
    stability = candidate_result["stability_tie_break"]
    kuncheva = stability["mean_pairwise_kuncheva"]
    return (
        candidate_result["requested_k_tier"],
        -stability["mean_pairwise_jaccard"],
        0 if stability["kuncheva_defined"] else 1,
        -kuncheva if kuncheva is not None else 0.0,
        -stability["mean_selected_cell_fraction"],
        candidate_result["candidate_id"],
    )


def clean_work_directory(path: Path) -> None:
    if not path.exists():
        return
    for child in path.iterdir():
        if child.is_file() or child.is_symlink():
            child.unlink(missing_ok=True)
        elif child.is_dir():
            shutil.rmtree(child)


def evaluate_pair(
    context: dict[str, Any], mechanism_sha: str, verified: set[tuple[str, str]]
) -> tuple[dict[str, Any], list[Path]]:
    pair = context["pair"]
    pair_identity = pair["pair_identity"]
    bundle = load_pipeline_bundle(context, verified)
    transformer = bundle["transformer"]
    full_features = transformer["output_feature_order"]
    feature_entries = transformer["output_features"]
    feature_index = {name: index for index, name in enumerate(full_features)}
    if [item["name"] for item in feature_entries] != full_features:
        raise ValueError(f"ordem transformada divergente: {pair_identity}")
    sources = sorted({item["source"] for item in feature_entries})
    input_paths = list(bundle["input_paths"])
    case_metadata: list[dict[str, Any]] = []
    schema_errors: list[dict[str, Any]] = []
    for case in context["cases"]:
        artifact = case["artifact"]
        path = resolve(artifact["output"]["path"])
        verify_hashed_file(
            path, artifact["output"]["sha256"], int(artifact["output"]["bytes"]), verified
        )
        input_paths.append(path)
        parquet = pq.ParquetFile(path)
        schema_names = parquet.schema_arrow.names
        missing = sorted(set(sources) - set(schema_names))
        if missing:
            schema_errors.append({"case_identity": case["identity"], "missing_raw_sources": missing})
        case_metadata.append(
            {
                "identity": case["identity"],
                "kind": case["kind"],
                "stratum": case["stratum"],
                "expected_label": case["expected_label"],
                "path": artifact["output"]["path"],
                "sha256": artifact["output"]["sha256"],
                "bytes": artifact["output"]["bytes"],
                "rows": artifact["output"]["rows"],
                "included_rows_declared": sum(
                    int(artifact["output"]["label_counts"].get(label, 0))
                    for label in ("attack", "benign")
                ),
                "schema_sha256": canonical_sha(schema_names),
                "row_groups": parquet.num_row_groups,
            }
        )
    if schema_errors:
        candidates = [
            {
                "candidate_id": item["candidate_id"],
                "status": "non_evaluable_schema_mismatch",
                "accepted": False,
                "rejection_reasons": ["pair_schema_mismatch"],
            }
            for item in pair["unique_candidates"]
        ]
        semantic = {
            "schema_version": 1,
            "pair_identity": pair_identity,
            "attack_id": pair["attack_id"],
            "family_id": pair["family_id"],
            "extractor": pair["extractor"],
            "matched_benign_service": pair["matched_benign_service"],
            "status": "non_evaluable_schema_mismatch",
            "schema_errors": schema_errors,
            "cases": case_metadata,
            "feature_presence": [],
            "prediction_summaries": {},
            "full_reference": None,
            "candidates": candidates,
            "aliases": [],
            "final_choice": None,
            "prediction_execution": dict(PREDICTION_EXECUTION),
            "run04_model_fit": False,
            "validation_rows_used_for_fit": 0,
            "validation_values_accessed": True,
            "run05_accessed": False,
        }
        return semantic, sorted(set(input_paths))

    models: dict[str, Any] = {}
    physical_features: dict[str, list[str]] = {}
    for model_id, record in bundle["physical_records"].items():
        model = prepare_model_for_inference(
            joblib.load(resolve(record["model_path"])), record, pair_identity, model_id
        )
        features = record["feature_order"]
        if (
            int(model.n_features_in_) != len(features)
            or np.asarray(model.classes_).tolist() != [0, 1]
            or any(name not in feature_index for name in features)
        ):
            raise ValueError(f"modelo incompatível: {pair_identity}/{model_id}")
        models[model_id] = model
        physical_features[model_id] = features

    attack_id, extractor = pair_identity.split("/")
    work_directory = WORK_ROOT / attack_id / extractor
    work_directory.mkdir(parents=True, exist_ok=True)
    clean_work_directory(work_directory)
    probability_maps: dict[str, dict[str, np.memmap]] = defaultdict(dict)
    histograms: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    prediction_summaries: dict[str, dict[str, Any]] = defaultdict(dict)
    presence = {
        item["name"]: {
            "entry": item,
            "has_value": False,
            "first": None,
            "different": False,
            "cases": set(),
        }
        for item in feature_entries
    }
    try:
        for case_index, (case, metadata) in enumerate(zip(context["cases"], case_metadata)):
            guard()
            artifact = case["artifact"]
            path = resolve(artifact["output"]["path"])
            included_expected = int(metadata["included_rows_declared"])
            if included_expected <= 0:
                raise ValueError(f"caso sem linhas incluídas: {case['identity']}")
            digests = {
                model_id: prediction_digest(model_id, case["identity"]) for model_id in models
            }
            matrix_digest = transformed_digest(pair_identity, case["identity"], full_features)
            for model_id in models:
                probability_maps[model_id][case["stratum"]] = np.lib.format.open_memmap(
                    work_directory / f"case-{case_index:02d}-{model_id}.npy",
                    mode="w+",
                    dtype=np.dtype("<f8"),
                    shape=(included_expected,),
                )
            parquet = pq.ParquetFile(path)
            read_columns = ["analysis_included", "row_label", *sources]
            schema_indices = {name: index for index, name in enumerate(read_columns)}
            cursor = 0
            rows_seen = 0
            label_counts: Counter[str] = Counter()
            included_label_counts: Counter[str] = Counter()
            positive_counts: Counter[str] = Counter()
            probability_min = {model_id: math.inf for model_id in models}
            probability_max = {model_id: -math.inf for model_id in models}
            for batch in parquet.iter_batches(batch_size=BATCH_ROWS, columns=read_columns):
                rows_seen += batch.num_rows
                included_all = np.asarray(
                    batch.column(schema_indices["analysis_included"]).to_numpy(zero_copy_only=False),
                    dtype=bool,
                )
                labels = np.asarray(
                    batch.column(schema_indices["row_label"]).to_pylist(), dtype=object
                )
                label_counts.update(str(item) for item in labels)
                included_labels = labels[included_all]
                included_label_counts.update(str(item) for item in included_labels)
                if len(included_labels) and set(included_labels) != {case["expected_label"]}:
                    raise ValueError(f"rótulo incluído divergente: {case['identity']}")
                if not included_all.any():
                    continue
                source_indices = {source: schema_indices[source] for source in sources}
                matrix = transform_block(batch, included_all, transformer, source_indices)
                block_rows = matrix.shape[0]
                matrix_digest.update(np.ascontiguousarray(matrix).tobytes(order="C"))
                for column, name in enumerate(full_features):
                    values = matrix[:, column]
                    tracker = presence[name]
                    tracker["cases"].add(case["identity"])
                    if not tracker["has_value"]:
                        tracker["first"] = float(values[0])
                        tracker["has_value"] = True
                    if not tracker["different"] and np.any(values != tracker["first"]):
                        tracker["different"] = True
                with threadpool_limits(limits=1, user_api="blas"):
                    for model_id, model in models.items():
                        indices = [feature_index[name] for name in physical_features[model_id]]
                        model_matrix = matrix if indices == list(range(len(full_features))) else matrix[:, indices]
                        probabilities = np.asarray(
                            model.predict_proba(model_matrix)[:, 1], dtype=np.dtype("<f8")
                        )
                        if not np.isfinite(probabilities).all() or np.any(probabilities < 0) or np.any(probabilities > 1):
                            raise ValueError(f"probabilidade inválida: {pair_identity}/{model_id}")
                        probability_maps[model_id][case["stratum"]][cursor : cursor + block_rows] = probabilities
                        digests[model_id].update(np.ascontiguousarray(probabilities).tobytes(order="C"))
                        positive_counts[model_id] += int(np.sum(probabilities >= DECISION_THRESHOLD))
                        probability_min[model_id] = min(probability_min[model_id], float(probabilities.min()))
                        probability_max[model_id] = max(probability_max[model_id], float(probabilities.max()))
                cursor += block_rows
                if rows_seen % 1_000_000 < batch.num_rows:
                    guard()
            if rows_seen != int(metadata["rows"]) or cursor != included_expected:
                raise ValueError(f"contagem de linhas divergente: {case['identity']}")
            if included_label_counts != Counter({case["expected_label"]: included_expected}):
                raise ValueError(f"contagem incluída divergente: {case['identity']}")
            metadata.update(
                {
                    "rows_observed": rows_seen,
                    "included_rows_observed": cursor,
                    "excluded_rows_observed": rows_seen - cursor,
                    "label_counts_observed": dict(sorted(label_counts.items())),
                    "included_label_counts_observed": dict(sorted(included_label_counts.items())),
                    "transformed_matrix_sha256": matrix_digest.hexdigest(),
                }
            )
            for model_id in models:
                mapped = probability_maps[model_id][case["stratum"]]
                mapped.flush()
                value = histogram(mapped)
                histograms[model_id][case["stratum"]] = value
                prediction_summaries[model_id][case["stratum"]] = {
                    "case_identity": case["identity"],
                    "rows": cursor,
                    "probability_sha256": digests[model_id].hexdigest(),
                    "probability_min": probability_min[model_id],
                    "probability_max": probability_max[model_id],
                    "distinct_probabilities": int(len(value["scores"])),
                    "predicted_negative": cursor - positive_counts[model_id],
                    "predicted_positive": positive_counts[model_id],
                }

        feature_presence: list[dict[str, Any]] = []
        for name in full_features:
            tracker = presence[name]
            present_all = len(tracker["cases"]) == 6
            run04_present = bool(present_all and tracker["has_value"] and tracker["different"])
            feature_presence.append(
                {
                    "feature": name,
                    "kind": tracker["entry"]["kind"],
                    "source": tracker["entry"]["source"],
                    "raw_source_present_in_all_six_cases": True,
                    "emitted_in_all_six_cases": present_all,
                    "at_least_two_distinct_transformed_values": bool(tracker["different"]),
                    "run04_present": run04_present,
                }
            )
        presence_index = {item["feature"]: item for item in feature_presence}
        point_cache: dict[str, dict[str, Any]] = {}
        metric_cache: dict[tuple[str, int, tuple[int, int, int]], dict[str, float]] = {}
        basis_cache: dict[tuple[str, int], dict[str, np.ndarray]] = {}

        def point_metrics(model_id: str) -> dict[str, Any]:
            if model_id not in point_cache:
                levels = {
                    level: metrics_from_histograms(
                        histograms[model_id][level],
                        [histograms[model_id][profile] for profile in PROFILES],
                        (1, 1, 1),
                    )
                    for level in LEVELS
                }
                point_cache[model_id] = {
                    "level_metrics": levels,
                    "aggregate_metrics": aggregate_metrics(levels),
                    "all_levels_and_metrics_valid": True,
                }
            return point_cache[model_id]

        full_metrics = point_metrics("full_reference")
        candidate_results: list[dict[str, Any]] = []
        for candidate in pair["unique_candidates"]:
            candidate_id = candidate["candidate_id"]
            physical_id = bundle["logical_to_physical"][candidate_id]
            feature_details = {
                item["feature"]: item for item in candidate["representative_development_feature_details"]
            }
            presence_records: list[dict[str, Any]] = []
            for feature in candidate["model_feature_order"]:
                detail = feature_details[feature]
                run04_present = presence_index[feature]["run04_present"]
                development_runs = sorted(set(detail["runs"]))
                if len(development_runs) != int(detail["distinct_runs"]):
                    raise ValueError(f"presença de desenvolvimento divergente: {pair_identity}/{feature}")
                total_runs = len(development_runs) + (1 if run04_present else 0)
                presence_records.append(
                    {
                        "feature": feature,
                        "development_runs": development_runs,
                        "development_run_count": len(development_runs),
                        "run04_present": run04_present,
                        "total_runs_run01_to_run04": total_runs,
                        "minimum_three_runs_passed": total_runs >= 3,
                    }
                )
            presence_passed = all(
                item["run04_present"] and item["minimum_three_runs_passed"]
                for item in presence_records
            )
            rejection_reasons: list[str] = []
            if not physical_id:
                result = {
                    "candidate_id": candidate_id,
                    "feature_set_sha256": candidate["feature_set_sha256"],
                    "model_status": bundle["records"][candidate_id]["status"],
                    "status": "non_evaluable_model",
                    "accepted": False,
                    "rejection_reasons": ["model_not_evaluable_after_development_fit"],
                    "presence": presence_records,
                }
                candidate_results.append(result)
                continue
            metrics = point_metrics(physical_id)
            losses = {
                metric: float(full_metrics["aggregate_metrics"][metric] - metrics["aggregate_metrics"][metric])
                for metric in METRICS
            }
            if not presence_passed:
                rejection_reasons.append("presence_gate_failed")
            if losses["balanced_accuracy"] > 0.02:
                rejection_reasons.append("balanced_accuracy_loss_above_0.02")
            if losses["macro_f1"] > 0.02:
                rejection_reasons.append("macro_f1_loss_above_0.02")
            accepted = not rejection_reasons
            bootstrap = bootstrap_intervals(
                pair_identity,
                candidate_id,
                "full_reference",
                physical_id,
                histograms,
                metric_cache,
                basis_cache,
            )
            candidate_results.append(
                {
                    "candidate_id": candidate_id,
                    "feature_set_sha256": candidate["feature_set_sha256"],
                    "feature_order": candidate["model_feature_order"],
                    "actual_feature_count": candidate["actual_feature_count"],
                    "requested_k_tier": candidate["requested_k_tier"],
                    "origin_aliases": candidate["origin_aliases"],
                    "representative_origin": candidate["representative_origin"],
                    "stability_tie_break": candidate["stability_tie_break"],
                    "model_status": bundle["records"][candidate_id]["status"],
                    "physical_model_id": physical_id,
                    "presence": presence_records,
                    "presence_gate_passed": presence_passed,
                    "metrics": metrics,
                    "losses_against_full_reference": losses,
                    "bootstrap": bootstrap,
                    "status": "accepted" if accepted else "rejected",
                    "accepted": accepted,
                    "rejection_reasons": rejection_reasons,
                }
            )
            if physical_id != "full_reference":
                for key in [key for key in basis_cache if key[0] == physical_id]:
                    del basis_cache[key]
                for key in [key for key in metric_cache if key[0] == physical_id]:
                    del metric_cache[key]
        candidate_by_feature_hash = {
            item["feature_set_sha256"]: item for item in candidate_results
        }
        aliases: list[dict[str, Any]] = []
        for alias in pair["candidate_aliases"]:
            candidate_result = candidate_by_feature_hash[alias["feature_set_sha256"]]
            aliases.append(
                {
                    "alias_id": alias["alias_id"],
                    "method": alias["method"],
                    "requested_k": alias["requested_k"],
                    "effective_k": alias["effective_k"],
                    "underfilled": alias["underfilled"],
                    "candidate_id": candidate_result["candidate_id"],
                    "candidate_status": candidate_result["status"],
                    "accepted": candidate_result["accepted"],
                }
            )
        accepted_candidates = sorted(
            (item for item in candidate_results if item.get("accepted") is True),
            key=candidate_choice_key,
        )
        if accepted_candidates:
            selected = accepted_candidates[0]
            selected_id = selected["candidate_id"]
            physical_id = selected["physical_model_id"]
            physical_record = bundle["physical_records"][physical_id]
            selected_record_path = next(
                path
                for path in bundle["checkpoint"]["candidate_record_paths"]
                if Path(path).stem == selected_id
            )
            final_choice = {
                "choice_type": "reduced_candidate",
                "candidate_id": selected_id,
                "physical_model_id": physical_id,
                "feature_order": selected["feature_order"],
                "feature_set_sha256": selected["feature_set_sha256"],
                "selected_by_validation_performance_tie_break": False,
                "model_record_path": selected_record_path,
                "model_record_sha256": bundle["checkpoint"]["candidate_record_sha256"][
                    selected_record_path
                ],
                "model_path": physical_record["model_path"],
                "model_sha256": physical_record["model_sha256"],
                "model_semantic_sha256": physical_record["model_semantic_sha256"],
                "aggregate_metrics": selected["metrics"]["aggregate_metrics"],
            }
        else:
            full_record = bundle["records"]["full_reference"]
            final_choice = {
                "choice_type": "full_reference_fallback",
                "candidate_id": None,
                "physical_model_id": "full_reference",
                "feature_order": full_record["feature_order"],
                "feature_set_sha256": full_record["feature_set_sha256"],
                "selected_by_validation_performance_tie_break": False,
                "model_record_path": bundle["checkpoint"]["full_reference_record_path"],
                "model_record_sha256": bundle["checkpoint"]["full_reference_record_sha256"],
                "model_path": full_record["model_path"],
                "model_sha256": full_record["model_sha256"],
                "model_semantic_sha256": full_record["model_semantic_sha256"],
                "aggregate_metrics": full_metrics["aggregate_metrics"],
            }
        semantic = {
            "schema_version": 1,
            "pair_identity": pair_identity,
            "attack_id": pair["attack_id"],
            "family_id": pair["family_id"],
            "extractor": pair["extractor"],
            "matched_benign_service": pair["matched_benign_service"],
            "status": "completed",
            "cases": case_metadata,
            "feature_presence": feature_presence,
            "prediction_summaries": {
                model_id: dict(sorted(values.items()))
                for model_id, values in sorted(prediction_summaries.items())
            },
            "full_reference": {
                "model_id": "full_reference",
                "feature_order": bundle["records"]["full_reference"]["feature_order"],
                "feature_set_sha256": bundle["records"]["full_reference"]["feature_set_sha256"],
                "metrics": full_metrics,
            },
            "candidates": candidate_results,
            "aliases": aliases,
            "final_choice": final_choice,
            "accepted_candidates": len(accepted_candidates),
            "prediction_execution": dict(PREDICTION_EXECUTION),
            "run04_model_fit": False,
            "validation_rows_used_for_fit": 0,
            "validation_values_accessed": True,
            "run05_accessed": False,
        }
        return semantic, sorted(set(input_paths))
    finally:
        probability_maps.clear()
        histograms.clear()
        clean_work_directory(work_directory)


def run_pair(
    context: dict[str, Any], mechanism_sha: str, verified: set[tuple[str, str]]
) -> dict[str, Any]:
    path = pair_checkpoint_path(context["pair"]["pair_identity"])
    existing = valid_pair_checkpoint(path, context, mechanism_sha)
    if existing is not None:
        return existing
    semantic, input_paths = evaluate_pair(context, mechanism_sha, verified)
    checkpoint = {
        "schema_version": 1,
        "status": "completed",
        "pair_identity": context["pair"]["pair_identity"],
        "mechanism_sha256": mechanism_sha,
        "plan_sha256": HASHES["plan"],
        "validation_manifest_sha256": HASHES["validation_manifest"],
        "validation_audit_sha256": HASHES["validation_audit"],
        "fit_manifest_sha256": HASHES["fit_manifest"],
        "fit_audit_sha256": HASHES["fit_audit"],
        "correction_round": CORRECTION_ROUND,
        "correction": dict(CORRECTION),
        "prediction_execution": dict(PREDICTION_EXECUTION),
        "semantic_result": semantic,
        "semantic_result_sha256": canonical_sha(semantic),
        "file_fingerprints": [output_fingerprint(item) for item in input_paths],
        "completed_at_utc": now(),
        "run04_model_fit": False,
        "validation_rows_used_for_fit": 0,
        "validation_values_accessed": True,
        "run05_accessed": False,
    }
    atomic_json(path, checkpoint)
    return checkpoint


def completed_checkpoints(
    contexts: list[dict[str, Any]], mechanism_sha: str
) -> list[dict[str, Any]]:
    values = []
    for context in contexts:
        value = valid_pair_checkpoint(
            pair_checkpoint_path(context["pair"]["pair_identity"]), context, mechanism_sha
        )
        if value is not None:
            values.append(value)
    return values


def write_summary(
    status: str,
    phase: str,
    contexts: list[dict[str, Any]],
    mechanism_sha: str,
    current_pair: Optional[str] = None,
    error: Optional[str] = None,
    manifest_sha: Optional[str] = None,
) -> None:
    checkpoints = completed_checkpoints(contexts, mechanism_sha)
    pair_statuses = Counter(
        item["semantic_result"]["status"] for item in checkpoints
    )
    atomic_json(
        SUMMARY,
        {
            "schema_version": 1,
            "status": status,
            "phase": phase,
            "planned_pairs": 59,
            "completed_pairs": len(checkpoints),
            "pair_status_counts": dict(sorted(pair_statuses.items())),
            "current_pair": current_pair,
            "updated_at_utc": now(),
            "error": error,
            "manifest_sha256": manifest_sha,
            "correction_round": CORRECTION_ROUND,
            "correction": dict(CORRECTION),
            "prediction_execution": dict(PREDICTION_EXECUTION),
            "run04_model_fit": False,
            "validation_values_accessed": status != "not_started",
            "run05_accessed": False,
        },
    )


def group_synthesis(pair_records: list[dict[str, Any]], fields: tuple[str, ...]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    for item in pair_records:
        semantic = item["semantic"]
        groups[tuple(str(semantic[field]) for field in fields)].append(semantic)
    result: list[dict[str, Any]] = []
    for key, values in sorted(groups.items()):
        evaluable = [item for item in values if item["status"] == "completed"]
        choice_counts = Counter(
            item["final_choice"]["choice_type"] for item in evaluable if item["final_choice"]
        )
        metric_means = {
            metric: float(
                math.fsum(item["final_choice"]["aggregate_metrics"][metric] for item in evaluable)
                / len(evaluable)
            )
            for metric in METRICS
        } if evaluable else None
        record = {field: value for field, value in zip(fields, key)}
        record.update(
            {
                "pairs": len(values),
                "evaluable_pairs": len(evaluable),
                "choice_counts": dict(sorted(choice_counts.items())),
                "macro_mean_final_metrics": metric_means,
            }
        )
        result.append(record)
    return result


def build_manifest(
    contexts: list[dict[str, Any]], mechanism_sha: str
) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    candidate_statuses: Counter[str] = Counter()
    choice_counts: Counter[str] = Counter()
    accepted = 0
    aliases = 0
    validation_rows = 0
    for context in contexts:
        path = pair_checkpoint_path(context["pair"]["pair_identity"])
        checkpoint = valid_pair_checkpoint(path, context, mechanism_sha)
        if checkpoint is None:
            raise ValueError(f"checkpoint de aplicação ausente: {context['pair']['pair_identity']}")
        semantic = checkpoint["semantic_result"]
        candidate_statuses.update(item["status"] for item in semantic["candidates"])
        accepted += sum(item.get("accepted") is True for item in semantic["candidates"])
        aliases += len(semantic["aliases"])
        validation_rows += sum(
            int(item.get("included_rows_observed", item["included_rows_declared"]))
            for item in semantic["cases"]
        )
        if semantic["final_choice"]:
            choice_counts[semantic["final_choice"]["choice_type"]] += 1
        records.append(
            {
                "pair_identity": semantic["pair_identity"],
                "checkpoint_path": portable(path),
                "checkpoint_sha256": sha(path),
                "semantic_result_sha256": checkpoint["semantic_result_sha256"],
                "status": semantic["status"],
                "accepted_candidates": semantic.get("accepted_candidates", 0),
                "final_choice": semantic["final_choice"],
                "semantic": semantic,
            }
        )
    public_records = [
        {key: value for key, value in item.items() if key != "semantic"} for item in records
    ]
    return {
        "schema_version": 1,
        "manifest_id": "qp4_a2_run04_confirmation_catalog_v2",
        "status": "frozen",
        "generated_at_utc": now(),
        "mechanism": {"path": portable(SCRIPT), "sha256": mechanism_sha},
        "normative_hashes": HASHES,
        "environment_packages": VERSIONS,
        "correction_round": CORRECTION_ROUND,
        "correction": dict(CORRECTION),
        "prediction_execution": dict(PREDICTION_EXECUTION),
        "pairs": public_records,
        "summary": {
            "pairs": len(records),
            "pair_status_counts": dict(sorted(Counter(item["status"] for item in public_records).items())),
            "candidate_records": sum(len(item["semantic"]["candidates"]) for item in records),
            "candidate_status_counts": dict(sorted(candidate_statuses.items())),
            "accepted_unique_candidates": accepted,
            "propagated_aliases": aliases,
            "final_choice_counts": dict(sorted(choice_counts.items())),
            "logical_validation_rows_across_pairs": validation_rows,
        },
        "descriptive_synthesis": {
            "cross_extractor_pooling": False,
            "cross_pair_model_fitting": False,
            "mitre_synthesis": "exploratory_only",
            "by_family": group_synthesis(records, ("family_id",)),
            "by_matched_service": group_synthesis(records, ("matched_benign_service",)),
            "by_extractor": group_synthesis(records, ("extractor",)),
            "by_family_service_extractor": group_synthesis(
                records, ("family_id", "matched_benign_service", "extractor")
            ),
        },
        "final_pipelines_fitted_on_development_only": True,
        "run04_model_fit": False,
        "validation_rows_used_for_fit": 0,
        "validation_values_accessed": True,
        "run05_accessed": False,
    }


def dry_run(contexts: list[dict[str, Any]]) -> int:
    verified: set[tuple[str, str]] = set()
    physical_models = 0
    for context in contexts:
        bundle = load_pipeline_bundle(context, verified)
        physical_models += len(bundle["physical_records"])
        sources = {item["source"] for item in bundle["transformer"]["output_features"]}
        for case in context["cases"]:
            output = case["artifact"]["output"]
            path = resolve(output["path"])
            if (
                not path.is_file()
                or path.stat().st_size != int(output["bytes"])
                or not sources.issubset(set(output["schema"]))
                or sum(int(output["label_counts"].get(label, 0)) for label in ("attack", "benign"))
                <= 0
            ):
                raise ValueError(f"preflight do caso divergente: {case['identity']}")
    unique_artifacts = {
        case["identity"]: case["artifact"] for context in contexts for case in context["cases"]
    }
    unique_rows = sum(
        sum(int(item["output"]["label_counts"].get(label, 0)) for label in ("attack", "benign"))
        for item in unique_artifacts.values()
    )
    logical_rows = sum(
        sum(
            int(case["artifact"]["output"]["label_counts"].get(label, 0))
            for label in ("attack", "benign")
        )
        for context in contexts
        for case in context["cases"]
    )
    if physical_models != 189:
        raise ValueError(f"modelos físicos divergentes: {physical_models}")
    print(
        "[validation-dry-run] state=ready "
        f"pairs={len(contexts)} physical_artifacts={len(unique_artifacts)} "
        f"logical_case_references={sum(len(item['cases']) for item in contexts)} "
        f"unique_candidates={sum(len(item['pair']['unique_candidates']) for item in contexts)} "
        f"aliases={sum(len(item['pair']['candidate_aliases']) for item in contexts)}"
    )
    print(
        f"[validation-dry-run] physical_models={physical_models} unique_included_rows={unique_rows} "
        f"logical_included_rows={logical_rows} pipeline_files_verified={len(verified)} "
        f"chunk_rows={BATCH_ROWS} bootstrap_resamples={BOOTSTRAP_RESAMPLES} "
        f"correction_round={CORRECTION_ROUND} inference_n_jobs={INFERENCE_N_JOBS}"
    )
    print("[validation-dry-run] validation_values_accessed=false run05_accessed=false")
    return 0


def smoke_test() -> int:
    class InferenceProbe:
        n_jobs = FITTED_MODEL_N_JOBS

    probe = prepare_model_for_inference(
        InferenceProbe(),
        {"model_parameters": {"n_jobs": FITTED_MODEL_N_JOBS}},
        "smoke/pair",
        "smoke-model",
    )
    if probe.n_jobs != INFERENCE_N_JOBS:
        raise ValueError("serialização da inferência não aplicada")
    attack = {"scores": np.asarray([0.2, 0.6, 0.9]), "counts": np.asarray([1.0, 2.0, 3.0]), "rows": 6}
    benign = [
        {"scores": np.asarray([0.1, 0.7]), "counts": np.asarray([3.0, 1.0]), "rows": 4},
        {"scores": np.asarray([0.3, 0.8]), "counts": np.asarray([2.0, 1.0]), "rows": 3},
        {"scores": np.asarray([0.4]), "counts": np.asarray([2.0]), "rows": 2},
    ]
    observed = metrics_from_histograms(attack, benign, (1, 1, 1))
    compacted = metrics_from_basis(comparison_basis(attack, benign), (1, 1, 1))
    y = np.asarray([1] * 6 + [0] * 4 + [0] * 3 + [0] * 2, dtype=np.int8)
    scores = np.asarray([0.2, 0.6, 0.6, 0.9, 0.9, 0.9, 0.1, 0.1, 0.1, 0.7, 0.3, 0.3, 0.8, 0.4, 0.4])
    weights = np.asarray([1 / 6] * 6 + [1 / 4] * 4 + [1 / 3] * 3 + [1 / 2] * 2)
    pred = (scores >= 0.5).astype(np.int8)
    expected = {
        "balanced_accuracy": float(balanced_accuracy_score(y, pred, sample_weight=weights)),
        "macro_f1": float(f1_score(y, pred, labels=[0, 1], average="macro", zero_division=0, sample_weight=weights)),
        "mcc": float(matthews_corrcoef(y, pred, sample_weight=weights)),
        "pr_auc": float(average_precision_score(y, scores, sample_weight=weights)),
    }
    if any(not np.isclose(observed[key], expected[key], rtol=0.0, atol=1e-15) for key in METRICS):
        raise ValueError(f"métricas compactadas divergentes: {observed}/{expected}")
    if any(not np.isclose(compacted[key], expected[key], rtol=0.0, atol=1e-15) for key in METRICS):
        raise ValueError(f"bootstrap compactado divergente: {compacted}/{expected}")
    if bootstrap_seed("pair/x", "candidate-y") != bootstrap_seed("pair/x", "candidate-y"):
        raise ValueError("semente bootstrap não determinística")
    print(
        f"[validation-smoke-test] state=approved metrics_sha256={canonical_sha(observed)} "
        f"correction_round={CORRECTION_ROUND} inference_n_jobs={probe.n_jobs}"
    )
    print("[validation-smoke-test] validation_values_accessed=false run05_accessed=false")
    return 0


def execute(contexts: list[dict[str, Any]], mechanism_sha: str) -> int:
    APPLICATION_ROOT.mkdir(parents=True, exist_ok=True)
    verified: set[tuple[str, str]] = set()
    with LOCK.open("a+") as lock_stream:
        try:
            fcntl.flock(lock_stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("[validation] outra execução mantém o lock", file=sys.stderr)
            return 2
        current_pair: Optional[str] = None
        try:
            write_summary("running", "validation_application", contexts, mechanism_sha)
            for index, context in enumerate(contexts, start=1):
                current_pair = context["pair"]["pair_identity"]
                write_summary(
                    "running", "validation_application", contexts, mechanism_sha, current_pair=current_pair
                )
                guard()
                checkpoint = run_pair(context, mechanism_sha, verified)
                semantic = checkpoint["semantic_result"]
                choice = semantic["final_choice"]
                choice_name = choice["choice_type"] if choice else "none"
                print(
                    f"[{index}/59] COMPLETED {current_pair} status={semantic['status']} "
                    f"accepted={semantic.get('accepted_candidates',0)} choice={choice_name}",
                    flush=True,
                )
            manifest = build_manifest(contexts, mechanism_sha)
            atomic_json(FINAL_MANIFEST, manifest)
            manifest_sha = sha(FINAL_MANIFEST)
            write_summary(
                "completed", "finished", contexts, mechanism_sha, manifest_sha=manifest_sha
            )
            print(
                f"[validation] status=frozen pairs=59/59 candidates=174/174 aliases=531/531 "
                f"manifest_sha256={manifest_sha}",
                flush=True,
            )
            return 0
        except GuardrailPause as exc:
            write_summary(
                "paused_guardrail",
                "validation_application",
                contexts,
                mechanism_sha,
                current_pair=current_pair,
                error=str(exc),
            )
            print(f"[validation] guardrail_pause: {exc}", file=sys.stderr, flush=True)
            return 75
        except Exception as exc:
            write_summary(
                "failed",
                "validation_application",
                contexts,
                mechanism_sha,
                current_pair=current_pair,
                error=f"{type(exc).__name__}: {exc}",
            )
            print(f"[validation] ERROR {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try:
        plan, validation, fit_manifest, fit_audit = validate_normative()
        contexts = expected_contexts(plan, validation, fit_manifest, fit_audit)
        if args.dry_run:
            return dry_run(contexts)
        if args.smoke_test:
            return smoke_test()
        return execute(contexts, sha(SCRIPT))
    except Exception as exc:
        print(f"[validation] ERROR {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
