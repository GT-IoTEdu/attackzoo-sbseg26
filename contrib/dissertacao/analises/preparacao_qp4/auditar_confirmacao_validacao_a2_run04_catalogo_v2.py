#!/usr/bin/env python3
"""Audita independentemente a confirmação A2 aplicada à validação run04."""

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
APPLICATOR = HERE / "aplicar_pipelines_confirmacao_validacao_a2_run04_catalogo_v2.py"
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
APPLICATION_PAIR_ROOT = APPLICATION_ROOT / "pairs"
FINAL_MANIFEST = HERE / "manifesto_confirmacao_validacao_a2_run04_catalogo_v2.json"
AUDIT_ROOT = APPLICATION_ROOT / "audit"
AUDIT_CHECKPOINT_ROOT = AUDIT_ROOT / "checkpoints"
WORK_ROOT = AUDIT_ROOT / ".work"
SUMMARY = APPLICATION_ROOT / "audit_summary.json"
RESULT = HERE / "resultado_auditoria_confirmacao_validacao_a2_run04_catalogo_v2.json"
LOCK = APPLICATION_ROOT / ".audit.lock"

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


def output_fingerprint(path: Path) -> dict[str, Any]:
    stat = path.stat()
    return {"path": portable(path), "bytes": stat.st_size, "mtime_ns": stat.st_mtime_ns}


def fingerprint_current(value: dict[str, Any]) -> bool:
    try:
        stat = resolve(value["path"]).stat()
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


def base_inputs() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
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
        if sha(path) != HASHES[name]:
            raise ValueError(f"hash normativo divergente: {name}")
    plan = load(PLAN)
    validation = load(VALIDATION_MANIFEST)
    fit = load(FIT_MANIFEST)
    fit_audit = load(FIT_AUDIT)
    if load(PLAN_AUDIT).get("status") != "approved":
        raise ValueError("auditoria do plano não aprovada")
    environment = load(ENVIRONMENT)
    installed = {name: importlib.metadata.version(name) for name in VERSIONS}
    if environment.get("packages") != VERSIONS or installed != VERSIONS:
        raise ValueError("ambiente divergente")
    validation_audit = load(VALIDATION_AUDIT)
    if (
        validation.get("status") != "completed"
        or len(validation.get("artifacts", [])) != 234
        or validation_audit.get("status") != "approved"
        or validation_audit.get("approved_tasks") != 234
        or validation_audit.get("materialization_manifest_sha256") != HASHES["validation_manifest"]
        or validation_audit.get("split_protection", {}).get("run05_accessed") is not False
    ):
        raise ValueError("materialização run04 divergente")
    if (
        fit.get("status") != "completed"
        or len(fit.get("pairs", [])) != 59
        or fit_audit.get("status") != "approved"
        or fit_audit.get("approved_pairs") != 59
        or fit_audit.get("rejected_pairs") != 0
        or fit_audit.get("fit_manifest_sha256") != HASHES["fit_manifest"]
        or fit_audit.get("validation_values_accessed") is not False
        or fit_audit.get("run05_accessed") is not False
    ):
        raise ValueError("ajuste de desenvolvimento divergente")
    return plan, validation, fit, fit_audit


def build_contexts(
    plan: dict[str, Any],
    validation: dict[str, Any],
    fit: dict[str, Any],
    fit_audit: dict[str, Any],
    final_manifest: Optional[dict[str, Any]],
) -> list[dict[str, Any]]:
    artifacts = {item["identity"]: item for item in validation["artifacts"]}
    fit_pairs = {item["pair_identity"]: item for item in fit["pairs"]}
    fit_audits = {item["pair_identity"]: item for item in fit_audit["records"]}
    application_pairs = (
        {item["pair_identity"]: item for item in final_manifest["pairs"]}
        if final_manifest is not None
        else {}
    )
    contexts: list[dict[str, Any]] = []
    physical: set[str] = set()
    for pair in plan["candidate_registry"]:
        if pair["status"] != "completed":
            continue
        attack_id, extractor = pair["attack_id"], pair["extractor"]
        service = pair["matched_benign_service"]
        cases = []
        for level in LEVELS:
            identity = f"attack/{extractor}/{attack_id}/{level}/run04"
            cases.append({"identity": identity, "kind": "attack", "stratum": level, "expected_label": "attack", "artifact": artifacts.get(identity)})
        for profile in PROFILES:
            identity = f"benign/{extractor}/{service}/{profile}/run04"
            cases.append({"identity": identity, "kind": "benign", "stratum": profile, "expected_label": "benign", "artifact": artifacts.get(identity)})
        if any(item["artifact"] is None for item in cases):
            raise ValueError(f"casos ausentes: {pair['pair_identity']}")
        if any("run05" in item["identity"] or "run05" in item["artifact"]["output"]["path"] for item in cases):
            raise ValueError("run05 alcançável")
        physical.update(item["identity"] for item in cases)
        if pair["pair_identity"] not in fit_pairs or pair["pair_identity"] not in fit_audits:
            raise ValueError(f"ajuste ausente: {pair['pair_identity']}")
        if final_manifest is not None and pair["pair_identity"] not in application_pairs:
            raise ValueError(f"resultado de aplicação ausente: {pair['pair_identity']}")
        contexts.append({"pair": pair, "cases": cases, "fit": fit_pairs[pair["pair_identity"]], "fit_audit": fit_audits[pair["pair_identity"]], "application": application_pairs.get(pair["pair_identity"])})
    contexts.sort(key=lambda item: item["pair"]["pair_identity"])
    if len(contexts) != 59 or len(physical) != 234:
        raise ValueError("denominadores divergentes")
    return contexts


def load_final_manifest() -> Optional[dict[str, Any]]:
    if not FINAL_MANIFEST.is_file():
        return None
    observed_sha = sha(FINAL_MANIFEST)
    value = load(FINAL_MANIFEST)
    if (
        observed_sha == CORRECTION["invalidated_first_pass_manifest_sha256"]
        and value.get("correction_round") == 0
        and value.get("mechanism", {}).get("sha256")
        == CORRECTION["invalidated_first_pass_applicator_sha256"]
    ):
        return None
    applicator_sha = sha(APPLICATOR)
    if (
        value.get("status") != "frozen"
        or len(value.get("pairs", [])) != 59
        or value.get("mechanism", {}).get("path") != portable(APPLICATOR)
        or value.get("mechanism", {}).get("sha256") != applicator_sha
        or value.get("normative_hashes") != HASHES
        or value.get("correction_round") != CORRECTION_ROUND
        or value.get("correction") != CORRECTION
        or value.get("prediction_execution") != PREDICTION_EXECUTION
        or value.get("run04_model_fit") is not False
        or value.get("validation_rows_used_for_fit") != 0
        or value.get("validation_values_accessed") is not True
        or value.get("run05_accessed") is not False
    ):
        raise ValueError("manifesto final divergente")
    return value


def independent_group_synthesis(
    semantics: list[dict[str, Any]], fields: tuple[str, ...]
) -> list[dict[str, Any]]:
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    for semantic in semantics:
        groups[tuple(str(semantic[field]) for field in fields)].append(semantic)
    result = []
    for key, values in sorted(groups.items()):
        evaluable = [item for item in values if item["status"] == "completed"]
        choices = Counter(
            item["final_choice"]["choice_type"]
            for item in evaluable
            if item["final_choice"] is not None
        )
        means = (
            {
                metric: float(
                    math.fsum(
                        item["final_choice"]["aggregate_metrics"][metric]
                        for item in evaluable
                    )
                    / len(evaluable)
                )
                for metric in METRICS
            }
            if evaluable
            else None
        )
        record = {field: value for field, value in zip(fields, key)}
        record.update(
            {
                "pairs": len(values),
                "evaluable_pairs": len(evaluable),
                "choice_counts": dict(sorted(choices.items())),
                "macro_mean_final_metrics": means,
            }
        )
        result.append(record)
    return result


def validate_final_aggregation(
    final_manifest: dict[str, Any], contexts: list[dict[str, Any]]
) -> None:
    semantics = []
    candidate_statuses: Counter[str] = Counter()
    choice_counts: Counter[str] = Counter()
    accepted = 0
    aliases = 0
    logical_rows = 0
    for context in contexts:
        entry = context["application"]
        path = resolve(entry["checkpoint_path"])
        if not path.is_file() or sha(path) != entry["checkpoint_sha256"]:
            raise ValueError(f"checkpoint final divergente: {entry['pair_identity']}")
        checkpoint = load(path)
        semantic = checkpoint.get("semantic_result")
        if (
            not isinstance(semantic, dict)
            or canonical_sha(semantic) != entry["semantic_result_sha256"]
            or entry.get("status") != semantic.get("status")
            or entry.get("accepted_candidates") != semantic.get("accepted_candidates", 0)
            or entry.get("final_choice") != semantic.get("final_choice")
        ):
            raise ValueError(f"registro final divergente: {entry['pair_identity']}")
        semantics.append(semantic)
        candidate_statuses.update(item["status"] for item in semantic["candidates"])
        accepted += sum(item.get("accepted") is True for item in semantic["candidates"])
        aliases += len(semantic["aliases"])
        logical_rows += sum(
            int(item.get("included_rows_observed", item["included_rows_declared"]))
            for item in semantic["cases"]
        )
        if semantic["final_choice"] is not None:
            choice_counts[semantic["final_choice"]["choice_type"]] += 1
    expected_summary = {
        "pairs": len(semantics),
        "pair_status_counts": dict(
            sorted(Counter(item["status"] for item in semantics).items())
        ),
        "candidate_records": sum(len(item["candidates"]) for item in semantics),
        "candidate_status_counts": dict(sorted(candidate_statuses.items())),
        "accepted_unique_candidates": accepted,
        "propagated_aliases": aliases,
        "final_choice_counts": dict(sorted(choice_counts.items())),
        "logical_validation_rows_across_pairs": logical_rows,
    }
    expected_synthesis = {
        "cross_extractor_pooling": False,
        "cross_pair_model_fitting": False,
        "mitre_synthesis": "exploratory_only",
        "by_family": independent_group_synthesis(semantics, ("family_id",)),
        "by_matched_service": independent_group_synthesis(
            semantics, ("matched_benign_service",)
        ),
        "by_extractor": independent_group_synthesis(semantics, ("extractor",)),
        "by_family_service_extractor": independent_group_synthesis(
            semantics, ("family_id", "matched_benign_service", "extractor")
        ),
    }
    if final_manifest.get("summary") != expected_summary:
        raise ValueError("sumário final divergente dos checkpoints")
    if final_manifest.get("descriptive_synthesis") != expected_synthesis:
        raise ValueError("síntese descritiva divergente dos checkpoints")


def verify_file(path: Path, expected_sha: str, expected_bytes: Optional[int], verified: set[tuple[str, str]]) -> None:
    key = (str(path.resolve()), expected_sha)
    if key in verified:
        return
    if not path.is_file() or (expected_bytes is not None and path.stat().st_size != expected_bytes):
        raise ValueError(f"arquivo ausente ou tamanho divergente: {path}")
    if sha(path, guarded=True) != expected_sha:
        raise ValueError(f"hash divergente: {path}")
    verified.add(key)


def independently_load_pipeline(context: dict[str, Any], verified: set[tuple[str, str]]) -> dict[str, Any]:
    pair = context["pair"]
    fit_entry = context["fit"]
    fit_audit = context["fit_audit"]
    checkpoint_path = resolve(fit_entry["checkpoint_path"])
    verify_file(checkpoint_path, fit_entry["checkpoint_sha256"], None, verified)
    fit_audit_checkpoint_path = resolve(fit_audit["checkpoint_path"])
    verify_file(
        fit_audit_checkpoint_path, fit_audit["checkpoint_sha256"], None, verified
    )
    fit_audit_checkpoint = load(fit_audit_checkpoint_path)
    if (
        fit_audit.get("status") != "approved"
        or fit_audit_checkpoint.get("status") != "approved"
        or fit_audit_checkpoint.get("pair_identity") != pair["pair_identity"]
        or fit_audit_checkpoint.get("pair_checkpoint_sha256") != fit_entry["checkpoint_sha256"]
        or fit_audit_checkpoint.get("errors") != []
        or fit_audit_checkpoint.get("validation_values_accessed") is not False
        or fit_audit_checkpoint.get("run05_accessed") is not False
    ):
        raise ValueError(f"vínculo da auditoria do ajuste divergente: {pair['pair_identity']}")
    checkpoint = load(checkpoint_path)
    transformer_path = resolve(checkpoint["transformer_path"])
    verify_file(transformer_path, checkpoint["transformer_sha256"], None, verified)
    transformer = load(transformer_path)
    if (
        checkpoint.get("status") != "completed"
        or checkpoint.get("pair_identity") != pair["pair_identity"]
        or checkpoint.get("development_only_fit") is not True
        or checkpoint.get("validation_rows_used_for_fit") != 0
        or transformer.get("status") != "ready"
        or transformer.get("pair_identity") != pair["pair_identity"]
        or transformer.get("validation_accessed") is not False
        or transformer.get("test_accessed") is not False
    ):
        raise ValueError(f"pipeline inválido: {pair['pair_identity']}")
    logical_paths = [checkpoint["full_reference_record_path"], *checkpoint["candidate_record_paths"]]
    logical_hashes = {checkpoint["full_reference_record_path"]: checkpoint["full_reference_record_sha256"], **checkpoint["candidate_record_sha256"]}
    records: dict[str, dict[str, Any]] = {}
    input_paths = [checkpoint_path, fit_audit_checkpoint_path, transformer_path]
    physical_records: dict[str, dict[str, Any]] = {}
    logical_to_physical: dict[str, str] = {}
    for relative in logical_paths:
        path = resolve(relative)
        verify_file(path, logical_hashes[relative], None, verified)
        record = load(path)
        model_id = record["model_id"]
        if (
            record.get("pair_identity") != pair["pair_identity"]
            or record.get("development_only_fit") is not True
            or record.get("validation_rows_used_for_fit") != 0
            or record.get("validation_accessed") is not False
            or record.get("test_accessed") is not False
        ):
            raise ValueError(f"registro lógico divergente: {relative}")
        records[model_id] = record
        input_paths.append(path)
        if record["status"] == "completed":
            if record.get("model_parameters", {}).get("n_jobs") != FITTED_MODEL_N_JOBS:
                raise ValueError(
                    f"paralelismo ajustado divergente no registro: "
                    f"{pair['pair_identity']}/{model_id}"
                )
            model_path = resolve(record["model_path"])
            verify_file(model_path, record["model_sha256"], record["model_bytes"], verified)
            input_paths.append(model_path)
            physical_records[model_id] = record
            logical_to_physical[model_id] = model_id
        elif record["status"] == "alias_of_full_reference":
            logical_to_physical[model_id] = "full_reference"
        elif record["status"] == "non_evaluable_missing_from_pooled_transformer":
            logical_to_physical[model_id] = ""
        else:
            raise ValueError(f"status lógico divergente: {record['status']}")
    expected = {"full_reference", *(item["candidate_id"] for item in pair["unique_candidates"])}
    if set(records) != expected or "full_reference" not in physical_records:
        raise ValueError(f"universo de modelos divergente: {pair['pair_identity']}")
    return {"checkpoint": checkpoint, "transformer": transformer, "records": records, "physical_records": physical_records, "logical_to_physical": logical_to_physical, "input_paths": sorted(set(input_paths))}


def prepare_model_for_inference(
    model: Any, record: dict[str, Any], pair_identity: str, model_id: str
) -> Any:
    fitted_n_jobs = record.get("model_parameters", {}).get("n_jobs")
    if fitted_n_jobs != FITTED_MODEL_N_JOBS or getattr(model, "n_jobs", None) != fitted_n_jobs:
        raise ValueError(
            f"paralelismo ajustado divergente: {pair_identity}/{model_id}: "
            f"registro={fitted_n_jobs} modelo={getattr(model, 'n_jobs', None)}"
        )
    # Controle independente da ordem de redução das probabilidades das árvores.
    # O modelo persistido permanece intocado e nenhum ajuste é executado.
    model.n_jobs = INFERENCE_N_JOBS
    if model.n_jobs != INFERENCE_N_JOBS:
        raise ValueError(f"inferência serial não aplicada: {pair_identity}/{model_id}")
    return model


def application_checkpoint_path(pair_identity: str) -> Path:
    attack_id, extractor = pair_identity.split("/")
    return APPLICATION_PAIR_ROOT / attack_id / f"{extractor}.json"


def audit_checkpoint_path(pair_identity: str) -> Path:
    attack_id, extractor = pair_identity.split("/")
    return AUDIT_CHECKPOINT_ROOT / attack_id / f"{extractor}.json"


def valid_audit_checkpoint(path: Path, context: dict[str, Any], auditor_sha: str, final_sha: str) -> Optional[dict[str, Any]]:
    try:
        value = load(path)
        if (
            value.get("status") not in {"approved", "rejected"}
            or value.get("pair_identity") != context["pair"]["pair_identity"]
            or value.get("auditor_sha256") != auditor_sha
            or value.get("confirmation_manifest_sha256") != final_sha
            or value.get("correction_round") != CORRECTION_ROUND
            or value.get("correction") != CORRECTION
            or value.get("prediction_execution") != PREDICTION_EXECUTION
            or value.get("run05_accessed") is not False
            or not all(fingerprint_current(item) for item in value.get("file_fingerprints", []))
        ):
            return None
        return value
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def numeric_values(array: pa.Array, name: str) -> np.ndarray:
    if not (pa.types.is_floating(array.type) or pa.types.is_integer(array.type) or pa.types.is_boolean(array.type)):
        raise ValueError(f"preditor não numérico: {name}/{array.type}")
    return np.asarray(array.to_numpy(zero_copy_only=False), dtype=np.float64)


def independent_transform(batch: pa.RecordBatch, mask: np.ndarray, transformer: dict[str, Any], positions: dict[str, int]) -> np.ndarray:
    outputs = transformer["output_features"]
    statistics = {item["name"]: item for item in transformer["feature_statistics"]}
    raw = {name: numeric_values(batch.column(index), name)[mask] for name, index in positions.items()}
    matrix = np.empty((int(mask.sum()), len(outputs)), dtype=np.dtype("<f4"))
    for index, output in enumerate(outputs):
        values = raw[output["source"]]
        missing = ~np.isfinite(values)
        if output["kind"] == "missing_indicator":
            result = missing.astype(np.float64)
        elif output["kind"] == "numeric":
            result = values.copy()
            imputation = statistics[output["source"]].get("imputation")
            if not isinstance(imputation, dict) or imputation.get("strategy") != "median":
                raise ValueError(f"imputação inválida: {output['name']}")
            result[missing] = float(imputation["value"])
        else:
            raise ValueError(f"saída transformada inválida: {output['kind']}")
        matrix[:, index] = np.asarray(result, dtype=np.dtype("<f4"))
    if not np.isfinite(matrix).all():
        raise ValueError("matriz transformada não finita")
    return matrix


def new_prediction_digest(model_id: str, case_identity: str) -> hashlib._Hash:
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


def new_matrix_digest(pair_identity: str, case_identity: str, features: list[str]) -> hashlib._Hash:
    digest = hashlib.sha256()
    digest.update(canonical_bytes({"pair_identity": pair_identity, "case_identity": case_identity, "feature_order": features, "matrix_dtype": "<f4"}))
    digest.update(b"\0")
    return digest


def make_histogram(probabilities: np.ndarray) -> dict[str, Any]:
    scores, counts = np.unique(np.asarray(probabilities, dtype=np.float64), return_counts=True)
    return {"scores": scores, "counts": counts.astype(np.float64), "rows": int(len(probabilities))}


def independent_metrics(attack: dict[str, Any], benign: list[dict[str, Any]], multiplicities: tuple[int, int, int]) -> dict[str, float]:
    targets = [np.ones(len(attack["scores"]), dtype=np.int8)]
    scores = [attack["scores"]]
    weights = [attack["counts"] / attack["rows"]]
    for histogram, multiplicity in zip(benign, multiplicities):
        if multiplicity:
            targets.append(np.zeros(len(histogram["scores"]), dtype=np.int8))
            scores.append(histogram["scores"])
            weights.append(multiplicity * histogram["counts"] / histogram["rows"])
    y_true = np.concatenate(targets)
    probability = np.concatenate(scores)
    sample_weight = np.concatenate(weights)
    predicted = (probability >= DECISION_THRESHOLD).astype(np.int8)
    result = {
        "balanced_accuracy": float(balanced_accuracy_score(y_true, predicted, sample_weight=sample_weight)),
        "macro_f1": float(f1_score(y_true, predicted, labels=[0, 1], average="macro", zero_division=0, sample_weight=sample_weight)),
        "mcc": float(matthews_corrcoef(y_true, predicted, sample_weight=sample_weight)),
        "pr_auc": float(average_precision_score(y_true, probability, sample_weight=sample_weight)),
    }
    if not all(math.isfinite(value) for value in result.values()):
        raise ValueError("métrica indefinida")
    return result


def independent_basis(
    attack: dict[str, Any], benign: list[dict[str, Any]]
) -> dict[str, np.ndarray]:
    scores = np.unique(np.concatenate([attack["scores"], *(item["scores"] for item in benign)]))
    positive = np.zeros(len(scores), dtype=np.float64)
    positive[np.searchsorted(scores, attack["scores"])] = attack["counts"] / attack["rows"]
    negative = np.zeros((3, len(scores)), dtype=np.float64)
    for index, value in enumerate(benign):
        negative[index, np.searchsorted(scores, value["scores"])] = value["counts"] / value["rows"]
    return {"scores": scores, "positive": positive, "negative": negative}


def independent_compacted_metrics(
    basis: dict[str, np.ndarray], multiplicities: tuple[int, int, int]
) -> dict[str, float]:
    scores = basis["scores"]
    positive = basis["positive"]
    negative = np.asarray(multiplicities, dtype=np.float64) @ basis["negative"]
    positive_total = float(positive.sum())
    negative_total = float(negative.sum())
    predicted_positive = scores >= DECISION_THRESHOLD
    tp = float(positive[predicted_positive].sum())
    fn = positive_total - tp
    fp = float(negative[predicted_positive].sum())
    tn = negative_total - fp
    balanced = 0.5 * (tp / positive_total + tn / negative_total)
    positive_denominator = 2.0 * tp + fp + fn
    negative_denominator = 2.0 * tn + fp + fn
    positive_f1 = 0.0 if positive_denominator == 0 else 2.0 * tp / positive_denominator
    negative_f1 = 0.0 if negative_denominator == 0 else 2.0 * tn / negative_denominator
    mcc_denominator = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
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
    result = {
        "balanced_accuracy": float(balanced),
        "macro_f1": float((positive_f1 + negative_f1) / 2.0),
        "mcc": float(mcc),
        "pr_auc": float(np.sum((positive_descending / positive_total) * precision)),
    }
    if not all(math.isfinite(value) for value in result.values()):
        raise ValueError("métrica compactada indefinida")
    return result


def aggregate(levels: dict[str, dict[str, float]]) -> dict[str, float]:
    return {metric: float(math.fsum(levels[level][metric] for level in LEVELS) / 3.0) for metric in METRICS}


def independent_seed(pair_identity: str, candidate_id: str) -> int:
    digest = hashlib.sha256(f"{SEED}\0{pair_identity}\0{candidate_id}".encode()).digest()
    return int.from_bytes(digest[:8], byteorder="big", signed=False)


def independent_bootstrap(pair_identity: str, candidate_id: str, candidate_model: str, histograms: dict[str, dict[str, dict[str, Any]]], cache: dict[tuple[str, int, tuple[int, int, int]], dict[str, float]], basis_cache: dict[tuple[str, int], dict[str, np.ndarray]]) -> dict[str, Any]:
    seed = independent_seed(pair_identity, candidate_id)
    generator = np.random.Generator(np.random.PCG64(seed))
    attack_draws = generator.integers(0, 3, size=(BOOTSTRAP_RESAMPLES, 3), dtype=np.int8)
    benign_draws = generator.integers(0, 3, size=(BOOTSTRAP_RESAMPLES, 3), dtype=np.int8)
    values = {"full": {metric: np.empty(BOOTSTRAP_RESAMPLES) for metric in METRICS}, "candidate": {metric: np.empty(BOOTSTRAP_RESAMPLES) for metric in METRICS}}

    def metric(model_id: str, attack_index: int, benign_counts: tuple[int, int, int]) -> dict[str, float]:
        key = (model_id, attack_index, benign_counts)
        if key not in cache:
            basis_key = (model_id, attack_index)
            if basis_key not in basis_cache:
                basis_cache[basis_key] = independent_basis(
                    histograms[model_id][LEVELS[attack_index]],
                    [histograms[model_id][profile] for profile in PROFILES],
                )
            cache[key] = independent_compacted_metrics(basis_cache[basis_key], benign_counts)
        return cache[key]

    for replicate in range(BOOTSTRAP_RESAMPLES):
        attack_counts = np.bincount(attack_draws[replicate], minlength=3)
        benign_counts = tuple(int(item) for item in np.bincount(benign_draws[replicate], minlength=3))
        for metric_name in METRICS:
            values["full"][metric_name][replicate] = math.fsum(int(attack_counts[index]) * metric("full_reference", index, benign_counts)[metric_name] for index in range(3)) / 3.0
            values["candidate"][metric_name][replicate] = math.fsum(int(attack_counts[index]) * metric(candidate_model, index, benign_counts)[metric_name] for index in range(3)) / 3.0
    intervals = {}
    for metric_name in METRICS:
        full = values["full"][metric_name]
        candidate = values["candidate"][metric_name]
        full_ci = np.quantile(full, [0.025, 0.975], method="linear")
        candidate_ci = np.quantile(candidate, [0.025, 0.975], method="linear")
        loss_ci = np.quantile(full - candidate, [0.025, 0.975], method="linear")
        intervals[metric_name] = {"full_reference_percentile_interval": [float(full_ci[0]), float(full_ci[1])], "candidate_percentile_interval": [float(candidate_ci[0]), float(candidate_ci[1])], "loss_percentile_interval": [float(loss_ci[0]), float(loss_ci[1])]}
    return {"method": "paired_stratified_percentile_bootstrap_physical_cases", "resamples": BOOTSTRAP_RESAMPLES, "seed_uint64": seed, "percentiles": [0.025, 0.975], "quantile_method": "linear", "selection_use": False, "intervals": intervals}


def choice_key(value: dict[str, Any]) -> tuple[Any, ...]:
    stability = value["stability_tie_break"]
    kuncheva = stability["mean_pairwise_kuncheva"]
    return (value["requested_k_tier"], -stability["mean_pairwise_jaccard"], 0 if stability["kuncheva_defined"] else 1, -kuncheva if kuncheva is not None else 0.0, -stability["mean_selected_cell_fraction"], value["candidate_id"])


def clean_work(path: Path) -> None:
    if path.exists():
        for child in path.iterdir():
            if child.is_file() or child.is_symlink():
                child.unlink(missing_ok=True)
            elif child.is_dir():
                shutil.rmtree(child)


def recompute_semantic(context: dict[str, Any], verified: set[tuple[str, str]]) -> tuple[dict[str, Any], list[Path]]:
    pair = context["pair"]
    pair_identity = pair["pair_identity"]
    bundle = independently_load_pipeline(context, verified)
    transformer = bundle["transformer"]
    feature_order = transformer["output_feature_order"]
    output_features = transformer["output_features"]
    feature_positions = {name: index for index, name in enumerate(feature_order)}
    if [item["name"] for item in output_features] != feature_order:
        raise ValueError(f"ordem do transformador divergente: {pair_identity}")
    raw_sources = sorted({item["source"] for item in output_features})
    input_paths = list(bundle["input_paths"])
    cases = []
    schema_errors = []
    for case in context["cases"]:
        artifact = case["artifact"]
        path = resolve(artifact["output"]["path"])
        verify_file(path, artifact["output"]["sha256"], artifact["output"]["bytes"], verified)
        input_paths.append(path)
        parquet = pq.ParquetFile(path)
        names = parquet.schema_arrow.names
        absent = sorted(set(raw_sources) - set(names))
        if absent:
            schema_errors.append({"case_identity": case["identity"], "missing_raw_sources": absent})
        cases.append({"identity": case["identity"], "kind": case["kind"], "stratum": case["stratum"], "expected_label": case["expected_label"], "path": artifact["output"]["path"], "sha256": artifact["output"]["sha256"], "bytes": artifact["output"]["bytes"], "rows": artifact["output"]["rows"], "included_rows_declared": sum(int(artifact["output"]["label_counts"].get(label, 0)) for label in ("attack", "benign")), "schema_sha256": canonical_sha(names), "row_groups": parquet.num_row_groups})
    if schema_errors:
        candidates = [{"candidate_id": item["candidate_id"], "status": "non_evaluable_schema_mismatch", "accepted": False, "rejection_reasons": ["pair_schema_mismatch"]} for item in pair["unique_candidates"]]
        return {"schema_version": 1, "pair_identity": pair_identity, "attack_id": pair["attack_id"], "family_id": pair["family_id"], "extractor": pair["extractor"], "matched_benign_service": pair["matched_benign_service"], "status": "non_evaluable_schema_mismatch", "schema_errors": schema_errors, "cases": cases, "feature_presence": [], "prediction_summaries": {}, "full_reference": None, "candidates": candidates, "aliases": [], "final_choice": None, "prediction_execution": dict(PREDICTION_EXECUTION), "run04_model_fit": False, "validation_rows_used_for_fit": 0, "validation_values_accessed": True, "run05_accessed": False}, sorted(set(input_paths))

    models = {}
    model_features = {}
    for model_id, record in bundle["physical_records"].items():
        model = prepare_model_for_inference(
            joblib.load(resolve(record["model_path"])), record, pair_identity, model_id
        )
        if int(model.n_features_in_) != len(record["feature_order"]) or np.asarray(model.classes_).tolist() != [0, 1]:
            raise ValueError(f"modelo incompatível: {pair_identity}/{model_id}")
        models[model_id] = model
        model_features[model_id] = record["feature_order"]
    attack_id, extractor = pair_identity.split("/")
    work = WORK_ROOT / attack_id / extractor
    work.mkdir(parents=True, exist_ok=True)
    clean_work(work)
    maps: dict[str, dict[str, np.memmap]] = defaultdict(dict)
    histograms: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    predictions: dict[str, dict[str, Any]] = defaultdict(dict)
    presence = {item["name"]: {"entry": item, "has": False, "first": None, "different": False, "cases": set()} for item in output_features}
    try:
        for case_number, (case, metadata) in enumerate(zip(context["cases"], cases)):
            guard()
            rows_expected = int(metadata["included_rows_declared"])
            if rows_expected <= 0:
                raise ValueError(f"caso vazio: {case['identity']}")
            digests = {model_id: new_prediction_digest(model_id, case["identity"]) for model_id in models}
            matrix_digest = new_matrix_digest(pair_identity, case["identity"], feature_order)
            for model_id in models:
                maps[model_id][case["stratum"]] = np.lib.format.open_memmap(work / f"case-{case_number:02d}-{model_id}.npy", mode="w+", dtype=np.dtype("<f8"), shape=(rows_expected,))
            parquet = pq.ParquetFile(resolve(case["artifact"]["output"]["path"]))
            columns = ["analysis_included", "row_label", *raw_sources]
            positions = {name: index for index, name in enumerate(columns)}
            cursor = 0
            total_rows = 0
            label_counts: Counter[str] = Counter()
            included_counts: Counter[str] = Counter()
            positive: Counter[str] = Counter()
            minima = {model_id: math.inf for model_id in models}
            maxima = {model_id: -math.inf for model_id in models}
            for batch in parquet.iter_batches(batch_size=BATCH_ROWS, columns=columns):
                total_rows += batch.num_rows
                mask = np.asarray(batch.column(positions["analysis_included"]).to_numpy(zero_copy_only=False), dtype=bool)
                labels = np.asarray(batch.column(positions["row_label"]).to_pylist(), dtype=object)
                label_counts.update(str(item) for item in labels)
                included_labels = labels[mask]
                included_counts.update(str(item) for item in included_labels)
                if len(included_labels) and set(included_labels) != {case["expected_label"]}:
                    raise ValueError(f"rótulo divergente: {case['identity']}")
                if not mask.any():
                    continue
                matrix = independent_transform(batch, mask, transformer, {source: positions[source] for source in raw_sources})
                count = len(matrix)
                matrix_digest.update(np.ascontiguousarray(matrix).tobytes(order="C"))
                for column, name in enumerate(feature_order):
                    values = matrix[:, column]
                    tracker = presence[name]
                    tracker["cases"].add(case["identity"])
                    if not tracker["has"]:
                        tracker["has"] = True
                        tracker["first"] = float(values[0])
                    if not tracker["different"] and np.any(values != tracker["first"]):
                        tracker["different"] = True
                with threadpool_limits(limits=1, user_api="blas"):
                    for model_id, model in models.items():
                        indices = [feature_positions[name] for name in model_features[model_id]]
                        selected = matrix if indices == list(range(len(feature_order))) else matrix[:, indices]
                        probability = np.asarray(model.predict_proba(selected)[:, 1], dtype=np.dtype("<f8"))
                        if not np.isfinite(probability).all() or np.any(probability < 0) or np.any(probability > 1):
                            raise ValueError(f"probabilidade inválida: {pair_identity}/{model_id}")
                        maps[model_id][case["stratum"]][cursor : cursor + count] = probability
                        digests[model_id].update(np.ascontiguousarray(probability).tobytes(order="C"))
                        positive[model_id] += int(np.sum(probability >= DECISION_THRESHOLD))
                        minima[model_id] = min(minima[model_id], float(probability.min()))
                        maxima[model_id] = max(maxima[model_id], float(probability.max()))
                cursor += count
                if total_rows % 1_000_000 < batch.num_rows:
                    guard()
            if total_rows != int(metadata["rows"]) or cursor != rows_expected or included_counts != Counter({case["expected_label"]: rows_expected}):
                raise ValueError(f"linhas divergentes: {case['identity']}")
            metadata.update({"rows_observed": total_rows, "included_rows_observed": cursor, "excluded_rows_observed": total_rows - cursor, "label_counts_observed": dict(sorted(label_counts.items())), "included_label_counts_observed": dict(sorted(included_counts.items())), "transformed_matrix_sha256": matrix_digest.hexdigest()})
            for model_id in models:
                probability_map = maps[model_id][case["stratum"]]
                probability_map.flush()
                hist = make_histogram(probability_map)
                histograms[model_id][case["stratum"]] = hist
                predictions[model_id][case["stratum"]] = {"case_identity": case["identity"], "rows": cursor, "probability_sha256": digests[model_id].hexdigest(), "probability_min": minima[model_id], "probability_max": maxima[model_id], "distinct_probabilities": int(len(hist["scores"])), "predicted_negative": cursor - positive[model_id], "predicted_positive": positive[model_id]}

        feature_presence = []
        for name in feature_order:
            tracker = presence[name]
            all_cases = len(tracker["cases"]) == 6
            feature_presence.append({"feature": name, "kind": tracker["entry"]["kind"], "source": tracker["entry"]["source"], "raw_source_present_in_all_six_cases": True, "emitted_in_all_six_cases": all_cases, "at_least_two_distinct_transformed_values": bool(tracker["different"]), "run04_present": bool(all_cases and tracker["has"] and tracker["different"])})
        presence_index = {item["feature"]: item for item in feature_presence}
        point_cache = {}
        bootstrap_cache: dict[tuple[str, int, tuple[int, int, int]], dict[str, float]] = {}
        basis_cache: dict[tuple[str, int], dict[str, np.ndarray]] = {}

        def point(model_id: str) -> dict[str, Any]:
            if model_id not in point_cache:
                levels = {level: independent_metrics(histograms[model_id][level], [histograms[model_id][profile] for profile in PROFILES], (1, 1, 1)) for level in LEVELS}
                point_cache[model_id] = {"level_metrics": levels, "aggregate_metrics": aggregate(levels), "all_levels_and_metrics_valid": True}
            return point_cache[model_id]

        full_metrics = point("full_reference")
        candidate_results = []
        for candidate in pair["unique_candidates"]:
            candidate_id = candidate["candidate_id"]
            physical_id = bundle["logical_to_physical"][candidate_id]
            details = {item["feature"]: item for item in candidate["representative_development_feature_details"]}
            presence_records = []
            for feature in candidate["model_feature_order"]:
                development_runs = sorted(set(details[feature]["runs"]))
                if len(development_runs) != int(details[feature]["distinct_runs"]):
                    raise ValueError(f"presença de desenvolvimento divergente: {pair_identity}/{feature}")
                run04_present = presence_index[feature]["run04_present"]
                total_runs = len(development_runs) + int(run04_present)
                presence_records.append({"feature": feature, "development_runs": development_runs, "development_run_count": len(development_runs), "run04_present": run04_present, "total_runs_run01_to_run04": total_runs, "minimum_three_runs_passed": total_runs >= 3})
            presence_passed = all(item["run04_present"] and item["minimum_three_runs_passed"] for item in presence_records)
            if not physical_id:
                candidate_results.append({"candidate_id": candidate_id, "feature_set_sha256": candidate["feature_set_sha256"], "model_status": bundle["records"][candidate_id]["status"], "status": "non_evaluable_model", "accepted": False, "rejection_reasons": ["model_not_evaluable_after_development_fit"], "presence": presence_records})
                continue
            metrics = point(physical_id)
            losses = {metric: float(full_metrics["aggregate_metrics"][metric] - metrics["aggregate_metrics"][metric]) for metric in METRICS}
            reasons = []
            if not presence_passed:
                reasons.append("presence_gate_failed")
            if losses["balanced_accuracy"] > 0.02:
                reasons.append("balanced_accuracy_loss_above_0.02")
            if losses["macro_f1"] > 0.02:
                reasons.append("macro_f1_loss_above_0.02")
            accepted = not reasons
            bootstrap = independent_bootstrap(
                pair_identity,
                candidate_id,
                physical_id,
                histograms,
                bootstrap_cache,
                basis_cache,
            )
            candidate_results.append({"candidate_id": candidate_id, "feature_set_sha256": candidate["feature_set_sha256"], "feature_order": candidate["model_feature_order"], "actual_feature_count": candidate["actual_feature_count"], "requested_k_tier": candidate["requested_k_tier"], "origin_aliases": candidate["origin_aliases"], "representative_origin": candidate["representative_origin"], "stability_tie_break": candidate["stability_tie_break"], "model_status": bundle["records"][candidate_id]["status"], "physical_model_id": physical_id, "presence": presence_records, "presence_gate_passed": presence_passed, "metrics": metrics, "losses_against_full_reference": losses, "bootstrap": bootstrap, "status": "accepted" if accepted else "rejected", "accepted": accepted, "rejection_reasons": reasons})
            if physical_id != "full_reference":
                for key in [key for key in basis_cache if key[0] == physical_id]:
                    del basis_cache[key]
                for key in [key for key in bootstrap_cache if key[0] == physical_id]:
                    del bootstrap_cache[key]
        by_feature_hash = {item["feature_set_sha256"]: item for item in candidate_results}
        aliases = []
        for alias in pair["candidate_aliases"]:
            candidate = by_feature_hash[alias["feature_set_sha256"]]
            aliases.append({"alias_id": alias["alias_id"], "method": alias["method"], "requested_k": alias["requested_k"], "effective_k": alias["effective_k"], "underfilled": alias["underfilled"], "candidate_id": candidate["candidate_id"], "candidate_status": candidate["status"], "accepted": candidate["accepted"]})
        accepted_candidates = sorted((item for item in candidate_results if item.get("accepted") is True), key=choice_key)
        if accepted_candidates:
            selected = accepted_candidates[0]
            selected_id = selected["candidate_id"]
            physical_id = selected["physical_model_id"]
            physical_record = bundle["physical_records"][physical_id]
            record_path = next(path for path in bundle["checkpoint"]["candidate_record_paths"] if Path(path).stem == selected_id)
            final_choice = {"choice_type": "reduced_candidate", "candidate_id": selected_id, "physical_model_id": physical_id, "feature_order": selected["feature_order"], "feature_set_sha256": selected["feature_set_sha256"], "selected_by_validation_performance_tie_break": False, "model_record_path": record_path, "model_record_sha256": bundle["checkpoint"]["candidate_record_sha256"][record_path], "model_path": physical_record["model_path"], "model_sha256": physical_record["model_sha256"], "model_semantic_sha256": physical_record["model_semantic_sha256"], "aggregate_metrics": selected["metrics"]["aggregate_metrics"]}
        else:
            full_record = bundle["records"]["full_reference"]
            final_choice = {"choice_type": "full_reference_fallback", "candidate_id": None, "physical_model_id": "full_reference", "feature_order": full_record["feature_order"], "feature_set_sha256": full_record["feature_set_sha256"], "selected_by_validation_performance_tie_break": False, "model_record_path": bundle["checkpoint"]["full_reference_record_path"], "model_record_sha256": bundle["checkpoint"]["full_reference_record_sha256"], "model_path": full_record["model_path"], "model_sha256": full_record["model_sha256"], "model_semantic_sha256": full_record["model_semantic_sha256"], "aggregate_metrics": full_metrics["aggregate_metrics"]}
        semantic = {"schema_version": 1, "pair_identity": pair_identity, "attack_id": pair["attack_id"], "family_id": pair["family_id"], "extractor": pair["extractor"], "matched_benign_service": pair["matched_benign_service"], "status": "completed", "cases": cases, "feature_presence": feature_presence, "prediction_summaries": {model_id: dict(sorted(values.items())) for model_id, values in sorted(predictions.items())}, "full_reference": {"model_id": "full_reference", "feature_order": bundle["records"]["full_reference"]["feature_order"], "feature_set_sha256": bundle["records"]["full_reference"]["feature_set_sha256"], "metrics": full_metrics}, "candidates": candidate_results, "aliases": aliases, "final_choice": final_choice, "accepted_candidates": len(accepted_candidates), "prediction_execution": dict(PREDICTION_EXECUTION), "run04_model_fit": False, "validation_rows_used_for_fit": 0, "validation_values_accessed": True, "run05_accessed": False}
        return semantic, sorted(set(input_paths))
    finally:
        maps.clear()
        histograms.clear()
        clean_work(work)


def audit_pair(context: dict[str, Any], auditor_sha: str, final_sha: str, verified: set[tuple[str, str]]) -> dict[str, Any]:
    path = audit_checkpoint_path(context["pair"]["pair_identity"])
    existing = valid_audit_checkpoint(path, context, auditor_sha, final_sha)
    if existing is not None:
        return existing
    application_entry = context["application"]
    application_checkpoint = resolve(application_entry["checkpoint_path"])
    verify_file(application_checkpoint, application_entry["checkpoint_sha256"], None, verified)
    expected = load(application_checkpoint)
    if (
        expected.get("status") != "completed"
        or expected.get("pair_identity") != context["pair"]["pair_identity"]
        or expected.get("mechanism_sha256") != sha(APPLICATOR)
        or expected.get("plan_sha256") != HASHES["plan"]
        or expected.get("validation_manifest_sha256") != HASHES["validation_manifest"]
        or expected.get("validation_audit_sha256") != HASHES["validation_audit"]
        or expected.get("fit_manifest_sha256") != HASHES["fit_manifest"]
        or expected.get("fit_audit_sha256") != HASHES["fit_audit"]
        or expected.get("correction_round") != CORRECTION_ROUND
        or expected.get("correction") != CORRECTION
        or expected.get("prediction_execution") != PREDICTION_EXECUTION
        or expected.get("semantic_result_sha256") != application_entry["semantic_result_sha256"]
        or canonical_sha(expected.get("semantic_result")) != expected.get("semantic_result_sha256")
        or expected.get("run04_model_fit") is not False
        or expected.get("validation_rows_used_for_fit") != 0
        or expected.get("validation_values_accessed") is not True
        or expected.get("run05_accessed") is not False
        or application_entry.get("status") != expected["semantic_result"].get("status")
        or application_entry.get("final_choice") != expected["semantic_result"].get("final_choice")
    ):
        raise ValueError(f"checkpoint da aplicação divergente: {context['pair']['pair_identity']}")
    recomputed, input_paths = recompute_semantic(context, verified)
    recomputed_sha = canonical_sha(recomputed)
    errors = []
    if recomputed_sha != expected["semantic_result_sha256"]:
        errors.append("semantic_result_sha256_mismatch")
    if recomputed != expected["semantic_result"]:
        errors.append("semantic_result_value_mismatch")
    status = "approved" if not errors else "rejected"
    checkpoint = {"schema_version": 1, "status": status, "pair_identity": context["pair"]["pair_identity"], "auditor_sha256": auditor_sha, "applicator_sha256": sha(APPLICATOR), "confirmation_manifest_sha256": final_sha, "application_checkpoint_path": portable(application_checkpoint), "application_checkpoint_sha256": application_entry["checkpoint_sha256"], "expected_semantic_result_sha256": expected["semantic_result_sha256"], "recomputed_semantic_result_sha256": recomputed_sha, "errors": errors, "file_fingerprints": [output_fingerprint(item) for item in sorted(set([application_checkpoint, *input_paths]))], "audited_at_utc": now(), "correction_round": CORRECTION_ROUND, "correction": dict(CORRECTION), "prediction_execution": dict(PREDICTION_EXECUTION), "validation_values_accessed": True, "run05_accessed": False}
    atomic_json(path, checkpoint)
    return checkpoint


def completed_audits(contexts: list[dict[str, Any]], auditor_sha: str, final_sha: str) -> list[dict[str, Any]]:
    values = []
    for context in contexts:
        value = valid_audit_checkpoint(audit_checkpoint_path(context["pair"]["pair_identity"]), context, auditor_sha, final_sha)
        if value is not None:
            values.append(value)
    return values


def write_summary(status: str, phase: str, contexts: list[dict[str, Any]], auditor_sha: str, final_sha: str, current_pair: Optional[str] = None, error: Optional[str] = None, result_sha: Optional[str] = None) -> None:
    values = completed_audits(contexts, auditor_sha, final_sha)
    counts = Counter(item["status"] for item in values)
    atomic_json(SUMMARY, {"schema_version": 1, "status": status, "phase": phase, "planned_pairs": 59, "completed_pairs": len(values), "approved_pairs": counts["approved"], "rejected_pairs": counts["rejected"], "current_pair": current_pair, "updated_at_utc": now(), "error": error, "result_sha256": result_sha, "correction_round": CORRECTION_ROUND, "correction": dict(CORRECTION), "prediction_execution": dict(PREDICTION_EXECUTION), "validation_values_accessed": True, "run05_accessed": False})


def build_result(contexts: list[dict[str, Any]], auditor_sha: str, final_sha: str) -> dict[str, Any]:
    records = []
    for context in contexts:
        path = audit_checkpoint_path(context["pair"]["pair_identity"])
        value = valid_audit_checkpoint(path, context, auditor_sha, final_sha)
        if value is None:
            raise ValueError(f"checkpoint de auditoria ausente: {context['pair']['pair_identity']}")
        records.append({"pair_identity": value["pair_identity"], "status": value["status"], "checkpoint_path": portable(path), "checkpoint_sha256": sha(path), "application_checkpoint_sha256": value["application_checkpoint_sha256"], "semantic_result_sha256": value["recomputed_semantic_result_sha256"], "errors": value["errors"]})
    counts = Counter(item["status"] for item in records)
    errors = sum(len(item["errors"]) for item in records)
    return {"schema_version": 1, "audit_id": "qp4_a2_run04_confirmation_catalog_v2_audit", "status": "approved" if counts["approved"] == 59 and not errors else "rejected", "audited_at_utc": now(), "auditor": {"path": portable(SCRIPT), "sha256": auditor_sha}, "applicator": {"path": portable(APPLICATOR), "sha256": sha(APPLICATOR)}, "confirmation_manifest_sha256": final_sha, "normative_hashes": HASHES, "correction_round": CORRECTION_ROUND, "correction": dict(CORRECTION), "prediction_execution": dict(PREDICTION_EXECUTION), "expected_pairs": 59, "audited_pairs": len(records), "approved_pairs": counts["approved"], "rejected_pairs": counts["rejected"], "errors": errors, "records": records, "independent_recomputation": {"transformations": True, "predictions": True, "presence": True, "metrics": True, "bootstrap": True, "acceptance": True, "final_choices": True, "manifest_aggregation": True}, "run04_model_fit": False, "validation_rows_used_for_fit": 0, "validation_values_accessed": True, "run05_accessed": False}


def dry_run(contexts: list[dict[str, Any]], final_manifest: Optional[dict[str, Any]]) -> int:
    if final_manifest is None:
        print(
            "[confirmation-audit-dry-run] state=awaiting_corrected_application "
            f"pairs=59 correction_round={CORRECTION_ROUND} "
            f"inference_n_jobs={INFERENCE_N_JOBS}"
        )
        print("[confirmation-audit-dry-run] validation_values_accessed=false run05_accessed=false")
        return 0
    validate_final_aggregation(final_manifest, contexts)
    print(
        "[confirmation-audit-dry-run] state=ready pairs=59 semantic_recomputations=59 "
        f"correction_round={CORRECTION_ROUND} inference_n_jobs={INFERENCE_N_JOBS}"
    )
    print("[confirmation-audit-dry-run] transformations=true predictions=true metrics=true bootstrap=true choices=true")
    print("[confirmation-audit-dry-run] validation_values_accessed=false run05_accessed=false")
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
        raise ValueError("serialização independente da inferência não aplicada")
    attack = {"scores": np.asarray([0.2, 0.6, 0.9]), "counts": np.asarray([1.0, 2.0, 3.0]), "rows": 6}
    benign = [{"scores": np.asarray([0.1, 0.7]), "counts": np.asarray([3.0, 1.0]), "rows": 4}, {"scores": np.asarray([0.3, 0.8]), "counts": np.asarray([2.0, 1.0]), "rows": 3}, {"scores": np.asarray([0.4]), "counts": np.asarray([2.0]), "rows": 2}]
    metrics = independent_metrics(attack, benign, (1, 1, 1))
    compacted = independent_compacted_metrics(independent_basis(attack, benign), (1, 1, 1))
    if set(metrics) != set(METRICS) or not all(math.isfinite(value) for value in metrics.values()):
        raise ValueError("smoke de métricas falhou")
    if any(not np.isclose(metrics[key], compacted[key], rtol=0.0, atol=1e-15) for key in METRICS):
        raise ValueError(f"bootstrap compactado divergente: {metrics}/{compacted}")
    print(
        f"[confirmation-audit-smoke-test] state=approved metrics_sha256={canonical_sha(metrics)} "
        f"correction_round={CORRECTION_ROUND} inference_n_jobs={probe.n_jobs}"
    )
    print("[confirmation-audit-smoke-test] validation_values_accessed=false run05_accessed=false")
    return 0


def execute(contexts: list[dict[str, Any]], auditor_sha: str, final_sha: str) -> int:
    APPLICATION_ROOT.mkdir(parents=True, exist_ok=True)
    verified: set[tuple[str, str]] = set()
    with LOCK.open("a+") as lock_stream:
        try:
            fcntl.flock(lock_stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("[confirmation-audit] outra execução mantém o lock", file=sys.stderr)
            return 2
        current_pair = None
        try:
            write_summary("running", "independent_audit", contexts, auditor_sha, final_sha)
            for index, context in enumerate(contexts, start=1):
                current_pair = context["pair"]["pair_identity"]
                write_summary("running", "independent_audit", contexts, auditor_sha, final_sha, current_pair=current_pair)
                guard()
                checkpoint = audit_pair(context, auditor_sha, final_sha, verified)
                print(f"[{index}/59] {checkpoint['status'].upper()} {current_pair}", flush=True)
                if checkpoint["status"] != "approved":
                    raise ValueError(f"par rejeitado: {current_pair}: {checkpoint['errors']}")
            result = build_result(contexts, auditor_sha, final_sha)
            atomic_json(RESULT, result)
            result_sha = sha(RESULT)
            write_summary(result["status"], "finished", contexts, auditor_sha, final_sha, result_sha=result_sha)
            print(f"[confirmation-audit] status={result['status']} pairs=59/59 approved={result['approved_pairs']} rejected={result['rejected_pairs']} result_sha256={result_sha}", flush=True)
            return 0 if result["status"] == "approved" else 1
        except GuardrailPause as exc:
            write_summary("paused_guardrail", "independent_audit", contexts, auditor_sha, final_sha, current_pair=current_pair, error=str(exc))
            print(f"[confirmation-audit] guardrail_pause: {exc}", file=sys.stderr, flush=True)
            return 75
        except Exception as exc:
            write_summary("failed", "independent_audit", contexts, auditor_sha, final_sha, current_pair=current_pair, error=f"{type(exc).__name__}: {exc}")
            print(f"[confirmation-audit] ERROR {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try:
        plan, validation, fit, fit_audit = base_inputs()
        final_manifest = load_final_manifest()
        contexts = build_contexts(plan, validation, fit, fit_audit, final_manifest)
        if args.dry_run:
            return dry_run(contexts, final_manifest)
        if args.smoke_test:
            return smoke_test()
        if final_manifest is None:
            raise ValueError("manifesto da aplicação ainda ausente")
        validate_final_aggregation(final_manifest, contexts)
        return execute(contexts, sha(SCRIPT), sha(FINAL_MANIFEST))
    except Exception as exc:
        print(f"[confirmation-audit] ERROR {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
