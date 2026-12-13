#!/usr/bin/env python3
"""Ajusta e checkpointa pipelines A2 usando exclusivamente desenvolvimento."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import importlib.metadata
import json
import os
import resource
import shutil
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Optional, Sequence

import joblib
import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
from sklearn.ensemble import RandomForestClassifier
from threadpoolctl import threadpool_limits


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCRIPT = Path(__file__).resolve()
PLAN = HERE / "plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
PLAN_AUDIT = HERE / "resultado_auditoria_plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
ANALYTIC_INVENTORY = HERE / "inventario_analitico_restritivo_catalogo_v2.json"
PREPROCESSING_MANIFEST = HERE / "manifesto_preprocessamento_analitico_restritivo_catalogo_v2.json"
PREPROCESSING_AUDIT = HERE / "resultado_auditoria_preprocessamento_analitico_restritivo_catalogo_v2.json"
SELECTION_MANIFEST = HERE / "manifesto_selecao_atributos_a2_catalogo_v2.json"
SELECTION_AUDIT = HERE / "resultado_auditoria_selecao_atributos_a2_catalogo_v2.json"
ENVIRONMENT = HERE / "ambiente_selecao_atributos_a2_catalogo_v2.json"
VALIDATION_MANIFEST = HERE / "manifesto_materializacao_restritiva_run04_catalogo_v2.json"
VALIDATION_AUDIT = HERE / "resultado_auditoria_materializacao_restritiva_run04_catalogo_v2.json"
EXECUTION_ROOT = HERE / "execucoes/confirmacao_validacao_a2_run04_catalogo_v2"
CACHE = EXECUTION_ROOT / "development_fit"
SUMMARY = CACHE / "summary.json"
MANIFEST = CACHE / "manifest.json"
LOCK = CACHE / ".lock"

HASHES = {
    "plan": "6138b6b2b10fc7717de5fc90f59d804b588181e7bff942a90ad771043ecda0b9",
    "plan_audit": "6682b4c00c0bcd630a2956e048e71a1332d55fa471fef561e24265c845d6bfe7",
    "analytic_inventory": "d26aff1569114242ffda350c9fd75b9e9e3be068d83545b55fd491f242465e0c",
    "preprocessing_manifest": "8cbf08dfe42bb4668300aac1366f05791e9bd90299b5157a6738e8b6fa4785a5",
    "preprocessing_audit": "dbed02b363bf78bfb8861706834e9cfbd5a302b67814569b7a3033a84fe56b3e",
    "selection_manifest": "cfc95e446f86a181d7a05b5b0409cdd7b0d7e78ac83911c3d8633bd5a72579ca",
    "selection_audit": "069fb5cacff6356575bc1d64d415ad0aa22e03db26b4e23205120bc532f4e154",
    "environment": "a6ab3174ad3377a4918bce603f2c7f93c60237bb309dee3c9aa6f49ed3e1ca91",
    "validation_manifest": "7b5854d993bde9d5e22d8e242e841dfb57378ff2fc838743d9eeed17b6138b41",
    "validation_audit": "df32209d59110ee54d654e4ae81b88a6f4303e9c6b57939fbbadb7b6da9f504a",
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
RUNS = ("run01", "run02", "run03")
PROFILES = ("low", "medium", "high")
RAW_COLUMN_BATCH = 32
SEED = 20260901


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


def atomic_joblib(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        joblib.dump(value, temporary, compress=3, protocol=5)
        with temporary.open("rb") as stream:
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def portable(path: Path) -> str:
    return str(path.resolve().relative_to(ROOT.resolve()))


def resolve(relative_or_absolute: str) -> Path:
    path = Path(relative_or_absolute)
    return path if path.is_absolute() else ROOT / path


def reject_protected_development_path(path: Path, identity: str) -> None:
    text = f"{path}\0{identity}"
    if "run04" in text or "run05" in text:
        raise ValueError(f"split protegido em insumo de ajuste: {identity}: {path}")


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


def validate_normative() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    paths = {
        "plan": PLAN,
        "plan_audit": PLAN_AUDIT,
        "analytic_inventory": ANALYTIC_INVENTORY,
        "preprocessing_manifest": PREPROCESSING_MANIFEST,
        "preprocessing_audit": PREPROCESSING_AUDIT,
        "selection_manifest": SELECTION_MANIFEST,
        "selection_audit": SELECTION_AUDIT,
        "environment": ENVIRONMENT,
        "validation_manifest": VALIDATION_MANIFEST,
        "validation_audit": VALIDATION_AUDIT,
    }
    for name, path in paths.items():
        observed = sha(path)
        if observed != HASHES[name]:
            raise ValueError(f"hash normativo divergente: {name}: {observed}")
    plan = load(PLAN)
    inventory = load(ANALYTIC_INVENTORY)
    preprocessing = load(PREPROCESSING_MANIFEST)
    if load(PLAN_AUDIT).get("status") != "approved":
        raise ValueError("auditoria do plano de confirmação não aprovada")
    preprocessing_audit = load(PREPROCESSING_AUDIT)
    if (
        preprocessing_audit.get("status") != "approved"
        or preprocessing_audit.get("manifest_sha256") != HASHES["preprocessing_manifest"]
    ):
        raise ValueError("auditoria do pré-processamento não aprovada")
    selection_audit = load(SELECTION_AUDIT)
    if (
        selection_audit.get("status") != "approved"
        or selection_audit.get("selection_manifest_sha256")
        not in {None, HASHES["selection_manifest"]}
    ):
        raise ValueError("auditoria da seleção A2 não aprovada")
    validation_audit = load(VALIDATION_AUDIT)
    if (
        validation_audit.get("status") != "approved"
        or validation_audit.get("materialization_manifest_sha256")
        != HASHES["validation_manifest"]
        or validation_audit.get("split_protection", {}).get("run05_accessed") is not False
    ):
        raise ValueError("materialização de validação não aprovada")
    environment = load(ENVIRONMENT)
    if environment.get("status") != "ready" or environment.get("packages") != VERSIONS:
        raise ValueError("manifesto do ambiente divergente")
    observed_versions = {name: importlib.metadata.version(name) for name in VERSIONS}
    if observed_versions != VERSIONS:
        raise ValueError(f"pacotes instalados divergentes: {observed_versions}")
    if (
        preprocessing.get("status") != "completed"
        or len(preprocessing.get("samples", [])) != 756
        or preprocessing.get("validation_accessed") is not False
        or preprocessing.get("test_accessed") is not False
    ):
        raise ValueError("manifesto de pré-processamento divergente")
    if (
        inventory.get("status") != "completed"
        or inventory.get("validation_accessed") is not False
        or inventory.get("test_accessed") is not False
    ):
        raise ValueError("inventário analítico divergente")
    model = plan.get("model_contract", {})
    if (
        model.get("planned_full_reference_models") != 59
        or model.get("planned_unique_reduced_models") != 174
        or model.get("planned_maximum_distinct_models") != 233
        or model.get("run04_model_fit") is not False
    ):
        raise ValueError("contrato de modelos divergente")
    return plan, inventory, preprocessing


def expected_pair_contexts(
    plan: dict[str, Any], inventory: dict[str, Any], preprocessing: dict[str, Any]
) -> list[dict[str, Any]]:
    sample_index = {item["identity"]: item for item in preprocessing["samples"]}
    if len(sample_index) != 756:
        raise ValueError("identidades de amostra duplicadas")
    view_index = {item["predictor_view_sha256"]: item for item in inventory["predictor_views"]}
    comparisons = inventory["comparisons"]
    contexts: list[dict[str, Any]] = []
    for pair in plan["candidate_registry"]:
        if pair["status"] != "completed":
            continue
        attack_id, extractor = pair["attack_id"], pair["extractor"]
        pair_comparisons = [
            item
            for item in comparisons
            if item["attack_id"] == attack_id and item["extractor"] == extractor
        ]
        expected_cells = {
            f"{attack_id}/{extractor}/{level}/{run_id}" for level in LEVELS for run_id in RUNS
        }
        if {item["identity"] for item in pair_comparisons} != expected_cells:
            raise ValueError(f"nove células de desenvolvimento divergentes: {pair['pair_identity']}")
        view_hashes = {item["predictor_view_sha256"] for item in pair_comparisons}
        services = {item["matched_benign_service"] for item in pair_comparisons}
        if len(view_hashes) != 1 or services != {pair["matched_benign_service"]}:
            raise ValueError(f"vista ou serviço divergente: {pair['pair_identity']}")
        attack_samples = [
            f"attack/{extractor}/{attack_id}/{level}/{run_id}"
            for level in LEVELS
            for run_id in RUNS
        ]
        benign_samples = [
            f"benign/{extractor}/{pair['matched_benign_service']}/{profile}/{run_id}"
            for profile in PROFILES
            for run_id in RUNS
        ]
        sample_order = attack_samples + benign_samples
        if len(set(sample_order)) != 18 or any(identity not in sample_index for identity in sample_order):
            raise ValueError(f"18 amostras não resolvidas: {pair['pair_identity']}")
        candidates = pair["unique_candidates"]
        for candidate in candidates:
            features = candidate["model_feature_order"]
            if features != sorted(features) or canonical_sha(features) != candidate["feature_set_sha256"]:
                raise ValueError(f"candidato divergente: {pair['pair_identity']}/{candidate['candidate_id']}")
        contexts.append(
            {
                "pair": pair,
                "view": view_index[next(iter(view_hashes))],
                "samples": [sample_index[identity] for identity in sample_order],
                "attack_samples": attack_samples,
                "benign_samples": benign_samples,
            }
        )
    contexts.sort(key=lambda item: item["pair"]["pair_identity"])
    if (
        len(contexts) != 59
        or sum(len(item["pair"]["unique_candidates"]) for item in contexts) != 174
        or sum(len(item["pair"]["candidate_aliases"]) for item in contexts) != 531
    ):
        raise ValueError("registro congelado de candidatos divergente")
    return contexts


def pair_directory(pair_identity: str) -> Path:
    attack_id, extractor = pair_identity.split("/")
    return CACHE / "pairs" / attack_id / extractor


def sample_provenance(samples: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "sample_order": [item["identity"] for item in samples],
        "sample_path_by_artifact": {item["identity"]: item["sample_path"] for item in samples},
        "sample_sha256_by_artifact": {item["identity"]: item["sample_sha256"] for item in samples},
        "sample_keyset_sha256_by_artifact": {
            item["identity"]: item["sample_keyset_sha256"] for item in samples
        },
        "rows_by_artifact": {item["identity"]: int(item["sample_rows"]) for item in samples},
    }


def verify_sample_files(samples: list[dict[str, Any]], verified: set[tuple[str, str]]) -> None:
    for sample in samples:
        path = resolve(sample["sample_path"])
        reject_protected_development_path(path, sample["identity"])
        key = (str(path.resolve()), sample["sample_sha256"])
        if key in verified:
            continue
        if not path.is_file() or path.stat().st_size != sample["sample_bytes"]:
            raise ValueError(f"amostra ausente ou com tamanho divergente: {sample['identity']}")
        if sha(path, guarded=True) != sample["sample_sha256"]:
            raise ValueError(f"hash da amostra divergente: {sample['identity']}")
        verified.add(key)


def numeric_values(table: pa.Table, name: str) -> np.ndarray:
    array = table[name].combine_chunks()
    if not (
        pa.types.is_floating(array.type)
        or pa.types.is_integer(array.type)
        or pa.types.is_boolean(array.type)
    ):
        raise ValueError(f"preditor não numérico: {name}/{array.type}")
    return np.asarray(array.to_numpy(zero_copy_only=False), dtype=np.float64)


def fitted_feature_stat(
    name: str, source_type: str, values: np.ndarray, weights: np.ndarray
) -> tuple[dict[str, Any], Optional[dict[str, Any]]]:
    rows = len(values)
    if weights.shape != values.shape or not np.isfinite(weights).all() or np.any(weights <= 0):
        raise ValueError(f"pesos de casos inválidos: {name}")
    total_weight = float(weights.sum())
    null_or_nan = int(np.isnan(values).sum())
    infinite = int(np.isinf(values).sum())
    missing_mask = ~np.isfinite(values)
    missing = int(missing_mask.sum())
    missing_weight = float(weights[missing_mask].sum())
    missing_fraction = missing_weight / total_weight
    stat: dict[str, Any] = {
        "name": name,
        "source_type": source_type,
        "rows": rows,
        "total_weight": total_weight,
        "null_or_nan": null_or_nan,
        "positive_or_negative_infinity": infinite,
        "missing_after_non_finite_conversion": missing,
        "missing_weight": missing_weight,
        "missing_fraction": missing_fraction,
        "raw_row_missing_fraction": missing / rows,
    }
    if missing_fraction >= 0.99:
        stat.update({"status": "dropped", "reason": "missing_fraction_greater_or_equal_0.99"})
        return stat, None
    finite = values[~missing_mask]
    median = float(np.median(finite))
    imputed = values.copy()
    imputed[missing_mask] = median
    uniques, inverse, counts = np.unique(imputed, return_inverse=True, return_counts=True)
    dominant_count = int(counts.max())
    weighted_counts = np.bincount(inverse, weights=weights, minlength=len(uniques))
    dominant_weight = float(weighted_counts.max())
    dominant_fraction = dominant_weight / total_weight
    stat.update(
        {
            "imputation": {"strategy": "median", "value": median},
            "unique_values_after_imputation": int(len(uniques)),
            "dominant_count_after_imputation": dominant_count,
            "dominant_weight_after_imputation": dominant_weight,
            "dominant_fraction_after_imputation": dominant_fraction,
            "raw_row_dominant_fraction_after_imputation": dominant_count / rows,
        }
    )
    if len(uniques) == 1:
        stat.update({"status": "dropped", "reason": "zero_variance_after_imputation"})
    elif dominant_fraction >= 0.995:
        stat.update({"status": "dropped", "reason": "dominant_fraction_greater_or_equal_0.995"})
    else:
        stat.update({"status": "retained", "reason": None})
    indicator: Optional[dict[str, Any]] = None
    if missing and stat["status"] == "retained":
        indicator_dominant_weight = max(missing_weight, total_weight - missing_weight)
        indicator_dominant = indicator_dominant_weight / total_weight
        indicator = {
            "name": f"{name}__missing",
            "source_type": "uint8",
            "rows": rows,
            "total_weight": total_weight,
            "missing_fraction": 0.0,
            "raw_row_missing_fraction": 0.0,
            "unique_values_after_imputation": 2,
            "dominant_count_after_imputation": max(missing, rows - missing),
            "dominant_weight_after_imputation": indicator_dominant_weight,
            "dominant_fraction_after_imputation": indicator_dominant,
            "raw_row_dominant_fraction_after_imputation": max(missing, rows - missing) / rows,
            "imputation": None,
            "status": "dropped" if indicator_dominant >= 0.995 else "retained",
            "reason": "dominant_fraction_greater_or_equal_0.995"
            if indicator_dominant >= 0.995
            else None,
        }
    return stat, indicator


def transformer_valid(path: Path, context: dict[str, Any], mechanism_sha: str) -> Optional[dict[str, Any]]:
    try:
        value = load(path)
        provenance = sample_provenance(context["samples"])
        if (
            value.get("status") == "ready"
            and value.get("pair_identity") == context["pair"]["pair_identity"]
            and value.get("mechanism_sha256") == mechanism_sha
            and value.get("plan_sha256") == HASHES["plan"]
            and value.get("preprocessing_manifest_sha256") == HASHES["preprocessing_manifest"]
            and value.get("sample_sha256_by_artifact") == provenance["sample_sha256_by_artifact"]
            and value.get("sample_keyset_sha256_by_artifact")
            == provenance["sample_keyset_sha256_by_artifact"]
            and value.get("sample_order") == provenance["sample_order"]
            and value.get("validation_accessed") is False
            and value.get("test_accessed") is False
            and value.get("output_feature_order") == sorted(value.get("output_feature_order", []))
            and value.get("output_feature_columns") == len(value.get("output_feature_order", []))
            and value.get("output_feature_columns", 0) > 0
        ):
            return value
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        pass
    return None


def fit_transformer(
    context: dict[str, Any], mechanism_sha: str, verified: set[tuple[str, str]]
) -> tuple[dict[str, Any], Path]:
    directory = pair_directory(context["pair"]["pair_identity"])
    path = directory / "transformer.json"
    existing = transformer_valid(path, context, mechanism_sha)
    if existing is not None:
        return existing, path
    samples = context["samples"]
    verify_sample_files(samples, verified)
    fields = context["view"]["retained_fields"]
    names = [field["name"] for field in fields]
    if len(names) != len(set(names)) or not names:
        raise ValueError(f"vista de preditores inválida: {context['pair']['pair_identity']}")
    total_rows = sum(int(item["sample_rows"]) for item in samples)
    case_weights = np.concatenate(
        [
            np.full(
                int(sample["sample_rows"]),
                total_rows / (18 * int(sample["sample_rows"])),
                dtype=np.float64,
            )
            for sample in samples
        ]
    )
    if len(case_weights) != total_rows or not np.isclose(
        float(case_weights.sum()), float(total_rows), rtol=0.0, atol=1e-6 * total_rows
    ):
        raise ValueError(f"pesos agrupados divergentes: {context['pair']['pair_identity']}")
    statistics: list[dict[str, Any]] = []
    output_features: list[dict[str, Any]] = []
    dropped: Counter[str] = Counter()
    type_by_name = {field["name"]: field["type"] for field in fields}
    for offset in range(0, len(names), RAW_COLUMN_BATCH):
        guard()
        batch_names = names[offset : offset + RAW_COLUMN_BATCH]
        values_by_name: dict[str, list[np.ndarray]] = {name: [] for name in batch_names}
        for sample in samples:
            table = pq.read_table(resolve(sample["sample_path"]), columns=batch_names)
            if table.num_rows != int(sample["sample_rows"]):
                raise ValueError(f"linhas divergentes: {sample['identity']}")
            for name in batch_names:
                values_by_name[name].append(numeric_values(table, name))
        for name in batch_names:
            values = np.concatenate(values_by_name[name])
            if len(values) != total_rows:
                raise ValueError(f"linhas agrupadas divergentes: {name}")
            stat, indicator = fitted_feature_stat(
                name, type_by_name[name], values, case_weights
            )
            statistics.append(stat)
            if stat["status"] == "retained":
                output_features.append({"name": name, "kind": "numeric", "source": name})
            else:
                dropped[stat["reason"]] += 1
            if indicator is not None:
                statistics.append(indicator)
                if indicator["status"] == "retained":
                    output_features.append(
                        {"name": indicator["name"], "kind": "missing_indicator", "source": name}
                    )
                else:
                    dropped[indicator["reason"]] += 1
    output_features.sort(key=lambda item: item["name"])
    output_order = [item["name"] for item in output_features]
    if not output_order:
        raise ValueError(f"par sem referência completa após ajuste agrupado: {context['pair']['pair_identity']}")
    provenance = sample_provenance(samples)
    rows_by_artifact = provenance["rows_by_artifact"]
    normalized_weights = {
        identity: total_rows / (18 * rows) for identity, rows in rows_by_artifact.items()
    }
    result = {
        "schema_version": 1,
        "status": "ready",
        "pair_identity": context["pair"]["pair_identity"],
        "attack_id": context["pair"]["attack_id"],
        "family_id": context["pair"]["family_id"],
        "extractor": context["pair"]["extractor"],
        "matched_benign_service": context["pair"]["matched_benign_service"],
        "mechanism_sha256": mechanism_sha,
        "plan_sha256": HASHES["plan"],
        "analytic_inventory_sha256": HASHES["analytic_inventory"],
        "preprocessing_manifest_sha256": HASHES["preprocessing_manifest"],
        "selection_manifest_sha256": HASHES["selection_manifest"],
        "predictor_view_sha256": context["view"]["predictor_view_sha256"],
        **provenance,
        "rows": total_rows,
        "class_rows": {
            "attack": sum(rows_by_artifact[item] for item in context["attack_samples"]),
            "benign": sum(rows_by_artifact[item] for item in context["benign_samples"]),
        },
        "case_weighting": {
            "cases": 18,
            "base_row_weight": {identity: 1.0 / rows for identity, rows in rows_by_artifact.items()},
            "normalized_mean_one_row_weight": normalized_weights,
            "total_normalized_weight_per_case": total_rows / 18,
        },
        "thresholds": {
            "missing_fraction_drop_greater_or_equal": 0.99,
            "dominant_fraction_drop_greater_or_equal": 0.995,
            "zero_variance_drop": True,
            "fraction_weighting": "normalized_mean_one_equal_physical_case_total",
            "imputation_median_weighting": "unweighted_development_rows",
        },
        "raw_fields": fields,
        "input_feature_columns": len(fields),
        "feature_statistics": statistics,
        "output_features": output_features,
        "output_feature_order": output_order,
        "output_feature_columns": len(output_order),
        "dropped_feature_counts": dict(sorted(dropped.items())),
        "completed_at_utc": now(),
        "validation_accessed": False,
        "test_accessed": False,
    }
    atomic_json(path, result)
    return result, path


def matrix_digest_prefix(pair_identity: str, features: list[str]) -> hashlib._Hash:
    digest = hashlib.sha256()
    digest.update(
        canonical_bytes(
            {
                "pair_identity": pair_identity,
                "feature_order": features,
                "matrix_dtype": "<f4",
                "label_dtype": "int8",
                "weight_dtype": "<f8",
            }
        )
    )
    digest.update(b"\0")
    return digest


def build_training_matrix(
    transformer: dict[str, Any], features: list[str], matrix_path: Path
) -> tuple[np.memmap, np.ndarray, np.ndarray, str]:
    feature_index = {item["name"]: item for item in transformer["output_features"]}
    if len(features) != len(set(features)) or any(name not in feature_index for name in features):
        raise ValueError(f"atributos fora do transformador: {transformer['pair_identity']}")
    stats = {item["name"]: item for item in transformer["feature_statistics"]}
    sources = sorted({feature_index[name]["source"] for name in features})
    total_rows = int(transformer["rows"])
    matrix_path.unlink(missing_ok=True)
    X = np.lib.format.open_memmap(
        matrix_path, mode="w+", dtype=np.dtype("<f4"), shape=(total_rows, len(features))
    )
    y = np.empty(total_rows, dtype=np.int8)
    weights = np.empty(total_rows, dtype=np.dtype("<f8"))
    digest = matrix_digest_prefix(transformer["pair_identity"], features)
    cursor = 0
    for identity in transformer["sample_order"]:
        path = resolve(transformer["sample_path_by_artifact"][identity])
        reject_protected_development_path(path, identity)
        table = pq.read_table(path, columns=sources)
        rows = int(transformer["rows_by_artifact"][identity])
        if table.num_rows != rows:
            raise ValueError(f"linhas divergentes ao montar matriz: {identity}")
        arrays = {name: numeric_values(table, name) for name in sources}
        block = np.empty((rows, len(features)), dtype=np.dtype("<f4"))
        for column, name in enumerate(features):
            entry = feature_index[name]
            raw = arrays[entry["source"]]
            missing = ~np.isfinite(raw)
            if entry["kind"] == "missing_indicator":
                values = missing.astype(np.float64)
            elif entry["kind"] == "numeric":
                values = raw.copy()
                imputation = stats[entry["source"]].get("imputation")
                if not isinstance(imputation, dict) or imputation.get("strategy") != "median":
                    raise ValueError(f"imputação inválida: {transformer['pair_identity']}/{name}")
                values[missing] = float(imputation["value"])
            else:
                raise ValueError(f"tipo transformado inválido: {entry['kind']}")
            cast = np.asarray(values, dtype=np.dtype("<f4"))
            if not np.isfinite(cast).all():
                raise ValueError(f"valor não finito após transformação: {identity}/{name}")
            block[:, column] = cast
        label = 1 if identity.startswith("attack/") else 0
        weight = float(transformer["case_weighting"]["normalized_mean_one_row_weight"][identity])
        X[cursor : cursor + rows] = block
        y[cursor : cursor + rows] = label
        weights[cursor : cursor + rows] = weight
        digest.update(identity.encode())
        digest.update(b"\0")
        digest.update(np.ascontiguousarray(block).tobytes(order="C"))
        digest.update(np.full(rows, label, dtype=np.int8).tobytes(order="C"))
        digest.update(np.full(rows, weight, dtype=np.dtype("<f8")).tobytes(order="C"))
        cursor += rows
    X.flush()
    if cursor != total_rows or set(np.unique(y)) != {0, 1} or not np.isfinite(weights).all():
        raise ValueError(f"matriz de ajuste inválida: {transformer['pair_identity']}")
    return X, y, weights, digest.hexdigest()


def forest_parameters(plan: dict[str, Any]) -> dict[str, Any]:
    frozen = dict(plan["model_contract"]["parameters"])
    frozen["class_weight"] = plan["model_contract"]["class_weight"]
    expected = {
        "bootstrap": True,
        "class_weight": "balanced_subsample",
        "criterion": "gini",
        "max_depth": None,
        "max_features": "sqrt",
        "min_samples_leaf": 2,
        "min_samples_split": 2,
        "n_estimators": 300,
        "n_jobs": 4,
        "random_state": SEED,
    }
    if frozen != expected:
        raise ValueError(f"hiperparâmetros divergentes: {frozen}")
    return frozen


def model_semantic_sha(model: RandomForestClassifier) -> str:
    digest = hashlib.sha256()
    digest.update(
        canonical_bytes(
            {
                "classes": np.asarray(model.classes_).tolist(),
                "n_features_in": int(model.n_features_in_),
                "n_outputs": int(model.n_outputs_),
                "estimator_random_states": [int(item.random_state) for item in model.estimators_],
            }
        )
    )
    for estimator in model.estimators_:
        tree = estimator.tree_
        digest.update(canonical_bytes({"node_count": tree.node_count, "max_depth": tree.max_depth}))
        for name in (
            "children_left",
            "children_right",
            "feature",
            "threshold",
            "impurity",
            "n_node_samples",
            "weighted_n_node_samples",
            "value",
            "missing_go_to_left",
        ):
            array = np.ascontiguousarray(getattr(tree, name))
            digest.update(name.encode())
            digest.update(b"\0")
            digest.update(array.dtype.str.encode())
            digest.update(b"\0")
            digest.update(canonical_bytes(array.shape))
            digest.update(b"\0")
            digest.update(array.tobytes(order="C"))
    return digest.hexdigest()


def model_record_valid(
    record_path: Path,
    expected_status: str,
    expected_id: str,
    expected_features: list[str],
    transformer_sha: str,
    mechanism_sha: str,
) -> Optional[dict[str, Any]]:
    try:
        record = load(record_path)
        if (
            record.get("status") != expected_status
            or record.get("model_id") != expected_id
            or record.get("feature_order") != expected_features
            or record.get("feature_set_sha256") != canonical_sha(expected_features)
            or record.get("transformer_sha256") != transformer_sha
            or record.get("mechanism_sha256") != mechanism_sha
            or record.get("plan_sha256") != HASHES["plan"]
            or record.get("validation_rows_used_for_fit") != 0
            or record.get("validation_accessed") is not False
            or record.get("test_accessed") is not False
        ):
            return None
        if expected_status == "completed":
            model_path = resolve(record["model_path"])
            if not model_path.is_file() or sha(model_path) != record["model_sha256"]:
                return None
        return record
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def fit_model(
    plan: dict[str, Any],
    transformer: dict[str, Any],
    transformer_sha: str,
    model_id: str,
    features: list[str],
    model_path: Path,
    record_path: Path,
    mechanism_sha: str,
    progress: Callable[[str], None],
) -> dict[str, Any]:
    existing = model_record_valid(
        record_path, "completed", model_id, features, transformer_sha, mechanism_sha
    )
    if existing is not None:
        progress(f"reuse:{model_id}")
        return existing
    guard()
    matrix_path = pair_directory(transformer["pair_identity"]) / f".matrix-{model_id}.npy"
    try:
        X, y, weights, matrix_sha = build_training_matrix(transformer, features, matrix_path)
        parameters = forest_parameters(plan)
        model = RandomForestClassifier(**parameters)
        progress(f"fit:{model_id}")
        with threadpool_limits(limits=1, user_api="blas"):
            model.fit(X, y, sample_weight=weights)
        if (
            len(model.estimators_) != 300
            or int(model.n_features_in_) != len(features)
            or np.asarray(model.classes_).tolist() != [0, 1]
        ):
            raise ValueError(f"floresta ajustada divergente: {transformer['pair_identity']}/{model_id}")
        semantic_sha = model_semantic_sha(model)
        atomic_joblib(model_path, model)
        record = {
            "schema_version": 1,
            "status": "completed",
            "pair_identity": transformer["pair_identity"],
            "model_id": model_id,
            "mechanism_sha256": mechanism_sha,
            "plan_sha256": HASHES["plan"],
            "preprocessing_manifest_sha256": HASHES["preprocessing_manifest"],
            "selection_manifest_sha256": HASHES["selection_manifest"],
            "environment_sha256": HASHES["environment"],
            "transformer_sha256": transformer_sha,
            "feature_order": features,
            "feature_set_sha256": canonical_sha(features),
            "training_matrix_sha256": matrix_sha,
            "training_rows": int(len(y)),
            "class_rows": {
                "attack": int(np.sum(y == 1)),
                "benign": int(np.sum(y == 0)),
            },
            "sample_weight_sum": float(weights.sum()),
            "model_parameters": parameters,
            "model_path": portable(model_path),
            "model_sha256": sha(model_path),
            "model_bytes": model_path.stat().st_size,
            "model_semantic_sha256": semantic_sha,
            "estimators": len(model.estimators_),
            "completed_at_utc": now(),
            "development_only_fit": True,
            "validation_rows_used_for_fit": 0,
            "validation_accessed": False,
            "test_accessed": False,
        }
        atomic_json(record_path, record)
        del model, X, y, weights
        guard()
        return record
    finally:
        matrix_path.unlink(missing_ok=True)


def write_logical_record(
    path: Path,
    transformer: dict[str, Any],
    transformer_sha: str,
    candidate: dict[str, Any],
    status: str,
    mechanism_sha: str,
    missing_features: Optional[list[str]] = None,
    alias_record: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    features = candidate["model_feature_order"]
    existing = model_record_valid(
        path, status, candidate["candidate_id"], features, transformer_sha, mechanism_sha
    )
    if existing is not None:
        return existing
    value: dict[str, Any] = {
        "schema_version": 1,
        "status": status,
        "pair_identity": transformer["pair_identity"],
        "model_id": candidate["candidate_id"],
        "mechanism_sha256": mechanism_sha,
        "plan_sha256": HASHES["plan"],
        "preprocessing_manifest_sha256": HASHES["preprocessing_manifest"],
        "selection_manifest_sha256": HASHES["selection_manifest"],
        "environment_sha256": HASHES["environment"],
        "transformer_sha256": transformer_sha,
        "feature_order": features,
        "feature_set_sha256": candidate["feature_set_sha256"],
        "origin_aliases": candidate["origin_aliases"],
        "completed_at_utc": now(),
        "development_only_fit": True,
        "validation_rows_used_for_fit": 0,
        "validation_accessed": False,
        "test_accessed": False,
    }
    if status == "non_evaluable_missing_from_pooled_transformer":
        value["missing_features"] = missing_features
    elif status == "alias_of_full_reference":
        if alias_record is None:
            raise ValueError("registro completo ausente para alias")
        value.update(
            {
                "alias_of_model_id": "full_reference",
                "model_path": alias_record["model_path"],
                "model_sha256": alias_record["model_sha256"],
                "model_semantic_sha256": alias_record["model_semantic_sha256"],
                "training_matrix_sha256": alias_record["training_matrix_sha256"],
            }
        )
    else:
        raise ValueError(f"status lógico inválido: {status}")
    atomic_json(path, value)
    return value


def output_fingerprint(path: Path) -> dict[str, Any]:
    stat = path.stat()
    return {"path": portable(path), "bytes": stat.st_size, "mtime_ns": stat.st_mtime_ns}


def valid_pair_checkpoint(path: Path, context: dict[str, Any], mechanism_sha: str) -> Optional[dict[str, Any]]:
    try:
        value = load(path)
        if (
            value.get("status") != "completed"
            or value.get("pair_identity") != context["pair"]["pair_identity"]
            or value.get("mechanism_sha256") != mechanism_sha
            or value.get("plan_sha256") != HASHES["plan"]
            or value.get("candidate_records") != len(context["pair"]["unique_candidates"])
            or value.get("validation_accessed") is not False
            or value.get("test_accessed") is not False
        ):
            return None
        for fingerprint in value["file_fingerprints"]:
            target = resolve(fingerprint["path"])
            stat = target.stat()
            if stat.st_size != fingerprint["bytes"] or stat.st_mtime_ns != fingerprint["mtime_ns"]:
                return None
        return value
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def fit_pair(
    plan: dict[str, Any],
    context: dict[str, Any],
    mechanism_sha: str,
    verified: set[tuple[str, str]],
    progress: Callable[[str], None],
) -> dict[str, Any]:
    pair = context["pair"]
    directory = pair_directory(pair["pair_identity"])
    checkpoint_path = directory / "checkpoint.json"
    existing = valid_pair_checkpoint(checkpoint_path, context, mechanism_sha)
    if existing is not None:
        progress("reuse:pair")
        return existing
    directory.mkdir(parents=True, exist_ok=True)
    transformer, transformer_path = fit_transformer(context, mechanism_sha, verified)
    transformer_sha = sha(transformer_path)
    full_features = transformer["output_feature_order"]
    full_record = fit_model(
        plan,
        transformer,
        transformer_sha,
        "full_reference",
        full_features,
        directory / "models/full_reference.joblib",
        directory / "model_records/full_reference.json",
        mechanism_sha,
        progress,
    )
    candidate_records: list[dict[str, Any]] = []
    output_set = set(full_features)
    for candidate in pair["unique_candidates"]:
        candidate_id = candidate["candidate_id"]
        features = candidate["model_feature_order"]
        record_path = directory / "model_records" / f"{candidate_id}.json"
        missing = sorted(set(features) - output_set)
        if missing:
            record = write_logical_record(
                record_path,
                transformer,
                transformer_sha,
                candidate,
                "non_evaluable_missing_from_pooled_transformer",
                mechanism_sha,
                missing_features=missing,
            )
            progress(f"non_evaluable:{candidate_id}")
        elif features == full_features:
            record = write_logical_record(
                record_path,
                transformer,
                transformer_sha,
                candidate,
                "alias_of_full_reference",
                mechanism_sha,
                alias_record=full_record,
            )
            progress(f"alias:{candidate_id}")
        else:
            record = fit_model(
                plan,
                transformer,
                transformer_sha,
                candidate_id,
                features,
                directory / "models" / f"{candidate_id}.joblib",
                record_path,
                mechanism_sha,
                progress,
            )
            record["origin_aliases"] = candidate["origin_aliases"]
            atomic_json(record_path, record)
        candidate_records.append(record)
    record_paths = [directory / "model_records/full_reference.json"] + [
        directory / "model_records" / f"{item['candidate_id']}.json"
        for item in pair["unique_candidates"]
    ]
    file_paths = [transformer_path, *record_paths]
    model_paths = {
        resolve(item["model_path"])
        for item in [full_record, *candidate_records]
        if item["status"] == "completed"
    }
    file_paths.extend(sorted(model_paths))
    statuses = Counter(item["status"] for item in candidate_records)
    checkpoint = {
        "schema_version": 1,
        "status": "completed",
        "pair_identity": pair["pair_identity"],
        "attack_id": pair["attack_id"],
        "family_id": pair["family_id"],
        "extractor": pair["extractor"],
        "matched_benign_service": pair["matched_benign_service"],
        "mechanism_sha256": mechanism_sha,
        "plan_sha256": HASHES["plan"],
        "preprocessing_manifest_sha256": HASHES["preprocessing_manifest"],
        "selection_manifest_sha256": HASHES["selection_manifest"],
        "environment_sha256": HASHES["environment"],
        "transformer_path": portable(transformer_path),
        "transformer_sha256": transformer_sha,
        "sample_order": transformer["sample_order"],
        "sample_sha256_by_artifact": transformer["sample_sha256_by_artifact"],
        "rows": transformer["rows"],
        "class_rows": transformer["class_rows"],
        "full_reference_record_path": portable(record_paths[0]),
        "full_reference_record_sha256": sha(record_paths[0]),
        "candidate_record_paths": [portable(path) for path in record_paths[1:]],
        "candidate_record_sha256": {portable(path): sha(path) for path in record_paths[1:]},
        "candidate_records": len(candidate_records),
        "candidate_status_counts": dict(sorted(statuses.items())),
        "distinct_fitted_models": 1 + statuses.get("completed", 0),
        "file_fingerprints": [output_fingerprint(path) for path in sorted(file_paths)],
        "completed_at_utc": now(),
        "development_only_fit": True,
        "validation_rows_used_for_fit": 0,
        "validation_accessed": False,
        "test_accessed": False,
    }
    atomic_json(checkpoint_path, checkpoint)
    return checkpoint


def completed_pair_checkpoints(contexts: list[dict[str, Any]], mechanism_sha: str) -> list[dict[str, Any]]:
    values = []
    for context in contexts:
        path = pair_directory(context["pair"]["pair_identity"]) / "checkpoint.json"
        value = valid_pair_checkpoint(path, context, mechanism_sha)
        if value is not None:
            values.append(value)
    return values


def logical_progress(contexts: list[dict[str, Any]], mechanism_sha: str) -> tuple[int, Counter[str]]:
    completed = 0
    statuses: Counter[str] = Counter()
    for context in contexts:
        directory = pair_directory(context["pair"]["pair_identity"])
        expected = [("full_reference", ["completed"])] + [
            (
                item["candidate_id"],
                [
                    "completed",
                    "alias_of_full_reference",
                    "non_evaluable_missing_from_pooled_transformer",
                ],
            )
            for item in context["pair"]["unique_candidates"]
        ]
        for model_id, allowed in expected:
            path = directory / "model_records" / f"{model_id}.json"
            try:
                record = load(path)
                if record.get("mechanism_sha256") == mechanism_sha and record.get("status") in allowed:
                    completed += 1
                    statuses[record["status"]] += 1
            except (OSError, ValueError, json.JSONDecodeError):
                pass
    return completed, statuses


def write_summary(
    status: str,
    phase: str,
    contexts: list[dict[str, Any]],
    mechanism_sha: str,
    current_pair: Optional[str] = None,
    current_model: Optional[str] = None,
    error: Optional[str] = None,
    manifest_sha: Optional[str] = None,
) -> None:
    checkpoints = completed_pair_checkpoints(contexts, mechanism_sha)
    logical_completed, model_statuses = logical_progress(contexts, mechanism_sha)
    atomic_json(
        SUMMARY,
        {
            "schema_version": 1,
            "status": status,
            "phase": phase,
            "planned_pairs": 59,
            "completed_pairs": len(checkpoints),
            "planned_logical_model_records": 233,
            "completed_logical_model_records": logical_completed,
            "model_status_counts": dict(sorted(model_statuses.items())),
            "current_pair": current_pair,
            "current_model": current_model,
            "updated_at_utc": now(),
            "error": error,
            "manifest_sha256": manifest_sha,
            "validation_accessed": False,
            "test_accessed": False,
        },
    )


def build_manifest(contexts: list[dict[str, Any]], mechanism_sha: str) -> dict[str, Any]:
    pairs = []
    fitted_models = 0
    candidate_statuses: Counter[str] = Counter()
    total_rows = 0
    for context in contexts:
        pair_identity = context["pair"]["pair_identity"]
        checkpoint_path = pair_directory(pair_identity) / "checkpoint.json"
        checkpoint = valid_pair_checkpoint(checkpoint_path, context, mechanism_sha)
        if checkpoint is None:
            raise ValueError(f"checkpoint de par ausente: {pair_identity}")
        fitted_models += checkpoint["distinct_fitted_models"]
        candidate_statuses.update(checkpoint["candidate_status_counts"])
        total_rows += checkpoint["rows"]
        pairs.append(
            {
                "pair_identity": pair_identity,
                "checkpoint_path": portable(checkpoint_path),
                "checkpoint_sha256": sha(checkpoint_path),
                "rows": checkpoint["rows"],
                "full_reference": "completed",
                "candidate_records": checkpoint["candidate_records"],
                "candidate_status_counts": checkpoint["candidate_status_counts"],
                "distinct_fitted_models": checkpoint["distinct_fitted_models"],
            }
        )
    return {
        "schema_version": 1,
        "manifest_id": "qp4_a2_development_fit_before_run04_catalog_v2",
        "status": "completed",
        "generated_at_utc": now(),
        "mechanism": {"path": portable(SCRIPT), "sha256": mechanism_sha},
        "normative_hashes": HASHES,
        "environment_packages": VERSIONS,
        "pairs": pairs,
        "summary": {
            "completed_pairs": len(pairs),
            "full_reference_records": len(pairs),
            "candidate_records": sum(item["candidate_records"] for item in pairs),
            "candidate_status_counts": dict(sorted(candidate_statuses.items())),
            "distinct_fitted_models": fitted_models,
            "pooled_rows_across_pairs": total_rows,
        },
        "development_only_fit": True,
        "validation_rows_used_for_fit": 0,
        "validation_accessed": False,
        "test_accessed": False,
    }


def dry_run(contexts: list[dict[str, Any]]) -> int:
    rows = [sum(int(item["sample_rows"]) for item in context["samples"]) for context in contexts]
    by_extractor = Counter(context["pair"]["extractor"] for context in contexts)
    candidates_by_extractor: Counter[str] = Counter()
    for context in contexts:
        candidates_by_extractor[context["pair"]["extractor"]] += len(
            context["pair"]["unique_candidates"]
        )
    print(
        "[fit-dry-run] state=ready "
        f"pairs={len(contexts)} samples_per_pair=18 full_references={len(contexts)} "
        f"unique_candidates={sum(len(item['pair']['unique_candidates']) for item in contexts)} "
        f"maximum_distinct_models={len(contexts) + sum(len(item['pair']['unique_candidates']) for item in contexts)}"
    )
    print(
        f"[fit-dry-run] pair_rows_min={min(rows)} pair_rows_max={max(rows)} "
        f"pairs_by_extractor={dict(sorted(by_extractor.items()))} "
        f"candidates_by_extractor={dict(sorted(candidates_by_extractor.items()))}"
    )
    print("[fit-dry-run] validation_values_accessed=false run05_accessed=false")
    return 0


def smoke_test(plan: dict[str, Any]) -> int:
    rng = np.random.default_rng(SEED)
    X = rng.normal(size=(240, 5)).astype(np.float32)
    y = np.asarray([0] * 120 + [1] * 120, dtype=np.int8)
    weights = np.ones(240, dtype=np.float64)
    parameters = forest_parameters(plan)
    parameters["n_estimators"] = 3
    with threadpool_limits(limits=1, user_api="blas"):
        model = RandomForestClassifier(**parameters).fit(X, y, sample_weight=weights)
    semantic = model_semantic_sha(model)
    with tempfile.TemporaryDirectory(prefix="qp4-fit-smoke-") as directory:
        path = Path(directory) / "model.joblib"
        atomic_joblib(path, model)
        loaded = joblib.load(path)
        if model_semantic_sha(loaded) != semantic or not np.array_equal(model.predict(X), loaded.predict(X)):
            raise ValueError("round-trip joblib divergente no smoke test")
    print(f"[fit-smoke-test] state=approved rows=240 features=5 trees=3 semantic_sha256={semantic}")
    print("[fit-smoke-test] validation_values_accessed=false run05_accessed=false")
    return 0


def execute(
    plan: dict[str, Any], contexts: list[dict[str, Any]], mechanism_sha: str
) -> int:
    CACHE.mkdir(parents=True, exist_ok=True)
    verified: set[tuple[str, str]] = set()
    with LOCK.open("a+") as lock_stream:
        try:
            fcntl.flock(lock_stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("[fit] outra execução mantém o lock", file=sys.stderr)
            return 2
        current_pair: Optional[str] = None
        current_model: Optional[str] = None
        try:
            write_summary("running", "development_fit", contexts, mechanism_sha)
            for index, context in enumerate(contexts, start=1):
                current_pair = context["pair"]["pair_identity"]

                def progress(model: str) -> None:
                    nonlocal current_model
                    current_model = model
                    write_summary(
                        "running",
                        "development_fit",
                        contexts,
                        mechanism_sha,
                        current_pair=current_pair,
                        current_model=current_model,
                    )
                    print(f"[{index}/59] {current_pair} {model}", flush=True)

                guard()
                fit_pair(plan, context, mechanism_sha, verified, progress)
                print(f"[{index}/59] COMPLETED {current_pair}", flush=True)
            manifest = build_manifest(contexts, mechanism_sha)
            atomic_json(MANIFEST, manifest)
            manifest_sha = sha(MANIFEST)
            write_summary(
                "completed", "finished", contexts, mechanism_sha, manifest_sha=manifest_sha
            )
            print(
                f"[fit] status=completed pairs=59/59 logical_models=233/233 "
                f"distinct_fitted_models={manifest['summary']['distinct_fitted_models']} "
                f"manifest_sha256={manifest_sha}",
                flush=True,
            )
            return 0
        except GuardrailPause as exc:
            write_summary(
                "paused_guardrail",
                "development_fit",
                contexts,
                mechanism_sha,
                current_pair=current_pair,
                current_model=current_model,
                error=str(exc),
            )
            print(f"[fit] guardrail pause: {exc}", file=sys.stderr, flush=True)
            return 75
        except Exception as exc:
            write_summary(
                "failed",
                "development_fit",
                contexts,
                mechanism_sha,
                current_pair=current_pair,
                current_model=current_model,
                error=f"{type(exc).__name__}: {exc}",
            )
            raise


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    plan, inventory, preprocessing = validate_normative()
    contexts = expected_pair_contexts(plan, inventory, preprocessing)
    if args.dry_run:
        return dry_run(contexts)
    if args.smoke_test:
        return smoke_test(plan)
    mechanism_sha = sha(SCRIPT)
    return execute(plan, contexts, mechanism_sha)


if __name__ == "__main__":
    raise SystemExit(main())
