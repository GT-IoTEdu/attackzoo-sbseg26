#!/usr/bin/env python3
"""Audita independentemente o ajuste A2 feito somente em desenvolvimento."""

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
from collections import Counter
from pathlib import Path
from typing import Any, Optional, Sequence

import joblib
import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
from sklearn.ensemble import RandomForestClassifier
from threadpoolctl import threadpool_limits


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCRIPT = Path(__file__).resolve()
FITTER = HERE / "ajustar_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.py"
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
FIT_ROOT = EXECUTION_ROOT / "development_fit"
FIT_MANIFEST = FIT_ROOT / "manifest.json"
AUDIT_ROOT = FIT_ROOT / "audit"
SUMMARY = FIT_ROOT / "audit_summary.json"
RESULT = FIT_ROOT / "audit_result.json"
LOCK = FIT_ROOT / ".audit.lock"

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


def reject_protected_development_path(path: Path, identity: str) -> None:
    text = f"{path}\0{identity}"
    if "run04" in text or "run05" in text:
        raise ValueError(f"split protegido em insumo da auditoria: {identity}: {path}")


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
    plan, inventory, preprocessing = load(PLAN), load(ANALYTIC_INVENTORY), load(PREPROCESSING_MANIFEST)
    if load(PLAN_AUDIT).get("status") != "approved":
        raise ValueError("auditoria do plano não aprovada")
    if load(PREPROCESSING_AUDIT).get("status") != "approved":
        raise ValueError("auditoria do pré-processamento não aprovada")
    if load(SELECTION_AUDIT).get("status") != "approved":
        raise ValueError("auditoria da seleção não aprovada")
    validation_audit = load(VALIDATION_AUDIT)
    if (
        validation_audit.get("status") != "approved"
        or validation_audit.get("materialization_manifest_sha256") != HASHES["validation_manifest"]
        or validation_audit.get("split_protection", {}).get("run05_accessed") is not False
    ):
        raise ValueError("auditoria da materialização de validação divergente")
    environment = load(ENVIRONMENT)
    if environment.get("status") != "ready" or environment.get("packages") != VERSIONS:
        raise ValueError("ambiente congelado divergente")
    if {name: importlib.metadata.version(name) for name in VERSIONS} != VERSIONS:
        raise ValueError("versões instaladas divergentes")
    if (
        preprocessing.get("status") != "completed"
        or len(preprocessing.get("samples", [])) != 756
        or preprocessing.get("validation_accessed") is not False
        or preprocessing.get("test_accessed") is not False
    ):
        raise ValueError("manifesto de pré-processamento divergente")
    return plan, inventory, preprocessing


def expected_pair_contexts(
    plan: dict[str, Any], inventory: dict[str, Any], preprocessing: dict[str, Any]
) -> list[dict[str, Any]]:
    sample_index = {item["identity"]: item for item in preprocessing["samples"]}
    view_index = {item["predictor_view_sha256"]: item for item in inventory["predictor_views"]}
    contexts: list[dict[str, Any]] = []
    for pair in plan["candidate_registry"]:
        if pair["status"] != "completed":
            continue
        attack_id, extractor = pair["attack_id"], pair["extractor"]
        comparisons = [
            item
            for item in inventory["comparisons"]
            if item["attack_id"] == attack_id and item["extractor"] == extractor
        ]
        expected_cells = {
            f"{attack_id}/{extractor}/{level}/{run_id}" for level in LEVELS for run_id in RUNS
        }
        if {item["identity"] for item in comparisons} != expected_cells:
            raise ValueError(f"células divergentes: {pair['pair_identity']}")
        view_hashes = {item["predictor_view_sha256"] for item in comparisons}
        if len(view_hashes) != 1:
            raise ValueError(f"vista divergente: {pair['pair_identity']}")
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
        identities = attack_samples + benign_samples
        if len(set(identities)) != 18 or any(identity not in sample_index for identity in identities):
            raise ValueError(f"amostras divergentes: {pair['pair_identity']}")
        for candidate in pair["unique_candidates"]:
            features = candidate["model_feature_order"]
            if features != sorted(features) or canonical_sha(features) != candidate["feature_set_sha256"]:
                raise ValueError(f"candidato divergente: {pair['pair_identity']}/{candidate['candidate_id']}")
        contexts.append(
            {
                "pair": pair,
                "view": view_index[next(iter(view_hashes))],
                "samples": [sample_index[identity] for identity in identities],
                "attack_samples": attack_samples,
                "benign_samples": benign_samples,
            }
        )
    contexts.sort(key=lambda item: item["pair"]["pair_identity"])
    if len(contexts) != 59 or sum(len(item["pair"]["unique_candidates"]) for item in contexts) != 174:
        raise ValueError("registro de pares divergente")
    return contexts


def pair_directory(pair_identity: str) -> Path:
    attack_id, extractor = pair_identity.split("/")
    return FIT_ROOT / "pairs" / attack_id / extractor


def checkpoint_path(pair_identity: str) -> Path:
    attack_id, extractor = pair_identity.split("/")
    return AUDIT_ROOT / "checkpoints" / attack_id / f"{extractor}.json"


def verify_fit_manifest(contexts: list[dict[str, Any]]) -> tuple[dict[str, Any], str, str]:
    manifest = load(FIT_MANIFEST)
    manifest_sha = sha(FIT_MANIFEST)
    if (
        manifest.get("status") != "completed"
        or manifest.get("manifest_id") != "qp4_a2_development_fit_before_run04_catalog_v2"
        or manifest.get("normative_hashes") != HASHES
        or manifest.get("validation_rows_used_for_fit") != 0
        or manifest.get("validation_accessed") is not False
        or manifest.get("test_accessed") is not False
        or len(manifest.get("pairs", [])) != 59
    ):
        raise ValueError("manifesto do ajuste de desenvolvimento divergente")
    fitter_sha = sha(FITTER)
    if manifest.get("mechanism") != {"path": portable(FITTER), "sha256": fitter_sha}:
        raise ValueError("mecanismo de ajuste diverge do manifesto")
    expected_pairs = [item["pair"]["pair_identity"] for item in contexts]
    if [item["pair_identity"] for item in manifest["pairs"]] != expected_pairs:
        raise ValueError("pares do manifesto divergentes")
    candidate_statuses: Counter[str] = Counter()
    fitted_models = 0
    pooled_rows = 0
    for record, context in zip(manifest["pairs"], contexts):
        path = pair_directory(context["pair"]["pair_identity"]) / "checkpoint.json"
        if record["checkpoint_path"] != portable(path) or sha(path) != record["checkpoint_sha256"]:
            raise ValueError(f"checkpoint diverge do manifesto: {record['pair_identity']}")
        checkpoint = load(path)
        expected_record = {
            "pair_identity": checkpoint["pair_identity"],
            "checkpoint_path": portable(path),
            "checkpoint_sha256": sha(path),
            "rows": checkpoint["rows"],
            "full_reference": "completed",
            "candidate_records": checkpoint["candidate_records"],
            "candidate_status_counts": checkpoint["candidate_status_counts"],
            "distinct_fitted_models": checkpoint["distinct_fitted_models"],
        }
        if record != expected_record:
            raise ValueError(f"registro resumido divergente: {record['pair_identity']}")
        candidate_statuses.update(checkpoint["candidate_status_counts"])
        fitted_models += checkpoint["distinct_fitted_models"]
        pooled_rows += checkpoint["rows"]
    expected_summary = {
        "completed_pairs": 59,
        "full_reference_records": 59,
        "candidate_records": 174,
        "candidate_status_counts": dict(sorted(candidate_statuses.items())),
        "distinct_fitted_models": fitted_models,
        "pooled_rows_across_pairs": pooled_rows,
    }
    if manifest.get("summary") != expected_summary:
        raise ValueError("resumo do manifesto de ajuste divergente")
    return manifest, manifest_sha, fitter_sha


def verify_samples(context: dict[str, Any], verified: set[tuple[str, str]]) -> None:
    for sample in context["samples"]:
        path = resolve(sample["sample_path"])
        reject_protected_development_path(path, sample["identity"])
        key = (str(path.resolve()), sample["sample_sha256"])
        if key in verified:
            continue
        if (
            not path.is_file()
            or path.stat().st_size != sample["sample_bytes"]
            or sha(path, guarded=True) != sample["sample_sha256"]
        ):
            raise ValueError(f"amostra divergente: {sample['identity']}")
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


def independent_feature_stat(
    name: str, source_type: str, values: np.ndarray, weights: np.ndarray
) -> tuple[dict[str, Any], Optional[dict[str, Any]]]:
    rows = values.size
    if weights.shape != values.shape or not np.isfinite(weights).all() or np.any(weights <= 0):
        raise ValueError(f"pesos de casos inválidos: {name}")
    total_weight = float(np.sum(weights))
    missing_mask = np.logical_not(np.isfinite(values))
    missing = int(np.count_nonzero(missing_mask))
    missing_weight = float(np.sum(weights[missing_mask]))
    missing_fraction = missing_weight / total_weight
    stat: dict[str, Any] = {
        "name": name,
        "source_type": source_type,
        "rows": rows,
        "total_weight": total_weight,
        "null_or_nan": int(np.count_nonzero(np.isnan(values))),
        "positive_or_negative_infinity": int(np.count_nonzero(np.isinf(values))),
        "missing_after_non_finite_conversion": missing,
        "missing_weight": missing_weight,
        "missing_fraction": missing_fraction,
        "raw_row_missing_fraction": missing / rows,
    }
    if missing_fraction >= 0.99:
        stat.update({"status": "dropped", "reason": "missing_fraction_greater_or_equal_0.99"})
        return stat, None
    finite = values[np.isfinite(values)]
    median = float(np.median(finite))
    filled = np.where(missing_mask, median, values)
    unique, inverse, counts = np.unique(filled, return_inverse=True, return_counts=True)
    dominant_count = int(np.max(counts))
    weighted_counts = np.bincount(inverse, weights=weights, minlength=len(unique))
    dominant_weight = float(np.max(weighted_counts))
    dominant_fraction = dominant_weight / total_weight
    stat.update(
        {
            "imputation": {"strategy": "median", "value": median},
            "unique_values_after_imputation": int(counts.size),
            "dominant_count_after_imputation": dominant_count,
            "dominant_weight_after_imputation": dominant_weight,
            "dominant_fraction_after_imputation": dominant_fraction,
            "raw_row_dominant_fraction_after_imputation": dominant_count / rows,
        }
    )
    if counts.size == 1:
        stat.update({"status": "dropped", "reason": "zero_variance_after_imputation"})
    elif dominant_fraction >= 0.995:
        stat.update({"status": "dropped", "reason": "dominant_fraction_greater_or_equal_0.995"})
    else:
        stat.update({"status": "retained", "reason": None})
    indicator: Optional[dict[str, Any]] = None
    if missing and stat["status"] == "retained":
        dominant = max(missing, rows - missing)
        dominant_weight = max(missing_weight, total_weight - missing_weight)
        fraction = dominant_weight / total_weight
        indicator = {
            "name": f"{name}__missing",
            "source_type": "uint8",
            "rows": rows,
            "total_weight": total_weight,
            "missing_fraction": 0.0,
            "raw_row_missing_fraction": 0.0,
            "unique_values_after_imputation": 2,
            "dominant_count_after_imputation": dominant,
            "dominant_weight_after_imputation": dominant_weight,
            "dominant_fraction_after_imputation": fraction,
            "raw_row_dominant_fraction_after_imputation": dominant / rows,
            "imputation": None,
            "status": "dropped" if fraction >= 0.995 else "retained",
            "reason": "dominant_fraction_greater_or_equal_0.995" if fraction >= 0.995 else None,
        }
    return stat, indicator


def reconstruct_transformer(context: dict[str, Any]) -> dict[str, Any]:
    samples = context["samples"]
    fields = context["view"]["retained_fields"]
    names = [field["name"] for field in fields]
    type_by_name = {field["name"]: field["type"] for field in fields}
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
    output: list[dict[str, Any]] = []
    dropped: Counter[str] = Counter()
    for offset in range(0, len(names), RAW_COLUMN_BATCH):
        guard()
        selected = names[offset : offset + RAW_COLUMN_BATCH]
        columns: dict[str, list[np.ndarray]] = {name: [] for name in selected}
        for sample in samples:
            table = pq.read_table(resolve(sample["sample_path"]), columns=selected)
            if table.num_rows != int(sample["sample_rows"]):
                raise ValueError(f"linhas divergentes: {sample['identity']}")
            for name in selected:
                columns[name].append(numeric_values(table, name))
        for name in selected:
            stat, indicator = independent_feature_stat(
                name, type_by_name[name], np.concatenate(columns[name]), case_weights
            )
            statistics.append(stat)
            if stat["status"] == "retained":
                output.append({"name": name, "kind": "numeric", "source": name})
            else:
                dropped[stat["reason"]] += 1
            if indicator is not None:
                statistics.append(indicator)
                if indicator["status"] == "retained":
                    output.append(
                        {"name": indicator["name"], "kind": "missing_indicator", "source": name}
                    )
                else:
                    dropped[indicator["reason"]] += 1
    output.sort(key=lambda item: item["name"])
    rows_by_artifact = {item["identity"]: int(item["sample_rows"]) for item in samples}
    return {
        "predictor_view_sha256": context["view"]["predictor_view_sha256"],
        "sample_order": [item["identity"] for item in samples],
        "sample_path_by_artifact": {item["identity"]: item["sample_path"] for item in samples},
        "sample_sha256_by_artifact": {item["identity"]: item["sample_sha256"] for item in samples},
        "sample_keyset_sha256_by_artifact": {
            item["identity"]: item["sample_keyset_sha256"] for item in samples
        },
        "rows_by_artifact": rows_by_artifact,
        "rows": total_rows,
        "class_rows": {
            "attack": sum(rows_by_artifact[item] for item in context["attack_samples"]),
            "benign": sum(rows_by_artifact[item] for item in context["benign_samples"]),
        },
        "case_weighting": {
            "cases": 18,
            "base_row_weight": {identity: 1.0 / rows for identity, rows in rows_by_artifact.items()},
            "normalized_mean_one_row_weight": {
                identity: total_rows / (18 * rows) for identity, rows in rows_by_artifact.items()
            },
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
        "output_features": output,
        "output_feature_order": [item["name"] for item in output],
        "output_feature_columns": len(output),
        "dropped_feature_counts": dict(sorted(dropped.items())),
    }


def compare_transformer(
    context: dict[str, Any], fitter_sha: str, verified: set[tuple[str, str]]
) -> tuple[dict[str, Any], Path, str]:
    verify_samples(context, verified)
    pair_identity = context["pair"]["pair_identity"]
    path = pair_directory(pair_identity) / "transformer.json"
    transformer = load(path)
    if (
        transformer.get("status") != "ready"
        or transformer.get("pair_identity") != pair_identity
        or transformer.get("attack_id") != context["pair"]["attack_id"]
        or transformer.get("family_id") != context["pair"]["family_id"]
        or transformer.get("extractor") != context["pair"]["extractor"]
        or transformer.get("matched_benign_service")
        != context["pair"]["matched_benign_service"]
        or transformer.get("mechanism_sha256") != fitter_sha
        or transformer.get("plan_sha256") != HASHES["plan"]
        or transformer.get("analytic_inventory_sha256") != HASHES["analytic_inventory"]
        or transformer.get("preprocessing_manifest_sha256")
        != HASHES["preprocessing_manifest"]
        or transformer.get("selection_manifest_sha256") != HASHES["selection_manifest"]
        or transformer.get("validation_accessed") is not False
        or transformer.get("test_accessed") is not False
    ):
        raise ValueError(f"cabeçalho do transformador divergente: {pair_identity}")
    expected = reconstruct_transformer(context)
    for key, value in expected.items():
        if transformer.get(key) != value:
            raise ValueError(f"transformador divergente: {pair_identity}/{key}")
    if not expected["output_feature_order"]:
        raise ValueError(f"transformador agrupado vazio: {pair_identity}")
    return transformer, path, sha(path)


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


def reconstruct_matrix(
    transformer: dict[str, Any], features: list[str], matrix_path: Path
) -> tuple[np.memmap, np.ndarray, np.ndarray, str]:
    feature_index = {item["name"]: item for item in transformer["output_features"]}
    if len(features) != len(set(features)) or any(name not in feature_index for name in features):
        raise ValueError(f"atributos ausentes no transformador: {transformer['pair_identity']}")
    stats = {item["name"]: item for item in transformer["feature_statistics"]}
    sources = sorted({feature_index[name]["source"] for name in features})
    rows_total = int(transformer["rows"])
    matrix_path.parent.mkdir(parents=True, exist_ok=True)
    matrix_path.unlink(missing_ok=True)
    X = np.lib.format.open_memmap(
        matrix_path, mode="w+", dtype=np.dtype("<f4"), shape=(rows_total, len(features))
    )
    y = np.empty(rows_total, dtype=np.int8)
    weights = np.empty(rows_total, dtype=np.dtype("<f8"))
    digest = matrix_digest_prefix(transformer["pair_identity"], features)
    cursor = 0
    for identity in transformer["sample_order"]:
        path = resolve(transformer["sample_path_by_artifact"][identity])
        reject_protected_development_path(path, identity)
        table = pq.read_table(path, columns=sources)
        rows = int(transformer["rows_by_artifact"][identity])
        if table.num_rows != rows:
            raise ValueError(f"linhas divergentes: {identity}")
        arrays = {name: numeric_values(table, name) for name in sources}
        block = np.empty((rows, len(features)), dtype=np.dtype("<f4"))
        for column, name in enumerate(features):
            entry = feature_index[name]
            raw = arrays[entry["source"]]
            missing = np.logical_not(np.isfinite(raw))
            if entry["kind"] == "missing_indicator":
                transformed = missing.astype(np.float64)
            elif entry["kind"] == "numeric":
                transformed = np.where(
                    missing, float(stats[entry["source"]]["imputation"]["value"]), raw
                )
            else:
                raise ValueError(f"tipo transformado inválido: {entry['kind']}")
            cast = np.asarray(transformed, dtype=np.dtype("<f4"))
            if not np.isfinite(cast).all():
                raise ValueError(f"não finito após transformação: {identity}/{name}")
            block[:, column] = cast
        label = int(identity.startswith("attack/"))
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
    if cursor != rows_total:
        raise ValueError(f"matriz incompleta: {transformer['pair_identity']}")
    return X, y, weights, digest.hexdigest()


def forest_parameters(plan: dict[str, Any]) -> dict[str, Any]:
    result = dict(plan["model_contract"]["parameters"])
    result["class_weight"] = plan["model_contract"]["class_weight"]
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
    if result != expected:
        raise ValueError("hiperparâmetros divergentes")
    return result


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


def audit_completed_model(
    plan: dict[str, Any],
    transformer: dict[str, Any],
    transformer_sha: str,
    record_path: Path,
    expected_id: str,
    expected_features: list[str],
    fitter_sha: str,
) -> dict[str, Any]:
    record = load(record_path)
    if (
        record.get("status") != "completed"
        or record.get("model_id") != expected_id
        or record.get("pair_identity") != transformer["pair_identity"]
        or record.get("mechanism_sha256") != fitter_sha
        or record.get("plan_sha256") != HASHES["plan"]
        or record.get("preprocessing_manifest_sha256") != HASHES["preprocessing_manifest"]
        or record.get("selection_manifest_sha256") != HASHES["selection_manifest"]
        or record.get("environment_sha256") != HASHES["environment"]
        or record.get("transformer_sha256") != transformer_sha
        or record.get("feature_order") != expected_features
        or record.get("feature_set_sha256") != canonical_sha(expected_features)
        or record.get("model_parameters") != forest_parameters(plan)
        or record.get("training_rows") != transformer["rows"]
        or record.get("class_rows") != transformer["class_rows"]
        or not np.isclose(
            float(record.get("sample_weight_sum", -1.0)),
            float(transformer["rows"]),
            rtol=0.0,
            atol=1e-6 * float(transformer["rows"]),
        )
        or record.get("development_only_fit") is not True
        or record.get("validation_rows_used_for_fit") != 0
        or record.get("validation_accessed") is not False
        or record.get("test_accessed") is not False
    ):
        raise ValueError(f"registro de modelo divergente: {transformer['pair_identity']}/{expected_id}")
    model_path = resolve(record["model_path"])
    if (
        not model_path.is_file()
        or model_path.stat().st_size != record["model_bytes"]
        or sha(model_path, guarded=True) != record["model_sha256"]
    ):
        raise ValueError(f"arquivo de modelo divergente: {transformer['pair_identity']}/{expected_id}")
    persisted = joblib.load(model_path)
    if not isinstance(persisted, RandomForestClassifier):
        raise ValueError(f"classe de modelo divergente: {transformer['pair_identity']}/{expected_id}")
    persisted_parameters = persisted.get_params(deep=False)
    if any(persisted_parameters.get(key) != value for key, value in forest_parameters(plan).items()):
        raise ValueError(f"parâmetros persistidos divergentes: {transformer['pair_identity']}/{expected_id}")
    persisted_semantic = model_semantic_sha(persisted)
    if (
        persisted_semantic != record["model_semantic_sha256"]
        or len(persisted.estimators_) != 300
        or int(persisted.n_features_in_) != len(expected_features)
        or np.asarray(persisted.classes_).tolist() != [0, 1]
    ):
        raise ValueError(f"semântica persistida divergente: {transformer['pair_identity']}/{expected_id}")
    matrix_path = AUDIT_ROOT / "work" / transformer["pair_identity"] / f"{expected_id}.npy"
    try:
        X, y, weights, matrix_sha = reconstruct_matrix(transformer, expected_features, matrix_path)
        if matrix_sha != record["training_matrix_sha256"]:
            raise ValueError(f"matriz de ajuste divergente: {transformer['pair_identity']}/{expected_id}")
        expected_weight = float(transformer["rows"])
        if not np.isclose(float(weights.sum()), expected_weight, rtol=0.0, atol=1e-6 * expected_weight):
            raise ValueError(f"pesos divergentes: {transformer['pair_identity']}/{expected_id}")
        independent = RandomForestClassifier(**forest_parameters(plan))
        with threadpool_limits(limits=1, user_api="blas"):
            independent.fit(X, y, sample_weight=weights)
        independent_semantic = model_semantic_sha(independent)
        if independent_semantic != persisted_semantic:
            raise ValueError(f"reajuste independente divergente: {transformer['pair_identity']}/{expected_id}")
        del independent, persisted, X, y, weights
        guard()
        return {
            "model_id": expected_id,
            "status": "approved",
            "feature_set_sha256": record["feature_set_sha256"],
            "training_matrix_sha256": matrix_sha,
            "model_sha256": record["model_sha256"],
            "model_semantic_sha256": persisted_semantic,
        }
    finally:
        matrix_path.unlink(missing_ok=True)


def audit_logical_candidate(
    candidate: dict[str, Any],
    record_path: Path,
    expected_status: str,
    transformer: dict[str, Any],
    transformer_sha: str,
    fitter_sha: str,
    full_record: dict[str, Any],
    missing: list[str],
) -> dict[str, Any]:
    record = load(record_path)
    if (
        record.get("status") != expected_status
        or record.get("model_id") != candidate["candidate_id"]
        or record.get("pair_identity") != transformer["pair_identity"]
        or record.get("mechanism_sha256") != fitter_sha
        or record.get("plan_sha256") != HASHES["plan"]
        or record.get("preprocessing_manifest_sha256") != HASHES["preprocessing_manifest"]
        or record.get("selection_manifest_sha256") != HASHES["selection_manifest"]
        or record.get("environment_sha256") != HASHES["environment"]
        or record.get("transformer_sha256") != transformer_sha
        or record.get("feature_order") != candidate["model_feature_order"]
        or record.get("feature_set_sha256") != candidate["feature_set_sha256"]
        or record.get("origin_aliases") != candidate["origin_aliases"]
        or record.get("development_only_fit") is not True
        or record.get("validation_rows_used_for_fit") != 0
        or record.get("validation_accessed") is not False
        or record.get("test_accessed") is not False
    ):
        raise ValueError(
            f"registro lógico divergente: {transformer['pair_identity']}/{candidate['candidate_id']}"
        )
    if expected_status == "non_evaluable_missing_from_pooled_transformer":
        if record.get("missing_features") != missing:
            raise ValueError(f"atributos ausentes divergentes: {candidate['candidate_id']}")
    elif expected_status == "alias_of_full_reference":
        for key in (
            "model_path",
            "model_sha256",
            "model_semantic_sha256",
            "training_matrix_sha256",
        ):
            if record.get(key) != full_record.get(key):
                raise ValueError(f"alias divergente: {candidate['candidate_id']}/{key}")
        if record.get("alias_of_model_id") != "full_reference":
            raise ValueError(f"alvo do alias divergente: {candidate['candidate_id']}")
    return {
        "model_id": candidate["candidate_id"],
        "status": "approved",
        "logical_status": expected_status,
        "feature_set_sha256": candidate["feature_set_sha256"],
    }


def output_fingerprint(path: Path) -> dict[str, Any]:
    stat = path.stat()
    return {"path": portable(path), "bytes": stat.st_size, "mtime_ns": stat.st_mtime_ns}


def valid_audit_checkpoint(
    path: Path, context: dict[str, Any], auditor_sha: str, fit_manifest_sha: str
) -> Optional[dict[str, Any]]:
    try:
        value = load(path)
        pair_cp = pair_directory(context["pair"]["pair_identity"]) / "checkpoint.json"
        if (
            value.get("status") != "approved"
            or value.get("pair_identity") != context["pair"]["pair_identity"]
            or value.get("auditor_sha256") != auditor_sha
            or value.get("fit_manifest_sha256") != fit_manifest_sha
            or value.get("pair_checkpoint_sha256") != sha(pair_cp)
            or value.get("errors") != []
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


def audit_pair(
    plan: dict[str, Any],
    context: dict[str, Any],
    fitter_sha: str,
    fit_manifest_sha: str,
    auditor_sha: str,
    verified: set[tuple[str, str]],
) -> dict[str, Any]:
    pair = context["pair"]
    audit_path = checkpoint_path(pair["pair_identity"])
    existing = valid_audit_checkpoint(audit_path, context, auditor_sha, fit_manifest_sha)
    if existing is not None:
        return existing
    pair_dir = pair_directory(pair["pair_identity"])
    pair_cp_path = pair_dir / "checkpoint.json"
    pair_cp = load(pair_cp_path)
    if (
        pair_cp.get("status") != "completed"
        or pair_cp.get("mechanism_sha256") != fitter_sha
        or pair_cp.get("plan_sha256") != HASHES["plan"]
        or pair_cp.get("preprocessing_manifest_sha256") != HASHES["preprocessing_manifest"]
        or pair_cp.get("selection_manifest_sha256") != HASHES["selection_manifest"]
        or pair_cp.get("environment_sha256") != HASHES["environment"]
        or pair_cp.get("candidate_records") != len(pair["unique_candidates"])
        or pair_cp.get("development_only_fit") is not True
        or pair_cp.get("validation_rows_used_for_fit") != 0
        or pair_cp.get("validation_accessed") is not False
        or pair_cp.get("test_accessed") is not False
    ):
        raise ValueError(f"checkpoint do par divergente: {pair['pair_identity']}")
    transformer, transformer_path, transformer_sha = compare_transformer(
        context, fitter_sha, verified
    )
    if (
        pair_cp.get("transformer_path") != portable(transformer_path)
        or pair_cp.get("transformer_sha256") != transformer_sha
        or pair_cp.get("sample_order") != transformer["sample_order"]
        or pair_cp.get("sample_sha256_by_artifact") != transformer["sample_sha256_by_artifact"]
        or pair_cp.get("rows") != transformer["rows"]
        or pair_cp.get("class_rows") != transformer["class_rows"]
    ):
        raise ValueError(f"hash do transformador divergente: {pair['pair_identity']}")
    full_path = pair_dir / "model_records/full_reference.json"
    expected_candidate_paths = [
        pair_dir / "model_records" / f"{candidate['candidate_id']}.json"
        for candidate in pair["unique_candidates"]
    ]
    if (
        pair_cp.get("full_reference_record_path") != portable(full_path)
        or pair_cp.get("full_reference_record_sha256") != sha(full_path)
        or pair_cp.get("candidate_record_paths")
        != [portable(path) for path in expected_candidate_paths]
        or pair_cp.get("candidate_record_sha256")
        != {portable(path): sha(path) for path in expected_candidate_paths}
    ):
        raise ValueError(f"vínculos dos registros divergentes: {pair['pair_identity']}")
    full_audit = audit_completed_model(
        plan,
        transformer,
        transformer_sha,
        full_path,
        "full_reference",
        transformer["output_feature_order"],
        fitter_sha,
    )
    full_record = load(full_path)
    candidate_audits = []
    output_set = set(transformer["output_feature_order"])
    logical_statuses: Counter[str] = Counter()
    file_paths = [pair_cp_path, transformer_path, full_path, resolve(full_record["model_path"])]
    for candidate, candidate_path in zip(pair["unique_candidates"], expected_candidate_paths):
        file_paths.append(candidate_path)
        features = candidate["model_feature_order"]
        missing = sorted(set(features) - output_set)
        if missing:
            expected_status = "non_evaluable_missing_from_pooled_transformer"
            audited = audit_logical_candidate(
                candidate,
                candidate_path,
                expected_status,
                transformer,
                transformer_sha,
                fitter_sha,
                full_record,
                missing,
            )
        elif features == transformer["output_feature_order"]:
            expected_status = "alias_of_full_reference"
            audited = audit_logical_candidate(
                candidate,
                candidate_path,
                expected_status,
                transformer,
                transformer_sha,
                fitter_sha,
                full_record,
                [],
            )
        else:
            expected_status = "completed"
            audited = audit_completed_model(
                plan,
                transformer,
                transformer_sha,
                candidate_path,
                candidate["candidate_id"],
                features,
                fitter_sha,
            )
            model_record = load(candidate_path)
            if model_record.get("origin_aliases") != candidate["origin_aliases"]:
                raise ValueError(f"aliases de origem divergentes: {candidate['candidate_id']}")
            file_paths.append(resolve(model_record["model_path"]))
        logical_statuses[expected_status] += 1
        candidate_audits.append(audited)
    if pair_cp.get("candidate_status_counts") != dict(sorted(logical_statuses.items())):
        raise ValueError(f"contagens de candidatos divergentes: {pair['pair_identity']}")
    if pair_cp.get("distinct_fitted_models") != 1 + logical_statuses.get("completed", 0):
        raise ValueError(f"contagem de modelos ajustados divergente: {pair['pair_identity']}")
    fitter_files = [transformer_path, full_path, *expected_candidate_paths]
    fitter_files.extend(
        resolve(load(path)["model_path"])
        for path in [full_path, *expected_candidate_paths]
        if load(path)["status"] == "completed"
    )
    expected_fitter_fingerprints = [output_fingerprint(path) for path in sorted(set(fitter_files))]
    if pair_cp.get("file_fingerprints") != expected_fitter_fingerprints:
        raise ValueError(f"fingerprints do checkpoint divergentes: {pair['pair_identity']}")
    checkpoint = {
        "schema_version": 1,
        "status": "approved",
        "pair_identity": pair["pair_identity"],
        "audited_at_utc": now(),
        "auditor_sha256": auditor_sha,
        "fitter_sha256": fitter_sha,
        "fit_manifest_sha256": fit_manifest_sha,
        "pair_checkpoint_sha256": sha(pair_cp_path),
        "transformer_sha256": transformer_sha,
        "full_reference": full_audit,
        "candidates": candidate_audits,
        "candidate_status_counts": dict(sorted(logical_statuses.items())),
        "file_fingerprints": [output_fingerprint(path) for path in sorted(set(file_paths))],
        "errors": [],
        "development_only_fit": True,
        "validation_values_accessed": False,
        "run05_accessed": False,
    }
    atomic_json(audit_path, checkpoint)
    return checkpoint


def completed_checkpoints(
    contexts: list[dict[str, Any]], auditor_sha: str, fit_manifest_sha: str
) -> list[dict[str, Any]]:
    result = []
    for context in contexts:
        value = valid_audit_checkpoint(
            checkpoint_path(context["pair"]["pair_identity"]), context, auditor_sha, fit_manifest_sha
        )
        if value is not None:
            result.append(value)
    return result


def write_summary(
    status: str,
    phase: str,
    contexts: list[dict[str, Any]],
    auditor_sha: str,
    fit_manifest_sha: str,
    current_pair: Optional[str] = None,
    error: Optional[str] = None,
    result_sha: Optional[str] = None,
) -> None:
    checkpoints = completed_checkpoints(contexts, auditor_sha, fit_manifest_sha)
    atomic_json(
        SUMMARY,
        {
            "schema_version": 1,
            "status": status,
            "phase": phase,
            "planned_pairs": 59,
            "completed_pairs": len(checkpoints),
            "approved_pairs": sum(item["status"] == "approved" for item in checkpoints),
            "rejected_pairs": sum(item["status"] != "approved" for item in checkpoints),
            "current_pair": current_pair,
            "updated_at_utc": now(),
            "error": error,
            "result_sha256": result_sha,
            "validation_values_accessed": False,
            "run05_accessed": False,
        },
    )


def build_result(
    contexts: list[dict[str, Any]],
    auditor_sha: str,
    fitter_sha: str,
    fit_manifest_sha: str,
) -> dict[str, Any]:
    records = []
    statuses: Counter[str] = Counter()
    for context in contexts:
        path = checkpoint_path(context["pair"]["pair_identity"])
        checkpoint = valid_audit_checkpoint(path, context, auditor_sha, fit_manifest_sha)
        if checkpoint is None:
            raise ValueError(f"auditoria ausente: {context['pair']['pair_identity']}")
        statuses.update(checkpoint["candidate_status_counts"])
        records.append(
            {
                "pair_identity": checkpoint["pair_identity"],
                "status": checkpoint["status"],
                "checkpoint_path": portable(path),
                "checkpoint_sha256": sha(path),
                "transformer_sha256": checkpoint["transformer_sha256"],
                "full_reference_model_semantic_sha256": checkpoint["full_reference"][
                    "model_semantic_sha256"
                ],
                "candidate_records": len(checkpoint["candidates"]),
                "candidate_status_counts": checkpoint["candidate_status_counts"],
            }
        )
    return {
        "schema_version": 1,
        "audit_id": "qp4_a2_development_fit_before_run04_catalog_v2_audit",
        "status": "approved",
        "audited_at_utc": now(),
        "auditor": {"path": portable(SCRIPT), "sha256": auditor_sha},
        "fitter_sha256": fitter_sha,
        "fit_manifest_sha256": fit_manifest_sha,
        "normative_hashes": HASHES,
        "expected_pairs": 59,
        "audited_pairs": len(records),
        "approved_pairs": len(records),
        "rejected_pairs": 0,
        "candidate_records": 174,
        "candidate_status_counts": dict(sorted(statuses.items())),
        "records": records,
        "errors": [],
        "development_only_fit": True,
        "validation_values_accessed": False,
        "run05_accessed": False,
    }


def dry_run(contexts: list[dict[str, Any]]) -> int:
    print(
        f"[fit-audit-dry-run] state=ready pairs={len(contexts)} "
        f"full_references={len(contexts)} candidates={sum(len(item['pair']['unique_candidates']) for item in contexts)}"
    )
    print("[fit-audit-dry-run] independent_refit=true validation_values_accessed=false run05_accessed=false")
    return 0


def execute(
    plan: dict[str, Any],
    contexts: list[dict[str, Any]],
    fitter_sha: str,
    fit_manifest_sha: str,
    auditor_sha: str,
) -> int:
    FIT_ROOT.mkdir(parents=True, exist_ok=True)
    verified: set[tuple[str, str]] = set()
    with LOCK.open("a+") as lock_stream:
        try:
            fcntl.flock(lock_stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("[fit-audit] outra execução mantém o lock", file=sys.stderr)
            return 2
        current_pair: Optional[str] = None
        try:
            write_summary("running", "independent_refit", contexts, auditor_sha, fit_manifest_sha)
            for index, context in enumerate(contexts, start=1):
                current_pair = context["pair"]["pair_identity"]
                guard()
                checkpoint = audit_pair(
                    plan, context, fitter_sha, fit_manifest_sha, auditor_sha, verified
                )
                print(f"[{index}/59] {checkpoint['status'].upper()} {current_pair}", flush=True)
                write_summary(
                    "running",
                    "independent_refit",
                    contexts,
                    auditor_sha,
                    fit_manifest_sha,
                    current_pair=current_pair,
                )
            result = build_result(contexts, auditor_sha, fitter_sha, fit_manifest_sha)
            atomic_json(RESULT, result)
            result_sha = sha(RESULT)
            write_summary(
                "approved",
                "finished",
                contexts,
                auditor_sha,
                fit_manifest_sha,
                result_sha=result_sha,
            )
            print(
                f"[fit-audit] status=approved pairs=59/59 errors=0 result_sha256={result_sha}",
                flush=True,
            )
            return 0
        except GuardrailPause as exc:
            write_summary(
                "paused_guardrail",
                "independent_refit",
                contexts,
                auditor_sha,
                fit_manifest_sha,
                current_pair=current_pair,
                error=str(exc),
            )
            print(f"[fit-audit] guardrail pause: {exc}", file=sys.stderr, flush=True)
            return 75
        except Exception as exc:
            write_summary(
                "failed",
                "independent_refit",
                contexts,
                auditor_sha,
                fit_manifest_sha,
                current_pair=current_pair,
                error=f"{type(exc).__name__}: {exc}",
            )
            raise


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    plan, inventory, preprocessing = validate_normative()
    contexts = expected_pair_contexts(plan, inventory, preprocessing)
    if args.dry_run:
        return dry_run(contexts)
    _manifest, fit_manifest_sha, fitter_sha = verify_fit_manifest(contexts)
    return execute(plan, contexts, fitter_sha, fit_manifest_sha, sha(SCRIPT))


if __name__ == "__main__":
    raise SystemExit(main())
