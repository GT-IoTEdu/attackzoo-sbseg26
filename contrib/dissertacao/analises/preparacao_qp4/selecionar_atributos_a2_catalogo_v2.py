#!/usr/bin/env python3
"""Seleciona atributos A2 no desenvolvimento restritivo, com retomada por checkpoint."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import importlib.metadata
import itertools
import json
import math
import os
import resource
import shutil
import struct
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Optional, Sequence

# Deve ocorrer antes de NumPy/SciPy/scikit-learn serem importados.
os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["MKL_NUM_THREADS"] = "1"

import numpy as np
import pyarrow.parquet as pq
from joblib import parallel_backend
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_selection import mutual_info_classif
from sklearn.inspection import permutation_importance
from sklearn.metrics import balanced_accuracy_score, normalized_mutual_info_score


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCRIPT = Path(__file__).resolve()
PLAN = HERE / "plano_selecao_atributos_a2_catalogo_v2.json"
PLAN_AUDIT = HERE / "resultado_auditoria_plano_selecao_atributos_a2_catalogo_v2.json"
PREPROCESSING_MANIFEST = HERE / "manifesto_preprocessamento_analitico_restritivo_catalogo_v2.json"
PREPROCESSING_AUDIT = HERE / "resultado_auditoria_preprocessamento_analitico_restritivo_catalogo_v2.json"
ENVIRONMENT = HERE / "ambiente_selecao_atributos_a2_catalogo_v2.json"
OUTPUT = HERE / "manifesto_selecao_atributos_a2_catalogo_v2.json"
CACHE = HERE / "execucoes/selecao_atributos_a2_catalogo_v2"
HASHES = {
    "plan": "0ff4ee58cc913504c037cef950424a89cd7edce33b1cd3d5764da0525f27cdc7",
    "plan_audit": "7ac4194e8ddacc26d12da1274e5d3173be69ed01cd59189c3ec2cc5a8366df5f",
    "preprocessing_manifest": "8cbf08dfe42bb4668300aac1366f05791e9bd90299b5157a6738e8b6fa4785a5",
    "preprocessing_audit": "dbed02b363bf78bfb8861706834e9cfbd5a302b67814569b7a3033a84fe56b3e",
    "environment": "a6ab3174ad3377a4918bce603f2c7f93c60237bb309dee3c9aa6f49ed3e1ca91",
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
METHODS = ("mutual_information", "mrmr", "random_forest_permutation_importance")
KS = (5, 10, 20)
SEED = 20260901


class GuardrailPause(RuntimeError):
    """Pausa retomável causada por um guardrail operacional."""


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--smoke-test", action="store_true")
    parser.add_argument("--rerun-cell-methods", action="store_true")
    parser.add_argument("--rerun-stability", action="store_true")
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


def canonical_sha(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()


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
    if free < 256:
        reasons.append(f"free_gib={free:.2f}<256")
    if load1 > 30:
        reasons.append(f"load1={load1:.2f}>30")
    if available < 8:
        reasons.append(f"available_memory_gib={available:.2f}<8")
    if used > 85:
        reasons.append(f"used_memory_percent={used:.2f}>85")
    if rss > 4:
        reasons.append(f"process_rss_gib={rss:.2f}>4")
    if reasons:
        raise GuardrailPause("; ".join(reasons))


def validate_normative() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    paths = {
        "plan": PLAN,
        "plan_audit": PLAN_AUDIT,
        "preprocessing_manifest": PREPROCESSING_MANIFEST,
        "preprocessing_audit": PREPROCESSING_AUDIT,
        "environment": ENVIRONMENT,
    }
    for name, path in paths.items():
        observed = sha(path)
        if observed != HASHES[name]:
            raise ValueError(f"hash normativo divergente: {name}: {observed}")
    plan, preprocessing, environment = load(PLAN), load(PREPROCESSING_MANIFEST), load(ENVIRONMENT)
    if load(PLAN_AUDIT).get("status") != "approved":
        raise ValueError("auditoria do plano A2 não aprovada")
    audit = load(PREPROCESSING_AUDIT)
    if audit.get("status") != "approved" or audit.get("manifest_sha256") != HASHES["preprocessing_manifest"]:
        raise ValueError("auditoria do pré-processamento não aprovada")
    if preprocessing.get("status") != "completed" or len(preprocessing.get("transformers", [])) != 567:
        raise ValueError("pré-processamento incompleto")
    if preprocessing.get("validation_accessed") is not False or preprocessing.get("test_accessed") is not False:
        raise ValueError("proteção de splits divergente no pré-processamento")
    if environment.get("status") != "ready" or environment.get("packages") != VERSIONS:
        raise ValueError("manifesto do ambiente divergente")
    observed_versions = {name: importlib.metadata.version(name) for name in VERSIONS}
    if observed_versions != VERSIONS:
        raise ValueError(f"pacotes instalados divergentes: {observed_versions}")
    return plan, preprocessing, environment


def resolve(relative_or_absolute: str) -> Path:
    path = Path(relative_or_absolute)
    return path if path.is_absolute() else ROOT / path


def protected_path_check(path: Path) -> None:
    text = str(path)
    if "run04" in text or "run05" in text:
        raise ValueError(f"tentativa de acesso a split protegido: {path}")


def transformer_document(item: dict[str, Any]) -> dict[str, Any]:
    path = resolve(item["transformer_path"])
    protected_path_check(path)
    if sha(path) != item["transformer_sha256"]:
        raise ValueError(f"hash do transformador divergente: {item['identity']}")
    document = load(path)
    if document.get("identity") != item["identity"] or document.get("status") != item["status"]:
        raise ValueError(f"transformador divergente: {item['identity']}")
    if document.get("validation_accessed") is not False or document.get("test_accessed") is not False:
        raise ValueError(f"proteção de splits divergente: {item['identity']}")
    return document


def cell_parts(identity: str) -> tuple[str, str, str, str]:
    parts = identity.split("/")
    if len(parts) != 4 or parts[2] not in {"L1", "L2", "L3"} or parts[3] not in {"run01", "run02", "run03"}:
        raise ValueError(f"identidade de célula inválida: {identity}")
    return parts[0], parts[1], parts[2], parts[3]


def common_provenance(mechanism_sha: str, item: dict[str, Any], transformer: dict[str, Any]) -> dict[str, Any]:
    return {
        "environment_sha256": HASHES["environment"],
        "mechanism_sha256": mechanism_sha,
        "plan_audit_sha256": HASHES["plan_audit"],
        "plan_sha256": HASHES["plan"],
        "preprocessing_audit_sha256": HASHES["preprocessing_audit"],
        "preprocessing_manifest_sha256": HASHES["preprocessing_manifest"],
        "sample_sha256_by_artifact": transformer.get("sample_sha256_by_artifact", {}),
        "transformer_sha256": item["transformer_sha256"],
    }


def checkpoint_path(item: dict[str, Any], method: str) -> Path:
    return CACHE / "cell_methods" / item["identity"] / f"{method}.json"


def pair_checkpoint_path(pair: str, method: str) -> Path:
    return CACHE / "pair_methods" / pair / f"{method}.json"


def valid_checkpoint(
    path: Path,
    record_type: str,
    identity: str,
    method: str,
    mechanism_sha: str,
    transformer_sha: Optional[str] = None,
    sample_hashes: Optional[dict[str, str]] = None,
    cell_record_hashes: Optional[dict[str, str]] = None,
) -> Optional[dict[str, Any]]:
    try:
        record = load(path)
        provenance = record["provenance"]
        if (
            record.get("record_type") != record_type
            or record.get("identity") != identity
            or record.get("method") != method
            or provenance.get("mechanism_sha256") != mechanism_sha
            or provenance.get("plan_sha256") != HASHES["plan"]
            or provenance.get("plan_audit_sha256") != HASHES["plan_audit"]
            or provenance.get("preprocessing_manifest_sha256") != HASHES["preprocessing_manifest"]
            or provenance.get("preprocessing_audit_sha256") != HASHES["preprocessing_audit"]
            or provenance.get("environment_sha256") != HASHES["environment"]
        ):
            return None
        if transformer_sha is not None and provenance.get("transformer_sha256") != transformer_sha:
            return None
        if sample_hashes is not None and provenance.get("sample_sha256_by_artifact") != sample_hashes:
            return None
        if cell_record_hashes is not None and provenance.get("cell_method_record_sha256") != cell_record_hashes:
            return None
        if record.get("status") not in {"completed", "not_analyzable_after_preprocessing"}:
            return None
        return record
    except (FileNotFoundError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def numeric_array(table: Any, name: str) -> np.ndarray:
    values = table[name].combine_chunks().to_numpy(zero_copy_only=False)
    try:
        return np.asarray(values, dtype=np.float64)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"preditor não numérico após pré-processamento: {name}") from exc


def verify_transformer_samples(transformer: dict[str, Any], verified: set[tuple[str, str]]) -> None:
    for identity, expected in transformer["sample_sha256_by_artifact"].items():
        path = resolve(transformer["sample_path_by_artifact"][identity])
        protected_path_check(path)
        key = (str(path.resolve()), expected)
        if key not in verified:
            if sha(path, guarded=True) != expected:
                raise ValueError(f"hash da amostra divergente: {identity}")
            verified.add(key)


def load_transformed_cell(
    transformer: dict[str, Any], verified_samples: Optional[set[tuple[str, str]]] = None
) -> dict[str, Any]:
    output = transformer["output_features"]
    feature_names = [entry["name"] for entry in output]
    feature_kinds = [entry["kind"] for entry in output]
    sources = list(dict.fromkeys(entry["source"] for entry in output))
    stats = {entry["name"]: entry for entry in transformer["feature_statistics"]}
    artifacts = [transformer["positive_artifact"], *transformer["negative_artifacts"]]
    matrices: list[np.ndarray] = []
    labels: list[np.ndarray] = []
    weights: list[np.ndarray] = []
    cases: list[dict[str, Any]] = []
    for case_index, identity in enumerate(artifacts):
        path = resolve(transformer["sample_path_by_artifact"][identity])
        protected_path_check(path)
        expected_hash = transformer["sample_sha256_by_artifact"][identity]
        cache_key = (str(path.resolve()), expected_hash)
        if verified_samples is None or cache_key not in verified_samples:
            if sha(path, guarded=True) != expected_hash:
                raise ValueError(f"hash da amostra divergente: {identity}")
            if verified_samples is not None:
                verified_samples.add(cache_key)
        table = pq.read_table(path, columns=["source_part", "source_row_number", *sources])
        rows = table.num_rows
        if rows != int(transformer["rows_by_artifact"][identity]):
            raise ValueError(f"linhas divergentes: {identity}: {rows}")
        source_arrays = {name: numeric_array(table, name) for name in sources}
        columns: list[np.ndarray] = []
        for entry in output:
            raw = source_arrays[entry["source"]]
            missing = ~np.isfinite(raw)
            if entry["kind"] == "missing_indicator":
                columns.append(missing.astype(np.float64))
            elif entry["kind"] == "numeric":
                value = raw.copy()
                imputation = stats[entry["source"]].get("imputation")
                if not isinstance(imputation, dict) or imputation.get("strategy") != "median":
                    raise ValueError(f"imputação ausente: {entry['source']}")
                value[missing] = float(imputation["value"])
                columns.append(value)
            else:
                raise ValueError(f"tipo de atributo desconhecido: {entry['kind']}")
        matrix = np.column_stack(columns).astype(np.float64, copy=False)
        if matrix.shape != (rows, len(output)) or not np.isfinite(matrix).all():
            raise ValueError(f"matriz transformada inválida: {identity}: {matrix.shape}")
        parts = np.asarray(table["source_part"].combine_chunks().to_numpy(zero_copy_only=False), dtype=np.int64)
        source_rows = np.asarray(
            table["source_row_number"].combine_chunks().to_numpy(zero_copy_only=False), dtype=np.int64
        )
        cases.append({"identity": identity, "parts": parts, "rows": source_rows, "X": matrix})
        matrices.append(matrix)
        labels.append(np.full(rows, 1 if case_index == 0 else 0, dtype=np.int8))
        weights.append(
            np.full(rows, float(transformer["case_weighting"]["normalized_mean_one_row_weight"][identity]))
        )
    X = np.concatenate(matrices)
    y = np.concatenate(labels)
    sample_weight = np.concatenate(weights)
    if X.shape != (int(transformer["rows"]), int(transformer["output_feature_columns"])):
        raise ValueError(f"dimensão final divergente: {transformer['identity']}: {X.shape}")
    expected_classes = transformer["class_rows"]
    if int(np.sum(y == 1)) != expected_classes["attack"] or int(np.sum(y == 0)) != expected_classes["benign"]:
        raise ValueError(f"classes divergentes: {transformer['identity']}")
    return {
        "X": X,
        "y": y,
        "sample_weight": sample_weight,
        "cases": cases,
        "feature_names": feature_names,
        "feature_kinds": feature_kinds,
    }


def keyset_sha(parts: np.ndarray, rows: np.ndarray) -> str:
    digest = hashlib.sha256()
    for part, row in zip(parts, rows):
        digest.update(struct.pack(">iq", int(part), int(row)))
    return digest.hexdigest()


def equal_case_view(cell: dict[str, Any]) -> tuple[np.ndarray, np.ndarray, dict[str, Any]]:
    rows_per_case = min(len(case["rows"]) for case in cell["cases"])
    selected_matrices: list[np.ndarray] = []
    selected_labels: list[np.ndarray] = []
    cases_report: list[dict[str, Any]] = []
    for case_index, case in enumerate(cell["cases"]):
        prefix = f"{SEED}\0{case['identity']}\0".encode()
        ordered = sorted(
            range(len(case["rows"])),
            key=lambda index: (
                hashlib.sha256(
                    prefix
                    + str(int(case["parts"][index])).encode()
                    + b"\0"
                    + str(int(case["rows"][index])).encode()
                ).digest(),
                int(case["parts"][index]),
                int(case["rows"][index]),
            ),
        )[:rows_per_case]
        chosen = np.asarray(
            sorted(ordered, key=lambda index: (int(case["parts"][index]), int(case["rows"][index]))),
            dtype=np.int64,
        )
        parts, rows = case["parts"][chosen], case["rows"][chosen]
        selected_matrices.append(case["X"][chosen])
        selected_labels.append(np.full(rows_per_case, 1 if case_index == 0 else 0, dtype=np.int8))
        cases_report.append(
            {
                "identity": case["identity"],
                "rows": rows_per_case,
                "selected_keyset_sha256": keyset_sha(parts, rows),
            }
        )
    X, y = np.concatenate(selected_matrices), np.concatenate(selected_labels)
    report = {
        "case_order": [case["identity"] for case in cell["cases"]],
        "cases": cases_report,
        "replacement": False,
        "rows": int(len(y)),
        "rows_per_case": int(rows_per_case),
        "selection": "smallest_existing_deterministic_sha256_sampling_keys",
    }
    return X, y, report


def subsets(ranking: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "effective_k": min(k, len(ranking)),
            "features": [entry["feature"] for entry in ranking[:k]],
            "requested_k": k,
            "status": "completed",
        }
        for k in KS
    ]


def mutual_information_ranking(
    X: np.ndarray, y: np.ndarray, feature_names: list[str], feature_kinds: list[str]
) -> list[dict[str, Any]]:
    discrete = np.asarray([kind == "missing_indicator" for kind in feature_kinds], dtype=bool)
    with parallel_backend("threading", n_jobs=4):
        scores = mutual_info_classif(
            X,
            y,
            discrete_features=discrete,
            n_neighbors=3,
            random_state=SEED,
            n_jobs=4,
        )
    order = sorted(range(len(feature_names)), key=lambda index: (-float(scores[index]), feature_names[index]))
    return [
        {"feature": feature_names[index], "rank": rank, "score": float(scores[index])}
        for rank, index in enumerate(order, 1)
    ]


def discretize(values: np.ndarray) -> tuple[np.ndarray, dict[str, Any]]:
    unique = np.unique(values)
    if len(unique) <= 16:
        codes = np.searchsorted(unique, values, side="left").astype(np.int16)
        return codes, {"bins": int(len(unique)), "mode": "exact_sorted_categories"}
    probabilities = np.arange(1, 16, dtype=np.float64) / 16.0
    boundaries = np.unique(np.quantile(values, probabilities, method="inverted_cdf"))
    codes = np.searchsorted(boundaries, values, side="right").astype(np.int16)
    return codes, {
        "bins": int(len(boundaries) + 1),
        "boundaries": [float(value) for value in boundaries],
        "mode": "quantile_inverted_cdf",
    }


def mrmr_ranking(
    X: np.ndarray, y: np.ndarray, feature_names: list[str], feature_kinds: list[str]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    mi = mutual_information_ranking(X, y, feature_names, feature_kinds)
    mi_by_name = {entry["feature"]: float(entry["score"]) for entry in mi}
    counts = np.bincount(y.astype(np.int64))
    probabilities = counts[counts > 0] / counts.sum()
    target_entropy = float(-np.sum(probabilities * np.log(probabilities)))
    relevance = np.asarray(
        [min(1.0, max(0.0, mi_by_name[name] / target_entropy)) for name in feature_names], dtype=np.float64
    )
    discretized: list[np.ndarray] = []
    discretization: list[dict[str, Any]] = []
    for index, name in enumerate(feature_names):
        codes, detail = discretize(X[:, index])
        discretized.append(codes)
        discretization.append({"feature": name, **detail})
    selected: list[int] = []
    remaining = set(range(len(feature_names)))
    redundancy_cache: dict[tuple[int, int], float] = {}
    ranking: list[dict[str, Any]] = []
    while remaining:
        candidates: list[tuple[float, float, str, int, float]] = []
        for index in remaining:
            if not selected:
                mean_redundancy = 0.0
                criterion = float(relevance[index])
            else:
                values: list[float] = []
                for chosen in selected:
                    key = (min(index, chosen), max(index, chosen))
                    if key not in redundancy_cache:
                        redundancy_cache[key] = float(
                            normalized_mutual_info_score(
                                discretized[index], discretized[chosen], average_method="arithmetic"
                            )
                        )
                    values.append(redundancy_cache[key])
                mean_redundancy = float(np.mean(values))
                criterion = float(relevance[index] - mean_redundancy)
            candidates.append((criterion, float(relevance[index]), feature_names[index], index, mean_redundancy))
        criterion, rel, _name, chosen, mean_redundancy = min(
            candidates, key=lambda item: (-item[0], -item[1], item[2])
        )
        selected.append(chosen)
        remaining.remove(chosen)
        ranking.append(
            {
                "criterion": float(criterion),
                "feature": feature_names[chosen],
                "mean_redundancy": float(mean_redundancy),
                "rank": len(selected),
                "relevance": float(rel),
                "score": float(criterion),
            }
        )
    diagnostics = {
        "continuous_discretization": discretization,
        "redundancy_pairs_computed": len(redundancy_cache),
        "target_entropy_nats": target_entropy,
    }
    return ranking, diagnostics


def random_forest_ranking(
    X: np.ndarray, y: np.ndarray, sample_weight: np.ndarray, feature_names: list[str]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    parameters = {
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
    model = RandomForestClassifier(**parameters)
    with parallel_backend("threading", n_jobs=4):
        model.fit(X, y, sample_weight=sample_weight)
        result = permutation_importance(
            model,
            X,
            y,
            scoring="balanced_accuracy",
            n_repeats=10,
            n_jobs=4,
            random_state=SEED,
            sample_weight=sample_weight,
            max_samples=1.0,
        )
    means = np.asarray(result.importances_mean, dtype=np.float64)
    stds = np.asarray(result.importances_std, dtype=np.float64)
    order = sorted(range(len(feature_names)), key=lambda index: (-float(means[index]), feature_names[index]))
    ranking = [
        {
            "feature": feature_names[index],
            "permutation_decreases": [float(value) for value in result.importances[index]],
            "rank": rank,
            "score": float(means[index]),
            "standard_deviation": float(stds[index]),
        }
        for rank, index in enumerate(order, 1)
    ]
    predictions = model.predict(X)
    diagnostics = {
        "evaluation_rows": "same_development_rows_as_fit",
        "fit_class_rows": {"attack": int(np.sum(y == 1)), "benign": int(np.sum(y == 0))},
        "fit_parameters": parameters,
        "interpretation": "ranking_only_not_generalization",
        "permutation_parameters": {
            "max_samples": 1.0,
            "n_jobs": 4,
            "n_repeats": 10,
            "random_state": SEED,
            "scoring": "balanced_accuracy",
        },
        "weighted_training_balanced_accuracy": float(
            balanced_accuracy_score(y, predictions, sample_weight=sample_weight)
        ),
    }
    return ranking, diagnostics


def analyze_cell_method(
    item: dict[str, Any], transformer: dict[str, Any], cell: dict[str, Any], method: str, mechanism_sha: str
) -> dict[str, Any]:
    attack, extractor, level, run = cell_parts(item["identity"])
    common = {
        "attack_id": attack,
        "case_membership": [
            {
                "identity": identity,
                "label": 1 if identity == transformer["positive_artifact"] else 0,
                "normalized_mean_one_row_weight": transformer["case_weighting"][
                    "normalized_mean_one_row_weight"
                ][identity],
                "rows": transformer["rows_by_artifact"][identity],
                "sample_keyset_sha256": transformer["sample_keyset_sha256_by_artifact"][identity],
            }
            for identity in [transformer["positive_artifact"], *transformer["negative_artifacts"]]
        ],
        "cell_identity": item["identity"],
        "class_rows": transformer["class_rows"],
        "completed_at_utc": now(),
        "extractor": extractor,
        "feature_order": cell["feature_names"],
        "identity": f"{item['identity']}/{method}",
        "level": level,
        "method": method,
        "output_feature_columns": len(cell["feature_names"]),
        "provenance": common_provenance(mechanism_sha, item, transformer),
        "record_type": "cell_method",
        "rows": int(len(cell["y"])),
        "rows_by_artifact": transformer["rows_by_artifact"],
        "run_id": run,
        "schema_version": 1,
        "status": "completed",
    }
    if method in {"mutual_information", "mrmr"}:
        X, y, filter_report = equal_case_view(cell)
        common["input_view"] = "equal_case_filter_view"
        common["equal_case_filter_view"] = filter_report
        if method == "mutual_information":
            ranking = mutual_information_ranking(X, y, cell["feature_names"], cell["feature_kinds"])
            diagnostics: dict[str, Any] = {
                "discrete_features": [
                    name for name, kind in zip(cell["feature_names"], cell["feature_kinds"]) if kind == "missing_indicator"
                ],
                "n_jobs": 4,
                "n_neighbors": 3,
                "random_state": SEED,
            }
        else:
            ranking, diagnostics = mrmr_ranking(X, y, cell["feature_names"], cell["feature_kinds"])
    else:
        common["input_view"] = "all_transformed_sampled_rows_with_case_weights"
        ranking, diagnostics = random_forest_ranking(
            cell["X"], cell["y"], cell["sample_weight"], cell["feature_names"]
        )
    common["diagnostics"] = diagnostics
    common["ranking"] = ranking
    common["subsets"] = subsets(ranking)
    return common


def non_analyzable_cell_method(
    item: dict[str, Any], transformer: dict[str, Any], method: str, mechanism_sha: str
) -> dict[str, Any]:
    attack, extractor, level, run = cell_parts(item["identity"])
    return {
        "attack_id": attack,
        "case_membership": [
            {
                "identity": identity,
                "label": 1 if identity == transformer["positive_artifact"] else 0,
                "rows": transformer["rows_by_artifact"][identity],
                "sample_keyset_sha256": transformer["sample_keyset_sha256_by_artifact"][identity],
            }
            for identity in [transformer["positive_artifact"], *transformer["negative_artifacts"]]
        ],
        "cell_identity": item["identity"],
        "class_rows": transformer["class_rows"],
        "completed_at_utc": now(),
        "extractor": extractor,
        "identity": f"{item['identity']}/{method}",
        "level": level,
        "method": method,
        "output_feature_columns": 0,
        "provenance": common_provenance(mechanism_sha, item, transformer),
        "reason": "no_predictor_after_frozen_preprocessing",
        "record_type": "cell_method",
        "rows": transformer["rows"],
        "rows_by_artifact": transformer["rows_by_artifact"],
        "run_id": run,
        "schema_version": 1,
        "status": "not_analyzable_after_preprocessing",
        "subsets": [
            {
                "effective_k": 0,
                "features": [],
                "reason": "no_predictor_after_frozen_preprocessing",
                "requested_k": k,
                "status": "not_analyzable_after_preprocessing",
            }
            for k in KS
        ],
    }


def aggregate(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"count": 0, "maximum": None, "mean": None, "minimum": None, "population_std": None}
    array = np.asarray(values, dtype=np.float64)
    return {
        "count": len(values),
        "maximum": float(array.max()),
        "mean": float(array.mean()),
        "minimum": float(array.min()),
        "population_std": float(array.std(ddof=0)),
    }


def stability_for_k(records: list[dict[str, Any]], requested_k: int) -> dict[str, Any]:
    selections: list[set[str]] = []
    universes: list[set[str]] = []
    cell_details: list[dict[str, Any]] = []
    occurrences: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
    for record in records:
        ranking = record["ranking"]
        selected = {entry["feature"] for entry in ranking[:requested_k]}
        rank_by_feature = {entry["feature"]: int(entry["rank"]) for entry in ranking}
        universe = set(rank_by_feature)
        selections.append(selected)
        universes.append(universe)
        cell_details.append(
            {
                "cell_identity": record["cell_identity"],
                "effective_k": min(requested_k, len(ranking)),
                "features": [entry["feature"] for entry in ranking[:requested_k]],
                "level": record["level"],
                "run_id": record["run_id"],
            }
        )
        for feature in selected:
            occurrences[feature].append((record["run_id"], record["level"], rank_by_feature[feature]))
    stable: list[dict[str, Any]] = []
    for feature, hits in occurrences.items():
        runs = sorted({run for run, _level, _rank in hits})
        levels = sorted({level for _run, level, _rank in hits})
        if len(runs) >= 2 and len(levels) >= 2:
            stable.append(
                {
                    "feature": feature,
                    "mean_reciprocal_rank": float(np.mean([1.0 / rank for _run, _level, rank in hits])),
                    "selected_cells": len(hits),
                    "distinct_runs": len(runs),
                    "distinct_levels": len(levels),
                    "runs": runs,
                    "levels": levels,
                }
            )
    stable.sort(
        key=lambda entry: (
            -entry["selected_cells"],
            -entry["distinct_runs"],
            -entry["distinct_levels"],
            -entry["mean_reciprocal_rank"],
            entry["feature"],
        )
    )
    consensus = [entry["feature"] for entry in stable[:requested_k]]
    comparisons: list[dict[str, Any]] = []
    for left, right in itertools.combinations(range(len(records)), 2):
        A, B = selections[left], selections[right]
        universe_size = len(universes[left] | universes[right])
        intersection = len(A & B)
        union = len(A | B)
        jaccard = float(intersection / union) if union else 1.0
        expected = len(A) * len(B) / universe_size if universe_size else 0.0
        denominator = min(len(A), len(B)) - expected
        kuncheva = float((intersection - expected) / denominator) if denominator > 0 else None
        comparisons.append(
            {
                "cell_a": records[left]["cell_identity"],
                "cell_b": records[right]["cell_identity"],
                "intersection_size": intersection,
                "jaccard": jaccard,
                "kuncheva": kuncheva,
                "kuncheva_reason": None if kuncheva is not None else "degenerate_universe",
                "same_level_across_runs": records[left]["level"] == records[right]["level"]
                and records[left]["run_id"] != records[right]["run_id"],
                "same_run_across_levels": records[left]["run_id"] == records[right]["run_id"]
                and records[left]["level"] != records[right]["level"],
                "union_size": union,
                "universe_size": universe_size,
            }
        )
    if len(comparisons) != 36:
        raise ValueError(f"comparações de estabilidade divergentes: {len(comparisons)}")

    def stratum(items: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "comparisons": len(items),
            "jaccard": aggregate([float(item["jaccard"]) for item in items]),
            "kuncheva": aggregate([float(item["kuncheva"]) for item in items if item["kuncheva"] is not None]),
            "kuncheva_undefined": sum(item["kuncheva"] is None for item in items),
        }

    return {
        "cell_sets": cell_details,
        "consensus_effective_k": len(consensus),
        "consensus_features": consensus,
        "pairwise_comparisons": comparisons,
        "requested_k": requested_k,
        "stability_summary": {
            "all_pairs": stratum(comparisons),
            "same_level_across_runs": stratum([x for x in comparisons if x["same_level_across_runs"]]),
            "same_run_across_levels": stratum([x for x in comparisons if x["same_run_across_levels"]]),
        },
        "stable_feature_details": stable,
        "status": "completed" if consensus else "no_stable_features",
        "underfilled": len(consensus) < requested_k,
    }


def pair_method_record(
    pair: str,
    method: str,
    records: list[dict[str, Any]],
    record_hashes: dict[str, str],
    mechanism_sha: str,
) -> dict[str, Any]:
    attack, extractor = pair.split("/")
    if len(records) != 9:
        raise ValueError(f"células do par divergentes: {pair}/{method}: {len(records)}")
    return {
        "attack_id": attack,
        "completed_at_utc": now(),
        "extractor": extractor,
        "identity": f"{pair}/{method}",
        "method": method,
        "pair_identity": pair,
        "provenance": {
            "cell_method_record_sha256": record_hashes,
            "environment_sha256": HASHES["environment"],
            "mechanism_sha256": mechanism_sha,
            "plan_audit_sha256": HASHES["plan_audit"],
            "plan_sha256": HASHES["plan"],
            "preprocessing_audit_sha256": HASHES["preprocessing_audit"],
            "preprocessing_manifest_sha256": HASHES["preprocessing_manifest"],
        },
        "record_type": "pair_method",
        "schema_version": 1,
        "stability": [stability_for_k(records, requested_k) for requested_k in KS],
        "status": "completed",
    }


def non_analyzable_pair_method(
    pair: str, method: str, record_hashes: dict[str, str], mechanism_sha: str
) -> dict[str, Any]:
    attack, extractor = pair.split("/")
    return {
        "attack_id": attack,
        "completed_at_utc": now(),
        "extractor": extractor,
        "identity": f"{pair}/{method}",
        "method": method,
        "pair_identity": pair,
        "provenance": {
            "cell_method_record_sha256": record_hashes,
            "environment_sha256": HASHES["environment"],
            "mechanism_sha256": mechanism_sha,
            "plan_audit_sha256": HASHES["plan_audit"],
            "plan_sha256": HASHES["plan"],
            "preprocessing_audit_sha256": HASHES["preprocessing_audit"],
            "preprocessing_manifest_sha256": HASHES["preprocessing_manifest"],
        },
        "reason": "all_nine_cells_not_analyzable_after_preprocessing",
        "record_type": "pair_method",
        "schema_version": 1,
        "stability": [
            {
                "consensus_effective_k": 0,
                "consensus_features": [],
                "reason": "all_nine_cells_not_analyzable_after_preprocessing",
                "requested_k": k,
                "status": "not_analyzable_after_preprocessing",
            }
            for k in KS
        ],
        "status": "not_analyzable_after_preprocessing",
    }


def method_agreement(pair: str, records: dict[str, dict[str, Any]]) -> dict[str, Any]:
    if any(record["status"] != "completed" for record in records.values()):
        return {
            "pair_identity": pair,
            "reason": "pair_not_analyzable_after_preprocessing",
            "status": "not_analyzable_after_preprocessing",
        }
    by_method_k = {
        method: {item["requested_k"]: set(item["consensus_features"]) for item in record["stability"]}
        for method, record in records.items()
    }
    agreements: list[dict[str, Any]] = []
    for requested_k in KS:
        for left, right in itertools.combinations(METHODS, 2):
            A, B = by_method_k[left][requested_k], by_method_k[right][requested_k]
            union = A | B
            agreements.append(
                {
                    "intersection_size": len(A & B),
                    "jaccard": float(len(A & B) / len(union)) if union else 1.0,
                    "method_a": left,
                    "method_b": right,
                    "requested_k": requested_k,
                    "union_size": len(union),
                }
            )
    return {"agreements": agreements, "pair_identity": pair, "status": "completed"}


def write_summary(
    status: str,
    phase: str,
    cell_methods: int,
    pair_methods: int,
    error: Optional[str] = None,
    manifest_sha: Optional[str] = None,
) -> None:
    atomic_json(
        CACHE / "summary.json",
        {
            "completed_cell_methods": cell_methods,
            "completed_pair_methods": pair_methods,
            "error": error,
            "manifest_sha256": manifest_sha,
            "phase": phase,
            "planned_cell_methods": 1701,
            "planned_pair_methods": 189,
            "status": status,
            "updated_at_utc": now(),
        },
    )


def smoke_test(transformers: list[dict[str, Any]], mechanism_sha: str) -> int:
    identities = (
        "recon_ping_sweep/scapy/L1/run01",
        "bf_ssh/ntlflowlyzer/L1/run01",
    )
    by_identity = {item["identity"]: item for item in transformers}
    results: list[dict[str, Any]] = []
    for identity in identities:
        item = by_identity[identity]
        transformer = transformer_document(item)
        cell = load_transformed_cell(transformer)
        for method in METHODS:
            guard()
            feature_cap = len(cell["feature_names"])
            if method == "random_forest_permutation_importance" and feature_cap > 20:
                # O smoke test valida o caminho exato da floresta/permutação, mas limita
                # sua dimensão. A execução normal nunca passa por este ramo.
                feature_cap = 20
                ranking, _diagnostics = random_forest_ranking(
                    cell["X"][:, :feature_cap],
                    cell["y"],
                    cell["sample_weight"],
                    cell["feature_names"][:feature_cap],
                )
                result = {"identity": f"{identity}/{method}", "ranking": ranking}
            else:
                result = analyze_cell_method(item, transformer, cell, method, mechanism_sha)
            if len(result["ranking"]) != feature_cap:
                raise ValueError(f"smoke ranking incompleto: {identity}/{method}")
            results.append(
                {
                    "identity": result["identity"],
                    "features": len(result["ranking"]),
                    "full_cell_features": item["output_feature_columns"],
                    "smoke_feature_cap": feature_cap,
                    "top_feature": result["ranking"][0]["feature"],
                }
            )
    print(json.dumps({"state": "passed", "cell_methods": results}, ensure_ascii=False, sort_keys=True))
    return 0


def build_manifest(
    mechanism_sha: str,
    environment: dict[str, Any],
    cell_summaries: list[dict[str, Any]],
    pair_summaries: list[dict[str, Any]],
    agreements: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "cell_method_records": cell_summaries,
        "environment": {
            "packages": environment["packages"],
            "python": environment["python"],
            "sha256": HASHES["environment"],
            "sklearn_show_versions": environment["sklearn_show_versions"],
        },
        "generated_at_utc": now(),
        "manifest_id": "qp4_a2_development_feature_selection_catalog_v2",
        "mechanism": {"path": portable(SCRIPT), "sha256": mechanism_sha},
        "method_agreement": agreements,
        "pair_method_records": pair_summaries,
        "plan_audit_sha256": HASHES["plan_audit"],
        "plan_sha256": HASHES["plan"],
        "preprocessing_audit_sha256": HASHES["preprocessing_audit"],
        "preprocessing_manifest_sha256": HASHES["preprocessing_manifest"],
        "schema_version": 1,
        "status": "completed",
        "summary": {
            "cell_method_completed": sum(item["status"] == "completed" for item in cell_summaries),
            "cell_method_not_analyzable": sum(
                item["status"] == "not_analyzable_after_preprocessing" for item in cell_summaries
            ),
            "cell_method_records": len(cell_summaries),
            "pair_method_completed": sum(item["status"] == "completed" for item in pair_summaries),
            "pair_method_not_analyzable": sum(
                item["status"] == "not_analyzable_after_preprocessing" for item in pair_summaries
            ),
            "pair_method_records": len(pair_summaries),
            "requested_k_records": len(pair_summaries) * len(KS),
        },
        "test_accessed": False,
        "validation_accessed": False,
    }


def execute(
    preprocessing: dict[str, Any],
    environment: dict[str, Any],
    mechanism_sha: str,
    rerun_cell_methods: bool,
    rerun_stability: bool,
) -> int:
    transformers = sorted(preprocessing["transformers"], key=lambda item: item["identity"])
    completed_cells = 0
    completed_pairs = 0
    write_summary("running", "cell_methods", completed_cells, completed_pairs)
    cell_records: dict[tuple[str, str], tuple[dict[str, Any], Path, str]] = {}
    verified_samples: set[tuple[str, str]] = set()
    try:
        for cell_index, item in enumerate(transformers, 1):
            transformer = transformer_document(item)
            verify_transformer_samples(transformer, verified_samples)
            cell: Optional[dict[str, Any]] = None
            for method in METHODS:
                path = checkpoint_path(item, method)
                identity = f"{item['identity']}/{method}"
                record = None if rerun_cell_methods else valid_checkpoint(
                    path,
                    "cell_method",
                    identity,
                    method,
                    mechanism_sha,
                    transformer_sha=item["transformer_sha256"],
                    sample_hashes=transformer["sample_sha256_by_artifact"],
                )
                if record is None:
                    guard()
                    if item["status"] == "ready":
                        if cell is None:
                            cell = load_transformed_cell(transformer, verified_samples)
                        record = analyze_cell_method(item, transformer, cell, method, mechanism_sha)
                    elif item["status"] == "not_analyzable_after_preprocessing":
                        record = non_analyzable_cell_method(item, transformer, method, mechanism_sha)
                    else:
                        raise ValueError(f"status de transformador desconhecido: {item['identity']}")
                    atomic_json(path, record)
                record_sha = sha(path)
                cell_records[(item["identity"], method)] = (record, path, record_sha)
                completed_cells += 1
                print(
                    f"[cell-method {completed_cells}/1701] {record['status']} {item['identity']}/{method}",
                    flush=True,
                )
                write_summary("running", "cell_methods", completed_cells, completed_pairs)
            del cell
            if cell_index % 12 == 0:
                guard()

        write_summary("running", "stability", completed_cells, completed_pairs)
        grouped: dict[str, list[str]] = defaultdict(list)
        for item in transformers:
            attack, extractor, _level, _run = cell_parts(item["identity"])
            grouped[f"{attack}/{extractor}"].append(item["identity"])
        pair_records: dict[tuple[str, str], tuple[dict[str, Any], Path, str]] = {}
        for pair in sorted(grouped):
            identities = sorted(grouped[pair])
            if len(identities) != 9:
                raise ValueError(f"número de células divergente: {pair}: {len(identities)}")
            for method in METHODS:
                records = [cell_records[(identity, method)][0] for identity in identities]
                hashes = {identity: cell_records[(identity, method)][2] for identity in identities}
                path = pair_checkpoint_path(pair, method)
                identity = f"{pair}/{method}"
                record = None if rerun_stability else valid_checkpoint(
                    path,
                    "pair_method",
                    identity,
                    method,
                    mechanism_sha,
                    cell_record_hashes=hashes,
                )
                if record is None:
                    guard()
                    statuses = {entry["status"] for entry in records}
                    if statuses == {"completed"}:
                        record = pair_method_record(pair, method, records, hashes, mechanism_sha)
                    elif statuses == {"not_analyzable_after_preprocessing"}:
                        record = non_analyzable_pair_method(pair, method, hashes, mechanism_sha)
                    else:
                        raise ValueError(f"status misto nas células: {pair}/{method}: {statuses}")
                    atomic_json(path, record)
                pair_records[(pair, method)] = (record, path, sha(path))
                completed_pairs += 1
                print(f"[pair-method {completed_pairs}/189] {record['status']} {identity}", flush=True)
                write_summary("running", "stability", completed_cells, completed_pairs)

        cell_summaries = [
            {
                "identity": record["identity"],
                "method": method,
                "path": portable(path),
                "sha256": digest,
                "status": record["status"],
            }
            for (cell_identity, method), (record, path, digest) in sorted(cell_records.items())
        ]
        pair_summaries = [
            {
                "identity": record["identity"],
                "method": method,
                "path": portable(path),
                "sha256": digest,
                "status": record["status"],
            }
            for (pair, method), (record, path, digest) in sorted(pair_records.items())
        ]
        agreements = [
            method_agreement(pair, {method: pair_records[(pair, method)][0] for method in METHODS})
            for pair in sorted(grouped)
        ]
        if len(cell_summaries) != 1701 or len(pair_summaries) != 189 or len(agreements) != 63:
            raise ValueError("denominadores finais divergentes")
        manifest = build_manifest(mechanism_sha, environment, cell_summaries, pair_summaries, agreements)
        if manifest["summary"] != {
            "cell_method_completed": 1593,
            "cell_method_not_analyzable": 108,
            "cell_method_records": 1701,
            "pair_method_completed": 177,
            "pair_method_not_analyzable": 12,
            "pair_method_records": 189,
            "requested_k_records": 567,
        }:
            raise ValueError(f"resumo final divergente: {manifest['summary']}")
        atomic_json(OUTPUT, manifest)
        manifest_sha = sha(OUTPUT)
        write_summary("completed", "finished", completed_cells, completed_pairs, manifest_sha=manifest_sha)
        print(f"[selector] state=completed cell_methods=1701/1701 pair_methods=189/189 manifest_sha256={manifest_sha}")
        return 0
    except GuardrailPause as exc:
        write_summary("paused_guardrail", "cell_methods" if completed_cells < 1701 else "stability", completed_cells, completed_pairs, str(exc))
        print(f"[selector] state=paused_guardrail error={exc}", file=sys.stderr, flush=True)
        return 75
    except BaseException as exc:
        write_summary("failed", "cell_methods" if completed_cells < 1701 else "stability", completed_cells, completed_pairs, f"{type(exc).__name__}: {exc}")
        raise


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    plan, preprocessing, environment = validate_normative()
    mechanism_sha = sha(SCRIPT)
    transformers = preprocessing["transformers"]
    ready = sum(item["status"] == "ready" for item in transformers)
    not_analyzable = sum(item["status"] == "not_analyzable_after_preprocessing" for item in transformers)
    if (ready, not_analyzable) != (531, 36):
        raise ValueError(f"denominadores de células divergentes: {ready}/{not_analyzable}")
    if args.dry_run:
        print(
            json.dumps(
                {
                    "cell_method_records": 1701,
                    "environment_ready": True,
                    "not_analyzable_cells": not_analyzable,
                    "pair_method_records": 189,
                    "plan_status": plan["status"],
                    "ready_cells": ready,
                    "state": "ready",
                    "validation_and_test_accessed": False,
                },
                sort_keys=True,
            )
        )
        return 0
    if args.smoke_test:
        return smoke_test(transformers, mechanism_sha)
    CACHE.mkdir(parents=True, exist_ok=True)
    with (CACHE / ".lock").open("a+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("[selector] outra execução mantém o lock", file=sys.stderr)
            return 73
        return execute(
            preprocessing,
            environment,
            mechanism_sha,
            args.rerun_cell_methods,
            args.rerun_stability,
        )


if __name__ == "__main__":
    raise SystemExit(main())
