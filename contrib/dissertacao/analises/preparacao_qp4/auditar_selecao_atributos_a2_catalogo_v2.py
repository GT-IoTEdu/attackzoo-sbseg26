#!/usr/bin/env python3
"""Auditoria independente da seleção de atributos A2 restritiva."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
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
SELECTOR = HERE / "selecionar_atributos_a2_catalogo_v2.py"
PLAN = HERE / "plano_selecao_atributos_a2_catalogo_v2.json"
PLAN_AUDIT = HERE / "resultado_auditoria_plano_selecao_atributos_a2_catalogo_v2.json"
PREPROCESSING_MANIFEST = HERE / "manifesto_preprocessamento_analitico_restritivo_catalogo_v2.json"
PREPROCESSING_AUDIT = HERE / "resultado_auditoria_preprocessamento_analitico_restritivo_catalogo_v2.json"
ENVIRONMENT = HERE / "ambiente_selecao_atributos_a2_catalogo_v2.json"
SELECTION_MANIFEST = HERE / "manifesto_selecao_atributos_a2_catalogo_v2.json"
RESULT = HERE / "resultado_auditoria_selecao_atributos_a2_catalogo_v2.json"
CACHE = HERE / "execucoes/auditoria_selecao_atributos_a2_catalogo_v2"
HASHES = {
    "plan": "0ff4ee58cc913504c037cef950424a89cd7edce33b1cd3d5764da0525f27cdc7",
    "plan_audit": "7ac4194e8ddacc26d12da1274e5d3173be69ed01cd59189c3ec2cc5a8366df5f",
    "preprocessing_manifest": "8cbf08dfe42bb4668300aac1366f05791e9bd90299b5157a6738e8b6fa4785a5",
    "preprocessing_audit": "dbed02b363bf78bfb8861706834e9cfbd5a302b67814569b7a3033a84fe56b3e",
    "environment": "a6ab3174ad3377a4918bce603f2c7f93c60237bb309dee3c9aa6f49ed3e1ca91",
    "selector": "f52d26935a3990875febc478369eea398db795cc95c204e41b4aeb30f3fa154f",
}
METHODS = ("mutual_information", "mrmr", "random_forest_permutation_importance")
KS = (5, 10, 20)
SEED = 20260901
PLANNED_CHECKPOINTS = 1701 + 189


class GuardrailPause(RuntimeError):
    """Pausa retomável causada por um guardrail operacional."""


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--rerun-checkpoints", action="store_true")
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


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def resolve(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def portable(path: Path) -> str:
    return str(path.resolve().relative_to(ROOT.resolve()))


def protected(path_or_identity: Any) -> None:
    text = str(path_or_identity)
    if "run04" in text or "run05" in text:
        raise ValueError(f"split protegido referenciado: {text}")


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
    failures: list[str] = []
    if free < 256:
        failures.append(f"free_gib={free:.2f}<256")
    if load1 > 30:
        failures.append(f"load1={load1:.2f}>30")
    if available < 8:
        failures.append(f"available_memory_gib={available:.2f}<8")
    if used > 85:
        failures.append(f"used_memory_percent={used:.2f}>85")
    if rss > 4:
        failures.append(f"process_rss_gib={rss:.2f}>4")
    if failures:
        raise GuardrailPause("; ".join(failures))


def validate_prerequisites(require_selection: bool) -> tuple[dict[str, Any], Optional[dict[str, Any]]]:
    for name, path in {
        "plan": PLAN,
        "plan_audit": PLAN_AUDIT,
        "preprocessing_manifest": PREPROCESSING_MANIFEST,
        "preprocessing_audit": PREPROCESSING_AUDIT,
        "environment": ENVIRONMENT,
        "selector": SELECTOR,
    }.items():
        observed = sha(path)
        if observed != HASHES[name]:
            raise ValueError(f"hash normativo divergente: {name}: {observed}")
    if load(PLAN_AUDIT).get("status") != "approved":
        raise ValueError("auditoria do plano A2 não aprovada")
    preprocessing = load(PREPROCESSING_MANIFEST)
    previous_audit = load(PREPROCESSING_AUDIT)
    if previous_audit.get("status") != "approved" or previous_audit.get("manifest_sha256") != HASHES[
        "preprocessing_manifest"
    ]:
        raise ValueError("pré-processamento não aprovado")
    if preprocessing.get("validation_accessed") is not False or preprocessing.get("test_accessed") is not False:
        raise ValueError("proteção de splits divergente")
    if not SELECTION_MANIFEST.is_file():
        if require_selection:
            raise FileNotFoundError(f"manifesto da seleção ainda ausente: {SELECTION_MANIFEST}")
        return preprocessing, None
    selection = load(SELECTION_MANIFEST)
    expected = {
        "status": "completed",
        "plan_sha256": HASHES["plan"],
        "plan_audit_sha256": HASHES["plan_audit"],
        "preprocessing_manifest_sha256": HASHES["preprocessing_manifest"],
        "preprocessing_audit_sha256": HASHES["preprocessing_audit"],
        "validation_accessed": False,
        "test_accessed": False,
    }
    for key, value in expected.items():
        if selection.get(key) != value:
            raise ValueError(f"manifesto da seleção divergente em {key}")
    if selection.get("mechanism") != {"path": portable(SELECTOR), "sha256": HASHES["selector"]}:
        raise ValueError("mecanismo da seleção divergente")
    if selection.get("environment", {}).get("sha256") != HASHES["environment"]:
        raise ValueError("ambiente da seleção divergente")
    if len(selection.get("cell_method_records", [])) != 1701 or len(selection.get("pair_method_records", [])) != 189:
        raise ValueError("denominadores do manifesto da seleção divergentes")
    if selection.get("summary") != {
        "cell_method_completed": 1593,
        "cell_method_not_analyzable": 108,
        "cell_method_records": 1701,
        "pair_method_completed": 177,
        "pair_method_not_analyzable": 12,
        "pair_method_records": 189,
        "requested_k_records": 567,
    }:
        raise ValueError("resumo do manifesto da seleção divergente")
    if len(selection.get("method_agreement", [])) != 63:
        raise ValueError("denominador da concordância entre métodos divergente")
    return preprocessing, selection


def transformer_document(item: dict[str, Any]) -> dict[str, Any]:
    path = resolve(item["transformer_path"])
    protected(path)
    if sha(path) != item["transformer_sha256"]:
        raise ValueError(f"hash do transformador divergente: {item['identity']}")
    document = load(path)
    if document.get("identity") != item["identity"] or document.get("status") != item["status"]:
        raise ValueError(f"conteúdo do transformador divergente: {item['identity']}")
    return document


def numeric_column(table: Any, name: str) -> np.ndarray:
    return np.asarray(table[name].combine_chunks().to_numpy(zero_copy_only=False), dtype=np.float64)


def verify_transformer_samples(transformer: dict[str, Any], verified: set[tuple[str, str]]) -> None:
    for identity, expected in transformer["sample_sha256_by_artifact"].items():
        path = resolve(transformer["sample_path_by_artifact"][identity])
        protected(path)
        key = (str(path.resolve()), expected)
        if key not in verified:
            if sha(path, guarded=True) != expected:
                raise ValueError(f"hash da amostra divergente: {identity}")
            verified.add(key)


def reconstruct_cell(
    transformer: dict[str, Any], verified_samples: Optional[set[tuple[str, str]]] = None
) -> dict[str, Any]:
    definitions = transformer["output_features"]
    names = [entry["name"] for entry in definitions]
    kinds = [entry["kind"] for entry in definitions]
    source_names = list(dict.fromkeys(entry["source"] for entry in definitions))
    statistics = {entry["name"]: entry for entry in transformer["feature_statistics"]}
    identities = [transformer["positive_artifact"], *transformer["negative_artifacts"]]
    case_data: list[dict[str, Any]] = []
    all_X: list[np.ndarray] = []
    all_y: list[np.ndarray] = []
    all_weights: list[np.ndarray] = []
    for position, identity in enumerate(identities):
        path = resolve(transformer["sample_path_by_artifact"][identity])
        protected(path)
        expected_hash = transformer["sample_sha256_by_artifact"][identity]
        cache_key = (str(path.resolve()), expected_hash)
        if verified_samples is None or cache_key not in verified_samples:
            if sha(path, guarded=True) != expected_hash:
                raise ValueError(f"hash da amostra divergente: {identity}")
            if verified_samples is not None:
                verified_samples.add(cache_key)
        table = pq.read_table(path, columns=["source_part", "source_row_number", *source_names])
        if table.num_rows != transformer["rows_by_artifact"][identity]:
            raise ValueError(f"número de linhas divergente: {identity}")
        raw = {name: numeric_column(table, name) for name in source_names}
        columns: list[np.ndarray] = []
        for definition in definitions:
            values = raw[definition["source"]]
            absent = ~np.isfinite(values)
            if definition["kind"] == "missing_indicator":
                columns.append(absent.astype(np.float64))
            else:
                filled = values.copy()
                filled[absent] = float(statistics[definition["source"]]["imputation"]["value"])
                columns.append(filled)
        X_case = np.column_stack(columns).astype(np.float64, copy=False)
        if not np.isfinite(X_case).all():
            raise ValueError(f"valor não finito reconstruído: {identity}")
        parts = np.asarray(table["source_part"].combine_chunks().to_numpy(zero_copy_only=False), dtype=np.int64)
        rows = np.asarray(
            table["source_row_number"].combine_chunks().to_numpy(zero_copy_only=False), dtype=np.int64
        )
        case_data.append({"identity": identity, "parts": parts, "rows": rows, "X": X_case})
        all_X.append(X_case)
        all_y.append(np.full(table.num_rows, 1 if position == 0 else 0, dtype=np.int8))
        all_weights.append(
            np.full(
                table.num_rows,
                float(transformer["case_weighting"]["normalized_mean_one_row_weight"][identity]),
            )
        )
    return {
        "X": np.concatenate(all_X),
        "y": np.concatenate(all_y),
        "weights": np.concatenate(all_weights),
        "cases": case_data,
        "names": names,
        "kinds": kinds,
    }


def key_hash(parts: np.ndarray, rows: np.ndarray) -> str:
    digest = hashlib.sha256()
    for part, row in zip(parts, rows):
        digest.update(struct.pack(">iq", int(part), int(row)))
    return digest.hexdigest()


def balanced_view(cell: dict[str, Any]) -> tuple[np.ndarray, np.ndarray, dict[str, Any]]:
    per_case = min(len(case["rows"]) for case in cell["cases"])
    matrices: list[np.ndarray] = []
    labels: list[np.ndarray] = []
    reports: list[dict[str, Any]] = []
    for position, case in enumerate(cell["cases"]):
        base = f"{SEED}\0{case['identity']}\0".encode()
        candidates: list[tuple[bytes, int, int, int]] = []
        for index, (part, row) in enumerate(zip(case["parts"], case["rows"])):
            digest = hashlib.sha256(base + str(int(part)).encode() + b"\0" + str(int(row)).encode()).digest()
            candidates.append((digest, int(part), int(row), index))
        chosen = sorted(candidates)[:per_case]
        chosen.sort(key=lambda item: (item[1], item[2]))
        indices = np.asarray([item[3] for item in chosen], dtype=np.int64)
        parts, rows = case["parts"][indices], case["rows"][indices]
        matrices.append(case["X"][indices])
        labels.append(np.full(per_case, 1 if position == 0 else 0, dtype=np.int8))
        reports.append(
            {"identity": case["identity"], "rows": per_case, "selected_keyset_sha256": key_hash(parts, rows)}
        )
    return np.concatenate(matrices), np.concatenate(labels), {
        "case_order": [case["identity"] for case in cell["cases"]],
        "cases": reports,
        "replacement": False,
        "rows": 4 * per_case,
        "rows_per_case": per_case,
        "selection": "smallest_existing_deterministic_sha256_sampling_keys",
    }


def mi_scores(X: np.ndarray, y: np.ndarray, kinds: list[str]) -> np.ndarray:
    discrete = np.asarray([kind == "missing_indicator" for kind in kinds], dtype=bool)
    with parallel_backend("threading", n_jobs=4):
        values = mutual_info_classif(
            X,
            y,
            discrete_features=discrete,
            n_neighbors=3,
            random_state=SEED,
            n_jobs=4,
        )
    return np.asarray(values, dtype=np.float64)


def expected_mi(X: np.ndarray, y: np.ndarray, names: list[str], kinds: list[str]) -> list[dict[str, Any]]:
    values = mi_scores(X, y, kinds)
    order = sorted(range(len(names)), key=lambda index: (-float(values[index]), names[index]))
    return [
        {"feature": names[index], "rank": rank, "score": float(values[index])}
        for rank, index in enumerate(order, 1)
    ]


def independent_discretization(values: np.ndarray) -> tuple[np.ndarray, dict[str, Any]]:
    categories = np.unique(values)
    if categories.size <= 16:
        return np.searchsorted(categories, values).astype(np.int16), {
            "bins": int(categories.size),
            "mode": "exact_sorted_categories",
        }
    cuts = np.unique(np.quantile(values, np.arange(1, 16) / 16.0, method="inverted_cdf"))
    return np.searchsorted(cuts, values, side="right").astype(np.int16), {
        "bins": int(cuts.size + 1),
        "boundaries": [float(value) for value in cuts],
        "mode": "quantile_inverted_cdf",
    }


def expected_mrmr(
    X: np.ndarray, y: np.ndarray, names: list[str], kinds: list[str]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    raw_relevance = mi_scores(X, y, kinds)
    counts = np.bincount(y.astype(np.int64))
    probabilities = counts[counts > 0] / counts.sum()
    entropy = float(-np.sum(probabilities * np.log(probabilities)))
    relevance = np.clip(raw_relevance / entropy, 0.0, 1.0)
    coded: list[np.ndarray] = []
    descriptions: list[dict[str, Any]] = []
    for index, name in enumerate(names):
        codes, description = independent_discretization(X[:, index])
        coded.append(codes)
        descriptions.append({"feature": name, **description})
    selected: list[int] = []
    available = list(range(len(names)))
    redundancy: dict[tuple[int, int], float] = {}
    result: list[dict[str, Any]] = []
    while available:
        evaluated: list[tuple[int, float, float, float]] = []
        for candidate in available:
            if selected:
                pair_values: list[float] = []
                for prior in selected:
                    pair = tuple(sorted((candidate, prior)))
                    if pair not in redundancy:
                        redundancy[pair] = float(
                            normalized_mutual_info_score(coded[candidate], coded[prior], average_method="arithmetic")
                        )
                    pair_values.append(redundancy[pair])
                mean_redundancy = float(np.mean(pair_values))
            else:
                mean_redundancy = 0.0
            criterion = float(relevance[candidate] - mean_redundancy)
            evaluated.append((candidate, criterion, float(relevance[candidate]), mean_redundancy))
        chosen, criterion, rel, mean_redundancy = sorted(
            evaluated, key=lambda item: (-item[1], -item[2], names[item[0]])
        )[0]
        selected.append(chosen)
        available.remove(chosen)
        result.append(
            {
                "criterion": criterion,
                "feature": names[chosen],
                "mean_redundancy": mean_redundancy,
                "rank": len(result) + 1,
                "relevance": rel,
                "score": criterion,
            }
        )
    return result, {
        "continuous_discretization": descriptions,
        "redundancy_pairs_computed": len(redundancy),
        "target_entropy_nats": entropy,
    }


def expected_forest(
    X: np.ndarray, y: np.ndarray, weights: np.ndarray, names: list[str]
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
    estimator = RandomForestClassifier(**parameters)
    with parallel_backend("threading", n_jobs=4):
        estimator.fit(X, y, sample_weight=weights)
        importance = permutation_importance(
            estimator,
            X,
            y,
            scoring="balanced_accuracy",
            n_repeats=10,
            n_jobs=4,
            random_state=SEED,
            sample_weight=weights,
            max_samples=1.0,
        )
    means = np.asarray(importance.importances_mean)
    order = sorted(range(len(names)), key=lambda index: (-float(means[index]), names[index]))
    ranking = [
        {
            "feature": names[index],
            "permutation_decreases": [float(value) for value in importance.importances[index]],
            "rank": rank,
            "score": float(means[index]),
            "standard_deviation": float(importance.importances_std[index]),
        }
        for rank, index in enumerate(order, 1)
    ]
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
            balanced_accuracy_score(y, estimator.predict(X), sample_weight=weights)
        ),
    }
    return ranking, diagnostics


def expected_subsets(ranking: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "effective_k": min(k, len(ranking)),
            "features": [item["feature"] for item in ranking[:k]],
            "requested_k": k,
            "status": "completed",
        }
        for k in KS
    ]


def compare(expected: Any, observed: Any, label: str, errors: list[str]) -> None:
    if isinstance(expected, float) and isinstance(observed, (int, float)) and not isinstance(observed, bool):
        if not math.isclose(expected, float(observed), rel_tol=1e-12, abs_tol=1e-12):
            errors.append(f"{label}: {observed!r} != {expected!r}")
        return
    if type(expected) is not type(observed):
        errors.append(f"{label}: tipo {type(observed).__name__} != {type(expected).__name__}")
        return
    if isinstance(expected, dict):
        if set(expected) != set(observed):
            errors.append(f"{label}: chaves divergentes")
            return
        for key in expected:
            compare(expected[key], observed[key], f"{label}.{key}", errors)
            if len(errors) >= 30:
                return
    elif isinstance(expected, list):
        if len(expected) != len(observed):
            errors.append(f"{label}: comprimento {len(observed)} != {len(expected)}")
            return
        for index, (expected_item, observed_item) in enumerate(zip(expected, observed)):
            compare(expected_item, observed_item, f"{label}[{index}]", errors)
            if len(errors) >= 30:
                return
    elif expected != observed:
        errors.append(f"{label}: {observed!r} != {expected!r}")


def cell_record_structure(
    record: dict[str, Any], item: dict[str, Any], transformer: dict[str, Any], method: str, errors: list[str]
) -> None:
    attack, extractor, level, run = item["identity"].split("/")
    expected_fields = {
        "attack_id": attack,
        "cell_identity": item["identity"],
        "class_rows": transformer["class_rows"],
        "extractor": extractor,
        "identity": f"{item['identity']}/{method}",
        "level": level,
        "method": method,
        "output_feature_columns": item["output_feature_columns"],
        "record_type": "cell_method",
        "rows": transformer["rows"],
        "rows_by_artifact": transformer["rows_by_artifact"],
        "run_id": run,
        "schema_version": 1,
        "status": item["status"] if item["status"] != "ready" else "completed",
    }
    for key, value in expected_fields.items():
        if record.get(key) != value:
            errors.append(f"{item['identity']}/{method}: campo {key} divergente")
    provenance = record.get("provenance", {})
    expected_provenance = {
        "environment_sha256": HASHES["environment"],
        "mechanism_sha256": HASHES["selector"],
        "plan_audit_sha256": HASHES["plan_audit"],
        "plan_sha256": HASHES["plan"],
        "preprocessing_audit_sha256": HASHES["preprocessing_audit"],
        "preprocessing_manifest_sha256": HASHES["preprocessing_manifest"],
        "sample_sha256_by_artifact": transformer["sample_sha256_by_artifact"],
        "transformer_sha256": item["transformer_sha256"],
    }
    compare(expected_provenance, provenance, "provenance", errors)
    identities = [transformer["positive_artifact"], *transformer["negative_artifacts"]]
    expected_membership = []
    for identity in identities:
        membership = {
            "identity": identity,
            "label": 1 if identity == transformer["positive_artifact"] else 0,
            "rows": transformer["rows_by_artifact"][identity],
            "sample_keyset_sha256": transformer["sample_keyset_sha256_by_artifact"][identity],
        }
        if item["status"] == "ready":
            membership["normalized_mean_one_row_weight"] = transformer["case_weighting"][
                "normalized_mean_one_row_weight"
            ][identity]
        expected_membership.append(membership)
    compare(expected_membership, record.get("case_membership"), "case_membership", errors)


def audit_cell_method(
    record: dict[str, Any], item: dict[str, Any], transformer: dict[str, Any], cell: Optional[dict[str, Any]], method: str
) -> list[str]:
    errors: list[str] = []
    cell_record_structure(record, item, transformer, method, errors)
    if item["status"] == "not_analyzable_after_preprocessing":
        expected = [
            {
                "effective_k": 0,
                "features": [],
                "reason": "no_predictor_after_frozen_preprocessing",
                "requested_k": k,
                "status": "not_analyzable_after_preprocessing",
            }
            for k in KS
        ]
        if record.get("reason") != "no_predictor_after_frozen_preprocessing":
            errors.append("razão não analisável divergente")
        compare(expected, record.get("subsets"), "subsets", errors)
        if "ranking" in record:
            errors.append("ranking indevido em célula não analisável")
        return errors
    if cell is None:
        return ["matriz reconstruída ausente"]
    compare(cell["names"], record.get("feature_order"), "feature_order", errors)
    if method in {"mutual_information", "mrmr"}:
        X, y, report = balanced_view(cell)
        compare(report, record.get("equal_case_filter_view"), "equal_case_filter_view", errors)
        if record.get("input_view") != "equal_case_filter_view":
            errors.append("input_view do filtro divergente")
        if method == "mutual_information":
            ranking = expected_mi(X, y, cell["names"], cell["kinds"])
            diagnostics = {
                "discrete_features": [
                    name for name, kind in zip(cell["names"], cell["kinds"]) if kind == "missing_indicator"
                ],
                "n_jobs": 4,
                "n_neighbors": 3,
                "random_state": SEED,
            }
        else:
            ranking, diagnostics = expected_mrmr(X, y, cell["names"], cell["kinds"])
    else:
        if record.get("input_view") != "all_transformed_sampled_rows_with_case_weights":
            errors.append("input_view da floresta divergente")
        ranking, diagnostics = expected_forest(cell["X"], cell["y"], cell["weights"], cell["names"])
    compare(ranking, record.get("ranking"), "ranking", errors)
    compare(diagnostics, record.get("diagnostics"), "diagnostics", errors)
    compare(expected_subsets(ranking), record.get("subsets"), "subsets", errors)
    return errors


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


def independent_stability(records: list[dict[str, Any]], requested_k: int) -> dict[str, Any]:
    selected_sets: list[set[str]] = []
    universes: list[set[str]] = []
    occurrences: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
    cell_sets: list[dict[str, Any]] = []
    for record in records:
        first = record["ranking"][:requested_k]
        selected = {entry["feature"] for entry in first}
        selected_sets.append(selected)
        universes.append({entry["feature"] for entry in record["ranking"]})
        cell_sets.append(
            {
                "cell_identity": record["cell_identity"],
                "effective_k": len(first),
                "features": [entry["feature"] for entry in first],
                "level": record["level"],
                "run_id": record["run_id"],
            }
        )
        ranks = {entry["feature"]: entry["rank"] for entry in record["ranking"]}
        for feature in selected:
            occurrences[feature].append((record["run_id"], record["level"], ranks[feature]))
    stable: list[dict[str, Any]] = []
    for feature, hits in occurrences.items():
        runs = sorted({item[0] for item in hits})
        levels = sorted({item[1] for item in hits})
        if len(runs) >= 2 and len(levels) >= 2:
            stable.append(
                {
                    "feature": feature,
                    "mean_reciprocal_rank": float(np.mean([1.0 / item[2] for item in hits])),
                    "selected_cells": len(hits),
                    "distinct_runs": len(runs),
                    "distinct_levels": len(levels),
                    "runs": runs,
                    "levels": levels,
                }
            )
    stable.sort(
        key=lambda item: (
            -item["selected_cells"],
            -item["distinct_runs"],
            -item["distinct_levels"],
            -item["mean_reciprocal_rank"],
            item["feature"],
        )
    )
    consensus = [item["feature"] for item in stable[:requested_k]]
    comparisons: list[dict[str, Any]] = []
    for left, right in itertools.combinations(range(9), 2):
        A, B = selected_sets[left], selected_sets[right]
        intersection, union = len(A & B), len(A | B)
        universe_size = len(universes[left] | universes[right])
        chance = len(A) * len(B) / universe_size if universe_size else 0.0
        denominator = min(len(A), len(B)) - chance
        value = float((intersection - chance) / denominator) if denominator > 0 else None
        comparisons.append(
            {
                "cell_a": records[left]["cell_identity"],
                "cell_b": records[right]["cell_identity"],
                "intersection_size": intersection,
                "jaccard": float(intersection / union) if union else 1.0,
                "kuncheva": value,
                "kuncheva_reason": None if value is not None else "degenerate_universe",
                "same_level_across_runs": records[left]["level"] == records[right]["level"]
                and records[left]["run_id"] != records[right]["run_id"],
                "same_run_across_levels": records[left]["run_id"] == records[right]["run_id"]
                and records[left]["level"] != records[right]["level"],
                "union_size": union,
                "universe_size": universe_size,
            }
        )

    def summary(items: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "comparisons": len(items),
            "jaccard": aggregate([item["jaccard"] for item in items]),
            "kuncheva": aggregate([item["kuncheva"] for item in items if item["kuncheva"] is not None]),
            "kuncheva_undefined": sum(item["kuncheva"] is None for item in items),
        }

    return {
        "cell_sets": cell_sets,
        "consensus_effective_k": len(consensus),
        "consensus_features": consensus,
        "pairwise_comparisons": comparisons,
        "requested_k": requested_k,
        "stability_summary": {
            "all_pairs": summary(comparisons),
            "same_level_across_runs": summary([x for x in comparisons if x["same_level_across_runs"]]),
            "same_run_across_levels": summary([x for x in comparisons if x["same_run_across_levels"]]),
        },
        "stable_feature_details": stable,
        "status": "completed" if consensus else "no_stable_features",
        "underfilled": len(consensus) < requested_k,
    }


def audit_pair_method(record: dict[str, Any], pair: str, method: str, cells: list[dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    attack, extractor = pair.split("/")
    if record.get("identity") != f"{pair}/{method}" or record.get("record_type") != "pair_method":
        errors.append("identidade/tipo do registro par-método divergente")
    expected_fields = {
        "attack_id": attack,
        "extractor": extractor,
        "method": method,
        "pair_identity": pair,
        "schema_version": 1,
    }
    for key, value in expected_fields.items():
        if record.get(key) != value:
            errors.append(f"campo par-método divergente: {key}")
    provenance = record.get("provenance", {})
    for key, value in {
        "environment_sha256": HASHES["environment"],
        "mechanism_sha256": HASHES["selector"],
        "plan_audit_sha256": HASHES["plan_audit"],
        "plan_sha256": HASHES["plan"],
        "preprocessing_audit_sha256": HASHES["preprocessing_audit"],
        "preprocessing_manifest_sha256": HASHES["preprocessing_manifest"],
    }.items():
        if provenance.get(key) != value:
            errors.append(f"proveniência par-método divergente: {key}")
    statuses = {cell["status"] for cell in cells}
    if statuses == {"completed"}:
        if record.get("status") != "completed":
            errors.append("status analisável divergente")
        expected = [independent_stability(cells, k) for k in KS]
    elif statuses == {"not_analyzable_after_preprocessing"}:
        if record.get("status") != "not_analyzable_after_preprocessing":
            errors.append("status não analisável divergente")
        expected = [
            {
                "consensus_effective_k": 0,
                "consensus_features": [],
                "reason": "all_nine_cells_not_analyzable_after_preprocessing",
                "requested_k": k,
                "status": "not_analyzable_after_preprocessing",
            }
            for k in KS
        ]
    else:
        return [f"status misto indevido: {statuses}"]
    compare(expected, record.get("stability"), "stability", errors)
    return errors


def checkpoint_valid(path: Path, inputs: dict[str, str], auditor_sha: str) -> bool:
    try:
        record = load(path)
        return (
            record.get("status") == "approved"
            and record.get("inputs") == inputs
            and record.get("auditor_sha256") == auditor_sha
            and record.get("selector_sha256") == HASHES["selector"]
            and record.get("errors") == []
        )
    except (FileNotFoundError, json.JSONDecodeError, TypeError, ValueError):
        return False


def write_checkpoint(path: Path, identity: str, inputs: dict[str, str], auditor_sha: str, errors: list[str]) -> None:
    atomic_json(
        path,
        {
            "audited_at_utc": now(),
            "auditor_sha256": auditor_sha,
            "errors": errors,
            "identity": identity,
            "inputs": inputs,
            "selector_sha256": HASHES["selector"],
            "status": "approved" if not errors else "rejected",
        },
    )


def summary(status: str, phase: str, completed: int, error: Optional[str] = None) -> None:
    atomic_json(
        CACHE / "summary.json",
        {
            "completed_checkpoints": completed,
            "error": error,
            "phase": phase,
            "planned_checkpoints": PLANNED_CHECKPOINTS,
            "status": status,
            "updated_at_utc": now(),
        },
    )


def independent_agreements(pair: str, records: dict[str, dict[str, Any]]) -> dict[str, Any]:
    if any(record["status"] != "completed" for record in records.values()):
        return {
            "pair_identity": pair,
            "reason": "pair_not_analyzable_after_preprocessing",
            "status": "not_analyzable_after_preprocessing",
        }
    consensus = {
        method: {entry["requested_k"]: set(entry["consensus_features"]) for entry in record["stability"]}
        for method, record in records.items()
    }
    values: list[dict[str, Any]] = []
    for k in KS:
        for left, right in itertools.combinations(METHODS, 2):
            A, B = consensus[left][k], consensus[right][k]
            union = A | B
            values.append(
                {
                    "intersection_size": len(A & B),
                    "jaccard": float(len(A & B) / len(union)) if union else 1.0,
                    "method_a": left,
                    "method_b": right,
                    "requested_k": k,
                    "union_size": len(union),
                }
            )
    return {"agreements": values, "pair_identity": pair, "status": "completed"}


def execute(
    preprocessing: dict[str, Any], selection: dict[str, Any], auditor_sha: str, rerun: bool
) -> int:
    completed = 0
    errors_total: list[str] = []
    summary("running", "cell_methods", completed)
    cell_entries = {entry["identity"]: entry for entry in selection["cell_method_records"]}
    pair_entries = {entry["identity"]: entry for entry in selection["pair_method_records"]}
    transformers = {entry["identity"]: entry for entry in preprocessing["transformers"]}
    cell_records: dict[tuple[str, str], tuple[dict[str, Any], str]] = {}
    pair_records: dict[tuple[str, str], tuple[dict[str, Any], str]] = {}
    verified_samples: set[tuple[str, str]] = set()
    try:
        for cell_identity in sorted(transformers):
            item = transformers[cell_identity]
            transformer = transformer_document(item)
            verify_transformer_samples(transformer, verified_samples)
            reconstructed: Optional[dict[str, Any]] = None
            for method in METHODS:
                identity = f"{cell_identity}/{method}"
                entry = cell_entries.get(identity)
                if entry is None:
                    raise ValueError(f"registro célula-método ausente: {identity}")
                path = resolve(entry["path"])
                protected(path)
                expected_path = ROOT / "analises/preparacao_qp4/execucoes/selecao_atributos_a2_catalogo_v2/cell_methods" / cell_identity / f"{method}.json"
                if path.resolve() != expected_path.resolve():
                    raise ValueError(f"caminho célula-método divergente: {identity}")
                record_sha = sha(path)
                if record_sha != entry["sha256"]:
                    raise ValueError(f"hash célula-método divergente: {identity}")
                record = load(path)
                inputs = {
                    "selection_record_sha256": record_sha,
                    "transformer_sha256": item["transformer_sha256"],
                }
                audit_path = CACHE / "cell_methods" / cell_identity / f"{method}.json"
                if rerun or not checkpoint_valid(audit_path, inputs, auditor_sha):
                    guard()
                    if item["status"] == "ready" and reconstructed is None:
                        reconstructed = reconstruct_cell(transformer, verified_samples)
                    errors = audit_cell_method(record, item, transformer, reconstructed, method)
                    write_checkpoint(audit_path, identity, inputs, auditor_sha, errors)
                    if errors:
                        errors_total.extend(f"{identity}: {error}" for error in errors)
                        raise ValueError(f"auditoria rejeitou {identity}: {errors[0]}")
                cell_records[(cell_identity, method)] = (record, record_sha)
                completed += 1
                print(f"[audit {completed}/{PLANNED_CHECKPOINTS}] approved {identity}", flush=True)
                summary("running", "cell_methods", completed)
            del reconstructed

        summary("running", "pair_methods", completed)
        grouped: dict[str, list[str]] = defaultdict(list)
        for cell_identity in transformers:
            attack, extractor, _level, _run = cell_identity.split("/")
            grouped[f"{attack}/{extractor}"].append(cell_identity)
        for pair in sorted(grouped):
            identities = sorted(grouped[pair])
            if len(identities) != 9:
                raise ValueError(f"células do par divergentes: {pair}")
            for method in METHODS:
                identity = f"{pair}/{method}"
                entry = pair_entries.get(identity)
                if entry is None:
                    raise ValueError(f"registro par-método ausente: {identity}")
                path = resolve(entry["path"])
                protected(path)
                expected_path = ROOT / "analises/preparacao_qp4/execucoes/selecao_atributos_a2_catalogo_v2/pair_methods" / pair / f"{method}.json"
                if path.resolve() != expected_path.resolve():
                    raise ValueError(f"caminho par-método divergente: {identity}")
                record_sha = sha(path)
                if record_sha != entry["sha256"]:
                    raise ValueError(f"hash par-método divergente: {identity}")
                record = load(path)
                source_hashes = {cell: cell_records[(cell, method)][1] for cell in identities}
                inputs = {"selection_record_sha256": record_sha, **{
                    f"cell::{key}": value for key, value in source_hashes.items()
                }}
                audit_path = CACHE / "pair_methods" / pair / f"{method}.json"
                if rerun or not checkpoint_valid(audit_path, inputs, auditor_sha):
                    guard()
                    provenance_hashes = record.get("provenance", {}).get("cell_method_record_sha256")
                    local_errors: list[str] = []
                    compare(source_hashes, provenance_hashes, "cell_method_record_sha256", local_errors)
                    local_errors.extend(
                        audit_pair_method(record, pair, method, [cell_records[(cell, method)][0] for cell in identities])
                    )
                    write_checkpoint(audit_path, identity, inputs, auditor_sha, local_errors)
                    if local_errors:
                        errors_total.extend(f"{identity}: {error}" for error in local_errors)
                        raise ValueError(f"auditoria rejeitou {identity}: {local_errors[0]}")
                pair_records[(pair, method)] = (record, record_sha)
                completed += 1
                print(f"[audit {completed}/{PLANNED_CHECKPOINTS}] approved {identity}", flush=True)
                summary("running", "pair_methods", completed)

        agreement_errors: list[str] = []
        expected_agreements = [
            independent_agreements(pair, {method: pair_records[(pair, method)][0] for method in METHODS})
            for pair in sorted(grouped)
        ]
        compare(expected_agreements, selection.get("method_agreement"), "method_agreement", agreement_errors)
        if agreement_errors:
            raise ValueError(f"concordância entre métodos divergente: {agreement_errors[0]}")
        result = {
            "audited_at_utc": now(),
            "auditor": {"path": portable(SCRIPT), "sha256": auditor_sha},
            "checks": {
                "cell_method_checkpoints": 1701,
                "method_agreement_pairs": 63,
                "pair_method_checkpoints": 189,
                "total_checkpoints": PLANNED_CHECKPOINTS,
            },
            "environment_sha256": HASHES["environment"],
            "errors": [],
            "plan_audit_sha256": HASHES["plan_audit"],
            "plan_sha256": HASHES["plan"],
            "preprocessing_audit_sha256": HASHES["preprocessing_audit"],
            "preprocessing_manifest_sha256": HASHES["preprocessing_manifest"],
            "schema_version": 1,
            "selection_manifest_sha256": sha(SELECTION_MANIFEST),
            "selector_sha256": HASHES["selector"],
            "status": "approved",
            "test_accessed": False,
            "validation_accessed": False,
        }
        atomic_json(RESULT, result)
        summary("completed", "finished", completed)
        print(f"[audit] state=completed checkpoints={completed}/{PLANNED_CHECKPOINTS} result_sha256={sha(RESULT)}")
        return 0
    except GuardrailPause as exc:
        summary("paused_guardrail", "cell_methods" if completed < 1701 else "pair_methods", completed, str(exc))
        print(f"[audit] state=paused_guardrail error={exc}", file=sys.stderr, flush=True)
        return 75
    except BaseException as exc:
        summary("failed", "cell_methods" if completed < 1701 else "pair_methods", completed, f"{type(exc).__name__}: {exc}")
        raise


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    preprocessing, selection = validate_prerequisites(require_selection=not args.dry_run)
    if args.dry_run:
        print(
            json.dumps(
                {
                    "planned_checkpoints": PLANNED_CHECKPOINTS,
                    "selection_manifest_present": selection is not None,
                    "state": "ready" if selection is not None else "awaiting_selection",
                    "transformers": len(preprocessing["transformers"]),
                    "validation_and_test_accessed": False,
                },
                sort_keys=True,
            )
        )
        return 0
    assert selection is not None
    CACHE.mkdir(parents=True, exist_ok=True)
    with (CACHE / ".lock").open("a+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("[audit] outra execução mantém o lock", file=sys.stderr)
            return 73
        return execute(preprocessing, selection, sha(SCRIPT), args.rerun_checkpoints)


if __name__ == "__main__":
    raise SystemExit(main())
