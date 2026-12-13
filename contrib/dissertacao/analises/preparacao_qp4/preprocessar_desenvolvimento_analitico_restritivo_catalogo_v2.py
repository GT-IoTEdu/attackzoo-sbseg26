#!/usr/bin/env python3
"""Amostra artefatos físicos e ajusta transformadores QP4 por célula."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import heapq
import json
import math
import os
import resource
import shutil
import struct
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Optional, Sequence

import numpy as np
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PLAN = HERE / "plano_consolidacao_preprocessamento_analitico_catalogo_v2.json"
PLAN_AUDIT = HERE / "resultado_auditoria_plano_consolidacao_preprocessamento_analitico_catalogo_v2.json"
INVENTORY = HERE / "inventario_analitico_restritivo_catalogo_v2.json"
INVENTORY_AUDIT = HERE / "resultado_auditoria_inventario_analitico_restritivo_catalogo_v2.json"
OUTPUT = HERE / "manifesto_preprocessamento_analitico_restritivo_catalogo_v2.json"
CACHE = HERE / "execucoes/preprocessamento_analitico_restritivo_catalogo_v2"
HASHES = {
    "plan": "1998a9ec10b94772a9809abb641e37ddbf039859cd260348a53003c02ad1bd91",
    "plan_audit": "699a588d9233fd8e127c671139477ba4d7115426302c92e62b1bc87f23890cf7",
    "inventory": "d26aff1569114242ffda350c9fd75b9e9e3be068d83545b55fd491f242465e0c",
    "inventory_audit": "26930bbd5a4d90db1f964c6b66af6735bffddbf1a5c20159e88f05bc618f9ae2",
}
CAP = 100000
SEED = 20260901
KEY_COLUMNS = ("source_part", "source_row_number")
SAMPLE_METADATA = ("source_part", "source_row_number", "phase", "condition", "row_label")
BATCH_ROWS = 100000


class GuardrailPause(RuntimeError):
    """Pausa retomável causada por um guardrail operacional."""


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--smoke-test", action="store_true")
    parser.add_argument("--rerun-samples", action="store_true")
    parser.add_argument("--rerun-cells", action="store_true")
    return parser.parse_args(argv)


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def load(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"objeto JSON esperado: {path}")
    return value


def sha(path: Path, guarded: bool = False) -> str:
    digest = hashlib.sha256()
    since_guard = 0
    with path.open("rb") as handle:
        while block := handle.read(8 * 1024 * 1024):
            digest.update(block)
            since_guard += len(block)
            if guarded and since_guard >= 256 * 1024 * 1024:
                guard()
                since_guard = 0
    return digest.hexdigest()


def canonical_sha(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def portable(path: Path) -> str:
    return str(path.resolve().relative_to(ROOT.resolve()))


def memory_snapshot() -> tuple[float, float]:
    values: dict[str, int] = {}
    with Path("/proc/meminfo").open(encoding="utf-8") as handle:
        for line in handle:
            key, raw = line.split(":", 1)
            values[key] = int(raw.strip().split()[0]) * 1024
    total = values["MemTotal"]
    available = values["MemAvailable"]
    return available / 1024**3, 100.0 * (total - available) / total


def guard() -> None:
    free = shutil.disk_usage(ROOT).free / 1024**3
    load1 = os.getloadavg()[0]
    available, used = memory_snapshot()
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024**2
    reasons = []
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


def validate_normative() -> tuple[dict[str, Any], dict[str, Any]]:
    paths = {
        "plan": PLAN,
        "plan_audit": PLAN_AUDIT,
        "inventory": INVENTORY,
        "inventory_audit": INVENTORY_AUDIT,
    }
    for name, path in paths.items():
        if sha(path) != HASHES[name]:
            raise ValueError(f"hash normativo divergente: {name}")
    plan, inventory = load(PLAN), load(INVENTORY)
    if load(PLAN_AUDIT).get("status") != "approved":
        raise ValueError("auditoria do plano não aprovada")
    audit = load(INVENTORY_AUDIT)
    if audit.get("status") != "approved" or audit.get("inventory_sha256") != HASHES["inventory"]:
        raise ValueError("auditoria do inventário não aprovada")
    if inventory.get("status") != "completed" or len(inventory.get("artifacts", [])) != 756 or len(inventory.get("comparisons", [])) != 567:
        raise ValueError("inventário analítico incompleto")
    if inventory.get("validation_accessed") is not False or inventory.get("test_accessed") is not False:
        raise ValueError("proteção de splits divergente")
    return plan, inventory


def row_digest(prefix: bytes, part: int, row: int) -> bytes:
    return hashlib.sha256(prefix + str(part).encode() + b"\0" + str(row).encode()).digest()


def selection_prefix(identity: str) -> bytes:
    return f"{SEED}\0{identity}\0".encode()


def choose_keys(source: Path, identity: str, included_rows: int) -> Optional[dict[int, np.ndarray]]:
    if included_rows <= CAP:
        return None
    prefix = selection_prefix(identity)
    heap: list[tuple[int, int, int]] = []
    observed = 0
    parquet = pq.ParquetFile(source)
    for batch in parquet.iter_batches(batch_size=BATCH_ROWS, columns=["analysis_included", *KEY_COLUMNS]):
        included = np.asarray(batch.column("analysis_included").to_numpy(zero_copy_only=False), dtype=bool)
        parts = np.asarray(batch.column("source_part").to_numpy(zero_copy_only=False), dtype=np.int64)[included]
        rows = np.asarray(batch.column("source_row_number").to_numpy(zero_copy_only=False), dtype=np.int64)[included]
        observed += len(rows)
        for part, row in zip(parts, rows):
            part_i, row_i = int(part), int(row)
            key = int.from_bytes(row_digest(prefix, part_i, row_i), "big")
            entry = (-key, -part_i, -row_i)
            if len(heap) < CAP:
                heapq.heappush(heap, entry)
            else:
                worst = (-heap[0][0], -heap[0][1], -heap[0][2])
                if (key, part_i, row_i) < worst:
                    heapq.heapreplace(heap, entry)
    if observed != included_rows or len(heap) != CAP:
        raise ValueError(f"contagem incluída divergente ao selecionar {identity}: {observed}/{included_rows}")
    grouped: dict[int, list[int]] = {}
    for _negative_key, negative_part, negative_row in heap:
        grouped.setdefault(-negative_part, []).append(-negative_row)
    return {part: np.asarray(sorted(rows), dtype=np.int64) for part, rows in grouped.items()}


def selection_mask(parts: np.ndarray, rows: np.ndarray, selected: Optional[dict[int, np.ndarray]]) -> np.ndarray:
    if selected is None:
        return np.ones(len(rows), dtype=bool)
    result = np.zeros(len(rows), dtype=bool)
    for part, accepted in selected.items():
        local = parts == part
        if local.any():
            result[local] = np.isin(rows[local], accepted, assume_unique=False)
    return result


def keyset_sha(parts: np.ndarray, rows: np.ndarray) -> str:
    digest = hashlib.sha256()
    for part, row in zip(parts, rows):
        digest.update(struct.pack(">iq", int(part), int(row)))
    return digest.hexdigest()


def value_counts(array: pa.ChunkedArray | pa.Array) -> dict[str, int]:
    counts = pc.value_counts(array).to_pylist()
    return dict(sorted((str(item["values"]), int(item["counts"])) for item in counts))


def sample_paths(base: Path, identity: str) -> tuple[Path, Path]:
    directory = base / "samples" / identity
    return directory / "sample.parquet", directory / "report.json"


def valid_sample(report_path: Path, artifact: dict[str, Any], mechanism_sha: str) -> Optional[dict[str, Any]]:
    try:
        report = load(report_path)
        sample = ROOT / report["sample_path"] if not Path(report["sample_path"]).is_absolute() else Path(report["sample_path"])
        source = ROOT / artifact["output_path"]
        if (
            report.get("status") == "approved"
            and report.get("identity") == artifact["identity"]
            and report.get("mechanism_sha256") == mechanism_sha
            and report.get("inventory_sha256") == HASHES["inventory"]
            and report.get("source_sha256") == artifact["output_sha256"]
            and report.get("source_fingerprint") == {"bytes": source.stat().st_size, "mtime_ns": source.stat().st_mtime_ns}
            and sample.is_file()
            and report.get("sample_fingerprint") == {"bytes": sample.stat().st_size, "mtime_ns": sample.stat().st_mtime_ns}
            and report.get("sample_sha256") == sha(sample)
        ):
            return report
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        pass
    return None


def sample_artifact(artifact: dict[str, Any], base: Path, mechanism_sha: str) -> dict[str, Any]:
    identity = artifact["identity"]
    source = (ROOT / artifact["output_path"]).resolve()
    if any(token in str(source) or token in identity for token in ("run04", "run05")):
        raise ValueError(f"caminho protegido: {identity}")
    if source.stat().st_size != artifact["bytes"] or sha(source, guarded=True) != artifact["output_sha256"]:
        raise ValueError(f"integridade da fonte divergente: {identity}")
    selected = choose_keys(source, identity, int(artifact["included_rows"]))
    feature_columns = [field["name"] for field in FEATURE_SCHEMAS[artifact["feature_schema_sha256"]]]
    columns = ["analysis_included", *SAMPLE_METADATA, *feature_columns]
    parquet = pq.ParquetFile(source)
    fragments: list[pa.Table] = []
    for batch in parquet.iter_batches(batch_size=BATCH_ROWS, columns=columns):
        included = np.asarray(batch.column("analysis_included").to_numpy(zero_copy_only=False), dtype=bool)
        parts = np.asarray(batch.column("source_part").to_numpy(zero_copy_only=False), dtype=np.int64)
        rows = np.asarray(batch.column("source_row_number").to_numpy(zero_copy_only=False), dtype=np.int64)
        mask = included & selection_mask(parts, rows, selected)
        if mask.any():
            table = pa.Table.from_batches([batch]).filter(pa.array(mask)).select([*SAMPLE_METADATA, *feature_columns])
            fragments.append(table)
    if not fragments:
        raise ValueError(f"amostra vazia: {identity}")
    table = pa.concat_tables(fragments, promote_options="default")
    order = pc.sort_indices(table, sort_keys=[("source_part", "ascending"), ("source_row_number", "ascending")])
    table = pc.take(table, order)
    expected_rows = min(CAP, int(artifact["included_rows"]))
    if table.num_rows != expected_rows:
        raise ValueError(f"tamanho da amostra divergente: {identity}: {table.num_rows}/{expected_rows}")
    parts = np.asarray(table["source_part"].combine_chunks().to_numpy(zero_copy_only=False), dtype=np.int64)
    rows = np.asarray(table["source_row_number"].combine_chunks().to_numpy(zero_copy_only=False), dtype=np.int64)
    if len({(int(part), int(row)) for part, row in zip(parts, rows)}) != table.num_rows:
        raise ValueError(f"chaves duplicadas: {identity}")
    sample_path, report_path = sample_paths(base, identity)
    sample_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = sample_path.with_name(f".{sample_path.name}.tmp-{os.getpid()}")
    pq.write_table(table, temporary, compression="zstd", row_group_size=BATCH_ROWS)
    os.replace(temporary, sample_path)
    prefix = selection_prefix(identity)
    maximum_key = max(row_digest(prefix, int(part), int(row)) for part, row in zip(parts, rows)).hex() if selected is not None else None
    record = {
        "schema_version": 1,
        "identity": identity,
        "status": "approved",
        "mechanism_sha256": mechanism_sha,
        "inventory_sha256": HASHES["inventory"],
        "source_path": artifact["output_path"],
        "source_sha256": artifact["output_sha256"],
        "source_fingerprint": {"bytes": source.stat().st_size, "mtime_ns": source.stat().st_mtime_ns},
        "source_included_rows": artifact["included_rows"],
        "sampling": {
            "algorithm": "smallest_unsigned_sha256",
            "serialization": "utf8(seed\\0identity\\0source_part\\0source_row_number)",
            "seed": SEED,
            "cap": CAP,
            "capped": artifact["included_rows"] > CAP,
            "maximum_selected_sha256": maximum_key,
        },
        "sample_path": portable(sample_path) if sample_path.is_relative_to(ROOT) else str(sample_path),
        "sample_report_path": portable(report_path) if report_path.is_relative_to(ROOT) else str(report_path),
        "sample_sha256": sha(sample_path),
        "sample_fingerprint": {"bytes": sample_path.stat().st_size, "mtime_ns": sample_path.stat().st_mtime_ns},
        "sample_bytes": sample_path.stat().st_size,
        "sample_rows": table.num_rows,
        "sample_keyset_sha256": keyset_sha(parts, rows),
        "label_counts": value_counts(table["row_label"]),
        "phase_counts": value_counts(table["phase"]),
        "condition_counts": value_counts(table["condition"]),
        "feature_schema_sha256": artifact["feature_schema_sha256"],
        "feature_columns": len(feature_columns),
        "completed_at_utc": now(),
    }
    atomic_json(report_path, record)
    return record


def finite_numeric(array: pa.ChunkedArray) -> tuple[np.ndarray, int, int]:
    values = np.asarray(array.combine_chunks().to_numpy(zero_copy_only=False), dtype=np.float64)
    null_or_nan = np.isnan(values)
    infinite = np.isinf(values)
    return values, int(null_or_nan.sum()), int(infinite.sum())


def cell_path(base: Path, identity: str) -> Path:
    return base / "transformers" / f"{identity}.json"


def valid_cell(path: Path, cell: dict[str, Any], sample_index: dict[str, dict[str, Any]], mechanism_sha: str) -> Optional[dict[str, Any]]:
    try:
        value = load(path)
        expected_samples = {
            identity: sample_index[identity]["sample_sha256"]
            for identity in [cell["positive_artifact"], *cell["negative_artifacts"]]
        }
        if (
            value.get("status") in {"ready", "not_analyzable_after_preprocessing"}
            and value.get("identity") == cell["identity"]
            and value.get("mechanism_sha256") == mechanism_sha
            and value.get("inventory_sha256") == HASHES["inventory"]
            and value.get("sample_sha256_by_artifact") == expected_samples
        ):
            return value
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        pass
    return None


def fit_cell(cell: dict[str, Any], sample_index: dict[str, dict[str, Any]], view_index: dict[str, dict[str, Any]], base: Path, mechanism_sha: str) -> dict[str, Any]:
    identities = [cell["positive_artifact"], *cell["negative_artifacts"]]
    samples = [sample_index[identity] for identity in identities]
    view = view_index[cell["predictor_view_sha256"]]
    fields = view["retained_fields"]
    columns = [field["name"] for field in fields]
    tables = []
    for sample in samples:
        path = Path(sample["sample_path"])
        if not path.is_absolute():
            path = ROOT / path
        if sha(path) != sample["sample_sha256"]:
            raise ValueError(f"hash da amostra divergente: {sample['identity']}")
        tables.append(pq.read_table(path, columns=columns))
    total_rows = sum(table.num_rows for table in tables)
    if total_rows == 0:
        raise ValueError(f"célula vazia: {cell['identity']}")
    missing_limit = 0.99
    dominant_limit = 0.995
    feature_stats: list[dict[str, Any]] = []
    output_features: list[dict[str, Any]] = []
    dropped = Counter()
    for field in fields:
        name, type_name = field["name"], field["type"]
        arrays = [table[name] for table in tables]
        if not (pa.types.is_floating(arrays[0].type) or pa.types.is_integer(arrays[0].type) or pa.types.is_boolean(arrays[0].type)):
            raise ValueError(f"preditor categórico inesperado no esquema restritivo: {cell['identity']}/{name}/{type_name}")
        values, null_or_nan, infinite = finite_numeric(pa.chunked_array([chunk for array in arrays for chunk in array.chunks]))
        missing_mask = ~np.isfinite(values)
        missing = int(missing_mask.sum())
        missing_fraction = missing / total_rows
        stat: dict[str, Any] = {
            "name": name,
            "source_type": type_name,
            "rows": total_rows,
            "null_or_nan": null_or_nan,
            "positive_or_negative_infinity": infinite,
            "missing_after_non_finite_conversion": missing,
            "missing_fraction": missing_fraction,
        }
        if missing_fraction >= missing_limit:
            stat.update({"status": "dropped", "reason": "missing_fraction_greater_or_equal_0.99"})
            dropped[stat["reason"]] += 1
            feature_stats.append(stat)
            continue
        finite = values[~missing_mask]
        median = float(np.median(finite))
        imputed = values.copy()
        imputed[missing_mask] = median
        uniques, counts = np.unique(imputed, return_counts=True)
        dominant_count = int(counts.max())
        dominant_fraction = dominant_count / total_rows
        stat.update({
            "imputation": {"strategy": "median", "value": median},
            "unique_values_after_imputation": int(len(uniques)),
            "dominant_count_after_imputation": dominant_count,
            "dominant_fraction_after_imputation": dominant_fraction,
        })
        if len(uniques) == 1:
            stat.update({"status": "dropped", "reason": "zero_variance_after_imputation"})
            dropped[stat["reason"]] += 1
        elif dominant_fraction >= dominant_limit:
            stat.update({"status": "dropped", "reason": "dominant_fraction_greater_or_equal_0.995"})
            dropped[stat["reason"]] += 1
        else:
            stat.update({"status": "retained", "reason": None})
            output_features.append({"name": name, "kind": "numeric", "source": name})
        if missing and stat["status"] == "retained":
            indicator_name = f"{name}__missing"
            indicator_dominant = max(missing, total_rows - missing) / total_rows
            indicator = {
                "name": indicator_name,
                "source_type": "uint8",
                "rows": total_rows,
                "missing_fraction": 0.0,
                "unique_values_after_imputation": 2,
                "dominant_count_after_imputation": max(missing, total_rows - missing),
                "dominant_fraction_after_imputation": indicator_dominant,
                "imputation": None,
            }
            if indicator_dominant >= dominant_limit:
                indicator.update({"status": "dropped", "reason": "dominant_fraction_greater_or_equal_0.995"})
                dropped[indicator["reason"]] += 1
            else:
                indicator.update({"status": "retained", "reason": None})
                output_features.append({"name": indicator_name, "kind": "missing_indicator", "source": name})
            feature_stats.append(indicator)
        feature_stats.append(stat)
    rows_by_artifact = {sample["identity"]: int(sample["sample_rows"]) for sample in samples}
    if any(rows <= 0 for rows in rows_by_artifact.values()):
        raise ValueError(f"caso sem linhas: {cell['identity']}")
    normalized_weights = {
        identity: total_rows / (len(samples) * rows)
        for identity, rows in rows_by_artifact.items()
    }
    sample_hashes = {sample["identity"]: sample["sample_sha256"] for sample in samples}
    sample_keysets = {sample["identity"]: sample["sample_keyset_sha256"] for sample in samples}
    sample_paths_by_artifact = {sample["identity"]: sample["sample_path"] for sample in samples}
    result = {
        "schema_version": 1,
        "identity": cell["identity"],
        "status": "ready" if output_features else "not_analyzable_after_preprocessing",
        "mechanism_sha256": mechanism_sha,
        "plan_sha256": HASHES["plan"],
        "inventory_sha256": HASHES["inventory"],
        "predictor_view_sha256": cell["predictor_view_sha256"],
        "attack_id": cell["attack_id"],
        "family_id": cell["family_id"],
        "extractor": cell["extractor"],
        "level": cell["level"],
        "run_id": cell["run_id"],
        "matched_benign_service": cell["matched_benign_service"],
        "positive_artifact": cell["positive_artifact"],
        "negative_artifacts": cell["negative_artifacts"],
        "sample_sha256_by_artifact": sample_hashes,
        "sample_keyset_sha256_by_artifact": sample_keysets,
        "sample_path_by_artifact": sample_paths_by_artifact,
        "rows_by_artifact": rows_by_artifact,
        "rows": total_rows,
        "class_rows": {
            "attack": rows_by_artifact[cell["positive_artifact"]],
            "benign": sum(rows_by_artifact[item] for item in cell["negative_artifacts"]),
        },
        "case_weighting": {
            "base_row_weight": {identity: 1.0 / rows for identity, rows in rows_by_artifact.items()},
            "normalized_mean_one_row_weight": normalized_weights,
            "total_normalized_weight_per_case": total_rows / len(samples),
            "cases": len(samples),
        },
        "input_feature_columns": len(fields),
        "feature_statistics": feature_stats,
        "output_features": output_features,
        "output_feature_columns": len(output_features),
        "dropped_feature_counts": dict(sorted(dropped.items())),
        "effective_top_k": {str(k): min(k, len(output_features)) for k in (5, 10, 20)},
        "completed_at_utc": now(),
        "validation_accessed": False,
        "test_accessed": False,
    }
    path = cell_path(base, cell["identity"])
    atomic_json(path, result)
    return result


def transformer_manifest_record(value: dict[str, Any], path: Path) -> dict[str, Any]:
    return {
        "identity": value["identity"],
        "status": value["status"],
        "transformer_path": portable(path) if path.is_relative_to(ROOT) else str(path),
        "transformer_sha256": sha(path),
        "rows": value["rows"],
        "class_rows": value["class_rows"],
        "input_feature_columns": value["input_feature_columns"],
        "output_feature_columns": value["output_feature_columns"],
        "dropped_feature_counts": value["dropped_feature_counts"],
        "effective_top_k": value["effective_top_k"],
    }


def sample_manifest_record(value: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "identity", "status", "source_path", "source_sha256", "source_included_rows",
        "sampling", "sample_path", "sample_sha256", "sample_bytes", "sample_rows",
        "sample_report_path",
        "sample_keyset_sha256", "label_counts", "phase_counts", "condition_counts",
        "feature_schema_sha256", "feature_columns",
    )
    result = {key: value[key] for key in keys}
    report_path = Path(value["sample_report_path"])
    if not report_path.is_absolute():
        report_path = ROOT / report_path
    result["sample_report_sha256"] = sha(report_path)
    return result


def write_summary(status: str, phase: str, samples: int, cells: int, error: Optional[str] = None, manifest_sha: Optional[str] = None) -> None:
    atomic_json(CACHE / "summary.json", {
        "schema_version": 1,
        "status": status,
        "phase": phase,
        "planned_samples": 756,
        "completed_samples": samples,
        "planned_cells": 567,
        "completed_cells": cells,
        "updated_at_utc": now(),
        "error": error,
        "manifest_sha256": manifest_sha,
    })


def dry_run(inventory: dict[str, Any]) -> int:
    artifacts = inventory["artifacts"]
    selected = sum(min(CAP, int(item["included_rows"])) for item in artifacts)
    capped = sum(int(item["included_rows"]) > CAP for item in artifacts)
    result = {
        "schema_version": 1,
        "mode": "dry_run",
        "status": "approved",
        "physical_samples": len(artifacts),
        "capped_samples": capped,
        "logical_cells": len(inventory["comparisons"]),
        "source_included_rows_to_key": sum(int(item["included_rows"]) for item in artifacts),
        "maximum_selected_rows": selected,
        "source_bytes": sum(int(item["bytes"]) for item in artifacts),
        "sampling_cap": CAP,
        "seed": SEED,
        "validation_accessed": False,
        "test_accessed": False,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def smoke_test(inventory: dict[str, Any], mechanism_sha: str) -> int:
    artifact_index = {item["identity"]: item for item in inventory["artifacts"]}
    cell = next(item for item in inventory["comparisons"] if item["identity"] == "bf_ssh/scapy/L1/run01")
    identities = [cell["positive_artifact"], *cell["negative_artifacts"]]
    large = min(
        (item for item in inventory["artifacts"] if item["extractor"] == "scapy" and item["included_rows"] > CAP),
        key=lambda item: item["bytes"],
    )
    if large["identity"] not in identities:
        identities.append(large["identity"])
    with tempfile.TemporaryDirectory(prefix="qp4-preprocess-smoke-") as temporary:
        base = Path(temporary)
        samples = {}
        for identity in identities:
            samples[identity] = sample_artifact(artifact_index[identity], base, mechanism_sha)
        value = fit_cell(cell, samples, PREDICTOR_VIEWS, base, mechanism_sha)
        result = {
            "schema_version": 1,
            "mode": "smoke_test",
            "status": "approved" if value["status"] == "ready" else "rejected",
            "sampled_artifacts": len(samples),
            "capped_artifact": large["identity"],
            "capped_sample_rows": samples[large["identity"]]["sample_rows"],
            "cell": value["identity"],
            "cell_rows": value["rows"],
            "cell_input_features": value["input_feature_columns"],
            "cell_output_features": value["output_feature_columns"],
            "validation_accessed": False,
            "test_accessed": False,
        }
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["status"] == "approved" else 1


FEATURE_SCHEMAS: dict[str, list[dict[str, Any]]] = {}
PREDICTOR_VIEWS: dict[str, dict[str, Any]] = {}


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    _plan, inventory = validate_normative()
    global FEATURE_SCHEMAS, PREDICTOR_VIEWS
    FEATURE_SCHEMAS = {item["feature_schema_sha256"]: item["fields"] for item in inventory["feature_schemas"]}
    PREDICTOR_VIEWS = {item["predictor_view_sha256"]: item for item in inventory["predictor_views"]}
    mechanism_sha = sha(Path(__file__).resolve())
    if args.dry_run:
        return dry_run(inventory)
    if args.smoke_test:
        return smoke_test(inventory, mechanism_sha)

    CACHE.mkdir(parents=True, exist_ok=True)
    lock = (CACHE / ".lock").open("a+", encoding="utf-8")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        raise RuntimeError("outro pré-processamento está em execução") from exc
    artifacts = sorted(inventory["artifacts"], key=lambda item: item["identity"])
    cells = sorted(inventory["comparisons"], key=lambda item: item["identity"])
    sample_records: list[dict[str, Any]] = []
    transformer_records: list[dict[str, Any]] = []
    write_summary("running", "sampling", 0, 0)
    try:
        for index, artifact in enumerate(artifacts, 1):
            _sample_path, report_path = sample_paths(CACHE, artifact["identity"])
            saved = None if args.rerun_samples else valid_sample(report_path, artifact, mechanism_sha)
            if saved is not None:
                value = saved
                print(f"[sample {index}/756] skip-approved {artifact['identity']}", flush=True)
            else:
                guard()
                value = sample_artifact(artifact, CACHE, mechanism_sha)
                print(
                    f"[sample {index}/756] approved {artifact['identity']} "
                    f"rows={value['sample_rows']}/{value['source_included_rows']}", flush=True,
                )
            sample_records.append(value)
            write_summary("running", "sampling", len(sample_records), 0)
        sample_index = {item["identity"]: item for item in sample_records}
        write_summary("running", "transformers", len(sample_records), 0)
        for index, cell in enumerate(cells, 1):
            path = cell_path(CACHE, cell["identity"])
            saved = None if args.rerun_cells else valid_cell(path, cell, sample_index, mechanism_sha)
            if saved is not None:
                value = saved
                print(f"[cell {index}/567] skip-{value['status']} {cell['identity']}", flush=True)
            else:
                guard()
                value = fit_cell(cell, sample_index, PREDICTOR_VIEWS, CACHE, mechanism_sha)
                print(
                    f"[cell {index}/567] {value['status']} {cell['identity']} "
                    f"features={value['output_feature_columns']}/{value['input_feature_columns']}", flush=True,
                )
            transformer_records.append(transformer_manifest_record(value, path))
            write_summary("running", "transformers", len(sample_records), len(transformer_records))
        statuses = Counter(item["status"] for item in transformer_records)
        manifest = {
            "schema_version": 1,
            "manifest_id": "qp4_restrictive_development_preprocessing_catalog_v2",
            "generated_at_utc": now(),
            "status": "completed",
            "plan_sha256": HASHES["plan"],
            "plan_audit_sha256": HASHES["plan_audit"],
            "inventory_sha256": HASHES["inventory"],
            "inventory_audit_sha256": HASHES["inventory_audit"],
            "mechanism": {
                "path": portable(Path(__file__).resolve()),
                "sha256": mechanism_sha,
            },
            "sampling_contract": {
                "algorithm": "smallest_unsigned_sha256",
                "serialization": "utf8(seed\\0identity\\0source_part\\0source_row_number)",
                "seed": SEED,
                "cap": CAP,
                "replacement": False,
                "output_order": ["source_part", "source_row_number"],
            },
            "samples": [sample_manifest_record(item) for item in sample_records],
            "transformers": transformer_records,
            "summary": {
                "physical_samples": len(sample_records),
                "capped_samples": sum(item["sampling"]["capped"] for item in sample_records),
                "source_included_rows": sum(item["source_included_rows"] for item in sample_records),
                "selected_rows": sum(item["sample_rows"] for item in sample_records),
                "sample_bytes": sum(item["sample_bytes"] for item in sample_records),
                "logical_cells": len(transformer_records),
                "cell_statuses": dict(sorted(statuses.items())),
                "cell_rows": sum(item["rows"] for item in transformer_records),
            },
            "validation_accessed": False,
            "test_accessed": False,
        }
        atomic_json(OUTPUT, manifest)
        manifest_sha = sha(OUTPUT)
        write_summary("completed", "finished", len(sample_records), len(transformer_records), manifest_sha=manifest_sha)
        print(
            f"[preprocess] state=completed samples={len(sample_records)}/756 "
            f"cells={len(transformer_records)}/567 statuses={dict(sorted(statuses.items()))} "
            f"sha256={manifest_sha}", flush=True,
        )
        return 0
    except GuardrailPause as exc:
        write_summary("paused_guardrail", "sampling" if len(sample_records) < 756 else "transformers", len(sample_records), len(transformer_records), str(exc))
        print(f"[preprocess] state=paused_guardrail samples={len(sample_records)}/756 cells={len(transformer_records)}/567 reason={exc}", file=sys.stderr)
        return 75
    except KeyboardInterrupt:
        write_summary("interrupted", "sampling" if len(sample_records) < 756 else "transformers", len(sample_records), len(transformer_records), "KeyboardInterrupt")
        print(f"[preprocess] state=interrupted samples={len(sample_records)}/756 cells={len(transformer_records)}/567", file=sys.stderr)
        return 130
    except Exception as exc:
        write_summary("failed", "sampling" if len(sample_records) < 756 else "transformers", len(sample_records), len(transformer_records), f"{type(exc).__name__}: {exc}")
        print(f"[preprocess] state=failed samples={len(sample_records)}/756 cells={len(transformer_records)}/567 error={type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        lock.close()


if __name__ == "__main__":
    raise SystemExit(main())
