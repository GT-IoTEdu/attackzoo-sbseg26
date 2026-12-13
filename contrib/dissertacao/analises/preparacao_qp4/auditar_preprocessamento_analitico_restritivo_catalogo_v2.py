#!/usr/bin/env python3
"""Audita amostras e transformadores do pré-processamento restritivo QP4."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import heapq
import json
import os
import resource
import shutil
import struct
import sys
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
PREPROCESSOR = HERE / "preprocessar_desenvolvimento_analitico_restritivo_catalogo_v2.py"
MANIFEST = HERE / "manifesto_preprocessamento_analitico_restritivo_catalogo_v2.json"
RESULT = HERE / "resultado_auditoria_preprocessamento_analitico_restritivo_catalogo_v2.json"
CACHE = HERE / "execucoes/auditoria_preprocessamento_analitico_restritivo_catalogo_v2"
HASHES = {
    "plan": "1998a9ec10b94772a9809abb641e37ddbf039859cd260348a53003c02ad1bd91",
    "plan_audit": "699a588d9233fd8e127c671139477ba4d7115426302c92e62b1bc87f23890cf7",
    "inventory": "d26aff1569114242ffda350c9fd75b9e9e3be068d83545b55fd491f242465e0c",
    "inventory_audit": "26930bbd5a4d90db1f964c6b66af6735bffddbf1a5c20159e88f05bc618f9ae2",
}
CAP = 100000
SEED = 20260901
BATCH_ROWS = 100000
SAMPLE_METADATA = ("source_part", "source_row_number", "phase", "condition", "row_label")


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


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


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
    for name, path in {
        "plan": PLAN,
        "plan_audit": PLAN_AUDIT,
        "inventory": INVENTORY,
        "inventory_audit": INVENTORY_AUDIT,
    }.items():
        if sha(path) != HASHES[name]:
            raise ValueError(f"hash normativo divergente: {name}")
    if load(PLAN_AUDIT).get("status") != "approved":
        raise ValueError("auditoria do plano não aprovada")
    inventory_audit = load(INVENTORY_AUDIT)
    if inventory_audit.get("status") != "approved" or inventory_audit.get("inventory_sha256") != HASHES["inventory"]:
        raise ValueError("auditoria do inventário não aprovada")
    return load(PLAN), load(INVENTORY)


def prefix(identity: str) -> bytes:
    return f"{SEED}\0{identity}\0".encode()


def row_digest(base: bytes, part: int, row: int) -> bytes:
    return hashlib.sha256(base + str(part).encode() + b"\0" + str(row).encode()).digest()


def choose_keys(source: Path, identity: str, included_rows: int) -> Optional[dict[int, np.ndarray]]:
    if included_rows <= CAP:
        return None
    base = prefix(identity)
    heap: list[tuple[int, int, int]] = []
    observed = 0
    parquet = pq.ParquetFile(source)
    for batch in parquet.iter_batches(batch_size=BATCH_ROWS, columns=["analysis_included", "source_part", "source_row_number"]):
        included = np.asarray(batch.column("analysis_included").to_numpy(zero_copy_only=False), dtype=bool)
        parts = np.asarray(batch.column("source_part").to_numpy(zero_copy_only=False), dtype=np.int64)[included]
        rows = np.asarray(batch.column("source_row_number").to_numpy(zero_copy_only=False), dtype=np.int64)[included]
        observed += len(rows)
        for part, row in zip(parts, rows):
            part_i, row_i = int(part), int(row)
            key = int.from_bytes(row_digest(base, part_i, row_i), "big")
            entry = (-key, -part_i, -row_i)
            if len(heap) < CAP:
                heapq.heappush(heap, entry)
            else:
                worst = (-heap[0][0], -heap[0][1], -heap[0][2])
                if (key, part_i, row_i) < worst:
                    heapq.heapreplace(heap, entry)
    if observed != included_rows or len(heap) != CAP:
        raise ValueError(f"seleção divergente: {identity}: {observed}/{included_rows}")
    grouped: dict[int, list[int]] = {}
    for _key, part, row in heap:
        grouped.setdefault(-part, []).append(-row)
    return {part: np.asarray(sorted(rows), dtype=np.int64) for part, rows in grouped.items()}


def expected_table(source: Path, artifact: dict[str, Any], fields: list[dict[str, Any]]) -> pa.Table:
    selected = choose_keys(source, artifact["identity"], int(artifact["included_rows"]))
    features = [field["name"] for field in fields]
    columns = ["analysis_included", *SAMPLE_METADATA, *features]
    fragments: list[pa.Table] = []
    for batch in pq.ParquetFile(source).iter_batches(batch_size=BATCH_ROWS, columns=columns):
        included = np.asarray(batch.column("analysis_included").to_numpy(zero_copy_only=False), dtype=bool)
        parts = np.asarray(batch.column("source_part").to_numpy(zero_copy_only=False), dtype=np.int64)
        rows = np.asarray(batch.column("source_row_number").to_numpy(zero_copy_only=False), dtype=np.int64)
        selected_mask = np.ones(len(rows), dtype=bool) if selected is None else np.zeros(len(rows), dtype=bool)
        if selected is not None:
            for part, accepted in selected.items():
                local = parts == part
                if local.any():
                    selected_mask[local] = np.isin(rows[local], accepted, assume_unique=False)
        mask = included & selected_mask
        if mask.any():
            fragments.append(pa.Table.from_batches([batch]).filter(pa.array(mask)).select([*SAMPLE_METADATA, *features]))
    table = pa.concat_tables(fragments, promote_options="default")
    order = pc.sort_indices(table, sort_keys=[("source_part", "ascending"), ("source_row_number", "ascending")])
    return pc.take(table, order)


def keyset_sha(table: pa.Table) -> str:
    parts = np.asarray(table["source_part"].combine_chunks().to_numpy(zero_copy_only=False), dtype=np.int64)
    rows = np.asarray(table["source_row_number"].combine_chunks().to_numpy(zero_copy_only=False), dtype=np.int64)
    digest = hashlib.sha256()
    for part, row in zip(parts, rows):
        digest.update(struct.pack(">iq", int(part), int(row)))
    return digest.hexdigest()


def value_counts(array: pa.ChunkedArray | pa.Array) -> dict[str, int]:
    values = pc.value_counts(array).to_pylist()
    return dict(sorted((str(item["values"]), int(item["counts"])) for item in values))


def audit_sample(item: dict[str, Any], artifact: dict[str, Any], fields: list[dict[str, Any]]) -> tuple[dict[str, Any], list[str]]:
    identity = item["identity"]
    errors: list[str] = []
    source = (ROOT / artifact["output_path"]).resolve()
    sample_path = Path(item["sample_path"])
    report_path = Path(item["sample_report_path"])
    if not sample_path.is_absolute():
        sample_path = ROOT / sample_path
    if not report_path.is_absolute():
        report_path = ROOT / report_path
    try:
        if any(token in str(path) or token in identity for token in ("run04", "run05") for path in (source, sample_path, report_path)):
            errors.append(f"{identity}: caminho protegido")
        if source.stat().st_size != artifact["bytes"] or sha(source, guarded=True) != artifact["output_sha256"]:
            errors.append(f"{identity}: integridade da fonte divergente")
        expected = expected_table(source, artifact, fields)
        observed = pq.read_table(sample_path)
        if not expected.equals(observed, check_metadata=False):
            errors.append(f"{identity}: conteúdo da amostra divergente")
        expected_rows = min(CAP, int(artifact["included_rows"]))
        if observed.num_rows != expected_rows or item.get("sample_rows") != expected_rows:
            errors.append(f"{identity}: linhas da amostra divergentes")
        actual_sample_sha = sha(sample_path)
        actual_report_sha = sha(report_path)
        if actual_sample_sha != item.get("sample_sha256"):
            errors.append(f"{identity}: hash da amostra divergente")
        if actual_report_sha != item.get("sample_report_sha256"):
            errors.append(f"{identity}: hash do relatório divergente")
        report = load(report_path)
        if report.get("identity") != identity or report.get("status") != "approved":
            errors.append(f"{identity}: relatório inválido")
        for key in (
            "source_path", "source_sha256", "source_included_rows", "sampling", "sample_path",
            "sample_sha256", "sample_bytes", "sample_rows", "sample_keyset_sha256", "label_counts",
            "phase_counts", "condition_counts", "feature_schema_sha256", "feature_columns",
        ):
            if report.get(key) != item.get(key):
                errors.append(f"{identity}: {key} diverge do relatório")
        if item.get("sample_keyset_sha256") != keyset_sha(observed):
            errors.append(f"{identity}: hash das chaves divergente")
        if item.get("label_counts") != value_counts(observed["row_label"]):
            errors.append(f"{identity}: rótulos divergentes")
        if item.get("phase_counts") != value_counts(observed["phase"]):
            errors.append(f"{identity}: fases divergentes")
        if item.get("condition_counts") != value_counts(observed["condition"]):
            errors.append(f"{identity}: condições divergentes")
        return {
            "identity": identity,
            "status": "approved" if not errors else "rejected",
            "source_sha256": artifact["output_sha256"],
            "sample_sha256": actual_sample_sha,
            "sample_report_sha256": actual_report_sha,
            "sample_rows": observed.num_rows,
            "sample_bytes": sample_path.stat().st_size,
        }, errors
    except Exception as exc:
        errors.append(f"{identity}: {type(exc).__name__}: {exc}")
        return {"identity": identity, "status": "rejected", "sample_rows": 0, "sample_bytes": 0}, errors


def finite_numeric(arrays: list[pa.ChunkedArray]) -> tuple[np.ndarray, int, int]:
    values = np.asarray(pa.chunked_array([chunk for array in arrays for chunk in array.chunks]).combine_chunks().to_numpy(zero_copy_only=False), dtype=np.float64)
    return values, int(np.isnan(values).sum()), int(np.isinf(values).sum())


def expected_cell(cell: dict[str, Any], samples: dict[str, dict[str, Any]], view: dict[str, Any]) -> dict[str, Any]:
    identities = [cell["positive_artifact"], *cell["negative_artifacts"]]
    fields = view["retained_fields"]
    names = [field["name"] for field in fields]
    tables = []
    for identity in identities:
        path = Path(samples[identity]["sample_path"])
        if not path.is_absolute():
            path = ROOT / path
        tables.append(pq.read_table(path, columns=names))
    total_rows = sum(table.num_rows for table in tables)
    statistics: list[dict[str, Any]] = []
    output_features: list[dict[str, Any]] = []
    dropped = Counter()
    for field in fields:
        name, type_name = field["name"], field["type"]
        arrays = [table[name] for table in tables]
        if not (pa.types.is_floating(arrays[0].type) or pa.types.is_integer(arrays[0].type) or pa.types.is_boolean(arrays[0].type)):
            raise ValueError(f"preditor categórico inesperado: {cell['identity']}/{name}")
        values, null_or_nan, infinite = finite_numeric(arrays)
        missing_mask = ~np.isfinite(values)
        missing = int(missing_mask.sum())
        fraction = missing / total_rows
        stat: dict[str, Any] = {
            "name": name, "source_type": type_name, "rows": total_rows,
            "null_or_nan": null_or_nan, "positive_or_negative_infinity": infinite,
            "missing_after_non_finite_conversion": missing, "missing_fraction": fraction,
        }
        if fraction >= 0.99:
            stat.update({"status": "dropped", "reason": "missing_fraction_greater_or_equal_0.99"})
            dropped[stat["reason"]] += 1
            statistics.append(stat)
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
        elif dominant_fraction >= 0.995:
            stat.update({"status": "dropped", "reason": "dominant_fraction_greater_or_equal_0.995"})
            dropped[stat["reason"]] += 1
        else:
            stat.update({"status": "retained", "reason": None})
            output_features.append({"name": name, "kind": "numeric", "source": name})
        if missing and stat["status"] == "retained":
            indicator_name = f"{name}__missing"
            indicator_dominant = max(missing, total_rows - missing) / total_rows
            indicator: dict[str, Any] = {
                "name": indicator_name, "source_type": "uint8", "rows": total_rows,
                "missing_fraction": 0.0, "unique_values_after_imputation": 2,
                "dominant_count_after_imputation": max(missing, total_rows - missing),
                "dominant_fraction_after_imputation": indicator_dominant, "imputation": None,
            }
            if indicator_dominant >= 0.995:
                indicator.update({"status": "dropped", "reason": "dominant_fraction_greater_or_equal_0.995"})
                dropped[indicator["reason"]] += 1
            else:
                indicator.update({"status": "retained", "reason": None})
                output_features.append({"name": indicator_name, "kind": "missing_indicator", "source": name})
            statistics.append(indicator)
        statistics.append(stat)
    rows_by_artifact = {identity: int(samples[identity]["sample_rows"]) for identity in identities}
    weights = {identity: total_rows / (len(identities) * rows) for identity, rows in rows_by_artifact.items()}
    return {
        "status": "ready" if output_features else "not_analyzable_after_preprocessing",
        "sample_sha256_by_artifact": {identity: samples[identity]["sample_sha256"] for identity in identities},
        "sample_keyset_sha256_by_artifact": {identity: samples[identity]["sample_keyset_sha256"] for identity in identities},
        "sample_path_by_artifact": {identity: samples[identity]["sample_path"] for identity in identities},
        "rows_by_artifact": rows_by_artifact,
        "rows": total_rows,
        "class_rows": {
            "attack": rows_by_artifact[cell["positive_artifact"]],
            "benign": sum(rows_by_artifact[item] for item in cell["negative_artifacts"]),
        },
        "case_weighting": {
            "base_row_weight": {identity: 1.0 / rows for identity, rows in rows_by_artifact.items()},
            "normalized_mean_one_row_weight": weights,
            "total_normalized_weight_per_case": total_rows / len(identities),
            "cases": len(identities),
        },
        "input_feature_columns": len(fields),
        "feature_statistics": statistics,
        "output_features": output_features,
        "output_feature_columns": len(output_features),
        "dropped_feature_counts": dict(sorted(dropped.items())),
        "effective_top_k": {str(k): min(k, len(output_features)) for k in (5, 10, 20)},
    }


def audit_cell(item: dict[str, Any], cell: dict[str, Any], samples: dict[str, dict[str, Any]], view: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    identity = item["identity"]
    errors: list[str] = []
    path = (ROOT / item["transformer_path"]).resolve()
    try:
        if any(token in str(path) or token in identity for token in ("run04", "run05")):
            errors.append(f"{identity}: caminho protegido")
        actual_sha = sha(path)
        if actual_sha != item.get("transformer_sha256"):
            errors.append(f"{identity}: hash do transformador divergente")
        transformer = load(path)
        if transformer.get("identity") != identity:
            errors.append(f"{identity}: identidade divergente")
        expected = expected_cell(cell, samples, view)
        for key, value in expected.items():
            if transformer.get(key) != value:
                errors.append(f"{identity}: {key} divergente")
        if transformer.get("predictor_view_sha256") != cell["predictor_view_sha256"]:
            errors.append(f"{identity}: visão preditora divergente")
        if transformer.get("validation_accessed") is not False or transformer.get("test_accessed") is not False:
            errors.append(f"{identity}: proteção de splits divergente")
        for key in ("status", "rows", "class_rows", "input_feature_columns", "output_feature_columns", "dropped_feature_counts", "effective_top_k"):
            if item.get(key) != transformer.get(key):
                errors.append(f"{identity}: manifesto diverge em {key}")
        return {
            "identity": identity,
            "status": "approved" if not errors else "rejected",
            "preprocessing_status": transformer.get("status"),
            "transformer_sha256": actual_sha,
            "rows": transformer.get("rows", 0),
            "output_feature_columns": transformer.get("output_feature_columns", 0),
        }, errors
    except Exception as exc:
        errors.append(f"{identity}: {type(exc).__name__}: {exc}")
        return {"identity": identity, "status": "rejected", "rows": 0, "output_feature_columns": 0}, errors


def fingerprints(paths: Sequence[Path]) -> list[dict[str, Any]]:
    return [{"path": str(path), "bytes": path.stat().st_size, "mtime_ns": path.stat().st_mtime_ns} for path in paths]


def valid_checkpoint(path: Path, identity: str, manifest_sha: str, auditor_sha: str, files: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    try:
        value = load(path)
        if (
            value.get("identity") == identity
            and value.get("manifest_sha256") == manifest_sha
            and value.get("auditor_sha256") == auditor_sha
            and value.get("file_fingerprints") == files
            and value.get("errors") == []
            and value.get("record", {}).get("status") == "approved"
        ):
            return value["record"]
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        pass
    return None


def write_summary(status: str, phase: str, samples: int, cells: int, error: Optional[str] = None) -> None:
    atomic_json(CACHE / "summary.json", {
        "schema_version": 1, "status": status, "phase": phase,
        "planned_samples": 756, "completed_samples": samples,
        "planned_cells": 567, "completed_cells": cells,
        "updated_at_utc": now(), "error": error,
    })


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    _plan, inventory = validate_normative()
    if args.dry_run:
        print(json.dumps({
            "schema_version": 1, "mode": "dry_run", "status": "approved",
            "expected_samples": 756, "expected_cells": 567,
            "source_included_rows_to_reproduce": inventory["summary"]["included_rows"],
            "source_bytes": inventory["summary"]["bytes"],
            "manifest_present": MANIFEST.is_file(),
            "validation_accessed": False, "test_accessed": False,
        }, indent=2, sort_keys=True))
        return 0
    manifest = load(MANIFEST)
    manifest_sha = sha(MANIFEST)
    preprocessor_sha = sha(PREPROCESSOR)
    if manifest.get("status") != "completed" or manifest.get("mechanism", {}).get("sha256") != preprocessor_sha:
        raise ValueError("manifesto ou mecanismo divergente")
    if manifest.get("plan_sha256") != HASHES["plan"] or manifest.get("inventory_sha256") != HASHES["inventory"]:
        raise ValueError("proveniência do manifesto divergente")
    artifacts = {item["identity"]: item for item in inventory["artifacts"]}
    cells = {item["identity"]: item for item in inventory["comparisons"]}
    fields = {item["feature_schema_sha256"]: item["fields"] for item in inventory["feature_schemas"]}
    views = {item["predictor_view_sha256"]: item for item in inventory["predictor_views"]}
    samples = {item["identity"]: item for item in manifest.get("samples", [])}
    transformers = {item["identity"]: item for item in manifest.get("transformers", [])}
    if len(samples) != 756 or set(samples) != set(artifacts):
        raise ValueError("denominador de amostras divergente")
    if len(transformers) != 567 or set(transformers) != set(cells):
        raise ValueError("denominador de transformadores divergente")

    CACHE.mkdir(parents=True, exist_ok=True)
    lock = (CACHE / ".lock").open("a+", encoding="utf-8")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        raise RuntimeError("outra auditoria está em execução") from exc
    auditor_sha = sha(Path(__file__).resolve())
    sample_records: list[dict[str, Any]] = []
    cell_records: list[dict[str, Any]] = []
    errors: list[str] = []
    write_summary("running", "samples", 0, 0)
    try:
        for index, identity in enumerate(sorted(samples), 1):
            item, artifact = samples[identity], artifacts[identity]
            paths = [ROOT / artifact["output_path"], ROOT / item["sample_path"], ROOT / item["sample_report_path"]]
            files = fingerprints(paths)
            checkpoint = CACHE / "sample_checkpoints" / f"{identity}.json"
            saved = None if args.rerun_checkpoints else valid_checkpoint(checkpoint, identity, manifest_sha, auditor_sha, files)
            if saved is not None:
                record = saved
                print(f"[sample {index}/756] skip-approved {identity}", flush=True)
            else:
                guard()
                record, found = audit_sample(item, artifact, fields[artifact["feature_schema_sha256"]])
                atomic_json(checkpoint, {
                    "schema_version": 1, "identity": identity,
                    "manifest_sha256": manifest_sha, "auditor_sha256": auditor_sha,
                    "file_fingerprints": files, "record": record, "errors": found,
                    "audited_at_utc": now(),
                })
                errors.extend(found)
                print(f"[sample {index}/756] {record['status']} {identity}", flush=True)
            sample_records.append(record)
            write_summary("running", "samples", len(sample_records), 0)
        write_summary("running", "cells", len(sample_records), 0)
        for index, identity in enumerate(sorted(transformers), 1):
            item, cell = transformers[identity], cells[identity]
            transformer_path = ROOT / item["transformer_path"]
            member_paths = [ROOT / samples[key]["sample_path"] for key in [cell["positive_artifact"], *cell["negative_artifacts"]]]
            files = fingerprints([transformer_path, *member_paths])
            checkpoint = CACHE / "cell_checkpoints" / f"{identity}.json"
            saved = None if args.rerun_checkpoints else valid_checkpoint(checkpoint, identity, manifest_sha, auditor_sha, files)
            if saved is not None:
                record = saved
                print(f"[cell {index}/567] skip-approved {identity}", flush=True)
            else:
                guard()
                record, found = audit_cell(item, cell, samples, views[cell["predictor_view_sha256"]])
                atomic_json(checkpoint, {
                    "schema_version": 1, "identity": identity,
                    "manifest_sha256": manifest_sha, "auditor_sha256": auditor_sha,
                    "file_fingerprints": files, "record": record, "errors": found,
                    "audited_at_utc": now(),
                })
                errors.extend(found)
                print(f"[cell {index}/567] {record['status']} {identity}", flush=True)
            cell_records.append(record)
            write_summary("running", "cells", len(sample_records), len(cell_records))
        summary = manifest.get("summary", {})
        if summary.get("physical_samples") != 756 or summary.get("logical_cells") != 567:
            errors.append("resumo do manifesto divergente")
        if summary.get("selected_rows") != sum(item["sample_rows"] for item in sample_records):
            errors.append("total de linhas amostradas divergente")
        if summary.get("sample_bytes") != sum(item["sample_bytes"] for item in sample_records):
            errors.append("total de bytes amostrados divergente")
        if summary.get("cell_rows") != sum(item["rows"] for item in cell_records):
            errors.append("total de linhas das células divergente")
        if manifest.get("validation_accessed") is not False or manifest.get("test_accessed") is not False:
            errors.append("proteção de splits divergente")
        statuses = Counter(item.get("preprocessing_status") for item in cell_records)
        result = {
            "schema_version": 1,
            "audit_id": "qp4_restrictive_development_preprocessing_catalog_v2_audit",
            "audited_at_utc": now(),
            "status": "approved" if not errors and len(sample_records) == 756 and len(cell_records) == 567 else "rejected",
            "manifest_sha256": manifest_sha,
            "preprocessor_sha256": preprocessor_sha,
            "auditor_sha256": auditor_sha,
            "expected_samples": 756,
            "audited_samples": len(sample_records),
            "approved_samples": sum(item.get("status") == "approved" for item in sample_records),
            "expected_cells": 567,
            "audited_cells": len(cell_records),
            "approved_cells": sum(item.get("status") == "approved" for item in cell_records),
            "preprocessing_statuses": dict(sorted(statuses.items())),
            "selected_rows": sum(item["sample_rows"] for item in sample_records),
            "sample_bytes": sum(item["sample_bytes"] for item in sample_records),
            "cell_rows": sum(item["rows"] for item in cell_records),
            "sample_records": sample_records,
            "cell_records": cell_records,
            "errors": errors,
            "validation_accessed": False,
            "test_accessed": False,
        }
        atomic_json(RESULT, result)
        write_summary("completed" if result["status"] == "approved" else "failed", "finished", len(sample_records), len(cell_records), None if not errors else errors[0])
        print(
            f"[audit] status={result['status']} samples={result['approved_samples']}/756 "
            f"cells={result['approved_cells']}/567 statuses={dict(sorted(statuses.items()))} "
            f"errors={len(errors)} result={RESULT}", flush=True,
        )
        return 0 if result["status"] == "approved" else 1
    except GuardrailPause as exc:
        write_summary("paused_guardrail", "samples" if len(sample_records) < 756 else "cells", len(sample_records), len(cell_records), str(exc))
        print(f"[audit] state=paused_guardrail samples={len(sample_records)}/756 cells={len(cell_records)}/567 reason={exc}", file=sys.stderr)
        return 75
    except KeyboardInterrupt:
        write_summary("interrupted", "samples" if len(sample_records) < 756 else "cells", len(sample_records), len(cell_records), "KeyboardInterrupt")
        print(f"[audit] state=interrupted samples={len(sample_records)}/756 cells={len(cell_records)}/567", file=sys.stderr)
        return 130
    except Exception as exc:
        write_summary("failed", "samples" if len(sample_records) < 756 else "cells", len(sample_records), len(cell_records), f"{type(exc).__name__}: {exc}")
        print(f"[audit] state=failed samples={len(sample_records)}/756 cells={len(cell_records)}/567 error={type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        lock.close()


if __name__ == "__main__":
    raise SystemExit(main())
