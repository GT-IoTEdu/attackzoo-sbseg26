#!/usr/bin/env python3
"""Constrói o inventário físico e lógico da trilha restritiva QP4 v2."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import fnmatch
import hashlib
import json
import os
import resource
import shutil
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Sequence

import pyarrow.parquet as pq


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PLAN = HERE / "plano_consolidacao_preprocessamento_analitico_catalogo_v2.json"
PLAN_AUDIT = HERE / "resultado_auditoria_plano_consolidacao_preprocessamento_analitico_catalogo_v2.json"
RULES = HERE / "regras_parametros_restritivos_catalogo_v2.json"
SOURCE_INVENTORY = HERE / "inventario_fontes_regras_parametros_catalogo_v2.json"
L1_AUDIT = HERE / "resultado_auditoria_materializacao_restritiva_catalogo_v2.json"
LEVELS_AUDIT = HERE / "resultado_auditoria_materializacao_restritiva_niveis_catalogo_v2.json"
L1_ROOT = HERE / "execucoes/materializacao_restritiva_catalogo_v2_development"
LEVELS_ROOT = HERE / "execucoes/materializacao_restritiva_catalogo_v2_development_levels"
OUTPUT = HERE / "inventario_analitico_restritivo_catalogo_v2.json"
CACHE = HERE / "execucoes/inventario_analitico_restritivo_catalogo_v2"
HASHES = {
    "plan": "1998a9ec10b94772a9809abb641e37ddbf039859cd260348a53003c02ad1bd91",
    "plan_audit": "699a588d9233fd8e127c671139477ba4d7115426302c92e62b1bc87f23890cf7",
    "rules": "1e5cf3f0a19a8dcab50d93deedcc35eeb3e93029602deed931d0c2b8723188df",
    "source_inventory": "70c85bfc932fff3ff2a50d7b361b7448638bfc04b74f8b12799058c98db4229a",
    "l1_audit": "0e2316510724834431e488447ac8606bcb6010ea63fc96344b6adc7b83d61211",
    "levels_audit": "4372de96a14cf5664b301efd874efd4856c80fbe4fe326114276f97349d11a1e",
}
RUNS = ("run01", "run02", "run03")
LEVELS = ("L1", "L2", "L3")
PROFILES = ("low", "medium", "high")


class GuardrailPause(RuntimeError):
    """Pausa retomável causada por um guardrail operacional."""


@dataclass(frozen=True)
class ArtifactSpec:
    identity: str
    root: Path
    tier: str
    approved: dict[str, Any]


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


def canonical_sha(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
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


def guard() -> dict[str, Any]:
    free = shutil.disk_usage(ROOT).free / 1024**3
    load1 = os.getloadavg()[0]
    available, used = memory_snapshot()
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024**2
    snapshot = {
        "timestamp_utc": now(),
        "free_gib": free,
        "load1": load1,
        "available_memory_gib": available,
        "used_memory_percent": used,
        "process_rss_gib": rss,
    }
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
    snapshot["ok"] = not reasons
    snapshot["reason"] = "; ".join(reasons)
    if reasons:
        raise GuardrailPause(snapshot["reason"])
    return snapshot


def validate_normative() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    paths = {
        "plan": PLAN,
        "plan_audit": PLAN_AUDIT,
        "rules": RULES,
        "source_inventory": SOURCE_INVENTORY,
        "l1_audit": L1_AUDIT,
        "levels_audit": LEVELS_AUDIT,
    }
    for name, path in paths.items():
        if sha(path) != HASHES[name]:
            raise ValueError(f"hash normativo divergente: {name}")
    plan = load(PLAN)
    plan_audit = load(PLAN_AUDIT)
    rules = load(RULES)
    sources = load(SOURCE_INVENTORY)
    l1_audit = load(L1_AUDIT)
    levels_audit = load(LEVELS_AUDIT)
    if plan.get("status") != "frozen_before_analytical_inventory":
        raise ValueError("plano analítico não congelado")
    for name, value in (("plano", plan_audit), ("L1", l1_audit), ("L2/L3", levels_audit)):
        if value.get("status") != "approved" or value.get("errors"):
            raise ValueError(f"auditoria normativa não aprovada: {name}")
    return plan, rules, sources, l1_audit, levels_audit


def build_specs(rules: dict[str, Any], sources: dict[str, Any], l1_audit: dict[str, Any], levels_audit: dict[str, Any]) -> list[ArtifactSpec]:
    l1_index = {item["identity"]: item for item in l1_audit["reports"]}
    levels_index = {item["identity"]: item for item in levels_audit["records"]}
    specs: list[ArtifactSpec] = []
    for rule in rules["rules"]:
        for level in LEVELS:
            for run_id in RUNS:
                identity = f"attack/{rule['extractor']}/{rule['attack_id']}/{level}/{run_id}"
                index = l1_index if level == "L1" else levels_index
                if identity not in index:
                    raise ValueError(f"artefato adversarial não aprovado: {identity}")
                specs.append(ArtifactSpec(identity, L1_ROOT if level == "L1" else LEVELS_ROOT, level, index[identity]))
    for case in sources["benign_cases"]:
        for extractor in sorted(case["features"]):
            identity = f"benign/{extractor}/{case['service']}/{case['profile']}/{case['run_id']}"
            if identity not in l1_index:
                raise ValueError(f"controle benigno não aprovado: {identity}")
            specs.append(ArtifactSpec(identity, L1_ROOT, "benign", l1_index[identity]))
    specs.sort(key=lambda item: item.identity)
    if len(specs) != 756 or len({item.identity for item in specs}) != 756:
        raise ValueError(f"denominador físico divergente: {len(specs)}")
    kinds = Counter(item.identity.split("/", 1)[0] for item in specs)
    if kinds != Counter({"attack": 567, "benign": 189}):
        raise ValueError(f"partição física divergente: {dict(kinds)}")
    return specs


def report_and_artifact(spec: ArtifactSpec) -> tuple[Path, dict[str, Any], Path]:
    report_path = spec.root / "reports" / f"{spec.identity}.json"
    report = load(report_path)
    if report.get("identity") != spec.identity or report.get("status") != "completed":
        raise ValueError(f"relatório não terminal: {spec.identity}")
    artifact = (ROOT / report["output"]["path"]).resolve()
    if not artifact.is_relative_to((spec.root / "data").resolve()):
        raise ValueError(f"Parquet fora da raiz congelada: {spec.identity}")
    if any(token in str(path) for token in ("run04", "run05") for path in (report_path, artifact)):
        raise ValueError(f"caminho protegido: {spec.identity}")
    return report_path, report, artifact


def schema_records(parquet: pq.ParquetFile) -> list[dict[str, Any]]:
    return [
        {"name": field.name, "type": str(field.type), "nullable": field.nullable}
        for field in parquet.schema_arrow
    ]


def fingerprint(report_path: Path, artifact: Path) -> dict[str, Any]:
    return {
        "report": {"bytes": report_path.stat().st_size, "mtime_ns": report_path.stat().st_mtime_ns},
        "artifact": {"bytes": artifact.stat().st_size, "mtime_ns": artifact.stat().st_mtime_ns},
    }


def valid_checkpoint(path: Path, identity: str, builder_sha: str, report_sha: str, files: dict[str, Any]) -> Optional[dict[str, Any]]:
    try:
        saved = load(path)
        if (
            saved.get("identity") == identity
            and saved.get("builder_sha256") == builder_sha
            and saved.get("plan_sha256") == HASHES["plan"]
            and saved.get("report_sha256") == report_sha
            and saved.get("file_fingerprints") == files
            and saved.get("record", {}).get("status") == "approved"
        ):
            return saved
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        pass
    return None


def build_record(spec: ArtifactSpec, report_path: Path, report: dict[str, Any], artifact: Path) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    guard()
    output = report["output"]
    if artifact.stat().st_size != output.get("bytes"):
        raise ValueError(f"bytes divergentes: {spec.identity}")
    output_sha = sha(artifact, guarded=True)
    if output_sha != output.get("sha256"):
        raise ValueError(f"hash do Parquet divergente: {spec.identity}")
    if spec.approved.get("status") != "approved":
        raise ValueError(f"registro não aprovado: {spec.identity}")
    for key in ("rows", "bytes"):
        if int(spec.approved.get(key, -1)) != int(output.get(key, -2)):
            raise ValueError(f"{key} diverge da auditoria: {spec.identity}")
    if Counter(spec.approved.get("label_counts", {})) != Counter(output.get("label_counts", {})):
        raise ValueError(f"rótulos divergem da auditoria: {spec.identity}")

    parquet = pq.ParquetFile(artifact)
    if parquet.metadata.num_rows != output.get("rows"):
        raise ValueError(f"linhas do footer divergentes: {spec.identity}")
    schema = schema_records(parquet)
    schema_names = [item["name"] for item in schema]
    feature_columns = output.get("feature_columns", [])
    if len(feature_columns) != len(set(feature_columns)) or not set(feature_columns) <= set(schema_names):
        raise ValueError(f"features inválidas no relatório: {spec.identity}")
    feature_schema = [item for item in schema if item["name"] in set(feature_columns)]
    if [item["name"] for item in feature_schema] != feature_columns:
        raise ValueError(f"ordem de features divergente: {spec.identity}")
    included = sum(int(output.get("label_counts", {}).get(label, 0)) for label in ("attack", "benign"))
    if included != spec.approved.get("included_rows"):
        raise ValueError(f"linhas incluídas divergem da auditoria: {spec.identity}")

    parts = spec.identity.split("/")
    condition = "attack_present" if parts[0] == "attack" else "benign_control"
    record = {
        "identity": spec.identity,
        "status": "approved",
        "kind": parts[0],
        "condition": condition,
        "extractor": report["extractor"],
        "attack_id": report["attack_id"],
        "family_id": report["family_id"],
        "level": report["level"],
        "run_id": report["run_id"],
        "service_id": report["service_id"],
        "benign_profile": report.get("benign_profile"),
        "interpretation": report.get("interpretation"),
        "eligibility_decision": report["eligibility_decision"],
        "rule_group": report["rule_group"],
        "rule_identity": report["rule_identity"],
        "rule_sha256": report["rule_sha256"],
        "source_tier": spec.tier,
        "report_path": portable(report_path),
        "report_sha256": sha(report_path),
        "output_path": portable(artifact),
        "output_sha256": output_sha,
        "bytes": artifact.stat().st_size,
        "rows": parquet.metadata.num_rows,
        "row_groups": parquet.metadata.num_row_groups,
        "included_rows": included,
        "label_counts": dict(sorted(output["label_counts"].items())),
        "provenance_counts": dict(sorted(output["provenance_counts"].items())),
        "schema_sha256": canonical_sha(schema),
        "feature_schema_sha256": canonical_sha(feature_schema),
        "feature_columns": len(feature_schema),
    }
    return record, schema, feature_schema


def register(registry: dict[str, list[dict[str, Any]]], digest: str, value: list[dict[str, Any]]) -> None:
    if digest in registry and registry[digest] != value:
        raise ValueError(f"colisão de esquema: {digest}")
    registry[digest] = value


def comparisons(plan: dict[str, Any], rules: dict[str, Any], sources: dict[str, Any], artifacts: dict[str, dict[str, Any]], feature_schemas: dict[str, list[dict[str, Any]]]) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    pair_index = {item["identity"]: item for item in sources["attack_pairs"]}
    exclusion_index = {
        (item["extractor"], item["rule_group"]): item
        for item in plan["predictor_contract"]["label_dependency_exclusions"]
    }
    views: dict[str, dict[str, Any]] = {}
    cells = []
    for rule in sorted(rules["rules"], key=lambda item: item["identity"]):
        pair = pair_index[rule["identity"]]
        policy = exclusion_index[(rule["extractor"], rule["rule_group"])]
        for level in LEVELS:
            for run_id in RUNS:
                identity = f"{rule['attack_id']}/{rule['extractor']}/{level}/{run_id}"
                attack_id = f"attack/{rule['extractor']}/{rule['attack_id']}/{level}/{run_id}"
                benign_ids = [
                    f"benign/{rule['extractor']}/{pair['matched_benign_service']}/{profile}/{run_id}"
                    for profile in PROFILES
                ]
                members = [artifacts[item] for item in [attack_id, *benign_ids]]
                hashes = {item["feature_schema_sha256"] for item in members}
                if len(hashes) != 1:
                    raise ValueError(f"esquemas preditores incompatíveis: {identity}")
                feature_hash = next(iter(hashes))
                fields = feature_schemas[feature_hash]
                excluded = [
                    field["name"]
                    for field in fields
                    if any(fnmatch.fnmatchcase(field["name"], pattern) for pattern in policy["patterns"])
                ]
                retained = [field for field in fields if field["name"] not in set(excluded)]
                view_value = {
                    "source_feature_schema_sha256": feature_hash,
                    "extractor": rule["extractor"],
                    "rule_group": rule["rule_group"],
                    "exclusion_patterns": policy["patterns"],
                    "excluded_columns": excluded,
                    "retained_fields": retained,
                }
                view_hash = canonical_sha(view_value)
                views.setdefault(view_hash, {"predictor_view_sha256": view_hash, **view_value})
                if views[view_hash] != {"predictor_view_sha256": view_hash, **view_value}:
                    raise ValueError(f"colisão de visão preditora: {view_hash}")
                retained_count = len(retained)
                cells.append({
                    "identity": identity,
                    "status": "ready" if retained_count else "not_analyzable_after_leakage_control",
                    "attack_id": rule["attack_id"],
                    "family_id": rule["family_id"],
                    "extractor": rule["extractor"],
                    "level": level,
                    "run_id": run_id,
                    "matched_benign_service": pair["matched_benign_service"],
                    "rule_group": rule["rule_group"],
                    "interpretation": rule["interpretation"],
                    "positive_artifact": attack_id,
                    "negative_artifacts": benign_ids,
                    "predictor_view_sha256": view_hash,
                    "raw_feature_columns": len(fields),
                    "rule_dependency_excluded_columns": excluded,
                    "retained_feature_columns": retained_count,
                    "effective_top_k": {str(k): min(k, retained_count) for k in (5, 10, 20)},
                })
    if len(cells) != 567 or len({item["identity"] for item in cells}) != 567:
        raise ValueError(f"denominador lógico divergente: {len(cells)}")
    return cells, views


def write_summary(status: str, completed: int, error: Optional[str] = None, inventory_sha: Optional[str] = None) -> None:
    value = {
        "schema_version": 1,
        "status": status,
        "planned_artifacts": 756,
        "completed_artifacts": completed,
        "updated_at_utc": now(),
        "error": error,
        "inventory_sha256": inventory_sha,
    }
    atomic_json(CACHE / "summary.json", value)


def dry_run(specs: list[ArtifactSpec], l1_audit: dict[str, Any], levels_audit: dict[str, Any]) -> int:
    missing_reports = missing_outputs = 0
    for spec in specs:
        try:
            report_path, _report, artifact = report_and_artifact(spec)
            missing_reports += int(not report_path.is_file())
            missing_outputs += int(not artifact.is_file())
        except FileNotFoundError:
            missing_reports += 1
        except OSError:
            missing_outputs += 1
    result = {
        "schema_version": 1,
        "mode": "dry_run",
        "status": "approved" if not missing_reports and not missing_outputs else "rejected",
        "physical_artifacts": len(specs),
        "attack_artifacts": 567,
        "benign_artifacts": 189,
        "logical_cells": 567,
        "bytes_to_hash": int(l1_audit["bytes"]) + int(levels_audit["bytes"]),
        "gib_to_hash": round((int(l1_audit["bytes"]) + int(levels_audit["bytes"])) / 1024**3, 3),
        "missing_reports": missing_reports,
        "missing_outputs": missing_outputs,
        "parquet_values_scanned": False,
        "validation_accessed": False,
        "test_accessed": False,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "approved" else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    plan, rules, sources, l1_audit, levels_audit = validate_normative()
    specs = build_specs(rules, sources, l1_audit, levels_audit)
    if args.dry_run:
        return dry_run(specs, l1_audit, levels_audit)

    CACHE.mkdir(parents=True, exist_ok=True)
    lock = (CACHE / ".lock").open("a+", encoding="utf-8")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        raise RuntimeError("outro inventário está em execução") from exc

    builder_sha = sha(Path(__file__).resolve())
    records: list[dict[str, Any]] = []
    schemas: dict[str, list[dict[str, Any]]] = {}
    feature_schemas: dict[str, list[dict[str, Any]]] = {}
    write_summary("running", 0)
    try:
        for index, spec in enumerate(specs, 1):
            report_path, report, artifact = report_and_artifact(spec)
            report_sha = sha(report_path)
            files = fingerprint(report_path, artifact)
            checkpoint_path = CACHE / "checkpoints" / f"{spec.identity}.json"
            saved = None if args.rerun_checkpoints else valid_checkpoint(
                checkpoint_path, spec.identity, builder_sha, report_sha, files
            )
            if saved is not None:
                record = saved["record"]
                schema = saved["schema"]
                feature_schema = saved["feature_schema"]
                print(f"[{index}/756] skip-approved {spec.identity}", flush=True)
            else:
                record, schema, feature_schema = build_record(spec, report_path, report, artifact)
                atomic_json(checkpoint_path, {
                    "schema_version": 1,
                    "identity": spec.identity,
                    "builder_sha256": builder_sha,
                    "plan_sha256": HASHES["plan"],
                    "report_sha256": report_sha,
                    "file_fingerprints": files,
                    "record": record,
                    "schema": schema,
                    "feature_schema": feature_schema,
                    "completed_at_utc": now(),
                })
                print(f"[{index}/756] approved {spec.identity}", flush=True)
            records.append(record)
            register(schemas, record["schema_sha256"], schema)
            register(feature_schemas, record["feature_schema_sha256"], feature_schema)
            write_summary("running", len(records))

        artifact_index = {item["identity"]: item for item in records}
        cells, views = comparisons(plan, rules, sources, artifact_index, feature_schemas)
        status_counts = Counter(item["status"] for item in cells)
        inventory = {
            "schema_version": 1,
            "inventory_id": "qp4_restrictive_analytical_inventory_catalog_v2",
            "generated_at_utc": now(),
            "status": "completed",
            "plan_sha256": HASHES["plan"],
            "plan_audit_sha256": HASHES["plan_audit"],
            "l1_materialization_audit_sha256": HASHES["l1_audit"],
            "levels_materialization_audit_sha256": HASHES["levels_audit"],
            "mechanism": {
                "builder_path": portable(Path(__file__).resolve()),
                "builder_sha256": builder_sha,
            },
            "scope": plan["scope"],
            "schemas": [
                {"schema_sha256": digest, "fields": value}
                for digest, value in sorted(schemas.items())
            ],
            "feature_schemas": [
                {"feature_schema_sha256": digest, "fields": value}
                for digest, value in sorted(feature_schemas.items())
            ],
            "predictor_views": [views[key] for key in sorted(views)],
            "artifacts": records,
            "comparisons": cells,
            "summary": {
                "physical_artifacts": len(records),
                "attack_artifacts": sum(item["kind"] == "attack" for item in records),
                "benign_artifacts": sum(item["kind"] == "benign" for item in records),
                "logical_cells": len(cells),
                "logical_cell_statuses": dict(sorted(status_counts.items())),
                "schemas": len(schemas),
                "feature_schemas": len(feature_schemas),
                "predictor_views": len(views),
                "rows": sum(item["rows"] for item in records),
                "included_rows": sum(item["included_rows"] for item in records),
                "bytes": sum(item["bytes"] for item in records),
            },
            "validation_accessed": False,
            "test_accessed": False,
        }
        atomic_json(OUTPUT, inventory)
        inventory_sha = sha(OUTPUT)
        write_summary("completed", len(records), inventory_sha=inventory_sha)
        print(
            f"[inventory] state=completed artifacts={len(records)}/756 cells={len(cells)}/567 "
            f"cell_statuses={dict(sorted(status_counts.items()))} sha256={inventory_sha}",
            flush=True,
        )
        return 0
    except GuardrailPause as exc:
        write_summary("paused_guardrail", len(records), str(exc))
        print(f"[inventory] state=paused_guardrail completed={len(records)}/756 reason={exc}", file=sys.stderr)
        return 75
    except KeyboardInterrupt:
        write_summary("interrupted", len(records), "KeyboardInterrupt")
        print(f"[inventory] state=interrupted completed={len(records)}/756", file=sys.stderr)
        return 130
    except Exception as exc:
        write_summary("failed", len(records), f"{type(exc).__name__}: {exc}")
        print(f"[inventory] state=failed completed={len(records)}/756 error={type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        lock.close()


if __name__ == "__main__":
    raise SystemExit(main())
