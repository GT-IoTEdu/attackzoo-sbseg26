#!/usr/bin/env python3
"""Audita independentemente o inventário analítico restritivo QP4 v2."""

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
BUILDER = HERE / "construir_inventario_analitico_restritivo_catalogo_v2.py"
INVENTORY = HERE / "inventario_analitico_restritivo_catalogo_v2.json"
RESULT = HERE / "resultado_auditoria_inventario_analitico_restritivo_catalogo_v2.json"
CACHE = HERE / "execucoes/auditoria_inventario_analitico_restritivo_catalogo_v2"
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
    rules = load(RULES)
    sources = load(SOURCE_INVENTORY)
    l1_audit = load(L1_AUDIT)
    levels_audit = load(LEVELS_AUDIT)
    if load(PLAN_AUDIT).get("status") != "approved":
        raise ValueError("auditoria do plano não aprovada")
    if l1_audit.get("status") != "approved" or levels_audit.get("status") != "approved":
        raise ValueError("auditoria de materialização não aprovada")
    return plan, rules, sources, l1_audit, levels_audit


def expected_identities(rules: dict[str, Any], sources: dict[str, Any]) -> tuple[set[str], set[str]]:
    attacks = {
        f"attack/{rule['extractor']}/{rule['attack_id']}/{level}/{run_id}"
        for rule in rules["rules"] for level in LEVELS for run_id in RUNS
    }
    benign = {
        f"benign/{extractor}/{case['service']}/{case['profile']}/{case['run_id']}"
        for case in sources["benign_cases"] for extractor in case["features"]
    }
    if len(attacks) != 567 or len(benign) != 189:
        raise ValueError(f"denominadores esperados divergentes: {len(attacks)}/{len(benign)}")
    return attacks, benign


def schema_records(parquet: pq.ParquetFile) -> list[dict[str, Any]]:
    return [
        {"name": field.name, "type": str(field.type), "nullable": field.nullable}
        for field in parquet.schema_arrow
    ]


def fingerprint(report: Path, artifact: Path) -> dict[str, Any]:
    return {
        "report": {"bytes": report.stat().st_size, "mtime_ns": report.stat().st_mtime_ns},
        "artifact": {"bytes": artifact.stat().st_size, "mtime_ns": artifact.stat().st_mtime_ns},
    }


def valid_checkpoint(path: Path, identity: str, inventory_sha: str, auditor_sha: str, files: dict[str, Any]) -> Optional[dict[str, Any]]:
    try:
        saved = load(path)
        if (
            saved.get("identity") == identity
            and saved.get("inventory_sha256") == inventory_sha
            and saved.get("auditor_sha256") == auditor_sha
            and saved.get("file_fingerprints") == files
            and saved.get("record", {}).get("status") == "approved"
            and saved.get("errors") == []
        ):
            return saved["record"]
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        pass
    return None


def audit_artifact(item: dict[str, Any], approved: dict[str, Any], schema_index: dict[str, list[dict[str, Any]]], feature_index: dict[str, list[dict[str, Any]]]) -> tuple[dict[str, Any], list[str]]:
    identity = item["identity"]
    errors: list[str] = []
    report_path = (ROOT / item["report_path"]).resolve()
    artifact = (ROOT / item["output_path"]).resolve()
    if any(token in str(path) for token in ("run04", "run05") for path in (report_path, artifact)):
        errors.append(f"{identity}: caminho protegido")
    try:
        report = load(report_path)
        if report.get("identity") != identity or report.get("status") != "completed":
            errors.append(f"{identity}: relatório divergente")
        actual_report_sha = sha(report_path)
        if actual_report_sha != item.get("report_sha256"):
            errors.append(f"{identity}: hash do relatório divergente")
        if artifact.stat().st_size != item.get("bytes"):
            errors.append(f"{identity}: bytes divergentes")
        actual_output_sha = sha(artifact, guarded=True)
        if actual_output_sha != item.get("output_sha256") or actual_output_sha != report["output"].get("sha256"):
            errors.append(f"{identity}: hash do Parquet divergente")
        parquet = pq.ParquetFile(artifact)
        schema = schema_records(parquet)
        schema_sha = canonical_sha(schema)
        if schema_sha != item.get("schema_sha256") or schema_index.get(schema_sha) != schema:
            errors.append(f"{identity}: esquema divergente")
        feature_names = report["output"].get("feature_columns", [])
        feature_schema = [field for field in schema if field["name"] in set(feature_names)]
        feature_sha = canonical_sha(feature_schema)
        if [field["name"] for field in feature_schema] != feature_names:
            errors.append(f"{identity}: ordem preditora divergente")
        if feature_sha != item.get("feature_schema_sha256") or feature_index.get(feature_sha) != feature_schema:
            errors.append(f"{identity}: esquema preditor divergente")
        if parquet.metadata.num_rows != item.get("rows") or parquet.metadata.num_rows != report["output"].get("rows"):
            errors.append(f"{identity}: linhas divergentes")
        for key in ("rows", "bytes", "included_rows"):
            if int(approved.get(key, -1)) != int(item.get(key, -2)):
                errors.append(f"{identity}: {key} diverge da auditoria normativa")
        if Counter(approved.get("label_counts", {})) != Counter(item.get("label_counts", {})):
            errors.append(f"{identity}: rótulos divergem da auditoria normativa")
        if item.get("included_rows") != sum(int(item.get("label_counts", {}).get(label, 0)) for label in ("attack", "benign")):
            errors.append(f"{identity}: linhas incluídas divergentes")
        return {
            "identity": identity,
            "status": "approved" if not errors else "rejected",
            "report_sha256": actual_report_sha,
            "output_sha256": actual_output_sha,
            "schema_sha256": schema_sha,
            "feature_schema_sha256": feature_sha,
            "rows": parquet.metadata.num_rows,
            "bytes": artifact.stat().st_size,
            "included_rows": item.get("included_rows", 0),
        }, errors
    except Exception as exc:
        errors.append(f"{identity}: {type(exc).__name__}: {exc}")
        return {"identity": identity, "status": "rejected", "rows": 0, "bytes": 0, "included_rows": 0}, errors


def audit_comparisons(inventory: dict[str, Any], plan: dict[str, Any], rules: dict[str, Any], sources: dict[str, Any], artifacts: dict[str, dict[str, Any]], feature_index: dict[str, list[dict[str, Any]]]) -> tuple[int, list[str]]:
    errors: list[str] = []
    cells = inventory.get("comparisons", [])
    cell_index = {item.get("identity"): item for item in cells}
    if len(cells) != len(cell_index) or len(cells) != 567:
        errors.append("células lógicas não são 567 identidades únicas")
    pair_index = {item["identity"]: item for item in sources["attack_pairs"]}
    exclusions = {
        (item["extractor"], item["rule_group"]): item["patterns"]
        for item in plan["predictor_contract"]["label_dependency_exclusions"]
    }
    view_index = {item["predictor_view_sha256"]: item for item in inventory.get("predictor_views", [])}
    approved = 0
    for rule in rules["rules"]:
        pair = pair_index[rule["identity"]]
        patterns = exclusions[(rule["extractor"], rule["rule_group"])]
        for level in LEVELS:
            for run_id in RUNS:
                identity = f"{rule['attack_id']}/{rule['extractor']}/{level}/{run_id}"
                cell = cell_index.get(identity)
                if cell is None:
                    errors.append(f"{identity}: célula ausente")
                    continue
                attack_id = f"attack/{rule['extractor']}/{rule['attack_id']}/{level}/{run_id}"
                benign_ids = [
                    f"benign/{rule['extractor']}/{pair['matched_benign_service']}/{profile}/{run_id}"
                    for profile in PROFILES
                ]
                local: list[str] = []
                if cell.get("positive_artifact") != attack_id or cell.get("negative_artifacts") != benign_ids:
                    local.append("membros divergentes")
                members = [artifacts.get(key) for key in [attack_id, *benign_ids]]
                if any(item is None for item in members):
                    local.append("referência física ausente")
                else:
                    feature_hashes = {item["feature_schema_sha256"] for item in members if item is not None}
                    if len(feature_hashes) != 1:
                        local.append("esquemas preditores incompatíveis")
                    else:
                        feature_hash = next(iter(feature_hashes))
                        fields = feature_index[feature_hash]
                        excluded = [field["name"] for field in fields if any(fnmatch.fnmatchcase(field["name"], pattern) for pattern in patterns)]
                        retained = [field for field in fields if field["name"] not in set(excluded)]
                        value = {
                            "source_feature_schema_sha256": feature_hash,
                            "extractor": rule["extractor"],
                            "rule_group": rule["rule_group"],
                            "exclusion_patterns": patterns,
                            "excluded_columns": excluded,
                            "retained_fields": retained,
                        }
                        view_hash = canonical_sha(value)
                        view = view_index.get(view_hash)
                        if view != {"predictor_view_sha256": view_hash, **value}:
                            local.append("visão preditora divergente")
                        expected_status = "ready" if retained else "not_analyzable_after_leakage_control"
                        if cell.get("predictor_view_sha256") != view_hash or cell.get("status") != expected_status:
                            local.append("status ou hash da visão divergente")
                        if cell.get("rule_dependency_excluded_columns") != excluded or cell.get("retained_feature_columns") != len(retained):
                            local.append("contagens de exclusão divergentes")
                        if cell.get("effective_top_k") != {str(k): min(k, len(retained)) for k in (5, 10, 20)}:
                            local.append("effective_top_k divergente")
                if local:
                    errors.extend(f"{identity}: {message}" for message in local)
                else:
                    approved += 1
    return approved, errors


def write_summary(status: str, completed: int, error: Optional[str] = None) -> None:
    atomic_json(CACHE / "summary.json", {
        "schema_version": 1,
        "status": status,
        "planned_artifacts": 756,
        "completed_artifacts": completed,
        "updated_at_utc": now(),
        "error": error,
    })


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    plan, rules, sources, l1_audit, levels_audit = validate_normative()
    expected_attacks, expected_benign = expected_identities(rules, sources)
    if args.dry_run:
        value = {
            "schema_version": 1,
            "mode": "dry_run",
            "status": "approved",
            "expected_artifacts": len(expected_attacks | expected_benign),
            "expected_logical_cells": 567,
            "inventory_present": INVENTORY.is_file(),
            "bytes_to_hash": int(l1_audit["bytes"]) + int(levels_audit["bytes"]),
            "parquet_values_scanned": False,
            "validation_accessed": False,
            "test_accessed": False,
        }
        print(json.dumps(value, indent=2, sort_keys=True))
        return 0
    inventory = load(INVENTORY)
    inventory_sha = sha(INVENTORY)
    if inventory.get("status") != "completed":
        raise ValueError("inventário não concluído")
    if inventory.get("plan_sha256") != HASHES["plan"] or inventory.get("plan_audit_sha256") != HASHES["plan_audit"]:
        raise ValueError("proveniência do plano divergente")
    if inventory.get("l1_materialization_audit_sha256") != HASHES["l1_audit"] or inventory.get("levels_materialization_audit_sha256") != HASHES["levels_audit"]:
        raise ValueError("proveniência das materializações divergente")
    if inventory.get("mechanism", {}).get("builder_sha256") != sha(BUILDER):
        raise ValueError("hash do construtor divergente")

    artifacts = inventory.get("artifacts", [])
    artifact_index = {item.get("identity"): item for item in artifacts}
    expected = expected_attacks | expected_benign
    if len(artifacts) != len(artifact_index) or set(artifact_index) != expected:
        raise ValueError("identidades físicas divergem das 756 esperadas")
    schema_index = {item["schema_sha256"]: item["fields"] for item in inventory.get("schemas", [])}
    feature_index = {item["feature_schema_sha256"]: item["fields"] for item in inventory.get("feature_schemas", [])}
    l1_index = {item["identity"]: item for item in l1_audit["reports"]}
    levels_index = {item["identity"]: item for item in levels_audit["records"]}

    CACHE.mkdir(parents=True, exist_ok=True)
    lock = (CACHE / ".lock").open("a+", encoding="utf-8")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        raise RuntimeError("outra auditoria está em execução") from exc
    auditor_sha = sha(Path(__file__).resolve())
    records: list[dict[str, Any]] = []
    errors: list[str] = []
    write_summary("running", 0)
    try:
        for index, identity in enumerate(sorted(expected), 1):
            item = artifact_index[identity]
            report_path = (ROOT / item["report_path"]).resolve()
            artifact = (ROOT / item["output_path"]).resolve()
            files = fingerprint(report_path, artifact)
            checkpoint_path = CACHE / "checkpoints" / f"{identity}.json"
            saved = None if args.rerun_checkpoints else valid_checkpoint(
                checkpoint_path, identity, inventory_sha, auditor_sha, files
            )
            if saved is not None:
                record = saved
                print(f"[{index}/756] skip-approved {identity}", flush=True)
            else:
                guard()
                approved = l1_index[identity] if identity in l1_index else levels_index[identity]
                record, found = audit_artifact(item, approved, schema_index, feature_index)
                atomic_json(checkpoint_path, {
                    "schema_version": 1,
                    "identity": identity,
                    "inventory_sha256": inventory_sha,
                    "auditor_sha256": auditor_sha,
                    "file_fingerprints": files,
                    "record": record,
                    "errors": found,
                    "audited_at_utc": now(),
                })
                errors.extend(found)
                print(f"[{index}/756] {record['status']} {identity}", flush=True)
            records.append(record)
            write_summary("running", len(records))

        approved_cells, cell_errors = audit_comparisons(
            inventory, plan, rules, sources, artifact_index, feature_index
        )
        errors.extend(cell_errors)
        summary = inventory.get("summary", {})
        if summary.get("physical_artifacts") != 756 or summary.get("logical_cells") != 567:
            errors.append("resumo do inventário divergente")
        if summary.get("rows") != sum(item["rows"] for item in records):
            errors.append("total de linhas divergente")
        if summary.get("included_rows") != sum(item["included_rows"] for item in records):
            errors.append("total de linhas incluídas divergente")
        if summary.get("bytes") != sum(item["bytes"] for item in records):
            errors.append("total de bytes divergente")
        if inventory.get("validation_accessed") is not False or inventory.get("test_accessed") is not False:
            errors.append("proteção de validação/teste divergente")

        result = {
            "schema_version": 1,
            "audit_id": "qp4_restrictive_analytical_inventory_catalog_v2_audit",
            "audited_at_utc": now(),
            "status": "approved" if not errors and len(records) == 756 and approved_cells == 567 else "rejected",
            "inventory_sha256": inventory_sha,
            "builder_sha256": sha(BUILDER),
            "auditor_sha256": auditor_sha,
            "expected_artifacts": 756,
            "audited_artifacts": len(records),
            "approved_artifacts": sum(item.get("status") == "approved" for item in records),
            "expected_logical_cells": 567,
            "approved_logical_cells": approved_cells,
            "rows": sum(item["rows"] for item in records),
            "included_rows": sum(item["included_rows"] for item in records),
            "bytes": sum(item["bytes"] for item in records),
            "records": records,
            "errors": errors,
            "validation_accessed": False,
            "test_accessed": False,
        }
        atomic_json(RESULT, result)
        write_summary("completed" if result["status"] == "approved" else "failed", len(records), None if not errors else errors[0])
        print(
            f"[audit] status={result['status']} artifacts={result['approved_artifacts']}/756 "
            f"cells={approved_cells}/567 errors={len(errors)} result={RESULT}",
            flush=True,
        )
        return 0 if result["status"] == "approved" else 1
    except GuardrailPause as exc:
        write_summary("paused_guardrail", len(records), str(exc))
        print(f"[audit] state=paused_guardrail completed={len(records)}/756 reason={exc}", file=sys.stderr)
        return 75
    except KeyboardInterrupt:
        write_summary("interrupted", len(records), "KeyboardInterrupt")
        print(f"[audit] state=interrupted completed={len(records)}/756", file=sys.stderr)
        return 130
    except Exception as exc:
        write_summary("failed", len(records), f"{type(exc).__name__}: {exc}")
        print(f"[audit] state=failed completed={len(records)}/756 error={type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        lock.close()


if __name__ == "__main__":
    raise SystemExit(main())
