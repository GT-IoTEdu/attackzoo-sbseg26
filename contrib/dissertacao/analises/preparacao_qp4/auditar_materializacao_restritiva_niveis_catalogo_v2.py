#!/usr/bin/env python3
"""Auditoria independente e retomável da materialização restritiva L2/L3."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Optional, Sequence

import pyarrow.compute as pc
import pyarrow.parquet as pq


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
EXTENSION_PLAN = HERE / "plano_extensao_niveis_desenvolvimento_catalogo_v2.json"
BASE_PLAN = HERE / "plano_materializacao_restritiva_catalogo_v2.json"
RULES = HERE / "regras_parametros_restritivos_catalogo_v2.json"
INVENTORY = HERE / "inventario_fontes_extensao_niveis_catalogo_v2.json"
INVENTORY_AUDIT = HERE / "resultado_auditoria_inventario_extensao_niveis_catalogo_v2.json"
REEXTRACTION_AUDIT = HERE / "resultado_auditoria_reextracao_niveis_catalogo_v2.json"
L1_MATERIALIZATION_AUDIT = HERE / "resultado_auditoria_materializacao_restritiva_catalogo_v2.json"
MATERIALIZER = HERE / "materializar_rotulagem_restritiva_niveis_catalogo_v2.py"
SHARED_MATERIALIZER = HERE / "materializar_rotulagem_restritiva_catalogo_v2.py"
CHARACTERIZER = HERE / "caracterizar_regras_parametros_catalogo_v2.py"
OUTPUT = HERE / "execucoes/materializacao_restritiva_catalogo_v2_development_levels"
RESULT = HERE / "resultado_auditoria_materializacao_restritiva_niveis_catalogo_v2.json"
HASHES = {
    "extension_plan": "7057d0ea000a099d703147f8be89346c01b850e9d218bf932702de6bb9552e50",
    "base_plan": "7c50db65cebc36754d28772d4d2d2bbe79e0ac09d709bc034ab7ce7786939db4",
    "rules": "1e5cf3f0a19a8dcab50d93deedcc35eeb3e93029602deed931d0c2b8723188df",
    "inventory": "b0b460a0f29eef8c2d1a4ca936b2b8e404a1b1d3d7dcb618060933078a274149",
    "inventory_audit": "9ab3d7dc87add521072d9b8432f57d30b6e98cdea883dba508d5584ca6068b5d",
    "reextraction_audit": "a0fcc5008df70ebdc117e865d22b22d2ee1cd4aa5e7d8a4e27e1faeb86bb6aad",
    "l1_materialization_audit": "0e2316510724834431e488447ac8606bcb6010ea63fc96344b6adc7b83d61211",
    "shared_materializer": "4ad0959d5ab0618b5013531cc25853a320007f46b7e8570ad613cebaee5d1dc6",
    "characterizer": "505e3881dfa5bb59df5fdef91b2af0303c52ea73a4f6f64a3cd14a58166ca6d1",
}
LEVELS = ("L2", "L3")
RUNS = ("run01", "run02", "run03")
REQUIRED = {
    "source_row_number", "source_part", "time_relative_seconds", "phase", "condition",
    "provenance", "row_label", "label_scheme", "analysis_included", "attack_id",
    "family_id", "level", "run_id", "campaign_id", "service_id", "benign_profile",
    "extractor", "eligibility_decision", "rule_group", "rule_identity", "rule_sha256",
}
FORBIDDEN = {
    "frame.number", "frame.time_epoch", "eth.src", "eth.dst", "ip.src", "ip.dst",
    "ip.proto", "_ws.col.protocol", "tcp.srcport", "tcp.dstport", "udp.srcport",
    "udp.dstport", "pkt_index", "time_epoch", "eth_src", "eth_dst", "ip_src",
    "ip_dst", "ip_proto", "l4", "src_port", "dst_port", "flow_id", "timestamp",
    "src_ip", "dst_ip", "protocol", "label",
}
DOMAINS = {
    "phase": {"warmup", "attack", "cooldown"},
    "condition": {"attack_present"},
    "provenance": {"attacker_generated", "target_response", "indeterminate"},
    "row_label": {"attack", "indeterminate"},
    "label_scheme": {"restrictive"},
    "level": set(LEVELS),
    "run_id": set(RUNS),
    "extractor": {"tshark", "scapy", "ntlflowlyzer"},
}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--batch-rows", type=int, default=100000)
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


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(8 * 1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def canonical_sha(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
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


def expected_identities(inventory: dict[str, Any]) -> set[str]:
    identities = {
        f"attack/{pair['extractor']}/{pair['attack_id']}/{case['level']}/{case['run_id']}"
        for pair in inventory["attack_pairs"]
        for case in pair["cases"]
    }
    if len(identities) != 378:
        raise ValueError(f"denominador divergente: {len(identities)}")
    return identities


def code_hashes() -> dict[str, str]:
    return {
        "materializer_sha256": sha(MATERIALIZER),
        "shared_materializer_sha256": HASHES["shared_materializer"],
        "characterizer_sha256": HASHES["characterizer"],
    }


def values(batch: Any, column: str) -> set[str]:
    return {str(value.as_py()) for value in pc.unique(batch[column]) if value.as_py() is not None}


def fingerprints(report_path: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    paths = [report_path]
    paths.extend((ROOT / source["path"]).resolve() for source in report.get("sources", []))
    paths.append((ROOT / report.get("output", {}).get("path", "")).resolve())
    result = []
    for path in paths:
        stat = path.stat()
        result.append({"path": str(path), "bytes": stat.st_size, "mtime_ns": stat.st_mtime_ns})
    return result


def valid_checkpoint(
    path: Path,
    identity: str,
    report_sha: str,
    auditor_sha: str,
    files: list[dict[str, Any]],
) -> Optional[dict[str, Any]]:
    try:
        checkpoint = load(path)
        if (
            checkpoint.get("identity") == identity
            and checkpoint.get("report_sha256") == report_sha
            and checkpoint.get("auditor_sha256") == auditor_sha
            and checkpoint.get("file_fingerprints") == files
            and checkpoint.get("errors") == []
            and checkpoint.get("record", {}).get("status") == "approved"
        ):
            return checkpoint["record"]
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        pass
    return None


def audit_report(
    report_path: Path,
    report: dict[str, Any],
    rule_hashes: dict[str, str],
    codes: dict[str, str],
    batch_rows: int,
) -> tuple[dict[str, Any], list[str]]:
    identity = str(report.get("identity"))
    errors: list[str] = []
    output = report.get("output", {})
    artifact = (ROOT / str(output.get("path", ""))).resolve()
    if any(token in identity or token in str(artifact) for token in ("run04", "run05")):
        errors.append(f"{identity}: caminho protegido")
    terminal_status = report.get("status")
    if terminal_status not in {"completed", "no_positive_under_frozen_rule"}:
        errors.append(f"{identity}: status terminal inválido")
    provenance = {
        "extension_plan_sha256": HASHES["extension_plan"],
        "materialization_plan_sha256": HASHES["base_plan"],
        "rules_sha256": HASHES["rules"],
        "inventory_sha256": HASHES["inventory"],
        "inventory_audit_sha256": HASHES["inventory_audit"],
        "reextraction_audit_sha256": HASHES["reextraction_audit"],
        "l1_materialization_audit_sha256": HASHES["l1_materialization_audit"],
    }
    if any(report.get(key) != value for key, value in provenance.items()):
        errors.append(f"{identity}: proveniência normativa divergente")
    if report.get("code_hashes") != codes:
        errors.append(f"{identity}: hashes do mecanismo divergentes")
    rule_id = report.get("rule_identity")
    if rule_id not in rule_hashes or report.get("rule_sha256") != rule_hashes.get(rule_id):
        errors.append(f"{identity}: hash da regra divergente")
    parts = identity.split("/")
    if (
        len(parts) != 5
        or parts[0] != "attack"
        or parts[3] not in LEVELS
        or parts[4] not in RUNS
        or report.get("level") != parts[3]
        or report.get("run_id") != parts[4]
        or report.get("condition") != "attack_present"
    ):
        errors.append(f"{identity}: escopo divergente")
    for source in report.get("sources", []):
        path = (ROOT / source["path"]).resolve()
        if any(token in str(path) for token in ("run04", "run05")):
            errors.append(f"{identity}: fonte protegida")
        if (
            not path.is_file()
            or path.stat().st_size != source.get("bytes")
            or sha(path) != source.get("sha256")
        ):
            errors.append(f"{identity}: integridade de fonte divergente")
    if not artifact.is_relative_to(OUTPUT.resolve()):
        errors.append(f"{identity}: Parquet fora da saída")
    if not artifact.is_file():
        return {
            "identity": identity, "status": "rejected", "materialization_status": terminal_status,
            "rows": 0, "bytes": 0, "included_rows": 0,
        }, errors + [f"{identity}: Parquet ausente"]
    actual_output_sha = sha(artifact)
    if artifact.stat().st_size != output.get("bytes") or actual_output_sha != output.get("sha256"):
        errors.append(f"{identity}: integridade do Parquet divergente")
    parquet = pq.ParquetFile(artifact)
    schema = set(parquet.schema_arrow.names)
    if not REQUIRED <= schema:
        errors.append(f"{identity}: metadados ausentes {sorted(REQUIRED - schema)}")
    if FORBIDDEN & schema:
        errors.append(f"{identity}: preditores proibidos {sorted(FORBIDDEN & schema)}")
    if parquet.metadata.num_rows != output.get("rows"):
        errors.append(f"{identity}: contagem de linhas divergente")
    counts: Counter[str] = Counter()
    provenances: Counter[str] = Counter()
    included = 0
    columns = sorted(REQUIRED & schema)
    for batch in parquet.iter_batches(batch_size=batch_rows, columns=columns):
        for column, domain in DOMAINS.items():
            unexpected = values(batch, column) - domain
            if unexpected:
                errors.append(f"{identity}: domínio {column} inválido {sorted(unexpected)}")
        labels = batch[batch.schema.get_field_index("row_label")].to_pylist()
        flags = batch[batch.schema.get_field_index("analysis_included")].to_pylist()
        if any(bool(flag) != (label != "indeterminate") for flag, label in zip(flags, labels)):
            errors.append(f"{identity}: analysis_included não equivale ao rótulo")
        counts.update(str(value) for value in labels)
        included += sum(bool(value) for value in flags)
        provenances.update(
            str(value)
            for value in batch[batch.schema.get_field_index("provenance")].to_pylist()
        )
    if counts["benign"]:
        errors.append(f"{identity}: rótulo benigno inesperado")
    if provenances["benign_probe_or_client"]:
        errors.append(f"{identity}: proveniência benigna inesperada")
    if terminal_status == "completed" and counts["attack"] == 0:
        errors.append(f"{identity}: concluído sem linha positiva")
    if terminal_status == "no_positive_under_frozen_rule" and (
        counts["attack"] != 0 or included != 0
    ):
        errors.append(f"{identity}: decisão sem positivo contraditória")
    if counts != Counter(output.get("label_counts", {})):
        errors.append(f"{identity}: contagens de rótulo divergentes")
    if provenances != Counter(output.get("provenance_counts", {})):
        errors.append(f"{identity}: contagens de proveniência divergentes")
    return {
        "identity": identity,
        "status": "approved" if not errors else "rejected",
        "materialization_status": terminal_status,
        "rows": parquet.metadata.num_rows,
        "bytes": artifact.stat().st_size,
        "included_rows": included,
        "label_counts": dict(sorted(counts.items())),
        "report_sha256": sha(report_path),
        "output_sha256": actual_output_sha,
    }, errors


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    checkpoints = OUTPUT / "audit_checkpoints"
    errors: list[str] = []
    records: list[dict[str, Any]] = []
    try:
        normative = {
            "extension_plan": EXTENSION_PLAN,
            "base_plan": BASE_PLAN,
            "rules": RULES,
            "inventory": INVENTORY,
            "inventory_audit": INVENTORY_AUDIT,
            "reextraction_audit": REEXTRACTION_AUDIT,
            "l1_materialization_audit": L1_MATERIALIZATION_AUDIT,
            "shared_materializer": SHARED_MATERIALIZER,
            "characterizer": CHARACTERIZER,
        }
        for name, path in normative.items():
            if sha(path) != HASHES[name]:
                raise ValueError(f"hash normativo divergente: {name}")
        if load(INVENTORY_AUDIT).get("status") != "approved":
            raise ValueError("auditoria do inventário não aprovada")
        if load(REEXTRACTION_AUDIT).get("status") != "approved":
            raise ValueError("auditoria das reextrações não aprovada")
        if load(L1_MATERIALIZATION_AUDIT).get("status") != "approved":
            raise ValueError("auditoria L1 não aprovada")
        inventory, rules = load(INVENTORY), load(RULES)
        expected = expected_identities(inventory)
        codes = code_hashes()
        rule_hashes = {item["identity"]: canonical_sha(item) for item in rules["rules"]}
        if args.dry_run:
            print(json.dumps({
                "schema_version": 1,
                "mode": "dry_run",
                "status": "approved",
                "planned_tasks": len(expected),
                "levels": list(LEVELS),
                "runs": list(RUNS),
                "reused_l1_benign_tasks": 189,
                "output_files_opened": 0,
                "validation_accessed": False,
                "test_accessed": False,
                "code_hashes": codes,
            }, indent=2, sort_keys=True))
            return 0
        manifest, summary = load(OUTPUT / "manifest.json"), load(OUTPUT / "summary.json")
        manifest_contract = {
            "extension_plan_sha256": HASHES["extension_plan"],
            "materialization_plan_sha256": HASHES["base_plan"],
            "rules_sha256": HASHES["rules"],
            "inventory_sha256": HASHES["inventory"],
            "inventory_audit_sha256": HASHES["inventory_audit"],
            "reextraction_audit_sha256": HASHES["reextraction_audit"],
            "l1_materialization_audit_sha256": HASHES["l1_materialization_audit"],
            "code_hashes": codes,
            "planned_tasks": 378,
            "attack_tasks": 378,
            "new_benign_tasks": 0,
            "reused_l1_benign_tasks": 189,
        }
        if any(manifest.get(key) != value for key, value in manifest_contract.items()):
            errors.append("manifesto divergente")
        if summary.get("status") != "completed" or summary.get("planned_tasks") != 378:
            errors.append("resumo não concluído")
        entries = summary.get("tasks", [])
        identities = [
            str(item.get("identity"))
            for item in entries
            if item.get("status") in {"completed", "no_positive_under_frozen_rule"}
        ]
        if len(identities) != len(set(identities)) or set(identities) != expected:
            errors.append("identidades terminais divergem das 378 esperadas")
        checkpoint_root = checkpoints.resolve()
        checkpoint_root.mkdir(parents=True, exist_ok=True)
        lock = (OUTPUT / ".audit.lock").open("a+", encoding="utf-8")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("outra auditoria está em execução") from exc
        auditor_sha = sha(Path(__file__).resolve())
        for index, identity in enumerate(sorted(expected), 1):
            report_path = OUTPUT / "reports" / f"{identity}.json"
            try:
                report = load(report_path)
                report_sha = sha(report_path)
                files = fingerprints(report_path, report)
                checkpoint_path = checkpoint_root / f"{identity}.json"
                saved = None if args.rerun_checkpoints else valid_checkpoint(
                    checkpoint_path, identity, report_sha, auditor_sha, files
                )
                if saved is not None:
                    records.append(saved)
                    print(f"[{index}/378] skip-approved {identity}", flush=True)
                    continue
                record, found = audit_report(
                    report_path, report, rule_hashes, codes, args.batch_rows
                )
                atomic_json(checkpoint_path, {
                    "schema_version": 1,
                    "identity": identity,
                    "report_sha256": report_sha,
                    "auditor_sha256": auditor_sha,
                    "file_fingerprints": files,
                    "record": record,
                    "errors": found,
                    "audited_at_utc": now(),
                })
                records.append(record)
                errors.extend(found)
                print(f"[{index}/378] {record['status']} {identity}", flush=True)
            except Exception as exc:
                errors.append(f"{identity}: {type(exc).__name__}: {exc}")
                print(f"[{index}/378] rejected {identity}: {exc}", flush=True)
        lock.close()
    except Exception as exc:
        errors.append(f"falha estrutural: {type(exc).__name__}: {exc}")
    total_bytes = sum(int(record.get("bytes", 0)) for record in records)
    if total_bytes > 200 * 1024**3:
        errors.append("saídas excedem max_materialization_output_gib=200")
    materialization_statuses = Counter(
        str(record.get("materialization_status")) for record in records
    )
    result = {
        "schema_version": 1,
        "audit_id": "qp4_restrictive_label_materialization_development_levels_catalog_v2_audit",
        "audited_at_utc": now(),
        "status": "approved" if not errors and len(records) == 378 else "rejected",
        "expected_tasks": 378,
        "audited_tasks": len(records),
        "approved_tasks": sum(record.get("status") == "approved" for record in records),
        "materialization_statuses": dict(sorted(materialization_statuses.items())),
        "rows": sum(int(record.get("rows", 0)) for record in records),
        "bytes": total_bytes,
        "included_rows": sum(int(record.get("included_rows", 0)) for record in records),
        "extension_plan_sha256": HASHES["extension_plan"],
        "inventory_sha256": HASHES["inventory"],
        "reextraction_audit_sha256": HASHES["reextraction_audit"],
        "l1_materialization_audit_sha256": HASHES["l1_materialization_audit"],
        "code_hashes": code_hashes() if MATERIALIZER.is_file() else None,
        "manifest_sha256": sha(OUTPUT / "manifest.json") if (OUTPUT / "manifest.json").is_file() else None,
        "summary_sha256": sha(OUTPUT / "summary.json") if (OUTPUT / "summary.json").is_file() else None,
        "records": records,
        "errors": errors,
        "validation_accessed": False,
        "test_accessed": False,
    }
    atomic_json(RESULT, result)
    print(
        f"[audit] status={result['status']} approved={result['approved_tasks']}/378 "
        f"errors={len(errors)} result={RESULT}"
    )
    return 0 if result["status"] == "approved" else 1


if __name__ == "__main__":
    raise SystemExit(main())
