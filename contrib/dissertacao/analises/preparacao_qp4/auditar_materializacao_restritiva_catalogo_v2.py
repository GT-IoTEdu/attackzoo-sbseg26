#!/usr/bin/env python3
"""Audita independentemente a materialização restritiva do catálogo v2."""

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
PLAN = HERE / "plano_materializacao_restritiva_catalogo_v2.json"
RULES = HERE / "regras_parametros_restritivos_catalogo_v2.json"
INVENTORY = HERE / "inventario_fontes_regras_parametros_catalogo_v2.json"
MATERIALIZER = HERE / "materializar_rotulagem_restritiva_catalogo_v2.py"
DEFAULT_OUTPUT = HERE / "execucoes/materializacao_restritiva_catalogo_v2_development"
DEFAULT_RESULT = HERE / "resultado_auditoria_materializacao_restritiva_catalogo_v2.json"
PLAN_SHA = "7c50db65cebc36754d28772d4d2d2bbe79e0ac09d709bc034ab7ce7786939db4"
RULES_SHA = "1e5cf3f0a19a8dcab50d93deedcc35eeb3e93029602deed931d0c2b8723188df"
INVENTORY_SHA = "70c85bfc932fff3ff2a50d7b361b7448638bfc04b74f8b12799058c98db4229a"
COMPATIBLE_PREVIOUS_MECHANISMS = {
    "df2007159f4b382841c11e6d00476fcb0e6be5e4ef5f6168d4d02f7377fbb8ed",
}
REQUIRED = {
    "source_row_number", "source_part", "time_relative_seconds", "phase", "condition",
    "provenance", "row_label", "label_scheme", "analysis_included", "attack_id", "family_id",
    "level", "run_id", "campaign_id", "service_id", "benign_profile", "extractor",
    "eligibility_decision", "rule_group", "rule_identity", "rule_sha256",
}
FORBIDDEN = {
    "frame.number", "frame.time_epoch", "eth.src", "eth.dst", "ip.src", "ip.dst", "ip.proto",
    "_ws.col.protocol", "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "pkt_index",
    "time_epoch", "eth_src", "eth_dst", "ip_src", "ip_dst", "ip_proto", "l4", "src_port",
    "dst_port", "flow_id", "timestamp", "src_ip", "dst_ip", "protocol", "label",
}
DOMAINS = {
    "phase": {"warmup", "attack", "cooldown"}, "condition": {"attack_present", "benign_control"},
    "provenance": {"attacker_generated", "target_response", "benign_probe_or_client", "indeterminate"},
    "row_label": {"attack", "benign", "indeterminate"}, "label_scheme": {"restrictive"},
    "level": {"L1"}, "run_id": {"run01", "run02", "run03"},
    "extractor": {"tshark", "scapy", "ntlflowlyzer"},
}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--result", type=Path)
    parser.add_argument("--allow-partial", action="store_true")
    parser.add_argument("--batch-rows", type=int, default=100000)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--checkpoint-dir", type=Path)
    parser.add_argument("--rerun-checkpoints", action="store_true")
    return parser.parse_args(argv)


def load(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle: value = json.load(handle)
    if not isinstance(value, dict): raise ValueError(f"objeto JSON esperado: {path}")
    return value


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(8 * 1024 * 1024): digest.update(block)
    return digest.hexdigest()


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True); temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True); handle.write("\n"); handle.flush(); os.fsync(handle.fileno())
    temporary.replace(path)


def checkpoint_path(root: Path, identity: str) -> Path:
    return root / f"{identity}.json"


def file_fingerprints(report: dict[str, Any]) -> list[dict[str, Any]]:
    paths = [(ROOT / source["path"]).resolve() for source in report.get("sources", [])]
    paths.append((ROOT / report.get("output", {}).get("path", "")).resolve())
    return [{"path": str(path), "bytes": path.stat().st_size, "mtime_ns": path.stat().st_mtime_ns}
            for path in paths if path.is_file()]


def valid_checkpoint(path: Path, identity: str, report_sha: str,
                     auditor_sha: str, fingerprints: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    try:
        checkpoint = load(path)
        if (checkpoint.get("identity") == identity
                and checkpoint.get("report_sha256") == report_sha
                and checkpoint.get("auditor_sha256") == auditor_sha
                and checkpoint.get("file_fingerprints") == fingerprints
                and checkpoint.get("errors") == []
                and checkpoint.get("record", {}).get("status") == "approved"):
            return checkpoint["record"]
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        pass
    return None


def expected_identities(inventory: dict[str, Any]) -> set[str]:
    attacks = {f"attack/{pair['extractor']}/{pair['attack_id']}/L1/{case['run_id']}"
               for pair in inventory["attack_pairs"] for case in pair["cases"]}
    benign = {f"benign/{extractor}/{case['service']}/{case['profile']}/{case['run_id']}"
              for case in inventory["benign_cases"] for extractor in case["features"]}
    if len(attacks) != 189 or len(benign) != 189: raise ValueError("denominador do inventário divergente")
    return attacks | benign


def values(batch: Any, column: str) -> set[str]:
    return {str(value.as_py()) for value in pc.unique(batch[column]) if value.as_py() is not None}


def audit_report(report: dict[str, Any], output_root: Path, batch_rows: int,
                 rule_hashes: dict[str, str], mechanism_sha: str) -> tuple[dict[str, Any], list[str]]:
    identity = str(report.get("identity")); errors: list[str] = []
    output = report.get("output", {}); artifact = (ROOT / str(output.get("path", ""))).resolve()
    if any(token in str(artifact) or token in identity for token in ("run04", "run05")): errors.append(f"{identity}: caminho protegido")
    if report.get("status") != "completed": errors.append(f"{identity}: status não concluído")
    if (report.get("plan_sha256") != PLAN_SHA
            or report.get("mechanism_sha256") not in ({mechanism_sha} | COMPATIBLE_PREVIOUS_MECHANISMS)):
        errors.append(f"{identity}: proveniência de plano/mecanismo divergente")
    if report.get("rules_sha256") != RULES_SHA: errors.append(f"{identity}: hash global das regras divergente")
    if report.get("rule_identity") not in rule_hashes or report.get("rule_sha256") != rule_hashes.get(report.get("rule_identity")): errors.append(f"{identity}: hash da regra divergente")
    for source in report.get("sources", []):
        path = (ROOT / source["path"]).resolve()
        if any(token in str(path) for token in ("run04", "run05")): errors.append(f"{identity}: fonte protegida")
        if not path.is_file() or path.stat().st_size != source.get("bytes") or sha(path) != source.get("sha256"): errors.append(f"{identity}: integridade de fonte divergente")
    if not artifact.is_file():
        return {"identity": identity, "status": "invalid", "rows": 0, "bytes": 0, "included_rows": 0}, errors + [f"{identity}: Parquet ausente"]
    if artifact.stat().st_size != output.get("bytes") or sha(artifact) != output.get("sha256"): errors.append(f"{identity}: integridade do Parquet divergente")
    parquet = pq.ParquetFile(artifact); schema = set(parquet.schema_arrow.names)
    if not REQUIRED <= schema: errors.append(f"{identity}: metadados ausentes {sorted(REQUIRED-schema)}")
    if FORBIDDEN & schema: errors.append(f"{identity}: preditores proibidos {sorted(FORBIDDEN&schema)}")
    if parquet.metadata.num_rows != output.get("rows"): errors.append(f"{identity}: contagem de linhas divergente")
    counts: Counter[str] = Counter(); provenance: Counter[str] = Counter(); included = 0
    columns = sorted(REQUIRED & schema)
    for batch in parquet.iter_batches(batch_size=batch_rows, columns=columns):
        for column, domain in DOMAINS.items():
            unexpected = values(batch, column) - domain
            if unexpected: errors.append(f"{identity}: domínio {column} inválido {sorted(unexpected)}")
        labels = batch[batch.schema.get_field_index("row_label")].to_pylist()
        flags = batch[batch.schema.get_field_index("analysis_included")].to_pylist()
        if any(bool(flag) != (label != "indeterminate") for flag, label in zip(flags, labels)): errors.append(f"{identity}: analysis_included não equivale ao rótulo")
        counts.update(str(value) for value in labels); included += sum(bool(value) for value in flags)
        provenance.update(str(value) for value in batch[batch.schema.get_field_index("provenance")].to_pylist())
    condition = report.get("condition")
    if condition == "attack_present":
        if counts["attack"] == 0 or counts["benign"] != 0: errors.append(f"{identity}: contrato adversarial violado")
        if provenance["benign_probe_or_client"] != 0: errors.append(f"{identity}: proveniência benigna em ataque")
    elif condition == "benign_control":
        if counts["benign"] == 0 or counts["attack"] != 0: errors.append(f"{identity}: contrato benigno violado")
        if provenance["attacker_generated"] or provenance["target_response"]: errors.append(f"{identity}: proveniência adversarial em controle")
    else: errors.append(f"{identity}: condição desconhecida")
    if counts != Counter(output.get("label_counts", {})): errors.append(f"{identity}: contagens de rótulo divergentes")
    if provenance != Counter(output.get("provenance_counts", {})): errors.append(f"{identity}: contagens de proveniência divergentes")
    return {"identity": identity, "status": "approved" if not errors else "rejected", "rows": parquet.metadata.num_rows,
            "bytes": artifact.stat().st_size, "included_rows": included, "label_counts": dict(sorted(counts.items()))}, errors


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv); output_root = args.output_dir.resolve()
    result_path = args.result.resolve() if args.result else ((output_root / "audit_partial.json") if args.allow_partial else DEFAULT_RESULT)
    checkpoint_root = (args.checkpoint_dir or (output_root / "audit_checkpoints")).resolve()
    errors: list[str] = []; reports_out: list[dict[str, Any]] = []
    try:
        if sha(PLAN) != PLAN_SHA or sha(RULES) != RULES_SHA or sha(INVENTORY) != INVENTORY_SHA: raise ValueError("hash normativo divergente")
        inventory, rules = load(INVENTORY), load(RULES); expected = expected_identities(inventory)
        manifest, summary = load(output_root / "manifest.json"), load(output_root / "summary.json")
        mechanism_sha = sha(MATERIALIZER)
        if manifest.get("plan_sha256") != PLAN_SHA or manifest.get("rules_sha256") != RULES_SHA or manifest.get("inventory_sha256") != INVENTORY_SHA: errors.append("manifesto normativo divergente")
        if manifest.get("mechanism_sha256") != mechanism_sha: errors.append("hash do materializador divergente")
        if manifest.get("planned_tasks") != 378 or summary.get("planned_tasks") != 378: errors.append("denominador 378 não preservado")
        if summary.get("status") != "completed" and not args.allow_partial: errors.append(f"resumo não concluído: {summary.get('status')}")
        entries = summary.get("tasks", [])
        identities = [str(item.get("identity")) for item in entries
                      if not args.allow_partial or item.get("status") in {"completed", "skipped_valid"}]
        if len(identities) != len(set(identities)): errors.append("identidades duplicadas no resumo")
        if not args.allow_partial and set(identities) != expected: errors.append("identidades concluídas divergem das 378 esperadas")
        if not set(identities) <= expected: errors.append("identidade fora do inventário")
        report_paths = [output_root / "reports" / f"{identity}.json" for identity in identities]
        if args.dry_run:
            missing = [str(path) for path in report_paths if not path.is_file()]
            declared_rows = declared_outputs = declared_sources = 0
            for path in report_paths:
                if not path.is_file(): continue
                report = load(path); declared_rows += int(report.get("output", {}).get("rows", 0))
                declared_outputs += int(report.get("output", {}).get("bytes", 0))
                declared_sources += sum(int(source.get("bytes", 0)) for source in report.get("sources", []))
            if missing: errors.append(f"{len(missing)} relatórios ausentes")
            if errors: raise ValueError("; ".join(errors))
            print(f"[audit-dry-run] preflight aprovado; relatórios={len(report_paths)}/378; linhas={declared_rows}")
            print(f"[audit-dry-run] leitura declarada: fontes={declared_sources/1024**3:.2f} GiB; Parquets={declared_outputs/1024**3:.2f} GiB")
            print(f"[audit-dry-run] checkpoints={checkpoint_root}")
            return 0
        checkpoint_root.mkdir(parents=True, exist_ok=True)
        lock_handle = (output_root / ".audit.lock").open("w", encoding="utf-8")
        try: fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: raise RuntimeError("outra auditoria está em execução")
        auditor_sha = sha(Path(__file__))
        rule_hashes = {item["identity"]: hashlib.sha256(json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest() for item in rules["rules"]}
        rule_hashes["benign_active_interval"] = hashlib.sha256(json.dumps({"active": "recorded_client_interval"}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        for index, identity in enumerate(sorted(identities), start=1):
            path = output_root / "reports" / f"{identity}.json"
            if not path.is_file(): errors.append(f"{identity}: relatório ausente"); continue
            report = load(path); report_sha = sha(path); fingerprints = file_fingerprints(report)
            saved = None if args.rerun_checkpoints else valid_checkpoint(
                checkpoint_path(checkpoint_root, identity), identity, report_sha, auditor_sha, fingerprints)
            if saved is not None:
                reports_out.append(saved)
                print(f"[{index}/{len(identities)}] skip-approved {identity}", flush=True)
                continue
            record, found = audit_report(report, output_root, args.batch_rows, rule_hashes, mechanism_sha)
            atomic_json(checkpoint_path(checkpoint_root, identity), {
                "schema_version": 1, "identity": identity, "report_sha256": report_sha,
                "auditor_sha256": auditor_sha, "file_fingerprints": fingerprints,
                "record": record, "errors": found,
                "audited_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            })
            reports_out.append(record); errors.extend(found)
            print(f"[{index}/{len(identities)}] {record['status']} {identity}", flush=True)
    except Exception as exc:
        if args.dry_run:
            print(f"[audit-dry-run] falha: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
        errors.append(f"falha estrutural: {type(exc).__name__}: {exc}")
        manifest = summary = {}; identities = []
    result = {"schema_version": 1, "audit_id": "qp4_restrictive_label_materialization_catalog_v2_audit",
              "audited_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
              "status": "approved" if not errors else "rejected", "allow_partial": args.allow_partial,
              "materialization_status": summary.get("status"), "expected_tasks": 378,
              "audited_tasks": len(reports_out), "rows": sum(item["rows"] for item in reports_out),
              "bytes": sum(item["bytes"] for item in reports_out), "included_rows": sum(item["included_rows"] for item in reports_out),
              "manifest_sha256": sha(output_root / "manifest.json") if (output_root / "manifest.json").is_file() else None,
              "summary_sha256": sha(output_root / "summary.json") if (output_root / "summary.json").is_file() else None,
              "reports": reports_out, "errors": errors}
    atomic_json(result_path, result)
    print(f"[audit] status={result['status']} audited={len(reports_out)}/378 errors={len(errors)} result={result_path}")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
