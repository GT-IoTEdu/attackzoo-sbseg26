#!/usr/bin/env python3
"""Build the development-only evidence inventory for the QP4 v2 eligibility matrix."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_PLAN = SCRIPT_DIR / "plano_matriz_elegibilidade_restritiva_catalogo_v2.json"
DEFAULT_MANIFEST = OVERLEAF_ROOT / "analises" / "manifesto_canonico" / "manifest.csv"
DEFAULT_OUTPUT = SCRIPT_DIR / "inventario_evidencias_elegibilidade_catalogo_v2.json"
DEFAULT_NTL_FULL = (
    OVERLEAF_ROOT / "analises" / "ntlflowlyzer" / "execucoes" / "ntlflowlyzer_l1_development"
)
DEFAULT_NTL_PARTIAL = (
    OVERLEAF_ROOT
    / "analises"
    / "ntlflowlyzer"
    / "execucoes"
    / "ntlflowlyzer_partial_l1_development"
)
DEVELOPMENT_RUNS = ("run01", "run02", "run03")
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")
SAMPLE_UNITS = {
    "tshark": "captured_frame",
    "scapy": "parsed_packet",
    "ntlflowlyzer": "flow_record",
}
IGNORED_CODE_PARTS = {"__pycache__", ".git"}


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, default=DEFAULT_PLAN)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--ntl-full-dir", type=Path, default=DEFAULT_NTL_FULL)
    parser.add_argument("--ntl-partial-dir", type=Path, default=DEFAULT_NTL_PARTIAL)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    return parser.parse_args(argv)


def read_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def portable_overleaf_path(path: Path) -> str:
    return path.resolve().relative_to(OVERLEAF_ROOT).as_posix()


def git_revision(root: Path) -> str:
    return subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
    ).strip()


def validate_plan(plan_path: Path) -> tuple[dict[str, Any], Path]:
    plan = read_json(plan_path)
    if plan.get("plan_id") != "qp4_restrictive_label_eligibility_catalog_v2":
        raise ValueError("unexpected plan_id")
    if plan.get("status") != "frozen_before_evidence_inventory":
        raise ValueError("plan is not frozen before evidence inventory")
    scope = plan.get("scope", {})
    if scope.get("observational_level") != "L1":
        raise ValueError("plan is not locked to observational level L1")
    if scope.get("development_runs") != list(DEVELOPMENT_RUNS):
        raise ValueError("plan development runs differ from run01-run03")
    if scope.get("extractors") != list(EXTRACTORS):
        raise ValueError("plan extractor order differs from the frozen contract")
    if scope.get("expected_attack_extractor_pairs") != 180:
        raise ValueError("plan does not require exactly 180 attack-extractor pairs")
    protection = plan.get("protection", {})
    if (
        protection.get("development_only") is not True
        or protection.get("allowed_source_runs") != list(DEVELOPMENT_RUNS)
        or protection.get("validation_accessed") is not False
        or protection.get("protected_test_accessed") is not False
    ):
        raise ValueError("plan development/test protection changed")

    for item in plan.get("normative_inputs", []):
        path = (OVERLEAF_ROOT / str(item["path"])).resolve()
        if not path.is_file():
            raise FileNotFoundError(path)
        if sha256_file(path) != item.get("sha256"):
            raise ValueError(f"normative input hash mismatch: {item['path']}")

    attackzoo_root = (OVERLEAF_ROOT / str(plan["attackzoo"]["root"])).resolve()
    if not attackzoo_root.is_dir():
        raise FileNotFoundError(attackzoo_root)
    if git_revision(attackzoo_root) != plan["attackzoo"]["revision"]:
        raise ValueError("AttackZoo revision differs from the frozen plan")
    return plan, attackzoo_root


def load_taxonomy(plan: dict[str, Any]) -> list[dict[str, str]]:
    entry = next(
        item for item in plan["normative_inputs"] if item["path"] == "protocolo/taxonomia_ataques.csv"
    )
    path = (OVERLEAF_ROOT / entry["path"]).resolve()
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    ids = [row["attack_id"] for row in rows]
    if len(ids) != 60 or len(set(ids)) != 60:
        raise ValueError("taxonomy does not contain exactly 60 unique attacks")
    return rows


def load_manifest_development(path: Path, attack_ids: set[str]) -> dict[tuple[str, str], dict[str, str]]:
    selected: dict[tuple[str, str], dict[str, str]] = {}
    with path.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            # The canonical manifest is an already-produced catalog. No referenced
            # artifact is opened unless the row is in the frozen development scope.
            if (
                row.get("campaign_id") != "all_5runs_4levels"
                or row.get("level") != "L1"
                or row.get("run_id") not in DEVELOPMENT_RUNS
            ):
                continue
            attack_id = row.get("attack_id", "")
            if attack_id not in attack_ids:
                raise ValueError(f"unexpected development attack in manifest: {attack_id}")
            key = (attack_id, row["run_id"])
            if key in selected:
                raise ValueError(f"duplicate manifest execution: {key}")
            if row.get("split") != "development":
                raise ValueError(f"non-development split for allowed run: {key}")
            selected[key] = row
    expected = {(attack_id, run_id) for attack_id in attack_ids for run_id in DEVELOPMENT_RUNS}
    if set(selected) != expected:
        missing = sorted(expected - set(selected))
        extra = sorted(set(selected) - expected)
        raise ValueError(f"development manifest coverage mismatch: missing={missing} extra={extra}")
    return selected


def bool_value(value: str) -> bool:
    return value.strip().lower() == "true"


def optional_int(value: str) -> int | None:
    return int(value) if value.strip() else None


def campaign_artifact(row: dict[str, str], extractor: str) -> dict[str, Any]:
    prefix = extractor
    return {
        "artifact_kind": "original_campaign_extractor_output",
        "path": row[f"{prefix}_path"],
        "exists": bool_value(row[f"{prefix}_exists"]),
        "bytes": optional_int(row[f"{prefix}_bytes"]),
        "data_rows": optional_int(row[f"{prefix}_data_lines"]),
        "column_count": optional_int(row[f"{prefix}_column_count"]),
        "sha256": row[f"{prefix}_sha256"] or None,
        "schema_sha256": row[f"{prefix}_schema_sha256"] or None,
        "reported_ok": bool_value(row[f"{prefix}_reported_ok"]),
        "returncode": optional_int(row[f"{prefix}_returncode"]),
        "error": row[f"{prefix}_error"] or None,
        "integrity_source": "canonical_manifest",
    }


def recovered_ntl_artifact(
    attack_id: str,
    run_id: str,
    full_dir: Path,
    partial_dir: Path,
) -> dict[str, Any] | None:
    candidates = [
        (full_dir, "full_transport_reextraction"),
        (partial_dir, "partial_protocol_reextraction"),
    ]
    found: list[tuple[Path, str]] = []
    for root, kind in candidates:
        report = root / "cases" / run_id / f"{attack_id}.json"
        if report.is_file():
            found.append((report, kind))
    if len(found) > 1:
        raise ValueError(f"multiple recovered NTL reports for {attack_id}/{run_id}")
    if not found:
        return None
    report_path, kind = found[0]
    report = read_json(report_path)
    if report.get("level") != "L1" or report.get("run_id") != run_id:
        raise ValueError(f"recovered NTL report scope mismatch: {report_path}")
    results = report.get("results", [])
    if len(results) != 1 or results[0].get("attack_id") != attack_id:
        raise ValueError(f"unexpected recovered NTL result: {report_path}")
    result = results[0]
    ntl = result["ntlflowlyzer"]
    persistent_parts = ntl.get("persistent_csv_parts")
    if persistent_parts:
        parts = [
            {
                "path": str(part["path"]),
                "bytes": int(part["csv_bytes"]),
                "data_rows": int(part["csv_rows"]),
                "column_count": int(part["csv_columns"]),
                "sha256": str(part["csv_sha256"]),
                "schema_sha256": str(part["csv_schema_sha256"]),
            }
            for part in persistent_parts
        ]
    else:
        parts = [
            {
                "path": str(ntl["persistent_csv_path"]),
                "bytes": int(ntl["persistent_csv_bytes"]),
                "data_rows": int(ntl["csv_rows"]),
                "column_count": int(ntl["csv_columns"]),
                "sha256": str(ntl["persistent_csv_sha256"]),
                "schema_sha256": str(ntl["csv_schema_sha256"]),
            }
        ]
    return {
        "artifact_kind": kind,
        "report": portable_overleaf_path(report_path),
        "report_sha256": sha256_file(report_path),
        "parts": parts,
        "part_count": len(parts),
        "bytes": sum(part["bytes"] for part in parts),
        "data_rows": sum(part["data_rows"] for part in parts),
        "column_count": int(ntl["csv_columns"]),
        "schema_sha256": str(ntl["csv_schema_sha256"]),
        "source_pcap": str(result["source_pcap"]),
        "source_pcap_sha256": str(result["source_sha256"]),
        "interpretation": str(result["interpretation"]),
    }


def generator_evidence(attackzoo_root: Path, relative: str) -> dict[str, Any]:
    evidence_path = (attackzoo_root / relative).resolve()
    try:
        evidence_path.relative_to(attackzoo_root)
    except ValueError as exc:
        raise ValueError(f"generator evidence escapes AttackZoo: {relative}") from exc
    if not evidence_path.exists():
        raise FileNotFoundError(evidence_path)
    paths = [evidence_path] if evidence_path.is_file() else sorted(evidence_path.rglob("*"))
    files: list[dict[str, Any]] = []
    for path in paths:
        if not path.is_file() or any(part in IGNORED_CODE_PARTS for part in path.parts):
            continue
        files.append(
            {
                "path": path.relative_to(attackzoo_root).as_posix(),
                "bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    if not files:
        raise ValueError(f"generator evidence contains no files: {relative}")
    return {"path": relative, "files": files, "file_count": len(files)}


def validate_meta(
    attackzoo_root: Path,
    row: dict[str, str],
    attack_id: str,
    run_id: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    campaign = attackzoo_root / "experiments" / "all_5runs_4levels"
    meta_path = (campaign / row["meta_path"]).resolve()
    if not meta_path.is_file():
        raise FileNotFoundError(meta_path)
    actual_hash = sha256_file(meta_path)
    if actual_hash != row["meta_sha256"]:
        raise ValueError(f"meta hash mismatch: {attack_id}/{run_id}")
    meta = read_json(meta_path)
    if (
        meta.get("attack_id") != attack_id
        or meta.get("level") != "L1"
        or meta.get("run_id") != run_id
    ):
        raise ValueError(f"meta identity mismatch: {meta_path}")
    evidence = {
        "path": row["meta_path"],
        "bytes": int(row["meta_bytes"]),
        "sha256": actual_hash,
        "started_at_utc": meta.get("started_at_utc"),
        "warmup_s": meta.get("warmup_s"),
        "attack_s": meta.get("attack_s"),
        "cooldown_s": meta.get("cooldown_s"),
        "bpf": meta.get("bpf"),
        "attack_start_hook": meta.get("attack_start_hook"),
        "probe_services": meta.get("probe_services", []),
        "probe_endpoints": meta.get("probe_endpoints", {}),
    }
    pcap = {
        "path": row["pcap_path"],
        "exists": bool_value(row["pcap_exists"]),
        "bytes": int(row["pcap_bytes"]),
        "sha256": row["pcap_sha256"],
        "integrity_source": "canonical_manifest",
    }
    return evidence, pcap


def compact_observation(value: dict[str, Any]) -> dict[str, Any]:
    return {
        "run_id": value["run_id"],
        "attack_phase_rows": value["attack_phase_rows"],
        "timestamp_errors": value["timestamp_errors"],
        "ip_protocol_counts": value["ip_protocol_counts"],
        "ws_protocol_counts": value["ws_protocol_counts"],
        "meta_path": value["meta_path"],
        "tshark_path": value["tshark_path"],
    }


def build_inventory(args: argparse.Namespace) -> dict[str, Any]:
    plan_path = args.plan.resolve()
    plan, attackzoo_root = validate_plan(plan_path)
    taxonomy = load_taxonomy(plan)
    attack_ids = {row["attack_id"] for row in taxonomy}
    manifest_path = args.manifest.resolve()
    if not manifest_path.is_file():
        raise FileNotFoundError(manifest_path)
    manifest = load_manifest_development(manifest_path, attack_ids)

    rules_path = OVERLEAF_ROOT / "analises" / "ntlflowlyzer" / "regras_protocolos.json"
    ntl_matrix_path = OVERLEAF_ROOT / "analises" / "ntlflowlyzer" / "matriz_elegibilidade.json"
    schemas_path = OVERLEAF_ROOT / "analises" / "dicionarios_atributos" / "esquemas_atributos.json"
    rules = read_json(rules_path)
    ntl_matrix = read_json(ntl_matrix_path)
    schemas = read_json(schemas_path)
    if set(rules) != attack_ids:
        raise ValueError("protocol rule IDs differ from taxonomy")
    ntl_by_attack = {item["attack_id"]: item for item in ntl_matrix["results"]}
    if set(ntl_by_attack) != attack_ids:
        raise ValueError("NTL eligibility IDs differ from taxonomy")
    ntl_summary = ntl_matrix["summary"]
    if (
        ntl_summary.get("development_level") != "L1"
        or ntl_summary.get("development_runs") != list(DEVELOPMENT_RUNS)
        or ntl_summary.get("run04_accessed") is not False
        or ntl_summary.get("run05_accessed") is not False
    ):
        raise ValueError("frozen NTL matrix scope/protection differs from the v2 plan")

    records: list[dict[str, Any]] = []
    source_counts: Counter[str] = Counter()
    for taxon in taxonomy:
        attack_id = taxon["attack_id"]
        rule = rules[attack_id]
        ntl_evidence = ntl_by_attack[attack_id]
        observations = {
            item["run_id"]: compact_observation(item) for item in ntl_evidence["observations"]
        }
        if set(observations) != set(DEVELOPMENT_RUNS):
            raise ValueError(f"incomplete TShark protocol observations: {attack_id}")
        runs: list[dict[str, Any]] = []
        for run_id in DEVELOPMENT_RUNS:
            row = manifest[(attack_id, run_id)]
            meta, pcap = validate_meta(attackzoo_root, row, attack_id, run_id)
            tshark = campaign_artifact(row, "tshark")
            scapy = campaign_artifact(row, "scapy")
            ntl_original = campaign_artifact(row, "ntlflowlyzer")
            ntl_recovered = recovered_ntl_artifact(
                attack_id, run_id, args.ntl_full_dir.resolve(), args.ntl_partial_dir.resolve()
            )
            if ntl_recovered and ntl_recovered["source_pcap_sha256"] != pcap["sha256"]:
                raise ValueError(f"recovered NTL source hash mismatch: {attack_id}/{run_id}")
            if rule["eligibility"] == "eligible" and ntl_recovered is None:
                raise ValueError(f"missing full NTL development re-extraction: {attack_id}/{run_id}")
            if ntl_recovered:
                source_counts[ntl_recovered["artifact_kind"]] += 1
            else:
                source_counts["ntl_no_recovered_artifact"] += 1
            source_counts["tshark_campaign_artifact"] += 1
            source_counts["scapy_campaign_artifact"] += 1
            runs.append(
                {
                    "run_id": run_id,
                    "meta": meta,
                    "pcap": pcap,
                    "protocol_observation": observations[run_id],
                    "extractors": {
                        "tshark": tshark,
                        "scapy": scapy,
                        "ntlflowlyzer": {
                            "transport_eligibility": rule["eligibility"],
                            "original_campaign_artifact": ntl_original,
                            "recovered_artifact": ntl_recovered,
                        },
                    },
                }
            )
        records.append(
            {
                "attack_id": attack_id,
                "name": taxon["name"],
                "family_id": taxon["family_id"],
                "family_order": int(taxon["family_order"]),
                "catalog_category": taxon["catalog_category"],
                "catalog_subcategory": taxon["catalog_subcategory"],
                "campaign_service": taxon["campaign_service"],
                "declared_protocols_taxonomy": taxon["declared_protocols"].split(";"),
                "target_services": taxon["target_services"].split(";"),
                "attack_yaml": taxon["attack_yaml"],
                "generator_evidence": generator_evidence(attackzoo_root, rule["evidence"]),
                "protocol_evidence": {
                    "ip_version": rule["ip_version"],
                    "declared_attack_protocols": rule["protocols"],
                    "rationale": rule["rationale"],
                    "observation_exception": rule.get("observation_exception"),
                    "declared_protocols_observed": ntl_evidence["declared_protocols_observed"],
                    "runs_with_primary_protocol": ntl_evidence["runs_with_primary_protocol"],
                    "manual_review_required": ntl_evidence["manual_review_required"],
                    "manual_review_reasons": ntl_evidence["manual_review_reasons"],
                },
                "ntl_transport_eligibility": rule["eligibility"],
                "runs": runs,
            }
        )

    family_counts = Counter(record["family_id"] for record in records)
    transport_counts = Counter(record["ntl_transport_eligibility"] for record in records)
    recovered_pairs = sum(
        run["extractors"]["ntlflowlyzer"]["recovered_artifact"] is not None
        for record in records
        for run in record["runs"]
    )
    inventory = {
        "schema_version": 1,
        "inventory_id": "qp4_restrictive_eligibility_evidence_catalog_v2",
        "status": "complete",
        "generated_at_utc": utc_now(),
        "method": {
            "plan": portable_overleaf_path(plan_path),
            "plan_sha256": sha256_file(plan_path),
            "mechanism": portable_overleaf_path(Path(__file__)),
            "mechanism_sha256": sha256_file(Path(__file__)),
            "canonical_manifest": portable_overleaf_path(manifest_path),
            "canonical_manifest_sha256": sha256_file(manifest_path),
            "campaign_artifact_hash_policy": "Hashes and row/schema metadata for TShark, Scapy, original NTL and PCAP artifacts are copied from the previously audited canonical manifest; development meta.json and generator evidence files are re-hashed while building this inventory.",
            "source_artifacts_modified": False,
        },
        "scope": {
            "campaign_id": "all_5runs_4levels",
            "level": "L1",
            "development_runs": list(DEVELOPMENT_RUNS),
            "attack_count": len(records),
            "extractors": list(EXTRACTORS),
            "attack_extractor_pairs": len(records) * len(EXTRACTORS),
            "attack_run_cases": len(records) * len(DEVELOPMENT_RUNS),
            "attack_extractor_run_records": len(records) * len(DEVELOPMENT_RUNS) * len(EXTRACTORS),
        },
        "extractor_contracts": {
            extractor: {
                "sample_unit": SAMPLE_UNITS[extractor],
                "attribute_union_count": schemas["extractors"][extractor]["attribute_union_count"],
                "schema_variant_count": schemas["extractors"][extractor]["schema_variant_count"],
                "schemas": schemas["extractors"][extractor]["schemas"],
            }
            for extractor in EXTRACTORS
        },
        "summary": {
            "family_attack_counts": dict(sorted(family_counts.items())),
            "ntl_transport_eligibility_counts": dict(sorted(transport_counts.items())),
            "source_record_counts": dict(sorted(source_counts.items())),
            "recovered_ntl_run_artifacts": recovered_pairs,
            "manual_review_attack_count": sum(
                record["protocol_evidence"]["manual_review_required"] for record in records
            ),
            "observation_exception_attack_count": sum(
                record["protocol_evidence"]["observation_exception"] is not None
                for record in records
            ),
        },
        "test_protection": {
            "allowed_observational_runs": list(DEVELOPMENT_RUNS),
            "validation_run_accessed": False,
            "protected_test_run_accessed": False,
            "protected_artifacts_opened": 0,
        },
        "attacks": records,
    }
    if inventory["scope"]["attack_extractor_pairs"] != 180:
        raise ValueError("inventory does not represent exactly 180 attack-extractor pairs")
    if transport_counts != Counter({"eligible": 23, "ineligible": 33, "partial": 4}):
        raise ValueError(f"unexpected NTL transport counts: {dict(transport_counts)}")
    if recovered_pairs != 72:
        raise ValueError(f"expected 69 full and 3 partial recovered NTL artifacts, got {recovered_pairs}")
    return inventory


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        inventory = build_inventory(args)
        summary = inventory["summary"]
        scope = inventory["scope"]
        print(
            "[inventory] "
            f"attacks={scope['attack_count']} pairs={scope['attack_extractor_pairs']} "
            f"run_records={scope['attack_extractor_run_records']} "
            f"ntl_transport={summary['ntl_transport_eligibility_counts']} "
            f"ntl_recovered={summary['recovered_ntl_run_artifacts']}",
            flush=True,
        )
        if args.dry_run:
            print("[dry-run] validation completed; output not written", flush=True)
            return 0
        output = args.output.resolve()
        if output.exists() and not args.overwrite:
            raise FileExistsError(f"output exists; use --overwrite: {output}")
        atomic_json(output, inventory)
        print(f"[complete] output={output} sha256={sha256_file(output)}", flush=True)
        return 0
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
