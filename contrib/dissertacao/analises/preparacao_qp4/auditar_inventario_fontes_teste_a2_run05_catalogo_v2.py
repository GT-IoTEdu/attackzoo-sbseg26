#!/usr/bin/env python3
"""Audita independentemente o inventário metadado das fontes de teste run05."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Optional, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ATTACKZOO = ROOT.parent / "attackzoo-sbseg26"
PLAN = HERE / "plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
PLAN_AUDIT = HERE / "resultado_auditoria_plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
LEVEL_INVENTORY = HERE / "inventario_fontes_extensao_niveis_catalogo_v2.json"
DEVELOPMENT_INVENTORY = HERE / "inventario_fontes_regras_parametros_catalogo_v2.json"
CONFIRMATION_MANIFEST = HERE / "manifesto_confirmacao_validacao_a2_run04_catalogo_v2.json"
CONFIRMATION_AUDIT = HERE / "resultado_auditoria_confirmacao_validacao_a2_run04_catalogo_v2.json"
BUILDER = HERE / "inventariar_fontes_teste_a2_run05_catalogo_v2.py"
INVENTORY = HERE / "inventario_fontes_teste_a2_run05_catalogo_v2.json"
DEFAULT_OUTPUT = HERE / "resultado_auditoria_inventario_fontes_teste_a2_run05_catalogo_v2.json"
DEFAULT_RUN_DIR = HERE / "execucoes/auditoria_inventario_fontes_teste_a2_run05_catalogo_v2"
EXPECTED_INPUTS = {
    PLAN: "6138b6b2b10fc7717de5fc90f59d804b588181e7bff942a90ad771043ecda0b9",
    PLAN_AUDIT: "6682b4c00c0bcd630a2956e048e71a1332d55fa471fef561e24265c845d6bfe7",
    LEVEL_INVENTORY: "b0b460a0f29eef8c2d1a4ca936b2b8e404a1b1d3d7dcb618060933078a274149",
    DEVELOPMENT_INVENTORY: "70c85bfc932fff3ff2a50d7b361b7448638bfc04b74f8b12799058c98db4229a",
    CONFIRMATION_MANIFEST: "0606910b045e26643d10d447bfb40b31d6d7ade1fe670cfb0d704d2f96090d5f",
    CONFIRMATION_AUDIT: "5d9260d81d4c0b6154206ed555d362c0ff10a58cf0297c87ea480a3a776d1afd",
}
LEVELS = ("L1", "L2", "L3")
PROFILES = ("low", "medium", "high")
RUN = "run05"
SOURCE_FIELDS = {"identity", "path", "exists", "bytes", "sha256"}
GIB = 1024**3
GUARDRAILS = {
    "min_free_gib": 256,
    "max_load1": 30,
    "min_available_memory_gib": 8,
    "max_used_memory_percent": 85,
    "max_process_rss_gib": 4,
}


class GuardrailPause(RuntimeError):
    """Pausa operacional retomável."""


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--inventory", type=Path, default=INVENTORY)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--run-dir", type=Path, default=DEFAULT_RUN_DIR)
    parser.add_argument("--rerun-checkpoints", action="store_true")
    return parser.parse_args(argv)


def load(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise ValueError(f"objeto JSON esperado: {path}")
    return value


def sha256_file(path: Path, guarded: bool = False) -> str:
    digest = hashlib.sha256()
    checked = 0
    with path.open("rb") as stream:
        while block := stream.read(8 * 1024 * 1024):
            digest.update(block)
            checked += len(block)
            if guarded and checked >= 256 * 1024 * 1024:
                enforce_guardrails()
                checked = 0
    return digest.hexdigest()


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def lexical_absolute(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def portable(path: Path) -> str:
    return Path(os.path.relpath(lexical_absolute(path), ROOT)).as_posix()


def from_portable_without_io(value: str) -> Path:
    return lexical_absolute(ROOT / value)


def assert_test_location(path: Path) -> None:
    attackzoo = os.fspath(lexical_absolute(ATTACKZOO))
    candidate = os.fspath(lexical_absolute(path))
    if os.path.commonpath((attackzoo, candidate)) != attackzoo:
        raise ValueError(f"fonte fora do AttackZoo: {candidate}")
    if "run04" in candidate:
        raise ValueError(f"fonte fora do split run05: {candidate}")
    if candidate.endswith(".pcap"):
        allowed = f"/{RUN}/" in candidate and candidate.endswith(f"-{RUN}.pcap")
    elif candidate.endswith(".csv"):
        allowed = re.search(rf"[-/]{RUN}\.csv$", candidate) is not None
    else:
        allowed = False
    if not allowed:
        raise ValueError(f"marcador run05 inválido: {candidate}")


def independent_attack_path(template: str, level: str, extractor: str) -> str:
    suffix = ".pcap" if extractor == "ntlflowlyzer" else ".csv"
    value = template
    if suffix == ".pcap":
        segments = value.split("/L2/run01/")
        if len(segments) != 2:
            raise ValueError(f"template PCAP inesperado: {template}")
        value = f"{segments[0]}/{level}/{RUN}/{segments[1]}"
    match = re.search(r"-L2-run01(\.pcap|\.csv)$", value)
    if match is None or match.group(1) != suffix:
        raise ValueError(f"sufixo adversarial inesperado: {template}")
    return f"{value[:match.start()]}-{level}-{RUN}{suffix}"


def independent_benign_path(template: str) -> str:
    marker = "/run01.csv"
    if not template.endswith(marker) or template.count(marker) != 1:
        raise ValueError(f"template benigno inesperado: {template}")
    return f"{template[:-len(marker)]}/{RUN}.csv"


def reconstruct_expected(
    plan: dict[str, Any],
    levels: dict[str, Any],
    development: dict[str, Any],
    confirmation: dict[str, Any],
) -> dict[str, str]:
    allowed = list(plan["validation_materialization_contract"]["allowed_pairs"])
    excluded = set(plan["scope"]["excluded_pairs"])
    frozen = {item["pair_identity"] for item in confirmation["pairs"]}
    if len(allowed) != 59 or len(set(allowed)) != 59:
        raise ValueError("cardinalidade de pares divergente")
    if len(allowed) != 59 or set(allowed) & excluded or set(allowed) != frozen:
        raise ValueError("partição final dos pares divergente")
    pair_index = {item["identity"]: item for item in levels["attack_pairs"]}
    expected: dict[str, str] = {}
    strata: set[tuple[str, str]] = set()
    for identity in allowed:
        pair = pair_index[identity]
        attack_id = pair["attack_id"]
        extractor = pair["extractor"]
        if identity != f"{attack_id}/{extractor}":
            raise ValueError(f"identidade divergente: {identity}")
        strata.add((pair["matched_benign_service"], extractor))
        base = [
            case
            for case in pair["cases"]
            if case["level"] == "L2" and case["run_id"] == "run01"
        ]
        if len(base) != 1:
            raise ValueError(f"caso-base divergente: {identity}")
        template = base[0]["pcap"]["path"] if extractor == "ntlflowlyzer" else base[0]["feature"]["path"]
        for level in LEVELS:
            path = from_portable_without_io(
                independent_attack_path(str(template), level, extractor)
            )
            assert_test_location(path)
            expected[f"attack/{attack_id}/{extractor}/{level}/{RUN}"] = portable(path)

    declared = {
        (item["service"], item["extractor"])
        for item in plan["scope"]["service_extractor_strata"]
    }
    if strata != declared or len(strata) != 19:
        raise ValueError("estratos benignos divergentes")
    benign = {
        (item["service"], item["profile"], item["run_id"]): item
        for item in development["benign_cases"]
    }
    for service, extractor in sorted(strata):
        for profile in PROFILES:
            case = benign[(service, profile, "run01")]
            path = from_portable_without_io(
                independent_benign_path(str(case["features"][extractor]["path"]))
            )
            assert_test_location(path)
            expected[f"benign/{service}/{extractor}/{profile}/{RUN}"] = portable(path)

    attack_count = sum(identity.startswith("attack/") for identity in expected)
    benign_count = len(expected) - attack_count
    if (
        len(expected) != 234
        or len(set(expected.values())) != 234
        or (attack_count, benign_count) != (177, 57)
    ):
        raise ValueError("reconstrução 234/177/57 divergente")
    if any(any(item in value for item in excluded) for value in [*expected, *expected.values()]):
        raise ValueError("par excluído reconstruído")
    return dict(sorted(expected.items()))


def static_inputs() -> tuple[dict[str, Any], dict[str, str]]:
    for path, expected in EXPECTED_INPUTS.items():
        observed = sha256_file(path)
        if observed != expected:
            raise ValueError(f"hash normativo divergente: {portable(path)} ({observed})")
    plan = load(PLAN)
    plan_audit = load(PLAN_AUDIT)
    confirmation = load(CONFIRMATION_MANIFEST)
    audit = load(CONFIRMATION_AUDIT)
    if (
        plan_audit.get("status") != "approved"
        or plan_audit.get("run05_accessed") is not False
        or plan["split_protection"].get("protected_test_run") != RUN
    ):
        raise ValueError("proteção normativa de run05 divergente")
    if (
        confirmation.get("status") != "frozen"
        or confirmation.get("correction_round") != 1
        or confirmation.get("run05_accessed") is not False
        or len(confirmation.get("pairs", [])) != 59
        or audit.get("status") != "approved"
        or audit.get("approved_pairs") != 59
        or audit.get("rejected_pairs") != 0
        or audit.get("confirmation_manifest_sha256") != EXPECTED_INPUTS[CONFIRMATION_MANIFEST]
        or audit.get("run05_accessed") is not False
    ):
        raise ValueError("gate final da confirmação divergente")
    expected = reconstruct_expected(
        plan,
        load(LEVEL_INVENTORY),
        load(DEVELOPMENT_INVENTORY),
        confirmation,
    )
    return plan, expected


def structural_audit(
    inventory: dict[str, Any], expected: dict[str, str]
) -> tuple[list[str], dict[str, dict[str, Any]]]:
    errors: list[str] = []
    if inventory.get("schema_version") != 1:
        errors.append("schema_version divergente")
    if inventory.get("inventory_id") != "qp4_a2_run05_test_source_metadata_catalog_v2":
        errors.append("inventory_id divergente")
    gates = inventory.get("gates", {})
    expected_gates = {
        "plan_sha256": EXPECTED_INPUTS[PLAN],
        "confirmation_manifest_sha256": EXPECTED_INPUTS[CONFIRMATION_MANIFEST],
        "confirmation_audit_sha256": EXPECTED_INPUTS[CONFIRMATION_AUDIT],
        "final_pipelines_frozen": True,
    }
    if gates != expected_gates:
        errors.append("gates divergentes")
    builder_sha = sha256_file(BUILDER)
    if inventory.get("mechanism") != {"path": portable(BUILDER), "sha256": builder_sha}:
        errors.append("proveniência do construtor divergente")
    policy = inventory.get("source_policy", {})
    if policy.get("allowed_fields") != ["identity", "path", "exists", "bytes", "sha256"]:
        errors.append("campos permitidos divergentes")
    if (
        policy.get("source_bytes_read_only_for_sha256") is not True
        or policy.get("feature_values_scanned") is not False
        or policy.get("schemas_scanned") is not False
    ):
        errors.append("política de leitura divergente")
    protection = inventory.get("split_protection", {})
    expected_protection = {
        "test_run": RUN,
        "run05_paths_constructed": True,
        "run05_source_bytes_read_for_sha256": True,
        "run05_feature_values_parsed": False,
        "run05_schemas_parsed": False,
        "run05_accessed": True,
        "run04_source_paths_constructed": False,
        "run04_values_accessed": False,
        "excluded_pair_paths_constructed": False,
    }
    if protection != expected_protection:
        errors.append("proteção dos splits divergente")

    raw_records = inventory.get("sources")
    if not isinstance(raw_records, list):
        return errors + ["sources ausente"], {}
    records: dict[str, dict[str, Any]] = {}
    for index, record in enumerate(raw_records):
        if not isinstance(record, dict) or set(record) != SOURCE_FIELDS:
            errors.append(f"sources[{index}] inválido")
            continue
        identity = record.get("identity")
        if not isinstance(identity, str) or identity in records:
            errors.append(f"identidade inválida ou duplicada: {identity!r}")
            continue
        records[identity] = record
        if record.get("path") != expected.get(identity):
            errors.append(f"{identity}: caminho divergente")
        if not isinstance(record.get("exists"), bool):
            errors.append(f"{identity}: exists inválido")
        if record.get("exists") is True:
            if type(record.get("bytes")) is not int or record["bytes"] < 0:
                errors.append(f"{identity}: bytes inválido")
            if not isinstance(record.get("sha256"), str) or re.fullmatch(r"[0-9a-f]{64}", record["sha256"]) is None:
                errors.append(f"{identity}: SHA-256 inválido")
        elif record.get("bytes") is not None or record.get("sha256") is not None:
            errors.append(f"{identity}: ausente com metadados")
    if set(records) != set(expected) or len(raw_records) != 234:
        errors.append("universo das 234 fontes divergente")
    if any("run04" in record.get("path", "") for record in records.values()):
        errors.append("caminho run04 exposto")

    present = sum(record.get("exists") is True for record in records.values())
    missing = len(records) - present
    empty = sum(record.get("exists") is True and record.get("bytes") == 0 for record in records.values())
    bytes_total = sum(record.get("bytes") or 0 for record in records.values())
    summary = inventory.get("summary", {})
    expected_summary = {
        "sources": 234,
        "attack_sources": 177,
        "benign_sources": 57,
        "present_sources": present,
        "missing_sources": missing,
        "empty_sources": empty,
        "bytes": bytes_total,
    }
    for key, value in expected_summary.items():
        if summary.get(key) != value:
            errors.append(f"summary.{key} divergente")
    expected_status = "complete" if missing == 0 and empty == 0 else "complete_with_unavailable_sources"
    if inventory.get("status") != expected_status:
        errors.append("status do inventário divergente")
    return errors, records


def memory_state() -> tuple[float, float]:
    values: dict[str, int] = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        if ":" in line:
            key, raw = line.split(":", 1)
            match = re.search(r"\d+", raw)
            if match:
                values[key] = int(match.group()) * 1024
    return (
        values["MemAvailable"] / GIB,
        100 * (values["MemTotal"] - values["MemAvailable"]) / values["MemTotal"],
    )


def process_rss_gib() -> float:
    for line in Path(f"/proc/{os.getpid()}/status").read_text(encoding="utf-8").splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) * 1024 / GIB
    return 0.0


def enforce_guardrails() -> None:
    available, used = memory_state()
    failures = []
    if shutil.disk_usage(ROOT).free / GIB < GUARDRAILS["min_free_gib"]:
        failures.append("min_free_gib")
    if os.getloadavg()[0] > GUARDRAILS["max_load1"]:
        failures.append("max_load1")
    if available < GUARDRAILS["min_available_memory_gib"]:
        failures.append("min_available_memory_gib")
    if used > GUARDRAILS["max_used_memory_percent"]:
        failures.append("max_used_memory_percent")
    if process_rss_gib() > GUARDRAILS["max_process_rss_gib"]:
        failures.append("max_process_rss_gib")
    if failures:
        raise GuardrailPause(f"guardrail: {failures}")


def fingerprint(path: Path) -> Optional[dict[str, Any]]:
    if not path.is_file():
        return None
    stat = path.stat()
    return {
        "path": os.fspath(lexical_absolute(path)),
        "bytes": stat.st_size,
        "mtime_ns": stat.st_mtime_ns,
        "device": stat.st_dev,
        "inode": stat.st_ino,
    }


def checkpoint_path(root: Path, identity: str) -> Path:
    return root / "hashes" / f"{hashlib.sha256(identity.encode()).hexdigest()}.json"


def audit_source(
    identity: str,
    expected_path: str,
    declared: dict[str, Any],
    checkpoint: Path,
    inventory_sha: str,
    auditor_sha: str,
    rerun: bool,
) -> tuple[dict[str, str], list[str], bool]:
    path = from_portable_without_io(expected_path)
    current = fingerprint(path)
    binding = {
        "identity": identity,
        "path": expected_path,
        "declared": declared,
        "inventory_sha256": inventory_sha,
        "auditor_sha256": auditor_sha,
        "fingerprint": current,
    }
    if not rerun and checkpoint.is_file():
        saved = load(checkpoint)
        if (
            saved.get("binding") == binding
            and saved.get("errors") == []
            and saved.get("result") == {"identity": identity, "status": "approved"}
        ):
            return saved["result"], [], True
    errors: list[str] = []
    if current is None:
        actual_bytes = None
        actual_sha = None
        errors.append("fonte ausente")
    else:
        enforce_guardrails()
        actual_sha = sha256_file(path, guarded=True)
        after = fingerprint(path)
        enforce_guardrails()
        if after != current:
            raise RuntimeError(f"fonte mudou durante a auditoria: {identity}")
        actual_bytes = current["bytes"]
        if actual_bytes == 0:
            errors.append("fonte vazia")
    if declared.get("exists") != (current is not None):
        errors.append("existência divergente")
    if declared.get("bytes") != actual_bytes:
        errors.append("tamanho divergente")
    if declared.get("sha256") != actual_sha:
        errors.append("SHA-256 divergente")
    result = {"identity": identity, "status": "approved" if not errors else "rejected"}
    atomic_json(
        checkpoint,
        {
            "schema_version": 1,
            "binding": binding,
            "result": result,
            "errors": errors,
            "audited_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        },
    )
    return result, errors, False


def write_summary(path: Path, **updates: Any) -> None:
    value: dict[str, Any] = {
        "schema_version": 1,
        "status": "running",
        "phase": "independent_test_source_metadata_audit",
        "planned_sources": 234,
        "completed_sources": 0,
        "approved_sources": 0,
        "rejected_sources": 0,
        "checkpoints_reused_this_run": 0,
    }
    if path.is_file():
        value.update(load(path))
    value.update(updates)
    value["updated_at_utc"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    atomic_json(path, value)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    summary_path = lexical_absolute(args.run_dir) / "summary.json"
    lock_stream = None
    try:
        _, expected = static_inputs()
        print("[test-audit-plan] reconstructed_sources=234 attack=177 benign=57 run=run05")
        print("[test-audit-policy] independent_hash=true values_or_schemas_scanned=false")
        inventory_path = lexical_absolute(args.inventory)
        if not inventory_path.is_file():
            if args.dry_run:
                print(f"[test-audit-dry-run] awaiting_inventory={inventory_path}")
                print("[test-audit-dry-run] run05_filesystem_consulted=false source_bytes_read=false")
                return 0
            raise FileNotFoundError(inventory_path)
        inventory = load(inventory_path)
        structural_errors, records = structural_audit(inventory, expected)
        if structural_errors:
            raise ValueError("; ".join(structural_errors[:25]))
        print("[test-audit-structure] sources=234 fields=exact paths=exact gates=approved")
        if args.dry_run:
            print("[test-audit-dry-run] run05_source_files_consulted=false source_bytes_read=false")
            return 0

        run_dir = lexical_absolute(args.run_dir)
        run_dir.mkdir(parents=True, exist_ok=True)
        lock_stream = (run_dir / ".lock").open("w", encoding="utf-8")
        try:
            fcntl.flock(lock_stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("outra auditoria está em execução") from exc

        inventory_sha = sha256_file(inventory_path)
        auditor_sha = sha256_file(Path(__file__))
        write_summary(
            summary_path,
            status="running",
            completed_sources=0,
            approved_sources=0,
            rejected_sources=0,
            checkpoints_reused_this_run=0,
            current_identity=None,
            output_sha256=None,
            error=None,
        )
        results: list[dict[str, str]] = []
        all_errors: list[str] = []
        reused = 0
        for index, (identity, path) in enumerate(expected.items(), start=1):
            result, errors, skipped = audit_source(
                identity,
                path,
                records[identity],
                checkpoint_path(run_dir, identity),
                inventory_sha,
                auditor_sha,
                args.rerun_checkpoints,
            )
            results.append(result)
            all_errors.extend(f"{identity}: {error}" for error in errors)
            reused += int(skipped)
            approved = sum(item["status"] == "approved" for item in results)
            write_summary(
                summary_path,
                completed_sources=index,
                approved_sources=approved,
                rejected_sources=index - approved,
                checkpoints_reused_this_run=reused,
                current_identity=identity,
            )
            state = "SKIP-APPROVED" if skipped else result["status"].upper()
            print(f"[{index}/234] {state} {identity}", flush=True)

        approved = sum(item["status"] == "approved" for item in results)
        status = "approved" if approved == 234 and not all_errors else "rejected"
        document = {
            "schema_version": 1,
            "audit_id": "qp4_a2_run05_test_source_metadata_inventory_audit_catalog_v2",
            "status": status,
            "audited_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "gates": {
                "plan_sha256": EXPECTED_INPUTS[PLAN],
                "confirmation_manifest_sha256": EXPECTED_INPUTS[CONFIRMATION_MANIFEST],
                "confirmation_audit_sha256": EXPECTED_INPUTS[CONFIRMATION_AUDIT],
                "final_pipelines_frozen": True,
            },
            "inventory": {"path": portable(inventory_path), "sha256": inventory_sha},
            "builder_sha256": sha256_file(BUILDER),
            "auditor_sha256": auditor_sha,
            "summary": {
                "sources": 234,
                "approved_sources": approved,
                "rejected_sources": 234 - approved,
                "errors": len(all_errors),
                "checkpoints_reused_this_run": reused,
            },
            "checks": results,
            "errors": all_errors,
            "source_policy": {
                "only_metadata_recomputed": ["exists", "bytes", "sha256"],
                "source_bytes_read_only_for_sha256": True,
                "feature_values_scanned": False,
                "schemas_scanned": False,
            },
            "split_protection": {
                "test_run": RUN,
                "run05_paths_constructed": True,
                "run05_source_bytes_read_for_sha256": True,
                "run05_feature_values_parsed": False,
                "run05_schemas_parsed": False,
                "run05_accessed": True,
                "run04_source_paths_constructed": False,
                "run04_values_accessed": False,
                "excluded_pair_paths_constructed": False,
            },
        }
        output = lexical_absolute(args.output)
        atomic_json(output, document)
        output_sha = sha256_file(output)
        write_summary(
            summary_path,
            status="completed" if status == "approved" else "rejected",
            phase="finished",
            completed_sources=234,
            approved_sources=approved,
            rejected_sources=234 - approved,
            errors=len(all_errors),
            output_sha256=output_sha,
            current_identity=None,
            error=None,
        )
        print(f"[test-audit] status={status} approved={approved}/234 errors={len(all_errors)}")
        print(f"[test-audit] output={output} sha256={output_sha}")
        return 0 if status == "approved" else 1
    except GuardrailPause as exc:
        write_summary(summary_path, status="paused_guardrail", error=str(exc))
        print(f"[PAUSED] {exc}", file=sys.stderr)
        return 75
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, RuntimeError) as exc:
        if not args.dry_run:
            write_summary(summary_path, status="failed", error=f"{type(exc).__name__}: {exc}")
        print(f"[ERROR] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    finally:
        if lock_stream is not None:
            lock_stream.close()


if __name__ == "__main__":
    raise SystemExit(main())
