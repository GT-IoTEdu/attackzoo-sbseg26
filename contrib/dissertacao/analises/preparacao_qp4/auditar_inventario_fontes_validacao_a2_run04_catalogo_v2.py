#!/usr/bin/env python3
"""Audita independentemente o inventário metadado das fontes run04 permitidas."""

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
WORKSPACE = ROOT.parent
ATTACKZOO = WORKSPACE / "attackzoo-sbseg26"
PLAN = HERE / "plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
PLAN_AUDIT = HERE / "resultado_auditoria_plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
LEVEL_INVENTORY = HERE / "inventario_fontes_extensao_niveis_catalogo_v2.json"
DEVELOPMENT_INVENTORY = HERE / "inventario_fontes_regras_parametros_catalogo_v2.json"
BUILDER = HERE / "inventariar_fontes_validacao_a2_run04_catalogo_v2.py"
INVENTORY = HERE / "inventario_fontes_validacao_a2_run04_catalogo_v2.json"
DEFAULT_OUTPUT = HERE / "resultado_auditoria_inventario_fontes_validacao_a2_run04_catalogo_v2.json"
DEFAULT_RUN_DIR = HERE / "execucoes/auditoria_inventario_fontes_validacao_a2_run04_catalogo_v2"
EXPECTED_INPUTS = {
    PLAN: "6138b6b2b10fc7717de5fc90f59d804b588181e7bff942a90ad771043ecda0b9",
    PLAN_AUDIT: "6682b4c00c0bcd630a2956e048e71a1332d55fa471fef561e24265c845d6bfe7",
    LEVEL_INVENTORY: "b0b460a0f29eef8c2d1a4ca936b2b8e404a1b1d3d7dcb618060933078a274149",
    DEVELOPMENT_INVENTORY: "70c85bfc932fff3ff2a50d7b361b7448638bfc04b74f8b12799058c98db4229a",
}
LEVELS = ("L1", "L2", "L3")
PROFILES = ("low", "medium", "high")
RUN = "run04"
SOURCE_FIELDS = {"identity", "path", "exists", "bytes", "sha256"}
GUARDRAILS = {
    "min_free_gib": 256,
    "max_load1": 30,
    "min_available_memory_gib": 8,
    "max_used_memory_percent": 85,
    "max_process_rss_gib": 4,
}
GIB = 1024**3


class GuardrailPause(RuntimeError):
    """Sinaliza pausa operacional retomável."""


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--inventory", type=Path, default=INVENTORY)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--run-dir", type=Path, default=DEFAULT_RUN_DIR)
    parser.add_argument("--rerun-checkpoints", action="store_true")
    return parser.parse_args(argv)


def load(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"objeto JSON esperado: {path}")
    return value


def sha256_file(path: Path, guarded: bool = False) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        blocks = 0
        while block := handle.read(8 * 1024 * 1024):
            digest.update(block)
            blocks += 1
            if guarded and blocks % 32 == 0:
                enforce_guardrails()
    return digest.hexdigest()


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def lexical_absolute(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def portable(path: Path) -> str:
    return Path(os.path.relpath(lexical_absolute(path), ROOT)).as_posix()


def from_portable(value: str) -> Path:
    return lexical_absolute(ROOT / value)


def assert_allowed_location(path: Path) -> None:
    attackzoo = os.fspath(lexical_absolute(ATTACKZOO))
    candidate = os.fspath(lexical_absolute(path))
    if os.path.commonpath((attackzoo, candidate)) != attackzoo:
        raise ValueError(f"caminho fora do AttackZoo: {candidate}")
    if "run05" in Path(candidate).parts:
        raise ValueError(f"caminho run05 proibido: {candidate}")


def attack_path(template: str, level: str, extractor: str) -> str:
    extension = ".pcap" if extractor == "ntlflowlyzer" else ".csv"
    value = template
    if extension == ".pcap":
        marker = "/L2/run01/"
        if value.count(marker) != 1:
            raise ValueError(f"template PCAP inesperado: {template}")
        value = value.replace(marker, f"/{level}/{RUN}/")
    pattern = rf"-L2-run01(?={re.escape(extension)}$)"
    value, substitutions = re.subn(pattern, f"-{level}-{RUN}", value)
    if substitutions != 1:
        raise ValueError(f"sufixo adversarial inesperado: {template}")
    return value


def benign_path(template: str) -> str:
    value, substitutions = re.subn(r"/run01\.csv$", f"/{RUN}.csv", template)
    if substitutions != 1:
        raise ValueError(f"sufixo benigno inesperado: {template}")
    return value


def reconstruct_expected(
    plan: dict[str, Any], level_inventory: dict[str, Any], development_inventory: dict[str, Any]
) -> dict[str, str]:
    allowed = list(plan["validation_materialization_contract"]["allowed_pairs"])
    excluded = set(plan["scope"]["excluded_pairs"])
    if len(allowed) != 59 or len(set(allowed)) != 59 or set(allowed) & excluded:
        raise ValueError("partição dos pares permitidos divergente")
    pairs = {item["identity"]: item for item in level_inventory["attack_pairs"]}
    expected: dict[str, str] = {}
    strata: set[tuple[str, str]] = set()
    for pair_identity in allowed:
        pair = pairs[pair_identity]
        attack_id = pair["attack_id"]
        extractor = pair["extractor"]
        if pair_identity != f"{attack_id}/{extractor}":
            raise ValueError(f"identidade adversarial incoerente: {pair_identity}")
        strata.add((pair["matched_benign_service"], extractor))
        candidates = [case for case in pair["cases"] if (case["level"], case["run_id"]) == ("L2", "run01")]
        if len(candidates) != 1:
            raise ValueError(f"caso-base não único: {pair_identity}")
        case = candidates[0]
        template = case["pcap"]["path"] if extractor == "ntlflowlyzer" else case["feature"]["path"]
        for level in LEVELS:
            path = from_portable(attack_path(str(template), level, extractor))
            assert_allowed_location(path)
            expected[f"attack/{attack_id}/{extractor}/{level}/{RUN}"] = portable(path)

    declared = {(item["service"], item["extractor"]) for item in plan["scope"]["service_extractor_strata"]}
    if strata != declared or len(strata) != 19:
        raise ValueError("estratos benignos reconstruídos divergem do plano")
    cases = {
        (item["service"], item["profile"], item["run_id"]): item
        for item in development_inventory["benign_cases"]
    }
    for service, extractor in sorted(strata):
        for profile in PROFILES:
            case = cases[(service, profile, "run01")]
            template = str(case["features"][extractor]["path"])
            path = from_portable(benign_path(template))
            assert_allowed_location(path)
            expected[f"benign/{service}/{extractor}/{profile}/{RUN}"] = portable(path)

    attack_count = sum(identity.startswith("attack/") for identity in expected)
    benign_count = sum(identity.startswith("benign/") for identity in expected)
    if len(expected) != 234 or len(set(expected.values())) != 234 or (attack_count, benign_count) != (177, 57):
        raise ValueError(
            f"reconstrução divergente: total={len(expected)} caminhos={len(set(expected.values()))} "
            f"attack={attack_count} benign={benign_count}"
        )
    return dict(sorted(expected.items()))


def static_inputs() -> tuple[dict[str, Any], dict[str, str]]:
    for path, expected_sha in EXPECTED_INPUTS.items():
        observed = sha256_file(path)
        if observed != expected_sha:
            raise ValueError(f"hash normativo divergente: {portable(path)} ({observed})")
    plan = load(PLAN)
    plan_audit = load(PLAN_AUDIT)
    if plan_audit.get("status") != "approved" or plan_audit.get("run04_accessed") is not False:
        raise ValueError("auditoria do plano não preserva run04")
    if plan_audit.get("run05_accessed") is not False:
        raise ValueError("auditoria do plano não preserva run05")
    expected = reconstruct_expected(plan, load(LEVEL_INVENTORY), load(DEVELOPMENT_INVENTORY))
    return plan, expected


def structural_audit(
    inventory: dict[str, Any], expected: dict[str, str], inventory_path: Path
) -> tuple[list[str], dict[str, dict[str, Any]]]:
    errors: list[str] = []
    if inventory.get("schema_version") != 1:
        errors.append("schema_version divergente")
    if inventory.get("inventory_id") != "qp4_a2_run04_validation_source_metadata_catalog_v2":
        errors.append("inventory_id divergente")
    if inventory.get("plan") != {"path": portable(PLAN), "sha256": EXPECTED_INPUTS[PLAN]}:
        errors.append("proveniência do plano divergente")
    builder_sha = sha256_file(BUILDER)
    if inventory.get("mechanism") != {"path": portable(BUILDER), "sha256": builder_sha}:
        errors.append("proveniência do construtor divergente")
    policy = inventory.get("source_policy", {})
    if policy.get("allowed_fields") != ["identity", "path", "exists", "bytes", "sha256"]:
        errors.append("política de campos divergente")
    if policy.get("source_bytes_read_only_for_sha256") is not True:
        errors.append("leitura binária para SHA-256 não declarada")
    if policy.get("feature_values_scanned") is not False or policy.get("schemas_scanned") is not False:
        errors.append("inventário declara leitura proibida de valores ou esquemas")
    protection = inventory.get("split_protection", {})
    required_false = (
        "run04_feature_values_parsed",
        "run04_schemas_parsed",
        "excluded_pair_paths_constructed",
        "run05_paths_constructed",
        "run05_accessed",
    )
    if (
        protection.get("validation_run") != RUN
        or protection.get("run04_source_bytes_read_for_sha256") is not True
        or any(protection.get(key) is not False for key in required_false)
    ):
        errors.append("proteção dos splits divergente")

    records = inventory.get("sources")
    if not isinstance(records, list):
        return errors + ["lista sources ausente"], {}
    by_identity: dict[str, dict[str, Any]] = {}
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            errors.append(f"sources[{index}] não é objeto")
            continue
        if set(record) != SOURCE_FIELDS:
            errors.append(f"sources[{index}] contém campos não autorizados: {sorted(record)}")
        identity = record.get("identity")
        if not isinstance(identity, str) or identity in by_identity:
            errors.append(f"identidade inválida ou duplicada: {identity!r}")
            continue
        by_identity[identity] = record
        if record.get("path") != expected.get(identity):
            errors.append(f"{identity}: caminho divergente")
        if record.get("exists") not in (True, False):
            errors.append(f"{identity}: exists não booleano")
        if record.get("exists") is True:
            if not isinstance(record.get("bytes"), int) or record["bytes"] < 0:
                errors.append(f"{identity}: bytes inválido")
            if not isinstance(record.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", record["sha256"]):
                errors.append(f"{identity}: SHA-256 inválido")
        elif record.get("bytes") is not None or record.get("sha256") is not None:
            errors.append(f"{identity}: fonte ausente contém tamanho ou hash")
    if set(by_identity) != set(expected):
        missing = sorted(set(expected) - set(by_identity))
        extra = sorted(set(by_identity) - set(expected))
        errors.append(f"partição das fontes divergente: ausentes={missing[:5]} extras={extra[:5]}")
    if len(records) != 234:
        errors.append(f"quantidade de registros={len(records)}, esperado=234")
    if any("run05" in record.get("path", "") or "/run05" in identity for identity, record in by_identity.items()):
        errors.append("referência a run05 encontrada")
    for excluded in (
        "iot_zenoh_pico_keepalive_flood",
        "iot_zenoh_pico_memory_exhaustion",
    ):
        if any(excluded in identity or excluded in record.get("path", "") for identity, record in by_identity.items()):
            errors.append(f"par excluído exposto: {excluded}")

    present = sum(record.get("exists") is True for record in by_identity.values())
    missing_count = len(by_identity) - present
    empty = sum(record.get("exists") is True and record.get("bytes") == 0 for record in by_identity.values())
    bytes_total = sum(record.get("bytes") or 0 for record in by_identity.values())
    summary = inventory.get("summary", {})
    expected_summary = {
        "sources": 234,
        "attack_sources": 177,
        "benign_sources": 57,
        "present_sources": present,
        "missing_sources": missing_count,
        "empty_sources": empty,
        "bytes": bytes_total,
    }
    for key, value in expected_summary.items():
        if summary.get(key) != value:
            errors.append(f"summary.{key}={summary.get(key)!r}, esperado={value!r}")
    expected_status = "complete" if missing_count == 0 and empty == 0 else "complete_with_unavailable_sources"
    if inventory.get("status") != expected_status:
        errors.append(f"status={inventory.get('status')!r}, esperado={expected_status!r}")
    if lexical_absolute(inventory_path) != lexical_absolute(INVENTORY):
        # Uma entrada alternativa é permitida para testes, mas fica explicitamente registrada.
        pass
    return errors, by_identity


def memory_state() -> tuple[float, float]:
    values: dict[str, int] = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            match = re.search(r"\d+", value)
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
    return root / "hashes" / f"{hashlib.sha256(identity.encode('utf-8')).hexdigest()}.json"


def audit_source(
    identity: str,
    expected_path: str,
    declared: dict[str, Any],
    checkpoint: Path,
    inventory_sha: str,
    auditor_sha: str,
    rerun: bool,
) -> tuple[dict[str, Any], list[str], bool]:
    path = from_portable(expected_path)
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
        if saved.get("binding") == binding and saved.get("errors") == []:
            return saved["result"], [], True

    errors: list[str] = []
    if current is None:
        errors.append("fonte ausente")
        actual_sha = None
        actual_bytes = None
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
        errors.append("existência declarada divergente")
    if declared.get("bytes") != actual_bytes:
        errors.append("tamanho declarado divergente")
    if declared.get("sha256") != actual_sha:
        errors.append("SHA-256 declarado divergente")
    result = {"identity": identity, "status": "approved" if not errors else "rejected"}
    atomic_json(checkpoint, {
        "schema_version": 1,
        "binding": binding,
        "result": result,
        "errors": errors,
        "audited_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
    })
    return result, errors, False


def write_summary(path: Path, **updates: Any) -> None:
    value: dict[str, Any] = {
        "schema_version": 1,
        "status": "running",
        "phase": "independent_metadata_audit",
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
    lock_handle = None
    try:
        plan, expected = static_inputs()
        print("[audit-plan] reconstructed_sources=234 attack=177 benign=57 run=run04")
        print("[audit-policy] independent_hash=true values_or_schemas_scanned=false run05_accessed=false")
        inventory_path = lexical_absolute(args.inventory)
        if not inventory_path.is_file():
            if args.dry_run:
                print(f"[audit-dry-run] aguardando inventário: {inventory_path}")
                print("[audit-dry-run] nenhum caminho run04 foi consultado, aberto ou hasheado")
                return 0
            raise FileNotFoundError(inventory_path)
        inventory = load(inventory_path)
        structural_errors, records = structural_audit(inventory, expected, inventory_path)
        if structural_errors:
            raise ValueError("; ".join(structural_errors[:25]))
        print("[audit-structure] sources=234 fields=exact paths=exact provenance=approved")
        if args.dry_run:
            print("[audit-dry-run] nenhum caminho run04 foi consultado, aberto ou hasheado")
            return 0

        run_dir = lexical_absolute(args.run_dir)
        run_dir.mkdir(parents=True, exist_ok=True)
        lock_handle = (run_dir / ".lock").open("w", encoding="utf-8")
        try:
            fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("outra auditoria está em execução") from exc

        inventory_sha = sha256_file(inventory_path)
        auditor_sha = sha256_file(Path(__file__))
        write_summary(
            summary_path,
            status="running",
            phase="independent_metadata_audit",
            completed_sources=0,
            approved_sources=0,
            rejected_sources=0,
            checkpoints_reused_this_run=0,
            current_identity=None,
            output_sha256=None,
            error=None,
        )
        results: list[dict[str, Any]] = []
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
            rejected = len(results) - approved
            write_summary(
                summary_path,
                status="running",
                phase="independent_metadata_audit",
                completed_sources=index,
                approved_sources=approved,
                rejected_sources=rejected,
                checkpoints_reused_this_run=reused,
                current_identity=identity,
            )
            state = "SKIP-APPROVED" if skipped else result["status"].upper()
            print(f"[{index}/234] {state} {identity}", flush=True)

        approved = sum(item["status"] == "approved" for item in results)
        status = "approved" if not all_errors and approved == 234 else "rejected"
        result_document = {
            "schema_version": 1,
            "audit_id": "qp4_a2_run04_validation_source_metadata_inventory_audit_catalog_v2",
            "status": status,
            "audited_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "plan_sha256": EXPECTED_INPUTS[PLAN],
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
                "validation_run": RUN,
                "run04_source_bytes_read_for_sha256": True,
                "run04_feature_values_parsed": False,
                "run04_schemas_parsed": False,
                "excluded_pair_paths_constructed": False,
                "run05_paths_constructed": False,
                "run05_accessed": False,
            },
        }
        output = lexical_absolute(args.output)
        atomic_json(output, result_document)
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
        print(f"[audit] status={status} approved={approved}/234 errors={len(all_errors)}")
        print(f"[audit] output={output} sha256={output_sha}")
        return 0 if status == "approved" else 1
    except GuardrailPause as exc:
        write_summary(summary_path, status="paused_guardrail", phase="independent_metadata_audit", error=str(exc))
        print(f"[PAUSED] {exc}", file=sys.stderr)
        return 75
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, RuntimeError) as exc:
        if not args.dry_run:
            write_summary(summary_path, status="failed", error=f"{type(exc).__name__}: {exc}")
        print(f"[ERROR] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    finally:
        if lock_handle is not None:
            lock_handle.close()


if __name__ == "__main__":
    raise SystemExit(main())
