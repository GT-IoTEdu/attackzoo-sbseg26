#!/usr/bin/env python3
"""Inventaria somente metadados das 234 fontes permitidas de validação run04."""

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
from collections import Counter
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
DEFAULT_OUTPUT = HERE / "inventario_fontes_validacao_a2_run04_catalogo_v2.json"
DEFAULT_RUN_DIR = HERE / "execucoes/inventario_fontes_validacao_a2_run04_catalogo_v2"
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
    """Sinaliza pausa retomável sem transformar a condição em falha analítica."""


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--run-dir", type=Path, default=DEFAULT_RUN_DIR)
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
    """Normaliza lexicalmente sem resolver o alvo ou seus links simbólicos."""
    return Path(os.path.abspath(os.fspath(path)))


def portable(path: Path) -> str:
    return Path(os.path.relpath(lexical_absolute(path), ROOT)).as_posix()


def resolve_portable_without_io(value: str) -> Path:
    return lexical_absolute(ROOT / value)


def verify_under_attackzoo(path: Path) -> None:
    attackzoo = os.fspath(lexical_absolute(ATTACKZOO))
    candidate = os.fspath(lexical_absolute(path))
    if os.path.commonpath((attackzoo, candidate)) != attackzoo:
        raise ValueError(f"fonte fora do AttackZoo: {candidate}")
    if "run05" in Path(candidate).parts:
        raise ValueError(f"caminho protegido construído: {candidate}")


def replace_attack_case(value: str, level: str, extension: str) -> str:
    if extension == ".pcap":
        value = value.replace("/L2/run01/", f"/{level}/{RUN}/")
    pattern = rf"-L2-run01(?={re.escape(extension)}$)"
    replaced, count = re.subn(pattern, f"-{level}-{RUN}", value)
    if count != 1 or RUN not in replaced or "run05" in replaced:
        raise ValueError(f"template adversarial inesperado: {value}")
    if extension == ".pcap" and f"/{level}/{RUN}/" not in replaced:
        raise ValueError(f"diretório adversarial inesperado: {value}")
    return replaced


def replace_benign_case(value: str) -> str:
    replaced, count = re.subn(r"/run01\.csv$", f"/{RUN}.csv", value)
    if count != 1 or RUN not in replaced or "run05" in replaced:
        raise ValueError(f"template benigno inesperado: {value}")
    return replaced


def expected_sources(
    plan: dict[str, Any], level_inventory: dict[str, Any], development_inventory: dict[str, Any]
) -> list[dict[str, Any]]:
    contract = plan["validation_materialization_contract"]
    allowed_pairs = list(contract["allowed_pairs"])
    if len(allowed_pairs) != 59 or len(set(allowed_pairs)) != 59:
        raise ValueError("o plano não contém 59 pares permitidos únicos")
    excluded = set(plan["scope"]["excluded_pairs"])
    if set(allowed_pairs) & excluded:
        raise ValueError("par excluído aparece na lista permitida")

    level_pairs = {item["identity"]: item for item in level_inventory["attack_pairs"]}
    if not set(allowed_pairs) <= set(level_pairs):
        raise ValueError("inventário de desenvolvimento não cobre os pares permitidos")

    sources: list[dict[str, Any]] = []
    service_extractors: set[tuple[str, str]] = set()
    for identity in allowed_pairs:
        pair = level_pairs[identity]
        attack_id, extractor = identity.split("/", 1)
        if pair.get("attack_id") != attack_id or pair.get("extractor") != extractor:
            raise ValueError(f"identidade divergente no inventário: {identity}")
        service_extractors.add((pair["matched_benign_service"], extractor))
        template_case = next(
            (case for case in pair["cases"] if case["level"] == "L2" and case["run_id"] == "run01"),
            None,
        )
        if template_case is None:
            raise ValueError(f"template L2/run01 ausente: {identity}")
        if extractor == "ntlflowlyzer":
            template = str(template_case["pcap"]["path"])
            extension = ".pcap"
        else:
            template = str(template_case["feature"]["path"])
            extension = ".csv"
        for level in LEVELS:
            path = resolve_portable_without_io(replace_attack_case(template, level, extension))
            verify_under_attackzoo(path)
            sources.append({
                "identity": f"attack/{attack_id}/{extractor}/{level}/{RUN}",
                "path": portable(path),
            })

    declared_strata = {
        (item["service"], item["extractor"])
        for item in plan["scope"]["service_extractor_strata"]
    }
    if service_extractors != declared_strata or len(declared_strata) != 19:
        raise ValueError("os 19 estratos serviço-extrator não coincidem com os pares permitidos")
    benign_index = {
        (item["service"], item["profile"], item["run_id"]): item
        for item in development_inventory["benign_cases"]
    }
    for service, extractor in sorted(declared_strata):
        for profile in PROFILES:
            template_case = benign_index.get((service, profile, "run01"))
            if template_case is None or extractor not in template_case["features"]:
                raise ValueError(f"template benigno ausente: {service}/{extractor}/{profile}")
            template = str(template_case["features"][extractor]["path"])
            path = resolve_portable_without_io(replace_benign_case(template))
            verify_under_attackzoo(path)
            sources.append({
                "identity": f"benign/{service}/{extractor}/{profile}/{RUN}",
                "path": portable(path),
            })

    identities = [item["identity"] for item in sources]
    paths = [item["path"] for item in sources]
    if len(sources) != 234 or len(set(identities)) != 234 or len(set(paths)) != 234:
        raise ValueError(
            f"cardinalidade das fontes divergente: fontes={len(sources)} "
            f"identidades={len(set(identities))} caminhos={len(set(paths))}"
        )
    if sum(item["identity"].startswith("attack/") for item in sources) != 177:
        raise ValueError("não foram construídas 177 fontes adversariais")
    if sum(item["identity"].startswith("benign/") for item in sources) != 57:
        raise ValueError("não foram construídas 57 fontes benignas")
    return sorted(sources, key=lambda item: item["identity"])


def memory_state() -> tuple[float, float]:
    values: dict[str, int] = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        match = re.search(r"\d+", value)
        if match:
            values[key] = int(match.group()) * 1024
    available = values["MemAvailable"] / GIB
    used = 100 * (values["MemTotal"] - values["MemAvailable"]) / values["MemTotal"]
    return available, used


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


def fingerprint(path: Path) -> dict[str, Any]:
    stat = path.stat()
    return {
        "path": os.fspath(lexical_absolute(path)),
        "bytes": stat.st_size,
        "mtime_ns": stat.st_mtime_ns,
        "device": stat.st_dev,
        "inode": stat.st_ino,
    }


def checkpoint_path(root: Path, identity: str) -> Path:
    key = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    return root / "hashes" / f"{key}.json"


def inventory_source(
    specification: dict[str, Any], checkpoint: Path, builder_sha: str, plan_sha: str
) -> tuple[dict[str, Any], bool]:
    path = resolve_portable_without_io(specification["path"])
    if not path.is_file():
        return {
            "identity": specification["identity"],
            "path": specification["path"],
            "exists": False,
            "bytes": None,
            "sha256": None,
        }, False
    current = fingerprint(path)
    if checkpoint.is_file():
        saved = load(checkpoint)
        record = saved.get("source")
        if (
            saved.get("fingerprint") == current
            and saved.get("builder_sha256") == builder_sha
            and saved.get("plan_sha256") == plan_sha
            and isinstance(record, dict)
            and set(record) == SOURCE_FIELDS
            and record.get("identity") == specification["identity"]
            and record.get("path") == specification["path"]
            and record.get("exists") is True
            and record.get("bytes") == current["bytes"]
            and isinstance(record.get("sha256"), str)
        ):
            return record, True

    enforce_guardrails()
    digest = sha256_file(path, guarded=True)
    after = fingerprint(path)
    enforce_guardrails()
    if after != current:
        raise RuntimeError(f"fonte mudou durante o hash: {specification['identity']}")
    record = {
        "identity": specification["identity"],
        "path": specification["path"],
        "exists": True,
        "bytes": current["bytes"],
        "sha256": digest,
    }
    atomic_json(checkpoint, {
        "schema_version": 1,
        "builder_sha256": builder_sha,
        "plan_sha256": plan_sha,
        "fingerprint": current,
        "source": record,
    })
    return record, False


def write_summary(path: Path, **updates: Any) -> None:
    value: dict[str, Any] = {
        "schema_version": 1,
        "status": "running",
        "phase": "metadata_hashing",
        "planned_sources": 234,
        "completed_sources": 0,
        "present_sources": 0,
        "missing_sources": 0,
        "checkpoints_reused_this_run": 0,
    }
    if path.is_file():
        value.update(load(path))
    value.update(updates)
    value["updated_at_utc"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    atomic_json(path, value)


def validate_static_inputs() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    for path, expected in EXPECTED_INPUTS.items():
        observed = sha256_file(path)
        if observed != expected:
            raise ValueError(f"hash normativo divergente: {portable(path)} ({observed})")
    plan = load(PLAN)
    audit = load(PLAN_AUDIT)
    if plan.get("status") != "frozen_before_run04_access":
        raise ValueError("plano não está congelado antes do acesso a run04")
    if audit.get("status") != "approved":
        raise ValueError("auditoria do plano não aprovada")
    audit_text = json.dumps(audit, sort_keys=True)
    if '"run04_accessed": false' not in audit_text or '"run05_accessed": false' not in audit_text:
        raise ValueError("proteção dos splits não comprovada pela auditoria do plano")
    contract = plan["validation_materialization_contract"]
    if contract.get("source_inventory_allowed_fields") != ["identity", "path", "exists", "bytes", "sha256"]:
        raise ValueError("campos permitidos do inventário divergentes")
    if contract.get("source_inventory_may_scan_feature_values") is not False:
        raise ValueError("o plano não proíbe explicitamente a leitura de valores")
    if plan["split_protection"].get("protected_test_run") != "run05":
        raise ValueError("split de teste protegido divergente")
    return plan, load(LEVEL_INVENTORY), load(DEVELOPMENT_INVENTORY)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    summary_path = lexical_absolute(args.run_dir) / "summary.json"
    lock_handle = None
    try:
        plan, level_inventory, development_inventory = validate_static_inputs()
        specifications = expected_sources(plan, level_inventory, development_inventory)
        print("[inventory-plan] sources=234 attack=177 benign=57 run=run04")
        print("[inventory-policy] fields=identity,path,exists,bytes,sha256 values_or_schemas_scanned=false")
        print("[protection] allowed=run04 run05_accessed=false excluded_pair_paths_constructed=false")
        if args.dry_run:
            print("[dry-run] nenhum caminho run04 foi resolvido, consultado, aberto ou hasheado")
            return 0

        run_dir = lexical_absolute(args.run_dir)
        run_dir.mkdir(parents=True, exist_ok=True)
        lock_handle = (run_dir / ".lock").open("w", encoding="utf-8")
        try:
            fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("outro inventário está em execução") from exc

        builder_sha = sha256_file(Path(__file__))
        write_summary(
            summary_path,
            status="running",
            phase="metadata_hashing",
            completed_sources=0,
            present_sources=0,
            missing_sources=0,
            checkpoints_reused_this_run=0,
            current_identity=None,
            output_sha256=None,
            error=None,
        )
        records: list[dict[str, Any]] = []
        reused = 0
        for index, specification in enumerate(specifications, start=1):
            record, skipped = inventory_source(
                specification,
                checkpoint_path(run_dir, specification["identity"]),
                builder_sha,
                EXPECTED_INPUTS[PLAN],
            )
            records.append(record)
            reused += int(skipped)
            present = sum(item["exists"] for item in records)
            missing = len(records) - present
            write_summary(
                summary_path,
                status="running",
                phase="metadata_hashing",
                completed_sources=index,
                present_sources=present,
                missing_sources=missing,
                checkpoints_reused_this_run=reused,
                current_identity=record["identity"],
            )
            state = "SKIP-HASH" if skipped else ("HASH" if record["exists"] else "MISSING")
            print(f"[{index}/234] {state} {record['identity']} -> {record['path']}", flush=True)

        if any(set(record) != SOURCE_FIELDS for record in records):
            raise ValueError("registro contém campo não autorizado")
        present = sum(record["exists"] for record in records)
        missing = len(records) - present
        empty = sum(record["exists"] and record["bytes"] == 0 for record in records)
        bytes_total = sum(record["bytes"] or 0 for record in records)
        counts = Counter("attack" if item["identity"].startswith("attack/") else "benign" for item in records)
        result = {
            "schema_version": 1,
            "inventory_id": "qp4_a2_run04_validation_source_metadata_catalog_v2",
            "status": "complete" if missing == 0 and empty == 0 else "complete_with_unavailable_sources",
            "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "plan": {"path": portable(PLAN), "sha256": EXPECTED_INPUTS[PLAN]},
            "mechanism": {"path": portable(Path(__file__)), "sha256": builder_sha},
            "source_policy": {
                "allowed_fields": ["identity", "path", "exists", "bytes", "sha256"],
                "source_bytes_read_only_for_sha256": True,
                "feature_values_scanned": False,
                "schemas_scanned": False,
                "attack_ntlflowlyzer_source": "pcap_for_frozen_reextraction",
                "other_sources": "extractor_csv",
            },
            "summary": {
                "sources": len(records),
                "attack_sources": counts["attack"],
                "benign_sources": counts["benign"],
                "present_sources": present,
                "missing_sources": missing,
                "empty_sources": empty,
                "bytes": bytes_total,
                "hashes_reused_this_run": reused,
            },
            "sources": records,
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
        atomic_json(output, result)
        output_sha = sha256_file(output)
        write_summary(
            summary_path,
            status="completed",
            phase="finished",
            completed_sources=234,
            present_sources=present,
            missing_sources=missing,
            empty_sources=empty,
            bytes=bytes_total,
            output_sha256=output_sha,
            current_identity=None,
            error=None,
        )
        print(
            f"[inventory] state=completed sources=234/234 present={present} "
            f"missing={missing} empty={empty} bytes={bytes_total}"
        )
        print(f"[inventory] output={output} sha256={output_sha}")
        return 0
    except GuardrailPause as exc:
        write_summary(summary_path, status="paused_guardrail", phase="metadata_hashing", error=str(exc))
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
