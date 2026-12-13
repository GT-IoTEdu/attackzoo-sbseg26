#!/usr/bin/env python3
"""Inventaria somente metadados das 234 fontes permitidas do teste run05."""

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
CONFIRMATION_MANIFEST = HERE / "manifesto_confirmacao_validacao_a2_run04_catalogo_v2.json"
CONFIRMATION_AUDIT = HERE / "resultado_auditoria_confirmacao_validacao_a2_run04_catalogo_v2.json"
DEFAULT_OUTPUT = HERE / "inventario_fontes_teste_a2_run05_catalogo_v2.json"
DEFAULT_RUN_DIR = HERE / "execucoes/inventario_fontes_teste_a2_run05_catalogo_v2"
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
    """Pausa operacional retomável sem converter pressão do host em falha."""


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--run-dir", type=Path, default=DEFAULT_RUN_DIR)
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
    """Normaliza lexicalmente sem resolver ou consultar o alvo."""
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
        raise ValueError(f"caminho fora do split de teste: {candidate}")
    if candidate.endswith(".pcap"):
        allowed = f"/{RUN}/" in candidate and candidate.endswith(f"-{RUN}.pcap")
    elif candidate.endswith(".csv"):
        allowed = re.search(rf"[-/]{RUN}\.csv$", candidate) is not None
    else:
        allowed = False
    if not allowed:
        raise ValueError(f"marcador run05 inválido: {candidate}")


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


def expected_sources(
    plan: dict[str, Any],
    level_inventory: dict[str, Any],
    development_inventory: dict[str, Any],
    confirmation_manifest: dict[str, Any],
) -> list[dict[str, str]]:
    allowed = list(plan["validation_materialization_contract"]["allowed_pairs"])
    excluded = set(plan["scope"]["excluded_pairs"])
    frozen_pairs = {item["pair_identity"] for item in confirmation_manifest["pairs"]}
    if (
        len(allowed) != 59
        or len(set(allowed)) != 59
        or set(allowed) & excluded
        or set(allowed) != frozen_pairs
    ):
        raise ValueError("partição congelada dos 59 pares divergente")

    level_pairs = {item["identity"]: item for item in level_inventory["attack_pairs"]}
    sources: list[dict[str, str]] = []
    strata: set[tuple[str, str]] = set()
    for pair_identity in allowed:
        pair = level_pairs[pair_identity]
        attack_id, extractor = pair_identity.split("/", 1)
        if pair.get("attack_id") != attack_id or pair.get("extractor") != extractor:
            raise ValueError(f"identidade adversarial divergente: {pair_identity}")
        strata.add((pair["matched_benign_service"], extractor))
        cases = [
            item
            for item in pair["cases"]
            if (item["level"], item["run_id"]) == ("L2", "run01")
        ]
        if len(cases) != 1:
            raise ValueError(f"template L2/run01 não único: {pair_identity}")
        case = cases[0]
        template = case["pcap"]["path"] if extractor == "ntlflowlyzer" else case["feature"]["path"]
        for level in LEVELS:
            path = from_portable_without_io(attack_path(str(template), level, extractor))
            assert_test_location(path)
            sources.append(
                {
                    "identity": f"attack/{attack_id}/{extractor}/{level}/{RUN}",
                    "path": portable(path),
                }
            )

    declared = {
        (item["service"], item["extractor"])
        for item in plan["scope"]["service_extractor_strata"]
    }
    if strata != declared or len(strata) != 19:
        raise ValueError("os 19 estratos serviço-extrator divergem")
    benign = {
        (item["service"], item["profile"], item["run_id"]): item
        for item in development_inventory["benign_cases"]
    }
    for service, extractor in sorted(strata):
        for profile in PROFILES:
            case = benign.get((service, profile, "run01"))
            if case is None or extractor not in case["features"]:
                raise ValueError(f"template benigno ausente: {service}/{extractor}/{profile}")
            path = from_portable_without_io(
                benign_path(str(case["features"][extractor]["path"]))
            )
            assert_test_location(path)
            sources.append(
                {
                    "identity": f"benign/{service}/{extractor}/{profile}/{RUN}",
                    "path": portable(path),
                }
            )

    identities = [item["identity"] for item in sources]
    paths = [item["path"] for item in sources]
    attack_count = sum(item.startswith("attack/") for item in identities)
    benign_count = len(identities) - attack_count
    if (
        len(sources) != 234
        or len(set(identities)) != 234
        or len(set(paths)) != 234
        or (attack_count, benign_count) != (177, 57)
    ):
        raise ValueError("cardinalidade esperada 234/177/57 divergente")
    if any(any(excluded_id in item for excluded_id in excluded) for item in identities + paths):
        raise ValueError("par excluído alcançável")
    return sorted(sources, key=lambda item: item["identity"])


def validate_gates() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    for path, expected in EXPECTED_INPUTS.items():
        observed = sha256_file(path)
        if observed != expected:
            raise ValueError(f"hash normativo divergente: {portable(path)} ({observed})")
    plan = load(PLAN)
    plan_audit = load(PLAN_AUDIT)
    manifest = load(CONFIRMATION_MANIFEST)
    audit = load(CONFIRMATION_AUDIT)
    if (
        plan.get("status") != "frozen_before_run04_access"
        or plan_audit.get("status") != "approved"
        or plan_audit.get("run05_accessed") is not False
        or plan["split_protection"].get("protected_test_run") != RUN
    ):
        raise ValueError("plano ou proteção do teste divergente")
    if (
        manifest.get("status") != "frozen"
        or manifest.get("correction_round") != 1
        or manifest.get("run04_model_fit") is not False
        or manifest.get("run05_accessed") is not False
        or len(manifest.get("pairs", [])) != 59
    ):
        raise ValueError("pipelines finais não estão congelados")
    if (
        audit.get("status") != "approved"
        or audit.get("approved_pairs") != 59
        or audit.get("rejected_pairs") != 0
        or audit.get("confirmation_manifest_sha256") != EXPECTED_INPUTS[CONFIRMATION_MANIFEST]
        or audit.get("correction_round") != 1
        or audit.get("run05_accessed") is not False
    ):
        raise ValueError("auditoria final da confirmação não aprovada")
    fields = plan["validation_materialization_contract"].get("source_inventory_allowed_fields")
    if fields != ["identity", "path", "exists", "bytes", "sha256"]:
        raise ValueError("política metadada divergente")
    if plan["validation_materialization_contract"].get("source_inventory_may_scan_feature_values") is not False:
        raise ValueError("leitura de valores não está proibida")
    return plan, load(LEVEL_INVENTORY), load(DEVELOPMENT_INVENTORY), manifest


def memory_state() -> tuple[float, float]:
    values: dict[str, int] = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        if ":" in line:
            key, raw = line.split(":", 1)
            match = re.search(r"\d+", raw)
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


def inventory_source(
    specification: dict[str, str], checkpoint: Path, builder_sha: str
) -> tuple[dict[str, Any], bool]:
    path = from_portable_without_io(specification["path"])
    current = fingerprint(path)
    if current is None:
        return {**specification, "exists": False, "bytes": None, "sha256": None}, False
    binding = {
        "specification": specification,
        "builder_sha256": builder_sha,
        "confirmation_manifest_sha256": EXPECTED_INPUTS[CONFIRMATION_MANIFEST],
        "confirmation_audit_sha256": EXPECTED_INPUTS[CONFIRMATION_AUDIT],
        "fingerprint": current,
    }
    if checkpoint.is_file():
        saved = load(checkpoint)
        record = saved.get("source")
        if (
            saved.get("binding") == binding
            and isinstance(record, dict)
            and set(record) == SOURCE_FIELDS
            and record.get("identity") == specification["identity"]
            and record.get("path") == specification["path"]
            and record.get("exists") is True
            and record.get("bytes") == current["bytes"]
            and isinstance(record.get("sha256"), str)
            and re.fullmatch(r"[0-9a-f]{64}", record["sha256"]) is not None
        ):
            return record, True
    enforce_guardrails()
    digest = sha256_file(path, guarded=True)
    after = fingerprint(path)
    enforce_guardrails()
    if after != current:
        raise RuntimeError(f"fonte mudou durante o hash: {specification['identity']}")
    record = {
        **specification,
        "exists": True,
        "bytes": current["bytes"],
        "sha256": digest,
    }
    atomic_json(checkpoint, {"schema_version": 1, "binding": binding, "source": record})
    return record, False


def write_summary(path: Path, **updates: Any) -> None:
    value: dict[str, Any] = {
        "schema_version": 1,
        "status": "running",
        "phase": "test_source_metadata_hashing",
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


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    summary_path = lexical_absolute(args.run_dir) / "summary.json"
    lock_stream = None
    try:
        plan, levels, development, manifest = validate_gates()
        specifications = expected_sources(plan, levels, development, manifest)
        print("[test-inventory-plan] sources=234 attack=177 benign=57 run=run05")
        print("[test-inventory-policy] fields=identity,path,exists,bytes,sha256 values_or_schemas_scanned=false")
        print("[test-protection] final_pipelines_frozen=true excluded_pair_paths_constructed=false")
        if args.dry_run:
            print("[test-inventory-dry-run] run05_paths=constructed filesystem_consulted=false source_bytes_read=false")
            return 0

        run_dir = lexical_absolute(args.run_dir)
        run_dir.mkdir(parents=True, exist_ok=True)
        lock_stream = (run_dir / ".lock").open("w", encoding="utf-8")
        try:
            fcntl.flock(lock_stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("outro inventário está em execução") from exc

        builder_sha = sha256_file(Path(__file__))
        write_summary(
            summary_path,
            status="running",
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
            )
            records.append(record)
            reused += int(skipped)
            present = sum(item["exists"] for item in records)
            write_summary(
                summary_path,
                completed_sources=index,
                present_sources=present,
                missing_sources=index - present,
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
        kinds = Counter("attack" if item["identity"].startswith("attack/") else "benign" for item in records)
        result = {
            "schema_version": 1,
            "inventory_id": "qp4_a2_run05_test_source_metadata_catalog_v2",
            "status": "complete" if missing == 0 and empty == 0 else "complete_with_unavailable_sources",
            "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "gates": {
                "plan_sha256": EXPECTED_INPUTS[PLAN],
                "confirmation_manifest_sha256": EXPECTED_INPUTS[CONFIRMATION_MANIFEST],
                "confirmation_audit_sha256": EXPECTED_INPUTS[CONFIRMATION_AUDIT],
                "final_pipelines_frozen": True,
            },
            "mechanism": {"path": portable(Path(__file__)), "sha256": builder_sha},
            "source_policy": {
                "allowed_fields": ["identity", "path", "exists", "bytes", "sha256"],
                "source_bytes_read_only_for_sha256": True,
                "feature_values_scanned": False,
                "schemas_scanned": False,
                "attack_ntlflowlyzer_source": "pcap_for_future_frozen_reextraction",
                "other_sources": "extractor_csv",
            },
            "summary": {
                "sources": len(records),
                "attack_sources": kinds["attack"],
                "benign_sources": kinds["benign"],
                "present_sources": present,
                "missing_sources": missing,
                "empty_sources": empty,
                "bytes": bytes_total,
                "hashes_reused_this_run": reused,
            },
            "sources": records,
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
            f"[test-inventory] state=completed sources=234/234 present={present} "
            f"missing={missing} empty={empty} bytes={bytes_total}"
        )
        print(f"[test-inventory] output={output} sha256={output_sha}")
        return 0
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
