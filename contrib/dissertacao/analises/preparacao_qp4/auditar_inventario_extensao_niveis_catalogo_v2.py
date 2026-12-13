#!/usr/bin/env python3
"""Audita independentemente o inventário L2/L3 de desenvolvimento."""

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
CAMPAIGN = ATTACKZOO / "experiments/all_5runs_4levels"
PLAN = HERE / "plano_extensao_niveis_desenvolvimento_catalogo_v2.json"
L1_INVENTORY = HERE / "inventario_fontes_regras_parametros_catalogo_v2.json"
INVENTORY = HERE / "inventario_fontes_extensao_niveis_catalogo_v2.json"
BUILDER = HERE / "construir_inventario_extensao_niveis_catalogo_v2.py"
DEFAULT_OUTPUT = HERE / "resultado_auditoria_inventario_extensao_niveis_catalogo_v2.json"
DEFAULT_CHECKPOINTS = HERE / "execucoes/auditoria_inventario_extensao_niveis_catalogo_v2"
EXPECTED = {
    PLAN: "7057d0ea000a099d703147f8be89346c01b850e9d218bf932702de6bb9552e50",
    L1_INVENTORY: "70c85bfc932fff3ff2a50d7b361b7448638bfc04b74f8b12799058c98db4229a",
    INVENTORY: "b0b460a0f29eef8c2d1a4ca936b2b8e404a1b1d3d7dcb618060933078a274149",
    BUILDER: "94454b9c8336ad977f77d004682c822efd7d54f124f66afda1bd3ff118d2b6a8",
}
LEVELS = ("L2", "L3")
RUNS = ("run01", "run02", "run03")
PARTIAL = {
    "recon_port_scanner_aggressive/ntlflowlyzer",
    "recon_port_scanner_os/ntlflowlyzer",
    "recon_smb_enum/ntlflowlyzer",
}
GIB = 1024**3


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--checkpoint-dir", type=Path, default=DEFAULT_CHECKPOINTS)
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


def portable(path: Path) -> str:
    return Path(os.path.relpath(path.resolve(), ROOT)).as_posix()


def resolve(value: str) -> Path:
    return (ROOT / value).resolve()


def schema(path: Path) -> tuple[int, str]:
    with path.open("rb") as handle: header = handle.readline()
    return (len(header.rstrip(b"\r\n").split(b",")) if header else 0,
            hashlib.sha256(header.replace(b"\r\n", b"\n")).hexdigest())


def memory() -> tuple[float, float]:
    values = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        if ":" in line:
            key, value = line.split(":", 1); match = re.search(r"\d+", value)
            if match: values[key] = int(match.group()) * 1024
    return values["MemAvailable"] / GIB, 100 * (values["MemTotal"] - values["MemAvailable"]) / values["MemTotal"]


def guard(plan: dict[str, Any]) -> None:
    limits = plan["guardrails"]; available, used = memory(); failures = []
    if shutil.disk_usage(ROOT).free / GIB < limits["min_free_gib"]: failures.append("min_free_gib")
    if os.getloadavg()[0] > limits["max_load1"]: failures.append("max_load1")
    if available < limits["min_available_memory_gib"]: failures.append("min_available_memory_gib")
    if used > limits["max_used_memory_percent"]: failures.append("max_used_memory_percent")
    if failures: raise RuntimeError(f"guardrail: {failures}")


def physical_sources(inventory: dict[str, Any]) -> tuple[dict[Path, dict[str, Any]], list[str]]:
    physical: dict[Path, dict[str, Any]] = {}; errors = []
    for pair in inventory.get("attack_pairs", []):
        for case in pair.get("cases", []):
            for record in (case.get("timing", {}), case.get("pcap", {}), case.get("feature", {})):
                path = resolve(str(record.get("path", "")))
                compact = {"path": str(record.get("path")), "sha256": record.get("sha256"),
                           "bytes": record.get("bytes"), "column_count": record.get("column_count"),
                           "schema_sha256": record.get("schema_sha256")}
                if path in physical and physical[path] != compact: errors.append(f"metadados conflitantes: {path}")
                physical[path] = compact
    return physical, errors


def structural_checks(plan: dict[str, Any], l1: dict[str, Any], inventory: dict[str, Any]) -> tuple[list[str], dict[str, Any]]:
    errors = []
    pairs = inventory.get("attack_pairs", []); expected_pairs = {item["identity"] for item in l1["attack_pairs"]}
    if len(pairs) != 63 or {item.get("identity") for item in pairs} != expected_pairs: errors.append("partição dos 63 pares divergente")
    identities = []; status = Counter(); interpretations = Counter(); packet_ready = ntl_required = 0
    for pair in pairs:
        expected = next(item for item in l1["attack_pairs"] if item["identity"] == pair.get("identity"))
        for key in ("attack_id", "family_id", "extractor", "sample_unit", "eligibility_decision", "rule_group", "matched_benign_service"):
            if pair.get(key) != expected.get(key): errors.append(f"{pair.get('identity')}: campo {key} divergente")
        cases = pair.get("cases", [])
        if {(case.get("level"), case.get("run_id")) for case in cases} != {(level, run) for level in LEVELS for run in RUNS}: errors.append(f"{pair.get('identity')}: grade nível/run divergente")
        for case in cases:
            identity = (pair["identity"], case["level"], case["run_id"]); identities.append(identity)
            if any(token in json.dumps(case) for token in ("run04", "run05")): errors.append(f"{identity}: caminho protegido")
            meta_path = CAMPAIGN / pair["attack_id"] / pair["attack_id"] / case["level"] / case["run_id"] / "meta.json"
            if resolve(case["timing"]["path"]) != meta_path.resolve(): errors.append(f"{identity}: caminho meta divergente")
            if meta_path.is_file():
                meta = load(meta_path)
                pcap = (ATTACKZOO / meta["pcap"]).resolve()
                feature = (CAMPAIGN / pair["attack_id"] / "features" / Path(meta["features"][pair["extractor"]]["output"]).name).resolve()
                if resolve(case["pcap"]["path"]) != pcap: errors.append(f"{identity}: caminho PCAP divergente")
                if resolve(case["feature"]["path"]) != feature: errors.append(f"{identity}: caminho de atributo divergente")
                for key in ("started_at_utc", "warmup_s", "attack_s", "cooldown_s"):
                    if case["timing"].get(key) != meta.get(key): errors.append(f"{identity}: timing {key} divergente")
            observed_status = case["feature"].get("status"); status[observed_status] += 1
            interpretation = case["feature"].get("required_interpretation"); interpretations[interpretation] += 1
            expected_interpretation = "tcp_subset_only" if pair["identity"] in PARTIAL else "full_declared_transport_support"
            if interpretation != expected_interpretation: errors.append(f"{identity}: interpretação divergente")
            if pair["extractor"] == "ntlflowlyzer":
                ntl_required += 1
                if observed_status != "reextraction_required" or case["feature"].get("bytes") != 0: errors.append(f"{identity}: estado NTL divergente")
            else:
                packet_ready += 1
                if observed_status != "ready" or not case["feature"].get("bytes"): errors.append(f"{identity}: fonte de pacotes inválida")
    if len(identities) != 378 or len(set(identities)) != 378: errors.append("378 identidades únicas não preservadas")
    summary = {"pairs": len(pairs), "cases": len(identities), "packet_ready": packet_ready,
               "ntl_required": ntl_required, "status_counts": dict(sorted(status.items())),
               "interpretation_counts": dict(sorted(interpretations.items()))}
    if summary != {"pairs": 63, "cases": 378, "packet_ready": 288, "ntl_required": 90,
                   "status_counts": {"ready": 288, "reextraction_required": 90},
                   "interpretation_counts": {"full_declared_transport_support": 360, "tcp_subset_only": 18}}:
        errors.append(f"resumo lógico divergente: {summary}")
    return errors, summary


def checkpoint_path(root: Path, path: Path) -> Path:
    return root / "hashes" / f"{hashlib.sha256(str(path.resolve()).encode()).hexdigest()}.json"


def audit_source(path: Path, expected: dict[str, Any], checkpoint: Path, auditor_sha: str,
                 inventory_sha: str, plan: dict[str, Any], rerun: bool) -> tuple[dict[str, Any], list[str], bool]:
    errors = []; stat = path.stat() if path.is_file() else None
    fingerprint = {"path": str(path), "bytes": stat.st_size, "mtime_ns": stat.st_mtime_ns} if stat else None
    if not rerun and checkpoint.is_file():
        saved = load(checkpoint)
        if (saved.get("fingerprint") == fingerprint and saved.get("expected") == expected
                and saved.get("auditor_sha256") == auditor_sha and saved.get("inventory_sha256") == inventory_sha
                and saved.get("errors") == []):
            return saved["record"], [], True
    if stat is None:
        errors.append("arquivo ausente"); actual_sha = None
    else:
        guard(plan); actual_sha = sha(path); guard(plan)
        if actual_sha != expected.get("sha256"): errors.append("SHA-256 divergente")
        if expected.get("bytes") is not None and stat.st_size != expected["bytes"]: errors.append("tamanho divergente")
        if expected.get("schema_sha256") is not None:
            columns, schema_sha = schema(path)
            if columns != expected.get("column_count") or schema_sha != expected.get("schema_sha256"): errors.append("esquema divergente")
    record = {"path": portable(path), "status": "approved" if not errors else "rejected",
              "bytes": stat.st_size if stat else 0, "sha256": actual_sha}
    atomic_json(checkpoint, {"schema_version": 1, "fingerprint": fingerprint, "expected": expected,
        "auditor_sha256": auditor_sha, "inventory_sha256": inventory_sha, "record": record,
        "errors": errors, "audited_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")})
    return record, errors, False


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try:
        for path, expected in EXPECTED.items():
            if sha(path) != expected: raise ValueError(f"hash normativo divergente: {portable(path)}")
        plan, l1, inventory = load(PLAN), load(L1_INVENTORY), load(INVENTORY)
        if inventory.get("mechanism", {}).get("sha256") != EXPECTED[BUILDER]: raise ValueError("proveniência do construtor divergente")
        errors, logical = structural_checks(plan, l1, inventory)
        physical, conflicts = physical_sources(inventory); errors.extend(conflicts)
        if len(physical) != 666: errors.append(f"fontes físicas={len(physical)}, esperado=666")
        declared_bytes = sum(path.stat().st_size for path in physical if path.is_file())
        if errors: raise ValueError("; ".join(errors[:20]))
        print(f"[audit-inventory] estrutura aprovada: pares=63 casos=378 fontes={len(physical)} bytes={declared_bytes}")
        print("[protection] somente L2/L3 run01-run03; validação e teste inalcançáveis")
        if args.dry_run:
            print(f"[audit-dry-run] leitura SHA-256 prevista={declared_bytes/GIB:.2f} GiB checkpoints={args.checkpoint_dir.resolve()}")
            return 0
        checkpoint_root = args.checkpoint_dir.resolve(); checkpoint_root.mkdir(parents=True, exist_ok=True)
        lock_handle = (checkpoint_root / ".lock").open("w", encoding="utf-8")
        try: fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: raise RuntimeError("outra auditoria está em execução")
        auditor_sha = sha(Path(__file__)); records = []; all_errors = []; reused = 0
        for index, path in enumerate(sorted(physical, key=lambda item: str(item)), start=1):
            record, found, skipped = audit_source(path, physical[path], checkpoint_path(checkpoint_root, path),
                auditor_sha, EXPECTED[INVENTORY], plan, args.rerun_checkpoints)
            records.append(record); all_errors.extend(f"{portable(path)}: {error}" for error in found); reused += int(skipped)
            print(f"[{index}/666] {'SKIP-APPROVED' if skipped else record['status'].upper()} {portable(path)}", flush=True)
        result = {"schema_version": 1, "audit_id": "qp4_restrictive_level_extension_source_inventory_audit_v2",
            "audited_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "status": "approved" if not all_errors else "rejected", "inventory_sha256": EXPECTED[INVENTORY],
            "plan_sha256": EXPECTED[PLAN], "auditor_sha256": auditor_sha, "logical_summary": logical,
            "physical_sources": len(records), "approved_sources": sum(item["status"] == "approved" for item in records),
            "bytes": sum(item["bytes"] for item in records), "checkpoints_reused_this_run": reused,
            "test_protection": plan["test_protection"], "sources": records, "errors": all_errors}
        atomic_json(args.output.resolve(), result)
        print(f"[audit] status={result['status']} approved={result['approved_sources']}/666 errors={len(all_errors)} output={args.output.resolve()}")
        return 0 if not all_errors else 1
    except RuntimeError as exc:
        print(f"[PAUSED] {exc}", file=sys.stderr); return 75 if "guardrail" in str(exc) else 2
    except Exception as exc:
        print(f"[ERROR] {type(exc).__name__}: {exc}", file=sys.stderr); return 2


if __name__ == "__main__":
    raise SystemExit(main())
