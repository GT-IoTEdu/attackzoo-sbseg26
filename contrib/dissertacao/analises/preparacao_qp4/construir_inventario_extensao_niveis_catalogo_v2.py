#!/usr/bin/env python3
"""Inventaria, com hashes retomáveis, as fontes L2/L3 de desenvolvimento."""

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
RULES = HERE / "regras_parametros_restritivos_catalogo_v2.json"
L1_INVENTORY = HERE / "inventario_fontes_regras_parametros_catalogo_v2.json"
MATERIALIZATION_PLAN = HERE / "plano_materializacao_restritiva_catalogo_v2.json"
L1_AUDIT = HERE / "resultado_auditoria_materializacao_restritiva_catalogo_v2.json"
PROTOCOL = ROOT / "protocolo/configuracao_analitica_v1.json"
OUTPUT = HERE / "inventario_fontes_extensao_niveis_catalogo_v2.json"
CACHE = HERE / "execucoes/inventario_extensao_niveis_catalogo_v2"
LEVELS = ("L2", "L3")
RUNS = ("run01", "run02", "run03")
PLAN_SHA = "7057d0ea000a099d703147f8be89346c01b850e9d218bf932702de6bb9552e50"
EXPECTED = {
    PLAN: PLAN_SHA,
    RULES: "1e5cf3f0a19a8dcab50d93deedcc35eeb3e93029602deed931d0c2b8723188df",
    L1_INVENTORY: "70c85bfc932fff3ff2a50d7b361b7448638bfc04b74f8b12799058c98db4229a",
    MATERIALIZATION_PLAN: "7c50db65cebc36754d28772d4d2d2bbe79e0ac09d709bc034ab7ce7786939db4",
    L1_AUDIT: "0e2316510724834431e488447ac8606bcb6010ea63fc96344b6adc7b83d61211",
    PROTOCOL: "f5cf164c78f2d839e3026d223e5ee2da2717e5b54f89400fc97a1e65293d79e9",
}
PARTIAL = {
    "recon_port_scanner_aggressive/ntlflowlyzer",
    "recon_port_scanner_os/ntlflowlyzer",
    "recon_smb_enum/ntlflowlyzer",
}
GIB = 1024**3


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--cache-dir", type=Path, default=CACHE)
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


def memory() -> tuple[float, float]:
    values = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        if ":" in line:
            key, value = line.split(":", 1); match = re.search(r"\d+", value)
            if match: values[key] = int(match.group()) * 1024
    available = values["MemAvailable"] / GIB
    used = 100 * (values["MemTotal"] - values["MemAvailable"]) / values["MemTotal"]
    return available, used


def guard(plan: dict[str, Any]) -> None:
    limits = plan["guardrails"]; available, used = memory()
    rss = 0
    for line in Path(f"/proc/{os.getpid()}/status").read_text().splitlines():
        if line.startswith("VmRSS:"): rss = int(line.split()[1]) * 1024 / GIB
    failures = []
    if shutil.disk_usage(ROOT).free / GIB < limits["min_free_gib"]: failures.append("min_free_gib")
    if os.getloadavg()[0] > limits["max_load1"]: failures.append("max_load1")
    if available < limits["min_available_memory_gib"]: failures.append("min_available_memory_gib")
    if used > limits["max_used_memory_percent"]: failures.append("max_used_memory_percent")
    if rss > limits["max_process_rss_gib"]: failures.append("max_process_rss_gib")
    if failures: raise RuntimeError(f"guardrail: {failures}")


def schema(path: Path) -> tuple[int, str]:
    with path.open("rb") as handle: header = handle.readline()
    columns = len(header.rstrip(b"\r\n").split(b",")) if header else 0
    return columns, hashlib.sha256(header.replace(b"\r\n", b"\n")).hexdigest()


def fingerprint(path: Path) -> dict[str, Any]:
    stat = path.stat(); return {"path": str(path.resolve()), "bytes": stat.st_size, "mtime_ns": stat.st_mtime_ns}


class HashCache:
    def __init__(self, root: Path, plan: dict[str, Any]) -> None:
        self.root = root; self.plan = plan; self.done = 0; self.reused = 0
        root.mkdir(parents=True, exist_ok=True)

    def get(self, path: Path) -> str:
        key = hashlib.sha256(str(path.resolve()).encode()).hexdigest()
        checkpoint = self.root / f"{key}.json"; current = fingerprint(path)
        if checkpoint.is_file():
            saved = load(checkpoint)
            if saved.get("fingerprint") == current and saved.get("sha256"):
                self.reused += 1; self.done += 1
                print(f"[{self.done}] SKIP-HASH {portable(path)}", flush=True)
                return str(saved["sha256"])
        guard(self.plan); digest = sha(path); guard(self.plan)
        atomic_json(checkpoint, {"schema_version": 1, "fingerprint": current, "sha256": digest})
        self.done += 1; print(f"[{self.done}] HASH {portable(path)}", flush=True)
        return digest


def resolve_cases(pairs: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[Path, str]]:
    cases = []; kinds: dict[Path, str] = {}
    for pair in pairs:
        for level in LEVELS:
            for run in RUNS:
                meta = CAMPAIGN / pair["attack_id"] / pair["attack_id"] / level / run / "meta.json"
                if not meta.is_file(): raise FileNotFoundError(meta)
                document = load(meta)
                if document.get("level") != level or document.get("run_id") != run or document.get("attack_id") != pair["attack_id"]:
                    raise ValueError(f"identidade do meta divergente: {meta}")
                pcap = (ATTACKZOO / document["pcap"]).resolve()
                feature = (CAMPAIGN / pair["attack_id"] / "features" / Path(document["features"][pair["extractor"]]["output"]).name).resolve()
                if not pcap.is_file() or not feature.is_file(): raise FileNotFoundError(f"fonte ausente: {pcap} / {feature}")
                if pair["extractor"] == "ntlflowlyzer" and feature.stat().st_size != 0: raise ValueError(f"NTL original inesperadamente não vazio: {feature}")
                if pair["extractor"] != "ntlflowlyzer" and feature.stat().st_size == 0: raise ValueError(f"fonte de pacotes vazia: {feature}")
                for path, kind in ((meta, "meta"), (pcap, "pcap"), (feature, "feature")): kinds[path] = kind
                cases.append({"pair": pair, "level": level, "run_id": run, "meta_path": meta,
                              "meta": document, "pcap_path": pcap, "feature_path": feature})
    return cases, kinds


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try:
        for path, expected in EXPECTED.items():
            if sha(path) != expected: raise ValueError(f"hash normativo divergente: {portable(path)}")
        plan, l1 = load(PLAN), load(L1_INVENTORY)
        if load(L1_AUDIT).get("status") != "approved": raise ValueError("auditoria L1 não aprovada")
        pairs = l1["attack_pairs"]
        if len(pairs) != 63: raise ValueError("partição não contém 63 pares")
        cases, physical = resolve_cases(pairs)
        if len(cases) != 378 or len(physical) != 666: raise ValueError(f"cardinalidade divergente: casos={len(cases)} fontes={len(physical)}")
        counts = Counter(physical.values()); bytes_by_kind = Counter()
        for path, kind in physical.items(): bytes_by_kind[kind] += path.stat().st_size
        print(f"[inventory] cases={len(cases)} physical={len(physical)} kinds={dict(sorted(counts.items()))}")
        print(f"[inventory] bytes={dict(sorted(bytes_by_kind.items()))}")
        print("[protection] somente L2/L3 run01-run03; validação e teste inalcançáveis")
        if args.dry_run: return 0
        cache_root = args.cache_dir.resolve(); lock = cache_root / ".lock"; cache_root.mkdir(parents=True, exist_ok=True)
        lock_handle = lock.open("w", encoding="utf-8")
        try: fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: raise RuntimeError("outro inventário está em execução")
        hashes = HashCache(cache_root / "hashes", plan)
        records = {}
        for path in sorted(physical, key=lambda item: str(item)):
            record = {"path": portable(path), "kind": physical[path], "bytes": path.stat().st_size,
                      "sha256": hashes.get(path)}
            if physical[path] == "feature" and path.stat().st_size:
                record["column_count"], record["schema_sha256"] = schema(path)
            records[path] = record
        attack_pairs = []
        for pair in pairs:
            selected = [case for case in cases if case["pair"]["identity"] == pair["identity"]]
            rows = []
            for case in selected:
                feature = dict(records[case["feature_path"]])
                feature["status"] = "reextraction_required" if pair["extractor"] == "ntlflowlyzer" else "ready"
                feature["required_interpretation"] = ("tcp_subset_only" if pair["identity"] in PARTIAL
                                                       else "full_declared_transport_support")
                meta = case["meta"]
                rows.append({"level": case["level"], "run_id": case["run_id"],
                    "timing": {"path": records[case["meta_path"]]["path"], "sha256": records[case["meta_path"]]["sha256"],
                               "started_at_utc": meta["started_at_utc"], "warmup_s": meta["warmup_s"],
                               "attack_s": meta["attack_s"], "cooldown_s": meta["cooldown_s"]},
                    "target": {"attack_start_hook": meta["attack_start_hook"], "probe_endpoints": meta["probe_endpoints"], "bpf": meta["bpf"]},
                    "pcap": records[case["pcap_path"]], "feature": feature})
            attack_pairs.append({key: pair[key] for key in ("identity", "attack_id", "family_id", "extractor",
                "sample_unit", "eligibility_decision", "rule_group", "matched_benign_service")} | {"cases": rows})
        result = {"schema_version": 1, "inventory_id": "qp4_restrictive_level_extension_sources_catalog_v2",
            "status": "complete_with_ntl_reextraction_required", "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "scope": plan["scope"], "plan": {"path": portable(PLAN), "sha256": PLAN_SHA},
            "mechanism": {"path": portable(Path(__file__)), "sha256": sha(Path(__file__))},
            "attack_pairs": attack_pairs,
            "summary": {"attack_pairs": len(attack_pairs), "attack_tasks": len(cases), "physical_sources": len(physical),
                        "source_counts": dict(sorted(counts.items())), "source_bytes": dict(sorted(bytes_by_kind.items())),
                        "packet_features_ready": 288, "ntl_reextractions_required": 90,
                        "hashes_reused_this_run": hashes.reused},
            "test_protection": plan["test_protection"]}
        atomic_json(args.output.resolve(), result)
        print(f"[complete] output={args.output.resolve()} sha256={sha(args.output.resolve())}")
        return 0
    except RuntimeError as exc:
        print(f"[PAUSED] {exc}", file=sys.stderr); return 75 if "guardrail" in str(exc) else 2
    except Exception as exc:
        print(f"[ERROR] {type(exc).__name__}: {exc}", file=sys.stderr); return 2


if __name__ == "__main__":
    raise SystemExit(main())
