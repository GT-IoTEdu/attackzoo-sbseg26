#!/usr/bin/env python3
"""Auditoria independente das regras e parâmetros restritivos do catálogo v2."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any, Optional, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WORKSPACE = ROOT.parent
CAMPAIGN = WORKSPACE / "attackzoo-sbseg26/experiments/all_5runs_4levels"
PLAN = HERE / "plano_regras_parametros_restritivos_catalogo_v2.json"
INVENTORY = HERE / "inventario_fontes_regras_parametros_catalogo_v2.json"
INVENTORY_AUDIT = HERE / "resultado_auditoria_inventario_fontes_regras_parametros_catalogo_v2.json"
LEGACY = HERE / "limiares_agregados_restritivos_v1.json"
MECHANISM = HERE / "caracterizar_regras_parametros_catalogo_v2.py"
RESULT = HERE / "regras_parametros_restritivos_catalogo_v2.json"
PARTIAL = ROOT / "analises/ntlflowlyzer/execucoes/ntlflowlyzer_partial_catalog_v2_development"
OUTPUT = HERE / "resultado_auditoria_regras_parametros_catalogo_v2.json"
RUNS = ("run01", "run02", "run03")
EXPECTED = {
    PLAN: "f95fd491f80a96b957effb8d0c651205bbd959d3ad64eb07ac9f06b4fb4bc7e4",
    INVENTORY: "70c85bfc932fff3ff2a50d7b361b7448638bfc04b74f8b12799058c98db4229a",
    INVENTORY_AUDIT: "2a3fb59a859fa6290645b90153c4170e96eb9d5296336e3904cef17b73d46de1",
    LEGACY: "776eaf956293ad9dbcb931ab71735efc2becf84c6c5649a3cda6a9e405ed60f9",
}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    return parser.parse_args(argv)


def read(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle: value = json.load(handle)
    if not isinstance(value, dict): raise ValueError(f"objeto JSON esperado: {path}")
    return value


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(8 * 1024 * 1024): digest.update(block)
    return digest.hexdigest()


def portable(path: Path) -> str:
    return Path(os.path.relpath(path.resolve(), ROOT)).as_posix()


def atomic(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True); handle.write("\n"); handle.flush(); os.fsync(handle.fileno())
    temporary.replace(path)


class Audit:
    def __init__(self) -> None: self.checks: list[dict[str, Any]] = []
    def check(self, name: str, condition: bool, detail: Any = None) -> None:
        self.checks.append({"check": name, "passed": bool(condition), "detail": detail})


def resolved_attack_path(raw: str) -> Path:
    return (ROOT / raw).resolve() if raw.startswith(("analises/", "../")) else (CAMPAIGN / raw).resolve()


def authorized_sources(inventory: dict[str, Any]) -> dict[str, dict[str, Any]]:
    allowed: dict[str, dict[str, Any]] = {}
    for pair in inventory["attack_pairs"]:
        if pair["eligibility_decision"] == "structurally_unavailable_current_schema": continue
        for case in pair["cases"]:
            feature = case["feature"]
            if feature["status"] == "ready":
                raw_paths = feature.get("paths") or [feature.get("path")]
                raw_hashes = feature.get("sha256")
                hashes = raw_hashes if isinstance(raw_hashes, list) else [raw_hashes]
                for raw, digest in zip(raw_paths, hashes):
                    path = resolved_attack_path(raw); allowed[portable(path)] = {"sha256": digest, "path": path}
            else:
                wrapper = read(PARTIAL / "cases" / case["run_id"] / f"{pair['attack_id']}.json")
                for item in wrapper["outputs"]:
                    path = (ROOT / item["path"]).resolve(); allowed[portable(path)] = {"sha256": item["sha256"], "path": path}
    for case in inventory["benign_cases"]:
        for feature in case["features"].values():
            path = (ROOT / feature["path"]).resolve(); allowed[portable(path)] = {"sha256": feature["sha256"], "path": path}
    return allowed


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv); audit = Audit()
    try:
        for path, expected in EXPECTED.items(): audit.check(f"frozen_hash:{path.name}", sha(path) == expected, sha(path))
        plan, inventory, legacy, result = read(PLAN), read(INVENTORY), read(LEGACY), read(RESULT)
        partial_audit = read(PARTIAL / "audit.json")
        audit.check("mechanism_hash", result["method"]["mechanism_sha256"] == sha(MECHANISM), sha(MECHANISM))
        audit.check("partial_audit", partial_audit.get("status") == "approved" and partial_audit.get("checks_passed") == 10)
        audit.check("partial_audit_hash", result["method"]["partial_audit_sha256"] == sha(PARTIAL / "audit.json"))
        expected_pairs = {p["identity"] for p in inventory["attack_pairs"] if p["eligibility_decision"] != "structurally_unavailable_current_schema"}
        rules = result["rules"]; by_id = {item["identity"]: item for item in rules}
        audit.check("exact_63_pair_partition", len(rules) == len(by_id) == 63 and set(by_id) == expected_pairs)
        audit.check("result_status", result.get("status") == "complete" and result.get("status_counts") == {"frozen": 63})
        sources = Counter(item.get("source") for item in rules)
        audit.check("decision_partition", sources == {"imported_frozen_pilot": 9, "formalized_catalog_v2": 9, "characterized_catalog_v2": 45}, dict(sources))
        groups = Counter(item.get("rule_group") for item in rules)
        expected_groups = {name: block["pairs"] for name, block in plan["aggregation"]["groups"].items()}
        expected_groups["direct_tcp_flag_signature"] = 12
        audit.check("group_cardinalities", groups == expected_groups, {"observed": dict(groups), "expected": expected_groups})

        for extractor, meaning in plan["direct_rules"]["rules"]["dos_syn_flood"].items():
            item = by_id[f"dos_syn_flood/{extractor}"]
            audit.check(f"inherited_direct:{extractor}", item.get("rule") == meaning and item.get("source") == "imported_frozen_pilot")
        for old in legacy["rules"]:
            item = by_id[f"{old['attack_id']}/{old['extractor']}"]
            audit.check(f"inherited_aggregation:{item['identity']}", all(item.get(key) == value for key, value in old.items()))

        for item in rules:
            identity = item["identity"]
            if item.get("source") == "formalized_catalog_v2":
                gate = item.get("development_gate", {})
                passed = gate.get("benign_matches") == 0 and set(gate.get("attack_matches_by_run", {})) == set(RUNS) and all(
                    value > 0 for value in gate.get("attack_matches_by_run", {}).values())
                audit.check(f"direct_gate:{identity}", gate.get("passed") is True and passed and item.get("status") == "frozen")
                audit.check(f"direct_meaning:{identity}", item.get("rule") == plan["direct_rules"]["rules"][item["attack_id"]][item["extractor"]])
            elif item.get("source") == "characterized_catalog_v2":
                candidates = item.get("candidates", []); names = item.get("components", [])
                arithmetic = len(candidates) == 5 and [c["window_seconds"] for c in candidates] == [1, 2, 5, 10, 20]
                for candidate in candidates:
                    arithmetic &= all(candidate["thresholds"][name] == candidate["benign_component_maxima"][name] + 1 for name in names)
                    arithmetic &= candidate["benign_positive_windows"] == 0
                    expected_viable = set(candidate["attack_runs_detected"]) == set(RUNS)
                    arithmetic &= candidate["viable"] == expected_viable
                viable = [c for c in candidates if c["viable"]]
                selected = viable[0] if viable else None
                arithmetic &= selected is not None and item.get("window", {}).get("value") == selected["window_seconds"] and item.get("thresholds") == selected["thresholds"]
                audit.check(f"aggregation_selection:{identity}", arithmetic)
                inputs = item.get("inputs", [])
                audit.check(f"development_cases:{identity}", len(inputs) == 12 and {x["run_id"] for x in inputs} == set(RUNS) and
                            sum(x["condition"] == "attack" for x in inputs) == 3 and sum(x["condition"] == "benign" for x in inputs) == 9)

        allowed = authorized_sources(inventory); observed_paths: set[str] = set(); physical_hashes: dict[str, str] = {}
        source_ok = True; forbidden = False
        for item in rules:
            if item.get("source") == "imported_frozen_pilot":
                continue
            for case in item.get("inputs", []):
                forbidden |= case["run_id"] not in RUNS
                for source in case["sources"]:
                    path_text = source["path"]; observed_paths.add(path_text)
                    record = allowed.get(path_text)
                    if record is None: source_ok = False; continue
                    if path_text not in physical_hashes: physical_hashes[path_text] = sha(record["path"])
                    source_ok &= source["sha256"] == record["sha256"] == physical_hashes[path_text]
                    source_ok &= source["bytes"] == record["path"].stat().st_size
        audit.check("all_observed_sources_authorized_and_physical", source_ok, {"unique_sources": len(observed_paths)})
        audit.check("split_protection", not forbidden and result["test_protection"] == {"development_runs": list(RUNS),
                    "protected_test_run_accessed": False, "validation_run_accessed": False})
        partial_rules = [item for item in rules if item.get("interpretation") == "tcp_subset_only"]
        audit.check("partial_tcp_interpretation", {x["identity"] for x in partial_rules} == {
                    "recon_port_scanner_aggressive/ntlflowlyzer", "recon_port_scanner_os/ntlflowlyzer", "recon_smb_enum/ntlflowlyzer"})
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        audit.check("audit_execution", False, str(exc))
    failed = [item for item in audit.checks if not item["passed"]]
    output = {"schema_version": 1, "status": "approved" if not failed else "rejected",
              "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
              "result": portable(RESULT), "result_sha256": sha(RESULT), "auditor": portable(Path(__file__)),
              "auditor_sha256": sha(Path(__file__)), "checks_total": len(audit.checks),
              "checks_passed": len(audit.checks) - len(failed), "checks_failed": len(failed), "failures": failed,
              "checks": audit.checks, "test_protection": {"development_runs": list(RUNS), "validation_run_accessed": False,
              "protected_test_run_accessed": False}}
    atomic(args.output.resolve(), output)
    print(json.dumps({key: output[key] for key in ("status", "checks_total", "checks_passed", "checks_failed")}, sort_keys=True))
    return 0 if not failed else 1


if __name__ == "__main__": raise SystemExit(main())
