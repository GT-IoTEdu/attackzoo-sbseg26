#!/usr/bin/env python3
"""Consolidate the seven reviewed families into the catalog v2 eligibility matrix."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_MATRIX = SCRIPT_DIR / "matriz_elegibilidade_rotulagem_restritiva_catalogo_v2.csv"
DEFAULT_REPORT = SCRIPT_DIR / "MATRIZ_ELEGIBILIDADE_ROTULAGEM_RESTRITIVA_CATALOGO_V2.md"
DEFAULT_MANIFEST = SCRIPT_DIR / "manifesto_matriz_elegibilidade_restritiva_catalogo_v2.json"
PLAN = SCRIPT_DIR / "plano_matriz_elegibilidade_restritiva_catalogo_v2.json"
INVENTORY = SCRIPT_DIR / "inventario_evidencias_elegibilidade_catalogo_v2.json"
COMPATIBILITY = SCRIPT_DIR / "resultado_compatibilidade_piloto_catalogo_v2.json"
TAXONOMY = OVERLEAF_ROOT / "protocolo/taxonomia_ataques.csv"
EXTRACTORS = ("tshark", "scapy", "ntlflowlyzer")
FAMILIES = (
    "remote_access_brute_force",
    "denial_of_service_impact",
    "exfiltration_tunneling",
    "iot_protocol_attacks",
    "network_interception_exploitation",
    "web_application_attacks",
    "reconnaissance_discovery",
)
FIELDS = (
    "attack_id", "family_id", "extractor", "sample_unit", "transport_support",
    "development_runs_checked", "available_evidence", "missing_evidence", "decision",
    "aggregation_required", "reextraction_required", "enrichment_required",
    "candidate_rule", "limitations", "evidence_files", "decision_provenance",
    "source_record", "source_record_sha256", "family_review", "family_review_sha256",
    "family_audit", "family_audit_sha256",
)
EXPECTED_HASHES = {
    PLAN: "86dbb31bb90fe279d283e7aab24b838926a4e99bed2b6d2dd2683f23c46bb7d8",
    INVENTORY: "ecb7f17c870e190cf7f4af5efb53c5cc672d6dea32e4cc330919638b322af946",
    COMPATIBILITY: "4b9b56b701e27dd894cdfac2b9f3cab0783443e8d01eda645c09b4e76eb971df",
    TAXONOMY: "d6259297e84a6dcbfecd388599625121fa53e61879afd2c035c8539e2b3d96fe",
}


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    return parser.parse_args(argv)


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def portable(path: Path) -> str:
    return path.resolve().relative_to(OVERLEAF_ROOT).as_posix()


def verify_frozen_inputs() -> None:
    for path, expected in EXPECTED_HASHES.items():
        if not path.is_file() or sha256_file(path) != expected:
            raise ValueError(f"frozen input mismatch: {portable(path)}")


def development_evidence(attack: dict[str, Any], extractor: str) -> list[str]:
    paths = [attack["attack_yaml"]]
    paths.extend(item["path"] for item in attack["generator_evidence"]["files"])
    for run in attack["runs"]:
        paths.extend((run["meta"]["path"], run["pcap"]["path"]))
        evidence = run["extractors"][extractor]
        if extractor == "ntlflowlyzer":
            artifact = evidence.get("recovered_artifact") or evidence["original_campaign_artifact"]
            if artifact.get("path"):
                paths.append(artifact["path"])
            paths.extend(part["path"] for part in artifact.get("parts", []))
            report = artifact.get("report")
            if report:
                paths.append(report)
        else:
            paths.append(evidence["path"])
    return list(dict.fromkeys(paths))


def bool_cell(value: Any) -> str:
    return "true" if value is True else "false"


def matrix_csv(rows: list[dict[str, Any]]) -> bytes:
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=FIELDS, lineterminator="\n")
    writer.writeheader()
    for raw in rows:
        row = dict(raw)
        for name in ("aggregation_required", "reextraction_required", "enrichment_required"):
            row[name] = bool_cell(row[name])
        row["evidence_files"] = json.dumps(row["evidence_files"], ensure_ascii=False, separators=(",", ":"))
        writer.writerow(row)
    return output.getvalue().encode("utf-8")


def report_markdown(
    rows: list[dict[str, Any]],
    family_sources: list[dict[str, Any]],
    decision_counts: Counter[str],
    extractor_counts: dict[str, Counter[str]],
    family_counts: dict[str, Counter[str]],
    matrix_hash: str,
) -> bytes:
    labels = {
        "eligible_direct": "Direta",
        "eligible_after_aggregation": "Após agregação",
        "partial_protocol_direct": "Parcial direta",
        "partial_protocol_after_reextraction_and_aggregation": "Parcial após reextração e agregação",
        "structurally_unavailable_current_schema": "Indisponível",
    }
    lines = [
        "# Matriz de elegibilidade da rotulagem restritiva — catálogo v2",
        "",
        "- **Consolidada em:** 12/09/2026",
        "- **Escopo:** 60 ataques × TShark, Scapy e NTLFlowLyzer",
        "- **Unidade de decisão:** combinação ataque–extrator",
        "- **Evidência observacional:** somente `L1/run01`–`run03`",
        f"- **SHA-256 do CSV:** `{matrix_hash}`",
        "",
        "A matriz consolida as sete revisões familiares sem redefinir suas decisões. "
        "Nenhum limiar de agregação foi escolhido nesta etapa; `run04` permanece "
        "reservado à validação e `run05` ao teste final protegido.",
        "",
        "## Síntese global",
        "",
        "| Estado | Pares |",
        "|---|---:|",
    ]
    for state in labels:
        lines.append(f"| {labels[state]} (`{state}`) | {decision_counts.get(state, 0)} |")
    lines += ["", f"**Total:** {len(rows)} pares.", "", "## Decisões por extrator", ""]
    states = list(labels)
    lines.append("| Extrator | " + " | ".join(labels[state] for state in states) + " | Total |")
    lines.append("|---|" + "---:|" * (len(states) + 1))
    for extractor in EXTRACTORS:
        counts = extractor_counts[extractor]
        values = [counts.get(state, 0) for state in states]
        lines.append(f"| {extractor} | " + " | ".join(map(str, values)) + f" | {sum(values)} |")
    lines += ["", "## Decisões por família", ""]
    lines.append("| Família | " + " | ".join(labels[state] for state in states) + " | Total |")
    lines.append("|---|" + "---:|" * (len(states) + 1))
    for family in FAMILIES:
        counts = family_counts[family]
        values = [counts.get(state, 0) for state in states]
        lines.append(f"| `{family}` | " + " | ".join(map(str, values)) + f" | {sum(values)} |")
    lines += ["", "## Proveniência das revisões", "", "| Família | Revisão | Auditoria | Pares |", "|---|---|---|---:|"]
    for source in family_sources:
        lines.append(
            f"| `{source['family_id']}` | `{source['review']['sha256']}` | "
            f"`{source['audit']['sha256']}` | {source['family_pairs']} |"
        )
    lines += [
        "",
        "Cada linha do CSV registra o arquivo decisório, a revisão familiar, sua "
        "auditoria e os arquivos de evidência associados. O manifesto preserva os "
        "hashes integrais desses artefatos e das entradas congeladas.",
        "",
        "## Consequência metodológica",
        "",
        "Somente pares elegíveis poderão seguir para a etapa de congelamento das "
        "regras e, quando necessário, dos limiares de agregação. Pares parciais "
        "devem manter explícita a cobertura de protocolo; pares indisponíveis não "
        "podem produzir rótulos restritivos sem nova versão e enriquecimento prévio.",
        "",
    ]
    return "\n".join(lines).encode("utf-8")


def build() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    verify_frozen_inputs()
    plan = read_json(PLAN)
    inventory_doc = read_json(INVENTORY)
    compatibility = read_json(COMPATIBILITY)
    inventory = {item["attack_id"]: item for item in inventory_doc["attacks"]}
    with TAXONOMY.open(encoding="utf-8", newline="") as handle:
        taxonomy = list(csv.DictReader(handle))
    if len(taxonomy) != 60 or len({item["attack_id"] for item in taxonomy}) != 60:
        raise ValueError("taxonomy is not the frozen 60-attack catalog")
    if plan["scope"]["expected_attack_extractor_pairs"] != 180:
        raise ValueError("plan does not require 180 pairs")

    pilot = {(item["v2_seed"]["attack_id"], item["v2_seed"]["extractor"]): item["v2_seed"] for item in compatibility["pairs"]}
    family_docs: dict[str, dict[str, Any]] = {}
    family_sources: list[dict[str, Any]] = []
    for family in FAMILIES:
        review_path = SCRIPT_DIR / f"revisao_elegibilidade_{family}_v2.json"
        audit_path = SCRIPT_DIR / f"resultado_auditoria_revisao_{family}_v2.json"
        review = read_json(review_path)
        audit = read_json(audit_path)
        review_hash = sha256_file(review_path)
        if review["family_id"] != family or review["status"] != "reviewed":
            raise ValueError(f"invalid family review: {family}")
        if audit["status"] != "approved" or audit["review_sha256"] != review_hash:
            raise ValueError(f"family audit does not approve current review: {family}")
        family_docs[family] = review
        family_sources.append({
            "family_id": family,
            "family_attacks": review["scope"]["family_attacks"],
            "family_pairs": review["scope"]["family_pairs"],
            "review": {"path": portable(review_path), "sha256": review_hash},
            "audit": {"path": portable(audit_path), "sha256": sha256_file(audit_path)},
        })

    rows: list[dict[str, Any]] = []
    for taxonomy_item in taxonomy:
        attack_id = taxonomy_item["attack_id"]
        family = taxonomy_item["family_id"]
        if family not in family_docs or attack_id not in inventory:
            raise ValueError(f"attack absent from reviews or inventory: {attack_id}")
        review = family_docs[family]
        reviewed = {item["attack_id"]: item for item in review["reviews"]}
        inherited = set(review["scope"]["inherited_pilot_attacks"])
        if (attack_id in reviewed) == (attack_id in inherited):
            raise ValueError(f"attack is not uniquely reviewed or inherited: {attack_id}")
        review_path = SCRIPT_DIR / f"revisao_elegibilidade_{family}_v2.json"
        audit_path = SCRIPT_DIR / f"resultado_auditoria_revisao_{family}_v2.json"
        for extractor in EXTRACTORS:
            if attack_id in inherited:
                decision = pilot[(attack_id, extractor)]
                source_record = COMPATIBILITY
                provenance = "inherited_compatible_pilot_v1"
                evidence_files = list(decision["evidence_files"])
            else:
                decision = reviewed[attack_id]["extractors"][extractor]
                source_record = review_path
                provenance = "reviewed_in_catalog_v2_family_pass"
                evidence_files = development_evidence(inventory[attack_id], extractor)
            evidence_files = list(dict.fromkeys([portable(source_record), portable(review_path), portable(audit_path), portable(INVENTORY), *evidence_files]))
            rows.append({
                "attack_id": attack_id,
                "family_id": family,
                "extractor": extractor,
                "sample_unit": decision["sample_unit"],
                "transport_support": decision["transport_support"],
                "development_runs_checked": 3,
                "available_evidence": decision["available_evidence"],
                "missing_evidence": decision["missing_evidence"] or "none for the proposed direct rule",
                "decision": decision["decision"],
                "aggregation_required": decision["aggregation_required"],
                "reextraction_required": decision["reextraction_required"],
                "enrichment_required": decision["enrichment_required"],
                "candidate_rule": decision["candidate_rule"],
                "limitations": decision["limitations"] or "The direct signature remains scoped to the recorded target direction and service endpoint.",
                "evidence_files": evidence_files,
                "decision_provenance": provenance,
                "source_record": portable(source_record),
                "source_record_sha256": sha256_file(source_record),
                "family_review": portable(review_path),
                "family_review_sha256": sha256_file(review_path),
                "family_audit": portable(audit_path),
                "family_audit_sha256": sha256_file(audit_path),
            })
    if len(rows) != 180 or len({(row["attack_id"], row["extractor"]) for row in rows}) != 180:
        raise ValueError("consolidation did not produce 180 unique pairs")
    return rows, family_sources


def atomic_write(path: Path, content: bytes) -> None:
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        temporary.write_bytes(content)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        rows, family_sources = build()
        decision_counts = Counter(row["decision"] for row in rows)
        extractor_counts: dict[str, Counter[str]] = defaultdict(Counter)
        family_counts: dict[str, Counter[str]] = defaultdict(Counter)
        for row in rows:
            extractor_counts[row["extractor"]][row["decision"]] += 1
            family_counts[row["family_id"]][row["decision"]] += 1
        csv_content = matrix_csv(rows)
        csv_hash = sha256_bytes(csv_content)
        report_content = report_markdown(rows, family_sources, decision_counts, extractor_counts, family_counts, csv_hash)
        manifest = {
            "schema_version": 1,
            "matrix_id": "qp4_restrictive_label_eligibility_catalog_v2",
            "status": "consolidated",
            "consolidated_on": "2026-09-12",
            "scope": {"attacks": 60, "extractors": list(EXTRACTORS), "expected_pairs": 180, "level": "L1", "development_runs": ["run01", "run02", "run03"]},
            "decision_basis": "seven approved family reviews linked to the frozen plan, evidence inventory and compatible pilot; no thresholds, classifier results, IDS results, run04 or run05 were used",
            "artifacts": {
                "matrix": {"path": portable(args.matrix), "sha256": csv_hash},
                "report": {"path": portable(args.report), "sha256": sha256_bytes(report_content)},
            },
            "inputs": {
                "plan": {"path": portable(PLAN), "sha256": sha256_file(PLAN)},
                "inventory": {"path": portable(INVENTORY), "sha256": sha256_file(INVENTORY)},
                "pilot_compatibility": {"path": portable(COMPATIBILITY), "sha256": sha256_file(COMPATIBILITY)},
                "taxonomy": {"path": portable(TAXONOMY), "sha256": sha256_file(TAXONOMY)},
            },
            "family_reviews": family_sources,
            "mechanism": {"path": portable(Path(__file__)), "sha256": sha256_file(Path(__file__))},
            "summary": {
                "attacks": len({row["attack_id"] for row in rows}),
                "pairs": len(rows),
                "pairs_per_extractor": {name: sum(extractor_counts[name].values()) for name in EXTRACTORS},
                "decision_counts": dict(sorted(decision_counts.items())),
                "inherited_pilot_pairs": sum(row["decision_provenance"] == "inherited_compatible_pilot_v1" for row in rows),
                "newly_reviewed_pairs": sum(row["decision_provenance"] == "reviewed_in_catalog_v2_family_pass" for row in rows),
            },
            "test_protection": {"allowed_observational_runs": ["run01", "run02", "run03"], "validation_run_accessed": False, "protected_test_run_accessed": False, "protected_artifacts_opened": 0},
        }
        manifest_content = (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
        print(f"[consolidation] attacks=60 pairs=180 decisions={dict(sorted(decision_counts.items()))}")
        if args.dry_run:
            return 0
        outputs = (args.matrix.resolve(), args.report.resolve(), args.manifest.resolve())
        if not args.overwrite:
            existing = [str(path) for path in outputs if path.exists()]
            if existing:
                raise FileExistsError(f"outputs exist; use --overwrite: {existing}")
        for path, content in zip(outputs, (csv_content, report_content, manifest_content)):
            atomic_write(path, content)
            print(f"[written] {path} sha256={sha256_file(path)}")
        return 0
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, csv.Error) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
