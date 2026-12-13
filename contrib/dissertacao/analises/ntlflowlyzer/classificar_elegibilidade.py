#!/usr/bin/env python3
"""Classify the 60 AttackZoo attacks for NTLFlowLyzer eligibility."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Optional, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
ATTACKZOO_ROOT = WORKSPACE_ROOT / "attackzoo-sbseg26"
DEFAULT_CAMPAIGN_DIR = ATTACKZOO_ROOT / "experiments" / "all_5runs_4levels"
DEFAULT_RULES = SCRIPT_DIR / "regras_protocolos.json"
DEFAULT_OUTPUT_DIR = SCRIPT_DIR
DEVELOPMENT_RUNS = ("run01", "run02", "run03")
ELIGIBILITY_LABELS = {
    "eligible": "elegível",
    "partial": "parcial",
    "ineligible": "não elegível",
}
RECOMMENDATIONS = {
    "eligible": "Incluir no piloto de reextração IPv4/TCP.",
    "partial": "Não reextrair em escala antes de definir filtro e interpretação específicos.",
    "ineligible": "Excluir da trilha NTLFlowLyzer; manter TShark/Scapy.",
}
IP_PROTOCOL_NAMES = {
    "1": "ICMP",
    "6": "TCP",
    "17": "UDP",
    "58": "ICMPv6",
}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Combine code-level protocol rules with attack-phase observations from "
            "L1/run01-run03. run04 and run05 are never accessed."
        ),
    )
    parser.add_argument("--campaign-dir", type=Path, default=DEFAULT_CAMPAIGN_DIR)
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--workers", type=int, default=min(8, os.cpu_count() or 1))
    parser.add_argument("--level", choices=("L1", "L2", "L3"), default="L1")
    parser.add_argument(
        "--attack",
        action="append",
        dest="attacks",
        help="Restrict to an attack ID; repeat as needed. Intended for smoke tests.",
    )
    parser.add_argument("--overwrite", action="store_true")
    return parser.parse_args(argv)


def read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"expected a JSON object: {path}")
    return value


def parse_catalog_yaml(path: Path) -> dict[str, Any]:
    scalar_keys = {"id", "name", "category", "subcategory", "description"}
    result: dict[str, Any] = {"target_services": []}
    in_target_services = False
    with path.open("r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.rstrip("\n")
            if not line or line.lstrip().startswith("#"):
                continue
            if line == "target_services:":
                in_target_services = True
                continue
            if in_target_services:
                if line.startswith("- "):
                    result["target_services"].append(line[2:].strip())
                    continue
                if not line.startswith((" ", "-")):
                    in_target_services = False
            if ":" in line and not line.startswith((" ", "-")):
                key, value = line.split(":", 1)
                if key in scalar_keys:
                    result[key] = value.strip().strip('"').strip("'")
    if "id" not in result:
        raise ValueError(f"catalog entry without id: {path}")
    return result


def load_catalog() -> dict[str, dict[str, Any]]:
    catalog: dict[str, dict[str, Any]] = {}
    for path in sorted((ATTACKZOO_ROOT / "docker" / "attackers").glob("*/attack.yaml")):
        entry = parse_catalog_yaml(path)
        attack_id = str(entry["id"])
        entry["attack_yaml"] = path.relative_to(ATTACKZOO_ROOT).as_posix()
        catalog[attack_id] = entry
    return catalog


def parse_iso_epoch(value: Any) -> float:
    if not isinstance(value, str):
        raise ValueError(f"invalid ISO timestamp: {value!r}")
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def feature_path_from_meta(campaign_dir: Path, attack_id: str, meta: dict[str, Any]) -> Path:
    features = meta.get("features")
    tshark = features.get("tshark") if isinstance(features, dict) else None
    output = tshark.get("output") if isinstance(tshark, dict) else None
    if not isinstance(output, str) or not output:
        service = str(meta.get("service") or "unknown")
        level = str(meta.get("level") or "unknown")
        run_id = str(meta.get("run_id") or "unknown")
        name = f"tshark-{service}-{attack_id}-{level}-{run_id}.csv"
    else:
        name = Path(output).name
    return campaign_dir / attack_id / "features" / name


def observe_tshark_csv(path: Path, start_epoch: float, end_epoch: float) -> dict[str, Any]:
    ip_protocols: Counter[str] = Counter()
    ws_protocols: Counter[str] = Counter()
    rows_read = 0
    phase_rows = 0
    timestamp_errors = 0
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader, None)
        if not header:
            raise ValueError(f"empty TShark CSV: {path}")
        try:
            time_index = header.index("frame.time_epoch")
            ip_proto_index = header.index("ip.proto")
        except ValueError as exc:
            raise ValueError(f"required TShark column missing in {path}: {exc}") from exc
        ws_protocol_names = ("_ws.col.Protocol", "_ws.col.protocol")
        ws_proto_index = next((header.index(name) for name in ws_protocol_names if name in header), None)
        if ws_proto_index is None:
            raise ValueError(f"required TShark protocol column missing in {path}")

        maximum_index = max(time_index, ip_proto_index, ws_proto_index)
        phase_started = False
        for row in reader:
            rows_read += 1
            if len(row) <= maximum_index:
                continue
            try:
                timestamp = float(row[time_index])
            except (TypeError, ValueError):
                timestamp_errors += 1
                continue
            if timestamp < start_epoch:
                continue
            if timestamp >= end_epoch:
                if phase_started:
                    break
                continue
            phase_started = True
            phase_rows += 1
            raw_ip_protocol = row[ip_proto_index].strip()
            if raw_ip_protocol:
                ip_protocols[IP_PROTOCOL_NAMES.get(raw_ip_protocol, f"IP_{raw_ip_protocol}")] += 1
            raw_ws_protocol = row[ws_proto_index].strip().upper()
            if raw_ws_protocol:
                ws_protocols[raw_ws_protocol] += 1

    return {
        "rows_read": rows_read,
        "attack_phase_rows": phase_rows,
        "timestamp_errors": timestamp_errors,
        "ip_protocol_counts": dict(sorted(ip_protocols.items())),
        "ws_protocol_counts": dict(sorted(ws_protocols.items())),
    }


def observe_run(campaign_dir: Path, attack_id: str, level: str, run_id: str) -> dict[str, Any]:
    run_dir = campaign_dir / attack_id / attack_id / level / run_id
    meta_path = run_dir / "meta.json"
    meta = read_json(meta_path)
    start = parse_iso_epoch(meta.get("started_at_utc")) + float(meta.get("warmup_s", 0))
    end = start + float(meta.get("attack_s", 0))
    feature_path = feature_path_from_meta(campaign_dir, attack_id, meta)
    observation = observe_tshark_csv(feature_path, start, end)
    observation.update(
        {
            "run_id": run_id,
            "meta_path": meta_path.relative_to(campaign_dir).as_posix(),
            "tshark_path": feature_path.relative_to(campaign_dir).as_posix(),
            "attack_start_epoch": start,
            "attack_end_epoch": end,
        }
    )
    return observation


def protocol_observed(protocol: str, ip_counts: Counter[str], ws_counts: Counter[str]) -> bool:
    normalized = protocol.upper()
    if normalized in {"TCP", "UDP", "ICMP", "ICMPV6"}:
        return ip_counts[normalized] > 0 or ws_counts[normalized] > 0
    aliases = {
        "DHCP": ("DHCP", "BOOTP"),
        "MLD": ("MLD", "ICMPV6"),
        "NS": ("ICMPV6",),
        "RA": ("ICMPV6",),
    }
    return any(ws_counts[name] > 0 for name in aliases.get(normalized, (normalized,)))


def evaluate_attack(
    campaign_dir: Path,
    catalog_entry: dict[str, Any],
    rule: dict[str, Any],
    level: str,
) -> dict[str, Any]:
    attack_id = str(catalog_entry["id"])
    observations: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for run_id in DEVELOPMENT_RUNS:
        try:
            observations.append(observe_run(campaign_dir, attack_id, level, run_id))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            errors.append({"run_id": run_id, "error": str(exc)})

    ip_counts: Counter[str] = Counter()
    ws_counts: Counter[str] = Counter()
    total_phase_rows = 0
    for observation in observations:
        ip_counts.update(observation["ip_protocol_counts"])
        ws_counts.update(observation["ws_protocol_counts"])
        total_phase_rows += int(observation["attack_phase_rows"])

    declared_protocols = [str(value) for value in rule["protocols"]]
    observed_declared = {
        protocol: protocol_observed(protocol, ip_counts, ws_counts)
        for protocol in declared_protocols
    }
    primary_protocol = declared_protocols[0]
    runs_with_primary = 0
    for observation in observations:
        run_ip = Counter(observation["ip_protocol_counts"])
        run_ws = Counter(observation["ws_protocol_counts"])
        if protocol_observed(primary_protocol, run_ip, run_ws):
            runs_with_primary += 1

    eligibility = str(rule["eligibility"])
    evidence_path = ATTACKZOO_ROOT / str(rule["evidence"])
    observation_exception = rule.get("observation_exception")
    manual_review_reasons: list[str] = []
    if errors:
        manual_review_reasons.append("development_run_read_error")
    if runs_with_primary == 0 and not observation_exception:
        manual_review_reasons.append("primary_protocol_not_observed")
    if not evidence_path.exists():
        manual_review_reasons.append("code_evidence_path_missing")

    top_ws = ws_counts.most_common(8)
    return {
        "attack_id": attack_id,
        "name": catalog_entry.get("name"),
        "category": catalog_entry.get("category"),
        "subcategory": catalog_entry.get("subcategory"),
        "target_services": catalog_entry.get("target_services", []),
        "attack_yaml": catalog_entry.get("attack_yaml"),
        "ip_version": rule["ip_version"],
        "declared_attack_protocols": declared_protocols,
        "eligibility": eligibility,
        "eligibility_label": ELIGIBILITY_LABELS[eligibility],
        "rationale": rule["rationale"],
        "code_evidence": rule["evidence"],
        "observation_exception": observation_exception,
        "recommendation": RECOMMENDATIONS[eligibility],
        "development_level": level,
        "development_runs": list(DEVELOPMENT_RUNS),
        "development_runs_checked": len(observations),
        "runs_with_primary_protocol": runs_with_primary,
        "attack_phase_rows": total_phase_rows,
        "declared_protocols_observed": observed_declared,
        "observed_ip_protocol_counts": dict(sorted(ip_counts.items())),
        "observed_ws_protocols_top": [{"protocol": name, "count": count} for name, count in top_ws],
        "manual_review_required": bool(manual_review_reasons),
        "manual_review_reasons": manual_review_reasons,
        "observation_errors": errors,
        "observations": observations,
    }


def flatten_row(result: dict[str, Any]) -> dict[str, Any]:
    ip_counts = result["observed_ip_protocol_counts"]
    top_ws = result["observed_ws_protocols_top"]
    observed_declared = result["declared_protocols_observed"]
    return {
        "attack_id": result["attack_id"],
        "name": result["name"],
        "category": result["category"],
        "subcategory": result["subcategory"],
        "target_services": ";".join(result["target_services"]),
        "ip_version": result["ip_version"],
        "attack_protocols": "+".join(result["declared_attack_protocols"]),
        "eligibility": result["eligibility"],
        "eligibility_label": result["eligibility_label"],
        "development_level": result["development_level"],
        "development_runs_checked": result["development_runs_checked"],
        "runs_with_primary_protocol": result["runs_with_primary_protocol"],
        "attack_phase_rows": result["attack_phase_rows"],
        "declared_protocols_observed": ";".join(
            f"{name}={str(observed).lower()}" for name, observed in observed_declared.items()
        ),
        "observed_ip_protocols": ";".join(f"{name}={count}" for name, count in ip_counts.items()),
        "observed_ws_protocols_top": ";".join(
            f"{item['protocol']}={item['count']}" for item in top_ws
        ),
        "manual_review_required": result["manual_review_required"],
        "manual_review_reasons": ";".join(result["manual_review_reasons"]),
        "observation_exception": result["observation_exception"],
        "rationale": result["rationale"],
        "recommendation": result["recommendation"],
        "code_evidence": result["code_evidence"],
        "attack_yaml": result["attack_yaml"],
    }


def markdown_report(summary: dict[str, Any], results: list[dict[str, Any]]) -> str:
    counts = summary["eligibility_counts"]
    lines = [
        "# Matriz de elegibilidade do NTLFlowLyzer",
        "",
        f"**Gerada em:** {summary['generated_at_utc']}  ",
        f"**Corpus:** `{summary['campaign_id']}`  ",
        "**Dados observacionais:** somente `L1/run01`, `run02` e `run03`; `run04` e `run05` não foram acessados.",
        "",
        "## Síntese",
        "",
        f"- Elegíveis IPv4/TCP: **{counts.get('eligible', 0)}**",
        f"- Representação parcial: **{counts.get('partial', 0)}**",
        f"- Não elegíveis: **{counts.get('ineligible', 0)}**",
        f"- Revisão manual pendente: **{summary['manual_review_count']}**",
        f"- Exceções observacionais documentadas: **{summary['observation_exception_count']}**",
        "",
        "A decisão primária deriva da implementação do ataque. A observação dos CSVs TShark na fase adversarial é uma validação independente e não substitui a semântica declarada pelo gerador.",
        "",
        "## Matriz",
        "",
        "| Ataque | Protocolos adversariais | Classe | Validação em desenvolvimento | Recomendação |",
        "|---|---|---|---:|---|",
    ]
    for result in results:
        protocols = "+".join(result["declared_attack_protocols"])
        validation = f"{result['runs_with_primary_protocol']}/{result['development_runs_checked']}"
        lines.append(
            f"| `{result['attack_id']}` | {result['ip_version']} / {protocols} | "
            f"{result['eligibility_label']} | {validation} | {result['recommendation']} |"
        )
    if summary["manual_review_count"]:
        lines.extend(["", "## Casos para revisão manual", ""])
        for result in results:
            if result["manual_review_required"]:
                reasons = ", ".join(result["manual_review_reasons"])
                lines.append(f"- `{result['attack_id']}`: {reasons}")
    if summary["observation_exception_count"]:
        lines.extend(["", "## Exceções observacionais documentadas", ""])
        for result in results:
            if result["observation_exception"]:
                lines.append(f"- `{result['attack_id']}`: {result['observation_exception']}")
    lines.extend(
        [
            "",
            "## Critério de uso",
            "",
            "Somente a classe **elegível** deve entrar no próximo piloto de reextração. A classe **parcial** exige filtro e interpretação específicos; a classe **não elegível** permanece representada apenas pelas trilhas TShark e Scapy.",
            "",
        ]
    )
    return "\n".join(lines)


def write_outputs(
    output_dir: Path,
    summary: dict[str, Any],
    results: list[dict[str, Any]],
    overwrite: bool,
) -> tuple[Path, Path, Path]:
    csv_path = output_dir / "matriz_elegibilidade.csv"
    json_path = output_dir / "matriz_elegibilidade.json"
    markdown_path = output_dir / "MATRIZ_ELEGIBILIDADE.md"
    paths = (csv_path, json_path, markdown_path)
    existing = [path for path in paths if path.exists()]
    if existing and not overwrite:
        raise FileExistsError(f"output exists; use --overwrite: {', '.join(map(str, existing))}")
    output_dir.mkdir(parents=True, exist_ok=True)

    flat_rows = [flatten_row(result) for result in results]
    csv_tmp = csv_path.with_suffix(".csv.tmp")
    json_tmp = json_path.with_suffix(".json.tmp")
    markdown_tmp = markdown_path.with_suffix(".md.tmp")
    with csv_tmp.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(flat_rows[0]))
        writer.writeheader()
        writer.writerows(flat_rows)
    with json_tmp.open("w", encoding="utf-8") as handle:
        json.dump({"summary": summary, "results": results}, handle, indent=2, sort_keys=True)
        handle.write("\n")
    markdown_tmp.write_text(markdown_report(summary, results), encoding="utf-8")
    csv_tmp.replace(csv_path)
    json_tmp.replace(json_path)
    markdown_tmp.replace(markdown_path)
    return paths


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    campaign_dir = args.campaign_dir.resolve()
    rules_path = args.rules.resolve()
    output_dir = args.output_dir.resolve()
    if args.workers < 1:
        print("[ERROR] --workers must be at least 1", file=sys.stderr)
        return 2
    if not campaign_dir.is_dir():
        print(f"[ERROR] Campaign not found: {campaign_dir}", file=sys.stderr)
        return 2

    try:
        rules = read_json(rules_path)
        catalog = load_catalog()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    if set(rules) != set(catalog):
        missing_rules = sorted(set(catalog) - set(rules))
        unknown_rules = sorted(set(rules) - set(catalog))
        print(
            f"[ERROR] Rule/catalog mismatch; missing={missing_rules}, unknown={unknown_rules}",
            file=sys.stderr,
        )
        return 2

    selected = sorted(args.attacks or rules)
    unknown_selected = sorted(set(selected) - set(rules))
    if unknown_selected:
        print(f"[ERROR] Unknown attacks: {unknown_selected}", file=sys.stderr)
        return 2

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {
            executor.submit(evaluate_attack, campaign_dir, catalog[attack_id], rules[attack_id], args.level): attack_id
            for attack_id in selected
        }
        for completed, future in enumerate(as_completed(futures), start=1):
            attack_id = futures[future]
            try:
                results.append(future.result())
            except Exception as exc:  # preserve the remaining classifications and report the exact attack
                print(f"[ERROR] {attack_id}: {exc}", file=sys.stderr)
                return 2
            print(f"[classify] {completed}/{len(futures)} {attack_id}", file=sys.stderr, flush=True)
    results.sort(key=lambda result: str(result["attack_id"]))

    eligibility_counts = Counter(str(result["eligibility"]) for result in results)
    summary = {
        "schema_version": "1.0",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "campaign_id": campaign_dir.name,
        "campaign_dir": Path(os.path.relpath(campaign_dir, OVERLEAF_ROOT)).as_posix(),
        "attack_count": len(results),
        "catalog_attack_count": len(catalog),
        "partial_run": args.attacks is not None,
        "development_level": args.level,
        "development_runs": list(DEVELOPMENT_RUNS),
        "run04_accessed": False,
        "run05_accessed": False,
        "eligibility_counts": dict(sorted(eligibility_counts.items())),
        "manual_review_count": sum(bool(result["manual_review_required"]) for result in results),
        "observation_exception_count": sum(bool(result["observation_exception"]) for result in results),
    }
    try:
        csv_path, json_path, markdown_path = write_outputs(
            output_dir,
            summary,
            results,
            args.overwrite,
        )
    except (OSError, FileExistsError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    print("NTLFlowLyzer eligibility matrix")
    print(f"- Attacks: {summary['attack_count']}")
    print(f"- Classes: {summary['eligibility_counts']}")
    print(f"- Manual review: {summary['manual_review_count']}")
    print(f"- CSV: {csv_path}")
    print(f"- JSON: {json_path}")
    print(f"- Markdown: {markdown_path}")
    return 1 if summary["manual_review_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
