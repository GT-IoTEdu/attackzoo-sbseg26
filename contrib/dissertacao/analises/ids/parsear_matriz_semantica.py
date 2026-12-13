#!/usr/bin/env python3
"""Parser semantico GENERALIZADO para a matriz completa (B2/B5).

Generaliza `parsear_resultados_semanticos.py` (fixo no piloto: lia summary['tasks']
e attack_id simples) para a matriz 60x4x5x3 de `executar_matriz_ids_b2.py`
(dirs `tasks/<attack>__<level>__<run>/<engine>/`). REUTILIZA as funcoes validadas
do parser-piloto (extracao de eventos, classe diagnostica, janela, endpoints,
visibilidade do Zeek).

Como o MAPEAMENTO CONFIRMATORIO (assinatura->ataque->desfecho) foi adiado, o sinal
primario e INDEPENDENTE DE MAPEAMENTO e honesto:
  * relevant_alert = evento NAO-diagnostico, dentro da janela do ataque
    (warmup..warmup+attack, +/-1s) e no endpoint declarado (meta.attack_start_hook).
  * desfecho preliminar por tarefa: 'relevant_alert' se houve >=1; senao
    'visibility_only' se o motor processou pacotes; senao 'no_evidence'.
Se o --mapping-file tiver `mappings` por ataque, calcula tambem o desfecho
rigoroso (specific/generic) para os ataques mapeados. Os `diagnostic_rules` do
--mapping-file sao usados so para excluir ruido de decoder (nao e o confirmatorio).
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import importlib.util
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
PILOT_PATH = SCRIPT_DIR / "parsear_resultados_semanticos.py"
_spec = importlib.util.spec_from_file_location("parser_pilot", PILOT_PATH)
pp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pp)  # type: ignore[union-attr]

ACCEPTED = {"completed", "completed_with_warnings"}


def norm_sig(engine: str, sig: str) -> str:
    """Casa por GID:SID (ignora rev) no snort/suricata; zeek fica Module::Type."""
    if engine in ("snort", "suricata"):
        p = sig.split(":")
        return ":".join(p[:2]) if len(p) >= 2 else sig
    return sig


def load_taxonomy() -> dict[str, str]:
    path = OVERLEAF_ROOT / "protocolo" / "taxonomia_ataques.csv"
    out: dict[str, str] = {}
    if path.is_file():
        with path.open(encoding="utf-8") as h:
            for row in csv.DictReader(h):
                out[row["attack_id"]] = row.get("family_id", "")
    return out


# Protocolos estritamente de camada 2 (sem endereco IP): quadros confinados ao
# dominio de broadcast. Para esses ataques o alerta legitimo nao tem IP, entao o
# filtro de endpoint por IP e inaplicavel (ver RFC 6104/6105; IDS L3 nao "ve" L2).
L2_PROTOCOLS = {"ARP", "STP", "RSTP", "MSTP", "CDP", "LLDP", "VTP", "DTP"}


def load_l2_attacks() -> set[str]:
    """attack_ids cujos declared_protocols sao TODOS de camada 2 (sem IP)."""
    path = OVERLEAF_ROOT / "protocolo" / "taxonomia_ataques.csv"
    out: set[str] = set()
    if path.is_file():
        with path.open(encoding="utf-8") as h:
            for row in csv.DictReader(h):
                protos = [p.strip().upper() for p in row.get("declared_protocols", "").split(";") if p.strip()]
                if protos and all(p in L2_PROTOCOLS for p in protos):
                    out.add(row["attack_id"])
    return out


def process_task(run_dir: Path, case_id: str, engine: str, latest: dict,
                 diag_rules: dict, lookup: dict, taxonomy: dict,
                 fam_generic: dict | None = None,
                 l2_attacks: set | None = None) -> dict[str, Any]:
    base_attack, _, lvlrun = case_id.partition("__")
    level, _, run_id = lvlrun.partition("__")
    report = pp.load_json(run_dir / latest["attempt_report"])
    meta = pp.load_json(Path(report["source"]["path"]).parent / "meta.json")
    started = dt.datetime.fromisoformat(meta["started_at_utc"]).timestamp()
    attack_start = started + float(meta["warmup_s"])
    attack_end = attack_start + float(meta["attack_s"])
    tol = 1.0
    endpoints = pp.expected_endpoints(meta)
    out = (run_dir / latest["attempt_report"]).parent / "engine_output"
    year = dt.datetime.fromtimestamp(started, dt.timezone.utc).year
    if engine == "snort":
        events = pp.text_events(out / "alert_fast.txt", engine, year)
    elif engine == "suricata":
        events = pp.text_events(out / "fast.log", engine, year)
    else:
        events = pp.zeek_notice_events(out / "notice.log")

    is_l2 = bool(l2_attacks) and base_attack in l2_attacks
    total = diag = in_window = relevant = mapped_specific = mapped_generic = 0
    for ev in events:
        total += 1
        if pp.diagnostic_class(engine, ev["signature"], ev["message"], diag_rules):
            diag += 1
            continue
        temporal = attack_start - tol <= ev["timestamp"] <= attack_end + tol
        ev_ips = {ev["src_ip"], ev["dst_ip"]} - {""}
        if not endpoints:
            endpoint = True
        elif is_l2 and not ev_ips:
            endpoint = True            # quadro L2 puro (sem IP) em ataque estritamente-L2: filtro de IP nao se aplica
        else:
            endpoint = bool(endpoints.intersection(ev_ips))
        if temporal:
            in_window += 1
        if temporal and endpoint:
            relevant += 1
            if lookup:
                nsig = norm_sig(engine, ev["signature"])
                o = lookup.get((base_attack, engine, nsig))
                mapped_specific += int(o == "specific_detection")
                mapped_generic += int(o == "generic_semantically_related_detection")
                # generico de familia (ddos transversal): conta como generic se o
                # ataque desta tarefa estiver no escopo da assinatura
                if o is None and fam_generic:
                    scope = fam_generic.get((engine, nsig))
                    if scope and base_attack in scope:
                        mapped_generic += 1

    if engine == "zeek":
        packets = pp.count_zeek_visibility(out)
    else:
        packets = int(report.get("metrics", {}).get("packets_read",
                      report.get("source", {}).get("packet_count", 0)))
    prelim = "relevant_alert" if relevant > 0 else ("visibility_only" if packets > 0 else "no_evidence")
    mapped_outcome = ""
    if lookup:
        mapped_outcome = ("specific_detection" if mapped_specific else
                          "generic_semantically_related_detection" if mapped_generic else
                          "no_confirmed_detection")
    return {
        "case_id": case_id, "base_attack": base_attack, "family_id": taxonomy.get(base_attack, ""),
        "level": level, "run_id": run_id, "engine": engine,
        "total_events": total, "diagnostic_events": diag, "in_window_events": in_window,
        "relevant_alerts": relevant, "mapped_specific": mapped_specific, "mapped_generic": mapped_generic,
        "packets": packets, "l2_strict": int(is_l2),
        "preliminary_outcome": prelim, "mapped_outcome": mapped_outcome,
        "status": latest.get("status"),
    }


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--run-dir", type=Path, required=True)
    p.add_argument("--environment-file", type=Path, required=True)
    p.add_argument("--mapping-file", type=Path, default=SCRIPT_DIR / "mapeamento_semantico_piloto_v1.json")
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--condition", default="unspecified")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    run_dir = args.run_dir.resolve()
    environment = pp.load_json(args.environment_file.resolve())
    mapping = pp.load_json(args.mapping_file.resolve())
    diag_rules = mapping["diagnostic_rules"]
    taxonomy = load_taxonomy()
    l2_attacks = load_l2_attacks()
    lookup = {(i["attack_id"], i["engine"], i["signature"]): i["outcome"] for i in mapping.get("mappings", [])}
    # family_generic: (engine, assinatura) -> set(attack_ids) no escopo
    fam_generic = {(i["engine"], i["signature"]): set(i["applies_to_attack_ids"])
                   for i in mapping.get("family_generic", [])}

    tasks_dir = run_dir / "tasks"
    task_rows: list[dict[str, Any]] = []
    prelim_counts: Counter[str] = Counter()
    mapped_counts: Counter[str] = Counter()
    skipped: list[str] = []
    errors: list[str] = []

    for case_dir in sorted(d for d in tasks_dir.iterdir() if d.is_dir()):
        case_id = case_dir.name
        for engine_dir in sorted(d for d in case_dir.iterdir() if d.is_dir()):
            engine = engine_dir.name
            lf = engine_dir / "latest.json"
            latest = pp.load_json(lf) if lf.is_file() else None
            if not latest or latest.get("status") not in ACCEPTED or not latest.get("attempt_report"):
                skipped.append(f"{case_id}/{engine}")
                continue
            try:
                row = process_task(run_dir, case_id, engine, latest, diag_rules, lookup, taxonomy, fam_generic, l2_attacks)
            except Exception as exc:  # resiliencia: um caso ruim nao derruba a matriz
                errors.append(f"{case_id}/{engine}: {type(exc).__name__}: {exc}")
                continue
            prelim_counts[row["preliminary_outcome"]] += 1
            if lookup:
                mapped_counts[row["mapped_outcome"]] += 1
            task_rows.append(row)

    out_dir = args.output_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "cobertura_por_tarefa.csv").open("w", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=list(task_rows[0].keys()), lineterminator="\n")
        w.writeheader(); w.writerows(task_rows)

    agg: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    for r in task_rows:
        c = agg[(r["family_id"], r["engine"])]
        c["tarefas"] += 1
        c["com_alerta_relevante"] += int(r["preliminary_outcome"] == "relevant_alert")
        c["so_visibilidade"] += int(r["preliminary_outcome"] == "visibility_only")
        c["sem_evidencia"] += int(r["preliminary_outcome"] == "no_evidence")
        c["conf_especifica"] += int(r["mapped_outcome"] == "specific_detection")
        c["conf_generica"] += int(r["mapped_outcome"] == "generic_semantically_related_detection")
        c["conf_sem_deteccao"] += int(r["mapped_outcome"] == "no_confirmed_detection")
    agg_rows = [{"family_id": f, "engine": e, "tarefas": c["tarefas"],
                 "com_alerta_relevante": c["com_alerta_relevante"], "so_visibilidade": c["so_visibilidade"],
                 "sem_evidencia": c["sem_evidencia"],
                 "cobertura_fracao": round(c["com_alerta_relevante"] / c["tarefas"], 4) if c["tarefas"] else 0.0,
                 "conf_especifica": c["conf_especifica"], "conf_generica": c["conf_generica"],
                 "conf_sem_deteccao": c["conf_sem_deteccao"],
                 "conf_cobertura_fracao": round((c["conf_especifica"] + c["conf_generica"]) / c["tarefas"], 4) if c["tarefas"] else 0.0}
                for (f, e), c in sorted(agg.items())]
    with (out_dir / "cobertura_agregada_familia.csv").open("w", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=list(agg_rows[0].keys()), lineterminator="\n")
        w.writeheader(); w.writerows(agg_rows)

    resumo = {
        "schema_version": 1, "condition": args.condition, "run_dir": str(run_dir),
        "environment_id": environment.get("inventory_id"), "tasks": len(task_rows),
        "skipped_count": len(skipped), "error_count": len(errors), "errors": errors[:50],
        "preliminary_outcome_counts": dict(sorted(prelim_counts.items())),
        "confirmatory_mapping_applied": bool(lookup),
        "l2_strict_attacks": sorted(l2_attacks),
        "mapping_id": mapping.get("mapping_id"),
        "mapped_outcome_counts": dict(sorted(mapped_counts.items())) if lookup else None,
        "note": "preliminary_outcome = alerta nao-diagnostico na janela+endpoint (independe de mapeamento). mapped_outcome = confirmatorio por ataque (casamento GID:SID snort/suricata, Module::Type zeek, + family_generic para ddos transversal).",
    }
    with (out_dir / "resumo_cobertura.json").open("w", encoding="utf-8") as h:
        json.dump(resumo, h, ensure_ascii=False, indent=2, sort_keys=True); h.write("\n")
    print(f"OK: {len(task_rows)} tarefas; preliminar={dict(prelim_counts)}; puladas={len(skipped)}; erros={len(errors)}")
    print(f"Saidas em {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
