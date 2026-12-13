#!/usr/bin/env python3
"""Re-parsa APENAS os ataques estritamente-L2 e corrige as saidas confirmatorias,
sem refazer o parse completo (17h). A correcao L2-aware so pode mudar linhas cujo
base_attack e L2 (ARP/STP/CDP), entao reaproveitamos todo o resto do CSV existente.

Para cada condicao: le cobertura_por_tarefa.csv, re-parsa as tarefas L2 com o
process_task atualizado, substitui essas linhas, e regenera cobertura_por_tarefa.csv,
cobertura_agregada_familia.csv e resumo_cobertura.json. Depois rode comparar_confirmatorio.py.
"""
from __future__ import annotations
import csv, json, importlib.util, datetime as dt
from collections import Counter, defaultdict
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("psm", SCRIPT_DIR / "parsear_matriz_semantica.py")
psm = importlib.util.module_from_spec(spec); spec.loader.exec_module(psm)
pp = psm.pp

MAP = SCRIPT_DIR / "mapeamento_confirmatorio_v1.json"
ACCEPTED = psm.ACCEPTED

CONDICOES = [
    ("clean_upstream_v1", "execucoes/b2_clean_matriz", "resultados_semanticos/b2_clean_confirmatorio",
     "containers_limpos/ambiente_ids_limpos_v1.json"),
    ("iotedu_on_clean_v1", "execucoes/b5_iotedu_matriz", "resultados_semanticos/b5_iotedu_confirmatorio",
     "ambiente_ids_institucional_clean_v1.json"),
]


def reaggregate(task_rows, out_dir, condition, run_dir, environment, lookup, l2_attacks):
    # cobertura_por_tarefa.csv
    with (out_dir / "cobertura_por_tarefa.csv").open("w", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=list(task_rows[0].keys()), lineterminator="\n")
        w.writeheader(); w.writerows(task_rows)
    # cobertura_agregada_familia.csv
    agg = defaultdict(Counter)
    prelim = Counter(); mapped = Counter()
    for r in task_rows:
        c = agg[(r["family_id"], r["engine"])]
        c["tarefas"] += 1
        c["com_alerta_relevante"] += int(r["preliminary_outcome"] == "relevant_alert")
        c["so_visibilidade"] += int(r["preliminary_outcome"] == "visibility_only")
        c["sem_evidencia"] += int(r["preliminary_outcome"] == "no_evidence")
        c["conf_especifica"] += int(r["mapped_outcome"] == "specific_detection")
        c["conf_generica"] += int(r["mapped_outcome"] == "generic_semantically_related_detection")
        c["conf_sem_deteccao"] += int(r["mapped_outcome"] == "no_confirmed_detection")
        prelim[r["preliminary_outcome"]] += 1
        mapped[r["mapped_outcome"]] += 1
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
    # resumo_cobertura.json
    mapping = pp.load_json(MAP)
    resumo = {
        "schema_version": 1, "condition": condition, "run_dir": str(run_dir),
        "environment_id": environment.get("inventory_id"), "tasks": len(task_rows),
        "skipped_count": 0, "error_count": 0, "errors": [],
        "preliminary_outcome_counts": dict(sorted(prelim.items())),
        "confirmatory_mapping_applied": True,
        "l2_strict_attacks": sorted(l2_attacks),
        "mapping_id": mapping.get("mapping_id"),
        "mapped_outcome_counts": dict(sorted(mapped.items())),
        "note": "L2-aware repatch: tarefas estritamente-L2 re-parseadas (filtro de IP inaplicavel a quadros sem IP); demais tarefas inalteradas do parse completo.",
        "repatched_l2": True,
    }
    with (out_dir / "resumo_cobertura.json").open("w", encoding="utf-8") as h:
        json.dump(resumo, h, ensure_ascii=False, indent=2, sort_keys=True); h.write("\n")


def main() -> int:
    mapping = pp.load_json(MAP)
    diag = mapping["diagnostic_rules"]
    lookup = {(i["attack_id"], i["engine"], i["signature"]): i["outcome"] for i in mapping["mappings"]}
    famg = {(i["engine"], i["signature"]): set(i["applies_to_attack_ids"]) for i in mapping.get("family_generic", [])}
    tax = psm.load_taxonomy()
    l2 = psm.load_l2_attacks()
    print("L2 attacks:", sorted(l2))

    for condition, run_rel, out_rel, env_rel in CONDICOES:
        run_dir = (SCRIPT_DIR / run_rel).resolve()
        out_dir = (SCRIPT_DIR / out_rel).resolve()
        environment = pp.load_json((SCRIPT_DIR / env_rel).resolve())
        rows = list(csv.DictReader((out_dir / "cobertura_por_tarefa.csv").open(encoding="utf-8")))
        # garante coluna l2_strict nas linhas antigas (nao-L2 = 0)
        for r in rows:
            r.setdefault("l2_strict", "0")
        changed = 0
        for r in rows:
            if r["base_attack"] not in l2:
                continue
            case_id = r["case_id"]; engine = r["engine"]
            lf = run_dir / "tasks" / case_id / engine / "latest.json"
            if not lf.is_file():
                continue
            latest = pp.load_json(lf)
            if latest.get("status") not in ACCEPTED or not latest.get("attempt_report"):
                continue
            new = psm.process_task(run_dir, case_id, engine, latest, diag, lookup, tax, famg, l2)
            new = {k: str(v) for k, v in new.items()}
            before = r["mapped_outcome"]
            if any(str(r.get(k)) != new.get(k) for k in new):
                changed += 1
            r.clear(); r.update(new)
        # ordena por case_id/engine como no parser original (sorted dirs)
        rows.sort(key=lambda r: (r["case_id"], r["engine"]))
        reaggregate(rows, out_dir, condition, run_dir, environment, lookup, l2)
        # resumo rapido do efeito
        l2rows = [r for r in rows if r["base_attack"] in l2]
        import collections
        byatk = collections.defaultdict(collections.Counter)
        for r in l2rows: byatk[r["base_attack"]][r["mapped_outcome"]] += 1
        print(f"\n[{condition}] linhas L2 re-parseadas, {changed} alteradas:")
        for a in sorted(byatk):
            print(f"  {a:24} {dict(byatk[a])}")
    print("\nAgora rode: python3 comparar_confirmatorio.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
