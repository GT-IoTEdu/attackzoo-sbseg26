#!/usr/bin/env python3
"""Item 3, fase 2: tabelas de resultados (SUMMARY_C2ST_PHASE2.md) a partir de results_c2st_phase2.csv,
group_importance_phase2.csv, results_c2st.csv (fase 1) e ttl_phase2.csv. Só formata; não recalcula nada.

Uso: .../.venv/bin/python summarize_c2st_phase2.py
"""
import collections
import csv
import sys
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from c2st_phase2 import NOVOS, decisao2  # noqa: E402
sys.path.pop(0)

CURTO = {"dos_http_slowloris": "Slowloris", "iot_mqtt_bruteforce": "força bruta MQTT",
         "iot_mqtt_publisher": "publicação MQTT", "recon_port_scanner_os": "varredura de SO",
         "recon_port_scanner_tcp": "varredura de portas TCP", "recon_web_simple_scanner": "varredura web",
         "web_dir_enumeration": "enumeração de diretórios", "dos_fin_flood": "inundação FIN",
         "AGREGADO": "**agregado**"}
GRUPOS = ["so_pilha", "so_tamanho", "so_contagem", "so_flags", "so_temporal"]


def f(x, n=3):
    return "" if pd.isna(x) else f"{x:.{n}f}".replace(".", ",")


def main():
    d = pd.read_csv(HERE / "results_c2st_phase2.csv")
    imp = pd.read_csv(HERE / "group_importance_phase2.csv")
    f1 = pd.read_csv(HERE / "results_c2st.csv")
    out = ["# Item 3, fase 2: tabelas de resultados", "",
           "Gerado por `summarize_c2st_phase2.py` a partir de `results_c2st_phase2.csv`. Avaliação em "
           "`RESULTS_C2ST_PHASE2.md`.", "",
           "Conjunto principal: **sem os temporais**. AUC média das 5 dobras, IC 95% *t* das dobras, *p* por 100 "
           "permutações de rodada inteira (mínimo 0,0099). Regra: invertido se AUC ≤ 0,30; indistinguível se o IC está "
           "em [0,40; 0,60]; distinguível se AUC ≥ 0,70 e *p* < 0,05; inconclusivo nos demais casos. As colunas de "
           "grupo são a AUC de cada grupo sozinho. \"Maior queda\" é o grupo cuja permutação mais derruba a AUC do "
           "conjunto sem temporais.", ""]
    for par, (LA, LB) in NOVOS.items():
        s = d[d.par == par]
        if s.empty:
            continue
        out += [f"## {par}: `{' + '.join(LA)}` × `{' + '.join(LB)}`", "",
                "| Ataque | Sem temporais: AUC [IC] | *p* | Decisão | Todos: AUC (decisão) | pilha | tamanho | "
                "contagem | *flags* | temporal | Maior queda |",
                "|---|---|---|---|---|---|---|---|---|---|---|"]
        ordem = [a for a in s.ataque.unique() if a != "AGREGADO"] + ["AGREGADO"]
        for atk in ordem:
            x = s[s.ataque == atk].set_index("conjunto")
            st, td = x.loc["sem_temporal"], x.loc["todos"]
            q = imp[(imp.par == par) & (imp.ataque == atk) & (imp.conjunto == "sem_temporal")]
            top = q.sort_values("queda_auc").iloc[-1] if len(q) else None
            out.append(f"| {CURTO.get(atk, atk)} | {f(st.auc)} [{f(st.ic_inf)}; {f(st.ic_sup)}] | {f(st.p_perm, 4)} "
                       f"| {st.decisao} | {f(td.auc)} ({td.decisao}) | "
                       + " | ".join(f(x.loc[g].auc) if g in x.index else "" for g in GRUPOS)
                       + f" | {'' if top is None else top.grupo + ' ' + f(top.queda_auc)} |")
        out.append("")
    r = d[d.papel == "reanalise"]
    iguais = int((r.auc.round(4) == pd.to_numeric(r.auc_fase1, errors="coerce").round(4)).sum())
    out += ["## Reanálise da fase 1 pela regra nova (descritiva: dados já vistos)", "",
            f"Sem temporais: AUC recalculada, igual à da fase 1 em {iguais} de {len(r)} casos. As análises agregadas das "
            "duas fases foram recalculadas em 22/12 com a correção da ordem de treino (ver AGGREGATE_FIX.md). "
            "Todos os atributos: números da fase 1, com a decisão refeita pela regra nova.", "",
            "| Par | Ataque | Sem temporais: AUC [IC] | *p* | Decisão | Todos: AUC | Decisão (regra nova) |",
            "|---|---|---|---|---|---|---|"]
    for _, x in r.iterrows():
        t = f1[(f1.par == x.par) & (f1.ataque == x.ataque) & (f1.conjunto == "todos")].iloc[0]
        out.append(f"| {x.par} | {CURTO.get(x.ataque, x.ataque)} | {f(x.auc)} [{f(x.ic_inf)}; {f(x.ic_sup)}] | "
                   f"{f(x.p_perm, 4)} | {x.decisao} | {f(t.auc)} | {decisao2(t.auc, t.ic_inf, t.ic_sup, t.p_perm)} |")
    out.append("")
    out += ["## TTL do atacante visto no alvo (braços novos)", "", "| Braço | Janelas | Distribuição do TTL |",
            "|---|---|---|"]
    ttl, nj = collections.defaultdict(collections.Counter), collections.Counter()
    for row in csv.DictReader(open(HERE / "ttl_phase2.csv")):
        nj[row["braco"]] += 1
        for kv in filter(None, row["ttl"].split("|")):
            k, v = kv.split(":")
            ttl[row["braco"]][int(k)] += int(v)
    for b in sorted(ttl):
        out.append(f"| `{b}` | {nj[b]} | " + ", ".join(f"{k}: {v}" for k, v in sorted(ttl[b].items())) + " |")
    (HERE / "SUMMARY_C2ST_PHASE2.md").write_text("\n".join(out) + "\n")
    print(f"SUMMARY_C2ST_PHASE2.md: {len(out)} linhas")


if __name__ == "__main__":
    main()
