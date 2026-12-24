#!/usr/bin/env python3
"""Item 3 — tabelas de leitura dos resultados (não altera os CSVs). Gera SUMMARY_C2ST.md.

1. Decisão por par × ataque (todos os atributos): AUC média [IC], p, decisão.
2. Ablação: AUC média por conjunto de atributos.
3. Importância por grupo (queda da AUC ao permutar o grupo), conjunto "todos".
4. TTL do atacante visto no alvo, por braço (ttl_per_arm.csv).
Uso: python3 summarize_c2st.py
"""
import collections
import csv
from pathlib import Path

HERE = Path(__file__).resolve().parent
ORDEM_PARES = ["C1", "C2", "P1", "P2a", "P2b", "P3a", "P3b", "P4a", "P4b", "P4c"]
CONJ = ["todos", "sem_temporal", "so_temporal", "so_flags", "so_tamanho", "so_contagem", "so_pilha"]


def main():
    res = list(csv.DictReader(open(HERE / "results_c2st.csv")))
    imp = list(csv.DictReader(open(HERE / "group_importance.csv")))
    out = ["# Resumo dos resultados do C2ST (gerado por summarize_c2st.py)", ""]
    out += ["## 1. Decisão (todos os atributos)", "",
            "| Par | Ataque | AUC média | IC 95% | p | Decisão | fluxos A / B |", "|---|---|---|---|---|---|---|"]
    chave = lambda r: (ORDEM_PARES.index(r["par"]) if r["par"] in ORDEM_PARES else 99, r["ataque"] == "AGREGADO",
                       r["ataque"])
    for r in sorted((r for r in res if r["conjunto"] == "todos"), key=chave):
        out.append(f"| {r['par']} | {r['ataque']} | {float(r['auc']):.3f} | [{float(r['ic_inf']):.3f}; "
                   f"{float(r['ic_sup']):.3f}] | {r['p_perm']} | {r['decisao']} | {r['n_A']} / {r['n_B']} |")
    out += ["", "## 2. Ablação: AUC média por conjunto de atributos", "",
            "| Par | Ataque | " + " | ".join(CONJ) + " |", "|---|---|" + "---|" * len(CONJ)]
    tab = collections.defaultdict(dict)
    for r in res:
        tab[(r["par"], r["ataque"])][r["conjunto"]] = float(r["auc"])
    for (par, atk) in sorted(tab, key=lambda k: (ORDEM_PARES.index(k[0]) if k[0] in ORDEM_PARES else 99,
                                                  k[1] == "AGREGADO", k[1])):
        out.append(f"| {par} | {atk} | " + " | ".join(f"{tab[(par, atk)].get(c, float('nan')):.3f}" for c in CONJ)
                   + " |")
    out += ["", "## 3. Importância por grupo (queda da AUC, conjunto todos)", "",
            "| Par | Ataque | grupos, em ordem de importância |", "|---|---|---|"]
    gi = collections.defaultdict(list)
    for r in imp:
        gi[(r["par"], r["ataque"])].append((float(r["queda_auc"]), r["grupo"]))
    for k in sorted(gi, key=lambda k: (ORDEM_PARES.index(k[0]) if k[0] in ORDEM_PARES else 99, k[1])):
        out.append(f"| {k[0]} | {k[1]} | " + "; ".join(f"{g} {v:+.3f}" for v, g in sorted(gi[k], reverse=True)) + " |")
    ttl_p = HERE / "ttl_per_arm.csv"
    if ttl_p.exists():
        out += ["", "## 4. TTL do atacante visto no alvo", "", "| Braço | Ataque | TTL (valor:pacotes), por rodada |",
                "|---|---|---|"]
        t = collections.defaultdict(list)
        for r in csv.DictReader(open(ttl_p)):
            t[(r["braco"], r["ataque"])].append(f"{r['rodada']} {r['ttl']}")
        for k in sorted(t):
            out.append(f"| {k[0]} | {k[1]} | " + "; ".join(sorted(t[k])) + " |")
    (HERE / "SUMMARY_C2ST.md").write_text("\n".join(out) + "\n")
    print(f"SUMMARY_C2ST.md: {sum(1 for r in res if r['conjunto'] == 'todos')} decisões, {len(res)} linhas")


if __name__ == "__main__":
    main()
