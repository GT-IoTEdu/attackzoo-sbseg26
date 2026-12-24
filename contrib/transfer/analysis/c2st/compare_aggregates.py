#!/usr/bin/env python3
"""Correção de 22/12/2026: compara as análises AGREGADO antes (before_aggregate_fix/) e depois do recálculo com a
ordem de treino corrigida em c2st_analysis.cv (sorted no set de ataques). Gera AGGREGATE_FIX.md.

Decisões: fase 1, conjunto "todos", pela regra da fase 1 (coluna decisao) e pela regra nova (decisao2); fase 2,
conjuntos "sem_temporal" e "todos", pela regra nova (coluna decisao).
Uso: .../.venv/bin/python compare_aggregates.py
"""
import sys
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from c2st_phase2 import decisao2  # noqa: E402
sys.path.pop(0)
ANTES = HERE / "before_aggregate_fix"


def tab(nome):
    a = pd.read_csv(ANTES / nome)
    d = pd.read_csv(HERE / nome)
    a, d = a[a.ataque == "AGREGADO"], d[d.ataque == "AGREGADO"]
    m = a.merge(d, on=["par", "ataque", "conjunto"], suffixes=("_antes", "_depois"), how="outer")
    m["dif"] = (m.auc_depois - m.auc_antes).round(4)
    return m


def main():
    out = ["# Correção da ordem de treino nas análises agregadas (22/12/2026)", "",
           "**Defeito:** em `c2st_analysis.cv`, o treino era montado percorrendo um `set` de nomes de ataque. A ordem "
           "de iteração de um `set` de *strings* depende da semente de *hash* do Python, que muda a cada processo. Nas "
           "análises AGREGADO (vários ataques), isso mudava a ordem das linhas de treino e, com ela, o Random Forest. "
           "As análises de um só ataque não eram afetadas: o `set` tem um elemento.", "",
           "**Correção:** `sorted()` sobre o `set`. Depois dela, o agregado do C1 dá o mesmo resultado com "
           "`PYTHONHASHSEED` 1, 2 e 3, e uma análise de um só ataque (P1, varredura de SO) continua idêntica à de antes.",
           "", "**Recálculo:** só as linhas AGREGADO das duas fases, mesmos dados, parâmetros e sementes. Os "
           "originais estão em `before_aggregate_fix/` (SHA-256 em `SHA256SUMS`).", ""]
    for nome, titulo in (("results_c2st.csv", "Fase 1"), ("results_c2st_phase2.csv", "Fase 2")):
        m = tab(nome)
        out += [f"## {titulo}: {len(m)} linhas agregadas; maior |diferença| de AUC = {m.dif.abs().max():.4f}", "",
                "| Par | Conjunto | AUC antes | AUC depois | Diferença | IC depois | *p* antes → depois | "
                "Decisão antes → depois |", "|---|---|---|---|---|---|---|---|"]
        for _, x in m.sort_values(["par", "conjunto"]).iterrows():
            if titulo == "Fase 1":
                if x.conjunto != "todos":
                    dec = ""
                else:
                    da = decisao2(x.auc_antes, x.ic_inf_antes, x.ic_sup_antes, x.p_perm_antes)
                    dd = decisao2(x.auc_depois, x.ic_inf_depois, x.ic_sup_depois, x.p_perm_depois)
                    dec = f"{x.decisao_antes} → {x.decisao_depois} (regra nova: {da} → {dd})"
            else:
                dec = "" if pd.isna(x.decisao_antes) else f"{x.decisao_antes} → {x.decisao_depois}"
            pa = "" if pd.isna(x.p_perm_antes) else f"{x.p_perm_antes} → {x.p_perm_depois}"
            out.append(f"| {x.par} | {x.conjunto} | {x.auc_antes:.4f} | {x.auc_depois:.4f} | {x.dif:+.4f} | "
                       f"[{x.ic_inf_depois:.4f}; {x.ic_sup_depois:.4f}] | {pa} | {dec} |")
        mud = m[(m.decisao_antes.fillna("") != m.decisao_depois.fillna(""))]
        out += ["", f"Decisões que mudaram: {len(mud)}.", ""]
    (HERE / "AGGREGATE_FIX.md").write_text("\n".join(out) + "\n")
    print("AGGREGATE_FIX.md escrito")


if __name__ == "__main__":
    main()
