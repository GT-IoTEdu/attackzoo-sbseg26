#!/usr/bin/env python3
"""Item 3, fase 2 — C2ST com o protocolo revisto. Desenho: PREREG_C2ST_PHASE2.md.

Reaproveita, sem alterar, o código da fase 1 (c2st_analysis.py: leitura dos fluxos, grupos, validação por rodada,
IC t das dobras, permutação por rodada inteira, mesmos hiperparâmetros e sementes). Muda:
  * conjunto principal: sem_temporal (com p por permutação e importância por grupo); todos fica secundário;
  * regra de decisão simétrica (decisao2);
  * pares novos sobre a sessão 2 do braço Docker (confirmatórios) e reanálise dos pares da fase 1 (descritiva:
    dados já vistos). Na reanálise só se recalcula o sem_temporal (AUC, que deve repetir a da fase 1, importância e
    p); os demais conjuntos vêm de results_c2st.csv.

Uso (venv com scikit-learn):
  .../.venv/bin/python c2st_phase2.py --smoke            # P1 × varredura de SO, 3 permutações: confere o código
  .../.venv/bin/python c2st_phase2.py --jobs 32          # tudo, na ordem do pré-registro (retomável)
  .../.venv/bin/python c2st_phase2.py --estudo nomes --jobs 32   # teste causal da resolução de nomes
                                                                # (PREREG_C2ST_NAMES.md; acrescentado em 23/12)
Saídas: results_c2st_phase2.csv, group_importance_phase2.csv (sufixo _smoke no modo --smoke e _nomes no estudo
nomes).
"""
import argparse
import csv
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import c2st_analysis as base  # noqa: E402
sys.path.pop(0)

# Ordem = ordem de execução: o controle novo primeiro; depois a manipulação de um só fator, a mitigação e o resto.
NOVOS = {
    "C2s": (["docker"], ["docker-s2"]),                  # controle negativo: mesmo Docker, sessões 1 × 2
    "M3": (["docker-s2"], ["docker-mtu1450"]),           # um só fator: MTU 1.500 × 1.450 (mesma sessão)
    "M1": (["docker-mtu1450"], ["k8s"]),                 # mitigação: Docker com MTU do overlay × MENTORED
    "R1": (["docker-s2"], ["k8s"]),                      # replicação do P1 com a sessão 2
    "M2a": (["docker-mtu1450"], ["ufrgs-nos-distintos"]),
    "M2b": (["docker-mtu1450"], ["ufrgs-mesmo-no"]),
    "E1": (["docker-mtu1450"], ["docker-mtu1450-end"]),  # um só fator: endereçamento (braço opcional)
    "E2": (["docker-mtu1450-end"], ["k8s"]),             # mitigação de MTU + endereçamento (braço opcional)
}
REANALISE = {k: v for k, v in base.PARES.items() if k != "C2"}  # C2 (2 dobras) é substituído pelo C2s
# Teste causal da resolução de nomes (PREREG_C2ST_NAMES.md): sessão 3 do braço Docker, só o YAML a7-go-go.
NOMES_N = {
    "C3": (["docker-mtu1450-end"], ["docker-end-s3"]),   # controle: mesma configuração, sessões 2 × 3
    "N1": (["docker-end-s3"], ["docker-end-nolookup"]),  # um só fator: nikto com e sem resolução reversa
    "E2r": (["docker-end-s3"], ["k8s"]),                 # replicação do E2 na sessão 3
    "N2": (["docker-end-nolookup"], ["k8s"]),            # mitigação: MTU + endereçamento + nome × MENTORED
}
CONJ_P = ("sem_temporal", "todos")


def decisao2(auc, lo, hi, p):
    """Regra simétrica: AUC ≤ 0,30 é separação invertida entre dobras (instabilidade), nunca 'indistinguível'."""
    if auc <= 0.30:
        return "invertido"
    if lo >= 0.40 and hi <= 0.60:
        return "indistinguivel"
    if p is not None and p < 0.05 and auc >= 0.70:
        return "distinguivel"
    return "inconclusivo"


def leitura_grupo(auc, lo, hi):
    """Conjuntos de um só grupo (sem p): leitura descritiva com as mesmas faixas."""
    if auc <= 0.30:
        return "invertido"
    if lo >= 0.40 and hi <= 0.60:
        return "nao_separa"
    if auc >= 0.70:
        return "separa"
    return "intermediario"


def auc_fase1():
    p = HERE / "results_c2st.csv"
    return {(r["par"], r["ataque"], r["conjunto"]): r["auc"] for r in csv.DictReader(open(p))} if p.exists() else {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=24)
    ap.add_argument("--pares", default="", help="restringe a estes pares (vírgula)")
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--estudo", choices=["fase2", "nomes"], default="fase2")
    a = ap.parse_args()
    pares = [(k, v, "novo") for k, v in NOVOS.items()] + [(k, v, "reanalise") for k, v in REANALISE.items()]
    so_atk, sufixo = None, ""
    if a.estudo == "nomes":
        pares, sufixo = [(k, v, "novo") for k, v in NOMES_N.items()], "_nomes"
    if a.smoke:
        pares = [("P1", REANALISE["P1"], "reanalise")]
        so_atk, sufixo, base.N_PERM = ["recon_port_scanner_os"], "_smoke", 3
    if a.pares:
        pares = [x for x in pares if x[0] in a.pares.split(",")]
    f1 = auc_fase1()
    res_p, imp_p = HERE / f"results_c2st_phase2{sufixo}.csv", HERE / f"group_importance_phase2{sufixo}.csv"
    feitos = {(r["par"], r["ataque"], r["conjunto"]) for r in csv.DictReader(open(res_p))} if res_p.exists() else set()
    campos = ["par", "papel", "ataque", "conjunto", "n_A", "n_B", "auc", "ic_inf", "ic_sup", "aucs_dobras", "p_perm",
              "decisao", "auc_fase1"]
    novo_r, novo_i = not res_p.exists(), not imp_p.exists()
    with open(res_p, "a", newline="") as hr, open(imp_p, "a", newline="") as hi:
        wr = csv.DictWriter(hr, fieldnames=campos, lineterminator="\n")
        wi = csv.writer(hi, lineterminator="\n")
        if novo_r:
            wr.writeheader()
        if novo_i:
            wi.writerow(["par", "ataque", "conjunto", "grupo", "queda_auc"])
        for par, (LA, LB), papel in pares:
            bracos = {b.split(":")[0] for b in LA + LB}
            faltam = [b for b in bracos if not (base.FLUXOS / b).is_dir()]
            if faltam:
                print(f"{time.strftime('%H:%M:%S')} {par}: braço(s) sem fluxos {faltam}; par pulado", flush=True)
                continue
            braco0 = LA[0].split(":")[0]
            ataques = sorted({p.name.split("__", 1)[1][:-4] for p in (base.FLUXOS / braco0).glob("r*__*.csv")})
            if so_atk:
                ataques = [x for x in ataques if x in so_atk]
            por_atk = {}  # mesma elegibilidade da fase 1
            for atk in ataques:
                UA, UB = base.unidades(LA, atk), base.unidades(LB, atk)
                mA = np.median([len(X) for _, X in UA]) if UA else 0
                mB = np.median([len(X) for _, X in UB]) if UB else 0
                if min(mA, mB) >= base.MIN_AGREG:
                    por_atk[atk] = (UA, UB, min(mA, mB) >= base.MIN_ELEG)
            analises = [(atk, [atk]) for atk, (_, _, el) in por_atk.items() if el]
            if por_atk and not a.smoke:
                analises.append(("AGREGADO", list(por_atk)))
            for nome, atks in analises:
                n_rod = min(min(len(por_atk[x][0]), len(por_atk[x][1])) for x in atks)
                UA = [(f"A{i}", {x: por_atk[x][0][i][1] for x in atks}) for i in range(n_rod)]
                UB = [(f"B{i}", {x: por_atk[x][1][i][1] for x in atks}) for i in range(n_rod)]
                exemplo = next(X for _, d in UA for X in d.values() if len(X))
                cols_all = list(exemplo.columns)
                grupos = {}
                for c in cols_all:
                    grupos.setdefault(base.grupo(c), []).append(c)
                conjuntos = {"sem_temporal": [c for c in cols_all if base.grupo(c) != "temporal"], "todos": cols_all}
                if papel == "novo":
                    conjuntos.update({f"so_{g}": v for g, v in grupos.items() if g != "outros"})
                else:
                    conjuntos = {"sem_temporal": conjuntos["sem_temporal"]}
                nA = sum(len(X) for _, d in UA for X in d.values()); nB = sum(len(X) for _, d in UB for X in d.values())
                for conj, cols in conjuntos.items():
                    if (par, nome, conj) in feitos:
                        continue
                    gr = None
                    if conj in CONJ_P:
                        gr = {g: v for g, v in grupos.items() if conj == "todos" or g != "temporal"}
                    r = base.cv(UA, UB, cols, base.N_ARV, base.CAP, a.jobs, base.SEED, grupos=gr, devolver=True)
                    if r is None:
                        continue
                    auc, aucs, imp = r
                    lo, hi_ = base.ic_dobras(aucs)
                    p = base.p_permutacao(UA, UB, cols, a.jobs, base.SEED) if conj in CONJ_P else None
                    dec = decisao2(auc, lo, hi_, p) if conj in CONJ_P else leitura_grupo(auc, lo, hi_)
                    linha = {"par": par, "papel": papel, "ataque": nome, "conjunto": conj, "n_A": nA, "n_B": nB,
                             "auc": round(auc, 4), "ic_inf": round(lo, 4), "ic_sup": round(hi_, 4),
                             "aucs_dobras": "|".join(f"{x:.3f}" for x in aucs),
                             "p_perm": "" if p is None else round(p, 4), "decisao": dec,
                             "auc_fase1": f1.get((par, nome, conj), "")}
                    wr.writerow(linha); hr.flush()
                    for g, v in imp.items():
                        wi.writerow([par, nome, conj, g, round(v, 4)])
                    hi.flush()
                    print(time.strftime("%H:%M:%S"), linha, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
