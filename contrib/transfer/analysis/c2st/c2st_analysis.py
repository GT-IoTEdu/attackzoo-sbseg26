#!/usr/bin/env python3
"""Item 3 — teste de duas amostras por classificador (C2ST) entre ambientes. Desenho: PREREG_C2ST.md.

NÃO rodar a análise real antes da aprovação do pré-registro. O modo --smoke usa um mesmo braço como "A" e "B"
(dados idênticos nas duas classes; AUC esperada ~0,5) só para validar o código.

Uso (venv com scikit-learn):
  /home/leonardo/Dissertacao/attackzoo-sbseg26/.venv/bin/python c2st_analysis.py --smoke
  /home/leonardo/Dissertacao/attackzoo-sbseg26/.venv/bin/python c2st_analysis.py [--pares P1,P2a,...] [--jobs 24]
Saídas: results_c2st.csv, group_importance.csv (retomável: pula combinações já presentes).
"""
import argparse
import csv
import re
import sys
import zlib
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score

HERE = Path(__file__).resolve().parent
FLUXOS = HERE / "flows"
SEED = 2027
ID_COLS = {"flow_id", "timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "label", "delta_start"}
DOCKER_NETEM30 = ["docker-netem-30-a6", "docker-netem-30-a6b"]
PARES = {
    "P1": (["docker"], ["k8s"]),
    "P2a": (["docker"], ["ufrgs-nos-distintos"]),
    "P2b": (["docker"], ["ufrgs-mesmo-no"]),
    "P3a": (["k8s"], ["ufrgs-nos-distintos"]),
    "P3b": (["k8s"], ["ufrgs-mesmo-no"]),
    "P4a": (DOCKER_NETEM30, ["mentored-rs-go"]),
    "P4b": (["ufrgs-netem-rtt30"], ["mentored-rs-go"]),
    "P4c": (DOCKER_NETEM30, ["ufrgs-netem-rtt30"]),
    "C1": (["ufrgs-netem-rtt0"], ["ufrgs-mesmo-no"]),
    "C2": (["docker:r1", "docker:r2"], ["docker:r4", "docker:r5"]),  # metades do mesmo braço
}
MIN_ELEG, MIN_AGREG, CAP, CAP_LEVE = 100, 5, 1000, 300
N_ARV, N_ARV_LEVE, N_PERM, N_BOOT = 300, 100, 100, 2000


def grupo(c):
    if "init_win" in c:
        return "pilha"
    if "flag" in c or c == "handshake_state":
        return "flags"
    if re.search(r"iat|delta_time|duration|rate|active|idle|bulk|time", c, re.I):
        return "temporal"
    if re.search(r"len|bytes|size|payload|header|segment", c, re.I):
        return "tamanho"
    if re.search(r"count|subflow|packets", c, re.I):
        return "contagem"
    return "outros"


_cache = {}


def cod(v):
    """Codificação estável entre execuções (o hash() de str do Python muda a cada processo)."""
    return zlib.crc32(str(v).encode()) % 100003


def janela(braco, rodada, ataque):
    """Fluxos do par de IPs dominante (atacante–alvo) numa janela; DataFrame só de atributos."""
    k = (braco, rodada, ataque)
    if k in _cache:
        return _cache[k]
    base = FLUXOS / braco / f"{rodada}__{ataque}.csv"
    # arquivos de 0 bytes: o NTLFlowLyzer os grava em janelas sem nenhum fluxo TCP
    partes = [p for p in sorted([base] + list(base.parent.glob(base.name + "[0-9]*")))
              if p.is_file() and p.stat().st_size > 0]
    if not partes:
        _cache[k] = None
        return None
    df = pd.concat([pd.read_csv(p, low_memory=False) for p in partes], ignore_index=True)
    if df.empty:
        _cache[k] = None
        return None
    par = df[["src_ip", "dst_ip"]].astype(str).apply(lambda r: "|".join(sorted(r)), axis=1)
    df = df[par == par.value_counts().idxmax()].copy()
    if "handshake_state" in df:
        df["handshake_state"] = df["handshake_state"].astype(str).map(cod)
    X = df[[c for c in df.columns if c not in ID_COLS]].apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan).fillna(-1.0)
    _cache[k] = X
    return X


def unidades(lado, ataque):
    """Lista de (id_rodada, DataFrame) de um lado do par (um ou mais braços; 'braço:rN' restringe a rodada)."""
    out = []
    for b in lado:
        braco, _, rod = b.partition(":")
        rods = [rod] if rod else sorted({p.name.split("__")[0] for p in (FLUXOS / braco).glob(f"r*__{ataque}.csv")})
        for r in rods:
            X = janela(braco, r, ataque)
            out.append((f"{braco}:{r}", X if X is not None else pd.DataFrame()))
    return out


def amostra(X, n, seed):
    return X if len(X) <= n else X.sample(n=n, random_state=seed)


def cv(UA, UB, cols, n_arv, cap, jobs, seed, grupos=None, devolver=False):
    """Dobras pareadas por posição (rodada i de A com rodada i de B). UA/UB: lista de (id, {ataque: DataFrame})."""
    folds = list(range(min(len(UA), len(UB))))
    aucs, imp = [], {}
    for k in folds:
        tr, te = [], []
        for lado, U in ((0, UA), (1, UB)):
            for i, (uid, por_atk) in enumerate(U[: len(folds)]):
                for atk, X in por_atk.items():
                    Xs = amostra(X, cap, seed + i)
                    (te if i == k else tr).append((lado, atk, uid, Xs))
        # balanceia o treino por ataque
        trX, trY = [], []
        # sorted(): a ordem de iteração de um set de str depende do PYTHONHASHSEED; sem ordenar, a ordem das linhas
        # de treino (e com ela o RF) mudava de um processo para outro nas análises AGREGADO (correção de 22/12/2026;
        # análises de um só ataque não mudam: set de um elemento)
        for atk in sorted({a for _, a, _, _ in tr}):
            a0 = pd.concat([X for l, a, _, X in tr if a == atk and l == 0] or [pd.DataFrame()])
            a1 = pd.concat([X for l, a, _, X in tr if a == atk and l == 1] or [pd.DataFrame()])
            n = min(len(a0), len(a1))
            if n == 0:
                continue
            for lab, A in ((0, a0), (1, a1)):
                As = A.sample(n=n, random_state=seed)
                trX.append(As.assign(_atk=cod(atk))); trY += [lab] * n
        teX = [X.assign(_atk=cod(a)) for _, a, _, X in te if len(X)]
        teY = [l for l, _, _, X in te for _ in range(len(X))]
        teI = [u for _, _, u, X in te for _ in range(len(X))]
        if not trX or not teX or len(set(teY)) < 2:
            continue
        Xtr, Xte = pd.concat(trX)[cols + ["_atk"]], pd.concat(teX)[cols + ["_atk"]]
        rf = RandomForestClassifier(n_estimators=n_arv, max_features="sqrt", n_jobs=jobs, random_state=seed)
        rf.fit(Xtr.values, trY)
        s = rf.predict_proba(Xte.values)[:, 1]
        base = roc_auc_score(teY, s)
        aucs.append(base)
        if grupos:  # importância por permutação conjunta de cada grupo
            rng = np.random.default_rng(seed + k)
            for g, gcols in grupos.items():
                Xp = Xte.copy()
                perm = rng.permutation(len(Xp))
                Xp[gcols] = Xp[gcols].values[perm]
                imp.setdefault(g, []).append(base - roc_auc_score(teY, rf.predict_proba(Xp.values)[:, 1]))
    if not aucs:
        return None
    auc = float(np.mean(aucs))
    return (auc, aucs, {g: float(np.mean(v)) for g, v in imp.items()}) if devolver else auc


def ic_dobras(aucs):
    """IC 95% t sobre as AUCs das dobras (cada dobra testa em rodadas não vistas no treino)."""
    from scipy import stats
    k = len(aucs)
    if k < 2:
        return float("nan"), float("nan")
    m, se = float(np.mean(aucs)), float(np.std(aucs, ddof=1)) / np.sqrt(k)
    t = float(stats.t.ppf(0.975, k - 1))
    return m - t * se, m + t * se


def p_permutacao(UA, UB, cols, jobs, seed):
    obs = cv(UA, UB, cols, N_ARV_LEVE, CAP_LEVE, jobs, seed)
    todas = UA + UB; n = len(UA); rng = np.random.default_rng(seed); maiores = 0
    for _ in range(N_PERM):
        sel = set(rng.choice(len(todas), n, replace=False))
        pA = [todas[i] for i in range(len(todas)) if i in sel]
        pB = [todas[i] for i in range(len(todas)) if i not in sel]
        a = cv(pA, pB, cols, N_ARV_LEVE, CAP_LEVE, jobs, seed)
        maiores += int(a is not None and a >= obs)
    return (1 + maiores) / (1 + N_PERM)


def decisao(auc, ic_sup, p):
    if ic_sup <= 0.60:
        return "indistinguivel"
    if p is not None and p < 0.05 and auc >= 0.70:
        return "distinguivel"
    return "inconclusivo"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pares", default=",".join(PARES))
    ap.add_argument("--jobs", type=int, default=24)
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--ataques", default="", help="restringe a estes ataques (vírgula)")
    a = ap.parse_args()
    global N_PERM, N_BOOT
    pares = dict(PARES)
    sufixo = ""
    if a.smoke:
        pares = {"SMOKE": (["docker"], ["docker"])}
        N_PERM, N_BOOT, sufixo = 5, 200, "_smoke"
    res_p, imp_p = HERE / f"results_c2st{sufixo}.csv", HERE / f"group_importance{sufixo}.csv"
    feitos = {(r["par"], r["ataque"], r["conjunto"]) for r in csv.DictReader(open(res_p))} if res_p.exists() else set()
    campos = ["par", "ataque", "conjunto", "n_A", "n_B", "auc", "ic_inf", "ic_sup", "aucs_dobras", "p_perm", "decisao"]
    novo_r, novo_i = not res_p.exists(), not imp_p.exists()
    with open(res_p, "a", newline="") as hr, open(imp_p, "a", newline="") as hi:
        wr = csv.DictWriter(hr, fieldnames=campos, lineterminator="\n")
        wi = csv.writer(hi, lineterminator="\n")
        if novo_r:
            wr.writeheader()
        if novo_i:
            wi.writerow(["par", "ataque", "grupo", "queda_auc"])
        for par in a.pares.split(",") if not a.smoke else pares:
            LA, LB = pares[par]
            braco0 = LA[0].split(":")[0]
            ataques = sorted({p.name.split("__", 1)[1][:-4] for p in (FLUXOS / braco0).glob("r*__*.csv")})
            if a.ataques:
                ataques = [x for x in ataques if x in a.ataques.split(",")]
            por_atk = {}
            for atk in ataques:
                UA, UB = unidades(LA, atk), unidades(LB, atk)
                mA = np.median([len(X) for _, X in UA]) if UA else 0
                mB = np.median([len(X) for _, X in UB]) if UB else 0
                if min(mA, mB) >= MIN_AGREG:
                    por_atk[atk] = (UA, UB, min(mA, mB) >= MIN_ELEG)
            analises = [(atk, [atk]) for atk, (_, _, el) in por_atk.items() if el]
            if por_atk:
                analises.append(("AGREGADO", list(por_atk)))
            for nome, atks in analises:
                # unidades por rodada com dicionário {ataque: DataFrame}
                n_rod = min(min(len(por_atk[x][0]), len(por_atk[x][1])) for x in atks)
                UA = [(f"A{i}", {x: por_atk[x][0][i][1] for x in atks}) for i in range(n_rod)]
                UB = [(f"B{i}", {x: por_atk[x][1][i][1] for x in atks}) for i in range(n_rod)]
                if a.smoke:  # cada rodada partida ao meio: metade em A, metade em B (mesma distribuição)
                    # semente própria por rodada: com a mesma semente, ataques determinísticos (mesmos fluxos na
                    # mesma ordem a cada execução) mandariam sempre as mesmas requisições para a mesma metade
                    meio = lambda X, lado, i: X.sample(frac=1, random_state=SEED + 17 * i).iloc[lado::2]
                    UB = [(f"B{i}", {x: meio(X, 1, i) for x, X in d.items()}) for i, (_, d) in enumerate(UA)]
                    UA = [(f"A{i}", {x: meio(X, 0, i) for x, X in d.items()}) for i, (_, d) in enumerate(UA)]
                exemplo = next(X for _, d in UA for X in d.values() if len(X))
                cols_all = [c for c in exemplo.columns]
                grupos = {}
                for c in cols_all:
                    grupos.setdefault(grupo(c), []).append(c)
                conjuntos = {"todos": cols_all, "sem_temporal": [c for c in cols_all if grupo(c) != "temporal"]}
                conjuntos.update({f"so_{g}": v for g, v in grupos.items() if g != "outros"})
                nA = sum(len(X) for _, d in UA for X in d.values()); nB = sum(len(X) for _, d in UB for X in d.values())
                for conj, cols in conjuntos.items():
                    if (par, nome, conj) in feitos:
                        continue
                    r = cv(UA, UB, cols, N_ARV, CAP, a.jobs, SEED,
                           grupos={g: v for g, v in grupos.items()} if conj == "todos" else None, devolver=True)
                    if r is None:
                        continue
                    auc, aucs, imp = r
                    lo, hi_ = ic_dobras(aucs)
                    p = p_permutacao(UA, UB, cols, a.jobs, SEED) if conj == "todos" else None
                    linha = {"par": par, "ataque": nome, "conjunto": conj, "n_A": nA, "n_B": nB,
                             "auc": round(auc, 4), "ic_inf": round(lo, 4), "ic_sup": round(hi_, 4),
                             "aucs_dobras": "|".join(f"{x:.3f}" for x in aucs),
                             "p_perm": "" if p is None else round(p, 4),
                             "decisao": decisao(auc, hi_, p) if conj == "todos" else ""}
                    wr.writerow(linha); hr.flush()
                    for g, v in imp.items():
                        wi.writerow([par, nome, g, round(v, 4)])
                    hi.flush()
                    print(__import__("time").strftime("%H:%M:%S"), linha, flush=True)
            if a.smoke:
                break
    return 0


if __name__ == "__main__":
    sys.exit(main())
