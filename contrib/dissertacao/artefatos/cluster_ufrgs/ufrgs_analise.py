#!/usr/bin/env python3
"""Ponto 2 (PROPOSTA_CLUSTER_UFRGS.md) — três ambientes com o MESMO ExperimentDefinition: contêineres num hospedeiro único
(Docker), cluster Kubernetes local (UFRGS, dois posicionamentos) e cluster da RNP (MENTORED, mesmo sítio).

Braços Docker e MENTORED: linhas já analisadas em a7_mentored/a7_estrat_resultados.csv (não são recalculadas).
Braço UFRGS: execucoes/braco_ufrgs/<yaml>/<posicionamento>/rN/ (layout do simulador), analisado com a MESMA função
`a7_estrat_analise.analisar` (janela pelas marcas do wrapper, pacotes na janela, 3 motores GT v1).

Resumo por ataque e braço: mediana [mín–máx]; razão de cada braço sobre o Docker; Mann–Whitney exato contra o
Docker com Holm por braço; disparos por motor; Jaccard dos tipos contra o Docker e contra o MENTORED. Para a
enumeração de diretórios (P5): requisições HTTP e mediana do tempo de resposta (http.time) na janela.

Uso:
  /usr/bin/python3 ufrgs_analise.py [--incremental] [--somente-resumo]
"""
import argparse
import csv
import statistics as st
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
A7 = HERE.parent / "a7_mentored"
sys.path.insert(0, str(A7))
import a7_estrat_analise as est  # noqa: E402
sys.path.pop(0)
base = est.base

CLUSTER_UFRGS = HERE / "execucoes" / "braco_ufrgs"
OUT = HERE / "ufrgs_resultados.csv"
RESUMO = HERE / "ufrgs_resumo.csv"
ENGINES = ("snort", "suricata", "zeek")
BRACOS = ("docker", "mentored", "ufrgs-nos-distintos", "ufrgs-mesmo-no")


def execucoes_ufrgs():
    out = []
    for d in sorted(UFRGS.glob("*/*/r*")):
        if (d / "MENTORED_READY.txt").exists():
            nome, posic = d.parent.parent.name, d.parent.name
            out.append((f"ufrgs-{posic}", nome, f"{nome}/{posic}/{d.name}", d))
    return out


def http_resposta(braco, exec_id):
    """(nº de requisições HTTP, mediana de http.time em ms) na janela salva da enumeração de diretórios."""
    tag = exec_id.replace("/", "_")
    br = "k8s" if braco == "mentored" else braco
    win = base.TMP / f"estrat__{br}__{tag}__web_dir_enumeration.pcap"
    if not win.exists():
        return "", ""
    req = len(base.campos(win, "http.request", ["frame.number"]))
    ts = [float(x[0]) for x in base.campos(win, "http.time", ["http.time"]) if x and x[0]]
    return req, (round(1000 * st.median(ts), 3) if ts else "")


def carregar_a7():
    linhas = []
    for r in csv.DictReader(open(A7 / "a7_estrat_resultados.csv")):
        r = dict(r)
        r["braco"] = "mentored" if r["braco"] == "k8s" else r["braco"]
        linhas.append(r)
    return linhas


def tipos(r, e):
    return set(filter(None, (r.get(f"{e}_tipos") or "").split("|")))


def resumo(linhas):
    ataques = []
    for r in linhas:
        if r["ataque"] not in ataques:
            ataques.append(r["ataque"])
    recs = []
    for a in ataques:
        rs = [r for r in linhas if r["ataque"] == a and r.get("pacotes_janela") not in (None, "")]
        por = {b: [r for r in rs if r["braco"] == b] for b in BRACOS}
        val = {b: [float(r["pacotes_janela"]) for r in por[b]] for b in BRACOS}
        rec = {"ataque": a}
        for b in BRACOS:
            v = val[b]
            rec[f"n_{b}"] = len(v)
            if v:
                rec[b] = f"{st.median(v):.0f} [{min(v):.0f}–{max(v):.0f}]"
            if v and val["docker"] and st.median(val["docker"]) > 0 and b != "docker":
                rec[f"razao_{b}"] = round(st.median(v) / st.median(val["docker"]), 3)
            if b.startswith("ufrgs") and len(v) >= 3 and len(val["docker"]) >= 3:
                rec[f"p_{b}"] = est.mann_whitney_exato(val["docker"], v)[1]
        for e in ENGINES:
            rec[f"{e}_disparo"] = " | ".join(f"{sum(bool(r.get(e + '_tipos')) for r in por[b])}/{len(por[b])}"
                                             for b in BRACOS)
            sets = {b: set().union(*[tipos(r, e) for r in por[b]]) if por[b] else set() for b in BRACOS}
            for b in ("ufrgs-nos-distintos", "ufrgs-mesmo-no"):
                for ref in ("docker", "mentored"):
                    u = sets[b] | sets[ref]
                    if por[b] and por[ref]:
                        rec[f"{e}_jac_{b}_vs_{ref}"] = round(len(sets[b] & sets[ref]) / len(u), 2) if u else ""
            so = sets["ufrgs-nos-distintos"] - sets["docker"]
            if so:
                rec[f"{e}_so_ufrgs_nd"] = "|".join(sorted(so))
        if a == "web_dir_enumeration":
            for b in BRACOS:
                req = [float(r["http_req"]) for r in por[b] if r.get("http_req") not in (None, "")]
                tm = [float(r["http_time_ms"]) for r in por[b] if r.get("http_time_ms") not in (None, "")]
                if req:
                    rec[f"http_req_{b}"] = f"{st.median(req):.0f}"
                if tm:
                    rec[f"http_time_ms_{b}"] = f"{st.median(tm):.3f}"
        recs.append(rec)
    for b in ("ufrgs-nos-distintos", "ufrgs-mesmo-no"):
        idx = [i for i, r in enumerate(recs) if f"p_{b}" in r]
        for i, p in zip(idx, est.holm([recs[i][f"p_{b}"] for i in idx])):
            recs[i][f"p_holm_{b}"] = round(p, 4)
            recs[i][f"p_{b}"] = round(recs[i][f"p_{b}"], 4)
    cols = []
    for r in recs:
        cols += [k for k in r if k not in cols]
    with open(RESUMO, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(recs)
    print("\n=== Pacotes na janela: Docker | MENTORED | UFRGS nós distintos | UFRGS mesmo nó (razão sobre Docker) ===")
    for r in recs:
        print(f"{r['ataque']:28s} " + " | ".join(f"{r.get(b, '—'):>22s}" + (f" ({r.get('razao_' + b, '—')})" if b != 'docker' else '')
                                                for b in BRACOS))
        print(f"{'':28s} disparos s/su/z: {r['snort_disparo']} ; {r['suricata_disparo']} ; {r['zeek_disparo']}")
    print(f"[ufrgs] resumo em {RESUMO}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--incremental", action="store_true")
    ap.add_argument("--somente-resumo", action="store_true")
    a = ap.parse_args()
    ufrgs = list(csv.DictReader(open(OUT))) if ((a.incremental or a.somente_resumo) and OUT.exists()) else []
    if not a.somente_resumo:
        feitas = {r["exec"] for r in ufrgs}
        for braco, nome, exec_id, d in execucoes_ufrgs():
            if exec_id in feitas:
                continue
            print(f"[ufrgs] {braco} {exec_id}", flush=True)
            novas = est.analisar(braco, nome, exec_id, d)
            for r in novas:
                if r["ataque"] == "web_dir_enumeration" and not r.get("erro"):
                    r["http_req"], r["http_time_ms"] = http_resposta(braco, exec_id)
            ufrgs += novas
        cols = []
        for r in ufrgs:
            cols += [k for k in r if k not in cols]
        with open(OUT, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            w.writerows(ufrgs)
        print(f"[ufrgs] {len(ufrgs)} linhas em {OUT}")
    a7 = carregar_a7()
    for r in a7:  # P5: tempo de resposta também nos braços de referência (janelas já salvas pelo A7)
        if r["ataque"] == "web_dir_enumeration" and not r.get("erro"):
            r["http_req"], r["http_time_ms"] = http_resposta(r["braco"], r["exec"])
    resumo(a7 + ufrgs)


if __name__ == "__main__":
    main()
