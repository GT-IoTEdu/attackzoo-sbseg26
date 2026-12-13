#!/usr/bin/env python3
"""TF-A2b — análise da camada 2 entre sítios no MENTORED (pré-registro: PROPOSTA_A7_L2.md).

Braços:
  docker-sim  : a7l2-go-go no simulador local (bridge; mesmo teto de 10 Mbit/s no atacante), execucoes/simulacao_l2/rN/
  k8s-go-go   : pacotes .tar.gz do MENTORED com a definição a7l2-go-go   } em execucoes/l2/
  k8s-rs-go   : idem, a7l2-rs-go                                         }
  (o piloto a7l2-00-enlace é lido só para o estado do enlace)
Por execução e ataque, a mesma função da F2 (`a7_estrat_analise.analisar`: janela pelas marcas do wrapper; 3 motores
GT v1) mais: quadros do protocolo do ataque na janela (filtros da F2) e o estado do enlace (enlace.txt dos dois pods).
Detecção creditada pelo mapeamento confirmatório v1 (mesma função da F2). Referência: F2 (ufrgs_l2_resultados.csv).

Uso:  /usr/bin/python3 a7l2_analise.py [--somente-resumo]
"""
import argparse
import csv
import glob
import re
import statistics as st
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import a7_estrat_analise as est  # noqa: E402
import a7l2_gerar_yamls as gen  # noqa: E402
sys.path.insert(0, str(HERE.parent / "cluster_ufrgs"))
import ufrgs_analise_l2 as f2a  # noqa: E402
base = est.base

SIM = HERE / "execucoes" / "simulacao_l2"
K8S = HERE / "execucoes" / "l2"
OUT = HERE / "a7l2_resultados.csv"
RESUMO = HERE / "a7l2_resumo.csv"
F2 = HERE.parent / "cluster_ufrgs" / "ufrgs_l2_resultados.csv"
ENGINES = ("snort", "suricata", "zeek")
# Coleta 588–597 (11/12) descartada: o auxiliar só reconhecia a interface `vx1-*`, e a plataforma numera uma por link
# (`vx1`…`vx8`); só o par do ARP teve enlace. Pacotes mantidos em execucoes/l2/ como registro (PROPOSTA_A7_L2.md).
EXCLUIR = {str(n) for n in range(588, 598)}


def specs_de(nome):
    if nome == "a7l2-00-enlace":
        return gen.specs({"arp"})
    if re.fullmatch(r"a7l2-[a-z]+-[a-z]+", nome):
        return gen.specs()
    return None


est.specs_de = specs_de


def estado_enlace(d, na):
    hits = sorted(glob.glob(str(d / na / "**" / "enlace.txt"), recursive=True))
    if not hits:
        return "sem_registro", ""
    t = open(hits[0], errors="replace").read()
    # Auxiliar simétrico (a partir do 598): interface-marcador `enlace-ok` e `eth0` = vxlan id 99 ponto a ponto.
    # Pilotos 582–584 (auxiliar anterior): `vx1-* -> eth0`.
    ok = ("enlace-ok:" in t and re.search(r"eth0: .*vxlan id 99 ", t) is not None) or ("vx1-" in t and "-> eth0" in t)
    m = re.search(r"(\d+) packets transmitted, (\d+) received", t)
    return ("vxlan" if ok else "sem_vxlan"), (f"{m.group(2)}/{m.group(1)}" if m else "")


def execucoes():
    out = []
    for d in sorted(SIM.glob("r*")):
        if (d / "MENTORED_READY.txt").exists():
            out.append(("docker-sim", "a7l2-go-go", f"sim/{d.name}", d))
    for tgz in sorted(K8S.glob("*.tar.gz")):
        m_id = re.search(r"(\d+)\.tar\.gz$", tgz.name)   # experiment_NNN / mentored_<nome>_NNN
        exec_id = m_id.group(1) if m_id else tgz.name
        if exec_id in EXCLUIR:
            continue
        d = base.extrair(tgz)
        nome = None
        for y in d.glob("EXPERIMENT_DEFINITION_EXECUTION_*.yaml"):
            m = re.search(r"name:\s*(a7l2-[a-z0-9]+-[a-z]+)", y.read_text())
            nome = m.group(1) if m else None
        if nome:
            braco = "k8s-piloto" if nome == "a7l2-00-enlace" else f"k8s-{nome[len('a7l2-'):]}"
            out.append((braco, nome, exec_id, d))
    return out


def analisar_todas(linhas):
    feitas = {r["exec"] for r in linhas}
    for braco, nome, exec_id, d in execucoes():
        if exec_id in feitas:
            continue
        print(f"[a7l2] {braco} {exec_id}", flush=True)
        for r in est.analisar(braco, nome, exec_id, d):
            aid = next(sp["aid"] for sp in gen.specs() if sp["cat"] == r["ataque"])
            r["enlace_alvo"], _ = estado_enlace(d, f"alvo-{aid}")
            r["enlace_atk"], r["ping_par"] = estado_enlace(d, f"atk-{aid}")
            if not r.get("erro"):
                win = base.TMP / f"estrat__{braco}__{exec_id.replace('/', '_')}__{r['ataque']}.pcap"
                r["quadros_ataque"] = len(base.campos(win, f2a.FILTRO[aid], ["frame.number"]))
            linhas.append(r)
    return linhas


def resumo(linhas):
    mp = f2a.mapeamento()
    ref = list(csv.DictReader(open(F2))) if F2.exists() else []
    bracos = ["docker-sim", "k8s-go-go", "k8s-rs-go"]
    recs = []
    for sp in gen.specs():
        a = sp["cat"]
        rec = {"ataque": a}
        for b, rows in [(b, [r for r in linhas if r["braco"] == b and r["ataque"] == a]) for b in bracos] + \
                       [(f"f2-{b}", [r for r in ref if r["braco"] == b and r["ataque"] == a])
                        for b in ("docker", "ufrgs-mesmo-no")]:
            v = [float(r["quadros_ataque"]) for r in rows if r.get("quadros_ataque") not in (None, "")]
            if v:
                rec[f"quadros_{b}"] = f"{st.median(v):.0f} [{min(v):.0f}–{max(v):.0f}]"
            enl = sorted({r.get("enlace_alvo", "") for r in rows} - {""})
            if enl:
                rec[f"enlace_{b}"] = "/".join(enl)
            for e in ENGINES:
                cred = mp.get((a, e), set())
                ok = [r for r in rows if not r.get("erro")]
                disp = sum(bool(r.get(f"{e}_tipos")) for r in ok)
                hit = sum(bool(set(filter(None, r.get(f"{e}_tipos", "").split("|"))) & cred) for r in ok)
                if ok:
                    rec[f"{e}_{b}"] = f"disparo {disp}/{len(ok)}; creditada {hit}/{len(ok)}"
        recs.append(rec)
    cols = []
    for r in recs:
        cols += [k for k in r if k not in cols]
    with open(RESUMO, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(recs)
    for r in recs:
        print(f"\n{r['ataque']}")
        for b in bracos + ["f2-docker", "f2-ufrgs-mesmo-no"]:
            if f"quadros_{b}" in r or f"snort_{b}" in r:
                print(f"  {b:17s} quadros={r.get('quadros_' + b, '—'):>24s} enlace={r.get('enlace_' + b, '—'):8s} "
                      + " | ".join(f"{e}: {r.get(e + '_' + b, '—')}" for e in ENGINES))
    print(f"\n[a7l2] resumo em {RESUMO}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--somente-resumo", action="store_true")
    a = ap.parse_args()
    linhas = list(csv.DictReader(open(OUT))) if OUT.exists() else []
    if not a.somente_resumo:
        linhas = analisar_todas(linhas)
        cols = []
        for r in linhas:
            cols += [k for k in r if k not in cols]
        with open(OUT, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            w.writerows(linhas)
        print(f"[a7l2] {len(linhas)} linhas em {OUT}")
    resumo(linhas)


if __name__ == "__main__":
    main()
