#!/usr/bin/env python3
"""F2 do ponto 2 (PROPOSTA_CLUSTER_UFRGS.md): camada 2 com o MESMO ExperimentDefinition em Docker (bridge) e no cluster da UFRGS (enlace
VXLAN por par, alvo e atacante no mesmo nó).

Por execução e ataque, com a MESMA função `a7_estrat_analise.analisar` (janela pelas marcas do wrapper; 3 motores GT
v1 sobre a janela): pacotes na janela; quadros do protocolo do ataque (filtro abaixo); tipos disparados por motor; e
detecção CREDITADA pelo mapeamento confirmatório v1 (assinaturas mapeadas ao ataque + genéricas de família).
Referência: desfecho do B5 (campanha canônica) para o mesmo ataque nos níveis L1–L3, por motor.

Uso:  /usr/bin/python3 ufrgs_analise_l2.py [--incremental] [--somente-resumo]
"""
import argparse
import csv
import json
import statistics as st
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "a7_mentored"))
import a7_estrat_analise as est  # noqa: E402
sys.path.pop(0)
sys.path.insert(0, str(HERE))
import ufrgs_gerar_l2 as l2  # noqa: E402
sys.path.pop(0)
base = est.base

IDS = HERE.parents[1] / "analises" / "ids"
DOCKER = HERE / "execucoes" / "braco_docker_l2"
CLUSTER_UFRGS = HERE / "execucoes" / "braco_ufrgs_l2"
OUT = HERE / "ufrgs_l2_resultados.csv"
RESUMO = HERE / "ufrgs_l2_resumo.csv"
ENGINES = ("snort", "suricata", "zeek")
FILTRO = {"arp": "arp", "cdp": "cdp", "dhcp": "dhcp", "mld": "icmpv6.type==131 || icmpv6.type==143",
          "ns": "icmpv6.type==135", "ra": "icmpv6.type==134", "stpconf": "stp", "stptcn": "stp"}


def specs_de(nome):
    aid = nome.rsplit("-", 1)[-1]
    return l2.spec_l2({aid})


est.specs_de = specs_de  # analisar() resolve specs_de pelo módulo


def mapeamento():
    m = json.load(open(IDS / "mapeamento_confirmatorio_v1.json"))
    out = {}
    norm = lambda s: s.split(":", 1)[1] if s[:2] == "1:" else s  # noqa: E731
    for x in m["mappings"]:
        out.setdefault((x["attack_id"], x["engine"]), set()).add(norm(x["signature"]))
    for g in m["family_generic"]:
        for a in g["applies_to_attack_ids"]:
            out.setdefault((a, g["engine"]), set()).add(norm(g["signature"]))
    return out


def b5_referencia():
    ref = {}
    for r in csv.DictReader(open(IDS / "resultados_semanticos" / "b5_iotedu_confirmatorio" / "cobertura_por_tarefa.csv")):
        if r["base_attack"].startswith("net_") and r["level"] in ("L1", "L2", "L3"):
            k = (r["base_attack"], r["engine"])
            d, n = ref.get(k, (0, 0))
            ref[k] = (d + (r["mapped_outcome"] != "no_confirmed_detection"), n + 1)
    return ref


def execucoes():
    out = []
    for d in sorted(DOCKER.glob("*/r*")):
        if (d / "MENTORED_READY.txt").exists():
            out.append(("docker", d.parent.name, f"{d.parent.name}/{d.name}", d))
    for d in sorted(UFRGS.glob("*/*/r*")):
        if (d / "MENTORED_READY.txt").exists():
            out.append((f"ufrgs-{d.parent.name}", d.parent.parent.name, f"{d.parent.parent.name}/{d.parent.name}/{d.name}", d))
    return out


def resumo(linhas):
    mp, ref = mapeamento(), b5_referencia()
    bracos = sorted({r["braco"] for r in linhas}, key=lambda b: (b != "docker", b))
    recs = []
    for sp in l2.L2:
        a = sp["cat"]
        rs = [r for r in linhas if r["ataque"] == a and r.get("pacotes_janela") not in (None, "")]
        rec = {"ataque": a}
        for b in bracos:
            rb = [r for r in rs if r["braco"] == b]
            for campo in ("pacotes_janela", "quadros_ataque"):
                v = [float(r[campo]) for r in rb if r.get(campo) not in (None, "")]
                if v:
                    rec[f"{campo}_{b}"] = f"{st.median(v):.0f} [{min(v):.0f}–{max(v):.0f}]"
            for e in ENGINES:
                cred = mp.get((a, e), set())
                disp = sum(bool(r.get(f"{e}_tipos")) for r in rb)
                hit = sum(bool(set(filter(None, r.get(f"{e}_tipos", "").split("|"))) & cred) for r in rb)
                rec[f"{e}_{b}"] = f"disparo {disp}/{len(rb)}; creditada {hit}/{len(rb)}"
        for e in ENGINES:
            d, n = ref.get((a, e), (0, 0))
            rec[f"{e}_b5_L1L3"] = f"{d}/{n}"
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
        for b in bracos:
            print(f"  {b:20s} pacotes={r.get('pacotes_janela_' + b, '—'):>22s} quadros do ataque={r.get('quadros_ataque_' + b, '—'):>22s}")
            print(f"  {'':20s} " + " | ".join(f"{e}: {r.get(e + '_' + b, '—')}" for e in ENGINES))
        print(f"  {'B5 (L1–L3, detecção)':20s} " + " | ".join(f"{e}: {r[e + '_b5_L1L3']}" for e in ENGINES))
    print(f"\n[l2] resumo em {RESUMO}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--incremental", action="store_true")
    ap.add_argument("--somente-resumo", action="store_true")
    a = ap.parse_args()
    linhas = list(csv.DictReader(open(OUT))) if ((a.incremental or a.somente_resumo) and OUT.exists()) else []
    if not a.somente_resumo:
        feitas = {r["exec"] for r in linhas}
        for braco, nome, exec_id, d in execucoes():
            if exec_id in feitas:
                continue
            print(f"[l2] {braco} {exec_id}", flush=True)
            for r in est.analisar(braco, nome, exec_id, d):
                if not r.get("erro"):
                    aid = nome.rsplit("-", 1)[-1]
                    win = base.TMP / f"estrat__{braco}__{exec_id.replace('/', '_')}__{r['ataque']}.pcap"
                    r["quadros_ataque"] = len(base.campos(win, FILTRO[aid], ["frame.number"]))
                linhas.append(r)
        cols = []
        for r in linhas:
            cols += [k for k in r if k not in cols]
        with open(OUT, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            w.writerows(linhas)
        print(f"[l2] {len(linhas)} linhas em {OUT}")
    resumo(linhas)


if __name__ == "__main__":
    main()
