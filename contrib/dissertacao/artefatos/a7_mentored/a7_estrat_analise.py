#!/usr/bin/env python3
"""A7 / A2–A3 — contêineres × cluster Kubernetes, ataque a ataque, com o MESMO YAML nos dois braços.

Braço Docker: simular_mentored.py (bridge num hospedeiro único), saídas em
  execucoes/braco_docker/<nome-do-yaml>/rN/
Braço Kubernetes: pacotes .tar.gz baixados do MENTORED (GO-GO, mesmo sítio), em execucoes/piloto/

Cobre os YAMLs a7-estrat-{a,b}-go-go (10 ataques novos) e a7-piloto-go-go (os 6 do piloto).
Por execução e ataque: janela [início − 1, início + teto + 2] (teto do gerador), pacotes na janela,
pacotes de/para o atacante e os 3 motores GT v1 (a6_driver.run_engine; tipos sem Notice::ACTION_*).
Por ataque: mediana [mín–máx] em cada braço, razão k8s/Docker, Mann–Whitney exato bilateral (5×5:
p mínimo 0,008) com correção de Holm; disparo de assinaturas por execução; Jaccard dos conjuntos de tipos.

Uso:
  /usr/bin/python3 a7_estrat_analise.py                      # usa os caminhos padrão
  /usr/bin/python3 a7_estrat_analise.py --somente-resumo     # recalcula a partir do CSV
"""
import argparse
import csv
import itertools
import json
import re
import statistics as st
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import a7_analise as base        # noqa: E402  (extrair, achar, ip_eth0, marcas, campos, tipos, TMP, a6_driver)
import a7_gerar_yamls as ger     # noqa: E402  (especificações: aid, cat, teto)
sys.path.pop(0)

DOCKER = HERE / "execucoes" / "braco_docker"
K8S = HERE / "execucoes" / "piloto"
OUT = HERE / "a7_estrat_resultados.csv"
RESUMO = HERE / "a7_estrat_resumo.csv"
ENGINES = ("snort", "suricata", "zeek")


def specs_de(nome_yaml):
    m = re.match(r"a7-(piloto|estrat-([ab]))-([a-z]+-[a-z]+)$", nome_yaml)
    if not m:
        return None
    return ger.spec_piloto() if m.group(1) == "piloto" else ger.spec_estrat(m.group(2))


def execucoes():
    """(braço, nome_yaml, exec_id, dir) para todas as execuções GO-GO relevantes."""
    out = []
    for d in sorted(DOCKER.glob("*/r*")):
        if (d / "MENTORED_READY.txt").exists():
            out.append(("docker", d.parent.name, f"{d.parent.name}/{d.name}", d))
    for tgz in sorted(K8S.glob("*.tar.gz")):
        exec_id = re.sub(r"\D", "", tgz.name)
        if exec_id in base.EXCLUIR:
            continue
        d = base.extrair(tgz)
        nome = None
        for y in d.glob("EXPERIMENT_DEFINITION_EXECUTION_*.yaml"):
            m = re.search(r"name:\s*(a7-(?:piloto|estrat-[ab])-[a-z]+-[a-z]+)", y.read_text())
            nome = m.group(1) if m else None
        if nome and nome.endswith("-go-go"):
            out.append(("k8s", nome, exec_id, d))
    return out


def analisar(braco, nome, exec_id, d):
    ready = int(open(d / "MENTORED_READY.txt").read().strip())
    iplist = json.load(open(d / "MENTORED_IP_LIST.json"))
    linhas = []
    for sp in specs_de(nome):
        aid = sp["aid"]
        row = {"braco": braco, "yaml": nome, "exec": exec_id, "ataque": sp["cat"], "teto_s": sp["teto"]}
        m = base.marcas(base.achar(d, f"atk-{aid}", "a7_marcas.txt"))
        pcap = base.achar(d, f"alvo-{aid}", f"alvo-{aid}.pcap")
        atk = base.ip_eth0(iplist, f"atk-{aid}")
        row.update({"inicio_rel_t0": (m["inicio"] - ready) if "inicio" in m else "", "rc": m.get("rc", ""),
                    "pulado": "pulado" in m})
        if "inicio" not in m or not pcap:
            row["erro"] = "sem_inicio" if "inicio" not in m else "sem_pcap"
            linhas.append(row)
            print(f"  [{braco} {exec_id}] {sp['cat']:24s} ERRO {row['erro']}", flush=True)
            continue
        jan = (m["inicio"] - 1, m["inicio"] + sp["teto"] + 2)
        tag = exec_id.replace("/", "_")
        win = base.TMP / f"estrat__{braco}__{tag}__{sp['cat']}.pcap"
        win.parent.mkdir(parents=True, exist_ok=True)
        base.sh(["tshark", "-r", str(pcap), "-Y", f"frame.time_epoch>={jan[0]} && frame.time_epoch<={jan[1]}",
                 "-w", str(win)])
        row["pacotes_janela"] = len(base.campos(win, "frame", ["frame.number"]))
        row["pacotes_atacante"] = len(base.campos(win, f"ip.addr=={atk}", ["frame.number"]))
        for e in ENGINES:
            row[f"{e}_tipos"] = "|".join(sorted(base.tipos(base.a6_driver.run_engine(e, win.resolve()))))
        linhas.append(row)
        print(f"  [{braco} {exec_id}] {sp['cat']:24s} pacotes={row['pacotes_janela']:>8} "
              f"atk={row['pacotes_atacante']:>8} disparou={','.join(e for e in ENGINES if row[e + '_tipos']) or '-'}",
              flush=True)
    return linhas


def mann_whitney_exato(x, y):
    """U de Mann–Whitney com p bilateral exato por enumeração (ranks médios em empates)."""
    dados = sorted((v, i) for i, v in enumerate(list(x) + list(y)))
    ranks = [0.0] * len(dados)
    i = 0
    while i < len(dados):
        j = i
        while j + 1 < len(dados) and dados[j + 1][0] == dados[i][0]:
            j += 1
        for k in range(i, j + 1):
            ranks[dados[k][1]] = (i + j) / 2 + 1
        i = j + 1
    n, todos = len(x), ranks
    obs = sum(todos[:n])
    esperado = n * (len(todos) + 1) / 2
    combos = list(itertools.combinations(range(len(todos)), n))
    extremos = sum(1 for c in combos if abs(sum(todos[k] for k in c) - esperado) >= abs(obs - esperado) - 1e-9)
    return obs - n * (n + 1) / 2, extremos / len(combos)


def holm(ps):
    ordem = sorted(range(len(ps)), key=lambda i: ps[i])
    adj, acum = [0.0] * len(ps), 0.0
    for r, i in enumerate(ordem):
        acum = max(acum, min(1.0, (len(ps) - r) * ps[i]))
        adj[i] = acum
    return adj


def resumo(linhas):
    ataques = []
    for r in linhas:
        if r["ataque"] not in ataques:
            ataques.append(r["ataque"])
    recs = []
    for a in ataques:
        rs = [r for r in linhas if r["ataque"] == a and r.get("pacotes_janela") not in (None, "")]
        x = [float(r["pacotes_janela"]) for r in rs if r["braco"] == "docker"]
        y = [float(r["pacotes_janela"]) for r in rs if r["braco"] == "k8s"]
        rec = {"ataque": a, "n_docker": len(x), "n_k8s": len(y)}
        if x:
            rec["docker"] = f"{st.median(x):.0f} [{min(x):.0f}–{max(x):.0f}]"
        if y:
            rec["k8s"] = f"{st.median(y):.0f} [{min(y):.0f}–{max(y):.0f}]"
        if x and y and st.median(x) > 0:
            rec["razao_k8s_docker"] = round(st.median(y) / st.median(x), 3)
        if len(x) >= 3 and len(y) >= 3:
            rec["U"], rec["p_exato"] = mann_whitney_exato(x, y)
        for e in ENGINES:
            sx = set().union(*[set(filter(None, r[f"{e}_tipos"].split("|"))) for r in rs if r["braco"] == "docker"]) if x else set()
            sy = set().union(*[set(filter(None, r[f"{e}_tipos"].split("|"))) for r in rs if r["braco"] == "k8s"]) if y else set()
            rec[f"{e}_disparo"] = (f"{sum(bool(r[e + '_tipos']) for r in rs if r['braco'] == 'docker')}/{len(x)} × "
                                   f"{sum(bool(r[e + '_tipos']) for r in rs if r['braco'] == 'k8s')}/{len(y)}")
            rec[f"{e}_jaccard"] = round(len(sx & sy) / len(sx | sy), 2) if (sx | sy) else ""
        recs.append(rec)
    com_p = [i for i, r in enumerate(recs) if "p_exato" in r]
    for i, p in zip(com_p, holm([recs[i]["p_exato"] for i in com_p])):
        recs[i]["p_holm"] = round(p, 4)
        recs[i]["p_exato"] = round(recs[i]["p_exato"], 4)
    cols = []
    for r in recs:
        cols += [k for k in r if k not in cols]
    with open(RESUMO, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(recs)
    print("\n=== Docker × Kubernetes (GO-GO), por ataque ===")
    for r in recs:
        print(f"{r['ataque']:28s} docker={r.get('docker', '—'):>24s} k8s={r.get('k8s', '—'):>24s} "
              f"razão={r.get('razao_k8s_docker', '—')!s:>6} p={r.get('p_exato', '—')!s:>6} p_holm={r.get('p_holm', '—')!s:>6} "
              f"disparo(s/su/z)={r['snort_disparo']}; {r['suricata_disparo']}; {r['zeek_disparo']} "
              f"jac={r['snort_jaccard']}/{r['suricata_jaccard']}/{r['zeek_jaccard']}")
    print(f"[a7-estrat] resumo em {RESUMO}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--somente-resumo", action="store_true")
    ap.add_argument("--incremental", action="store_true", help="reaproveita do CSV as execuções já analisadas")
    a = ap.parse_args()
    if a.somente_resumo:
        linhas = list(csv.DictReader(open(OUT)))
    else:
        linhas = list(csv.DictReader(open(OUT))) if (a.incremental and OUT.exists()) else []
        feitas = {(r["braco"], r["exec"]) for r in linhas}
        for braco, nome, exec_id, d in execucoes():
            if (braco, exec_id) in feitas:
                continue
            print(f"[a7-estrat] {braco} {nome} {exec_id}")
            linhas += analisar(braco, nome, exec_id, d)
        cols = []
        for r in linhas:
            cols += [k for k in r if k not in cols]
        with open(OUT, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            w.writerows(linhas)
        print(f"[a7-estrat] {len(linhas)} linhas em {OUT}")
    resumo(linhas)


if __name__ == "__main__":
    main()
