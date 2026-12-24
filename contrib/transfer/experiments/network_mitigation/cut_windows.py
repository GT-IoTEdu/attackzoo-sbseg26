#!/usr/bin/env python3
"""Fase 2 do item 3 (PREREG_C2ST_PHASE2.md): recorte das janelas de ataque da sessão 2 do braço Docker.

Mesma regra do braço Docker da sessão 1 (dissertacao/artefatos/a7_mentored/a7_estrat_analise.py, função analisar):
janela = [início registrado pelo atacante − 1 s, início + teto + 2 s] sobre a captura do alvo, recortada com tshark
por frame.time_epoch. Reaproveita, sem alterar, as funções do A7 (specs_de, marcas, achar, ip_eth0). Não roda os
motores de IDS (não fazem parte desta análise).

Entrada: --fonte BRAÇO=DIR, com DIR/<nome-do-yaml>/rN/ (saída do simulate_mentored_network.py). Repetível.
Saída:   <saida>/estrat__<braço>__<nome-do-yaml>_rN__<ataque>.pcap (mesmo padrão de nomes da sessão 1)
         <saida>/window_status.csv (uma linha por janela: pacotes, pacotes do atacante, erro)

Uso: /usr/bin/python3 -I cut_windows.py --fonte docker-s2=runs/docker-s2 [...] --saida windows
Retomável: janelas já existentes com status registrado são puladas.
"""
import argparse
import csv
import json
import sys
from pathlib import Path

A7 = Path("/home/leonardo/claude-projects/dissertacao/artefatos/a7_mentored")
sys.path.insert(0, str(A7))
import a7_estrat_analise as estrat  # noqa: E402  (specs_de; importa a7_analise como base)
base = estrat.base
sys.path.pop(0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fonte", action="append", required=True, help="BRAÇO=DIR")
    ap.add_argument("--saida", required=True)
    a = ap.parse_args()
    out = Path(a.saida).resolve()
    out.mkdir(parents=True, exist_ok=True)
    st = out / "window_status.csv"
    feitos = {r["janela"] for r in csv.DictReader(open(st))} if st.exists() else set()
    campos = ["braco", "yaml", "rodada", "ataque", "janela", "inicio", "teto_s", "pacotes", "pacotes_atacante", "erro"]
    novo = not st.exists()
    with open(st, "a", newline="") as h:
        w = csv.DictWriter(h, fieldnames=campos, lineterminator="\n")
        if novo:
            w.writeheader()
        for f in a.fonte:
            braco, _, d = f.partition("=")
            for rdir in sorted(Path(d).resolve().glob("*/r*")):
                if not (rdir / "MENTORED_READY.txt").exists():
                    continue
                nome, rod = rdir.parent.name, rdir.name
                iplist = json.load(open(rdir / "MENTORED_IP_LIST.json"))
                for sp in estrat.specs_de(nome):
                    aid, cat = sp["aid"], sp["cat"]
                    win = out / f"estrat__{braco}__{nome}_{rod}__{cat}.pcap"
                    if win.name in feitos:
                        continue
                    row = {"braco": braco, "yaml": nome, "rodada": rod, "ataque": cat, "janela": win.name,
                           "teto_s": sp["teto"], "erro": ""}
                    m = base.marcas(base.achar(rdir, f"atk-{aid}", "a7_marcas.txt"))
                    pcap = base.achar(rdir, f"alvo-{aid}", f"alvo-{aid}.pcap")
                    if "inicio" not in m or not pcap:
                        row["erro"] = "sem_inicio" if "inicio" not in m else "sem_pcap"
                    else:
                        jan = (m["inicio"] - 1, m["inicio"] + sp["teto"] + 2)
                        base.sh(["tshark", "-r", str(pcap), "-Y",
                                 f"frame.time_epoch>={jan[0]} && frame.time_epoch<={jan[1]}", "-w", str(win)])
                        atk = base.ip_eth0(iplist, f"atk-{aid}")
                        row.update({"inicio": m["inicio"],
                                    "pacotes": len(base.campos(win, "frame", ["frame.number"])),
                                    "pacotes_atacante": len(base.campos(win, f"ip.addr=={atk}", ["frame.number"]))})
                    w.writerow(row); h.flush()
                    print(f"{braco} {nome} {rod} {cat:26s} pacotes={row.get('pacotes', '')} {row['erro']}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
