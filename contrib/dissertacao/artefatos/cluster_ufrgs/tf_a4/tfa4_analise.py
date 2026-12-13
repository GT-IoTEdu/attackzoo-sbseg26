#!/usr/bin/env python3
"""TF-A4 — análise (pré-registro: PROPOSTA_TF_A4.md).

Por execução (../execucoes/tfa4/<modo>/rN e, como referência, ../execucoes/tf_a4_local/):
  * captura do lado do pod do atacante (atk-lado-pod.pcap) e do alvo (alvo-web.pcap): segmentos de dados de cada
    lado e ACKs puros (sem dados, sem SYN/FIN/RST) do cliente e do servidor;
  * ss.txt: amostras de `ss -tin` (conexões, linhas com `qack:`, valores de `ato:`);
  * observa.txt: kernel, GRO/GSO/TSO da eth0, rotas com quickack.
Saída: tfa4_resultados.csv (nesta pasta) e o resumo no terminal.
Uso:  /usr/bin/python3 tfa4_analise.py [--runs DIR] [--saida CSV]
      (padrão: ../execucoes/tfa4 e tfa4_resultados.csv; o ensaio local usa --runs ../execucoes/tfa4_ensaio)
"""
import argparse
import csv
import glob
import json
import re
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE.parent / "execucoes" / "tfa4"
LOCAL = HERE.parent / "execucoes" / "tf_a4_local" / "resultado.csv"
OUT = HERE / "tfa4_resultados.csv"
F = "tcp && !(tcp.flags.syn==1) && !(tcp.flags.fin==1) && !(tcp.flags.reset==1)"


def contar(pcap, srv_ip):
    out = subprocess.run(["tshark", "-r", str(pcap), "-Y", F, "-T", "fields", "-e", "ip.src", "-e", "tcp.len"],
                         capture_output=True, text=True, timeout=600).stdout
    r = {"dados_cli": 0, "dados_srv": 0, "ack_puro_cli": 0, "ack_puro_srv": 0}
    for ln in out.splitlines():
        p = ln.split("\t")
        if len(p) < 2 or not p[0]:
            continue
        lado = "srv" if p[0] == srv_ip else "cli"
        r[("dados_" if int(p[1] or 0) > 0 else "ack_puro_") + lado] += 1
    return r


def achar(d, nome):
    h = sorted(glob.glob(str(d / "**" / nome), recursive=True))
    return Path(h[0]) if h else None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", type=Path, default=RUNS)
    ap.add_argument("--saida", type=Path, default=OUT)
    a = ap.parse_args()
    rows = []
    for d in sorted(a.runs.glob("*/r*")):
        if not (d / "MENTORED_READY.txt").exists():
            continue
        ipl = json.load(open(d / "MENTORED_IP_LIST.json"))
        srv = ipl["alvo-web"][0][0][0]
        rec = {"modo": d.parent.name, "rep": d.name}
        for lado, nome in (("pod_atk", "atk-lado-pod.pcap"), ("alvo", "alvo-web.pcap")):
            p = achar(d, nome)
            if p:
                rec.update({f"{k}_{lado}": v for k, v in contar(p, srv).items()})
        ss = achar(d, "ss.txt")
        if ss:
            t = ss.read_text(errors="replace")
            rec["ss_amostras"] = t.count("\nT ") + t.startswith("T ")
            rec["ss_qack"] = t.count("qack:")
            rec["ss_ato"] = "|".join(sorted(set(re.findall(r"ato:(\d+)", t)))[:8])
        ob = achar(d, "observa.txt")
        if ob:
            t = ob.read_text(errors="replace")
            m = re.search(r"kernel (\S+)", t)
            rec["kernel"] = m.group(1) if m else ""
            for k in ("generic-receive-offload", "generic-segmentation-offload", "tcp-segmentation-offload"):
                m = re.search(rf"{k}: (\S+)", t)
                rec[k] = m.group(1) if m else ""
            rec["rotas_quickack"] = t.count("quickack 1")
        rows.append(rec)
    if rows:
        cols = list(dict.fromkeys(k for r in rows for k in r))
        with open(a.saida, "w", newline="") as h:
            w = csv.DictWriter(h, fieldnames=cols, lineterminator="\n")
            w.writeheader(); w.writerows(rows)
    for r in rows:
        print(json.dumps(r, ensure_ascii=False))
    if LOCAL.exists():
        print("--- referência local (Docker, kernel do hospedeiro)")
        for r in csv.DictReader(open(LOCAL)):
            print({k: r[k] for k in r if k in ("condicao", "rep", "dados_cli", "dados_srv", "ack_puro_cli",
                                               "ack_puro_srv", "ss_linhas_qack", "ss_ato")})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
