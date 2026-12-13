#!/usr/bin/env python3
"""TF-A4, teste preliminar local (exploratório): o excesso de ACKs puros do cliente no cluster da UFRGS é
reproduzido no Docker local (kernel 6.8) quando o atacante é forçado a confirmar de imediato (quickack)?

Desenho: varredura web (nikto, `attack-web-simple-scanner`) contra `server-http-server` na rede isolada `a6-net`,
duas condições × N repetições:
  padrao  — pilha TCP sem alteração (ACK atrasado do kernel);
  quickack — rota da sub-rede no namespace do atacante com `quickack 1` (ACK imediato a cada segmento).
O namespace do atacante pertence a um contêiner auxiliar netshoot (que ajusta a rota e captura); o atacante entra
nele com --network container:. Mede, na captura do lado do atacante: segmentos de dados de cada lado e ACKs puros
do cliente (sem dados, sem SYN/FIN/RST). Referência (CLUSTER_UFRGS_RESULTADO.md): Docker ~1.000 ACKs puros do cliente para
22.026 segmentos de dados; cluster da UFRGS 15.416–19.282.

Uso:  python3 tf_a4_local_quickack.py [--reps 2]      saída: execucoes/tf_a4_local/ (fora do git)
"""
import argparse
import csv
import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "execucoes" / "tf_a4_local"
NET = "a6-net"
SRV, NS, ATK = "tfa4-srv", "tfa4-ns", "tfa4-atk"
IMG_SRV = "server-http-server:latest"
IMG_ATK = "attack-web-simple-scanner:latest"
IMG_NS = "nicolaka/netshoot:v0.13"
DUR = 30


def sh(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def ip_of(name):
    return sh(["docker", "inspect", "-f", '{{(index .NetworkSettings.Networks "' + NET + '").IPAddress}}',
               name]).stdout.strip()


def limpar():
    for c in (ATK, NS, SRV):
        sh(["docker", "rm", "-f", c])


def contar(pcap: Path, srv_ip: str) -> dict:
    f = ("tcp && !(tcp.flags.syn==1) && !(tcp.flags.fin==1) && !(tcp.flags.reset==1)")
    out = sh(["tshark", "-r", str(pcap), "-Y", f, "-T", "fields", "-e", "ip.src", "-e", "tcp.len"], timeout=300).stdout
    r = {"dados_cli": 0, "dados_srv": 0, "ack_puro_cli": 0, "ack_puro_srv": 0}
    for ln in out.splitlines():
        p = ln.split("\t")
        if len(p) < 2:
            continue
        lado = "srv" if p[0] == srv_ip else "cli"
        if int(p[1] or 0) > 0:
            r[f"dados_{lado}"] += 1
        else:
            r[f"ack_puro_{lado}"] += 1
    return r


def rodada(cond: str, rep: int) -> dict:
    limpar()
    OUT.mkdir(parents=True, exist_ok=True)
    sh(["docker", "run", "-d", "--name", SRV, "--network", NET, IMG_SRV])
    time.sleep(3)
    sip = ip_of(SRV)
    sh(["docker", "run", "-d", "--name", NS, "--network", NET, "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
        "-v", f"{OUT}:/out", IMG_NS, "sleep", "600"])
    for _ in range(60):  # o servidor (DVWA) leva de 5 a 10 s para responder
        cod = sh(["docker", "exec", NS, "curl", "-s", "-m", "2", "-o", "/dev/null", "-w", "%{http_code}",
                  f"http://{sip}:80/"]).stdout.strip()
        if cod not in ("", "000"):
            break
        time.sleep(1)
    if cond == "quickack":
        for linha in sh(["docker", "exec", NS, "ip", "route", "show"]).stdout.strip().splitlines():
            sh(["docker", "exec", NS, "ip", "route", "change", *linha.split(), "quickack", "1"])
    rota_final = sh(["docker", "exec", NS, "ip", "route"]).stdout
    pcap = f"web_{cond}_r{rep}.pcap"
    sh(["docker", "exec", "-d", NS, "tcpdump", "-i", "eth0", "-U", "-s", "128", "-w", f"/out/{pcap}"])
    ssf = f"ss_{cond}_r{rep}.txt"
    sh(["docker", "exec", "-d", NS, "sh", "-c",
        f"while :; do echo T `date +%s.%N`; ss -tin state established; sleep 0.2; done > /out/{ssf}"])
    time.sleep(1)
    t0 = time.time()
    sh(["docker", "run", "-d", "--name", ATK, f"--network=container:{NS}", IMG_ATK, sip, "80"])
    while time.time() - t0 < DUR:  # mesma janela do A6 (30 s); depois o atacante é removido
        if sh(["docker", "inspect", "-f", "{{.State.Running}}", ATK]).stdout.strip() != "true":
            break
        time.sleep(1)
    sh(["docker", "rm", "-f", ATK])
    dur = time.time() - t0
    time.sleep(2)
    sh(["docker", "exec", NS, "pkill", "tcpdump"])
    time.sleep(1)
    sh(["docker", "exec", NS, "pkill", "-f", "ss -tin"])
    txt = (OUT / ssf).read_text(errors="replace") if (OUT / ssf).exists() else ""
    amostras = [b for b in txt.split("\nT ")[1:]]
    conns = sum(b.count("\testab") + b.count(" ESTAB") for b in amostras)
    qack = sum(b.count("qack:") for b in amostras)
    res = {"condicao": cond, "rep": rep, "duracao_s": round(dur, 1), "rota": rota_final.strip().replace("\n", " | "),
           **contar(OUT / pcap, sip), "ss_amostras": len(amostras), "ss_linhas_qack": qack,
           "ss_ato": sorted(set(__import__("re").findall(r"ato:(\d+)", txt)))[:6]}
    limpar()
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=2)
    a = ap.parse_args()
    rows = []
    try:
        for rep in range(1, a.reps + 1):
            for cond in ("padrao", "quickack"):
                r = rodada(cond, rep)
                rows.append(r)
                print(json.dumps(r, ensure_ascii=False), flush=True)
    finally:
        limpar()
    with open(OUT / "resultado.csv", "w", newline="") as h:
        w = csv.DictWriter(h, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader(); w.writerows(rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())
