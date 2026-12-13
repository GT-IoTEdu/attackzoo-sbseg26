#!/usr/bin/env python3
"""Ponto 2: decomposição dos quadros TCP por ambiente (Docker, MENTORED, UFRGS nos dois posicionamentos).

Para cada janela já salva pela análise (a7_mentored/execucoes/analise/estrat__<braço>__<exec>__<ataque>.pcap) dos
ataques TCP de requisição-resposta: conexões (SYN do cliente), segmentos com dados por sentido e ACKs puros por
sentido. Testa se a diferença de volume entre ambientes está só nos ACKs (aplicação idêntica).

Uso:  /usr/bin/python3 ufrgs_acks.py    -> ufrgs_acks.csv + resumo por ataque × braço
"""
import csv
import glob
import re
import statistics as st
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
TMP = HERE.parent / "a7_mentored" / "execucoes" / "analise"
OUT = HERE / "ufrgs_acks.csv"
TCP = ("recon_web_simple_scanner", "web_dir_enumeration", "web_sql_injection", "recon_smb_enum", "bf_ssh", "bf_telnet",
       "iot_mqtt_bruteforce", "iot_mqtt_publisher", "dos_http_slowloris")
BRACO = {"docker": "docker", "k8s": "mentored", "ufrgs-nos-distintos": "ufrgs-nos-distintos", "ufrgs-mesmo-no": "ufrgs-mesmo-no"}


def decompor(pcap, porta_srv):
    r = subprocess.run(["tshark", "-r", pcap, "-Y", "tcp", "-T", "fields", "-e", "tcp.srcport", "-e", "tcp.len",
                        "-e", "tcp.flags.syn", "-e", "tcp.flags.fin", "-e", "tcp.flags.reset"],
                       capture_output=True, text=True)
    c = {"conexoes": 0, "dados_cli": 0, "dados_srv": 0, "ack_cli": 0, "ack_srv": 0}
    for ln in r.stdout.splitlines():
        p = ln.split("\t")
        if len(p) < 5:
            continue
        srv = p[0] == porta_srv
        syn, fin, rst = (x in ("1", "True") for x in p[2:5])
        if syn and not srv:
            c["conexoes"] += 1
        elif int(p[1] or 0) > 0:
            c["dados_srv" if srv else "dados_cli"] += 1
        elif not (syn or fin or rst):
            c["ack_srv" if srv else "ack_cli"] += 1
    return c


PORTA = {"recon_web_simple_scanner": "80", "web_dir_enumeration": "80", "web_sql_injection": "80", "recon_smb_enum": "445",
         "bf_ssh": "22", "bf_telnet": "23", "iot_mqtt_bruteforce": "1883", "iot_mqtt_publisher": "1883",
         "dos_http_slowloris": "80"}


def main():
    linhas = []
    for f in sorted(glob.glob(str(TMP / "estrat__*.pcap"))):
        m = re.match(r"estrat__(docker|k8s|ufrgs-nos-distintos|ufrgs-mesmo-no)__(.+)__([a-z_]+)\.pcap$", Path(f).name)
        if not m or m.group(3) not in TCP:
            continue
        c = decompor(f, PORTA[m.group(3)])
        linhas.append({"braco": BRACO[m.group(1)], "exec": m.group(2), "ataque": m.group(3), **c})
    with open(OUT, "w", newline="") as h:
        w = csv.DictWriter(h, fieldnames=list(linhas[0]))
        w.writeheader()
        w.writerows(linhas)
    print(f"{'ataque':26s} {'braço':20s} {'n':>2s} {'conexões':>9s} {'dados cli':>10s} {'dados srv':>10s} {'ACK cli':>8s} {'ACK srv':>8s}")
    for a in TCP:
        for b in ("docker", "mentored", "ufrgs-nos-distintos", "ufrgs-mesmo-no"):
            rs = [r for r in linhas if r["ataque"] == a and r["braco"] == b]
            if not rs:
                continue
            md = {k: st.median([r[k] for r in rs]) for k in ("conexoes", "dados_cli", "dados_srv", "ack_cli", "ack_srv")}
            print(f"{a:26s} {b:20s} {len(rs):>2d} {md['conexoes']:>9.0f} {md['dados_cli']:>10.0f} {md['dados_srv']:>10.0f} "
                  f"{md['ack_cli']:>8.0f} {md['ack_srv']:>8.0f}")


if __name__ == "__main__":
    main()
