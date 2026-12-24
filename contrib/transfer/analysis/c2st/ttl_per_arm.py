#!/usr/bin/env python3
"""Item 3, previsão 6 (fora do classificador): TTL dos pacotes do atacante vistos no alvo, por braço.

Para cada janela (window_manifest.csv) dos braços docker, k8s, ufrgs-nos-distintos e ufrgs-mesmo-no, nos ataques TCP
com conexão iniciada pelo atacante, identifica atacante → alvo pelo par (origem, destino) mais frequente entre os SYN
sem ACK e conta os valores de ip.ttl dos pacotes nesse sentido.
Saída: ttl_per_arm.csv (braço, rodada, ataque, atacante, alvo, pacotes, distribuição de TTL).
Fase 2 (PREREG_C2ST_PHASE2.md): --bracos e --saida escolhem outros braços e outro arquivo; sem eles, o comportamento
é o da fase 1.
"""
import argparse
import collections
import csv
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
BRACOS = {"docker", "k8s", "ufrgs-nos-distintos", "ufrgs-mesmo-no"}
ATAQUES = {"recon_web_simple_scanner", "recon_port_scanner_tcp", "web_dir_enumeration", "iot_mqtt_bruteforce",
           "bf_ssh", "dos_http_slowloris"}


def tshark(pcap, filtro, campos):
    cmd = ["tshark", "-r", pcap, "-Y", filtro, "-T", "fields"] + sum((["-e", c] for c in campos), [])
    return [ln.split("\t") for ln in subprocess.run(cmd, capture_output=True, text=True).stdout.splitlines() if ln]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bracos", default=",".join(sorted(BRACOS)))
    ap.add_argument("--saida", default="ttl_per_arm.csv")
    a = ap.parse_args()
    bracos = set(a.bracos.split(","))
    linhas = []
    for j in csv.DictReader(open(HERE / "window_manifest.csv")):
        if j["braco"] not in bracos or j["ataque"] not in ATAQUES:
            continue
        syn = tshark(j["pcap"], "tcp.flags.syn==1 && tcp.flags.ack==0", ["ip.src", "ip.dst"])
        if not syn:
            continue
        atk, alvo = collections.Counter(map(tuple, syn)).most_common(1)[0][0]
        ttl = collections.Counter(int(t[0]) for t in tshark(j["pcap"], f"ip.src=={atk} && ip.dst=={alvo}",
                                                               ["ip.ttl"]) if t[0])
        linhas.append({"braco": j["braco"], "rodada": j["rodada"], "ataque": j["ataque"], "atacante": atk,
                       "alvo": alvo, "pacotes": sum(ttl.values()),
                       "ttl": "|".join(f"{k}:{v}" for k, v in sorted(ttl.items()))})
        print(linhas[-1], flush=True)
    with open(HERE / a.saida, "w", newline="") as h:
        w = csv.DictWriter(h, fieldnames=list(linhas[0]), lineterminator="\n")
        w.writeheader(); w.writerows(linhas)


if __name__ == "__main__":
    main()
