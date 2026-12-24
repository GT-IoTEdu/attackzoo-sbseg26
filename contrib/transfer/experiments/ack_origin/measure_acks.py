#!/usr/bin/env python3
"""Item 6 — ACKs puros do cliente na varredura web, por condição da pilha TCP.

Reaproveita o aparato do teste local do TF-A4 (dissertacao/artefatos/cluster_ufrgs/tf_a4/tf_a4_local_quickack.py):
varredura web (`attack-web-simple-scanner`, nikto) contra `server-http-server`, captura no namespace do atacante
(contêiner auxiliar netshoot), janela de 30 s. Diferenças: rede Docker **interna** (sem rota para fora) e condições
parametrizáveis, para servir ao Passo 0 (hospedeiro) e ao Passo 1 (VMs com outros kernels).

Condições (--condicoes, separadas por vírgula):
  padrao            pilha sem alteração
  defer0            net.ipv4.tcp_backlog_ack_defer=0 no atacante e no servidor (kernel >= 6.7)
  quickack          rota do atacante com `quickack 1` (ACK imediato forçado; controle positivo)
  mtu1450           rede com MTU de 1.450 (o da eth0 dos pods do cluster da UFRGS)
As condições são intercaladas: rep1 de todas, rep2 de todas etc.

Saída: <saida>/result.csv (uma linha por execução), pcaps e amostras de `ss`. Registra kernel e sysctls TCP.

Uso: python3 measure_acks.py --condicoes padrao,defer0 --reps 3 --saida runs/step0
"""
import argparse
import csv
import json
import platform
import re
import subprocess
import sys
import time
from pathlib import Path

SRV, NS, ATK = "ack-srv", "ack-ns", "ack-atk"
IMG_SRV = "server-http-server:latest"
IMG_ATK = "attack-web-simple-scanner:latest"
IMG_NS = "nicolaka/netshoot:v0.13"
DUR = 30
SYSCTLS = {"defer0": ["net.ipv4.tcp_backlog_ack_defer=0"]}


def sh(cmd, timeout=180):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def rede(nome, mtu=None):
    """Rede bridge interna (--internal: sem rota para fora do hospedeiro)."""
    if sh(["docker", "network", "inspect", nome]).returncode != 0:
        cmd = ["docker", "network", "create", "--internal", "--driver", "bridge"]
        if mtu:
            cmd += ["-o", f"com.docker.network.driver.mtu={mtu}"]
        r = sh(cmd + [nome])
        if r.returncode != 0:
            sys.exit(f"falha ao criar a rede {nome}: {r.stderr}")
    return nome


def ip_of(name, net):
    return sh(["docker", "inspect", "-f", '{{(index .NetworkSettings.Networks "' + net + '").IPAddress}}',
               name]).stdout.strip()


def limpar():
    for c in (ATK, NS, SRV):
        sh(["docker", "rm", "-f", c])


def contar(pcap: Path, srv_ip: str) -> dict:
    f = "tcp && !(tcp.flags.syn==1) && !(tcp.flags.fin==1) && !(tcp.flags.reset==1)"
    out = sh(["tshark", "-r", str(pcap), "-Y", f, "-T", "fields", "-e", "ip.src", "-e", "tcp.len"],
             timeout=600).stdout
    r = {"dados_cli": 0, "dados_srv": 0, "ack_puro_cli": 0, "ack_puro_srv": 0}
    for ln in out.splitlines():
        p = ln.split("\t")
        if len(p) < 2:
            continue
        lado = "srv" if p[0] == srv_ip else "cli"
        r[f"{'dados' if int(p[1] or 0) > 0 else 'ack_puro'}_{lado}"] += 1
    return r


def rodada(cond: str, rep: int, out: Path) -> dict:
    limpar()
    net = rede("acks-net-mtu1450", 1450) if cond == "mtu1450" else rede("acks-net")
    extra = [a for s in SYSCTLS.get(cond, []) for a in ("--sysctl", s)]
    sh(["docker", "run", "-d", "--name", SRV, "--network", net, *extra, IMG_SRV])
    time.sleep(3)
    sip = ip_of(SRV, net)
    sh(["docker", "run", "-d", "--name", NS, "--network", net, "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
        *extra, "-v", f"{out}:/out", IMG_NS, "sleep", "900"])
    pronto = False
    for _ in range(90):
        cod = sh(["docker", "exec", NS, "curl", "-s", "-m", "2", "-o", "/dev/null", "-w", "%{http_code}",
                  f"http://{sip}:80/"]).stdout.strip()
        if cod not in ("", "000"):
            pronto = True
            break
        time.sleep(1)
    if cond == "quickack":
        for linha in sh(["docker", "exec", NS, "ip", "route", "show"]).stdout.strip().splitlines():
            sh(["docker", "exec", NS, "ip", "route", "change", *linha.split(), "quickack", "1"])
    estado = sh(["docker", "exec", NS, "sh", "-c",
                 "uname -r; ip -o link show eth0 | grep -o 'mtu [0-9]*'; ip route; "
                 "for p in tcp_backlog_ack_defer tcp_pingpong_thresh; do "
                 "printf '%s=' $p; cat /proc/sys/net/ipv4/$p 2>/dev/null || echo ausente; done"]).stdout
    pcap = f"web_{cond}_r{rep}.pcap"
    sh(["docker", "exec", "-d", NS, "tcpdump", "-i", "eth0", "-U", "-s", "128", "-w", f"/out/{pcap}"])
    time.sleep(1)
    t0 = time.time()
    sh(["docker", "run", "-d", "--name", ATK, f"--network=container:{NS}", IMG_ATK, sip, "80"])
    while time.time() - t0 < DUR:
        if sh(["docker", "inspect", "-f", "{{.State.Running}}", ATK]).stdout.strip() != "true":
            break
        time.sleep(1)
    sh(["docker", "rm", "-f", ATK])
    dur = time.time() - t0
    time.sleep(2)
    sh(["docker", "exec", NS, "pkill", "tcpdump"])
    time.sleep(1)
    res = {"condicao": cond, "rep": rep, "servidor_pronto": pronto, "duracao_s": round(dur, 1),
           "estado": estado.strip().replace("\n", " | "), **contar(out / pcap, sip)}
    limpar()
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--condicoes", default="padrao,defer0")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--saida", required=True)
    a = ap.parse_args()
    out = Path(a.saida).resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "environment.txt").write_text(
        f"host={platform.node()} kernel={platform.release()} inicio={time.strftime('%Y-%m-%d %H:%M:%S %z')}\n")
    rows = []
    csvp = out / "result.csv"
    try:
        for rep in range(1, a.reps + 1):
            for cond in a.condicoes.split(","):
                if (out / "PARAR").exists():
                    print("PARAR encontrado; encerrando.", flush=True)
                    return 1
                r = rodada(cond, rep, out)
                rows.append(r)
                print(json.dumps(r, ensure_ascii=False), flush=True)
                with open(csvp, "w", newline="") as h:  # regrava a cada execução (retomável por inspeção)
                    w = csv.DictWriter(h, fieldnames=list(rows[0]), lineterminator="\n")
                    w.writeheader(); w.writerows(rows)
    finally:
        limpar()
    return 0


if __name__ == "__main__":
    sys.exit(main())
