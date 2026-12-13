#!/usr/bin/env python3
"""A5 — emulacao tc/netem calibrada (apparatus para A6), ISOLADA.

netem e aplicado no veth HOST-SIDE de cada conteiner da rede Docker dedicada
`a6-net` (nunca na NIC do host nem no docker0). Funciona com qualquer imagem
(nao exige tc/NET_ADMIN dentro do conteiner). Teardown garantido.

RTT simetrico = delay (RTT/2) em cada conteiner (ida+volta). Vazao = `netem rate`
(limita egress de cada lado ao alvo).

Uso:
  sudo-less: usa `sudo -n tc ...` (host tem sudo sem senha).
  python3 a5_netem.py --calibrar          # mede RTT/vazao reais vs alvo -> calibracao_netem.csv
  (modulo importavel: create_net/apply/clear/rm_net para o driver A6)
"""
from __future__ import annotations
import csv, subprocess, sys, time, re
from pathlib import Path

HERE = Path(__file__).resolve().parent
NET = "a6-net"
SUBNET = "172.31.199.0/24"

# grade de calibracao (valida o apparatus na faixa que A6 usa)
LATENCIES_MS = [0, 30, 80, 170]      # RTT (A4: mediana 30, alta ~80, extrema ~170)
RATES_MBIT = [0, 100, 10, 1]         # 0 = sem limite


def sh(cmd, timeout=60, check=False):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd falhou: {' '.join(cmd)}\n{r.stderr}")
    return r


def create_net():
    if sh(["docker", "network", "inspect", NET]).returncode != 0:
        sh(["docker", "network", "create", "--driver", "bridge", "--subnet", SUBNET, NET], check=True)


def rm_net():
    sh(["docker", "network", "rm", NET])


def veth_of(container: str) -> str:
    """Nome do veth host-side do conteiner (via iflink do eth0)."""
    ifindex = sh(["docker", "exec", container, "cat", "/sys/class/net/eth0/iflink"]).stdout.strip()
    out = sh(["ip", "-o", "link"]).stdout
    for line in out.splitlines():
        m = re.match(r"\s*(\d+):\s+([^:@]+)", line)
        if m and m.group(1) == ifindex:
            return m.group(2).strip()
    raise RuntimeError(f"veth nao encontrado para {container} (iflink={ifindex})")


def apply(container: str, delay_ms: float, rate_mbit: float) -> str:
    """Aplica netem no veth host-side. delay = RTT/2. rate 0 = sem limite."""
    veth = veth_of(container)
    parts = ["sudo", "-n", "tc", "qdisc", "replace", "dev", veth, "root", "netem"]
    if delay_ms > 0:
        parts += ["delay", f"{delay_ms/2:.3f}ms"]
    if rate_mbit > 0:
        parts += ["rate", f"{rate_mbit}mbit"]
    if delay_ms == 0 and rate_mbit == 0:
        clear(container); return veth
    sh(parts, check=True)
    return veth


def clear(container: str):
    try:
        veth = veth_of(container)
        sh(["sudo", "-n", "tc", "qdisc", "del", "dev", veth, "root"])
    except Exception:
        pass


def _calibrar():
    create_net()
    img = "alpine:latest"
    srv, cli = "a6-cal-srv", "a6-cal-cli"
    for c in (srv, cli):
        sh(["docker", "rm", "-f", c])
        sh(["docker", "run", "-d", "--name", c, "--network", NET, img,
            "sh", "-c", "apk add -q iperf3 >/dev/null 2>&1; sleep 3600"], check=True)
    # espera iperf3 instalar
    for _ in range(30):
        if sh(["docker", "exec", srv, "which", "iperf3"]).returncode == 0:
            break
        time.sleep(2)
    srv_ip = sh(["docker", "inspect", "-f",
                 "{{(index .NetworkSettings.Networks \"" + NET + "\").IPAddress}}", srv]).stdout.strip()
    sh(["docker", "exec", "-d", srv, "iperf3", "-s"])
    time.sleep(2)
    rows = []
    try:
        for lat in LATENCIES_MS:
            for rate in RATES_MBIT:
                apply(srv, lat, rate); apply(cli, lat, rate)
                time.sleep(0.5)
                # RTT real
                p = sh(["docker", "exec", cli, "ping", "-c", "5", "-i", "0.3", srv_ip], timeout=30)
                m = re.search(r"=\s*[\d.]+/([\d.]+)/", p.stdout)
                rtt = float(m.group(1)) if m else float("nan")
                # vazao real (iperf3 5s)
                ip = sh(["docker", "exec", cli, "iperf3", "-c", srv_ip, "-t", "5", "-J"], timeout=40)
                try:
                    import json
                    thr = json.loads(ip.stdout)["end"]["sum_received"]["bits_per_second"] / 1e6
                except Exception:
                    thr = float("nan")
                tgt_thr = rate if rate > 0 else None
                rows.append({"latencia_alvo_ms": lat, "vazao_alvo_mbit": rate or "sem_limite",
                             "rtt_medido_ms": round(rtt, 3), "vazao_medida_mbit": round(thr, 3),
                             "rtt_ok": abs(rtt - lat) <= max(2, 0.15 * lat) if lat else rtt < 2,
                             "vazao_ok": (abs(thr - tgt_thr) <= 0.2 * tgt_thr) if tgt_thr else True})
                print(f"  lat={lat:>3}ms rate={str(rate or 'inf'):>4} -> RTT={rtt:6.2f}ms thr={thr:8.2f}mbit",
                      flush=True)
                clear(srv); clear(cli)
    finally:
        sh(["docker", "rm", "-f", srv]); sh(["docker", "rm", "-f", cli])
    out = HERE / "calibracao_netem.csv"
    with out.open("w", newline="") as h:
        w = csv.DictWriter(h, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader(); w.writerows(rows)
    ok = sum(1 for r in rows if r["rtt_ok"] and r["vazao_ok"])
    print(f"\nOK: {ok}/{len(rows)} celulas dentro da tolerancia -> {out}")
    return 0


if __name__ == "__main__":
    if "--calibrar" in sys.argv:
        raise SystemExit(_calibrar())
    print(__doc__)
