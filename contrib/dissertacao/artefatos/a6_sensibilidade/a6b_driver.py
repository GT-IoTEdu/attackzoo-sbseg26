#!/usr/bin/env python3
"""A6b — perda, jitter e MTU sobre 30 ms de RTT (extensão do A6).

Pré-registro: dissertacao/protocolo/criterio_perturbacoes_a6b.md (fixado antes desta coleta; o hash é
gravado em execucoes/a6b_perturbacoes/ambiente.json no início).

Reaproveita, sem alterar, o subconjunto, a extração de assinaturas e a guarda de carga do A6
(a6_driver.py) e a localização dos veths do A5 (a5_netem.py). Acrescenta só os parâmetros de perda,
jitter e MTU. netem nos veths do lado do hospedeiro, nos dois contêineres (os dois sentidos), em redes
Docker dedicadas; remoção garantida.

Uso:
  python3 a6b_driver.py --dry-run          # imprime o plano
  python3 a6b_driver.py --calibrar         # calibração pré-registrada (ping), grava calibracao.csv
  python3 a6b_driver.py                    # coleta (retomável por célula)
  python3 a6b_driver.py --analisar         # gera A6B_RESULTADO.md a partir de a6b_coleta.csv
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import statistics
import time
from pathlib import Path

import a5_netem as netem
import a6_driver as a6

HERE = Path(__file__).resolve().parent
PRE_REG = HERE.parents[1] / "protocolo" / "criterio_perturbacoes_a6b.md"
OUT = HERE / "execucoes" / "a6b_perturbacoes"
CAPDIR = OUT / "capturas"
CSV = OUT / "a6b_coleta.csv"
CAL = OUT / "calibracao.csv"
RESULT = HERE / "A6B_RESULTADO.md"
A6_CSV = HERE / "a6_coleta.csv"

NETS = {"base": ("a6-net", "172.31.199.0/24", None), "mtu": ("a6b-net-mtu1280", "172.31.198.0/24", 1280)}
CONDS = {  # código -> (rede, perda % por sentido, jitter ms por sentido)
    "R30": ("base", 0, 0),
    "P1": ("base", 1, 0),
    "P5": ("base", 5, 0),
    "J10": ("base", 0, 5),
    "M1280": ("mtu", 0, 0),
}
ONE_WAY_MS = 15.0
REPS = 3
SUBSET = a6.SUBSET
sh = a6.sh


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


# ------------------------------------------------------------------ rede e netem
def create_net(key: str) -> str:
    name, subnet, mtu = NETS[key]
    if sh(["docker", "network", "inspect", name]).returncode != 0:
        cmd = ["docker", "network", "create", "--driver", "bridge", "--subnet", subnet]
        if mtu:
            cmd += ["-o", f"com.docker.network.driver.mtu={mtu}"]
        r = sh(cmd + [name])
        if r.returncode != 0:
            raise RuntimeError(f"falha ao criar rede {name}: {r.stderr}")
    return name


def apply(container: str, cond: str) -> str:
    _, loss, jit = CONDS[cond]
    veth = netem.veth_of(container)
    parts = ["sudo", "-n", "tc", "qdisc", "replace", "dev", veth, "root", "netem", "delay", f"{ONE_WAY_MS}ms"]
    if jit:
        parts += [f"{jit}ms"]
    if loss:
        parts += ["loss", f"{loss}%"]
    r = sh(parts)
    if r.returncode != 0:
        raise RuntimeError(f"tc falhou: {' '.join(parts)}: {r.stderr}")
    return veth


def ip_of(name: str, net: str) -> str:
    return sh(["docker", "inspect", "-f", '{{(index .NetworkSettings.Networks "' + net + '").IPAddress}}',
               name]).stdout.strip()


# ------------------------------------------------------------------ calibração
def calibrar() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    rows = []
    for cond, (key, loss, jit) in CONDS.items():
        net = create_net(key)
        srv, cli = "a6b-cal-srv", "a6b-cal-cli"
        for c in (srv, cli):
            sh(["docker", "rm", "-f", c])
            sh(["docker", "run", "-d", "--name", c, "--network", net, "alpine:latest", "sh", "-c",
                "apk add -q iputils-ping >/dev/null 2>&1; sleep 3600"])
        try:
            for _ in range(30):  # ping do iputils (o do BusyBox não tem -M)
                if sh(["docker", "exec", cli, "apk", "info", "-e", "iputils-ping"]).returncode == 0:
                    break
                time.sleep(2)
            else:
                raise RuntimeError("iputils-ping não instalou no contêiner de calibração")
            apply(srv, cond); apply(cli, cond)
            time.sleep(0.5)
            dst = ip_of(srv, net)
            p = sh(["docker", "exec", cli, "ping", "-c", "500", "-i", "0.01", "-W", "1", dst], timeout=120)
            rtts = [float(x) for x in re.findall(r"time=([\d.]+) ms", p.stdout)]
            m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", p.stdout)
            sent, recv = (int(m.group(1)), int(m.group(2))) if m else (0, 0)
            seqs = [int(x) for x in re.findall(r"seq=(\d+)", p.stdout)]
            reord = sum(1 for a, b in zip(seqs, seqs[1:]) if b < a)
            row = {"condicao": cond, "rede": net, "enviados": sent, "recebidos": recv,
                   "perda_ida_volta": round(1 - recv / sent, 4) if sent else None,
                   "rtt_medio_ms": round(statistics.mean(rtts), 3) if rtts else None,
                   "rtt_dp_ms": round(statistics.pstdev(rtts), 3) if len(rtts) > 1 else None,
                   "reordenados": reord}
            if cond == "M1280":
                ok = sh(["docker", "exec", cli, "ping", "-c", "2", "-M", "do", "-s", "1252", dst], timeout=20)
                bad = sh(["docker", "exec", cli, "ping", "-c", "2", "-M", "do", "-s", "1253", dst], timeout=20)
                row["mtu_1252_passa"] = ok.returncode == 0
                row["mtu_1253_falha"] = bad.returncode != 0
            r = row
            ok_rtt = r["rtt_medio_ms"] is not None and abs(r["rtt_medio_ms"] - 30) <= 3
            checks = [ok_rtt]
            if cond == "J10":
                checks.append((r["rtt_dp_ms"] or 0) > 2)
            if cond == "P1":
                checks.append(0.005 <= (r["perda_ida_volta"] or 0) <= 0.04)
            if cond == "P5":
                checks.append(0.06 <= (r["perda_ida_volta"] or 0) <= 0.14)
            if cond == "M1280":
                checks += [r["mtu_1252_passa"], r["mtu_1253_falha"]]
            r["dentro_tolerancia"] = all(checks)
            rows.append(r)
            print(json.dumps(r, ensure_ascii=False), flush=True)
        finally:
            for c in (srv, cli):
                netem.clear(c)
                sh(["docker", "rm", "-f", c])
    cols = list(dict.fromkeys(k for r in rows for k in r))
    with CAL.open("w", newline="") as h:
        w = csv.DictWriter(h, fieldnames=cols, lineterminator="\n")
        w.writeheader(); w.writerows(rows)
    ok = sum(1 for r in rows if r["dentro_tolerancia"])
    print(f"calibração: {ok}/{len(rows)} condições dentro da tolerância -> {CAL}")
    return 0 if ok == len(rows) else 2


# ------------------------------------------------------------------ coleta
def run_cell(attack: str, cfg: dict, cond: str, rep: int) -> dict:
    key = CONDS[cond][0]
    net = create_net(key)
    srv, att, cap = "a6-srv", "a6-att", "a6-cap"
    for c in (srv, att, cap):
        sh(["docker", "rm", "-f", c])
    pcap_name = f"{attack}__{cond}__r{rep}.pcap"
    CAPDIR.mkdir(parents=True, exist_ok=True)
    row = {"attack": attack, "condicao": cond, "rep": rep, "pcap": pcap_name}
    try:
        sh(["docker", "run", "-d", "--name", srv, "--network", net, f"{cfg['srv']}:latest"])
        ip = ""
        for _ in range(20):
            ip = ip_of(srv, net)
            if ip:
                break
            time.sleep(1)
        if not ip:
            row["erro"] = "alvo_sem_ip"; return row
        apply(srv, cond)
        sh(["docker", "run", "-d", "--name", cap, f"--net=container:{srv}",
            "-v", f"{CAPDIR}:/captures", "-e", f"CAPTURE_FILE={pcap_name}", a6.CAP_IMG])
        time.sleep(2)
        envflags = []
        for k, v in cfg["env"].items():
            envflags += ["-e", f"{k}={v}"]
        att_args = [ip] if cfg["port"] is None else [ip, str(cfg["port"])]
        sh(["docker", "run", "-d", "--name", att, "--network", net, *envflags, f"{cfg['att']}:latest", *att_args])
        try:
            apply(att, cond)
        except Exception as exc:  # contêiner muito curto: registra
            row["aviso"] = f"netem_atacante: {exc}"
        t0 = time.time(); dur = cfg["dur"]
        while time.time() - t0 < dur + 10:
            if sh(["docker", "inspect", "-f", "{{.State.Running}}", att]).stdout.strip() != "true":
                break
            time.sleep(2)
        sh(["docker", "rm", "-f", att]); time.sleep(1)
        sh(["docker", "rm", "-f", cap]); time.sleep(1)
        pcap = CAPDIR / pcap_name
        if not pcap.is_file() or pcap.stat().st_size == 0:
            row["erro"] = "pcap_vazio"; return row
        ci = sh(["capinfos", "-c", "-M", str(pcap)], timeout=30).stdout
        m = re.search(r"Number of packets:\s*([\d,]+)", ci)
        row["pacotes_cap"] = int(m.group(1).replace(",", "")) if m else 0
        row["pcap_bytes"] = pcap.stat().st_size
        for eng in ("snort", "suricata", "zeek"):
            sigs = a6.run_engine(eng, pcap)
            row[f"{eng}_alertas"] = len(sigs)
            row[f"{eng}_sigs"] = "|".join(sorted(set(sigs)))
        return row
    finally:
        netem.clear(srv)
        for c in (att, cap, srv):
            sh(["docker", "rm", "-f", c])


def cells() -> list[tuple[str, str, int]]:
    return [(at, cond, rep) for rep in range(1, REPS + 1) for cond in CONDS for at in SUBSET]


COLS = ["attack", "condicao", "rep", "pcap", "pacotes_cap", "pcap_bytes", "snort_alertas", "suricata_alertas",
        "zeek_alertas", "snort_sigs", "suricata_sigs", "zeek_sigs", "aviso", "erro"]


def coletar(max_load: float) -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    amb = OUT / "ambiente.json"
    if not amb.is_file():
        json.dump({"pre_registro": str(PRE_REG), "pre_registro_sha256": sha(PRE_REG),
                   "a6b_driver_sha256": sha(Path(__file__)), "a6_driver_sha256": sha(HERE / "a6_driver.py"),
                   "a5_netem_sha256": sha(HERE / "a5_netem.py"),
                   "imagens": {at: {"att": cfg["att"], "srv": cfg["srv"]} for at, cfg in SUBSET.items()},
                   "inicio": time.strftime("%Y-%m-%dT%H:%M:%S%z")}, open(amb, "w"), indent=1)
    done = set()
    if CSV.is_file():
        for r in csv.DictReader(open(CSV)):
            if not r.get("erro"):
                done.add((r["attack"], r["condicao"], int(r["rep"])))
    new = not CSV.is_file()
    h = open(CSV, "a", newline="")
    w = csv.DictWriter(h, fieldnames=COLS, lineterminator="\n", extrasaction="ignore")
    if new:
        w.writeheader(); h.flush()
    plan = cells()
    failed = []
    t0 = time.time()
    for i, (at, cond, rep) in enumerate(plan, 1):
        if (at, cond, rep) in done:
            continue
        a6.guard(max_load)
        ta = time.time()
        row = run_cell(at, SUBSET[at], cond, rep)
        w.writerow(row); h.flush()
        if row.get("erro"):
            failed.append((at, cond, rep))
        print(f"[{i}/{len(plan)}] {at} {cond} r{rep} pkts={row.get('pacotes_cap', '?')} "
              f"snort={row.get('snort_alertas', '?')} suri={row.get('suricata_alertas', '?')} "
              f"zeek={row.get('zeek_alertas', '?')} {row.get('erro', '')} {time.time() - ta:.0f}s", flush=True)
    for at, cond, rep in failed:  # uma reexecução, ao final (pré-registro)
        row = run_cell(at, SUBSET[at], cond, rep)
        row["aviso"] = (row.get("aviso", "") + " reexecucao").strip()
        w.writerow(row); h.flush()
        print(f"[reexec] {at} {cond} r{rep} {row.get('erro', 'ok')}", flush=True)
    h.close()
    print(f"COLETA_A6B_OK ({time.time() - t0:.0f}s)", flush=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--calibrar", action="store_true")
    ap.add_argument("--analisar", action="store_true")
    ap.add_argument("--max-load", type=float, default=16.0)
    a = ap.parse_args()
    if a.dry_run:
        plan = cells()
        print(f"A6b: {len(SUBSET)} ataques x {len(CONDS)} condições x {REPS} rep = {len(plan)} execuções")
        for c in plan[:12]:
            print("  ", c)
        return 0
    if a.calibrar:
        return calibrar()
    if a.analisar:
        import a6b_analise
        return a6b_analise.main()
    return coletar(a.max_load)


if __name__ == "__main__":
    raise SystemExit(main())
