#!/usr/bin/env python3
"""Verifica o que as capturas de L0 da campanha canônica contêm (item A24 do checklist).

Somente leitura. Para cada ataque e repetição em L0 (60 × 5 = 300 capturas), lê o meta.json
(interface e filtro BPF da captura), conta as sondas registradas (probe_*.csv) e resume a captura
com tshark: pacotes, conversas TCP e UDP, endereços, portas e quadros que não são TCP nem UDP.
Saídas: analises/verificacao_trafego_l0/{capturas_l0.csv, RESULTADO.md}.
"""
from __future__ import annotations

import csv
import json
import re
import subprocess
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]                       # dissertacao/
CAMPAIGN = ROOT.parent / "attackzoo-sbseg26/experiments/all_5runs_4levels"
OUT = ROOT / "analises/verificacao_trafego_l0"


def count_probes(run_dir: Path) -> int:
    total = 0
    for f in sorted(run_dir.glob("probe_*.csv")):
        with open(f, encoding="utf-8", errors="replace") as h:
            total += max(0, sum(1 for _ in h) - 1)
    return total


def summarize(run_dir: str) -> dict:
    d = Path(run_dir)
    meta = json.load(open(d / "meta.json"))
    def find(obj, key):
        if isinstance(obj, dict):
            if key in obj:
                return obj[key]
            for v in obj.values():
                r = find(v, key)
                if r is not None:
                    return r
        return None
    bpf, iface = find(meta, "bpf") or "", find(meta, "iface") or ""
    ports = {int(p) for p in re.findall(r"port\s+(\d+)", bpf)}
    pcaps = sorted(d.glob("*.pcap"))
    row = {"attack": d.parents[1].name, "run": d.name, "iface": iface, "bpf": bpf,
           "probes": count_probes(d), "pcap": pcaps[0].name if pcaps else ""}
    if not pcaps:
        row.update(status="sem_pcap"); return row
    fields = ["frame.protocols", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "tcp.srcport", "tcp.dstport",
              "udp.srcport", "udp.dstport", "tcp.stream", "udp.stream"]
    cmd = ["tshark", "-r", str(pcaps[0]), "-T", "fields", "-E", "separator=\t"] + sum([["-e", f] for f in fields], [])
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    packets = 0; tcp_streams = set(); udp_streams = set(); ips = Counter(); other = Counter()
    off_port = 0
    for line in out.splitlines():
        v = (line.split("\t") + [""] * len(fields))[:len(fields)]
        rec = dict(zip(fields, v))
        packets += 1
        for k in ("ip.src", "ip.dst", "ipv6.src", "ipv6.dst"):
            if rec[k]:
                ips[rec[k]] += 1
        sp = rec["tcp.srcport"] or rec["udp.srcport"]; dp = rec["tcp.dstport"] or rec["udp.dstport"]
        if rec["tcp.stream"]:
            tcp_streams.add(rec["tcp.stream"])
        elif rec["udp.stream"]:
            udp_streams.add(rec["udp.stream"])
        else:
            other[rec["frame.protocols"].split(":")[-1] if rec["frame.protocols"] else "?"] += 1
        if ports and (sp or dp) and not ({int(x) for x in (sp, dp) if x.isdigit()} & ports):
            off_port += 1
    row.update(status="ok", packets=packets, tcp_conversations=len(tcp_streams),
               udp_conversations=len(udp_streams), non_tcp_udp_frames=sum(other.values()),
               non_tcp_udp_kinds=";".join(f"{k}:{v}" for k, v in other.most_common()),
               packets_off_service_port=off_port, addresses=";".join(sorted(ips)))
    return row


def main() -> int:
    runs = sorted(str(p.parent) for p in CAMPAIGN.glob("*/*/L0/run0*/meta.json"))
    with ProcessPoolExecutor(max_workers=8) as ex:
        rows = list(ex.map(summarize, runs))
    OUT.mkdir(parents=True, exist_ok=True)
    keys = ["attack", "run", "iface", "bpf", "probes", "pcap", "status", "packets", "tcp_conversations",
            "udp_conversations", "non_tcp_udp_frames", "non_tcp_udp_kinds", "packets_off_service_port", "addresses"]
    with open(OUT / "capturas_l0.csv", "w", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=keys, extrasaction="ignore"); w.writeheader(); w.writerows(rows)
    print(len(rows), "capturas")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
