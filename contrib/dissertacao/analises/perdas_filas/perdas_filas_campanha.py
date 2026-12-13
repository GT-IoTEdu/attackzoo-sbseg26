#!/usr/bin/env python3
"""Perdas e filas na campanha canônica (questão da banca, T. Heinrich: "se não estás criando uma fila e
perdendo o tráfego gerado no contêiner, e se o tráfego atrasado não chega ao PCAP fora do momento certo").

Usa apenas dados existentes da campanha `all_5runs_4levels` (nenhuma execução nova):

1. Sondas do alvo (`probe_http.csv`, HTTP a cada 0,5 s em 127.0.0.1:8080): latência e falhas por família, nível e
   fase (warmup / attack / cooldown).
2. Atraso na captura: tempo SYN -> SYN/ACK de cada conexão TCP registrada no PCAP, por fase. A captura (interface
   `any`) registra o tráfego no loopback do hospedeiro, antes do `docker-proxy`; o SYN/ACK é emitido pelo
   hospedeiro, de modo que esse tempo mede a fila no caminho até o ponto de escuta.
3. Perda na captura: marcas da análise TCP do tshark por fase — `lost_segment` (segmento anterior não capturado),
   `ack_lost_segment` (dado reconhecido que não foi capturado) e `retransmission`. No loopback não há meio físico;
   lacunas de sequência indicam descarte no próprio mecanismo de captura.

Ficam de fora as seis inundações que concentram 85% do volume (ICMP, ICMPv6 e UDP: sem sequência TCP).
Saídas em analises/perdas_filas/: sondas_por_familia_nivel_fase.csv, captura_por_pcap_fase.csv, resumo.json.
"""
from __future__ import annotations

import csv
import datetime as dt
import glob
import json
import os
import statistics as st
import subprocess
import time
from collections import defaultdict
from multiprocessing import Pool
from pathlib import Path

HERE = Path(__file__).resolve().parent
DISS = HERE.parents[1]
CAMP = DISS.parent / "attackzoo-sbseg26" / "experiments" / "all_5runs_4levels"
TAX = DISS / "protocolo" / "taxonomia_ataques.csv"
EXCLUIR = {"dos_icmp_flood", "net_ipv6_ns_flood", "iot_zenoh_pico_memory_exhaustion", "net_ipv6_ra_flood",
           "iot_xrce_dds_udp_dos", "iot_zenoh_pico_fragments_reassembly"}
WORKERS, MAX_LOAD = 6, 16.0
AWK = r"""
BEGIN { FS="," }
{ t=$1+0; ph=(t<t1)?"warmup":((t<t2)?"attack":"cooldown");
  n[ph]++; if($5!="") lost[ph]++; if($6!="") al[ph]++; if($7!="") rt[ph]++;
  if($3=="True" && $4=="False" && !($2 in s)) s[$2]=t;
  if($3=="True" && $4=="True" && ($2 in s) && !($2 in d)) { d[$2]=1; printf "RTT,%s,%.9f\n", ph, t-s[$2] } }
END { for (p in n) printf "CNT,%s,%d,%d,%d,%d\n", p, n[p], lost[p]+0, al[p]+0, rt[p]+0 }
"""


def q(v, p):
    v = sorted(v)
    return v[min(len(v) - 1, max(0, int(round(p * (len(v) - 1)))))] if v else None


def phases(meta: dict) -> tuple[float, float]:
    t0 = dt.datetime.fromisoformat(meta["started_at_utc"]).timestamp()
    t1 = t0 + float(meta["warmup_s"])
    return t1, t1 + float(meta["attack_s"])


def analisa_pcap(case_dir: str) -> list[dict]:
    while os.getloadavg()[0] > MAX_LOAD:
        time.sleep(10)
    d = Path(case_dir)
    meta = json.loads((d / "meta.json").read_text())
    pcap = next(d.glob("*.pcap"))
    t1, t2 = phases(meta)
    cmd = (f"tshark -r '{pcap}' -Y tcp -T fields -E separator=, -e frame.time_epoch -e tcp.stream "
           f"-e tcp.flags.syn -e tcp.flags.ack -e tcp.analysis.lost_segment -e tcp.analysis.ack_lost_segment "
           f"-e tcp.analysis.retransmission 2>/dev/null | awk -v t1={t1:.6f} -v t2={t2:.6f} '{AWK}'")
    out = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True).stdout
    rtt, cnt = defaultdict(list), {}
    for ln in out.splitlines():
        p = ln.split(",")
        if p[0] == "RTT":
            rtt[p[1]].append(float(p[2]) * 1000)
        elif p[0] == "CNT":
            cnt[p[1]] = tuple(int(x) for x in p[2:6])
    attack, level, run = d.parts[-4], d.parts[-2], d.parts[-1]
    rows = []
    for ph in ("warmup", "attack", "cooldown"):
        n, lost, al, rt = cnt.get(ph, (0, 0, 0, 0))
        v = rtt.get(ph, [])
        rows.append({"attack": attack, "level": level, "run": run, "phase": ph, "tcp_pkts": n,
                     "lost_segment": lost, "ack_lost_segment": al, "retransmission": rt,
                     "handshakes": len(v), "rtt_ms_med": q(v, .5), "rtt_ms_p99": q(v, .99),
                     "rtt_ms_max": max(v) if v else None})
    return rows


def main() -> int:
    fam = {r["attack_id"]: r["family_id"] for r in csv.DictReader(TAX.open(encoding="utf-8"))}

    # 1. Sondas
    lat, fail = defaultdict(list), defaultdict(lambda: [0, 0])
    for f in glob.glob(str(CAMP / "*" / "*" / "L*" / "run0*" / "probe_http.csv")):
        a, lvl = Path(f).parts[-5], Path(f).parts[-3]
        for r in csv.DictReader(open(f)):
            k = (fam.get(a, "?"), lvl, r["phase"])
            fail[k][1] += 1
            if r["ok"] == "1" and r["latency_ms"]:
                lat[k].append(float(r["latency_ms"]))
            else:
                fail[k][0] += 1
    sondas = [{"family": k[0], "level": k[1], "phase": k[2], "probes": fail[k][1],
               "fail_pct": round(100 * fail[k][0] / fail[k][1], 2),
               "lat_ms_med": round(st.median(lat[k]), 2) if lat[k] else None,
               "lat_ms_p95": round(q(lat[k], .95), 1) if lat[k] else None,
               "lat_ms_p99": round(q(lat[k], .99), 1) if lat[k] else None}
              for k in sorted(fail)]

    # 2 e 3. Capturas TCP
    cases = sorted(str(Path(m).parent) for m in glob.glob(str(CAMP / "*" / "*" / "L*" / "run0*" / "meta.json"))
                   if Path(m).parts[-5] not in EXCLUIR)
    print(f"capturas a analisar: {len(cases)}", flush=True)
    rows = []
    with Pool(WORKERS) as pool:
        for i, r in enumerate(pool.imap_unordered(analisa_pcap, cases, chunksize=4), 1):
            rows.extend(r)
            if i % 100 == 0:
                print(f"  {i}/{len(cases)}", flush=True)
    for r in rows:
        r["family"] = fam.get(r["attack"], "?")

    def write(name, data):
        with (HERE / name).open("w", newline="", encoding="utf-8") as h:
            w = csv.DictWriter(h, fieldnames=list(data[0].keys()), lineterminator="\n"); w.writeheader(); w.writerows(data)
    write("sondas_por_familia_nivel_fase.csv", sondas)
    write("captura_por_pcap_fase.csv", rows)

    # Agregados por nível e fase (todas as capturas TCP)
    agg = defaultdict(lambda: {"pkts": 0, "lost": 0, "acklost": 0, "retr": 0, "rtt_med": [], "rtt_p99": [],
                               "caps_com_lacuna": 0, "caps": 0})
    for r in rows:
        a = agg[(r["level"], r["phase"])]
        a["pkts"] += r["tcp_pkts"]; a["lost"] += r["lost_segment"]; a["acklost"] += r["ack_lost_segment"]
        a["retr"] += r["retransmission"]; a["caps"] += 1
        a["caps_com_lacuna"] += int(r["lost_segment"] + r["ack_lost_segment"] > 0)
        if r["rtt_ms_med"] is not None:
            a["rtt_med"].append(r["rtt_ms_med"]); a["rtt_p99"].append(r["rtt_ms_p99"])
    resumo = {"capturas": len(cases), "excluidas": sorted(EXCLUIR), "por_nivel_fase": {}}
    for (lvl, ph), a in sorted(agg.items()):
        resumo["por_nivel_fase"][f"{lvl}/{ph}"] = {
            "pacotes_tcp": a["pkts"], "lacunas_lost_segment": a["lost"], "lacunas_ack_lost": a["acklost"],
            "fracao_lacunas": round((a["lost"] + a["acklost"]) / a["pkts"], 6) if a["pkts"] else None,
            "retransmissoes": a["retr"], "capturas_com_lacuna": f"{a['caps_com_lacuna']}/{a['caps']}",
            "rtt_handshake_ms_mediana_das_medianas": round(st.median(a["rtt_med"]), 4) if a["rtt_med"] else None,
            "rtt_handshake_ms_max_dos_p99": round(max(a["rtt_p99"]), 3) if a["rtt_p99"] else None}
    (HERE / "resumo.json").write_text(json.dumps(resumo, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(resumo, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
