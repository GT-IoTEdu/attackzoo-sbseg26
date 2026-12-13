#!/usr/bin/env python3
"""A6/D1 §2.3 — caso sensível UDP: o IAT de fluxo do CoAP se desloca com a latência?

O NTLFlowLyzer (ferramenta congelada de C) só constrói fluxos TCP (filtro
`if not TCP: continue`), então o caso CoAP (UDP) não era extraível por ele. Este
extrator leve e próprio (via tshark, sem tocar a ferramenta de C) mede, nas capturas
A6 do CoAP, o tempo entre pacotes (IAT) forward (cliente->servidor, dport 5683) e a
taxa, por célula da grade latência x vazão. Hipótese (D1): sendo request-response,
o IAT forward deve crescer com a latência — o caso que o teste TCP não cobriu.

Uso: python3 a6_fluxo_udp_coap.py
"""
from __future__ import annotations
import csv, statistics as st, subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
CAPS = HERE / "execucoes" / "a6_sensibilidade" / "capturas"
OUT = HERE / "execucoes" / "a6_sensibilidade" / "fluxo_udp_coap_resumo.csv"
LATS = [0, 30, 170]
RATES = [0, 10, 1]            # 0 = sem limite
REPS = [1, 2]
DPORT = 5683                  # CoAP (forward = cliente -> servidor)


def fwd_timestamps(pcap: Path) -> list[float]:
    r = subprocess.run(
        ["tshark", "-r", str(pcap), "-Y", f"udp.dstport=={DPORT}",
         "-T", "fields", "-e", "frame.time_epoch", "-e", "frame.len"],
        capture_output=True, text=True, timeout=120)
    ts, ln = [], []
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        try:
            ts.append(float(parts[0])); ln.append(int(parts[1]))
        except (ValueError, IndexError):
            pass
    return ts, ln


def metrics(pcap: Path) -> dict | None:
    ts, ln = fwd_timestamps(pcap)
    if len(ts) < 2:
        return None
    ts.sort()
    iats = [(ts[i] - ts[i - 1]) * 1000 for i in range(1, len(ts))]   # ms
    dur = ts[-1] - ts[0]
    return {"fwd_pkts": len(ts),
            "iat_mean_ms": st.mean(iats),
            "iat_median_ms": st.median(iats),
            "duration_s": round(dur, 3),
            "fwd_pps": round(len(ts) / dur, 1) if dur > 0 else 0.0,
            "fwd_bytes_rate": round(sum(ln) / dur, 1) if dur > 0 else 0.0}


def main():
    rows = []
    for lat in LATS:
        for rate in RATES:
            cell = []
            for rep in REPS:
                p = CAPS / f"coap_get_flood__lat{lat}__rate{'inf' if rate==0 else rate}__r{rep}.pcap"
                if not p.is_file():
                    continue
                m = metrics(p)
                if m:
                    cell.append(m)
            if not cell:
                continue
            agg = {"latencia_ms": lat, "vazao_mbit": rate, "reps": len(cell)}
            for k in ("fwd_pkts", "iat_mean_ms", "iat_median_ms", "duration_s", "fwd_pps", "fwd_bytes_rate"):
                agg[k] = round(st.mean(c[k] for c in cell), 3)
            rows.append(agg)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="") as h:
        w = csv.DictWriter(h, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader(); w.writerows(rows)

    def base(lat, rate):
        return next((r for r in rows if r["latencia_ms"] == lat and r["vazao_mbit"] == rate), None)
    b = base(0, 0)
    print("=== CoAP: IAT forward (ms) vs LATENCIA (vazao=sem limite) ===  [hipotese: sobe ~com o RTT]")
    for lat in LATS:
        r = base(lat, 0)
        if r:
            print(f"  lat{lat:>3}ms: IAT_mean={r['iat_mean_ms']:8.3f}  IAT_mediana={r['iat_median_ms']:8.3f}"
                  f"  fwd_pkts={r['fwd_pkts']:.0f}  dur={r['duration_s']}s  pps={r['fwd_pps']}")
    print("\n=== CoAP: taxa (bytes/s) vs VAZAO (latencia=0) ===")
    for rate in RATES:
        r = base(0, rate)
        if r:
            lbl = "sem lim." if rate == 0 else f"{rate} mbit"
            print(f"  {lbl:>8}: bytes_rate={r['fwd_bytes_rate']:12.1f}  fwd_pkts={r['fwd_pkts']:.0f}  pps={r['fwd_pps']}")
    print(f"\nOK -> {OUT} ({len(rows)} condicoes)")


if __name__ == "__main__":
    main()
