#!/usr/bin/env python3
"""A6/D1 §2.3 — mede se os ATRIBUTOS DE FLUXO (C6) se deslocam sob degradacao de rede.

Transforma a inferencia da D1 em medicao: roda o MESMO NTLFlowLyzer de C (source +
venv da copia Dissertacao) sobre as capturas A6 dos ataques TCP que estao no conjunto
de fluxo de C, por celula (latencia x vazao), e agrega os atributos-chave usados em C6.

Esperado (se a inferencia procede): IAT sobe com a LATENCIA; taxas caem com a VAZAO.

Uso: python3 a6_fluxo_sob_degradacao.py   (usa a copia Dissertacao do NTLFlowLyzer)
"""
from __future__ import annotations
import csv, json, statistics as st, subprocess, tempfile
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
CAPS = HERE / "execucoes" / "a6_sensibilidade" / "capturas"
OUTDIR = HERE / "execucoes" / "a6_sensibilidade" / "fluxo_ntl"
NTL_SRC = Path("/home/leonardo/Dissertacao/attackzoo-sbseg26/NTLFlowLyzer")
NTL_PY = Path("/home/leonardo/Dissertacao/attackzoo-sbseg26/.venv/bin/python")

# ataques TCP de A6 que estao no conjunto de fluxo de C (22 ataques)
ATTACKS = ["syn_flood", "ssh_bruteforce", "port_scanner_tcp", "web_simple_scanner"]
LATS = [0, 30, 170]
RATES = [0, 10, 1]   # 0 = sem limite
REPS = [1, 2]
# atributos C6 sensiveis a condicao (nomes do NTLFlowLyzer)
FEATS = ["fwd_packets_IAT_mean", "fwd_packets_IAT_max", "duration",
         "bytes_rate", "fwd_bytes_rate", "bwd_bytes_rate", "avg_fwd_bulk_rate",
         "ack_flag_counts"]


def run_ntl(pcap: Path, outcsv: Path) -> bool:
    cfg = {"pcap_file_address": str(pcap), "output_file_address": str(outcsv),
           "label": "a6", "number_of_threads": 4,
           "feature_extractor_min_flows": 50, "writer_min_rows": 50,
           "read_packets_count_value_log_info": 200000, "check_flows_ending_min_flows": 50,
           "capturer_updating_flows_min_value": 50, "max_flow_duration": 3600,
           "activity_timeout": 300, "floating_point_unit": ".6f",
           "max_rows_number": 800000, "features_ignore_list": []}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh); cfgp = fh.name
    r = subprocess.run([str(NTL_PY), "-m", "NTLFlowLyzer", "-c", cfgp],
                       cwd=str(NTL_SRC), capture_output=True, text=True, timeout=300)
    return outcsv.is_file() or bool(list(outcsv.parent.glob(outcsv.name + "*")))


def read_means(outcsv: Path) -> tuple[dict, int]:
    parts = sorted([outcsv] + list(outcsv.parent.glob(outcsv.name + "[0-9]*")))
    vals = defaultdict(list); n = 0
    for p in parts:
        if not p.is_file(): continue
        for row in csv.DictReader(open(p)):
            n += 1
            for f in FEATS:
                try: vals[f].append(float(row[f]))
                except (KeyError, ValueError): pass
    return {f: (st.mean(vals[f]) if vals[f] else float("nan")) for f in FEATS}, n


def main():
    OUTDIR.mkdir(parents=True, exist_ok=True)
    rows = []
    for at in ATTACKS:
        for lat in LATS:
            for rate in RATES:
                cell = []
                for rep in REPS:
                    pcap = CAPS / f"{at}__lat{lat}__rate{'inf' if rate==0 else rate}__r{rep}.pcap"
                    if not pcap.is_file():
                        print(f"  faltando: {pcap.name}"); continue
                    outcsv = OUTDIR / f"{at}__lat{lat}__rate{rate}__r{rep}.csv"
                    done = outcsv.is_file() or bool(list(OUTDIR.glob(outcsv.name + "[0-9]*")))
                    if not done and not run_ntl(pcap, outcsv):
                        print(f"  NTL falhou: {pcap.name}"); continue
                    means, nflows = read_means(outcsv)
                    means["nflows"] = nflows
                    cell.append(means)
                if not cell: continue
                agg = {"attack": at, "latencia_ms": lat, "vazao_mbit": rate, "reps": len(cell)}
                for k in FEATS + ["nflows"]:
                    agg[k] = round(st.mean(c[k] for c in cell if c[k] == c[k]), 6) if any(c[k]==c[k] for c in cell) else float("nan")
                rows.append(agg)
                print(f"  {at} lat{lat} rate{rate or 'inf'}: nflows={agg['nflows']:.0f} "
                      f"IAT_mean={agg['fwd_packets_IAT_mean']:.4f} bytes_rate={agg['bytes_rate']:.1f}", flush=True)

    out = OUTDIR / "a6_fluxo_resumo.csv"
    with out.open("w", newline="") as h:
        w = csv.DictWriter(h, fieldnames=["attack","latencia_ms","vazao_mbit","reps","nflows"]+FEATS,
                           lineterminator="\n", extrasaction="ignore")
        w.writeheader(); w.writerows(rows)
    # tabelas de tendencia: IAT vs latencia (vazao=sem limite) e bytes_rate vs vazao (lat=0)
    print("\n=== IAT_mean vs LATENCIA (vazao=sem limite), relativo ao baseline ===")
    for at in ATTACKS:
        base = next((r for r in rows if r["attack"]==at and r["latencia_ms"]==0 and r["vazao_mbit"]==0), None)
        if not base: continue
        line = [f"{at}:"]
        for lat in LATS:
            r = next((r for r in rows if r["attack"]==at and r["latencia_ms"]==lat and r["vazao_mbit"]==0), None)
            if r: line.append(f"lat{lat}={r['fwd_packets_IAT_mean']:.3f}ms(x{r['fwd_packets_IAT_mean']/base['fwd_packets_IAT_mean']:.1f})" if base['fwd_packets_IAT_mean'] else f"lat{lat}={r['fwd_packets_IAT_mean']:.3f}ms")
        print("  " + "  ".join(line))
    print("\n=== bytes_rate vs VAZAO (latencia=0), relativo ao baseline ===")
    for at in ATTACKS:
        base = next((r for r in rows if r["attack"]==at and r["latencia_ms"]==0 and r["vazao_mbit"]==0), None)
        if not base: continue
        line = [f"{at}:"]
        for rate in RATES:
            r = next((r for r in rows if r["attack"]==at and r["latencia_ms"]==0 and r["vazao_mbit"]==rate), None)
            if r: line.append(f"{'semlim' if rate==0 else str(rate)+'mbit'}={r['bytes_rate']:.0f}({r['bytes_rate']/base['bytes_rate']*100:.0f}%)" if base['bytes_rate'] else f"{rate}={r['bytes_rate']:.0f}")
        print("  " + "  ".join(line))
    print(f"\nOK -> {out} ({len(rows)} condicoes)")


if __name__ == "__main__":
    main()
