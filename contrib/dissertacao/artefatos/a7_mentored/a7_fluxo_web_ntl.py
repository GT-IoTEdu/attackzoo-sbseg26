#!/usr/bin/env python3
"""A7 / H3 — IAT por fluxo da varredura web no WAN real, com o MESMO extrator e a MESMA
agregação do D1 §2.3 (bloco_d/D1_MEDICAO_FLUXO.md).

Extrator: NTLFlowLyzer da trilha C, via `a6_fluxo_sob_degradacao.run_ntl` (mesmo source,
venv e configuração usados no D1).
Agregação (reproduz os números do D1, 0,34 / 21,4 / 163 ms em 0 / 30 / 170 ms):
média de `fwd_packets_IAT_mean` sobre os fluxos com `fwd_packets_count` ≥ 2, excluindo o
sentinela do NTLFlowLyzer (IAT ≈ 1,79×10⁹ s em fluxos de 1 pacote; corte em 10⁶ s).

Entrada: as janelas da varredura web recortadas por a7_analise.py
(execucoes/analise/<exec>__<pos>__web_simple_scanner.pcap).
Saída: a7_fluxo_web.csv (versionado) e resumo por posicionamento.

Uso: /usr/bin/python3 a7_fluxo_web_ntl.py
"""
import csv
import glob
import statistics as st
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "a6_sensibilidade"))
import a6_fluxo_sob_degradacao as d1  # noqa: E402  (run_ntl: mesmo NTLFlowLyzer/venv/config do D1)
sys.path.pop(0)

JANELAS = HERE / "execucoes" / "analise"
OUTDIR = JANELAS / "fluxo_ntl_web_pcap"
OUT_CSV = HERE / "a7_fluxo_web.csv"
SENTINELA_S = 1e6


def agrega(outcsv):
    partes = sorted([outcsv] + list(outcsv.parent.glob(outcsv.name + "[0-9]*")))
    linhas = [r for p in partes if p.is_file() for r in csv.DictReader(open(p))]
    ok = [float(r["fwd_packets_IAT_mean"]) for r in linhas
          if float(r["fwd_packets_IAT_mean"]) < SENTINELA_S and int(float(r["fwd_packets_count"])) >= 2]
    return len(linhas), len(ok), (1000 * st.mean(ok) if ok else None)


def main():
    OUTDIR.mkdir(parents=True, exist_ok=True)
    linhas = []
    # só execuções do piloto (as que estão em a7_resultados.csv), fora as excluídas
    piloto = {r["exec"] for r in csv.DictReader(open(HERE / "a7_resultados.csv"))}
    for pcap in sorted(JANELAS.glob("*__web_simple_scanner.pcap")):
        exec_id, pos, _ = pcap.stem.split("__")
        if exec_id not in piloto:
            continue
        outcsv = OUTDIR / f"{pcap.stem}.csv"
        if not (outcsv.is_file() or list(OUTDIR.glob(outcsv.name + "[0-9]*"))):
            # o NTLFlowLyzer só lê pcap (libpcap); as janelas do tshark saem em pcapng -> 0 fluxos
            conv = OUTDIR / f"{pcap.stem}.libpcap.pcap"
            subprocess.run(["editcap", "-F", "pcap", str(pcap), str(conv)], check=True)
            d1.run_ntl(conv, outcsv)
        nfl, nok, iat = agrega(outcsv)
        linhas.append({"exec": exec_id, "posicionamento": pos, "fluxos": nfl, "fluxos_multipacote": nok,
                       "iat_fwd_mean_ms": round(iat, 3) if iat is not None else ""})
        print(f"  {exec_id} {pos}: fluxos={nfl} multipacote={nok} IAT_fwd_mean={iat if iat is None else round(iat, 2)} ms")
    with open(OUT_CSV, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(linhas[0].keys()))
        w.writeheader()
        w.writerows(linhas)
    print(f"\n[a7] {len(linhas)} janelas em {OUT_CSV}\n=== mediana [mín–máx] por posicionamento ===")
    for pos in ("go-go", "mg-go", "rs-go", "pe-pe", "rs-pe"):
        v = [r["iat_fwd_mean_ms"] for r in linhas if r["posicionamento"] == pos and r["iat_fwd_mean_ms"] != ""]
        f = [r["fluxos"] for r in linhas if r["posicionamento"] == pos]
        if v:
            print(f"  {pos}: IAT {st.median(v):.2f} [{min(v):.2f}–{max(v):.2f}] ms | fluxos {st.median(f):.0f} (n={len(v)})")


if __name__ == "__main__":
    main()
