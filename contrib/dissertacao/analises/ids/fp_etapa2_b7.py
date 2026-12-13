#!/usr/bin/env python3
"""FP institucional, Etapa 2 — Adendo A.7: regras NOVAS (B7) sobre as capturas com DNS exposto.

Reusa sem alteracao o coletor do B8 (`b8_coletar_fp.run_engine`: condicao ajustada GT+B7, contando so
SID 99xxxxx e notices B7_*) sobre:
  attackzoo-sbseg26/experiments/benign_135_dns/<servico>/<perfil>/runNN/*.pcap
  attackzoo-sbseg26/experiments/benign_infra_dns/<servico>/runNN.pcap
Grava resultados_semanticos/fp_institucional/etapa2_b7_por_caso.csv (1 linha por disparo) e imprime o resumo.
"""
from __future__ import annotations

import csv
import importlib.util
from collections import defaultdict
from pathlib import Path

IDS = Path(__file__).resolve().parent
EXP = IDS.parents[2] / "attackzoo-sbseg26" / "experiments"
OUTDIR = IDS / "resultados_semanticos" / "fp_institucional"

_spec = importlib.util.spec_from_file_location("b8", IDS / "b8_coletar_fp.py")
b8 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(b8)  # type: ignore[union-attr]


def cases(origem: str):
    if origem == "trex":  # Adendo B: experiments/benign_trex/<escala>/sfr.pcap
        for pcap in sorted((EXP / "benign_trex").glob("*/sfr.pcap")):
            yield "trex", "sfr", pcap.parent.name, "run01", pcap
        return
    for pcap in sorted((EXP / "benign_135_dns").rglob("*.pcap")):
        s, p, r = pcap.relative_to(EXP / "benign_135_dns").parts[:3]
        yield "appdns", s, p, r, pcap
    for pcap in sorted((EXP / "benign_infra_dns").rglob("*.pcap")):
        yield "infradns", pcap.parent.name, "infra", pcap.stem, pcap


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('--origem', choices=('etapa2', 'trex'), default='etapa2')
    origem = ap.parse_args(argv).origem
    OUT = OUTDIR / ('trex_b7_por_caso.csv' if origem == 'trex' else 'etapa2_b7_por_caso.csv')
    rows, n = [], 0
    for origin, svc, prof, run, pcap in cases(origem):
        n += 1
        dur = b8.duration_s(pcap)
        for engine in ("snort", "suricata", "zeek"):
            for rule, k in sorted(b8.run_engine(engine, pcap).items()):
                rows.append({"origin": origin, "service": svc, "profile": prof, "run_id": run, "engine": engine,
                             "rule_id": rule, "alerts": k, "duration_s": round(dur, 2),
                             "alerts_per_min": round(k / (dur / 60.0), 2) if dur > 0 else 0.0})
        print(f"[{n}] {origin}/{svc}/{prof}/{run} ok", flush=True)
    with OUT.open("w", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=["origin", "service", "profile", "run_id", "engine", "rule_id", "alerts",
                                          "duration_s", "alerts_per_min"], lineterminator="\n")
        w.writeheader(); w.writerows(rows)
    por_regra = defaultdict(set)
    for r in rows:
        por_regra[(r["engine"], r["rule_id"])].add((r["origin"], r["service"], r["profile"], r["run_id"]))
    print(f"FIM: {n} capturas; {len(rows)} linhas de disparo B7 -> {OUT}")
    for (e, rule), cs in sorted(por_regra.items()):
        print(f"  {e} {rule}: {len(cs)} casos")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
