#!/usr/bin/env python3
"""Comparacao B2(clean) x B5(iotedu) da cobertura CONFIRMATORIA por familia.

Le cobertura_agregada_familia.csv dos dois resultados confirmatorios e produz
um lado-a-lado (conf_especifica/conf_generica/conf_cobertura_fracao) + delta.
Saida: resultados_semanticos/comparacao_b2_b5_confirmatorio_familia.csv
"""
from __future__ import annotations
import csv
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
B2 = SCRIPT_DIR / "resultados_semanticos" / "b2_clean_confirmatorio" / "cobertura_agregada_familia.csv"
B5 = SCRIPT_DIR / "resultados_semanticos" / "b5_iotedu_confirmatorio" / "cobertura_agregada_familia.csv"
OUT = SCRIPT_DIR / "resultados_semanticos" / "comparacao_b2_b5_confirmatorio_familia.csv"


def load(path: Path) -> dict[tuple[str, str], dict]:
    out = {}
    with path.open(encoding="utf-8") as h:
        for r in csv.DictReader(h):
            out[(r["family_id"], r["engine"])] = r
    return out


def main() -> int:
    b2, b5 = load(B2), load(B5)
    keys = sorted(set(b2) | set(b5))
    cols = ["family_id", "engine", "tarefas",
            "b2_conf_especifica", "b2_conf_generica", "b2_conf_cobertura",
            "b5_conf_especifica", "b5_conf_generica", "b5_conf_cobertura",
            "delta_cobertura"]
    rows = []
    for fam, eng in keys:
        a, b = b2.get((fam, eng), {}), b5.get((fam, eng), {})
        def g(d, k): return int(d.get(k, 0) or 0)
        def gf(d, k): return float(d.get(k, 0) or 0)
        rows.append({
            "family_id": fam, "engine": eng,
            "tarefas": g(b or a, "tarefas"),
            "b2_conf_especifica": g(a, "conf_especifica"), "b2_conf_generica": g(a, "conf_generica"),
            "b2_conf_cobertura": gf(a, "conf_cobertura_fracao"),
            "b5_conf_especifica": g(b, "conf_especifica"), "b5_conf_generica": g(b, "conf_generica"),
            "b5_conf_cobertura": gf(b, "conf_cobertura_fracao"),
            "delta_cobertura": round(gf(b, "conf_cobertura_fracao") - gf(a, "conf_cobertura_fracao"), 4),
        })
    with OUT.open("w", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=cols, lineterminator="\n")
        w.writeheader(); w.writerows(rows)
    print(f"-> {OUT} ({len(rows)} linhas familia x motor)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
