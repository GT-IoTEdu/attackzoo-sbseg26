#!/usr/bin/env python3
"""TF-A2b, P3 (2ª parte) — uso: /usr/bin/python3 a7l2_taxa.py: bytes e taxa dos quadros do ataque na janela, por braço e execução.
Lê os recortes de janela já produzidos por a7l2_analise.py (execucoes/analise/estrat__<braço>__<exec>__<ataque>.pcap)."""
import csv
import statistics as st
import subprocess
import sys
from pathlib import Path

A7 = Path(__file__).resolve().parent
sys.path.insert(0, str(A7))
sys.path.insert(0, str(A7.parent / "cluster_ufrgs"))
import a7l2_gerar_yamls as gen  # noqa: E402
import ufrgs_analise_l2 as f2a  # noqa: E402

TMP = A7 / "execucoes" / "analise"
rows = list(csv.DictReader(open(A7 / "a7l2_resultados.csv")))
CAP_BYTES = 10e6 / 8 * 5  # 10 Mbit/s durante ACTIVE_S = 5 s
out = []
for r in rows:
    if r["braco"] not in ("docker-sim", "k8s-go-go", "k8s-rs-go") or r.get("erro"):
        continue
    aid = next(sp["aid"] for sp in gen.specs() if sp["cat"] == r["ataque"])
    win = TMP / f"estrat__{r['braco']}__{r['exec'].replace('/', '_')}__{r['ataque']}.pcap"
    p = subprocess.run(["tshark", "-r", str(win), "-Y", f2a.FILTRO[aid], "-T", "fields",
                        "-e", "frame.time_epoch", "-e", "frame.len"], capture_output=True, text=True)
    v = [ln.split("\t") for ln in p.stdout.splitlines() if ln.strip()]
    if not v:
        out.append((r["braco"], r["exec"], r["ataque"], 0, 0, 0.0, 0.0))
        continue
    t = [float(a) for a, _ in v]
    b = sum(int(x) for _, x in v)
    dur = max(t) - min(t)
    out.append((r["braco"], r["exec"], r["ataque"], len(v), b, dur, (b * 8 / dur / 1e6) if dur > 0 else 0.0))

with open(A7 / "a7l2_taxa.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["braco", "exec", "ataque", "quadros", "bytes", "dur_s", "mbps"])
    w.writerows(out)

print(f"teto no tempo ativo: {CAP_BYTES/1e6:.2f} MB")
for a in [sp["cat"] for sp in gen.specs()]:
    print(a)
    for br in ("docker-sim", "k8s-go-go", "k8s-rs-go"):
        s = [o for o in out if o[0] == br and o[2] == a]
        if not s:
            continue
        mb = [o[4] / 1e6 for o in s]
        du = [o[5] for o in s]
        rt = [o[6] for o in s]
        print(f"  {br:11s} n={len(s)} MB med={st.median(mb):.2f} [{min(mb):.2f}–{max(mb):.2f}]  "
              f"dur med={st.median(du):.2f} s  Mbit/s med={st.median(rt):.2f} [{min(rt):.2f}–{max(rt):.2f}]  "
              f"frac_teto max={max(mb)/(CAP_BYTES/1e6):.2f}")
