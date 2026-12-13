#!/usr/bin/env python3
"""A6b — análise pré-registrada (protocolo/criterio_perturbacoes_a6b.md). Lê a6b_coleta.csv e gera
A6B_RESULTADO.md e execucoes/a6b_perturbacoes/a6b_resumo.csv. Mesma definição de detecção do A6
(a6_envelope.py): a célula detecta, num motor, se a média de |assinaturas ∩ S0| nas repetições é > 0;
S0 vem de R30 (união das repetições), sem Notice::ACTION_LOG no Zeek."""
from __future__ import annotations

import csv
import statistics as st
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "execucoes" / "a6b_perturbacoes"
COLETA = OUT / "a6b_coleta.csv"
RESUMO = OUT / "a6b_resumo.csv"
RESULT = HERE / "A6B_RESULTADO.md"
A6 = HERE / "a6_coleta.csv"
ENGINES = ("snort", "suricata", "zeek")
CONDS = ("R30", "P1", "P5", "J10", "M1280")
EXCLUDE = {"Notice::ACTION_LOG"}

# faixas pré-registradas (retenção relativa a R30)
BANDS = {
    ("syn_flood", "P1"): (0.95, 1.03), ("syn_flood", "P5"): (0.90, 1.00),
    ("icmp_flood", "P1"): (0.95, 1.03), ("icmp_flood", "P5"): (0.90, 1.00),
    ("coap_get_flood", "P1"): (0.34, 0.75), ("coap_get_flood", "P5"): (0.09, 0.31),
    ("coap_get_flood", "J10"): (0.90, 1.10), ("coap_get_flood", "M1280"): (0.95, 1.05),
    ("web_simple_scanner", "P1"): (0.55, 0.97), ("web_simple_scanner", "P5"): (0.15, 0.70),
    ("web_simple_scanner", "J10"): (0.85, 1.15), ("web_simple_scanner", "M1280"): (0.95, 1.25),
}
for at in ("syn_flood", "icmp_flood"):
    for c in ("J10", "M1280"):
        BANDS[(at, c)] = (0.95, 1.05)


def sigset(row: dict, eng: str) -> set[str]:
    return {x for x in (row.get(f"{eng}_sigs") or "").split("|") if x and x not in EXCLUDE}


def fmt(x, nd=3):
    return "—" if x is None else f"{x:.{nd}f}".replace(".", ",")


def main() -> int:
    raw = list(csv.DictReader(open(COLETA)))
    best: dict[tuple, dict] = {}
    for r in raw:  # a linha sem erro prevalece (reexecução pré-registrada)
        k = (r["attack"], r["condicao"], int(r["rep"]))
        if k not in best or (best[k].get("erro") and not r.get("erro")):
            best[k] = r
    rows = [r for r in best.values() if not r.get("erro")]
    missing = sorted(k for k, r in best.items() if r.get("erro"))
    attacks = sorted({r["attack"] for r in rows})
    cell = defaultdict(list)
    for r in rows:
        cell[(r["attack"], r["condicao"])].append(r)
    a6_30 = defaultdict(list)
    if A6.is_file():
        for r in csv.DictReader(open(A6)):
            if int(r["latencia_ms"]) == 30 and int(r["vazao_mbit"]) == 0 and not r.get("erro"):
                a6_30[r["attack"]].append(int(r["pacotes_cap"]))
    out, md_rows, h1_fail = [], [], []
    sanity = {}
    for at in attacks:
        ref = cell.get((at, "R30"), [])
        ref_pk = st.mean(int(r["pacotes_cap"]) for r in ref) if ref else None
        S0 = {e: set().union(*(sigset(r, e) for r in ref)) if ref else set() for e in ENGINES}
        if ref_pk and a6_30.get(at):
            sanity[at] = ref_pk / st.mean(a6_30[at])
        for c in CONDS:
            reps = cell.get((at, c), [])
            if not reps:
                continue
            pk = st.mean(int(r["pacotes_cap"]) for r in reps)
            rec = {"attack": at, "condicao": c, "reps": len(reps), "pacotes": round(pk),
                   "retencao": round(pk / ref_pk, 3) if ref_pk else None}
            det_any = False
            for e in ENGINES:
                inter = [len(sigset(r, e) & S0[e]) for r in reps]
                det = st.mean(inter) > 0
                det_any |= det
                rec[f"{e}_detectado"] = int(det)
                rec[f"{e}_reps_detectadas"] = sum(1 for x in inter if x > 0)
                rec[f"{e}_retencao_sig"] = round(st.mean(inter) / (len(S0[e]) or 1), 3)
            rec["qualquer_motor"] = int(det_any)
            band = BANDS.get((at, c))
            rec["faixa"] = f"[{band[0]}; {band[1]}]" if band else ""
            rec["veredito"] = ("" if not band or rec["retencao"] is None else
                               ("confirmada" if band[0] <= rec["retencao"] <= band[1] else "refutada"))
            if c != "R30" and not det_any:
                h1_fail.append((at, c))
            out.append(rec)
    cols = list(dict.fromkeys(k for r in out for k in r))
    with RESUMO.open("w", newline="") as h:
        w = csv.DictWriter(h, fieldnames=cols, lineterminator="\n")
        w.writeheader(); w.writerows(out)
    web = {r["condicao"]: r["retencao"] for r in out if r["attack"] == "web_simple_scanner"}
    mono = (web.get("P5") is not None and web.get("P1") is not None and web["P5"] < web["P1"] < 1)
    sane_fail = [a for a, v in sanity.items() if a != "ssh_bruteforce" and not 0.8 <= v <= 1.25]
    md = ["# A6b — perda, jitter e MTU sobre 30 ms: resultado", "",
          "> Gerado por `a6b_analise.py` a partir de `execucoes/a6b_perturbacoes/a6b_coleta.csv`. Pré-registro:",
          "> `protocolo/criterio_perturbacoes_a6b.md`. A interpretação é redigida à mão abaixo.", "",
          f"- Execuções válidas: {len(rows)} de {len(best)}; faltantes: {missing or 'nenhuma'}",
          "- Sanidade de R30 contra o A6 (30 ms, sem limite): "
          + ", ".join(f"{a} {fmt(v, 2)}" for a, v in sorted(sanity.items()))
          + (f" — **fora da faixa: {sane_fail}**" if sane_fail else " — dentro da faixa (exceto SSH, sem critério)"),
          f"- **H1 (detecção em todas as 24 células perturbadas):** "
          + ("confirmada" if not h1_fail else f"refutada em {h1_fail}"),
          f"- **H4 monotonicidade web (P5 < P1 < 1):** {'confirmada' if mono else 'refutada'}", "",
          "| Ataque | Condição | Retenção | Faixa | Veredito | Snort | Suricata | Zeek |",
          "|---|---|---|---|---|---|---|---|"]
    for r in out:
        md.append(f"| {r['attack']} | {r['condicao']} | {fmt(r['retencao'])} | {r['faixa']} | {r['veredito']} | "
                  + " | ".join(f"{r[f'{e}_reps_detectadas']}/{r['reps']} ({fmt(r[f'{e}_retencao_sig'], 2)})"
                               for e in ENGINES) + " |")
    md += ["", "Colunas dos motores: repetições com ao menos uma assinatura de S0 (retenção média de assinaturas).", ""]
    tail = "\n## Interpretação\n\n_A redigir após a leitura dos dados._\n"
    if RESULT.is_file():  # interpretação redigida à mão: preservada
        prev = RESULT.read_text()
        if "\n## Interpretação" in prev and "_A redigir" not in prev:
            tail = prev[prev.index("\n## Interpretação"):]
    RESULT.write_text("\n".join(md) + tail)
    print(f"A6B_ANALISE_OK -> {RESULT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
