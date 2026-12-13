#!/usr/bin/env python3
"""A6 — envelope de transferencia a partir da coleta de sensibilidade.

Le `a6_coleta.csv` (saida do a6_driver) e computa, de forma AUTO-CALIBRADA pelo
baseline (0 ms / sem limite de banda) e INDEPENDENTE de mapeamento externo:

- S0(ataque,motor) = conjunto de assinaturas que disparam no baseline (ref.).
- Por celula: `detectado` = (assinaturas da celula) ∩ S0 ≠ ∅ ; `retencao_sig` =
  |∩S0|/|S0| ; `retencao_alertas` = alertas/alertas_baseline ; `retencao_pkts` =
  pacotes/pacotes_baseline (fidelidade de captura sob degradacao).
- Reps agregadas por media.

O ENVELOPE e a regiao (latencia × vazao) em que a deteccao do testbed (LAN) se
transfere para condicoes WAN. Saidas: `a6_envelope_por_celula.csv` + `A6_RESULTADO.md`.

Uso: python3 a6_envelope.py
"""
from __future__ import annotations
import csv, statistics as st
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
COLETA = HERE / "execucoes" / "a6_sensibilidade" / "a6_coleta.csv"
OUT_CSV = HERE / "execucoes" / "a6_sensibilidade" / "a6_envelope_por_celula.csv"
OUT_MD = HERE / "A6_RESULTADO.md"
ENGINES = ("snort", "suricata", "zeek")
NICE = {"syn_flood": "dos_syn_flood", "icmp_flood": "dos_icmp_flood",
        "coap_get_flood": "iot_coap_get_flood", "ssh_bruteforce": "bf_ssh",
        "port_scanner_tcp": "recon_port_scanner_tcp", "web_simple_scanner": "recon_web_simple_scanner"}


def sigset(row, eng):
    s = row.get(f"{eng}_sigs", "") or ""
    return set(x for x in s.split("|") if x)


def main():
    rows = list(csv.DictReader(open(COLETA)))
    attacks = sorted({r["attack"] for r in rows})
    lats = sorted({int(r["latencia_ms"]) for r in rows})
    rates = sorted({int(r["vazao_mbit"]) for r in rows})  # 0 = sem limite

    # baseline por (ataque, motor): S0, alertas medios, pacotes medios
    base = {}
    for at in attacks:
        bl = [r for r in rows if r["attack"] == at and int(r["latencia_ms"]) == 0 and int(r["vazao_mbit"]) == 0]
        bpk = st.mean(int(r["pacotes_cap"]) for r in bl)
        for eng in ENGINES:
            S0 = set().union(*(sigset(r, eng) for r in bl)) if bl else set()
            ba = st.mean(int(r[f"{eng}_alertas"]) for r in bl) if bl else 0
            base[(at, eng)] = {"S0": S0, "alertas": ba, "pkts": bpk}

    # por celula (media das reps)
    out = []
    cell = defaultdict(list)
    for r in rows:
        cell[(r["attack"], int(r["latencia_ms"]), int(r["vazao_mbit"]))].append(r)
    for (at, lat, rate), reps in sorted(cell.items()):
        pk = st.mean(int(r["pacotes_cap"]) for r in reps)
        base_pk = base[(at, "snort")]["pkts"] or 1
        rec = {"attack": at, "attack_id": NICE.get(at, at), "latencia_ms": lat,
               "vazao_mbit": rate, "reps": len(reps),
               "pacotes": round(pk), "retencao_pkts": round(pk / base_pk, 3)}
        det_any = False
        for eng in ENGINES:
            S0 = base[(at, eng)]["S0"]
            inter = [len(sigset(r, eng) & S0) for r in reps]
            fired = st.mean(inter)
            detected = fired > 0
            det_any = det_any or detected
            ba = base[(at, eng)]["alertas"] or 1
            al = st.mean(int(r[f"{eng}_alertas"]) for r in reps)
            rec[f"{eng}_detectado"] = int(detected)
            rec[f"{eng}_retencao_sig"] = round(fired / (len(S0) or 1), 3)
            rec[f"{eng}_retencao_alertas"] = round(al / ba, 3)
        rec["qualquer_motor_detectou"] = int(det_any)
        out.append(rec)

    cols = (["attack", "attack_id", "latencia_ms", "vazao_mbit", "reps", "pacotes", "retencao_pkts"] +
            [f"{e}_{m}" for e in ENGINES for m in ("detectado", "retencao_sig", "retencao_alertas")] +
            ["qualquer_motor_detectou"])
    with OUT_CSV.open("w", newline="") as h:
        w = csv.DictWriter(h, fieldnames=cols, lineterminator="\n")
        w.writeheader(); w.writerows(out)

    # ---- markdown ----
    def grid(at, metric):
        """tabela latencia(linhas) x vazao(colunas)."""
        lines = ["| RTT\\vazão | " + " | ".join(("sem lim." if v == 0 else f"{v} mbit") for v in rates) + " |",
                 "|" + "---|" * (len(rates) + 1)]
        for lat in lats:
            cells = []
            for rate in rates:
                rec = next(r for r in out if r["attack"] == at and r["latencia_ms"] == lat and r["vazao_mbit"] == rate)
                cells.append(metric(rec))
            lines.append(f"| **{lat} ms** | " + " | ".join(cells) + " |")
        return "\n".join(lines)

    md = ["# A6 — Experimento de sensibilidade (latência × vazão): resultado e envelope de transferência",
          "", "Fecha a cadeia A4→A5→A6 (Frente A / QP4). Mede como a **detecção** de ataques",
          "capturados no testbed (bridge Docker, LAN) se transfere para condições WAN emuladas",
          "(`tc`/`netem`, perfil RNP). Alimenta A8 (envelope) e D1 (convergência A6+B8+C5).",
          "_Escrito para: autor + banca._", "",
          "## 1. Desenho (reexecutável)",
          "- **Ataque ao vivo sob netem**, isolado em rede Docker `a6-net` (nunca docker0/NIC do host).",
          "- Grade reduzida: **6 ataques × 3 latências {0,30,170} ms × 3 vazões {sem limite,10,1 mbit} × 2 reps = 108 células**, × 3 motores GT v1 (mesmas imagens de B5).",
          "- Métrica **auto-calibrada pelo baseline** (0 ms/sem limite) e independente de mapeamento: `S0` = assinaturas no baseline; `detectado` = a célula re-dispara ∩ `S0`; retenções de assinatura/alertas/pacotes relativas ao baseline.",
          "- A5 calibrado (`calibracao_netem.csv`): RTT cravado (0/30/80/170 ms), rate fiel; 15/16 células na tolerância (a exceção 170 ms/100 mbit é TCP limitado por RTT, não falha do netem).",
          "", "## 2. Envelope por ataque — `qualquer_motor_detectou` (✓ transfere / ✗ quebra)"]
    for at in attacks:
        md.append(f"\n### {at} (`{NICE.get(at, at)}`)")
        md.append(grid(at, lambda r: "✓" if r["qualquer_motor_detectou"] else "✗"))
        # retencao de pacotes (fidelidade de captura)
        md.append("\nFidelidade de captura (pacotes relativos ao baseline):")
        md.append(grid(at, lambda r: f"{r['retencao_pkts']*100:.0f}%"))

    # sintese por motor: fracao de celulas degradadas (lat>0 ou rate>0) com deteccao mantida
    md += ["", "## 3. Síntese por motor (robustez à degradação)",
           "Fração das 8 células degradadas (exclui o baseline) de cada ataque em que o motor manteve a detecção:",
           "", "| Ataque | snort | suricata | zeek | qualquer |", "|---|---|---|---|---|"]
    for at in attacks:
        deg = [r for r in out if r["attack"] == at and not (r["latencia_ms"] == 0 and r["vazao_mbit"] == 0)]
        frac = lambda key: f"{sum(r[key] for r in deg)}/{len(deg)}"
        md.append(f"| {at} | {frac('snort_detectado')} | {frac('suricata_detectado')} | "
                  f"{frac('zeek_detectado')} | {frac('qualquer_motor_detectou')} |")

    md += ["", "## 4. Leitura", "",
           "- **Latência** (0→170 ms) e **vazão** (sem limite→1 mbit) definem a fronteira do envelope: a",
           "  região (RTT, banda) em que o resultado do testbed LAN permanece válido para WAN.",
           "- Detecção que persiste em toda a grade = **transferível**; detecção que some em células",
           "  degradadas = **sensível ao enlace** (declarar como limitação do testbed para aquele ataque).",
           "- A retenção de pacotes isola *perda de captura por banda* de *perda de detecção por regra*.",
           "", "## 5. Artefatos",
           "- `a6_driver.py` (coletor), `a5_netem.py` (+ `calibracao_netem.csv`), `a6_envelope.py` (este).",
           "- `execucoes/a6_sensibilidade/a6_coleta.csv` (108 células, assinaturas cruas) +",
           "  `a6_envelope_por_celula.csv` (detecção/retenções por célula)."]
    OUT_MD.write_text("\n".join(md) + "\n")
    print(f"OK -> {OUT_CSV.name} ({len(out)} células) + {OUT_MD.name}")


if __name__ == "__main__":
    main()
