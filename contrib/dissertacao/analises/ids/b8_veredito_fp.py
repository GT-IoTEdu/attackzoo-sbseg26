#!/usr/bin/env python3
"""B8 — Veredito de FP por regra, aplicando o criterio fixado
(dissertacao/protocolo/criterio_rejeicao_fp_b8.md) sobre fp_por_caso.csv.

Por regra B7 (SID 99xxxxx no snort/suricata; Notice B7_*:: no zeek), sobre os casos
benignos do SERVICO PAREADO (15 = 3 perfis x 5 reps):
  X_leve = fracao dos 10 casos baixo+medio com disparo  -> REJEITA se > 10%
  alto   = disparo so no alto -> FLAG; REJEITA se sistematico (>= 3/5 reps)
  Y      = max alertas/min    -> REJEITA se > 5 (qualquer perfil)
  FP cruzado = disparo em servico != pareado -> registra ("regra larga"), nao rejeita
Regras cujo servico pareado NAO esta na campanha benigna (dhcp/dns/arp): "nao coberto".
Regras de scan (sem servico unico): avaliadas contra TODOS os 135 (qualquer disparo = FP).

Saida: resultados_semanticos/b8_fp/veredito_por_regra.csv + resumo no stdout.
"""
from __future__ import annotations
import csv, collections
from pathlib import Path

IDS = Path(__file__).resolve().parent
FP = IDS / "resultados_semanticos" / "b8_fp" / "fp_por_caso.csv"
OUT = IDS / "resultados_semanticos" / "b8_fp" / "veredito_por_regra.csv"

# regra (SID ou Notice) -> servico pareado. "ALL"=avaliar contra todos; "NAO_COBERTO"=sem benigno.
PAIR = {
    "9901001":"http","9901002":"http","9901003":"http","9901004":"http",
    "9902001":"http",
    "9903001":"NAO_COBERTO",            # dhcp (sem servico benigno)
    "9904001":"xrce","9904002":"zenoh","9904003":"zenoh",
    "9905001":"ALL","9905002":"ALL","9905003":"ALL",   # scan: nao deve disparar em nenhum servico unico
    "9906001":"NAO_COBERTO",            # dns (sem servico benigno)
    "9907001":"ssh","9907002":"telnet",
    "B7_Web::LFI_Attempt":"http","B7_Web::Dir_Enumeration":"http",
    "B7_DoS::HTTP_Conn_Flood":"http","B7_DoS::Slowloris":"http",
    "B7_IoT::XRCE_Discovery_Poison":"xrce","B7_IoT::Zenoh_Memory_Exhaustion":"zenoh",
    "B7_Recon::Port_Scan_TCP":"ALL","B7_Recon::Port_Scan_OS":"ALL",
    "B7_Net::ARP_Spoof":"NAO_COBERTO","B7_Net::DHCP_Starvation":"NAO_COBERTO",
}
LIGHT = {"baixo","medio"}


def main() -> int:
    if not FP.is_file():
        print(f"ERRO: {FP} nao existe (rodar b8_coletar_fp.py primeiro)"); return 1
    rows = list(csv.DictReader(FP.open(encoding="utf-8")))
    # indexa disparos: rule -> {(service,profile,run): (alerts, apm)}
    fires = collections.defaultdict(dict)
    rules_seen = set()
    for r in rows:
        rid = r["rule_id"]; rules_seen.add(rid)
        fires[rid][(r["service"], r["profile"], r["run_id"], r["engine"])] = (int(r["alerts"]), float(r["alerts_per_min"]))

    # todas as regras B7 conhecidas (mesmo as que nao dispararam): do PAIR
    all_rules = sorted(PAIR)
    out_rows = []
    for rid in all_rules:
        svc = PAIR[rid]
        rid_fires = fires.get(rid, {})
        # particiona por escopo
        if svc == "NAO_COBERTO":
            # so registra se disparou em algo (nao deveria haver trafego do servico)
            n = sum(1 for (s,p,r,e) in rid_fires)
            out_rows.append(dict(rule_id=rid, servico_pareado=svc, veredito="NAO_COBERTO",
                                 x_leve="-", alto="-", y_max=max([a for (a,_) in rid_fires.values()] or [0]),
                                 fp_cruzado=n, evidencia="servico nao presente na campanha benigna"))
            continue
        if svc == "ALL":
            # qualquer disparo em qualquer servico = FP (scan nao deve ver servico unico como scan)
            hit_cases = {(s,p,r) for (s,p,r,e) in rid_fires}
            ymax = max([apm for (_,apm) in rid_fires.values()] or [0.0])
            svcs = sorted({s for (s,p,r,e) in rid_fires})
            verdict = "REJEITAR" if (len(hit_cases) > 1 or ymax > 5) else ("FLAG" if hit_cases else "MANTER")
            out_rows.append(dict(rule_id=rid, servico_pareado="ALL", veredito=verdict,
                                 x_leve=f"{len(hit_cases)} casos", alto="-", y_max=round(ymax,2),
                                 fp_cruzado=len(hit_cases), evidencia=f"disparou em: {svcs}" if svcs else "0 disparos no benigno"))
            continue
        # servico pareado especifico: denominador = casos do servico
        paired = {(s,p,r) for (s,p,r,e) in rid_fires if s == svc}
        light_hits = {(s,p,r) for (s,p,r) in paired if p in LIGHT}
        alto_hits = {(s,p,r) for (s,p,r) in paired if p == "alto"}
        ymax = max([apm for (s,p,r,e),(a,apm) in rid_fires.items() if s == svc] or [0.0])
        cross = sorted({s for (s,p,r,e) in rid_fires if s != svc})
        x_leve = len(light_hits) / 10.0   # 10 casos baixo+medio
        # veredito
        if x_leve > 0.10 or ymax > 5:
            verdict = "REJEITAR"
        elif len(alto_hits) >= 3:
            verdict = "REJEITAR (alto sistematico)"
        elif alto_hits:
            verdict = "FLAG-ALTO"
        else:
            verdict = "MANTER"
        out_rows.append(dict(rule_id=rid, servico_pareado=svc, veredito=verdict,
                             x_leve=f"{len(light_hits)}/10", alto=f"{len(alto_hits)}/5",
                             y_max=round(ymax,2), fp_cruzado=(";".join(cross) or "0"),
                             evidencia="disparo benigno no servico pareado" if paired else "sem disparo no servico pareado"))

    with OUT.open("w", newline="", encoding="utf-8") as h:
        cols = ["rule_id","servico_pareado","veredito","x_leve","alto","y_max","fp_cruzado","evidencia"]
        w = csv.DictWriter(h, fieldnames=cols, lineterminator="\n")
        w.writeheader(); w.writerows(out_rows)

    print("=== VEREDITO B8 por regra ===")
    for r in out_rows:
        print(f"  {r['rule_id']:34} [{r['servico_pareado']:11}] {r['veredito']:26} x_leve={r['x_leve']} alto={r['alto']} Ymax={r['y_max']} cross={r['fp_cruzado']}")
    import collections as C
    print("\nresumo:", dict(C.Counter(r['veredito'] for r in out_rows)))
    print(f"-> {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
