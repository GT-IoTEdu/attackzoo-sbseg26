#!/usr/bin/env python3
"""B6 — Diagnostico de nao-deteccao por ataque e por motor (condicao B5 iotedu).

Classifica cada celula (ataque x motor) que NAO teve deteccao confirmada em uma de
quatro causas (criterio B6):
  1_sem_trafego        : ausencia de trafego efetivo do ataque na captura
  2_ausencia_de_regra  : nao ha regra GT para o ataque nesse motor
  3_regra_nao_acionada : a regra existe mas nao dispara (ex.: limiar nao atingido)
  4_semantica_incorreta: dispara alerta na janela, mas nao e a assinatura do ataque
                         (cross-fire / rotulo incompativel)
Celulas com deteccao confirmada -> 0_detectado (nao e lacuna).

Arvore de decisao (por celula, B5):
  detectou spec/gen?                      -> 0_detectado
  senao, regra_existe?  nao               -> 2_ausencia_de_regra
                        sim e in_window=0 -> 3_regra_nao_acionada (se pacotes>0)
                                             / 1_sem_trafego (se pacotes=0) [confirmar PCAP]
                        sim e in_window>0  -> 4_semantica_incorreta

`regra_existe(ataque,motor)` vem do inventario de assinaturas GT revisadas
(mapeamento_proposto_revisado.csv + suplemento), atacante efetivo = corrigido|proposto,
QUALQUER outcome (a presenca da assinatura = existe regra).

Distingue lacuna de CONJUNTO-DE-REGRAS de limitacao de MOTOR: se o mesmo ataque e
detectado por outro motor, a causa 2 nesse motor e lacuna do conjunto (nao do motor).

Saidas: b6_diagnostico_b5.csv (por ataque x motor) + b6_resumo.json + contraste B2.
"""
from __future__ import annotations
import csv, json, collections
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
MAPDIR = SCRIPT_DIR / "mapeamento"
RES = SCRIPT_DIR / "resultados_semanticos"
DISS = SCRIPT_DIR.parents[1]
TAX = DISS / "protocolo" / "taxonomia_ataques.csv"
ENGINES = ("snort", "suricata", "zeek")
DET = ("specific_detection", "generic_semantically_related_detection")

# Confirmacoes por inspecao de PCAP (tshark sobre B5) — ver
# resultados_semanticos/b6_checagem_pcap_causa1_vs_3.md. Override por ATAQUE
# (vale para todos os motores: trafego ausente/presente independe do motor).
PCAP_SEM_TRAFEGO = {   # causa 1: trafego caracteristico AUSENTE na captura
    "net_stp_conf_flood": "0 BPDU STP na captura (so sll->ip->tcp->http); Docker bridge nao propaga BPDU ao ponto de captura",
    "net_stp_tcn_flood": "0 BPDU STP na captura; Docker bridge nao propaga BPDU",
    "net_cdp_table_flood": "0 frame CDP na captura; Docker bridge nao propaga CDP",
    "net_ipv6_mld_flood": "0 pacote MLD na captura (16 ICMPv6 = NDP de fundo); multicast link-local IPv6 nao chega ao ponto de captura",
    "iot_xrce_dds_discovery_poison": "RTPS=0 na captura (verificado 2026-11-05): o ataque e REATIVO (responde discovery com RTPS+GUID 0x42) e nada o aciona; os ~117 pkts UDP 8888 sao o PROBE BENIGNO (uxrce_probe_), nao o ataque. Correcao de causa 3->1.",
}
PCAP_COM_TRAFEGO = {   # causa 3 confirmada: trafego presente, abaixo do limiar/predicado
    "net_dhcp_starvation": "16 DHCP (L3) vs limiar 150/10s da regra",
    # CAVEAT (2026-11-05): fragment_abuse/session_hijack contados por udp.port 8888/7400 podem
    # incluir o PROBE BENIGNO (uxrce_probe_); reverificar se o trafego e do ataque (como no
    # discovery_poison, que era benigno -> movido p/ causa 1). Nao sao alvos de B7.
    "iot_xrce_dds_fragment_abuse": "96 pkts UDP XRCE na janela; predicado nao casa [reverificar benigno vs ataque]",
    "iot_xrce_dds_session_hijack": "214 pkts UDP XRCE na janela; predicado nao casa [reverificar benigno vs ataque]",
    "iot_zenoh_pico_memory_exhaustion": "7646 pkts UDP Zenoh (7447) na janela; predicado nao casa",
}


def load_rule_exists() -> dict:
    rule = collections.defaultdict(set)   # (attack,engine) -> {gt_file}
    for r in csv.DictReader((MAPDIR / "mapeamento_proposto_revisado.csv").open(encoding="utf-8")):
        a = r["attack_id_corrigido"].strip() or r["proposto_attack_id"].strip()
        if a:
            rule[(a, r["engine"])].add(r["gt_file"])
    sup = MAPDIR / "mapeamento_zeek_suplementar.csv"
    if sup.is_file():
        for r in csv.DictReader(sup.open(encoding="utf-8")):
            a = r["attack_id_corrigido"].strip() or r["sugerido_attack_id"].strip()
            if a:
                rule[(a, "zeek")].add(r["gt_file"])
    return rule


def load_taxonomy():
    fam = {}
    with TAX.open(encoding="utf-8") as h:
        for r in csv.DictReader(h):
            fam[r["attack_id"]] = r.get("family_id", "")
    return fam


def aggregate(path: Path):
    """por (attack,engine): detected, in_window, relevant, spec, gen, packets_tasks, tasks, l2."""
    agg = collections.defaultdict(lambda: collections.Counter())
    for r in csv.DictReader(path.open(encoding="utf-8")):
        k = (r["base_attack"], r["engine"])
        c = agg[k]
        c["tasks"] += 1
        c["in_window"] += int(r["in_window_events"])
        c["relevant"] += int(r["relevant_alerts"])
        c["spec"] += int(r.get("mapped_specific", 0) or 0)
        c["gen"] += int(r.get("mapped_generic", 0) or 0)
        c["packets_tasks"] += int(int(r["packets"]) > 0)
        c["det_tasks"] += int(r["mapped_outcome"] in DET)
        c["l2"] = int(r.get("l2_strict", 0) or 0)
    return agg


def classify(attack, engine, c, rule, detected_other_engine):
    if c["det_tasks"] > 0:
        return "0_detectado", "deteccao confirmada em >=1 tarefa", "n/a"
    # override confirmado por PCAP (por ataque): causa 1 e a operante/fundamental
    if attack in PCAP_SEM_TRAFEGO:
        extra = "" if (attack, engine) in rule else "; (tambem sem regra neste motor)"
        return "1_sem_trafego", f"[PCAP] {PCAP_SEM_TRAFEGO[attack]}{extra}", "captura_ambiente"
    has_rule = (attack, engine) in rule
    if not has_rule:
        tipo = "conjunto_de_regras"
        ev = "nenhuma assinatura GT para este ataque neste motor"
        if detected_other_engine:
            ev += "; detectado por outro motor (lacuna do conjunto, nao do motor)"
        return "2_ausencia_de_regra", ev, tipo
    files = ";".join(sorted(rule[(attack, engine)]))
    if c["in_window"] == 0:
        if attack in PCAP_COM_TRAFEGO:
            return "3_regra_nao_acionada", f"regra existe ({files}); [PCAP] {PCAP_COM_TRAFEGO[attack]}", "conjunto_de_regras"
        if c["packets_tasks"] > 0:
            return "3_regra_nao_acionada", f"regra existe ({files}); 0 eventos na janela apesar de pacotes processados (limiar/predicado nao satisfeito) [confirmar PCAP p/ cause1]", "conjunto_de_regras"
        return "1_sem_trafego", f"regra existe ({files}); 0 eventos e 0 pacotes na janela [confirmar PCAP]", "execucao"
    return "4_semantica_incorreta", f"regra existe ({files}); {c['in_window']} eventos na janela mas nenhum e a assinatura do ataque (cross-fire/rotulo incompativel)", "conjunto_de_regras"


def main() -> int:
    rule = load_rule_exists()
    fam = load_taxonomy()
    b5 = aggregate(RES / "b5_iotedu_confirmatorio" / "cobertura_por_tarefa.csv")
    b2 = aggregate(RES / "b2_clean_confirmatorio" / "cobertura_por_tarefa.csv")
    attacks = sorted(set(a for (a, e) in b5))

    # quais ataques detectados por ALGUM motor (para distinguir lacuna de motor)
    det_any = collections.defaultdict(bool)
    for (a, e), c in b5.items():
        if c["det_tasks"] > 0:
            det_any[a] = True

    rows = []
    for a in attacks:
        for e in ENGINES:
            c = b5.get((a, e))
            if c is None:
                continue
            causa, evid, tipo = classify(a, e, c, rule, det_any[a])
            rows.append({
                "attack_id": a, "family_id": fam.get(a, ""), "engine": e,
                "causa": causa, "lacuna_tipo": tipo,
                "regra_existe": int((a, e) in rule),
                "det_tasks": c["det_tasks"], "tasks": c["tasks"],
                "eventos_janela": c["in_window"], "alertas_relevantes": c["relevant"],
                "map_spec": c["spec"], "map_gen": c["gen"], "l2_strict": c["l2"],
                "evidencia": evid,
                "revisao_causa": "", "revisao_obs": "",
            })
    out = RES / "b6_diagnostico_b5.csv"
    with out.open("w", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=list(rows[0].keys()), lineterminator="\n")
        w.writeheader(); w.writerows(rows)

    # resumo
    byc = collections.Counter(r["causa"] for r in rows)
    byce = collections.defaultdict(collections.Counter)
    for r in rows:
        byce[r["engine"]][r["causa"]] += 1
    # contraste B2 (baseline clean): fired-but-generic vs nada (sem inventario GT aplicavel)
    b2c = collections.Counter()
    for (a, e), c in b2.items():
        b2c["fired_in_window" if c["in_window"] > 0 else "nada_na_janela"] += 1
    resumo = {
        "condition_primary": "iotedu_on_clean_v1 (B5)",
        "celulas_ataque_motor": len(rows),
        "por_causa": dict(sorted(byc.items())),
        "por_motor_causa": {e: dict(sorted(byce[e].items())) for e in ENGINES},
        "b2_baseline_contraste": {
            "nota": "B2 (clean/upstream) nao roda regras GT; 0 deteccao confirmada por construcao. Celulas com evento na janela = default/decoder disparando (semantica generica, causa 4-like); demais = ausencia de regra no conjunto base.",
            "celulas": dict(sorted(b2c.items())),
        },
    }
    (RES / "b6_resumo.json").write_text(json.dumps(resumo, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("por causa (B5):", dict(sorted(byc.items())))
    for e in ENGINES:
        print(f"  {e}:", dict(sorted(byce[e].items())))
    print(f"-> {out}")
    print(f"-> {RES/'b6_resumo.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
