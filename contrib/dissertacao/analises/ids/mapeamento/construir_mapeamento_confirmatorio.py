#!/usr/bin/env python3
"""Constroi o MAPEAMENTO CONFIRMATORIO (JSON) a partir da revisao do Leonardo.

Entrada autoritativa: mapeamento_proposto_revisado.csv (revisado 1 linha/assinatura).
Para cada linha calcula o efetivo:
  attack  = attack_id_corrigido or proposto_attack_id
  outcome = outcome_corrigido  or proposto_outcome
Linhas com outcome em {specific_detection, generic_semantically_related_detection}
e attack nao-vazio viram `mappings`. Linhas `unrelated`/`EXCLUIR` sao descartadas.

Caso especial (opcao A, "generico de familia"): assinaturas com outcome generic
e SEM attack unico (detector transversal de DoS/DDoS do Zeek) entram em
`family_generic`: contam como generic para qualquer tarefa cujo attack esteja na
lista `applies_to_attack_ids` (os 15 ataques flood/DoS que o Leonardo listou nos
candidatos do ddos-detector). Fora dessa lista, nao contam.

Casamento de assinatura (lido pelo parser):
  snort/suricata -> GID:SID (ignora rev)   | zeek -> Module::Type exato.

diagnostic_rules sao herdadas do mapeamento piloto (ruido de decoder/preproc/
capture-loss), para manter o filtro de nao-deteccao identico ao sinal preliminar.

Saida: mapeamento_confirmatorio_v1.json (no diretorio ../, ao lado do parser).
"""
from __future__ import annotations
import csv, json
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent          # .../mapeamento
IDS_DIR = SCRIPT_DIR.parent                            # .../analises/ids
DISS = IDS_DIR.parents[1]                              # .../dissertacao
TAX = DISS / "protocolo" / "taxonomia_ataques.csv"
REVISADO = SCRIPT_DIR / "mapeamento_proposto_revisado.csv"
SUPLEMENTO = SCRIPT_DIR / "mapeamento_zeek_suplementar.csv"   # 33 zeek faltantes (bug corrigido)
PILOTO = IDS_DIR / "mapeamento_semantico_piloto_v1.json"
OUT = IDS_DIR / "mapeamento_confirmatorio_v1.json"

COUNT_OUTCOMES = {"specific_detection", "generic_semantically_related_detection"}

# Escopo do generico-de-familia do ddos-detector.zeek: os dirnames que o Leonardo
# listou como candidatos (floods/DoS). Mapeados para attack_id via taxonomia.
DDOS_FAMILY_DIRNAMES = [
    "coap-get-flood", "dos-http-simple", "dos-http-slowloris", "fin-flood",
    "icmp-flood", "icmp-tunnel", "ipv6-mld-flood", "ipv6-ns-flood",
    "ipv6-ra-flood", "mqtt-publisher-flood", "psh-flood", "rst-flood",
    "syn-flood", "udp-flood", "xrce-dds-udp-dos",
]


def norm_sig(engine: str, sig: str) -> str:
    """snort/suricata: GID:SID (descarta rev). zeek: inalterado."""
    if engine in ("snort", "suricata"):
        p = sig.split(":")
        return ":".join(p[:2]) if len(p) >= 2 else sig
    return sig


def load_dir2aid() -> dict[str, str]:
    out = {}
    with TAX.open(encoding="utf-8") as h:
        for r in csv.DictReader(h):
            ay = r.get("attack_yaml", "")
            if ay.count("/") >= 2:
                out[ay.split("/")[-2]] = r["attack_id"]
    return out


def load_valid_attacks() -> set[str]:
    with TAX.open(encoding="utf-8") as h:
        return {r["attack_id"] for r in csv.DictReader(h)}


def main() -> int:
    valid = load_valid_attacks()
    dir2aid = load_dir2aid()
    ddos_scope = [dir2aid[d] for d in DDOS_FAMILY_DIRNAMES if d in dir2aid]
    assert len(ddos_scope) == len(DDOS_FAMILY_DIRNAMES), "dirname ddos sem attack_id"

    diagnostic_rules = json.loads(PILOTO.read_text())["diagnostic_rules"]

    rows = list(csv.DictReader(REVISADO.open(encoding="utf-8")))
    mappings: list[dict] = []
    family_generic: list[dict] = []
    # dedup de family_generic por (engine, assinatura)
    fam_seen: set[tuple[str, str]] = set()
    seen: dict[tuple[str, str, str], str] = {}
    stats = {"specific": 0, "generic": 0, "unrelated": 0, "EXCLUIR": 0,
             "family_generic": 0, "conflitos": 0, "attack_invalido": 0}

    for r in rows:
        engine = r["engine"].strip()
        sig_raw = r["signature"].strip()
        attack = (r["attack_id_corrigido"].strip() or r["proposto_attack_id"].strip())
        outcome = (r["outcome_corrigido"].strip() or r["proposto_outcome"].strip())

        if outcome == "unrelated":
            stats["unrelated"] += 1; continue
        if outcome == "EXCLUIR":
            stats["EXCLUIR"] += 1; continue
        if outcome not in COUNT_OUTCOMES:
            continue

        sig = norm_sig(engine, sig_raw)

        if not attack:
            # generico transversal (ddos): vira family_generic
            if outcome == "generic_semantically_related_detection" and sig:
                key = (engine, sig)
                if key not in fam_seen:
                    fam_seen.add(key)
                    family_generic.append({
                        "engine": engine, "signature": sig,
                        "outcome": "generic_semantically_related_detection",
                        "applies_to_attack_ids": ddos_scope,
                        "note": "Detector transversal de DoS/DDoS; generico de familia (flood/DoS).",
                    })
                    stats["family_generic"] += 1
            continue

        if attack not in valid:
            stats["attack_invalido"] += 1
            print(f"  [AVISO] attack invalido ignorado: {attack} ({engine} {sig_raw})")
            continue

        key = (attack, engine, sig)
        if key in seen and seen[key] != outcome:
            # conflito: specific vence generic
            stats["conflitos"] += 1
            if seen[key] == "specific_detection":
                continue
        seen[key] = outcome
        stats["specific" if outcome == "specific_detection" else "generic"] += 1

    # --- suplemento zeek (33 assinaturas recuperadas; revisao do Leonardo) ---
    sup_added = 0
    if SUPLEMENTO.is_file():
        for r in csv.DictReader(SUPLEMENTO.open(encoding="utf-8")):
            engine = "zeek"
            sig = r["signature"].strip()            # Module::Type (sem normalizacao)
            attack = (r["attack_id_corrigido"].strip() or r["sugerido_attack_id"].strip())
            outcome = (r["outcome_corrigido"].strip() or r["sugerido_outcome"].strip())
            if outcome == "unrelated":
                stats["unrelated"] += 1; continue
            if outcome == "EXCLUIR":
                stats["EXCLUIR"] += 1; continue
            if outcome not in COUNT_OUTCOMES or not attack or not sig:
                continue
            if attack not in valid:
                stats["attack_invalido"] += 1
                print(f"  [AVISO] suplemento attack invalido: {attack} ({sig})"); continue
            key = (attack, engine, sig)
            if key in seen and seen[key] != outcome and seen[key] == "specific_detection":
                continue
            seen[key] = outcome
            stats["specific" if outcome == "specific_detection" else "generic"] += 1
            sup_added += 1

    # materializa mappings deduplicados (specific vence)
    mappings = [{"attack_id": a, "engine": e, "signature": s, "outcome": o}
                for (a, e, s), o in sorted(seen.items())]

    doc = {
        "schema_version": 2,
        "mapping_id": "semantic_mapping_confirmatory_v1",
        "created_on": "2026-11-02",
        "source_csv": ["mapeamento/mapeamento_proposto_revisado.csv", "mapeamento/mapeamento_zeek_suplementar.csv"],
        "review_by": "Leonardo (revisao manual assinatura-a-assinatura contra o executor do GT)",
        "match_policy": {"snort": "gid_sid", "suricata": "gid_sid", "zeek": "module_type"},
        "allowed_outcomes": sorted(COUNT_OUTCOMES),
        "diagnostic_rules": diagnostic_rules,
        "family_generic": family_generic,
        "mappings": mappings,
    }
    OUT.write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")

    print(f"suplemento zeek adicionado: {sup_added} assinaturas")
    print(f"mappings (specific+generic por ataque): {len(mappings)}")
    print(f"  specific={stats['specific']} generic={stats['generic']} "
          f"| descartados: unrelated={stats['unrelated']} EXCLUIR={stats['EXCLUIR']}")
    print(f"family_generic (ddos transversal): {len(family_generic)} assinatura(s), "
          f"escopo={len(ddos_scope)} ataques")
    print(f"conflitos (specific venceu): {stats['conflitos']}; attack_invalido: {stats['attack_invalido']}")
    print(f"-> {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
