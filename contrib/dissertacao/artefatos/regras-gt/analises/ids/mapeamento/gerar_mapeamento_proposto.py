#!/usr/bin/env python3
"""Gera um MAPEAMENTO SEMANTICO CONFIRMATORIO PROPOSTO (rascunho) a partir das
regras/detectores do GT-IoTEdu, para o Leonardo revisar.

Fonte autoritativa: os proprios arquivos do repo ataques-regras-e-assinaturas/
(cada regra tem sid+msg; cada detector Zeek declara Notice::Type). Cada regra que
o GT escreveu para o ataque X e, por intencao de autoria, uma 'specific_detection'
de X -> essa e a proposta default. A correspondencia arquivo->attack_id e
heuristica (nomes diferem: brute-force-ssh<->bf_ssh; port-scanner cobre varios
recon; detectores Zeek genericos), por isso cada linha traz confianca + candidatos
e um flag REVISAR.

Saidas (em mapeamento/):
  - mapeamento_proposto.csv       : 1 linha por assinatura (sid/notice), revisavel
  - correspondencia_arquivo_ataque.csv : resumo arquivo->ataque proposto (revisar isto primeiro)
Formato de revisao: ver README_REVISAO.md.
"""
from __future__ import annotations
import csv, re
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DISS = SCRIPT_DIR.parents[2]                     # .../dissertacao
WS = DISS.parent                                 # .../claude-projects
GT = WS / "ataques-regras-e-assinaturas"
TAX = DISS / "protocolo" / "taxonomia_ataques.csv"

SKIP_RULE_FILES = {"all", "local"}               # all=includes, local=custom vazio
# detectores Zeek "genericos" (nao sao de 1 ataque especifico) -> baixa confianca
GENERIC_ZEEK = {"beaconing-detector", "ddos-detector", "protocol-anomaly-detector",
                "lateral-movement-detector", "data-exfiltration-detector",
                "intelligence-framework", "intel-conn-all", "simir-notice-standards", "local"}


def norm_tokens(s: str) -> set[str]:
    return {t for t in re.split(r"[^a-z0-9]+", s.lower()) if t and t not in {"detector", "detect", "rules", "zeek"}}


def load_taxonomy():
    attacks = []
    with TAX.open(encoding="utf-8") as h:
        for r in csv.DictReader(h):
            dirname = ""
            if r.get("attack_yaml"):
                parts = r["attack_yaml"].split("/")
                if len(parts) >= 3:
                    dirname = parts[-2]
            toks = norm_tokens(r["attack_id"]) | norm_tokens(r.get("name", "")) | norm_tokens(dirname)
            attacks.append({"attack_id": r["attack_id"], "name": r.get("name", ""),
                            "family_id": r.get("family_id", ""), "dirname": dirname, "tokens": toks})
    return attacks


def best_match(file_tokens: set[str], attacks):
    scored = []
    for a in attacks:
        inter = file_tokens & a["tokens"]
        if not inter:
            continue
        # Jaccard + bonus por conter o dirname/attack normalizado
        jac = len(inter) / len(file_tokens | a["tokens"])
        scored.append((round(jac, 3), len(inter), a["attack_id"]))
    scored.sort(reverse=True)
    if not scored:
        return ("", 0.0, [])
    best = scored[0]
    cands = [aid for _, _, aid in scored[1:4]]
    return (best[2], best[0], cands)


def parse_snort_suricata(rules_dir: Path, engine: str, attacks, file_rows, sig_rows):
    for f in sorted(rules_dir.glob("*.rules")):
        stem = f.stem
        if stem in SKIP_RULE_FILES or stem.endswith(".save"):
            continue
        ftoks = norm_tokens(stem)
        proposed, conf, cands = best_match(ftoks, attacks)
        text = f.read_text(errors="replace")
        sigs = []
        # regras podem ser MULTI-LINHA: acumula do inicio da acao ate a linha com sid:
        buf: list[str] = []
        in_rule = False
        for line in text.splitlines():
            ls = line.strip()
            if ls.startswith("#"):
                continue
            if not in_rule and re.match(r"^(alert|drop|reject)\b", ls):
                in_rule, buf = True, [ls]
            elif in_rule:
                buf.append(ls)
            if in_rule and "sid:" in ls:
                block = " ".join(buf)
                sid = re.search(r'sid:\s*(\d+)', block)
                rev = re.search(r'rev:\s*(\d+)', block)
                msg = re.search(r'msg:\s*"([^"]*)"', block)
                if sid:
                    sigs.append((sid.group(1), rev.group(1) if rev else "", msg.group(1) if msg else ""))
                in_rule, buf = False, []
        file_rows.append({"engine": engine, "gt_file": f.name, "n_assinaturas": len(sigs),
                          "proposto_attack_id": proposed, "confianca": conf,
                          "candidatos": ";".join(cands), "REVISAR": "sim" if conf < 0.34 else ""})
        for sid, rev, msg in sigs:
            sig_rows.append({
                "engine": engine, "gt_file": f.name,
                "signature": f"1:{sid}:{rev}" if rev else f"1:{sid}",
                "sid": sid, "rev": rev, "msg_ou_notice": msg,
                "proposto_attack_id": proposed, "proposto_outcome": "specific_detection",
                "confianca": conf, "candidatos": ";".join(cands),
                "REVISAR": "sim" if conf < 0.34 else "",
                "attack_id_corrigido": "", "outcome_corrigido": "", "observacao": "",
            })


def parse_zeek(site_dir: Path, attacks, file_rows, sig_rows):
    for f in sorted(site_dir.glob("*.zeek")):
        stem = f.stem
        text = f.read_text(errors="replace")
        module = re.search(r'^\s*module\s+(\w+)\s*;', text, re.MULTILINE)
        mod = module.group(1) if module else ""
        # extrai membros do enum Notice::Type
        types = []
        for blk in re.finditer(r'redef\s+enum\s+Notice::Type\s*\+=\s*\{(.*?)\}', text, re.DOTALL):
            # remove comentarios de linha ANTES de separar por virgula: membros podem
            # vir precedidos de doc-comment '## ...' em linha propria (ssl-heartbleed,
            # zenoh-*-detector etc.). '#.*' sem MULTILINE ja para no fim de cada linha.
            cleaned = re.sub(r'#.*', '', blk.group(1))
            for raw in cleaned.split(","):
                name = raw.strip()
                if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name):
                    types.append(name)
        if not types:
            continue
        is_generic = stem in GENERIC_ZEEK
        ftoks = norm_tokens(stem)
        proposed, conf, cands = best_match(ftoks, attacks)
        if is_generic:
            conf = min(conf, 0.2)
        file_rows.append({"engine": "zeek", "gt_file": f.name, "n_assinaturas": len(types),
                          "proposto_attack_id": "" if is_generic else proposed, "confianca": conf,
                          "candidatos": ";".join(cands),
                          "REVISAR": "sim" if (is_generic or conf < 0.34) else ""})
        for t in types:
            sig = f"{mod}::{t}" if mod else t
            sig_rows.append({
                "engine": "zeek", "gt_file": f.name, "signature": sig, "sid": "", "rev": "",
                "msg_ou_notice": t,
                "proposto_attack_id": "" if is_generic else proposed,
                "proposto_outcome": "generic_semantically_related_detection" if is_generic else "specific_detection",
                "confianca": conf, "candidatos": ";".join(cands),
                "REVISAR": "sim" if (is_generic or conf < 0.34) else "",
                "attack_id_corrigido": "", "outcome_corrigido": "", "observacao": "",
            })


def main():
    attacks = load_taxonomy()
    file_rows, sig_rows = [], []
    parse_snort_suricata(GT / "snort" / "rules", "snort", attacks, file_rows, sig_rows)
    parse_snort_suricata(GT / "suricata" / "rules", "suricata", attacks, file_rows, sig_rows)
    parse_zeek(GT / "zeek" / "site", attacks, file_rows, sig_rows)

    SCRIPT_DIR.mkdir(parents=True, exist_ok=True)
    with (SCRIPT_DIR / "correspondencia_arquivo_ataque.csv").open("w", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=list(file_rows[0].keys()), lineterminator="\n")
        w.writeheader(); w.writerows(sorted(file_rows, key=lambda r: (r["engine"], r["gt_file"])))
    with (SCRIPT_DIR / "mapeamento_proposto.csv").open("w", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=list(sig_rows[0].keys()), lineterminator="\n")
        w.writeheader(); w.writerows(sorted(sig_rows, key=lambda r: (r["engine"], r["gt_file"], r["sid"], r["signature"])))

    n_rev = sum(1 for r in sig_rows if r["REVISAR"] == "sim")
    print(f"arquivos (regras/detectores): {len(file_rows)}")
    print(f"assinaturas propostas: {len(sig_rows)} (por motor: " +
          ", ".join(f"{e}={sum(1 for r in sig_rows if r['engine']==e)}" for e in ('snort','suricata','zeek')) + ")")
    print(f"assinaturas marcadas REVISAR (baixa confianca/genericas): {n_rev}")
    print(f"correspondencia sem match (proposto vazio): {sum(1 for r in file_rows if not r['proposto_attack_id'])}")


if __name__ == "__main__":
    raise SystemExit(main())
