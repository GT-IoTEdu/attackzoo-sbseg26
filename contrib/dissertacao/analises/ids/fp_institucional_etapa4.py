#!/usr/bin/env python3
"""FP institucional — Etapa 4: impacto na cobertura do B5 (protocolo/criterio_fp_institucional.md, secao 8).

Recalcula a cobertura confirmatoria do B5 SEM creditar as assinaturas institucionais que disparam sobre
trafego benigno (resultado da Etapa 1, `resultados_semanticos/fp_institucional/fp_por_assinatura.csv`).

Procedimento (pre-registrado):
  1. Pares (ataque, motor) afetados = aqueles cujo conjunto de assinaturas creditaveis (mapeamento
     confirmatorio v1: mappings + family_generic) contem alguma assinatura com FP.
  2. Para TODAS as tarefas B5 desses pares, rele as saidas brutas preservadas
     (`execucoes/b5_iotedu_matriz/`) com a MESMA funcao `process_task` do B5 (janela + endpoint + L2-aware):
       a) com o mapeamento original -> deve reproduzir exatamente o `cobertura_por_tarefa.csv` publicado
          (checagem de integridade; aborta se divergir);
       b) sem as assinaturas com FP sistematico (variante 1, principal);
       c) sem as assinaturas com qualquer FP (variante 2, limite inferior).
  3. As demais tarefas mantem o resultado publicado (nao podem mudar: nenhuma assinatura delas foi retirada).

Saidas em resultados_semanticos/fp_institucional/:
  etapa4_tarefas_relidas.csv, etapa4_cobertura_familia_motor.csv, etapa4_ataques.csv, etapa4_resumo.json
"""
from __future__ import annotations

import csv
import importlib.util
import json
from collections import Counter, defaultdict
from pathlib import Path

IDS = Path(__file__).resolve().parent
B5_RUN = IDS / "execucoes" / "b5_iotedu_matriz"
B5_CSV = IDS / "resultados_semanticos" / "b5_iotedu_confirmatorio" / "cobertura_por_tarefa.csv"
FP_SIGS = IDS / "resultados_semanticos" / "fp_institucional" / "fp_por_assinatura.csv"
MAPPING = IDS / "mapeamento_confirmatorio_v1.json"
OUT = IDS / "resultados_semanticos" / "fp_institucional"
DET = ("specific_detection", "generic_semantically_related_detection")


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


pms = _load("parser_matriz", IDS / "parsear_matriz_semantica.py")
pp = pms.pp


def build_maps(mapping: dict, drop: set[tuple[str, str]]):
    """lookup/fam_generic como em parsear_matriz_semantica.main, sem as assinaturas em `drop`."""
    lookup = {(i["attack_id"], i["engine"], i["signature"]): i["outcome"] for i in mapping["mappings"]
              if (i["engine"], i["signature"]) not in drop}
    fam = {(i["engine"], i["signature"]): set(i["applies_to_attack_ids"]) for i in mapping.get("family_generic", [])
           if (i["engine"], i["signature"]) not in drop}
    return lookup, fam


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--fp", nargs="+", type=Path, default=[FP_SIGS],
                    help="CSVs de assinaturas com FP (uniao); padrao = Etapa 1. Adendo A.8: + etapa2_fp_por_assinatura.csv")
    ap.add_argument("--prefix", default="etapa4_", help="prefixo dos arquivos de saida")
    args = ap.parse_args(argv)
    P = args.prefix
    mapping = pp.load_json(MAPPING)
    diag = mapping["diagnostic_rules"]
    taxonomy = pms.load_taxonomy()
    l2 = pms.load_l2_attacks()

    fp_rows = [r for f in args.fp for r in csv.DictReader(f.open(encoding="utf-8"))]
    drop_v1 = {(r["engine"], r["signature"]) for r in fp_rows if r["classificacao"] == "FP_sistematico"}
    drop_v2 = {(r["engine"], r["signature"]) for r in fp_rows}

    # assinaturas creditaveis por (ataque, motor)
    cred: dict[tuple[str, str], set[str]] = defaultdict(set)
    for i in mapping["mappings"]:
        if i["outcome"] in DET:
            cred[(i["attack_id"], i["engine"])].add(i["signature"])
    for i in mapping.get("family_generic", []):
        for a in i["applies_to_attack_ids"]:
            cred[(a, i["engine"])].add(i["signature"])
    affected = {k for k, sigs in cred.items() if any((k[1], s) in drop_v2 for s in sigs)}

    b5 = list(csv.DictReader(B5_CSV.open(encoding="utf-8")))
    b5_idx = {(r["case_id"], r["engine"]): r for r in b5}
    targets = [r for r in b5 if (r["base_attack"], r["engine"]) in affected]
    print(f"Pares afetados: {len(affected)}; tarefas a reler: {len(targets)}", flush=True)

    maps = {"orig": build_maps(mapping, set()), "v1": build_maps(mapping, drop_v1), "v2": build_maps(mapping, drop_v2)}
    relidas, divergencias = [], []
    for n, r in enumerate(targets, 1):
        cid, eng = r["case_id"], r["engine"]
        latest = pp.load_json(B5_RUN / "tasks" / cid / eng / "latest.json")
        res = {}
        for tag, (lookup, fam) in maps.items():
            res[tag] = pms.process_task(B5_RUN, cid, eng, latest, diag, lookup, taxonomy, fam, l2)
        o = res["orig"]
        for f in ("mapped_outcome", "mapped_specific", "mapped_generic", "relevant_alerts"):
            if str(o[f]) != str(r[f]):
                divergencias.append(f"{cid}/{eng} {f}: publicado={r[f]} relido={o[f]}")
        relidas.append({"case_id": cid, "base_attack": r["base_attack"], "family_id": r["family_id"],
                        "level": r["level"], "run_id": r["run_id"], "engine": eng,
                        "b5_publicado": r["mapped_outcome"], "relido_original": o["mapped_outcome"],
                        "v1_sem_fp_sistematico": res["v1"]["mapped_outcome"],
                        "v2_sem_qualquer_fp": res["v2"]["mapped_outcome"],
                        "spec_orig": o["mapped_specific"], "gen_orig": o["mapped_generic"],
                        "spec_v1": res["v1"]["mapped_specific"], "gen_v1": res["v1"]["mapped_generic"]})
        if n % 50 == 0:
            print(f"  {n}/{len(targets)}", flush=True)

    if divergencias:
        (OUT / f"{P}divergencias.txt").write_text("\n".join(divergencias), encoding="utf-8")
        print(f"ABORTADO: {len(divergencias)} divergencias na reproducao do B5 (ver {P}divergencias.txt)")
        return 2
    print("Reproducao do B5: OK (todas as tarefas relidas batem com o publicado)", flush=True)

    # outcome final por tarefa em cada cenario
    new = {(x["case_id"], x["engine"]): x for x in relidas}
    def outcome(r, tag):
        x = new.get((r["case_id"], r["engine"]))
        if x is None:
            return r["mapped_outcome"]
        return {"b5": x["b5_publicado"], "v1": x["v1_sem_fp_sistematico"], "v2": x["v2_sem_qualquer_fp"]}[tag]

    tags = ("b5", "v1", "v2")
    total = len(b5)
    resumo = {"protocolo": "protocolo/criterio_fp_institucional.md secao 8", "tarefas": total,
              "fontes_fp": [str(f.name) for f in args.fp],
              "pares_afetados": len(affected), "tarefas_relidas": len(relidas), "reproducao_b5": "ok",
              "assinaturas_retiradas": {"v1": len(drop_v1), "v2": len(drop_v2)}}
    fam_eng = defaultdict(lambda: Counter())
    atk = defaultdict(lambda: {t: Counter() for t in tags})
    for r in b5:
        for t in tags:
            o = outcome(r, t)
            d = o in DET
            fam_eng[(r["family_id"], r["engine"])][f"{t}_det"] += d
            fam_eng[(r["family_id"], "todos")][f"{t}_det"] += d
            atk[r["base_attack"]][t][r["level"]] += d
            atk[r["base_attack"]][t]["spec"] += o == DET[0]
        fam_eng[(r["family_id"], r["engine"])]["tarefas"] += 1
        fam_eng[(r["family_id"], "todos")]["tarefas"] += 1
    for t in tags:
        det = [r for r in b5 if outcome(r, t) in DET]
        lv = Counter(r["level"] for r in det)
        lv_cases = {L: len({(r["base_attack"], r["run_id"]) for r in det if r["level"] == L}) for L in ("L0", "L1", "L2", "L3")}
        atks = {r["base_attack"] for r in det}
        resumo[t] = {
            "detectadas": len(det), "cobertura": round(len(det) / total, 4),
            "especificas": sum(outcome(r, t) == DET[0] for r in det),
            "genericas": sum(outcome(r, t) == DET[1] for r in det),
            "por_motor": {e: {"det": sum(1 for r in det if r["engine"] == e),
                              "cobertura": round(sum(1 for r in det if r["engine"] == e) / 1200, 4)}
                          for e in ("snort", "suricata", "zeek")},
            "casos_por_nivel_qualquer_motor": {L: f"{lv_cases[L]}/300" for L in lv_cases},
            "ataques_detectados": len(atks),
            "ataques_por_nivel": {L: len({r["base_attack"] for r in det if r["level"] == L}) for L in ("L0", "L1", "L2", "L3")},
        }
    perdidos = sorted({a for a in atk if any(atk[a]["b5"].values()) and not any(v for k, v in atk[a]["v1"].items() if k != "spec")})
    resumo["ataques_que_deixam_de_ser_detectados_v1"] = perdidos

    def write(name, rows):
        with (OUT / name).open("w", newline="", encoding="utf-8") as h:
            w = csv.DictWriter(h, fieldnames=list(rows[0].keys()), lineterminator="\n")
            w.writeheader(); w.writerows(rows)

    write(f"{P}tarefas_relidas.csv", relidas)
    write(f"{P}cobertura_familia_motor.csv", [
        {"family_id": f, "engine": e, "tarefas": c["tarefas"],
         **{f"{t}_det": c[f"{t}_det"] for t in tags},
         **{f"{t}_cobertura": round(c[f"{t}_det"] / c["tarefas"], 4) for t in tags}}
        for (f, e), c in sorted(fam_eng.items())])
    write(f"{P}ataques.csv", [
        {"base_attack": a, "family_id": taxonomy.get(a, ""),
         **{f"{t}_det": sum(v for k, v in atk[a][t].items() if k != "spec") for t in tags},
         "afetado": int(any((a, e) in affected for e in ("snort", "suricata", "zeek")))}
        for a in sorted(atk)])
    (OUT / f"{P}resumo.json").write_text(json.dumps(resumo, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(resumo, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
