#!/usr/bin/env python3
"""Ganho de cobertura da condição ajustada (institucional + B7) — análise.

Pré-registro: protocolo/criterio_ganho_ajustada_run05.md. Executar depois de
`b8_ajustada_executar.py` ter concluído as 336 tarefas.

Passos:
  1. Parser semântico (o mesmo do B5) sobre a execução ajustada, três vezes:
     (a) mapeamento confirmatório v1 -> crédito institucional recalculado (checagem de reprodução do B5);
     (b) só créditos B7 (ataque-alvo) -> crédito atribuível às regras novas;
     (c) mapeamento ajustado (v1 + B7) -> união dentro da execução (conferência).
  2. Ajustada = união, por tarefa, do desfecho B5 publicado com o crédito B7 (b).
  3. Medidas do pré-registro: run05 L1-L3 (126 tarefas) primária; ataques; motor; ataque; L0; sensibilidade
     com a base da Etapa 4 ampliada; run04 como validação descritiva.
"""
from __future__ import annotations

import csv
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

IDS = Path(__file__).resolve().parent
RUN = IDS / "execucoes" / "b8_ajustada_matriz"
ENV = IDS / "ambiente_ids_institucional_clean_v1.json"
OUT = IDS / "resultados_semanticos" / "b8_ajustada_run05"
B5 = IDS / "resultados_semanticos" / "b5_iotedu_confirmatorio" / "cobertura_por_tarefa.csv"
ET4 = IDS / "resultados_semanticos" / "fp_institucional" / "etapa4_ampliada_tarefas_relidas.csv"
MAP_V1 = IDS / "mapeamento_confirmatorio_v1.json"
MAP_AJ = IDS / "mapeamento_ajustada_b7_v1.json"
MAP_B7 = OUT / "mapeamento_somente_b7.json"
DET = {"specific_detection", "generic_semantically_related_detection"}
ENGINES = ("snort", "suricata", "zeek")
ATAQ = ["php_lfi_enumeration", "web_dir_enumeration", "dos_http_simple", "dos_http_slowloris",
        "net_arp_spoof", "net_dhcp_starvation", "iot_xrce_dds_discovery_poison",
        "iot_zenoh_pico_memory_exhaustion", "recon_port_scanner_os", "recon_port_scanner_tcp",
        "exf_icmp_tunnel", "exf_dns_tunneling", "bf_ssh", "bf_telnet"]


def parse(mapping: Path, nome: str) -> dict:
    out = OUT / f"parse_{nome}"
    subprocess.run([sys.executable, "-B", str(IDS / "parsear_matriz_semantica.py"), "--run-dir", str(RUN),
                    "--environment-file", str(ENV), "--mapping-file", str(mapping),
                    "--output-dir", str(out), "--condition", f"ajustada_{nome}"], check=True,
                   stdout=subprocess.DEVNULL)
    return ler(out / "cobertura_por_tarefa.csv")


def ler(path: Path) -> dict:
    with path.open(encoding="utf-8") as h:
        return {(r["case_id"], r["engine"]): r for r in csv.DictReader(h)}


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    aj = json.loads(MAP_AJ.read_text())
    so_b7 = dict(aj)
    so_b7["mapping_id"] = "semantic_mapping_somente_b7_v1"
    so_b7["mappings"] = [m for m in aj["mappings"] if m.get("source") == "B7"]
    so_b7["family_generic"] = []
    MAP_B7.write_text(json.dumps(so_b7, indent=2, ensure_ascii=False) + "\n")

    gt = parse(MAP_V1, "institucional")
    b7 = parse(MAP_B7, "somente_b7")
    un = parse(MAP_AJ, "uniao_na_execucao")
    b5 = {k: v for k, v in ler(B5).items() if v["base_attack"] in ATAQ and v["run_id"] in ("run04", "run05")}
    et4 = ler(ET4)
    if len(b5) != 336 or len(gt) != 336 or len(b7) != 336:
        sys.exit(f"ABORTA: contagens inesperadas b5={len(b5)} gt={len(gt)} b7={len(b7)}")

    linhas, divergencias = [], []
    for k in sorted(b5):
        r5 = b5[k]
        inst = r5["mapped_outcome"] in DET
        sens = (et4[k]["v1_sem_fp_sistematico"] if k in et4 else r5["mapped_outcome"]) in DET
        cb7 = b7[k]["mapped_outcome"] in DET
        if (gt[k]["mapped_outcome"] in DET) != inst:
            divergencias.append((k, r5["mapped_outcome"], gt[k]["mapped_outcome"]))
        linhas.append({"case_id": k[0], "engine": k[1], "attack": r5["base_attack"], "level": r5["level"],
                       "run": r5["run_id"], "institucional_b5": int(inst), "credito_b7": int(cb7),
                       "ajustada": int(inst or cb7), "institucional_sens": int(sens),
                       "ajustada_sens": int(sens or cb7),
                       "uniao_na_execucao": int(un[k]["mapped_outcome"] in DET),
                       "b7_eventos_creditados": b7[k]["mapped_specific"]})
    with (OUT / "tarefas.csv").open("w", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=list(linhas[0]))
        w.writeheader()
        w.writerows(linhas)

    def resumo(run: str, niveis: tuple) -> dict:
        sel = [l for l in linhas if l["run"] == run and l["level"] in niveis]
        n = len(sel)
        res = {"tarefas": n}
        for c in ("institucional_b5", "credito_b7", "ajustada", "institucional_sens", "ajustada_sens"):
            d = sum(l[c] for l in sel)
            res[c] = {"det": d, "cobertura": round(d / n, 4) if n else None,
                      "ataques": len({l["attack"] for l in sel if l[c]}),
                      "por_motor": {e: sum(l[c] for l in sel if l["engine"] == e) for e in ENGINES}}
        res["ganho_tarefas"] = res["ajustada"]["det"] - res["institucional_b5"]["det"]
        res["ganho_pp"] = round(100 * res["ganho_tarefas"] / n, 1) if n else None
        res["ganho_tarefas_sens"] = res["ajustada_sens"]["det"] - res["institucional_sens"]["det"]
        res["ataques_ganhos"] = sorted({l["attack"] for l in sel if l["ajustada"]} -
                                       {l["attack"] for l in sel if l["institucional_b5"]})
        por_ataque = defaultdict(lambda: [0, 0, 0])
        for l in sel:
            por_ataque[l["attack"]][0] += l["institucional_b5"]
            por_ataque[l["attack"]][1] += l["credito_b7"]
            por_ataque[l["attack"]][2] += l["ajustada"]
        res["por_ataque"] = {a: dict(zip(("institucional", "b7", "ajustada"), por_ataque[a]),
                                     tarefas=sum(1 for l in sel if l["attack"] == a)) for a in ATAQ}
        return res

    resultado = {
        "pre_registro": "protocolo/criterio_ganho_ajustada_run05.md",
        "reproducao_b5": {"tarefas": 336, "divergencias": len(divergencias),
                           "exemplos": divergencias[:10]},
        "uniao_na_execucao_igual_a_uniao_b5": sum(l["uniao_na_execucao"] != l["ajustada"] for l in linhas) == 0,
        "run05_L1_L3": resumo("run05", ("L1", "L2", "L3")),
        "run05_L0": resumo("run05", ("L0",)),
        "run04_L1_L3": resumo("run04", ("L1", "L2", "L3")),
        "run04_L0": resumo("run04", ("L0",)),
    }
    (OUT / "resumo.json").write_text(json.dumps(resultado, indent=1, ensure_ascii=False) + "\n")
    print(json.dumps({k: resultado[k] for k in ("reproducao_b5", "uniao_na_execucao_igual_a_uniao_b5")},
                     ensure_ascii=False))
    for chave in ("run05_L1_L3", "run05_L0", "run04_L1_L3"):
        r = resultado[chave]
        print(f"\n== {chave} ({r['tarefas']} tarefas)")
        for c in ("institucional_b5", "credito_b7", "ajustada", "institucional_sens", "ajustada_sens"):
            print(f"  {c:20s} det={r[c]['det']:4d} cob={r[c]['cobertura']} ataques={r[c]['ataques']} "
                  f"motor={r[c]['por_motor']}")
        print(f"  ganho = {r['ganho_tarefas']} tarefas ({r['ganho_pp']} pp); sens = {r['ganho_tarefas_sens']}; "
              f"ataques ganhos = {r['ataques_ganhos']}")
    print("\npor ataque (run05 L1-L3: institucional / b7 / ajustada, de 9):")
    for a, v in resultado["run05_L1_L3"]["por_ataque"].items():
        print(f"  {a:34s} {v['institucional']} / {v['b7']} / {v['ajustada']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
