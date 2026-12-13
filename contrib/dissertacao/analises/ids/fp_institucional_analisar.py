#!/usr/bin/env python3
"""FP institucional — agregacao e classificacao (protocolo/criterio_fp_institucional.md, secoes 5-8).

Le as saidas brutas de `fp_institucional_coletar.py` (execucoes/fp_institucional/) com os MESMOS
parsers, filtro diagnostico e normalizacao de assinatura do B5 (parsear_resultados_semanticos.py e
parsear_matriz_semantica.norm_sig) e o papel de cada assinatura no mapeamento confirmatorio v1.

Grava em resultados_semanticos/fp_institucional/:
  fp_casos_resumo.csv     1 linha por (caso, motor): status, eventos, diagnosticos, pertinentes
  fp_por_caso.csv         1 linha por (caso, motor, assinatura) com disparo pertinente
  fp_por_assinatura.csv   1 linha por (motor, assinatura) que dispara: X, Y, papel, classificacao
  fp_resumo.json          numeros de topo + gatilho da Etapa 4
"""
from __future__ import annotations

import csv
import importlib.util
import json
import statistics
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

IDS = Path(__file__).resolve().parent
RAW = IDS / "execucoes" / "fp_institucional"
OUT = IDS / "resultados_semanticos" / "fp_institucional"
MAPPING = IDS / "mapeamento_confirmatorio_v1.json"
ENGINES = ("snort", "suricata", "zeek")
LIMIAR_X = 0.10       # secao 7: X > 10% em baixo+medio (ou na infraestrutura)
LIMIAR_ALTO = 3       # secao 7: >= 3/5 repeticoes do alto
LIMIAR_Y = 5.0        # secao 7: > 5 alertas/min em qualquer caso


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


pp = _load("parser_pilot", IDS / "parsear_resultados_semanticos.py")
pms = _load("parser_matriz", IDS / "parsear_matriz_semantica.py")


def capture_window(pcap: str) -> tuple[float, int]:
    """(duracao em s do primeiro ao ultimo pacote, ano do primeiro pacote)."""
    r = subprocess.run(["capinfos", "-T", "-r", "-u", "-a", "-S", pcap], capture_output=True, text=True, timeout=60)
    cols = r.stdout.strip().split("\t")  # arquivo, duracao, inicio (epoch)
    dur = float(cols[1]) if len(cols) > 1 and cols[1] not in ("", "n/a") else 0.0
    start = float(cols[2]) if len(cols) > 2 and cols[2] not in ("", "n/a") else 0.0
    import datetime as dt
    year = dt.datetime.fromtimestamp(start, dt.timezone.utc).year if start else 2026
    return dur, year


def load_roles() -> tuple[dict, dict]:
    m = json.loads(MAPPING.read_text(encoding="utf-8"))
    roles: dict[tuple[str, str], set[str]] = defaultdict(set)
    for x in m["mappings"]:
        if x["outcome"] in ("specific_detection", "generic_semantically_related_detection"):
            roles[(x["engine"], pms.norm_sig(x["engine"], x["signature"]))].add(x["attack_id"])
    for x in m.get("family_generic", []):
        roles[(x["engine"], pms.norm_sig(x["engine"], x["signature"]))].update(x["applies_to_attack_ids"])
    return roles, m["diagnostic_rules"]


def events_for(engine: str, out: Path, year: int):
    if engine == "snort":
        return pp.text_events(out / "alert_fast.txt", engine, year)
    if engine == "suricata":
        return pp.text_events(out / "fast.log", engine, year)
    return pp.zeek_notice_events(out / "notice.log")


ETAPAS = {1: ("app", "infra"), 2: ("appdns", "infradns"), 3: ("trex",)}  # 2 = Adendo A; 3 = Adendo B (T-Rex)
APP_LIKE = ("app", "appdns")


def is_port53(ev: dict) -> bool:
    return "53" in {str(ev.get("src_port") or ""), str(ev.get("dst_port") or "")}


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--etapa", type=int, choices=sorted(ETAPAS), default=1)
    args = ap.parse_args(argv)
    prefix = {1: "", 2: "etapa2_", 3: "trex_"}[args.etapa]
    roles, diag_rules = load_roles()
    sources = {cid: rec for cid, rec in json.loads((RAW / "sources.json").read_text(encoding="utf-8")).items()
               if rec.get("origin") in ETAPAS[args.etapa]}
    OUT.mkdir(parents=True, exist_ok=True)
    port53: dict[tuple[str, str], int] = defaultdict(int)
    portas: dict[tuple[str, str], Counter] = defaultdict(Counter)

    resumo_rows, caso_rows = [], []
    # (engine, sig) -> {"msg":..., "fires": {case_id: n}}
    sig_data: dict[tuple[str, str], dict] = defaultdict(lambda: {"msg": "", "fires": {}})
    cases_meta = {}
    problems = []
    for cid, rec in sorted(sources.items()):
        dur, year = capture_window(rec["path"])
        cases_meta[cid] = {**{k: rec[k] for k in ("origin", "service", "profile", "run_id")}, "duration_s": dur}
        for engine in ENGINES:
            task_dir = RAW / "tasks" / cid / engine
            latest = pp.load_json(task_dir / "latest.json") if (task_dir / "latest.json").is_file() else {}
            status = latest.get("status", "missing")
            if status not in ("completed", "completed_with_warnings"):
                problems.append(f"{cid}/{engine}: {status}")
                resumo_rows.append({"case_id": cid, **cases_meta[cid], "engine": engine, "status": status,
                                    "events": "", "diagnostic": "", "pertinent": ""})
                continue
            out = (RAW / latest["attempt_report"]).parent / "engine_output"
            total = diag = pert = 0
            per_sig: dict[str, int] = defaultdict(int)
            for ev in events_for(engine, out, year):
                total += 1
                if pp.diagnostic_class(engine, ev["signature"], ev["message"], diag_rules):
                    diag += 1
                    continue
                pert += 1
                s = pms.norm_sig(engine, ev["signature"])
                per_sig[s] += 1
                port53[(engine, s)] += int(is_port53(ev))
                portas[(engine, s)][f"{ev.get('protocol') or ''}:{ev.get('dst_port') or ev.get('src_port') or ''}"] += 1
                if not sig_data[(engine, s)]["msg"]:
                    sig_data[(engine, s)]["msg"] = ev["message"]
            resumo_rows.append({"case_id": cid, **cases_meta[cid], "engine": engine, "status": status,
                                "events": total, "diagnostic": diag, "pertinent": pert})
            for s, n in sorted(per_sig.items()):
                sig_data[(engine, s)]["fires"][cid] = n
                apm = round(n / (dur / 60.0), 2) if dur > 0 else 0.0
                caso_rows.append({"case_id": cid, **cases_meta[cid], "engine": engine, "signature": s,
                                  "message": sig_data[(engine, s)]["msg"], "alerts": n, "alerts_per_min": apm,
                                  "creditavel": int((engine, s) in roles)})

    # denominadores por servico/perfil
    denom: dict[tuple[str, str, str], int] = defaultdict(int)  # (origin, service, profile)
    for cid, m in cases_meta.items():
        denom[(m["origin"], m["service"], m["profile"])] += 1

    sig_rows = []
    for (engine, s), d in sorted(sig_data.items()):
        fires = d["fires"]
        grp: dict[tuple[str, str, str], int] = defaultdict(int)
        apms = []
        for cid, n in fires.items():
            m = cases_meta[cid]
            grp[(m["origin"], m["service"], m["profile"])] += 1
            apms.append(n / (m["duration_s"] / 60.0) if m["duration_s"] > 0 else 0.0)
        motivos = []
        services = sorted({(o, sv) for (o, sv, _p) in grp})
        for (o, sv) in services:
            if o == "trex":  # Adendo B.3
                if {"baixo", "medio"} <= {p for (oo, s2, p) in grp if oo == o and s2 == sv}:
                    motivos.append("escalas ~1 e ~10 Mbit/s")
                continue
            if o in APP_LIKE:
                bm = grp.get((o, sv, "baixo"), 0) + grp.get((o, sv, "medio"), 0)
                bm_den = denom[(o, sv, "baixo")] + denom[(o, sv, "medio")]
                if bm_den and bm / bm_den > LIMIAR_X:
                    motivos.append(f"X_baixo+medio {sv}={bm}/{bm_den}")
                alto = grp.get((o, sv, "alto"), 0)
                if alto >= LIMIAR_ALTO:
                    motivos.append(f"alto {sv}={alto}/{denom[(o, sv, 'alto')]}")
            else:
                n = grp.get((o, sv, "infra"), 0)
                if n / denom[(o, sv, "infra")] > LIMIAR_X:
                    motivos.append(f"X_infra {sv}={n}/{denom[(o, sv, 'infra')]}")
        if max(apms) > LIMIAR_Y:
            motivos.append(f"Ymax={max(apms):.1f}/min")
        apenas_alto = all(p == "alto" for (_o, _sv, p) in grp)
        dist = "; ".join(f"{o}:{sv}/{p}={k}/{denom[(o, sv, p)]}" for (o, sv, p), k in sorted(grp.items()))
        sig_rows.append({
            "engine": engine, "signature": s, "message": d["msg"],
            "creditavel": int((engine, s) in roles),
            "ataques_mapeados": ";".join(sorted(roles.get((engine, s), []))),
            "casos_com_disparo": len(fires), "alertas_total": sum(fires.values()),
            "alertas_porta53": port53[(engine, s)],
            "y_max_por_min": round(max(apms), 2), "y_mediana_por_min": round(statistics.median(apms), 2),
            "apenas_alto": int(apenas_alto),
            "classificacao": ("FP_sistematico" if motivos else
                              "FP_carga_alta" if (apenas_alto and args.etapa == 3) else "FP_esporadico"),
            "portas_alerta": "; ".join(f"{k} ({v})" for k, v in portas[(engine, s)].most_common(4)),
            "motivos": " | ".join(motivos), "distribuicao": dist,
        })

    def write(name, rows, cols):
        with (OUT / name).open("w", newline="", encoding="utf-8") as h:
            w = csv.DictWriter(h, fieldnames=cols, lineterminator="\n")
            w.writeheader()
            w.writerows(rows)

    base = ["origin", "service", "profile", "run_id", "duration_s"]
    write(f"{prefix}fp_casos_resumo.csv", resumo_rows,
          ["case_id", *base, "engine", "status", "events", "diagnostic", "pertinent"])
    write(f"{prefix}fp_por_caso.csv", caso_rows, ["case_id", *base, "engine", "signature", "message", "alerts",
                                                   "alerts_per_min", "creditavel"])
    sig_rows.sort(key=lambda r: (r["classificacao"] != "FP_sistematico", -r["creditavel"], -r["casos_com_disparo"]))
    write(f"{prefix}fp_por_assinatura.csv", sig_rows, list(sig_rows[0].keys()) if sig_rows else ["engine", "signature"])

    n_cases = len(cases_meta)
    por_motor = {}
    for engine in ENGINES:
        rows = [r for r in resumo_rows if r["engine"] == engine and r["pertinent"] != ""]
        por_motor[engine] = {
            "casos_com_fp": sum(1 for r in rows if r["pertinent"] > 0), "casos": len(rows),
            "assinaturas_com_fp": sum(1 for r in sig_rows if r["engine"] == engine),
        }
    any_case = {cid for r in caso_rows for cid in [r["case_id"]]}
    cred_fp = [r for r in sig_rows if r["creditavel"]]
    resumo = {
        "protocolo": "protocolo/criterio_fp_institucional.md",
        "casos": n_cases, "tarefas_com_problema": problems,
        "casos_com_qualquer_fp": len(any_case),
        "por_motor": por_motor,
        "assinaturas_com_fp": len(sig_rows),
        "sistematicas": sum(r["classificacao"] == "FP_sistematico" for r in sig_rows),
        "creditaveis_com_fp": [f"{r['engine']} {r['signature']}" for r in cred_fp],
        "gatilho_etapa4": bool(cred_fp),
        "assinaturas_com_disparo_na_porta53": [f"{r['engine']} {r['signature']}" for r in sig_rows
                                               if r["alertas_porta53"] > 0],
    }
    if args.etapa > 1 and (OUT / "fp_por_assinatura.csv").is_file():
        # Adendo A.5/A.8: comparacao com a Etapa 1 (mesma campanha sem DNS)
        e1 = {(r["engine"], r["signature"]) for r in csv.DictReader((OUT / "fp_por_assinatura.csv").open(encoding="utf-8"))}
        novas = [r for r in sig_rows if (r["engine"], r["signature"]) not in e1]
        resumo["assinaturas_novas_vs_etapa1"] = [f"{r['engine']} {r['signature']}" for r in novas]
        resumo["creditaveis_novas_vs_etapa1"] = [f"{r['engine']} {r['signature']}" for r in novas if r["creditavel"]]
        resumo["gatilho_etapa4_adendo_A8"] = bool(resumo["creditaveis_novas_vs_etapa1"])
    (OUT / f"{prefix}fp_resumo.json").write_text(json.dumps(resumo, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(resumo, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
