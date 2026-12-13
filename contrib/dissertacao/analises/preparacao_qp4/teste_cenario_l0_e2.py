#!/usr/bin/env python3
"""E2 — teste de cenário em L0 com os pipelines congelados da frente C.

Pré-registro: protocolo/criterio_teste_cenario_l0_e2.md (fixado antes desta execução).

Para cada um dos 59 pares congelados (modelos carregados dos joblib registrados, sem reajuste):
  1. reprodução: os seis casos de run05 pelo motor congelado devem reproduzir as métricas publicadas;
     daí saem fb (falso positivo benigno, média dos três perfis) e ta (sensibilidade, média L1–L3);
  2. fidelidade do leitor: CSV bruto -> normalize -> transform_block -> probabilidade deve reproduzir,
     no caso L1/run05, os valores e as probabilidades da parquet materializada;
  3. L0 (run01–run05): linhas da fase ativa (meta.json), população A (porta de serviço sondado) e
     B (todas); fração classificada como ataque (p >= 0,5);
  4. leitura pré-registrada por par e síntese por extrator.
Nada nos artefatos congelados é alterado; saídas em execucoes/teste_cenario_l0_e2/.

Uso:  python3 -u -B teste_cenario_l0_e2.py [--pairs a/b,c/d] [--resumo]
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from threadpoolctl import threadpool_limits

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import aplicar_pipelines_confirmacao_validacao_a2_run04_catalogo_v2 as shared  # noqa: E402
import materializar_rotulagem_restritiva_catalogo_v2 as base  # noqa: E402
import ablacao_visoes_preditores_e1 as e1  # noqa: E402  (rpath, find_report, guard)

EXE = HERE / "execucoes"
TEST_PAIRS = EXE / "teste_final_a2_run05_catalogo_v2/application/pairs"
FIT_PAIRS = EXE / "confirmacao_validacao_a2_run04_catalogo_v2/development_fit/pairs"
TEST_REPORTS = [EXE / "materializacao_restritiva_run05_catalogo_v2/reports"]
CAMPAIGN = ROOT.parent / "attackzoo-sbseg26/experiments/all_5runs_4levels"
NTL_L0 = ROOT / "analises/ntlflowlyzer/execucoes/ntlflowlyzer_l0_e2/cases/L0"
PRE_REG = ROOT / "protocolo/criterio_teste_cenario_l0_e2.md"
OUT = EXE / "teste_cenario_l0_e2"
RESULT_MD = HERE / "RESULTADO_TESTE_CENARIO_L0_E2.md"
RUNS = ("run01", "run02", "run03", "run04", "run05")
THR = float(shared.DECISION_THRESHOLD)
CHUNK = 300_000
FIDELITY_MIN_ROWS, FIDELITY_MAX_ROWS = 5_000, 3_000_000
MIN_ROWS = {"tshark": 30, "scapy": 30, "ntlflowlyzer": 5}
GRID_MAX = 70_000  # mapa de decisão do tamanho de quadro (0..70.000 bytes)


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        while chunk := f.read(1 << 23):
            h.update(chunk)
    return h.hexdigest()


PRE_REG_SHA = sha(PRE_REG) if PRE_REG.is_file() else None


# ------------------------------------------------------------------ modelo
def load_pair(attack: str, extractor: str):
    pair_id = f"{attack}/{extractor}"
    ck = json.load(open(TEST_PAIRS / attack / f"{extractor}.json"))["semantic_result"]
    frozen = ck["frozen_pipeline"]
    feats = list(frozen["feature_order"])
    transformer = json.load(open(FIT_PAIRS / attack / extractor / "transformer.json"))
    rec_path = e1.rpath(frozen["model_record_path"])
    record = json.load(open(rec_path))
    if record.get("status") == "alias_of_full_reference":
        record = json.load(open(rec_path.parent / "full_reference.json"))
    model = shared.prepare_model_for_inference(joblib.load(e1.rpath(record["model_path"])), record, pair_id,
                                               record["model_id"])
    fidx = {it["name"]: it for it in transformer["output_features"]}
    red = {"output_features": [fidx[n] for n in feats], "feature_statistics": transformer["feature_statistics"]}
    sources = sorted({fidx[n]["source"] for n in feats})
    # L0 fora do treino e do teste (asserção pré-registrada)
    idents = list(transformer["sample_order"]) + [c["identity"] for c in ck["cases"]]
    if any("/L0/" in i for i in idents):
        raise AssertionError(f"identidade de L0 no treino/teste: {pair_id}")
    return ck, record, model, red, sources, feats


def predict(model, matrix: np.ndarray) -> np.ndarray:
    if len(matrix) == 0:
        return np.empty(0, dtype=np.float64)
    with threadpool_limits(limits=1, user_api="blas"):
        return model.predict_proba(matrix)[:, 1].astype(np.float64)


def probs_from_frame(norm: pd.DataFrame, mask: np.ndarray, red: dict, sources: list[str], model) -> np.ndarray:
    batch = pa.RecordBatch.from_pydict(
        {s: pa.array(np.asarray(norm[s].to_numpy(dtype=np.float64), dtype=np.float64)) for s in sources})
    m = shared.transform_block(batch, np.asarray(mask, dtype=bool), red, {s: i for i, s in enumerate(sources)})
    return predict(model, m)


def read_raw(path: Path, nrows=None) -> pd.DataFrame:
    return pd.read_csv(path, dtype=str, keep_default_na=False, low_memory=False, nrows=nrows)


# ------------------------------------------------------ 1. reprodução run05
def run05_reference(ck: dict, model, red: dict, sources: list[str]) -> dict:
    hist, frac, rows = {}, {}, {}
    for case in ck["cases"]:
        pf = pq.ParquetFile(e1.rpath(case["path"]))
        cols = ["analysis_included", *sources]
        pos = {n: i for i, n in enumerate(cols)}
        probs = []
        for batch in pf.iter_batches(batch_size=shared.BATCH_ROWS, columns=cols):
            mask = np.asarray(batch.column(pos["analysis_included"]).to_numpy(zero_copy_only=False), dtype=bool)
            if mask.any():
                probs.append(predict(model, shared.transform_block(batch, mask, red, {s: pos[s] for s in sources})))
        p = np.concatenate(probs) if probs else np.empty(0)
        st = case["stratum"]
        hist[st], frac[st], rows[st] = shared.histogram(p), float(np.mean(p >= THR)) if len(p) else None, len(p)
    lv = {lev: shared.metrics_from_histograms(hist[lev], [hist[q] for q in shared.PROFILES], (1, 1, 1))
          for lev in shared.LEVELS}
    agg = shared.aggregate_metrics(lv)
    pub = ck["metrics"]["aggregate_metrics"]
    return {"reproduces_published": all(abs(pub[m] - agg[m]) < 1e-9 for m in shared.METRICS),
            "metrics": agg, "published": pub,
            "fb": float(np.mean([frac[q] for q in shared.PROFILES])),
            "fb_by_profile": {q: frac[q] for q in shared.PROFILES},
            "ta": float(np.mean([frac[lev] for lev in shared.LEVELS])),
            "ta_by_level": {lev: frac[lev] for lev in shared.LEVELS}, "rows": rows}


# ------------------------------------------------- 2. fidelidade do leitor
def fidelity(ck: dict, extractor: str, model, red: dict, sources: list[str]) -> dict:
    case = next(c for c in ck["cases"] if c["stratum"] == "L1")
    report = e1.find_report(case["identity"], TEST_REPORTS)
    src = e1.rpath(report["sources"][0]["path"])
    t = pq.ParquetFile(e1.rpath(case["path"])).read(
        columns=["source_part", "source_row_number", "analysis_included", *sources])
    part = t.column("source_part").to_numpy()
    rown = t.column("source_row_number").to_numpy()
    inc = np.asarray(t.column("analysis_included").to_numpy(zero_copy_only=False), dtype=bool)
    pq_vals = {s: np.asarray(t.column(s).to_numpy(zero_copy_only=False), dtype=np.float64) for s in sources}
    checked, values_equal, probs_equal, read = 0, True, True, 0
    for raw in pd.read_csv(src, dtype=str, keep_default_na=False, low_memory=False, chunksize=CHUNK):
        lo, hi = read, read + len(raw)
        read = hi
        sel = inc & (part == 1) & (rown > lo) & (rown <= hi)
        if sel.any():
            idx = (rown[sel] - 1 - lo).astype(np.int64)
            norm = base.normalize(raw, extractor).reset_index(drop=True)
            for s in sources:
                if not np.array_equal(norm[s].to_numpy(dtype=np.float64)[idx], pq_vals[s][sel], equal_nan=True):
                    values_equal = False
            mine = np.zeros(len(norm), dtype=bool)
            mine[idx] = True
            p_mine = probs_from_frame(norm, mine, red, sources, model)
            b = pa.RecordBatch.from_pydict({s: pa.array(pq_vals[s][sel]) for s in sources})
            p_pq = predict(model, shared.transform_block(b, np.ones(int(sel.sum()), dtype=bool), red,
                                                         {s: i for i, s in enumerate(sources)}))
            p_pq = p_pq[np.argsort(idx, kind="stable")]  # p_mine sai na ordem das linhas do CSV
            if not np.array_equal(p_mine, p_pq):
                probs_equal = False
            checked += int(sel.sum())
        if checked >= FIDELITY_MIN_ROWS or read >= FIDELITY_MAX_ROWS:
            break
    return {"case": case["identity"], "source": str(src), "rows_read": read, "rows_checked": checked,
            "values_equal": values_equal, "probabilities_equal": probs_equal,
            "ok": bool(checked > 0 and values_equal and probs_equal)}


# --------------------------------------------------------------- 3. L0
def l0_sources(attack: str, extractor: str, run: str) -> tuple[list[Path], dict]:
    if extractor == "ntlflowlyzer":
        rp = NTL_L0 / run / f"{attack}.json"
        if not rp.is_file():
            return [], {"ntl_report": None, "status": "ausente"}
        rep = json.load(open(rp))
        if rep.get("status") != "completed":
            return [], {"ntl_report": str(rp), "status": rep.get("status")}
        return [Path(o["path"]) for o in rep["outputs"]], {"ntl_report": str(rp), "status": "completed",
                                                           "ntl_report_sha256": sha(rp)}
    found = sorted((CAMPAIGN / attack / "features").glob(f"{extractor}-*-{attack}-L0-{run}.csv"))
    if len(found) != 1:
        raise FileNotFoundError(f"CSV L0 não encontrado ou ambíguo: {attack}/{extractor}/{run}: {found}")
    return found, {"status": "completed"}


def endpoint_port(endpoint: dict) -> int:
    """Porta do serviço sondado: campo `port` ou, nas sondas HTTP, a porta da URL."""
    if "port" in endpoint:
        return int(endpoint["port"])
    u = urlsplit(endpoint["url"])
    return int(u.port or {"http": 80, "https": 443}[u.scheme])


def l0_case(attack: str, extractor: str, run: str, model, red: dict, sources: list[str]) -> dict:
    meta_path = CAMPAIGN / attack / attack / "L0" / run / "meta.json"
    meta = json.load(open(meta_path))
    if meta.get("level") != "L0" or meta.get("attack_id") != attack or meta.get("run_id") != run:
        raise ValueError(f"meta.json inconsistente: {meta_path}")
    start = dt.datetime.fromisoformat(meta["started_at_utc"]).timestamp() + float(meta["warmup_s"])
    end = start + float(meta["attack_s"])
    service_ports = sorted({endpoint_port(v) for v in meta["probe_endpoints"].values()})
    ports_f = [float(x) for x in service_ports]
    task = type("T", (), {"active_start": start, "active_end": end})()
    paths, info = l0_sources(attack, extractor, run)
    res = {"run": run, "meta": str(meta_path), "meta_sha256": sha(meta_path), "bpf": meta.get("bpf", ""),
           "service_ports": service_ports, **info, "sources": [], "rows": 0, "B": 0, "A": 0,
           "A_to_service": 0, "A_from_service": 0, "B_attack": 0, "A_attack": 0,
           "A_to_service_attack": 0, "A_from_service_attack": 0}
    lengths = []
    for path in paths:
        raw = read_raw(path)
        res["sources"].append({"path": str(path), "sha256": sha(path), "rows": len(raw)})
        res["rows"] += len(raw)
        if raw.empty:
            continue
        stamps = base.epoch_series(raw, extractor)
        active = base.active_phase(stamps, task).to_numpy()
        sp, dp = base.ports(raw)
        to_srv = dp.isin(ports_f).to_numpy()
        from_srv = sp.isin(ports_f).to_numpy() & ~to_srv
        A = active & (to_srv | from_srv)
        norm = base.normalize(raw, extractor).reset_index(drop=True)
        p = probs_from_frame(norm, active, red, sources, model)  # linhas ativas, na ordem
        hit = p >= THR
        a_in, to_in, from_in = A[active], to_srv[active], from_srv[active]
        res["B"] += int(active.sum()); res["B_attack"] += int(hit.sum())
        res["A"] += int(a_in.sum()); res["A_attack"] += int(hit[a_in].sum())
        res["A_to_service"] += int((a_in & to_in).sum()); res["A_to_service_attack"] += int(hit[a_in & to_in].sum())
        res["A_from_service"] += int((a_in & from_in).sum())
        res["A_from_service_attack"] += int(hit[a_in & from_in].sum())
        if extractor != "ntlflowlyzer":
            vals = norm[sources[0]].to_numpy(dtype=np.float64)[active][a_in]
            lengths.append(np.column_stack([vals, hit[a_in]]))
    for k in ("B", "A", "A_to_service", "A_from_service"):
        res[f"r_{k}"] = res[f"{k}_attack"] / res[k] if res[k] else None
    if lengths:
        arr = np.concatenate(lengths)
        if len(arr):
            u, c = np.unique(arr[:, 0], return_counts=True)
            order = np.argsort(-c)[:10]
            res["A_top_lengths"] = [{"length": float(u[i]), "frames": int(c[i]),
                                     "share": round(float(c[i] / len(arr)), 4),
                                     "classified_attack": bool(arr[arr[:, 0] == u[i], 1].max() > 0)}
                                    for i in order]
    return res


def decision_map(model, red: dict, sources: list[str]) -> list[list[int]]:
    grid = np.arange(0, GRID_MAX + 1, dtype=np.float64)
    norm = pd.DataFrame({sources[0]: grid})
    p = probs_from_frame(norm, np.ones(len(grid), dtype=bool), red, sources, model)
    hit = p >= THR
    intervals, i = [], 0
    while i < len(hit):
        if hit[i]:
            j = i
            while j + 1 < len(hit) and hit[j + 1]:
                j += 1
            intervals.append([int(grid[i]), int(grid[j])])
            i = j + 1
        else:
            i += 1
    return intervals


# ------------------------------------------------------- 4. leitura
def categorize(r0, fb, n, extractor):
    if r0 is None or n < MIN_ROWS[extractor]:
        return "insuficiente"
    if r0 >= 0.50 and r0 - fb >= 0.25:
        return "codifica o cenário"
    if r0 - fb < 0.10:
        return "sem indício"
    return "intermediário"


def run_pair(attack: str, extractor: str) -> dict:
    out_path = OUT / "pairs" / attack / f"{extractor}.json"
    if out_path.is_file():
        prev = json.load(open(out_path))
        if prev.get("pre_registro_sha256") == PRE_REG_SHA:
            return prev
    e1.guard()
    t0 = time.time()
    ck, record, model, red, sources, feats = load_pair(attack, extractor)
    ref = run05_reference(ck, model, red, sources)
    fid = fidelity(ck, extractor, model, red, sources)
    runs = {run: l0_case(attack, extractor, run, model, red, sources) for run in RUNS}
    r5 = runs["run05"]
    valid_runs = [r for r in runs.values() if r["A"] >= MIN_ROWS[extractor]]
    r0_mean = float(np.mean([r["r_A"] for r in valid_runs])) if valid_runs else None
    validB = [r for r in runs.values() if r["B"] >= MIN_ROWS[extractor]]
    rB_mean = float(np.mean([r["r_B"] for r in validB])) if validB else None
    excluded = not (ref["reproduces_published"] and fid["ok"])
    result = {
        "experiment": "E2", "pre_registro": str(PRE_REG.relative_to(ROOT)), "pre_registro_sha256": PRE_REG_SHA,
        "pair_identity": f"{attack}/{extractor}", "attack_id": attack, "extractor": extractor,
        "family_id": ck.get("family_id"), "matched_benign_service": ck.get("matched_benign_service"),
        "frozen_features": feats, "model_id": record.get("model_id"), "model_path": record.get("model_path"),
        "threshold": THR, "reproduction": ref, "fidelity": fid, "excluded_from_reading": excluded,
        "l0": runs,
        "r0_A_run05": r5["r_A"], "n_A_run05": r5["A"], "r0_B_run05": r5["r_B"], "n_B_run05": r5["B"],
        "r0_A_5runs": r0_mean, "runs_valid_A": len(valid_runs), "r0_B_5runs": rB_mean, "runs_valid_B": len(validB),
        "category_principal": categorize(r5["r_A"], ref["fb"], r5["A"], extractor),
        "category_5runs": categorize(r0_mean, ref["fb"], MIN_ROWS[extractor] if valid_runs else 0, extractor),
        "category_popB": categorize(r5["r_B"], ref["fb"], r5["B"], extractor),
    }
    if extractor != "ntlflowlyzer" and len(feats) == 1:
        result["decision_map_attack_intervals"] = decision_map(model, red, sources)
    result["seconds"] = round(time.time() - t0, 1)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(".tmp")
    json.dump(result, open(tmp, "w"), indent=1, ensure_ascii=False)
    os.replace(tmp, out_path)
    return result


# --------------------------------------------------------------- síntese
def fmt(x, nd=3):
    return "—" if x is None else f"{x:.{nd}f}".replace(".", ",")


def resumo() -> dict:
    rows = [json.load(open(f)) for f in sorted((OUT / "pairs").glob("*/*.json"))]
    cats = ("codifica o cenário", "intermediário", "sem indício", "insuficiente")
    summary = {"experiment": "E2", "pre_registro": str(PRE_REG.relative_to(ROOT)),
               "pre_registro_sha256": PRE_REG_SHA,
               "gerado_em": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
               "pares": len(rows),
               "reproducao_ok": sum(r["reproduction"]["reproduces_published"] for r in rows),
               "fidelidade_ok": sum(r["fidelity"]["ok"] for r in rows),
               "excluidos": [r["pair_identity"] for r in rows if r["excluded_from_reading"]],
               "por_extrator": {}, "tshark_scapy": {}, "por_par": []}
    by = {}
    for r in rows:
        by.setdefault(r["extractor"], []).append(r)
    for ex, rs in sorted(by.items()):
        ok = [r for r in rs if not r["excluded_from_reading"]]
        d = {"pares": len(rs), "avaliados": len(ok)}
        for key in ("category_principal", "category_5runs", "category_popB"):
            d[key] = {c: sum(r[key] == c for r in ok) for c in cats}
        av = [r for r in ok if r["category_principal"] != "insuficiente"]
        d["media_r0_A_run05"] = float(np.mean([r["r0_A_run05"] for r in av])) if av else None
        d["media_fb"] = float(np.mean([r["reproduction"]["fb"] for r in av])) if av else None
        d["concordancia_principal_5runs"] = sum(r["category_principal"] == r["category_5runs"] for r in ok)
        d["concordancia_principal_popB"] = sum(r["category_principal"] == r["category_popB"] for r in ok)
        summary["por_extrator"][ex] = d
    ts = {r["attack_id"]: r for r in by.get("tshark", [])}
    sc = {r["attack_id"]: r for r in by.get("scapy", [])}
    common = sorted(set(ts) & set(sc))
    summary["tshark_scapy"] = {"ataques": len(common),
                               "r0_identico": sum(ts[a]["r0_A_run05"] == sc[a]["r0_A_run05"] for a in common),
                               "divergentes": [a for a in common if ts[a]["r0_A_run05"] != sc[a]["r0_A_run05"]]}
    for r in rows:
        summary["por_par"].append({
            "par": r["pair_identity"], "bpf": r["l0"]["run05"]["bpf"], "fb": r["reproduction"]["fb"],
            "ta": r["reproduction"]["ta"], "n_A": r["n_A_run05"], "r0_A": r["r0_A_run05"],
            "r0_A_5": r["r0_A_5runs"], "r0_B": r["r0_B_run05"], "r_para_servico": r["l0"]["run05"]["r_A_to_service"],
            "r_do_servico": r["l0"]["run05"]["r_A_from_service"], "categoria": r["category_principal"],
            "categoria_5": r["category_5runs"], "categoria_B": r["category_popB"],
            "excluido": r["excluded_from_reading"],
            "faixas_ataque": r.get("decision_map_attack_intervals")})
    OUT.mkdir(parents=True, exist_ok=True)
    json.dump(summary, open(OUT / "resumo.json", "w"), indent=1, ensure_ascii=False)
    write_markdown(summary)
    print(json.dumps({k: summary[k] for k in summary if k != "por_par"}, indent=1, ensure_ascii=False))
    return summary


def write_markdown(s: dict) -> None:
    L = ["# Teste de cenário em L0 com os pipelines congelados (E2) — resultado", "",
         "> Gerado automaticamente por `teste_cenario_l0_e2.py`; a interpretação ainda não foi redigida.", "",
         f"- Pré-registro: `{s['pre_registro']}` (SHA-256 `{s['pre_registro_sha256']}`)",
         f"- Gerado em: {s['gerado_em']}",
         f"- Pares: {s['pares']}; reprodução das métricas publicadas: {s['reproducao_ok']}/{s['pares']}; "
         f"fidelidade do leitor: {s['fidelidade_ok']}/{s['pares']}; excluídos da leitura: "
         f"{', '.join(s['excluidos']) or 'nenhum'}",
         f"- TShark × Scapy: r0 idêntico em {s['tshark_scapy']['r0_identico']} de "
         f"{s['tshark_scapy']['ataques']} ataques"
         + (f" (divergentes: {', '.join(s['tshark_scapy']['divergentes'])})" if s['tshark_scapy']['divergentes'] else ""),
         "", "## Leitura principal (população A, run05)", "",
         "| Extrator | Avaliados | Codifica o cenário | Intermediário | Sem indício | Insuficiente | média r0 | média fb |",
         "|---|---|---|---|---|---|---|---|"]
    for ex, d in s["por_extrator"].items():
        c = d["category_principal"]
        L.append(f"| {ex} | {d['avaliados']} | {c['codifica o cenário']} | {c['intermediário']} | {c['sem indício']} | "
                 f"{c['insuficiente']} | {fmt(d['media_r0_A_run05'])} | {fmt(d['media_fb'])} |")
    L += ["", "## Robustez", "",
          "| Extrator | Codifica (5 repetições) | Codifica (população B) | Concordância c/ 5 rep. | Concordância c/ B |",
          "|---|---|---|---|---|"]
    for ex, d in s["por_extrator"].items():
        L.append(f"| {ex} | {d['category_5runs']['codifica o cenário']} | {d['category_popB']['codifica o cenário']} | "
                 f"{d['concordancia_principal_5runs']}/{d['avaliados']} | {d['concordancia_principal_popB']}/{d['avaliados']} |")
    L += ["", "## Por par", "",
          "| Par | BPF | fb | ta | n A | r0 A | r0 A (5 rep.) | r0 B | para o serviço | do serviço | Categoria |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    for p in s["por_par"]:
        L.append(f"| {p['par']}{' (excluído)' if p['excluido'] else ''} | {p['bpf'] or '(sem filtro)'} | {fmt(p['fb'])} | "
                 f"{fmt(p['ta'])} | {p['n_A']} | {fmt(p['r0_A'])} | {fmt(p['r0_A_5'])} | {fmt(p['r0_B'])} | "
                 f"{fmt(p['r_para_servico'])} | {fmt(p['r_do_servico'])} | {p['categoria']} |")
    L += ["", "## Faixas de tamanho de quadro classificadas como ataque (trilha TShark)", ""]
    for p in s["por_par"]:
        if p["par"].endswith("/tshark") and p["faixas_ataque"] is not None:
            iv = ", ".join(f"{a}–{b}" if a != b else f"{a}" for a, b in p["faixas_ataque"][:12])
            more = " …" if len(p["faixas_ataque"]) > 12 else ""
            L.append(f"- `{p['par']}`: {iv or 'nenhuma'}{more}")
    RESULT_MD.write_text("\n".join(L) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pairs", default="")
    ap.add_argument("--resumo", action="store_true")
    a = ap.parse_args()
    if PRE_REG_SHA is None:
        log("pré-registro ausente; abortando")
        return 2
    if a.resumo:
        resumo()
        return 0
    pairs = sorted((f.parent.name, f.stem) for f in TEST_PAIRS.glob("*/*.json"))
    if len(pairs) != 59:
        log(f"esperados 59 pares, encontrados {len(pairs)}; abortando")
        return 2
    if a.pairs:
        want = set(a.pairs.split(","))
        pairs = [p for p in pairs if f"{p[0]}/{p[1]}" in want]
    log(f"E2: {len(pairs)} pares; pré-registro {PRE_REG_SHA[:12]}…")
    failures = 0
    for i, (atk, ex) in enumerate(pairs, 1):
        try:
            r = run_pair(atk, ex)
        except Exception as exc:  # registra e segue: a falha de um par não interrompe os demais
            failures += 1
            log(f"[{i}/{len(pairs)}] FALHA {atk}/{ex}: {type(exc).__name__}: {exc}")
            err = OUT / "falhas" / f"{atk}__{ex}.txt"
            err.parent.mkdir(parents=True, exist_ok=True)
            import traceback
            err.write_text(traceback.format_exc(), encoding="utf-8")
            continue
        log(f"[{i}/{len(pairs)}] {atk}/{ex} reproduz={r['reproduction']['reproduces_published']} "
            f"fidelidade={r['fidelity']['ok']}({r['fidelity']['rows_checked']}) fb={fmt(r['reproduction']['fb'])} "
            f"r0A={fmt(r['r0_A_run05'])} (n={r['n_A_run05']}) r0B={fmt(r['r0_B_run05'])} "
            f"-> {r['category_principal']} {r['seconds']}s")
    if not a.pairs:
        resumo()
    log(f"fim: {len(pairs) - failures} pares concluídos, {failures} falhas")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
