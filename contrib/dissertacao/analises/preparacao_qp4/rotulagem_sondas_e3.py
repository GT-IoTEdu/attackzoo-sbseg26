#!/usr/bin/env python3
"""E3 — rotulagem das sondas nos pipelines congelados da frente C (TF-C1, etapa b).

Pré-registro: protocolo/criterio_rotulagem_sondas_e3.md (fixado antes desta execução; hash gravado em cada
resultado). Para cada par com linhas de sonda entre as linhas de ataque do treino:
  R = reajuste de conferência (deve reproduzir o modelo congelado);
  X = linhas de sonda removidas da amostra de ajuste;
  B = linhas de sonda com rótulo benigno.
Mesmos atributos, transformação, pesos, floresta e semente (ablacao_visoes_preditores_e1.fit_forest). Avaliação:
teste run05 (motor de métricas congelado; ta, fb, ta′, pa) e L0 (leitor da E2, população A, cinco repetições).
Identificação das sondas: diagnostico_sondas_c1.identify_probes (etapa a). Nada nos artefatos congelados é
alterado; saídas em execucoes/rotulagem_sondas_e3/.

Uso:  python3 -u -B rotulagem_sondas_e3.py [--pairs a/b,c/d] [--resumo]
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

import joblib  # noqa: F401  (carregado pelos módulos reaproveitados)
import numpy as np
import pyarrow.parquet as pq
from threadpoolctl import threadpool_limits

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import aplicar_pipelines_confirmacao_validacao_a2_run04_catalogo_v2 as shared  # noqa: E402
import ajustar_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2 as fitmod  # noqa: E402
import ablacao_visoes_preditores_e1 as e1  # noqa: E402
import teste_cenario_l0_e2 as e2  # noqa: E402
import diagnostico_sondas_c1 as diag  # noqa: E402

EXE = HERE / "execucoes"
OUT = EXE / "rotulagem_sondas_e3"
CACHE = OUT / "cache"
PRE_REG = ROOT / "protocolo/criterio_rotulagem_sondas_e3.md"
FIT_PAIRS = EXE / "confirmacao_validacao_a2_run04_catalogo_v2/development_fit/pairs"
DIAG_RESUMO = EXE / "diagnostico_sondas_c1/resumo.json"
RESULT_MD = HERE / "RESULTADO_ROTULAGEM_SONDAS_E3.md"
THR = float(shared.DECISION_THRESHOLD)
RUNS = e2.RUNS
M1 = ["bf_ssh/ntlflowlyzer", "bf_ssh/scapy", "bf_ssh/tshark", "bf_telnet/ntlflowlyzer",
      "dos_http_simple/ntlflowlyzer", "recon_smb_enum/ntlflowlyzer", "recon_smb_enum/scapy", "recon_smb_enum/tshark"]
M2_REFIT = ["recon_port_scanner_os/ntlflowlyzer", "recon_port_scanner_tcp/ntlflowlyzer", "dos_psh_flood/ntlflowlyzer"]
ARMS = ("R", "X", "B")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


PRE_REG_SHA = sha(PRE_REG)


def log(msg: str) -> None:
    print(f"[{dt.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


# ------------------------------------------------------------------ sondas por artefato (com cache)
def probe_flags(identity: str, roots: list[Path]) -> np.ndarray:
    CACHE.mkdir(parents=True, exist_ok=True)
    cf = CACHE / (identity.replace("/", "__") + ".npz")
    if cf.is_file():
        return np.load(cf)["flags"]
    extractor = identity.split("/")[1]
    rep = e1.find_report(identity, roots)
    paths = [e1.rpath(s["path"]) for s in rep["sources"]]
    tpath = rep.get("timing_path") or rep["timing"]["path"]
    meta = json.load(open(e1.rpath(tpath)))
    rows = diag.read_rows(paths, extractor)
    flags, st = diag.identify_probes(rows, meta)
    np.savez(cf, flags=flags, stats=json.dumps(st))
    return flags


# ------------------------------------------------------------------ ajuste
def training(attack: str, extractor: str, feats: list[str]):
    tr = json.load(open(FIT_PAIRS / attack / extractor / "transformer.json"))
    fidx = {it["name"]: it for it in tr["output_features"]}
    sources = sorted({fidx[n]["source"] for n in feats})
    weights = tr["case_weighting"]["normalized_mean_one_row_weight"]
    Xs, ys, ws, ps = [], [], [], []
    per_artifact = {}
    for ident in tr["sample_order"]:
        if "/L0/" in ident:
            raise AssertionError(f"L0 no treino: {ident}")
        tab = pq.ParquetFile(e1.rpath(tr["sample_path_by_artifact"][ident])).read(
            columns=sources + ["source_row_number"])
        if tab.num_rows != int(tr["rows_by_artifact"][ident]):
            raise ValueError(f"linhas divergentes: {ident}")
        Xs.append(e1.frozen_matrix(tab, tr, feats))
        is_att = ident.startswith("attack/")
        ys.append(np.full(tab.num_rows, 1 if is_att else 0, dtype=np.int8))
        ws.append(np.full(tab.num_rows, float(weights[ident]), dtype=np.dtype("<f8")))
        if is_att:
            fl = probe_flags(ident, e1.DEV_REPORTS)
            rown = tab.column("source_row_number").to_numpy()
            pr = fl[rown - 1]
        else:
            pr = np.zeros(tab.num_rows, dtype=bool)
        ps.append(pr)
        per_artifact[ident] = int(pr.sum())
    X = np.concatenate(Xs); y = np.concatenate(ys); w = np.concatenate(ws); p = np.concatenate(ps)
    if len(y) != int(tr["rows"]):
        raise ValueError("total de linhas divergente")
    return X, y, w, p, per_artifact


def predict(model, m: np.ndarray) -> np.ndarray:
    if len(m) == 0:
        return np.empty(0)
    with threadpool_limits(limits=1, user_api="blas"):
        return model.predict_proba(m)[:, 1].astype(np.float64)


# ------------------------------------------------------------------ avaliação run05
def test_run05(ck: dict, models: dict, red: dict, sources: list[str]) -> dict:
    hist = {k: {} for k in models}
    frac = {k: {} for k in models}
    frac_np = {k: {} for k in models}
    probe_hits = {k: [0, 0] for k in models}
    n_probe = {}
    for case in ck["cases"]:
        pf = pq.ParquetFile(e1.rpath(case["path"]))
        cols = ["analysis_included", "source_row_number", *sources]
        pos = {n: i for i, n in enumerate(cols)}
        probs = {k: [] for k in models}
        rowsn = []
        for batch in pf.iter_batches(batch_size=shared.BATCH_ROWS, columns=cols):
            mask = np.asarray(batch.column(pos["analysis_included"]).to_numpy(zero_copy_only=False), dtype=bool)
            if not mask.any():
                continue
            m = shared.transform_block(batch, mask, red, {s: pos[s] for s in sources})
            rowsn.append(np.asarray(batch.column(pos["source_row_number"]).to_numpy())[mask])
            for k, mod in models.items():
                probs[k].append(predict(mod, m))
        st = case["stratum"]
        rn = np.concatenate(rowsn) if rowsn else np.empty(0, dtype=np.int64)
        is_attack_case = case["identity"].startswith("attack/")
        pr = probe_flags(case["identity"], e1.TEST_REPORTS)[rn - 1] if is_attack_case and len(rn) else \
            np.zeros(len(rn), dtype=bool)
        n_probe[st] = int(pr.sum())
        for k in models:
            p = np.concatenate(probs[k]) if probs[k] else np.empty(0)
            hist[k][st] = shared.histogram(p)
            frac[k][st] = float(np.mean(p >= THR)) if len(p) else None
            if is_attack_case:
                frac_np[k][st] = float(np.mean(p[~pr] >= THR)) if (~pr).any() else None
                probe_hits[k][0] += int((p[pr] >= THR).sum())
                probe_hits[k][1] += int(pr.sum())
    out = {}
    for k in models:
        lv = {lev: shared.metrics_from_histograms(hist[k][lev], [hist[k][q] for q in shared.PROFILES], (1, 1, 1))
              for lev in shared.LEVELS}
        agg = shared.aggregate_metrics(lv)
        tnp = [frac_np[k][lev] for lev in shared.LEVELS if frac_np[k].get(lev) is not None]
        out[k] = {"metrics": agg,
                  "ta": float(np.mean([frac[k][lev] for lev in shared.LEVELS])),
                  "fb": float(np.mean([frac[k][q] for q in shared.PROFILES])),
                  "ta_sem_sondas": float(np.mean(tnp)) if tnp else None,
                  "pa": probe_hits[k][0] / probe_hits[k][1] if probe_hits[k][1] else None}
    out["probe_rows_by_level"] = n_probe
    return out


# ------------------------------------------------------------------ par
def run_pair(attack: str, extractor: str) -> dict:
    out_path = OUT / "pairs" / attack / f"{extractor}.json"
    if out_path.is_file():
        prev = json.load(open(out_path))
        if prev.get("pre_registro_sha256") == PRE_REG_SHA:
            return prev
    e1.guard()
    t0 = time.time()
    ck, record, model_frozen, red, sources, feats = e2.load_pair(attack, extractor)
    X, y, w, p, per_art = training(attack, extractor, feats)
    pr_att = p & (y == 1)
    model_refit = e1.fit_forest(X, y, w)
    reproduces = fitmod.model_semantic_sha(model_refit) == record["model_semantic_sha256"]
    models = {"R": model_frozen if reproduces else model_refit}
    del model_refit
    keep = ~pr_att
    models["X"] = e1.fit_forest(X[keep], y[keep], w[keep])
    yb = y.copy(); yb[pr_att] = 0
    models["B"] = e1.fit_forest(X, yb, w)
    del X
    test = test_run05(ck, models, red, sources)
    pub = ck["metrics"]["aggregate_metrics"]
    r_reproduces_pub = all(abs(pub[m] - test["R"]["metrics"][m]) < 1e-9 for m in shared.METRICS)
    l0 = {}
    for k, mod in models.items():
        runs = {run: e2.l0_case(attack, extractor, run, mod, red, sources) for run in RUNS}
        r5 = runs["run05"]
        valid = [r["r_A"] for r in runs.values() if r["A"] >= e2.MIN_ROWS[extractor]]
        l0[k] = {"r0": r5["r_A"], "n_A": r5["A"], "r0_to_service": r5.get("r_A_to_service"),
                 "r0_from_service": r5.get("r_A_from_service"),
                 "r0_5runs": float(np.mean(valid)) if valid else None,
                 "category": e2.categorize(r5["r_A"], test[k]["fb"], r5["A"], extractor)}
    res = {"experiment": "E3", "pre_registro": str(PRE_REG.relative_to(ROOT)), "pre_registro_sha256": PRE_REG_SHA,
           "pair_identity": f"{attack}/{extractor}", "attack_id": attack, "extractor": extractor,
           "frozen_features": feats, "train_rows": int(len(y)), "train_attack_rows": int((y == 1).sum()),
           "train_probe_rows": int(pr_att.sum()), "train_probe_rows_by_artifact": per_art,
           "refit_reproduces_frozen_model": reproduces, "R_reproduces_published": r_reproduces_pub,
           "published_metrics": pub, "test": test, "l0": l0, "seconds": round(time.time() - t0, 1)}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(".tmp")
    json.dump(res, open(tmp, "w"), indent=1, ensure_ascii=False, default=str)
    os.replace(tmp, out_path)
    return res


# ------------------------------------------------------------------ síntese
def fmt(x, nd=3):
    return "—" if x is None else f"{x:.{nd}f}".replace(".", ",")


def resumo() -> dict:
    e2p = lambda pid: json.load(open(EXE / "teste_cenario_l0_e2/pairs" / pid.split("/")[0] / f"{pid.split('/')[1]}.json"))
    rows = []
    for f in sorted((OUT / "pairs").glob("*/*.json")):
        d = json.load(open(f))
        if d.get("pre_registro_sha256") != PRE_REG_SHA:
            continue
        e = e2p(d["pair_identity"])
        rows.append((d, e))
    by = {d["pair_identity"]: (d, e) for d, e in rows}
    # previsões
    p1 = []
    for pid in M1:
        if pid in by:
            d, e = by[pid]
            r0b, r0e = d["l0"]["B"]["r0"], e["r0_A_run05"]
            p1.append(r0b is not None and r0b <= 0.25 and r0b <= r0e - 0.25
                      and d["l0"]["B"]["category"] != "codifica o cenário")
    p2 = [by[pid][0]["test"]["B"]["ta_sem_sondas"] is not None and by[pid][0]["test"]["B"]["ta_sem_sondas"] >= 0.90
          for pid in M1 if pid in by]
    p3 = [all(abs((by[pid][0]["l0"][k]["r0"] or 0) - (by[pid][1]["r0_A_run05"] or 0)) < 0.10 for k in ("X", "B"))
          for pid in M2_REFIT if pid in by]
    p4 = [all(d["test"][k]["fb"] <= e["reproduction"]["fb"] + 0.05 for k in ("X", "B")) for d, e in rows]
    verdict = {
        "P1": f"{sum(p1)}/{len(p1)} ({'confirmada' if sum(p1) >= 6 else 'refutada'})",
        "P2": f"{sum(p2)}/{len(p2)} ({'confirmada' if sum(p2) >= 6 else 'refutada'})",
        "P3": f"{sum(p3)}/{len(p3)} ({'confirmada' if p3 and all(p3) else 'refutada'})",
        "P4": f"{sum(p4)}/{len(p4)} ({'confirmada' if p4 and all(p4) else 'refutada'})",
    }
    cats = {k: {} for k in ("E2", "X", "B")}
    for d, e in rows:
        for k in ("X", "B"):
            c = d["l0"][k]["category"]; cats[k][c] = cats[k].get(c, 0) + 1
        c = e["category_principal"]; cats["E2"][c] = cats["E2"].get(c, 0) + 1
    summary = {"pairs": len(rows), "verdicts": verdict, "categories": cats,
               "refit_reproduces": sum(d["refit_reproduces_frozen_model"] for d, _ in rows),
               "R_reproduces_published": sum(d["R_reproduces_published"] for d, _ in rows)}
    json.dump(summary, open(OUT / "resumo.json", "w"), indent=1, ensure_ascii=False)
    md = ["# E3 — rotulagem das sondas nos pipelines congelados (resultado)", "",
          "> Gerado por `rotulagem_sondas_e3.py --resumo`. Pré-registro: `protocolo/criterio_rotulagem_sondas_e3.md`",
          f"> (SHA-256 `{PRE_REG_SHA[:16]}…`).", "",
          f"- Pares reajustados: {len(rows)}; reajuste R reproduz o modelo congelado: {summary['refit_reproduces']}/{len(rows)};"
          f" braço R reproduz as métricas publicadas: {summary['R_reproduces_published']}/{len(rows)}",
          f"- **P1** (B, mecanismo 1: r0 ≤ 0,25, queda ≥ 0,25 e sai de \"codifica\"): {verdict['P1']}",
          f"- **P2** (B, mecanismo 1: ta′ ≥ 0,90): {verdict['P2']}",
          f"- **P3** (mecanismo 2: |Δr0| < 0,10 em X e B): {verdict['P3']}",
          f"- **P4** (fb ≤ fb(E2) + 0,05 em X e B): {verdict['P4']}", "",
          "Categorias (regra da E2, run05) nos pares reajustados: "
          + "; ".join(f"{k}: " + ", ".join(f"{c} {n}" for c, n in sorted(v.items())) for k, v in cats.items()), "",
          "| Par | Grupo | Sondas no treino | r0 E2 | r0 X | r0 B | cat. B | BA R | BA X | BA B | ta′ R | ta′ B | pa R | pa B | fb B |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    group = lambda pid: "M1" if pid in M1 else ("M2" if pid in M2_REFIT else "")
    order = M1 + M2_REFIT
    for d, e in sorted(rows, key=lambda r: (order.index(r[0]["pair_identity"]) if r[0]["pair_identity"] in order
                                              else 99, r[0]["pair_identity"])):
        pid = d["pair_identity"]; t = d["test"]; l = d["l0"]
        md.append(f"| {pid} | {group(pid)} | {d['train_probe_rows']}/{d['train_attack_rows']} | {fmt(e['r0_A_run05'])} | "
                  f"{fmt(l['X']['r0'])} | {fmt(l['B']['r0'])} | {l['B']['category']} | "
                  f"{fmt(t['R']['metrics']['balanced_accuracy'])} | {fmt(t['X']['metrics']['balanced_accuracy'])} | "
                  f"{fmt(t['B']['metrics']['balanced_accuracy'])} | {fmt(t['R']['ta_sem_sondas'])} | "
                  f"{fmt(t['B']['ta_sem_sondas'])} | {fmt(t['R']['pa'])} | {fmt(t['B']['pa'])} | {fmt(t['B']['fb'])} |")
    md += ["", "BA: acurácia balanceada no teste run05 com os rótulos originais (as sondas contam como ataque no teste).",
           "ta′: sensibilidade nas linhas de ataque que não são de sonda. pa: fração das linhas de sonda rotuladas como",
           "ataque em run05 que o modelo marca como ataque.", ""]
    tail = "\n## Interpretação\n\n_A redigir após a leitura dos dados._\n"
    if RESULT_MD.is_file():
        prev = RESULT_MD.read_text()
        if "\n## Interpretação" in prev and "_A redigir" not in prev:
            tail = prev[prev.index("\n## Interpretação"):]
    RESULT_MD.write_text("\n".join(md) + tail)
    return summary


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pairs", default="")
    ap.add_argument("--resumo", action="store_true")
    a = ap.parse_args()
    if a.resumo:
        print(json.dumps(resumo(), ensure_ascii=False, indent=1))
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    amb = OUT / "ambiente.json"
    if not amb.is_file():
        import sklearn
        json.dump({"inicio": dt.datetime.now().isoformat(), "pre_registro_sha256": PRE_REG_SHA,
                   "scripts": {n: sha(HERE / n) for n in ("rotulagem_sondas_e3.py", "diagnostico_sondas_c1.py",
                                                         "ablacao_visoes_preditores_e1.py", "teste_cenario_l0_e2.py")},
                   "python": sys.version.split()[0], "executavel": sys.executable, "sklearn": sklearn.__version__, "numpy": np.__version__},
                  open(amb, "w"), indent=1)
    diag_rows = json.load(open(DIAG_RESUMO))
    with_probes = {r["pair"] for r in diag_rows if (r["train_probe_rows"] or 0) > 0}
    plan = json.load(open(HERE / "plano_confirmacao_validacao_a2_run04_catalogo_v2.json"))
    allowed = [p for p in plan["validation_materialization_contract"]["allowed_pairs"] if p in with_probes]
    order = M1 + M2_REFIT
    allowed.sort(key=lambda p: (order.index(p) if p in order else 99, p))
    if a.pairs:
        allowed = [p for p in allowed if p in set(a.pairs.split(","))]
    log(f"pares: {len(allowed)} (pré-registro {PRE_REG_SHA[:12]})")
    for k, pid in enumerate(allowed, 1):
        attack, extractor = pid.split("/", 1)
        try:
            d = run_pair(attack, extractor)
            log(f"[{k}/{len(allowed)}] {pid} sondas={d['train_probe_rows']}/{d['train_attack_rows']} "
                f"r0 R/X/B={d['l0']['R']['r0']}/{d['l0']['X']['r0']}/{d['l0']['B']['r0']} "
                f"BA B={d['test']['B']['metrics']['balanced_accuracy']:.4f} ta'B={d['test']['B']['ta_sem_sondas']} "
                f"reproduz={d['refit_reproduces_frozen_model']}/{d['R_reproduces_published']} {d['seconds']}s")
        except Exception as exc:  # registra e segue
            log(f"[{k}/{len(allowed)}] {pid} FALHA: {exc!r}")
    resumo()
    log("FIM_E3")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
