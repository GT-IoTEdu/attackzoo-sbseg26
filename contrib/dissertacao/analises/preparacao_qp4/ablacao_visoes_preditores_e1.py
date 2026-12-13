#!/usr/bin/env python3
"""E1 — ablação com e sem porta/protocolo nos pipelines congelados da frente C.

Pré-registro: protocolo/criterio_ablacao_visoes_preditores_e1.md (fixado antes desta execução).

Para cada um dos 59 pares congelados:
  R  = subconjunto congelado com o modelo congelado (reproduz as métricas publicadas de run05);
  P  = subconjunto congelado + campos de porta/protocolo (mesmas regras de transformação, mesma floresta);
  O  = só os campos de porta/protocolo.
Os campos são recuperados dos CSV de origem pela chave (source_part, source_row_number) gravada em cada
linha materializada; a junção é conferida comparando um preditor congelado linha a linha.

Reaproveita, sem alterar, o motor de métricas (aplicar_pipelines_confirmacao_validacao_a2_run04_catalogo_v2)
e as funções de ajuste (ajustar_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2). Nada nos
artefatos congelados é sobrescrito; as saídas vão para execucoes/ablacao_visoes_e1/.

Uso:
  cd dissertacao/analises/preparacao_qp4
  nohup python3 -u -B ablacao_visoes_preditores_e1.py > execucoes/ablacao_visoes_e1.log 2>&1 &
  (opções: --pairs a/b,c/d  para um subconjunto; --resumo  para só refazer o resumo)
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.csv as pacsv
import pyarrow.parquet as pq
from sklearn.ensemble import RandomForestClassifier
from threadpoolctl import threadpool_limits

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import aplicar_pipelines_confirmacao_validacao_a2_run04_catalogo_v2 as shared  # noqa: E402
import ajustar_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2 as fitmod  # noqa: E402

EXE = HERE / "execucoes"
TEST_PAIRS = EXE / "teste_final_a2_run05_catalogo_v2/application/pairs"
FIT_PAIRS = EXE / "confirmacao_validacao_a2_run04_catalogo_v2/development_fit/pairs"
DEV_REPORTS = [EXE / "materializacao_restritiva_catalogo_v2_development/reports",
               EXE / "materializacao_restritiva_catalogo_v2_development_levels/reports"]
TEST_REPORTS = [EXE / "materializacao_restritiva_run05_catalogo_v2/reports"]
OUT = EXE / "ablacao_visoes_e1"
CACHE = OUT / "cache"

PORT_FIELDS = {
    "ntlflowlyzer": ["src_port", "dst_port", "protocol"],
    "scapy": ["src_port", "dst_port", "ip_proto"],
    "tshark": ["tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "ip.proto"],
}
# preditor congelado usado para conferir a junção linha a linha (nome na parquet, nome no CSV)
CHECK_FIELD = {"ntlflowlyzer": ("duration", "duration"), "scapy": ("frame_len", "frame_len"),
               "tshark": ("frame.len", "frame.len")}
PROTO_CODES = {"TCP": 6.0, "UDP": 17.0, "ICMP": 1.0}
PREFIX = "pp::"
LEVELS, PROFILES, METRICS = shared.LEVELS, shared.PROFILES, shared.METRICS
FIT_N_JOBS = 16


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def guard() -> None:
    while True:
        load1 = os.getloadavg()[0]
        avail = int(open("/proc/meminfo").read().split("MemAvailable:")[1].split()[0]) / 2**20
        if load1 < 40 and avail > 6:
            return
        log(f"guarda: load1={load1:.1f} mem_disp={avail:.1f} GiB; aguardando")
        time.sleep(60)


ALT_ROOTS = [ROOT, Path("/home/leonardo/Dissertacao/dissertacao")]


def rpath(p: str) -> Path:
    q = Path(p)
    if q.is_absolute():
        return q
    for base in ALT_ROOTS:
        cand = (base / q).resolve()
        if cand.exists():
            return cand
    return (ROOT / q).resolve()


def find_report(identity: str, roots: list[Path]) -> dict:
    for r in roots:
        f = r / f"{identity}.json"
        if f.is_file():
            return json.load(open(f))
    raise FileNotFoundError(f"relatório de materialização não encontrado: {identity}")


def to_float(arr: pa.Array, name: str) -> np.ndarray:
    s = pd.Series(arr.to_pandas(), dtype="string")
    num = pd.to_numeric(s, errors="coerce").astype("float64")
    if name == "protocol":  # NTLFlowLyzer: texto
        mapped = s.str.upper().map(PROTO_CODES).astype("float64")
        num = num.where(num.notna(), mapped)
    out = np.array(num.to_numpy(dtype=np.float64), dtype=np.float64, copy=True)
    out[~np.isfinite(out)] = np.nan
    return out


_source_memo: dict[str, dict[str, np.ndarray]] = {}


def read_source(path: Path, columns: list[str]) -> dict[str, np.ndarray]:
    key = f"{path}::{','.join(columns)}"
    if key in _source_memo:
        return _source_memo[key]
    copts = pacsv.ConvertOptions(include_columns=columns,
                                 column_types={c: pa.string() for c in columns},
                                 strings_can_be_null=False)
    table = pacsv.read_csv(path, read_options=pacsv.ReadOptions(block_size=1 << 26), convert_options=copts)
    missing = [c for c in columns if c not in table.column_names]
    if missing:
        raise ValueError(f"campos ausentes em {path}: {missing}")
    res = {c: to_float(table.column(c).combine_chunks(), c) for c in columns}
    if len(_source_memo) > 6:
        _source_memo.clear()
    _source_memo[key] = res
    return res


def case_ports(identity: str, extractor: str, parquet_path: Path, roots: list[Path], included_only: bool) -> dict:
    """Campos de porta/protocolo alinhados às linhas da parquet (todas da amostra; ou as incluídas, no teste)."""
    cache = CACHE / (identity.replace("/", "__") + ".npz")
    if cache.is_file():
        z = np.load(cache)
        return {k: z[k] for k in z.files}
    fields = PORT_FIELDS[extractor]
    report = find_report(identity, roots)
    sources = report["sources"]
    schema = pq.ParquetFile(parquet_path).schema_arrow.names
    header = open(rpath(sources[0]["path"]), encoding="utf-8", errors="replace").readline().strip().split(",")
    header = [h.strip().strip('"') for h in header]
    pref = CHECK_FIELD[extractor][0]
    candidates = [pref] + [c for c in schema if c not in ("source_part", "source_row_number")]
    pcol = next((c for c in candidates if c in schema and c in header), None)
    if pcol is None:
        raise ValueError(f"sem campo comum para conferir a junção: {identity}")
    ccol = pcol
    cols = ["source_part", "source_row_number", pcol] + (["analysis_included"] if included_only else [])
    t = pq.ParquetFile(parquet_path).read(columns=cols)
    part = t.column("source_part").to_numpy()
    rown = t.column("source_row_number").to_numpy()
    check_vals = np.asarray(t.column(pcol).to_numpy(zero_copy_only=False), dtype=np.float64)
    if included_only:
        mask = np.asarray(t.column("analysis_included").to_numpy(zero_copy_only=False), dtype=bool)
        part, rown, check_vals = part[mask], rown[mask], check_vals[mask]
    out = {f: np.full(len(rown), np.nan, dtype=np.float64) for f in fields}
    checked = mismatched = 0
    # source_row_number é acumulado ao longo das partes (cada parte tem cabeçalho próprio)
    parts_data, cumulative = {}, 0
    for k in range(1, int(part.max()) + 1):
        data_k = read_source(rpath(sources[k - 1]["path"]), fields + [ccol])
        parts_data[k] = (cumulative, data_k)
        cumulative += len(data_k[ccol])
    for p_index in np.unique(part):
        base_offset, data = parts_data[int(p_index)]
        sel = part == p_index
        idx = rown[sel] - 1 - base_offset
        if idx.max() >= len(data[ccol]) or idx.min() < 0:
            raise ValueError(f"índice de linha fora da origem: {identity}")
        for f in fields:
            out[f][sel] = data[f][idx]
        a, b = check_vals[sel], data[ccol][idx]
        both = np.isfinite(a) & np.isfinite(b)
        checked += int(both.sum())
        mismatched += int((np.abs(a[both] - b[both]) > 1e-6 * np.maximum(1.0, np.abs(a[both]))).sum())
        mismatched += int((np.isfinite(a) ^ np.isfinite(b)).sum())
    if mismatched:
        raise ValueError(f"junção divergente em {identity}: {mismatched} de {checked}")
    out["_checked"] = np.array([checked])
    out["_check_field"] = np.array([pcol])
    CACHE.mkdir(parents=True, exist_ok=True)
    np.savez(cache, **out)
    return out


def fit_port_transformer(transformer: dict, port_values: dict[str, np.ndarray], weights: np.ndarray, extractor: str):
    feats, stats = [], {}
    for f in PORT_FIELDS[extractor]:
        stat, ind = fitmod.fitted_feature_stat(PREFIX + f, "float64", port_values[f], weights)
        stats[PREFIX + f] = stat
        if stat["status"] == "retained":
            feats.append({"name": PREFIX + f, "kind": "numeric", "source": f})
        if ind is not None:
            stats[ind["name"]] = ind
            if ind["status"] == "retained":
                feats.append({"name": ind["name"], "kind": "missing_indicator", "source": f})
    feats.sort(key=lambda x: x["name"])
    return feats, stats


def port_matrix(values: dict[str, np.ndarray], feats: list[dict], stats: dict) -> np.ndarray:
    n = len(next(iter(values.values()))) if values else 0
    m = np.empty((n, len(feats)), dtype=np.dtype("<f4"))
    for j, ft in enumerate(feats):
        raw = values[ft["source"]]
        miss = ~np.isfinite(raw)
        if ft["kind"] == "missing_indicator":
            v = miss.astype(np.float64)
        else:
            v = raw.copy()
            v[miss] = float(stats[PREFIX + ft["source"]]["imputation"]["value"])
        m[:, j] = v.astype(np.dtype("<f4"))
    return m


def frozen_matrix(table: pa.Table, transformer: dict, features: list[str]) -> np.ndarray:
    fidx = {it["name"]: it for it in transformer["output_features"]}
    st = {it["name"]: it for it in transformer["feature_statistics"]}
    m = np.empty((table.num_rows, len(features)), dtype=np.dtype("<f4"))
    for j, name in enumerate(features):
        e = fidx[name]
        raw = np.asarray(table.column(e["source"]).to_numpy(zero_copy_only=False), dtype=np.float64)
        miss = ~np.isfinite(raw)
        if e["kind"] == "missing_indicator":
            v = miss.astype(np.float64)
        else:
            v = raw.copy()
            v[miss] = float(st[e["source"]]["imputation"]["value"])
        m[:, j] = v.astype(np.dtype("<f4"))
    return m


def fit_forest(X: np.ndarray, y: np.ndarray, w: np.ndarray) -> RandomForestClassifier:
    params = dict(bootstrap=True, class_weight="balanced_subsample", criterion="gini", max_depth=None,
                  max_features="sqrt", min_samples_leaf=2, min_samples_split=2, n_estimators=300,
                  n_jobs=FIT_N_JOBS, random_state=shared.SEED)
    model = RandomForestClassifier(**params)
    with threadpool_limits(limits=1, user_api="blas"):
        model.fit(X, y, sample_weight=w)
    model.n_jobs = 1  # inferência com acumulação em ordem fixa, como nos pipelines congelados
    return model


def run_pair(attack: str, extractor: str) -> dict:
    pair_id = f"{attack}/{extractor}"
    out_path = OUT / "pairs" / attack / f"{extractor}.json"
    if out_path.is_file():
        return json.load(open(out_path))
    guard()
    t0 = time.time()
    ck = json.load(open(TEST_PAIRS / attack / f"{extractor}.json"))["semantic_result"]
    frozen = ck["frozen_pipeline"]
    feat_R = list(frozen["feature_order"])
    transformer = json.load(open(FIT_PAIRS / attack / extractor / "transformer.json"))
    record = json.load(open(rpath(frozen["model_record_path"])))
    if record.get("status") == "alias_of_full_reference":
        record = json.load(open(rpath(frozen["model_record_path"]).parent / "full_reference.json"))
    sources_R = sorted({it["source"] for it in transformer["output_features"] if it["name"] in feat_R})

    # ---- desenvolvimento: matrizes de ajuste (mesma ordem e pesos do ajuste congelado)
    order = transformer["sample_order"]
    rows = transformer["rows_by_artifact"]
    total = int(transformer["rows"])
    weights_by = transformer["case_weighting"]["normalized_mean_one_row_weight"]
    XR, ys, ws, ports = [], [], [], {f: [] for f in PORT_FIELDS[extractor]}
    checked = 0
    for ident in order:
        spath = rpath(transformer["sample_path_by_artifact"][ident])
        tab = pq.ParquetFile(spath).read(columns=sources_R)
        if tab.num_rows != int(rows[ident]):
            raise ValueError(f"linhas divergentes: {ident}")
        XR.append(frozen_matrix(tab, transformer, feat_R))
        lab = 1 if ident.startswith("attack/") else 0
        ys.append(np.full(tab.num_rows, lab, dtype=np.int8))
        ws.append(np.full(tab.num_rows, float(weights_by[ident]), dtype=np.dtype("<f8")))
        pv = case_ports(ident, extractor, spath, DEV_REPORTS, included_only=False)
        checked += int(pv["_checked"][0])
        for f in ports:
            ports[f].append(pv[f])
    XR = np.concatenate(XR); y = np.concatenate(ys); w = np.concatenate(ws)
    ports = {f: np.concatenate(v) for f, v in ports.items()}
    if len(y) != total:
        raise ValueError(f"total de linhas divergente: {pair_id}")
    pfeats, pstats = fit_port_transformer(transformer, ports, w, extractor)
    XO = port_matrix(ports, pfeats, pstats)
    XP = np.concatenate([XR, XO], axis=1)

    # reprodução do ajuste congelado (R reajustado pelo mesmo caminho)
    model_R_refit = fit_forest(XR, y, w)
    refit_sha = fitmod.model_semantic_sha(model_R_refit)
    refit_reproduces = refit_sha == record["model_semantic_sha256"]
    model_P = fit_forest(XP, y, w) if pfeats else None
    model_O = fit_forest(XO, y, w) if pfeats else None
    del XR, XO, XP
    model_R = shared.prepare_model_for_inference(joblib.load(rpath(record["model_path"])), record, pair_id,
                                                 record["model_id"])
    if not refit_reproduces:
        model_R_eval = model_R_refit  # comparação P/O contra o R reajustado (regra do pré-registro)
    else:
        model_R_eval = model_R

    # ---- teste run05: mesmos seis casos, mesmo motor de métricas
    red = {"output_features": [ {it["name"]: it for it in transformer["output_features"]}[n] for n in feat_R],
           "feature_statistics": transformer["feature_statistics"]}
    hist = {k: {} for k in ("R_frozen", "R", "P", "O")}
    for case in ck["cases"]:
        stratum = case["stratum"]
        ppath = rpath(case["path"])
        pv = case_ports(case["identity"], extractor, ppath, TEST_REPORTS, included_only=True)
        checked += int(pv["_checked"][0])
        pf = pq.ParquetFile(ppath)
        cols = ["analysis_included", *sources_R]
        pos = {n: i for i, n in enumerate(cols)}
        probs = {k: [] for k in hist}
        cursor = 0
        for batch in pf.iter_batches(batch_size=shared.BATCH_ROWS, columns=cols):
            mask = np.asarray(batch.column(pos["analysis_included"]).to_numpy(zero_copy_only=False), dtype=bool)
            if not mask.any():
                continue
            mR = shared.transform_block(batch, mask, red, {s: pos[s] for s in sources_R})
            n = len(mR)
            pvals = {f: pv[f][cursor:cursor + n] for f in PORT_FIELDS[extractor]}
            cursor += n
            with threadpool_limits(limits=1, user_api="blas"):
                probs["R_frozen"].append(model_R.predict_proba(mR)[:, 1])
                probs["R"].append(model_R_eval.predict_proba(mR)[:, 1])
                if pfeats:
                    mO = port_matrix(pvals, pfeats, pstats)
                    probs["P"].append(model_P.predict_proba(np.concatenate([mR, mO], axis=1))[:, 1])
                    probs["O"].append(model_O.predict_proba(mO)[:, 1])
        if cursor != len(pv[PORT_FIELDS[extractor][0]]):
            raise ValueError(f"alinhamento de teste divergente: {case['identity']}")
        for k in hist:
            if probs[k]:
                hist[k][stratum] = shared.histogram(np.concatenate(probs[k]).astype(np.float64))
    result = {"pair_identity": pair_id, "attack_id": attack, "extractor": extractor,
              "family_id": ck.get("family_id"), "frozen_features": feat_R,
              "port_features": [f["name"] for f in pfeats],
              "port_feature_status": {k: v.get("status") for k, v in pstats.items()},
              "join_rows_checked": checked, "refit_reproduces_frozen_model": refit_reproduces,
              "published_metrics": ck["metrics"]["aggregate_metrics"], "metrics": {}}
    for k, h in hist.items():
        if len(h) != 6:
            continue
        lv = {lev: shared.metrics_from_histograms(h[lev], [h[p] for p in PROFILES], (1, 1, 1)) for lev in LEVELS}
        result["metrics"][k] = {"level_metrics": lv, "aggregate_metrics": shared.aggregate_metrics(lv)}
    pub = ck["metrics"]["aggregate_metrics"]
    rep = result["metrics"]["R_frozen"]["aggregate_metrics"]
    result["evaluation_reproduces_published"] = all(abs(pub[m] - rep[m]) < 1e-9 for m in METRICS)
    result["seconds"] = round(time.time() - t0, 1)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    json.dump(result, open(out_path, "w"), indent=1)
    return result


def resumo() -> None:
    rows = []
    for f in sorted((OUT / "pairs").glob("*/*.json")):
        rows.append(json.load(open(f)))
    by = {}
    for r in rows:
        by.setdefault(r["extractor"], []).append(r)
    summary = {"pre_registro": "protocolo/criterio_ablacao_visoes_preditores_e1.md", "pares": len(rows),
               "avaliacao_reproduz_publicado": sum(r["evaluation_reproduces_published"] for r in rows),
               "reajuste_reproduz_modelo_congelado": sum(r["refit_reproduces_frozen_model"] for r in rows),
               "por_extrator": {}, "por_par": []}
    for ex, rs in sorted(by.items()):
        d = {"pares": len(rs)}
        for k in ("R", "P", "O"):
            vals = [r["metrics"][k]["aggregate_metrics"] for r in rs if k in r["metrics"]]
            d[k] = {m: round(float(np.mean([v[m] for v in vals])), 4) for m in METRICS} if vals else None
        dba = [r["metrics"]["P"]["aggregate_metrics"]["balanced_accuracy"] - r["metrics"]["R"]["aggregate_metrics"]["balanced_accuracy"]
               for r in rs if "P" in r["metrics"]]
        d["delta_P_R_media_ba"] = round(float(np.mean(dba)), 4) if dba else None
        d["pares_P_maior_R_mais_0_01"] = int(sum(x > 0.01 for x in dba))
        d["pares_P_menor_R_mais_0_01"] = int(sum(x < -0.01 for x in dba))
        d["pares_O_ba_ge_0_95"] = int(sum(r["metrics"]["O"]["aggregate_metrics"]["balanced_accuracy"] >= 0.95
                                          for r in rs if "O" in r["metrics"]))
        summary["por_extrator"][ex] = d
    for r in rows:
        g = lambda k: (r["metrics"][k]["aggregate_metrics"]["balanced_accuracy"] if k in r["metrics"] else None)  # noqa: E731
        summary["por_par"].append({"par": r["pair_identity"], "R": g("R"), "P": g("P"), "O": g("O"),
                                   "campos": r["port_features"]})
    json.dump(summary, open(OUT / "resumo.json", "w"), indent=1, ensure_ascii=False)
    print(json.dumps({k: summary[k] for k in summary if k != "por_par"}, indent=1, ensure_ascii=False))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pairs", default="")
    ap.add_argument("--resumo", action="store_true")
    a = ap.parse_args()
    if a.resumo:
        resumo(); return 0
    pairs = sorted((f.parent.name, f.stem) for f in TEST_PAIRS.glob("*/*.json"))
    if a.pairs:
        want = set(a.pairs.split(","))
        pairs = [p for p in pairs if f"{p[0]}/{p[1]}" in want]
    log(f"pares: {len(pairs)}")
    for i, (atk, ex) in enumerate(pairs, 1):
        r = run_pair(atk, ex)
        m = r["metrics"]
        ba = {k: round(m[k]["aggregate_metrics"]["balanced_accuracy"], 4) for k in m}
        log(f"[{i}/{len(pairs)}] {atk}/{ex} BA={ba} reproduz_publicado={r['evaluation_reproduces_published']} "
            f"reajuste_reproduz={r['refit_reproduces_frozen_model']} {r['seconds']}s")
    resumo()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
