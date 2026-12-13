#!/usr/bin/env python3
"""C6 — Interpretacao SHAP dos 59 pipelines A2 congelados + comparacao de 3 trilhas.

Reusa, SEM reimplementar, a infraestrutura congelada do teste final run05:
  - validate_normative(): re-verifica os hashes normativos (reconfirma a consistencia
    dos artefatos movidos) e carrega plan/fit/confirmation/materializacao.
  - expected_contexts(): resolve os 59 pares e seus 6 casos run05 (3 niveis de ataque
    + 3 perfis benignos) SEM reajuste/reselecao (contrato final_test).
  - load_selected_pipeline(): carrega o modelo finalista (candidate congelado) + o
    transformador + feature_order, verificando hashes.
  - shared.transform_block(): monta a MATRIZ EXATA que o modelo ve (imputacao mediana
    congelada, missing-indicators), identica ao que gerou as metricas de teste.
  - shared.prepare_model_for_inference(): aplica a inferencia serial (determinismo).

Sobre essa matriz, roda shap.TreeExplainer (feature_perturbation tree_path_dependent,
sem background) e produz mean|SHAP| por atributo -> ranking de importancia por par.
Agrega por EXTRATOR (NTLFlowLyzer / TShark / Scapy = as 3 trilhas pedidas pela banca)
para a comparacao: quais atributos dominam em cada trilha, sobreposicao entre trilhas,
e atributos especificos de extrator vs. persistentes.

NAO reajusta, NAO reseleciona, NAO toca limiar: apenas interpreta os modelos ja
congelados e auditados. Amostra ate --max-rows-por-caso linhas por caso (reservoir
deterministico, seed derivada do par) para manter o SHAP tratavel.

Uso:
  .venv/bin/python c6_shap_interpretacao_catalogo_v2.py --only bf_ssh/ntlflowlyzer   # prova 1 par
  .venv/bin/python c6_shap_interpretacao_catalogo_v2.py                              # 59 pares
  .venv/bin/python c6_shap_interpretacao_catalogo_v2.py --max-rows-por-caso 2000
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pyarrow.parquet as pq

import aplicar_pipelines_teste_final_a2_run05_catalogo_v2 as apl
import aplicar_pipelines_confirmacao_validacao_a2_run04_catalogo_v2 as shared

HERE = Path(__file__).resolve().parent
OUTDIR = HERE / "execucoes" / "c6_shap_catalogo_v2"
SEED = shared.SEED
BATCH_ROWS = shared.BATCH_ROWS


def reservoir_sample(parquet: pq.ParquetFile, sources: list[str], reduced: dict[str, Any],
                     cap: int, rng: np.random.Generator) -> tuple[np.ndarray, np.ndarray, int]:
    """Amostragem de reservatorio (Algoritmo R vetorizado) sobre as linhas INCLUIDAS
    de um caso, ja transformadas pelo pipeline congelado. Retorna (X, labels, n_incluidas)."""
    columns = ["analysis_included", "row_label", *sources]
    positions = {name: idx for idx, name in enumerate(columns)}
    src_pos = {s: positions[s] for s in sources}
    nfeat = len(reduced["output_features"])
    reservoir = np.empty((cap, nfeat), dtype=np.dtype("<f4"))
    reservoir_lab = np.empty((cap,), dtype=object)
    filled = 0
    seen = 0
    for batch in parquet.iter_batches(batch_size=BATCH_ROWS, columns=columns):
        mask = np.asarray(
            batch.column(positions["analysis_included"]).to_numpy(zero_copy_only=False), dtype=bool
        )
        if not mask.any():
            continue
        matrix = shared.transform_block(batch, mask, reduced, src_pos)
        labels = np.asarray(batch.column(positions["row_label"]).to_pylist(), dtype=object)[mask]
        m = matrix.shape[0]
        # preenche o reservatorio
        if filled < cap:
            take = min(cap - filled, m)
            reservoir[filled:filled + take] = matrix[:take]
            reservoir_lab[filled:filled + take] = labels[:take]
            filled += take
            seen += take
            matrix = matrix[take:]
            labels = labels[take:]
            m = matrix.shape[0]
            if m == 0:
                continue
        # substituicao vetorizada para o restante
        idx = seen + np.arange(m)
        j = rng.integers(0, idx + 1)  # j in [0, i]
        replace = j < cap
        if replace.any():
            slots = j[replace]
            rows = np.nonzero(replace)[0]
            # resolve colisoes de slot mantendo a ultima atribuicao (comportamento valido do Alg. R)
            uniq_slots, last = {}, {}
            for r, s in zip(rows.tolist(), slots.tolist()):
                last[s] = r
            for s, r in last.items():
                reservoir[s] = matrix[r]
                reservoir_lab[s] = labels[r]
        seen += m
    return reservoir[:filled], reservoir_lab[:filled], seen


def shap_abs_mean(model: Any, X: np.ndarray) -> np.ndarray:
    """mean|SHAP| por atributo para a classe positiva (ataque=1), TreeExplainer."""
    import shap
    explainer = shap.TreeExplainer(model)
    sv = explainer.shap_values(X, check_additivity=False)
    arr = np.asarray(sv) if not isinstance(sv, list) else None
    if isinstance(sv, list):          # [classe0, classe1]
        vals = np.asarray(sv[1])
    elif arr.ndim == 3:               # (n, nfeat, nclass)
        vals = arr[:, :, 1]
    else:                             # (n, nfeat)
        vals = arr
    return np.abs(vals).mean(axis=0)


def process_pair(context: dict[str, Any], verified: set, cap: int) -> dict[str, Any]:
    pair = context["pair"]
    pair_identity = pair["pair_identity"]
    selected = apl.load_selected_pipeline(context, verified)
    record = selected["record"]
    feature_order = list(selected["logical_record"]["feature_order"])
    reduced = apl.selected_transformer(selected["transformer"], feature_order, pair_identity)
    sources = sorted({it["source"] for it in reduced["output_features"]})
    model = shared.prepare_model_for_inference(
        joblib.load(shared.resolve(record["model_path"])), record, pair_identity, record["model_id"]
    )
    if int(model.n_features_in_) != len(feature_order):
        raise ValueError(f"modelo incompativel: {pair_identity}")

    seed_material = f"{SEED}\0{pair_identity}\0c6-shap".encode()
    rng = np.random.Generator(np.random.PCG64(int.from_bytes(
        __import__("hashlib").sha256(seed_material).digest()[:8], "big")))

    X_parts, lab_parts, per_case = [], [], []
    for case in context["cases"]:
        path = shared.resolve(case["artifact"]["output"]["path"])
        out = case["artifact"]["output"]
        shared.verify_hashed_file(path, out["sha256"], out["bytes"], verified)
        parquet = pq.ParquetFile(path)
        names = set(parquet.schema_arrow.names)
        absent = sorted(set(sources) - names)
        if absent:
            raise ValueError(f"fontes ausentes em {case['identity']}: {absent}")
        Xc, labc, n_inc = reservoir_sample(parquet, sources, reduced, cap, rng)
        X_parts.append(Xc)
        lab_parts.append(labc)
        per_case.append({"case": case["identity"], "kind": case["kind"], "stratum": case["stratum"],
                         "included_rows": int(n_inc), "sampled_rows": int(Xc.shape[0])})
        shared.guard()

    X = np.concatenate(X_parts, axis=0)
    labels = np.concatenate(lab_parts, axis=0)
    importance = shap_abs_mean(model, X)
    order = np.argsort(importance)[::-1]
    ranking = [{"rank": int(r + 1), "feature": feature_order[int(i)],
                "mean_abs_shap": float(importance[int(i)])} for r, i in enumerate(order)]
    total = float(importance.sum()) or 1.0
    for item in ranking:
        item["share"] = item["mean_abs_shap"] / total
    return {
        "pair_identity": pair_identity,
        "attack_id": pair["attack_id"],
        "family_id": pair["family_id"],
        "extractor": pair["extractor"],
        "matched_benign_service": pair["matched_benign_service"],
        "candidate_id": context["final_choice"]["candidate_id"],
        "model_path": record["model_path"],
        "feature_count": len(feature_order),
        "sampled_rows_total": int(X.shape[0]),
        "sampled_attack": int(np.sum(labels == "attack")),
        "sampled_benign": int(np.sum(labels == "benign")),
        "test_balanced_accuracy": pair.get("test_balanced_accuracy"),
        "cases": per_case,
        "shap_ranking": ranking,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", help="apenas este par (ex.: bf_ssh/ntlflowlyzer)")
    ap.add_argument("--max-rows-por-caso", type=int, default=2000)
    a = ap.parse_args(argv)

    plan, fit_manifest, fit_audit, confirmation, test_manifest = apl.validate_normative()
    contexts = apl.expected_contexts(plan, fit_manifest, fit_audit, confirmation, test_manifest)
    if a.only:
        contexts = [c for c in contexts if c["pair"]["pair_identity"] == a.only]
        if not contexts:
            print(f"par nao encontrado: {a.only}", file=sys.stderr); return 2

    OUTDIR.mkdir(parents=True, exist_ok=True)
    verified: set = set()
    results = []
    t0 = time.time()
    for i, context in enumerate(contexts, 1):
        pid = context["pair"]["pair_identity"]
        ta = time.time()
        res = process_pair(context, verified, a.max_rows_por_caso)
        results.append(res)
        top = res["shap_ranking"][0]
        (OUTDIR / "por_par").mkdir(exist_ok=True)
        (OUTDIR / "por_par" / (pid.replace("/", "__") + ".json")).write_text(
            json.dumps(res, ensure_ascii=False, indent=2) + "\n")
        print(f"[{i}/{len(contexts)}] {pid}  k={res['feature_count']} "
              f"top={top['feature']}({top['share']:.1%}) "
              f"n={res['sampled_rows_total']}  {time.time()-ta:.1f}s", flush=True)

    # agregacao por extrator (3 trilhas): importancia media por atributo (pares com peso igual)
    tracks: dict[str, dict[str, Any]] = {}
    for res in results:
        ext = res["extractor"]
        t = tracks.setdefault(ext, {"pairs": 0, "feat_share_sum": {}, "feat_pairs": {}})
        t["pairs"] += 1
        for item in res["shap_ranking"]:
            f = item["feature"]
            t["feat_share_sum"][f] = t["feat_share_sum"].get(f, 0.0) + item["share"]
            t["feat_pairs"][f] = t["feat_pairs"].get(f, 0) + 1
    track_summary = {}
    for ext, t in tracks.items():
        ranked = sorted(t["feat_share_sum"].items(), key=lambda kv: kv[1], reverse=True)
        track_summary[ext] = {
            "pairs": t["pairs"],
            "distinct_features_used": len(t["feat_share_sum"]),
            "top_features": [
                {"feature": f, "mean_share_per_pair": s / t["pairs"],
                 "present_in_pairs": t["feat_pairs"][f]}
                for f, s in ranked[:15]
            ],
        }
    # sobreposicao de atributos entre as 3 trilhas
    feat_sets = {ext: set(t["feat_share_sum"]) for ext, t in tracks.items()}
    overlap = {}
    exts = sorted(feat_sets)
    for i in range(len(exts)):
        for j in range(i + 1, len(exts)):
            a_, b_ = exts[i], exts[j]
            inter = feat_sets[a_] & feat_sets[b_]
            union = feat_sets[a_] | feat_sets[b_]
            overlap[f"{a_}∩{b_}"] = {"jaccard": len(inter) / len(union) if union else 0.0,
                                     "shared_features": sorted(inter)}

    summary = {
        "status": "completed",
        "pairs": len(results),
        "max_rows_por_caso": a.max_rows_por_caso,
        "seed": SEED,
        "explainer": "shap.TreeExplainer(feature_perturbation=tree_path_dependent, positive_class=1)",
        "elapsed_s": round(time.time() - t0, 1),
        "track_summary": track_summary,
        "track_overlap": overlap,
        "results": results,
    }
    out = OUTDIR / ("consolidacao_c6_shap.json" if not a.only else f"c6_shap_{a.only.replace('/', '__')}.json")
    out.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    print(f"\nOK -> {out}  ({len(results)} pares, {summary['elapsed_s']}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
