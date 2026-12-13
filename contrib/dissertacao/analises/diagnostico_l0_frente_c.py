#!/usr/bin/env python3
"""Diagnostico de vazamento de contexto via L0 (FRENTE C / QP6).

Teste barato pedido pela banca (Joao): treinar o classificador ataque x benigno
nos moldes da frente C e aplica-lo sobre as capturas L0 (ataque NAO acionado).
Se o L0 for classificado majoritariamente como "ataque", o modelo esta
aprendendo o CONTEXTO/ambiente do cenario (nivel de janela, temporizacao,
identificadores de porta/protocolo) e nao a acao do ataque.

Este script e PRELIMINAR e AUTOCONTIDO. Ele NAO reusa o pipeline congelado de
preparacao_qp4 (que esta travado em L1/run01 e depende de meta.json de timing e
dos JSONs de protocolo com hash). Em vez disso, ele le diretamente os CSVs de
atributos BRUTOS por frame do pacote figshare (all_5runs_4levels) e as features
benignas ja extraidas (benign_campaign_v1/features_v1), replicando as duas
VISOES de atributos definidas no pipeline:

  * permissiva  -> mantem portas/protocolo (identificadores de cenario)
                   (equivale a RAW_EXCLUDED em executar_piloto_preparacao.py)
  * restritiva  -> remove portas, protocolo, IPs, flow_id, label
                   (equivale a RESTRICTIVE_EXCLUDED em
                    materializar_rotulagem_restritiva.py)

SIMPLIFICACAO DOCUMENTADA: o pacote figshare NAO traz meta.json, portanto nao ha
janela de ataque por frame. Rotulamos a CAPTURA inteira: frames de L1-L3 = classe
"ataque" (acionado); frames benignos (campanha benigna) = classe "benigno".
L0 = capturas do mesmo ambiente de ataque, porem NAO acionado -> conjunto de
diagnostico. Isso e suficiente para um rastreio de vazamento de contexto; a
rotulagem por janela ativa (meta.json) refina, mas nao e necessaria para o sinal.

Uso:
  PY=/home/leonardo/Dissertacao/attackzoo-sbseg26/.venv/bin/python
  $PY -I diagnostico_l0_frente_c.py \
      --datasets /home/leonardo/claude-projects/attackzoo-sbseg26/datasets/all_5runs_4levels \
      --benign   /home/leonardo/Dissertacao/attackzoo-sbseg26/experiments/benign_campaign_v1/features_v1 \
      --saida    ./resultado_diagnostico_l0

Todos os caminhos de dados sao passados por argumento (dados nao confiaveis).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    precision_recall_fscore_support,
    recall_score,
    roc_auc_score,
)

# --------------------------------------------------------------------------- #
# Subconjunto representativo: 7 ataques, 6 familias, 5 servicos benignos.
# attack_id -> (family_id, campaign_service benigno pareado)
SUBCONJUNTO = {
    "bf_ssh": ("remote_access_brute_force", "ssh"),
    "bf_telnet": ("remote_access_brute_force", "telnet"),
    "dos_http_slowloris": ("denial_of_service_impact", "http"),
    "recon_port_scanner_tcp": ("reconnaissance_discovery", "http"),
    "web_sql_injection": ("web_application_attacks", "http"),
    "iot_mqtt_publisher": ("iot_protocol_attacks", "mqtt"),
    "iot_coap_get_flood": ("iot_protocol_attacks", "coap"),
}

NIVEIS = ["L0", "L1", "L2", "L3"]
RUNS = ["run01", "run02", "run03", "run04", "run05"]
RUNS_TREINO = {"run01", "run02", "run03"}
RUNS_TESTE = {"run04", "run05"}
PROFILES_BENIGNOS = ["low", "medium", "high"]

# Colunas tshark no CSV figshare / benigno.
COL_LEN = "frame.len"
COL_PROTO = "ip.proto"
COL_FLAGS = "tcp.flags"
COLS_PORTAS = ["tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport"]

# Visoes de atributos (apos construir flags_int):
FEATURES_PERMISSIVA = [COL_LEN, COL_PROTO, "tcp_flags_int"] + COLS_PORTAS
FEATURES_RESTRITIVA = [COL_LEN, "tcp_flags_int"]

SENTINELA = -1.0
RANDOM_STATE = 20261102


def parse_flags(serie: pd.Series) -> pd.Series:
    def _conv(v):
        try:
            s = str(v).strip()
            if not s or s.lower() in ("nan", "none"):
                return np.nan
            return float(int(s, 16)) if s.lower().startswith("0x") else float(int(s))
        except (ValueError, TypeError):
            return np.nan

    return serie.map(_conv)


def preparar_features(df: pd.DataFrame) -> pd.DataFrame:
    """Converte colunas tshark em numericas e cria tcp_flags_int."""
    out = pd.DataFrame(index=df.index)
    out[COL_LEN] = pd.to_numeric(df.get(COL_LEN), errors="coerce")
    out[COL_PROTO] = pd.to_numeric(df.get(COL_PROTO), errors="coerce")
    out["tcp_flags_int"] = parse_flags(df.get(COL_FLAGS, pd.Series(index=df.index)))
    for c in COLS_PORTAS:
        out[c] = pd.to_numeric(df.get(c), errors="coerce")
    return out


def ler_captura_ataque(datasets: Path, attack_id: str, service: str, nivel: str, run: str) -> pd.DataFrame | None:
    """Le uma captura de ataque (figshare) e retorna so as linhas do extrator tshark."""
    f = datasets / attack_id / "datasets" / f"unsupervised-{service}-{attack_id}-{nivel}-{run}.csv"
    if not f.is_file():
        return None
    df = pd.read_csv(f, low_memory=False)
    if "source_tool" in df.columns:
        df = df[df["source_tool"].astype(str) == "tshark_packets"].copy()
    if df.empty:
        return None
    feats = preparar_features(df)
    feats["attack_id"] = attack_id
    feats["nivel"] = nivel
    feats["run"] = run
    return feats


def ler_benigno_servico(benign: Path, service: str) -> pd.DataFrame:
    """Le todas as capturas benignas tshark de um servico (perfis x runs)."""
    partes = []
    base = benign / "tshark" / service
    for perfil in PROFILES_BENIGNOS:
        for run in RUNS:
            f = base / perfil / f"{run}.csv"
            if not f.is_file():
                continue
            df = pd.read_csv(f, low_memory=False)
            if df.empty:
                continue
            feats = preparar_features(df)
            feats["service"] = service
            feats["perfil"] = perfil
            feats["run"] = run
            partes.append(feats)
    if not partes:
        return pd.DataFrame()
    return pd.concat(partes, ignore_index=True)


def matriz(df: pd.DataFrame, cols: list[str]) -> np.ndarray:
    return df[cols].replace([np.inf, -np.inf], np.nan).fillna(SENTINELA).to_numpy(dtype="float64")


def avaliar_visao(nome_visao: str, cols: list[str],
                  atk_treino: pd.DataFrame, atk_teste: pd.DataFrame,
                  ben_treino: pd.DataFrame, ben_teste: pd.DataFrame,
                  l0: pd.DataFrame, n_jobs: int) -> dict:
    # Treino: ataque (L1-L3, runs treino) x benigno (runs treino)
    X_tr = np.vstack([matriz(atk_treino, cols), matriz(ben_treino, cols)])
    y_tr = np.concatenate([np.ones(len(atk_treino)), np.zeros(len(ben_treino))])

    clf = RandomForestClassifier(
        n_estimators=200, max_depth=None, class_weight="balanced",
        random_state=RANDOM_STATE, n_jobs=n_jobs,
    )
    clf.fit(X_tr, y_tr)

    # Teste honesto (runs 04-05) para qualidade do classificador
    X_te = np.vstack([matriz(atk_teste, cols), matriz(ben_teste, cols)])
    y_te = np.concatenate([np.ones(len(atk_teste)), np.zeros(len(ben_teste))])
    p_te = clf.predict(X_te)
    proba_te = clf.predict_proba(X_te)[:, 1]
    pr, rc, f1, _ = precision_recall_fscore_support(y_te, p_te, average="binary", zero_division=0)
    qualidade = {
        "acuracia": float(accuracy_score(y_te, p_te)),
        "acuracia_balanceada": float(balanced_accuracy_score(y_te, p_te)),
        "precisao_ataque": float(pr),
        "recall_ataque": float(rc),
        "recall_benigno_especificidade": float(recall_score(y_te, p_te, pos_label=0, zero_division=0)),
        "f1_ataque": float(f1),
        "roc_auc": float(roc_auc_score(y_te, proba_te)) if len(set(y_te)) > 1 else None,
        "n_treino": int(len(y_tr)),
        "n_teste": int(len(y_te)),
        "nota": "teste desbalanceado (ataque >> benigno); use acuracia_balanceada/roc_auc",
    }

    # DIAGNOSTICO L0: fracao de frames L0 classificados como ataque
    X_l0 = matriz(l0, cols)
    p_l0 = clf.predict(X_l0)
    proba_l0 = clf.predict_proba(X_l0)[:, 1]
    l0 = l0.copy()
    l0["pred_ataque"] = p_l0
    l0["proba_ataque"] = proba_l0

    frac_frame = float(np.mean(p_l0))
    # Por captura (attack_id x run): ataque se media das probas > 0.5
    por_captura = l0.groupby(["attack_id", "run"]).agg(
        frames=("pred_ataque", "size"),
        frac_frames_ataque=("pred_ataque", "mean"),
        proba_media=("proba_ataque", "mean"),
    ).reset_index()
    por_captura["captura_classificada_ataque"] = (por_captura["proba_media"] > 0.5).astype(int)
    frac_captura = float(por_captura["captura_classificada_ataque"].mean())

    por_ataque = l0.groupby("attack_id").agg(
        frames=("pred_ataque", "size"),
        frac_frames_ataque=("pred_ataque", "mean"),
        proba_media=("proba_ataque", "mean"),
    ).reset_index()

    # Importancia de atributos (proxy de SHAP): impureza + permutacao
    imp_impureza = dict(zip(cols, (float(x) for x in clf.feature_importances_)))
    perm = permutation_importance(
        clf, X_te, y_te, scoring="roc_auc", n_repeats=5,
        random_state=RANDOM_STATE, n_jobs=n_jobs,
    )
    imp_perm = dict(zip(cols, (float(x) for x in perm.importances_mean)))

    return {
        "visao": nome_visao,
        "features": cols,
        "qualidade_classificador": qualidade,
        "diagnostico_l0": {
            "fracao_frames_l0_classificados_ataque": frac_frame,
            "fracao_capturas_l0_classificadas_ataque": frac_captura,
            "n_frames_l0": int(len(l0)),
            "n_capturas_l0": int(len(por_captura)),
            "por_ataque": por_ataque.to_dict(orient="records"),
            "por_captura": por_captura.to_dict(orient="records"),
        },
        "importancia_atributos": {
            "impureza_gini": imp_impureza,
            "permutacao": imp_perm,
        },
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--datasets", required=True, type=Path)
    ap.add_argument("--benign", required=True, type=Path)
    ap.add_argument("--saida", required=True, type=Path)
    ap.add_argument("--n-jobs", type=int, default=4)
    ap.add_argument("--max-load1", type=float, default=16.0)
    args = ap.parse_args(argv)

    load1 = os.getloadavg()[0]
    if load1 > args.max_load1:
        print(f"ABORTADO: load1={load1:.2f} > max_load1={args.max_load1}", file=sys.stderr)
        return 75
    print(f"[guard] load1={load1:.2f} (limite {args.max_load1})  n_jobs={args.n_jobs}", file=sys.stderr)

    datasets = args.datasets.resolve()
    benign = args.benign.resolve()
    args.saida.mkdir(parents=True, exist_ok=True)

    # ---- Carregar ataques por nivel ----
    atk = {n: [] for n in NIVEIS}
    for attack_id, (family_id, service) in SUBCONJUNTO.items():
        for nivel in NIVEIS:
            for run in RUNS:
                df = ler_captura_ataque(datasets, attack_id, service, nivel, run)
                if df is not None:
                    df["family_id"] = family_id
                    atk[nivel].append(df)
    atk = {n: (pd.concat(v, ignore_index=True) if v else pd.DataFrame()) for n, v in atk.items()}
    for n in NIVEIS:
        print(f"[dados] ataque {n}: {len(atk[n])} frames tshark", file=sys.stderr)

    # ---- Carregar benignos (servicos usados pelo subconjunto) ----
    servicos = sorted({s for (_, s) in SUBCONJUNTO.values()})
    ben_partes = [ler_benigno_servico(benign, s) for s in servicos]
    ben = pd.concat([p for p in ben_partes if not p.empty], ignore_index=True)
    print(f"[dados] benigno: {len(ben)} frames tshark (servicos: {servicos})", file=sys.stderr)

    # ---- Splits ----
    atk_l1l3 = pd.concat([atk["L1"], atk["L2"], atk["L3"]], ignore_index=True)
    atk_treino = atk_l1l3[atk_l1l3["run"].isin(RUNS_TREINO)]
    atk_teste = atk_l1l3[atk_l1l3["run"].isin(RUNS_TESTE)]
    ben_treino = ben[ben["run"].isin(RUNS_TREINO)]
    ben_teste = ben[ben["run"].isin(RUNS_TESTE)]
    l0 = atk["L0"]

    resultados = {
        "descricao": "Diagnostico de vazamento de contexto via L0 (frente C / QP6) - PRELIMINAR",
        "subconjunto": {k: {"family_id": v[0], "service": v[1]} for k, v in SUBCONJUNTO.items()},
        "extrator": "tshark",
        "contagens": {
            "ataque_L1L3_treino": int(len(atk_treino)),
            "ataque_L1L3_teste": int(len(atk_teste)),
            "benigno_treino": int(len(ben_treino)),
            "benigno_teste": int(len(ben_teste)),
            "L0_frames": int(len(l0)),
        },
        "visoes": {},
    }

    for nome, cols in (("permissiva", FEATURES_PERMISSIVA), ("restritiva", FEATURES_RESTRITIVA)):
        load1 = os.getloadavg()[0]
        if load1 > args.max_load1:
            print(f"ABORTADO antes de {nome}: load1={load1:.2f}", file=sys.stderr)
            return 75
        print(f"[run] visao={nome}  features={cols}", file=sys.stderr)
        resultados["visoes"][nome] = avaliar_visao(
            nome, cols, atk_treino, atk_teste, ben_treino, ben_teste, l0, args.n_jobs
        )

    out_json = args.saida / "diagnostico_l0_resultado.json"
    out_json.write_text(json.dumps(resultados, indent=2, ensure_ascii=False), encoding="utf-8")

    # Resumo no stdout
    print("\n==================== RESUMO ====================")
    for nome in ("permissiva", "restritiva"):
        v = resultados["visoes"][nome]
        q = v["qualidade_classificador"]
        d = v["diagnostico_l0"]
        print(f"\n[{nome.upper()}] features={v['features']}")
        print(f"  classificador (teste runs04-05): acc={q['acuracia']:.3f} "
              f"acc_bal={q['acuracia_balanceada']:.3f} "
              f"recall_ataque={q['recall_ataque']:.3f} espec_benigno={q['recall_benigno_especificidade']:.3f} "
              f"auc={q['roc_auc']:.3f}")
        print(f"  DIAGNOSTICO L0: frames classificados ataque = {d['fracao_frames_l0_classificados_ataque']:.3f} "
              f"| capturas = {d['fracao_capturas_l0_classificadas_ataque']:.3f}")
    print(f"\nJSON: {out_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
