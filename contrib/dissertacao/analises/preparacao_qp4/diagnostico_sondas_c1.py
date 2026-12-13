#!/usr/bin/env python3
"""C1, etapa a — diagnóstico (somente leitura) do mecanismo das sondas em L0.

Plano de ação de 09/12/2026 (PLANO_DE_TRABALHO.md, Seção 1b). A E2 mostrou que parte dos modelos
congelados da frente C classifica como ataque o tráfego das sondas em L0. Duas perguntas, sem reajustar
nenhum modelo nem alterar artefato congelado:

  A. Regra em L0: a regra de rotulagem congelada de cada par, aplicada às capturas de L0 (em que o
     ataque não é acionado), produz janelas positivas e linhas que seriam rotuladas como ataque?
     Se sim, o tráfego das sondas basta para disparar a regra de rotulagem.
  B. Sondas no treino: que fração das linhas rotuladas como ataque na amostra de ajuste
     (run01–run03, L1–L3) pertence a conexões de sonda? As sondas são identificadas pelos instantes
     registrados em probe_<serviço>.csv, nas duas pernas (porta publicada no loopback e proxy do Docker).

Saídas em execucoes/diagnostico_sondas_c1/.
Uso:  python3 -u -B diagnostico_sondas_c1.py [--pairs a/b,c/d] [--parte A|B]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import caracterizar_regras_parametros_catalogo_v2 as characterize  # noqa: E402
import materializar_rotulagem_restritiva_catalogo_v2 as base  # noqa: E402
import ablacao_visoes_preditores_e1 as e1  # noqa: E402
import teste_cenario_l0_e2 as e2  # noqa: E402

EXE = HERE / "execucoes"
OUT = EXE / "diagnostico_sondas_c1"
AZ = ROOT.parent / "attackzoo-sbseg26"
CAMPAIGN = AZ / "experiments/all_5runs_4levels"
PLAN = HERE / "plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
RULES = HERE / "regras_parametros_restritivos_catalogo_v2.json"
LEVEL_INVENTORY = HERE / "inventario_fontes_extensao_niveis_catalogo_v2.json"
FIT_PAIRS = EXE / "confirmacao_validacao_a2_run04_catalogo_v2/development_fit/pairs"
E2_PAIRS = EXE / "teste_cenario_l0_e2/pairs"
RUNS = ("run01", "run02", "run03", "run04", "run05")
GATEWAY = "172.17.0.1"          # docker-proxy: perna contêiner das sondas
START_BEFORE, START_AFTER = 0.003, 0.060   # início da conexão da sonda em relação a t_epoch
FRESH_LOOKBACK = 0.25           # a porta do cliente não pode ter aparecido logo antes
TAIL = 0.7                      # sonda Telnet espera até 0,5 s antes de fechar
MIN_PKTS = 3                    # conexão de sonda tem handshake; inundação de 1 pacote por porta não entra
CHAIN_GAP = 0.005               # redirecionamento: nova conexão logo após o fim da anterior

COLS = {
    "ntlflowlyzer": dict(t="timestamp", sip="src_ip", dip="dst_ip", sp=["src_port"], dp=["dst_port"],
                         proto="protocol", weight="packets_count", dur="duration"),
    "scapy": dict(t="time_epoch", sip="ip_src", dip="ip_dst", sp=["src_port"], dp=["dst_port"],
                  proto="ip_proto", weight=None),
    "tshark": dict(t="frame.time_epoch", sip="ip.src", dip="ip.dst", sp=["tcp.srcport", "udp.srcport"],
                   dp=["tcp.dstport", "udp.dstport"], proto="ip.proto", weight=None),
}


def log(msg: str) -> None:
    print(f"[{dt.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def load(path: Path):
    return json.load(open(path))


characterize.guard = lambda _plan: {"ok": True}  # diagnóstico: sem guarda de recursos do materializador


# ------------------------------------------------------------------ leitura de origem
def read_rows(paths: list[Path], extractor: str) -> pd.DataFrame:
    c = COLS[extractor]
    frames = []
    for p in paths:
        header = open(p, encoding="utf-8", errors="replace").readline().strip().split(",")
        header = [h.strip().strip('"') for h in header]
        use = [x for x in [c["t"], c["sip"], c["dip"], c["proto"], *c["sp"], *c["dp"]]
               + ([c["weight"]] if c["weight"] else []) + ([c["dur"]] if c.get("dur") else []) if x in header]
        f = pd.read_csv(p, usecols=use, dtype=str, keep_default_na=False, low_memory=False)
        frames.append(f)
    raw = pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()
    out = pd.DataFrame(index=raw.index)
    out["t"] = base.epoch_series(raw.rename(columns={c["t"]: c["t"]}), extractor).to_numpy()
    out["sip"] = raw.get(c["sip"], pd.Series("", index=raw.index)).astype(str)
    out["dip"] = raw.get(c["dip"], pd.Series("", index=raw.index)).astype(str)
    sp = pd.Series(np.nan, index=raw.index)
    dp = pd.Series(np.nan, index=raw.index)
    for col in c["sp"]:
        if col in raw:
            sp = sp.fillna(pd.to_numeric(raw[col], errors="coerce"))
    for col in c["dp"]:
        if col in raw:
            dp = dp.fillna(pd.to_numeric(raw[col], errors="coerce"))
    out["sp"], out["dp"] = sp.to_numpy(), dp.to_numpy()
    out["w"] = (pd.to_numeric(raw[c["weight"]], errors="coerce").fillna(1).to_numpy()
                if c["weight"] and c["weight"] in raw else 1.0)
    out["d"] = (pd.to_numeric(raw[c["dur"]], errors="coerce").fillna(0).to_numpy()
                if c.get("dur") and c["dur"] in raw else 0.0)
    return out


def probe_ports(meta: dict) -> set[float]:
    return {float(e2.endpoint_port(v)) for v in meta.get("probe_endpoints", {}).values()}


def read_probes(meta: dict) -> pd.DataFrame:
    frames = []
    for rel in meta.get("probe_files", []):
        p = AZ / rel
        if p.is_file():
            frames.append(pd.read_csv(p))
    if not frames:
        return pd.DataFrame(columns=["t_epoch", "latency_ms", "ok"])
    return pd.concat(frames, ignore_index=True).sort_values("t_epoch").reset_index(drop=True)


def identify_probes(rows: pd.DataFrame, meta: dict) -> tuple[np.ndarray, dict]:
    """Marca as linhas que pertencem a conexões de sonda (pernas loopback e proxy do Docker).

    Para cada sonda (instante tp e latência registrada): a primeira conexão é a mais cedo que começa em
    [tp − 1 ms, tp + 60 ms] com ao menos MIN_PKTS pacotes e cuja porta de cliente não apareceu nos 250 ms
    anteriores; nas sondas por URL, a cadeia segue com a conexão nova que começa até 5 ms depois do fim da
    anterior (redirecionamento GET / → 302 → GET /login.php). Inundações de um pacote por porta não entram.
    """
    n = len(rows)
    is_probe = np.zeros(n, dtype=bool)
    stats = {"probes": 0, "matched_loopback": 0, "matched_proxy": 0, "ambiguous": 0, "unmatched": 0,
             "connections": 0}
    probes = read_probes(meta)
    svc = probe_ports(meta)
    has_url = any("url" in v for v in meta.get("probe_endpoints", {}).values())
    if n == 0 or probes.empty or not svc:
        stats["probes"] = int(len(probes))
        return is_probe, stats
    order = np.argsort(rows["t"].to_numpy(), kind="stable")
    t = rows["t"].to_numpy()[order]
    tend = t + rows["d"].to_numpy(dtype=float)[order]
    sp, dp = rows["sp"].to_numpy()[order], rows["dp"].to_numpy()[order]
    sip, dip = rows["sip"].to_numpy()[order], rows["dip"].to_numpy()[order]
    w = rows["w"].to_numpy(dtype=float)[order]
    to_svc = np.isin(dp, list(svc))
    from_svc = np.isin(sp, list(svc)) & ~to_svc
    loop_client = np.where(to_svc, sp, np.where(from_svc, dp, np.nan))
    from_gw = sip == GATEWAY
    to_gw = dip == GATEWAY
    proxy_client = np.where(from_gw, sp, np.where(to_gw, dp, np.nan))
    marked = np.zeros(n, dtype=bool)

    def chain(client: np.ndarray, start_mask: np.ndarray, lo: int, end_i: int, look: int, tp: float):
        seg = slice(lo, end_i)
        c = client[seg]
        ok = np.isfinite(c)
        if not ok.any():
            return [], 0
        df = pd.DataFrame({"c": c[ok], "t": t[seg][ok], "e": tend[seg][ok], "w": w[seg][ok],
                           "s": start_mask[seg][ok]})
        g = df.groupby("c").agg(last=("e", "max"), w=("w", "sum"))
        g["start"] = df[df["s"]].groupby("c")["t"].min().reindex(g.index)
        prev = client[look:lo]
        g = g[~g.index.isin(prev[np.isfinite(prev)])]
        g = g[(g["w"] >= MIN_PKTS) & g["start"].notna()]
        first = g[(g["start"] >= tp - 0.001) & (g["start"] <= tp + START_AFTER)].sort_values("start")
        if first.empty:
            return [], 0
        chosen = [first.index[0]]
        if has_url:
            end = float(first.iloc[0]["last"])
            nxt = g[(g["start"] > end - 0.001) & (g["start"] <= end + CHAIN_GAP)
                    & ~g.index.isin(chosen)].sort_values("start")
            if not nxt.empty:
                chosen.append(nxt.index[0])
        amb = int(len(set(first.index) - set(chosen)) > 0)
        return chosen, amb

    for tp, lat in zip(probes["t_epoch"].to_numpy(float), probes["latency_ms"].fillna(0).to_numpy(float)):
        stats["probes"] += 1
        lo = int(np.searchsorted(t, tp - 0.001, "left"))
        look = int(np.searchsorted(t, tp - FRESH_LOOKBACK, "left"))
        end_i = int(np.searchsorted(t, tp + max(lat, 0.0) / 1000.0 + TAIL, "right"))
        got = False
        for client, start_mask, key in ((loop_client, to_svc, "matched_loopback"),
                                        (proxy_client, from_gw, "matched_proxy")):
            chosen, amb = chain(client, start_mask, lo, end_i, look, tp)
            if chosen:
                sel = np.zeros(n, dtype=bool)
                sel[lo:end_i] = np.isin(client[lo:end_i], chosen)
                marked |= sel
                stats[key] += 1
                stats["ambiguous"] += amb
                stats["connections"] += len(chosen)
                got = True
        if not got:
            stats["unmatched"] += 1
    is_probe[order] = marked
    return is_probe, stats


# ------------------------------------------------------------------ parte A: regra em L0
def rule_context(task, plan: dict) -> dict:
    """Como base.positive_context, mas sem exigir janela positiva (L0 pode não ter nenhuma)."""
    spec = {"id": f"l0:{task.identity}", "condition": "attack", "run_id": task.run_id, "profile": None,
            "files": [s.path for s in task.sources], "start": task.active_start, "end": task.active_end,
            "target_ip": task.target_ip, "target_port": task.target_port,
            "timing_path": str(task.timing_path), "timing_sha256": ""}
    scanned = characterize.scan_case(task.pair, spec, plan)
    seconds = int(task.rule["window"]["value"])
    thresholds = {k: int(v) for k, v in task.rule["thresholds"].items()}
    windows = scanned["metrics"][str(seconds)]
    for values in windows:
        if "ip_protocol_diversity" in thresholds and "ip_protocol_diversity" not in values \
                and "represented_protocol_diversity" in values:
            values["ip_protocol_diversity"] = values["represented_protocol_diversity"]
    positive = [i for i, v in enumerate(windows) if any(int(v[k]) >= th for k, th in thresholds.items())]
    ctx = {"window_seconds": seconds, "thresholds": thresholds, "positive_window_indexes": positive,
           "windows": len(windows), "window_maxima": {k: max((int(v.get(k, 0)) for v in windows), default=0)
                                                      for k in thresholds}}
    if task.rule_group == "destination_host_diversity":
        ctx["positive_sources_by_window"] = {}
        try:
            full = base.positive_context(task, plan)
            ctx["positive_sources_by_window"] = full["positive_sources_by_window"]
        except ValueError:
            pass
    return ctx


def part_a_pair(pair: dict, rule: dict, plan: dict) -> list[dict]:
    attack, extractor = pair["attack_id"], pair["extractor"]
    out = []
    for run in RUNS:
        meta_path = CAMPAIGN / attack / attack / "L0" / run / "meta.json"
        meta = load(meta_path)
        target_ip, target_port = characterize.hook_target(meta["attack_start_hook"])
        cap = dt.datetime.fromisoformat(meta["started_at_utc"]).timestamp()
        start = cap + float(meta["warmup_s"])
        paths, info = e2.l0_sources(attack, extractor, run)
        rec = {"pair": pair["identity"], "attack": attack, "extractor": extractor, "rule_group": pair["rule_group"],
               "run": run, "status": info.get("status"), "rows": 0, "rows_active": 0, "rows_labeled": 0,
               "rows_labeled_probe": 0, "windows": None, "positive_windows": None,
               "window_seconds": rule.get("window", {}).get("value"), "thresholds": rule.get("thresholds")}
        if not paths:
            out.append(rec)
            continue
        task = base.Task(
            identity=f"l0/{extractor}/{attack}/{run}", condition="attack_present", extractor=extractor,
            attack_id=attack, family_id=pair["family_id"], service_id=pair["matched_benign_service"],
            benign_profile=None, run_id=run, eligibility_decision=pair["eligibility_decision"],
            rule_group=pair["rule_group"], rule_identity=rule["identity"], rule_sha256="",
            sources=tuple(base.Source(p, p.stat().st_size, "") for p in paths), timing_path=meta_path,
            timing_sha256="", capture_start=cap, active_start=start, active_end=start + float(meta["attack_s"]),
            target_ip=target_ip, target_port=target_port, pair=pair, rule=rule)
        ctx = None
        if pair["rule_group"] != "direct_tcp_flag_signature":
            ctx = rule_context(task, plan)
            rec["windows"], rec["positive_windows"] = ctx["windows"], len(ctx["positive_window_indexes"])
            rec["window_maxima"] = ctx["window_maxima"]
        rows = read_rows(paths, extractor)
        probe, pst = identify_probes(rows, meta)
        rec["probe_stats"] = pst
        off = 0
        for p in paths:
            raw = e2.read_raw(p)
            rec["rows"] += len(raw)
            pslice = probe[off:off + len(raw)]
            off += len(raw)
            if raw.empty:
                continue
            stamps = base.epoch_series(raw, extractor)
            active = base.active_phase(stamps, task).to_numpy()
            rec["rows_active"] += int(active.sum())
            if ctx is not None and not ctx["positive_window_indexes"]:
                continue
            attacker, response = base.contributor_masks(raw, stamps, task, ctx)
            lab = (attacker | response).to_numpy()
            rec["rows_labeled"] += int(lab.sum())
            rec["rows_labeled_probe"] += int((lab & pslice).sum())
        out.append(rec)
    return out


# ------------------------------------------------------------------ parte B: sondas no treino
def part_b_pair(attack: str, extractor: str) -> dict:
    tr = load(FIT_PAIRS / attack / extractor / "transformer.json")
    weights = tr["case_weighting"]["normalized_mean_one_row_weight"]
    res = {"pair": f"{attack}/{extractor}", "artifacts": [], "attack_rows": 0, "attack_probe_rows": 0,
           "attack_weight": 0.0, "attack_probe_weight": 0.0, "benign_rows": 0}
    for ident in tr["sample_order"]:
        spath = e1.rpath(tr["sample_path_by_artifact"][ident])
        tab = pq.ParquetFile(spath).read(columns=["source_part", "source_row_number", "row_label"])
        if not ident.startswith("attack/"):
            res["benign_rows"] += tab.num_rows
            continue
        rep = e1.find_report(ident, e1.DEV_REPORTS)
        paths = [e1.rpath(s["path"]) for s in rep["sources"]]
        meta = load(e1.rpath(rep["timing_path"]))
        rows = read_rows(paths, extractor)
        probe, pst = identify_probes(rows, meta)
        rown = tab.column("source_row_number").to_numpy()
        labels = np.asarray(tab.column("row_label").to_pylist())
        if rown.max() > len(rows):
            raise ValueError(f"linha fora da origem: {ident}")
        sel_probe = probe[rown - 1]
        is_att = labels == "attack"
        n_att, n_pr = int(is_att.sum()), int((sel_probe & is_att).sum())
        wgt = float(weights[ident])
        res["attack_rows"] += n_att
        res["attack_probe_rows"] += n_pr
        res["attack_weight"] += n_att * wgt
        res["attack_probe_weight"] += n_pr * wgt
        res["artifacts"].append({"identity": ident, "sample_rows": int(tab.num_rows), "attack_rows": n_att,
                                 "attack_probe_rows": n_pr, "source_rows": int(len(rows)),
                                 "source_probe_rows": int(probe.sum()), "probe_stats": pst})
    res["probe_share"] = res["attack_probe_rows"] / res["attack_rows"] if res["attack_rows"] else None
    res["probe_share_weighted"] = (res["attack_probe_weight"] / res["attack_weight"]
                                   if res["attack_weight"] else None)
    return res


# ------------------------------------------------------------------ resumo
RESULT_MD = HERE / "RESULTADO_DIAGNOSTICO_SONDAS_C1.md"


def fmt(x, nd=3):
    return "—" if x is None else f"{x:.{nd}f}".replace(".", ",")


def resumo() -> dict:
    rows = []
    for fa in sorted((OUT / "A").glob("*.json")):
        pid = fa.stem.replace("__", "/")
        attack, extractor = pid.split("/", 1)
        A = load(fa)
        fb = OUT / "B" / fa.name
        B = load(fb) if fb.is_file() else None
        e2p = load(E2_PAIRS / attack / f"{extractor}.json")
        win = sum(r["windows"] or 0 for r in A)
        pos = sum(r["positive_windows"] or 0 for r in A)
        act = sum(r["rows_active"] for r in A)
        lab = sum(r["rows_labeled"] for r in A)
        labp = sum(r["rows_labeled_probe"] for r in A)
        runs_fire = sum(1 for r in A if r["rows_labeled"] > 0)
        pst = [x["probe_stats"] for x in (B or {}).get("artifacts", [])]
        probes = sum(x["probes"] for x in pst)
        matched = sum(max(x["matched_loopback"], x["matched_proxy"]) for x in pst)
        amb = sum(x["ambiguous"] for x in pst)
        rows.append({
            "pair": pid, "attack": attack, "extractor": extractor, "rule_group": A[0]["rule_group"],
            "window_s": A[0]["window_seconds"], "thresholds": A[0]["thresholds"],
            "e2_category": e2p["category_principal"], "e2_r0": e2p["r0_A_run05"],
            "l0_runs_rule_fires": runs_fire, "l0_positive_windows": pos, "l0_windows": win,
            "l0_rows_active": act, "l0_rows_labeled": lab, "l0_labeled_share": lab / act if act else None,
            "l0_labeled_probe_share": labp / lab if lab else None,
            "train_attack_rows": (B or {}).get("attack_rows"), "train_probe_rows": (B or {}).get("attack_probe_rows"),
            "train_probe_share": (B or {}).get("probe_share"),
            "train_probe_share_weighted": (B or {}).get("probe_share_weighted"),
            "probe_match_rate": matched / probes if probes else None, "probe_ambiguous": amb,
        })
    json.dump(rows, open(OUT / "resumo.json", "w"), indent=1, default=str)
    cats = ["codifica o cenário", "intermediário", "sem indício"]
    md = ["# TF-C1, etapa a — diagnóstico do mecanismo das sondas em L0 (resultado)", "",
          "> Gerado por `diagnostico_sondas_c1.py --resumo`; somente leitura, nenhum modelo reajustado.", "",
          "## Por categoria da E2", "",
          "| Categoria da E2 | Pares | Regra dispara em L0 (≥ 1 de 5 repetições) | Fração média de sondas entre as linhas de ataque do treino |",
          "|---|---|---|---|"]
    for c in cats:
        sub = [r for r in rows if r["e2_category"] == c]
        if not sub:
            continue
        fire = sum(1 for r in sub if r["l0_runs_rule_fires"] > 0)
        shares = [r["train_probe_share_weighted"] for r in sub if r["train_probe_share_weighted"] is not None]
        md.append(f"| {c} | {len(sub)} | {fire} | {fmt(sum(shares) / len(shares) if shares else None)} |")
    md += ["", "## Por par", "",
           "| Par | Grupo da regra | Categoria E2 | r0 | Regra em L0 (rep.) | Janelas + em L0 | Linhas de L0 rotuláveis | das quais sonda | Sondas no treino (ponderado) | Sondas casadas |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    order = {c: i for i, c in enumerate(cats)}
    for r in sorted(rows, key=lambda r: (order.get(r["e2_category"], 9), r["pair"])):
        md.append(f"| {r['pair']} | {r['rule_group']} | {r['e2_category']} | {fmt(r['e2_r0'])} | "
                  f"{r['l0_runs_rule_fires']}/5 | {r['l0_positive_windows']}/{r['l0_windows']} | "
                  f"{fmt(r['l0_labeled_share'])} | {fmt(r['l0_labeled_probe_share'])} | "
                  f"{fmt(r['train_probe_share_weighted'])} | {fmt(r['probe_match_rate'])} |")
    tail = ""
    if RESULT_MD.is_file():
        prev = RESULT_MD.read_text()
        if "\n## Interpretação" in prev:  # seção redigida à mão: preservada
            tail = prev[prev.index("\n## Interpretação"):]
    RESULT_MD.write_text("\n".join(md) + "\n" + tail)
    return {"rows": len(rows)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pairs", default="")
    ap.add_argument("--parte", default="AB")
    ap.add_argument("--resumo", action="store_true")
    a = ap.parse_args()
    if a.resumo:
        print(resumo())
        return 0
    plan = load(PLAN)
    allowed = list(plan["validation_materialization_contract"]["allowed_pairs"])
    if a.pairs:
        allowed = [p for p in allowed if p in set(a.pairs.split(","))]
    level_pairs = {it["identity"]: it for it in load(LEVEL_INVENTORY)["attack_pairs"]}
    rule_index = {it["identity"]: it for it in load(RULES)["rules"]}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "A").mkdir(exist_ok=True)
    (OUT / "B").mkdir(exist_ok=True)
    t0 = time.time()
    for k, pid in enumerate(allowed, 1):
        attack, extractor = pid.split("/", 1)
        safe = pid.replace("/", "__")
        if "A" in a.parte and not (OUT / "A" / f"{safe}.json").is_file():
            recs = part_a_pair(level_pairs[pid], rule_index[pid], plan)
            json.dump(recs, open(OUT / "A" / f"{safe}.json", "w"), indent=1, default=str)
        if "B" in a.parte and not (OUT / "B" / f"{safe}.json").is_file():
            res = part_b_pair(attack, extractor)
            json.dump(res, open(OUT / "B" / f"{safe}.json", "w"), indent=1, default=str)
        log(f"{k}/{len(allowed)} {pid} ({time.time() - t0:.0f} s)")
    log("FIM")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
