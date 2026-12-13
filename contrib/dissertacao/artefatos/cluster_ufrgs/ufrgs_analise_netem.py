#!/usr/bin/env python3
"""F3 do ponto 2 (PROPOSTA_CLUSTER_UFRGS.md): latência emulada (netem) no cluster do cluster da UFRGS, mesmo nó (node03), a7-go-go.

Por execução e ataque, com a MESMA função `a7_estrat_analise.analisar`: pacotes na janela e disparos dos 3 motores.
Retenção = mediana(30 ms) / mediana(0 ms) no próprio UFRGS. RTT observado na captura do alvo: SYN recebido → primeiro
ACK do atacante, por conexão (com o atraso na saída dos dois pods, esse intervalo soma as duas metades).
Comparação: A6 (Docker + netem a 30 ms) e MENTORED RS→GO (30,8 ms reais), de a7_mentored/a7_resumo.csv.

Uso:  /usr/bin/python3 ufrgs_analise_netem.py [--incremental]
"""
import argparse
import csv
import statistics as st
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
A7 = HERE.parent / "a7_mentored"
sys.path.insert(0, str(A7))
import a7_estrat_analise as est  # noqa: E402
sys.path.pop(0)
base = est.base

NETEM = HERE / "execucoes" / "braco_ufrgs_netem" / "a7-piloto-go-go"
OUT = HERE / "ufrgs_netem_resultados.csv"
RESUMO = HERE / "ufrgs_netem_resumo.csv"
ENGINES = ("snort", "suricata", "zeek")
A7_NOME = {"iot_coap_get_flood": "coap_get_flood", "recon_web_simple_scanner": "web_simple_scanner",
           "dos_icmp_flood": "icmp_flood", "recon_port_scanner_tcp": "port_scanner_tcp", "bf_ssh": "ssh_bruteforce",
           "dos_syn_flood": "syn_flood"}


def rtt_handshake_ms(win):
    """Mediana, por conexão TCP, de SYN recebido → primeiro ACK puro do cliente (sem SYN)."""
    syn, ack = {}, {}
    for f in base.campos(win, "tcp", ["tcp.stream", "frame.time_epoch", "tcp.flags.syn", "tcp.flags.ack", "tcp.len"]):
        if len(f) < 5:
            continue
        s, t, fs, fa, ln = f[0], float(f[1]), f[2] in ("1", "True"), f[3] in ("1", "True"), f[4]
        if fs and not fa and s not in syn:
            syn[s] = t
        elif s in syn and fa and not fs and s not in ack:
            ack[s] = t
    v = [1000 * (ack[s] - syn[s]) for s in ack]
    return round(st.median(v), 2) if v else ""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--incremental", action="store_true")
    a = ap.parse_args()
    linhas = list(csv.DictReader(open(OUT))) if (a.incremental and OUT.exists()) else []
    feitas = {r["exec"] for r in linhas}
    for d in sorted(NETEM.glob("rtt*/r*")):
        if not (d / "MENTORED_READY.txt").exists():
            continue
        braco, exec_id = f"ufrgs-netem-{d.parent.name}", f"netem/{d.parent.name}/{d.name}"
        if exec_id in feitas:
            continue
        print(f"[netem] {exec_id}", flush=True)
        for r in est.analisar(braco, "a7-piloto-go-go", exec_id, d):
            if not r.get("erro"):
                win = base.TMP / f"estrat__{braco}__{exec_id.replace('/', '_')}__{r['ataque']}.pcap"
                r["rtt_handshake_ms"] = rtt_handshake_ms(win)
            r["rtt_alvo_ms"] = d.parent.name[3:]
            linhas.append(r)
    cols = []
    for r in linhas:
        cols += [k for k in r if k not in cols]
    with open(OUT, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(linhas)

    ref = {(r["ataque"], r["posicionamento"]): r for r in csv.DictReader(open(A7 / "a7_resumo.csv"))}
    recs = []
    for cat, nome in A7_NOME.items():
        v0 = [float(r["pacotes_janela"]) for r in linhas if r["ataque"] == cat and r["rtt_alvo_ms"] == "0" and r.get("pacotes_janela")]
        v30 = [float(r["pacotes_janela"]) for r in linhas if r["ataque"] == cat and r["rtt_alvo_ms"] == "30" and r.get("pacotes_janela")]
        rt = [float(r["rtt_handshake_ms"]) for r in linhas if r["ataque"] == cat and r["rtt_alvo_ms"] == "30" and r.get("rtt_handshake_ms")]
        rec = {"ataque": cat, "n0": len(v0), "n30": len(v30)}
        if v0:
            rec["pacotes_0ms"] = f"{st.median(v0):.0f} [{min(v0):.0f}–{max(v0):.0f}]"
        if v30:
            rec["pacotes_30ms"] = f"{st.median(v30):.0f} [{min(v30):.0f}–{max(v30):.0f}]"
        if v0 and v30 and st.median(v0) > 0:
            rec["retencao_ufrgs_pct"] = round(100 * st.median(v30) / st.median(v0))
        if rt:
            rec["rtt_handshake_30ms"] = round(st.median(rt), 1)
        r_rs = ref.get((nome, "rs-go"), {})
        rec["retencao_a6_30ms_pct"] = r_rs.get("a6_30ms_pct", "")
        rec["retencao_mentored_rs_go_pct"] = r_rs.get("retencao_pct", "")
        for e in ENGINES:
            d0 = sum(bool(r.get(f"{e}_tipos")) for r in linhas if r["ataque"] == cat and r["rtt_alvo_ms"] == "30")
            rec[f"{e}_disparo_30ms"] = f"{d0}/{len(v30)}"
        recs.append(rec)
    cols = []
    for r in recs:
        cols += [k for k in r if k not in cols]
    with open(RESUMO, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(recs)
    for r in recs:
        print(r)


if __name__ == "__main__":
    main()
