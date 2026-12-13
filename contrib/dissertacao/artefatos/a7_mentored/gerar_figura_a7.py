#!/usr/bin/env python3
"""Figura do A7 para o Cap. 7 (QP4): retenção de captura × RTT, netem (A6) vs. WAN real (A7).

  fig:a7-retencao-rtt -> figuras/a7_retencao_rtt.pdf (+ .png de conferência em execucoes/)

Painéis: (a) CoAP flood e (b) varredura web, os request-response sensíveis ao RTT, com o
modelo; (c) ataques insensíveis (ICMP, port scan, SSH). Eixo x = RTT MEDIDO (A6: calibração do
netem; A7: handshake TCP de cada execução), em escala symlog.

Codificação (legível em P&B): fonte pelo preenchimento do marcador (cheio = A7/WAN real,
vazado = A6/netem); ataque pelo formato e pela cor no painel (c). Paleta categórica (slots 1–3)
validada com o validate_palette.py da skill dataviz (light, todos os pares: CVD ΔE 9,2,
visão normal 24,0); o contraste baixo do verde-água é compensado por formato e legenda.
Estilo igual ao de artefatos/a6_sensibilidade/gerar_figuras_d2.py (serif 9 pt, PDF vetorial).
"""
import csv
import statistics as st
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]                                   # dissertacao/
FIG = ROOT / "figuras"
A6 = ROOT / "artefatos" / "a6_sensibilidade"

plt.rcParams.update({
    "font.family": "serif", "font.size": 9, "axes.titlesize": 9,
    "axes.labelsize": 9, "figure.dpi": 150, "savefig.bbox": "tight",
    "pdf.fonttype": 42,
})

TINTA, TINTA2, GRADE, MODELO = "#222222", "#555555", "#e6e6e6", "#8a8a8a"
COR = {"icmp_flood": "#2a78d6", "port_scanner_tcp": "#eb6834", "ssh_bruteforce": "#1baf7a"}
FORMA = {"coap_get_flood": "o", "web_simple_scanner": "o",
         "icmp_flood": "o", "port_scanner_tcp": "s", "ssh_bruteforce": "^"}
ROTULO = {"icmp_flood": "Inundação ICMP", "port_scanner_tcp": "Varredura de portas TCP", "ssh_bruteforce": "Força bruta SSH"}
D_S, N_REQ, S_MS = 15.0, 2000, 0.78                      # modelo mecânico do CoAP (A7_RESULTADO §3)
C_WEB_MS = 1.915                                         # modelo request-response ajustado no A6 (proposta)


def f(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def dados_a6():
    rtt = {}
    for r in csv.DictReader(open(A6 / "calibracao_netem.csv")):
        if r["vazao_alvo_mbit"] == "sem_limite":
            rtt[int(r["latencia_alvo_ms"])] = float(r["rtt_medido_ms"])
    pts = {}
    for r in csv.DictReader(open(A6 / "a6_envelope_por_celula.csv")):
        if int(r["vazao_mbit"]) == 0:
            lat = int(r["latencia_ms"])
            pts.setdefault(r["attack"], []).append((rtt.get(lat, float(lat)), 100 * float(r["retencao_pkts"])))
    return pts


def dados_a7():
    R = list(csv.DictReader(open(HERE / "a7_resultados.csv")))
    por_exec = {}
    for r in R:
        por_exec.setdefault(r["exec"], {})[r["ataque"]] = r
    pts = {}
    for e, rs in por_exec.items():
        pos = rs["coap_get_flood"]["posicionamento"]
        rtt_tcp = f(rs["port_scanner_tcp"]["rtt_ms_mediana"]) or f(rs["ssh_bruteforce"]["rtt_ms_mediana"])
        for nome, r in rs.items():
            ret = f(r.get("retencao_vs_gogo_rodada"))
            if ret is None:
                continue
            # x: RTT da própria janela (handshake) quando há; CoAP/ICMP usam o handshake TCP da execução
            x = f(r.get("rtt_ms_mediana")) or rtt_tcp
            pts.setdefault(nome, []).append((pos, e, x, 100 * ret))
    return pts


def eixo_rtt(ax):
    # log puro: todos os RTTs medidos são > 0 (netem "0 ms" = 0,125 ms; GO-GO = 0,03 ms).
    # (symlog criava um joelho artificial na curva em x = 1.)
    ax.set_xscale("log")
    ax.set_xlim(0.018, 300)
    ticks = [0.1, 1, 10, 100]
    ax.set_xticks(ticks)
    ax.set_xticklabels(["0,1", "1", "10", "100"])
    ax.minorticks_off()
    ax.tick_params(length=2.5, color=TINTA2, labelsize=7.5)
    ax.set_axisbelow(True)
    ax.yaxis.grid(True, color=GRADE, linewidth=0.6)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#9a9a9a")
        ax.spines[s].set_linewidth(0.6)


def painel_rr(ax, nome, titulo, modelo, a6, a7, rotulos):
    xs = np.logspace(np.log10(0.018), np.log10(300), 400)
    ax.plot(xs, [100 * modelo(x) for x in xs], color=MODELO, linewidth=1.2, zorder=1)
    x6, y6 = zip(*a6[nome])
    ax.scatter(x6, y6, s=34, facecolors="white", edgecolors=TINTA, linewidths=1.1, zorder=3)
    p7 = a7[nome]
    ax.scatter([p[2] for p in p7], [p[3] for p in p7], s=22, color=TINTA,
               edgecolors="white", linewidths=0.6, zorder=4)
    for (pos, xy, txt) in rotulos:
        ax.annotate(txt, xy=xy, xytext=pos, textcoords="offset points", fontsize=7.5, color=TINTA2,
                    ha="left", va="center")
    ax.set_title(titulo)
    ax.set_ylim(-3, 108)
    eixo_rtt(ax)


def main():
    a6, a7 = dados_a6(), dados_a7()
    med = lambda nome, pos: st.median(p[3] for p in a7[nome] if p[0] == pos)          # noqa: E731
    rtt_pos = lambda nome, pos: st.median(p[2] for p in a7[nome] if p[0] == pos)      # noqa: E731
    fig, axes = plt.subplots(1, 3, figsize=(6.5, 2.75), gridspec_kw={"wspace": 0.34, "width_ratios": [1, 1, 1.15]})

    coap = lambda rtt: min(1.0, D_S / (N_REQ * (rtt + S_MS) / 1000))               # noqa: E731
    web = lambda rtt: min(1.0, (0.034 + C_WEB_MS) / (rtt + C_WEB_MS))               # noqa: E731
    painel_rr(axes[0], "coap_get_flood", "(a) Inundação CoAP", coap, a6, a7, [
        ((7, 4), (rtt_pos("coap_get_flood", "mg-go"), med("coap_get_flood", "mg-go")),
         f"{med('coap_get_flood', 'mg-go'):.0f}%"),
        ((7, 4), (rtt_pos("coap_get_flood", "rs-go"), med("coap_get_flood", "rs-go")),
         f"{med('coap_get_flood', 'rs-go'):.0f}%")])
    painel_rr(axes[1], "web_simple_scanner", "(b) Varredura web", web, a6, a7, [
        ((-4, 12), (rtt_pos("web_simple_scanner", "mg-go"), med("web_simple_scanner", "mg-go")),
         f"{med('web_simple_scanner', 'mg-go'):.0f}%"),
        ((4, 10), (rtt_pos("web_simple_scanner", "rs-go"), med("web_simple_scanner", "rs-go")),
         f"{med('web_simple_scanner', 'rs-go'):.0f}%")])
    axes[0].set_ylabel("retenção de pacotes (%)")

    ax = axes[2]
    desloc = {"icmp_flood": 0.78, "port_scanner_tcp": 1.0, "ssh_bruteforce": 1.28}   # fator em x (log): evita sobreposição
    for nome in ("icmp_flood", "port_scanner_tcp", "ssh_bruteforce"):
        x6, y6 = zip(*a6[nome])
        ax.scatter(np.array(x6) * desloc[nome], y6, s=30, marker=FORMA[nome], facecolors="white",
                   edgecolors=COR[nome], linewidths=1.1, zorder=3)
        for pos in sorted({p[0] for p in a7[nome]}):        # todos os posicionamentos com dados
            ys = [p[3] for p in a7[nome] if p[0] == pos]
            x = rtt_pos(nome, pos) if nome != "icmp_flood" else rtt_pos("port_scanner_tcp", pos)
            x = x * desloc[nome]
            m = st.median(ys)
            ax.errorbar([x], [m], yerr=[[m - min(ys)], [max(ys) - m]], fmt=FORMA[nome], ms=5,
                        color=COR[nome], mec="white", mew=0.6, elinewidth=1.0, capsize=0, zorder=4)
    ax.annotate("SSH na emulação\n(2 repetições)", xy=(a6["ssh_bruteforce"][1][0] * desloc["ssh_bruteforce"], a6["ssh_bruteforce"][1][1]),
                xytext=(-7, 0), textcoords="offset points", fontsize=7, color=TINTA2, va="center",
                ha="right")
    ax.set_title("(c) Insensíveis ao RTT")
    ax.set_ylim(0, 200)
    eixo_rtt(ax)

    for a in axes:
        a.set_xlabel("RTT medido (ms)")

    # legendas: fonte (preenchimento) + modelo; ataques do painel (c) por cor e formato
    from matplotlib.lines import Line2D
    h_fonte = [Line2D([], [], marker="o", ls="", color=TINTA, mec="white", ms=5.5, label="rede real (MENTORED)"),
               Line2D([], [], marker="o", ls="", mfc="white", mec=TINTA, mew=1.1, ms=5.5, label="emulação (netem)"),
               Line2D([], [], color=MODELO, lw=1.2, label="modelo")]
    h_atk = [Line2D([], [], marker=FORMA[n], ls="", color=COR[n], mec="white", ms=5.5, label=ROTULO[n])
             for n in ("icmp_flood", "port_scanner_tcp", "ssh_bruteforce")]
    fig.legend(handles=h_fonte + h_atk, loc="upper center", ncol=3, frameon=False, fontsize=7.5,
               bbox_to_anchor=(0.5, 1.20), handletextpad=0.3, columnspacing=1.2)

    out = FIG / "a7_retencao_rtt.pdf"
    fig.savefig(out)
    prev = HERE / "execucoes" / "a7_retencao_rtt_preview.png"
    prev.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(prev, dpi=220)
    plt.close(fig)
    print("gerado:", out, "| prévia:", prev)


if __name__ == "__main__":
    main()
