#!/usr/bin/env python3
"""Gera as figuras de resultados do D2 (PDF vetorial para o LaTeX):
  fig:a6-envelope  -> figuras/a6_envelope.pdf   (retenção de captura por ataque, grade latência x vazão)
  fig:qp5-familia  -> figuras/qp5_cobertura_familia.pdf (cobertura confirmatória por família, espec+gen)

Cores: sequencial monotônica em luminosidade (viridis) -> segura para daltônicos e P&B;
barras empilhadas em dois tons do mesmo matiz (distinguíveis por luminosidade).
"""
import csv
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[2]            # dissertacao/
FIG = ROOT / "figuras"
ENV = ROOT / "artefatos/a6_sensibilidade/execucoes/a6_sensibilidade/a6_envelope_por_celula.csv"
FAM = ROOT / "analises/ids/resultados_semanticos/b5_iotedu_confirmatorio/cobertura_agregada_familia.csv"

plt.rcParams.update({
    "font.family": "serif", "font.size": 9, "axes.titlesize": 9,
    "axes.labelsize": 9, "figure.dpi": 150, "savefig.bbox": "tight",
    "pdf.fonttype": 42,
})

LATS = [0, 30, 170]
RATES = [0, 10, 1]           # 0 = sem limite
RATE_LBL = {0: "sem\nlimite", 10: "10\nMbit/s", 1: "1\nMbit/s"}
ATK_LBL = {"syn_flood": "Inundação SYN", "icmp_flood": "Inundação ICMP",
           "coap_get_flood": "Inundação CoAP", "ssh_bruteforce": "Força bruta SSH",
           "port_scanner_tcp": "Varredura de portas TCP", "web_simple_scanner": "Varredura web"}
ORDER = ["syn_flood", "port_scanner_tcp", "icmp_flood", "ssh_bruteforce",
         "coap_get_flood", "web_simple_scanner"]      # robustos -> sensíveis


def fig_envelope():
    from matplotlib.colors import TwoSlopeNorm
    rows = list(csv.DictReader(open(ENV)))
    get = {(r["attack"], int(r["latencia_ms"]), int(r["vazao_mbit"])): r for r in rows}
    fig, axes = plt.subplots(2, 3, figsize=(6.5, 4.4))
    # escala divergente centrada na linha de base (100%): redução e aumento ficam distinguíveis
    cmap = plt.get_cmap("RdBu")
    all_detected = True
    mats = {}
    for atk in ORDER:
        M = np.full((3, 3), np.nan)
        for i, lat in enumerate(LATS):
            for j, rate in enumerate(RATES):
                r = get[(atk, lat, rate)]
                M[i, j] = float(r["retencao_pkts"]) * 100
                if int(r["qualquer_motor_detectou"]) != 1:
                    all_detected = False
        mats[atk] = M
    vmax = max(200.0, max(np.nanmax(M) for M in mats.values()))
    norm = TwoSlopeNorm(vmin=0, vcenter=100, vmax=vmax)
    for idx, (ax, atk) in enumerate(zip(axes.flat, ORDER)):
        row_pos, col_pos = divmod(idx, 3)
        M = mats[atk]
        im = ax.imshow(M, cmap=cmap, norm=norm, aspect="auto")
        for i in range(3):
            for j in range(3):
                v = M[i, j]
                escuro = abs(float(norm(v)) - 0.5) > 0.32
                ax.text(j, i, f"{v:.0f}", ha="center", va="center",
                        color="white" if escuro else "black", fontsize=8)
        ax.set_title(ATK_LBL[atk], fontsize=9)
        ax.set_xticks(range(3)); ax.set_yticks(range(3))
        ax.set_xticklabels([RATE_LBL[r] for r in RATES] if row_pos == 1 else [], fontsize=7.5)
        ax.set_yticklabels([f"{l} ms" for l in LATS] if col_pos == 0 else [], fontsize=7.5)
        ax.tick_params(length=0)
        for s in ax.spines.values(): s.set_visible(False)
    fig.subplots_adjust(wspace=0.12, hspace=0.32)
    cb = fig.colorbar(im, ax=axes, fraction=0.025, pad=0.02)
    cb.set_label("retenção (% da linha de base)", fontsize=8)
    cb.ax.tick_params(labelsize=7.5)
    assert all_detected  # detecção mantida em todas as células (afirmado na legenda do capítulo)
    out = FIG / "a6_envelope.pdf"
    fig.savefig(out); plt.close(fig)
    print("gerado:", out)


def fig_familia():
    rows = list(csv.DictReader(open(FAM)))
    fam = {}
    for r in rows:
        f = r["family_id"]
        d = fam.setdefault(f, {"tar": 0, "esp": 0, "gen": 0})
        d["tar"] += int(r["tarefas"]); d["esp"] += int(r["conf_especifica"]); d["gen"] += int(r["conf_generica"])
    lbl = {"iot_protocol_attacks": "Protocolos IoT",
           "remote_access_brute_force": "Força bruta",
           "denial_of_service_impact": "Negação de serviço",
           "web_application_attacks": "Aplicação web",
           "reconnaissance_discovery": "Reconhecimento",
           "exfiltration_tunneling": "Exfiltração/túnel",
           "network_interception_exploitation": "Interceptação de rede"}
    data = []
    for f, d in fam.items():
        esp = 100 * d["esp"] / d["tar"]; gen = 100 * d["gen"] / d["tar"]
        data.append((lbl.get(f, f), esp, gen, esp + gen))
    data.sort(key=lambda x: x[3])                         # asc p/ barh (maior no topo)
    names = [d[0] for d in data]; esp = [d[1] for d in data]; gen = [d[2] for d in data]
    y = np.arange(len(names))
    fig, ax = plt.subplots(figsize=(6.3, 3.4))
    c_esp, c_gen = "#1f4e79", "#9dc3e6"                   # mesmo matiz, 2 luminosidades (P&B-seguro)
    ax.barh(y, esp, color=c_esp, label="específica", height=0.62)
    ax.barh(y, gen, left=esp, color=c_gen, label="genérica", height=0.62)
    for i, (e, g) in enumerate(zip(esp, gen)):
        ax.text(e + g + 1.2, i, f"{e+g:.1f}".replace(".", ",") + "%", va="center", fontsize=8,
                color="#222222")
    ax.set_yticks(y); ax.set_yticklabels(names, fontsize=8.5)
    ax.set_xlabel("cobertura confirmatória (% das tarefas)", fontsize=8.5)
    ax.set_xlim(0, 100)
    ax.spines[["top", "right"]].set_visible(False)
    ax.tick_params(length=0)
    ax.legend(loc="lower right", fontsize=8, frameon=False)
    ax.set_axisbelow(True); ax.xaxis.grid(True, color="#e6e6e6", linewidth=0.6)
    out = FIG / "qp5_cobertura_familia.pdf"
    fig.savefig(out); plt.close(fig)
    print("gerado:", out)


if __name__ == "__main__":
    FIG.mkdir(exist_ok=True)
    fig_envelope()
    fig_familia()
