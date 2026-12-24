#!/usr/bin/env python3
"""Teste causal da resolução de nomes (PREREG_C2ST_NAMES.md): tabelas e conferência das previsões 1–10.

Escrito em 23/12/2026, antes de existirem resultados da sessão 3. Lê:
  results_c2st_phase2_names.csv, group_importance_phase2_names.csv  (c2st_phase2.py --estudo nomes)
  ../../experiments/name_resolution/windows/host_check.csv        (check_host.py)
  ../../experiments/name_resolution/windows/*.pcap e window_manifest.csv (tamanho das janelas)
Escreve SUMMARY_C2ST_NAMES.md.
"""
import csv
from pathlib import Path

HERE = Path(__file__).resolve().parent
JAN = HERE.parent.parent / "experiments/name_resolution/windows"
RES = HERE / "results_c2st_phase2_names.csv"
IMP = HERE / "group_importance_phase2_names.csv"
WEB, PORT = "recon_web_simple_scanner", "recon_port_scanner_tcp"
NOMES = {WEB: "varredura web", PORT: "varredura de portas TCP", "AGREGADO": "agregado"}
K8S_MEDIA = 19791773.6  # média das 5 janelas da varredura web do MENTORED (PREREG_C2ST_NAMES.md, Seção 1)


def milhar(x):
    return f"{x:,.0f}".replace(",", ".")


def f(x):
    return "" if x in ("", None) else f"{float(x):.3f}".replace(".", ",")


def main():
    rows = list(csv.DictReader(open(RES)))
    r = {(x["par"], x["ataque"], x["conjunto"]): x for x in rows}
    imp = {}
    if IMP.exists():
        for x in csv.DictReader(open(IMP)):
            imp.setdefault((x["par"], x["ataque"], x["conjunto"]), []).append((x["grupo"], float(x["queda_auc"])))

    def dec(par, atk, conj="sem_temporal"):
        x = r.get((par, atk, conj))
        return x["decisao"] if x else "AUSENTE"

    def auc(par, atk, conj="sem_temporal"):
        x = r.get((par, atk, conj))
        return float(x["auc"]) if x else float("nan")

    out = ["# Teste causal da resolução de nomes: resumo", "",
           "Gerado por `summarize_names.py` (escrito antes dos resultados). Regra e previsões em "
           "`PREREG_C2ST_NAMES.md`.", ""]

    # 1. Tabela principal: sem temporais, por par e ataque, com os grupos isolados
    out += ["## 1. Sem temporais (AUC [IC 95%], p, decisão) e grupos isolados", "",
            "| Par | Ataque | AUC [IC] | p | Decisão | dobras | tamanho | contagem | flags | pilha | temporal "
            "| todos (decisão) | maior queda (grupo) |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for par in ("C3", "N1", "E2r", "N2"):
        for atk in (PORT, WEB, "AGREGADO"):
            x = r.get((par, atk, "sem_temporal"))
            if not x:
                out.append(f"| {par} | {NOMES[atk]} | — | | | | | | | | | | |")
                continue
            g = {k: f(r[(par, atk, f'so_{k}')]['auc']) if (par, atk, f'so_{k}') in r else ""
                 for k in ("tamanho", "contagem", "flags", "pilha", "temporal")}
            t = r.get((par, atk, "todos"))
            top = max(imp.get((par, atk, "sem_temporal"), [("", 0)]), key=lambda z: z[1])
            out.append(f"| {par} | {NOMES[atk]} | {f(x['auc'])} [{f(x['ic_inf'])}; {f(x['ic_sup'])}] | "
                       f"{f(x['p_perm'])} | {x['decisao']} | {x['aucs_dobras']} | {g['tamanho']} | {g['contagem']} | "
                       f"{g['flags']} | {g['pilha']} | {g['temporal']} | "
                       f"{f(t['auc']) + ' (' + t['decisao'] + ')' if t else ''} | {top[0]} {f(top[1])} |")
    out.append("")

    # 2. Verificação da manipulação e previsões 2 e 3 (fora do classificador)
    vh = list(csv.DictReader(open(JAN / "host_check.csv"))) if (JAN / "host_check.csv").exists() else []
    por = {}
    for x in vh:
        rod = x["janela"].split("__")[2].rsplit("_", 1)[-1]
        por.setdefault(rod, {})[x["braco"]] = x
    out += ["## 2. Manipulação: Host e requisições por janela (previsão 2)", "",
            "| Rodada | Host (s3) | req. (s3) | Host (nolookup) | req. (nolookup) | diferença |", "|---|---|---|---|---|---|"]
    p2 = True
    for rod in sorted(por):
        a, b = por[rod].get("docker-end-s3"), por[rod].get("docker-end-nolookup")
        if not (a and b):
            p2 = False
            continue
        d = abs(int(a["requisicoes"]) - int(b["requisicoes"])) / int(a["requisicoes"])
        p2 &= d <= 0.01
        out.append(f"| {rod} | {a['host_modal']} ({a['comprimento_host']}) | {a['requisicoes']} | "
                   f"{b['host_modal']} ({b['comprimento_host']}) | {b['requisicoes']} | {100 * d:.2f}% |")
    out.append("")
    tam = {}
    for p in JAN.glob(f"estrat__*__{WEB}.pcap"):
        tam.setdefault(p.name.split("__")[1], []).append(p.stat().st_size)
    med = {b: sum(v) / len(v) for b, v in tam.items() if v}
    out += ["## 3. Tamanho das janelas da varredura web (previsão 3)", "",
            f"- MENTORED (fase 2, 5 janelas): {milhar(K8S_MEDIA)} bytes"]
    for b, m in sorted(med.items()):
        out.append(f"- {b} ({len(tam[b])} janelas): {milhar(m)} bytes, {100 * (m / K8S_MEDIA - 1):+.3f}% do MENTORED")
    out.append("")
    p3 = "docker-end-nolookup" in med and abs(med["docker-end-nolookup"] / K8S_MEDIA - 1) < 0.001

    # 4. Conferência das previsões
    def grupo_ok(par, atk, g, leitura):
        x = r.get((par, atk, f"so_{g}"))
        return bool(x) and x["decisao"] == leitura
    c3 = [x for x in rows if x["par"] == "C3" and x["conjunto"] == "sem_temporal"]
    prev = [
        (1, "[F] C3: indistinguível em portas e web, sem invertido",
         dec("C3", PORT) == dec("C3", WEB) == "indistinguivel" and all(x["decisao"] != "invertido" for x in c3)),
        (2, "[F] mesmo número de requisições (≤ 1%) entre os braços", p2 and len(por) == 5),
        (3, "[F] janelas do nolookup a < 0,1% do MENTORED", p3),
        (4, "[F] N1 web distinguível; tamanho separa; contagem, flags e pilha não separam",
         dec("N1", WEB) == "distinguivel" and grupo_ok("N1", WEB, "tamanho", "separa")
         and all(grupo_ok("N1", WEB, g, "nao_separa") for g in ("contagem", "flags", "pilha"))),
        (5, "[F] N1 portas indistinguível", dec("N1", PORT) == "indistinguivel"),
        (6, "[F] E2r web distinguível; tamanho separa",
         dec("E2r", WEB) == "distinguivel" and grupo_ok("E2r", WEB, "tamanho", "separa")),
        (7, "[F] E2r portas indistinguível", dec("E2r", PORT) == "indistinguivel"),
        (8, "[F] N2 web indistinguível; tamanho não separa",
         dec("N2", WEB) == "indistinguivel" and grupo_ok("N2", WEB, "tamanho", "nao_separa")),
        (9, "[F] N2 portas indistinguível", dec("N2", PORT) == "indistinguivel"),
        (10, "[E] N2 agregado indistinguível", dec("N2", "AGREGADO") == "indistinguivel"),
    ]
    out += ["## 4. Previsões (conferência automática; a avaliação escrita fica em RESULTS_C2ST_NAMES.md)", "",
            "| # | Previsão | Cumprida? |", "|---|---|---|"]
    out += [f"| {n} | {t} | {'sim' if ok else '**não**'} |" for n, t, ok in prev]
    out.append("")
    ok = {n: v for n, _, v in prev}
    out += ["## 5. Regras de interpretação (Seção 7 do pré-registro)", "",
            f"- Mecanismo confirmado causalmente (4 e 8, com 2): **{'sim' if ok[4] and ok[8] and ok[2] else 'não'}**",
            f"- Mitigação completa da varredura web (8): **{'sim' if ok[8] else 'não'}**",
            f"- C3 passou (combinação das sessões 2 e 3 permitida): **{'sim' if ok[1] else 'não'}**",
            f"- E2r replicou o E2 (6): **{'sim' if ok[6] else 'não'}**", ""]
    (HERE / "SUMMARY_C2ST_NAMES.md").write_text("\n".join(out) + "\n")
    print("\n".join(out))


if __name__ == "__main__":
    main()
