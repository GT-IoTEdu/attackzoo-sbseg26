#!/usr/bin/env python3
"""A7 — análise do piloto MENTORED contra o envelope do A6.

Para cada execução (pacote .tar.gz baixado do portal, ou saída do simulador) e cada
um dos 6 ataques:
  * janela do ataque = [início registrado pelo wrapper − 1 s, início + dur + 10 + 2 s]
    (dur e teto iguais aos do a6_driver);
  * pacotes na janela na captura do alvo (mesma métrica do A6: tudo que o tcpdump do
    netns do alvo viu) e, separadamente, os pacotes de/para o IP do atacante;
  * os 3 motores GT v1 (a6_driver.run_engine, mesmas imagens de B5/A6) sobre a janela;
    detectado = assinaturas ∩ S0, onde S0 são as assinaturas do baseline do A6
    (0 ms, sem limite), a mesma definição do A6;
  * RTT pela captura do alvo (tcp.analysis.ack_rtt do ACK do handshake);
  * IAT forward por fluxo (H3) para coap (UDP) e web (TCP).

Saídas: a7_resultados.csv (versionado) e um resumo por posicionamento × ataque com a
retenção relativa ao GO→GO e as previsões do A6/modelo request-response.

Uso:
  /usr/bin/python3 a7_analise.py execucoes/piloto/              # todos os .tar.gz da pasta
  /usr/bin/python3 a7_analise.py execucoes/simulacao/a7-go-go --posicionamento go-go
"""
import argparse
import csv
import glob
import json
import os
import re
import statistics
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
A6 = HERE.parent / "a6_sensibilidade"
sys.path.insert(0, str(A6))
import a6_driver  # noqa: E402  (run_engine, SUBSET: mesmas imagens GT v1 e parâmetros do A6)
sys.path.pop(0)

# id curto do A7 -> nome no A6
A6_NOME = {"syn": "syn_flood", "coap": "coap_get_flood", "pscan": "port_scanner_tcp",
           "web": "web_simple_scanner", "ssh": "ssh_bruteforce", "icmp": "icmp_flood"}
# modelo request-response ajustado no A6 (30 ms): retenção ≈ (r0 + c)/(RTT + c)
C_MODELO_MS = {"coap": 10.0, "web": 1.915}
ENGINES = ("snort", "suricata", "zeek")
# execuções fora da análise, com motivo (ficam registradas no README)
EXCLUIR = {"455": "smoke com a 1ª versão dos YAMLs: persistent_volume_path com 1 entrada, capturas não coletadas"}
OUT_CSV = HERE / "a7_resultados.csv"
TMP = HERE / "execucoes" / "analise"


def tipos(sigs):
    """Remove `Notice::ACTION_*`: é a AÇÃO do notice do Zeek (coluna actions), não um tipo de
    detecção. Aparece até em janela com 0 pacotes e está no S0 de todos os ataques, o que
    tornaria qualquer notice uma "detecção" (achado da rodada 1 do A7; no A6 afetou 1 de 96
    linhas, a repetição falha de web_simple_scanner 30 ms/10 Mbit, sem mudar o veredito da célula)."""
    return {x for x in sigs if x and not x.startswith("Notice::ACTION_")}


def sh(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def baseline_a6():
    """S0 (assinaturas do baseline 0 ms/sem limite, união das reps) e pacotes por célula do A6."""
    s0, pac = {}, {}
    for r in csv.DictReader(open(A6 / "a6_coleta.csv")):
        if r.get("erro"):
            continue
        cel = (r["attack"], int(r["latencia_ms"]), int(r["vazao_mbit"]))
        pac.setdefault(cel, []).append(int(r["pacotes_cap"]))
        if cel[1:] == (0, 0):
            for e in ENGINES:
                s0.setdefault(r["attack"], {}).setdefault(e, set()).update(tipos(r[f"{e}_sigs"].split("|")))
    return s0, {k: statistics.mean(v) for k, v in pac.items()}


def extrair(tgz):
    dest = TMP / Path(tgz).name.replace(".tar.gz", "")
    if not (dest / ".extraido").exists():
        dest.mkdir(parents=True, exist_ok=True)
        with tarfile.open(tgz) as t:
            t.extractall(dest, filter="data")
        for inner in dest.rglob("*.tar"):
            if inner.stat().st_size == 0:      # o portal gera .tar vazio p/ container sem /app/results
                continue
            d = inner.with_suffix("")
            d.mkdir(exist_ok=True)
            try:
                with tarfile.open(inner) as t:
                    t.extractall(d, filter="data")
            except tarfile.ReadError as e:
                print(f"[a7] aviso: {inner.name} ilegível ({e}); ignorado")
        (dest / ".extraido").write_text("ok")
    return dest


def execucoes(entrada, pos_cli):
    p = Path(entrada)
    tgzs = [p] if p.is_file() else sorted(p.glob("*.tar.gz"))
    dirs = [extrair(t) for t in tgzs] if tgzs else [p]
    out = []
    for d in dirs:
        pos = pos_cli
        defs = list(d.glob("EXPERIMENT_DEFINITION_EXECUTION_*.yaml"))
        for y in defs:
            m = re.search(r"name:\s*a7-piloto-([a-z]+-[a-z]+)", y.read_text())
            if m:
                pos = m.group(1)
        if defs and pos is None:      # pacote de outra definição (ex.: estratificado): não é deste script
            continue
        exec_id = re.sub(r"\D", "", d.name) or d.name
        out.append((d, pos or "?", exec_id))
    return out


def achar(d, na, nome):
    hits = sorted(glob.glob(str(d / na / "**" / nome), recursive=True))
    return Path(hits[0]) if hits else None


def ip_eth0(iplist, na):
    for ip, _mask, iface in iplist.get(na, [[]])[0]:
        if iface == "eth0":
            return ip
    return iplist.get(na, [[[None]]])[0][0][0]


def marcas(path):
    r = {}
    if path and path.exists():
        for ln in path.read_text().splitlines():
            p = ln.split()
            if len(p) >= 2 and p[0] in ("inicio", "fim", "pulado"):
                r[p[0]] = int(p[1])
                for kv in p[2:]:
                    if kv.startswith("rc="):
                        r["rc"] = kv[3:]
    return r


def campos(pcap, filtro, fields):
    r = sh(["tshark", "-r", str(pcap), "-Y", filtro, "-T", "fields", *sum([["-e", f] for f in fields], [])])
    return [ln.split("\t") for ln in r.stdout.splitlines() if ln.strip()]


def iat_por_fluxo_ms(pcap, janela, atk, proto):
    a, b = janela
    porta = "udp.srcport" if proto == "udp" else "tcp.srcport"
    rows = campos(pcap, f"frame.time_epoch>={a} && frame.time_epoch<={b} && ip.src=={atk} && {proto}", ["frame.time_epoch", porta])
    fl = {}
    for t, sp in rows:
        fl.setdefault(sp, []).append(float(t))
    medias = [statistics.mean([y - x for x, y in zip(v, v[1:])]) * 1000 for v in fl.values() if len(v) >= 2]
    return (round(statistics.median(medias), 3), len(medias)) if medias else (None, 0)


def analisar_execucao(d, pos, exec_id, s0):
    ready = int(open(d / "MENTORED_READY.txt").read().strip())
    iplist = json.load(open(d / "MENTORED_IP_LIST.json"))
    linhas = []
    for aid, nome in A6_NOME.items():
        dur = a6_driver.SUBSET[nome]["dur"]
        row = {"exec": exec_id, "posicionamento": pos, "ataque": nome, "t0": ready}
        m = marcas(achar(d, f"atk-{aid}", "a7_marcas.txt"))
        pcap = achar(d, f"alvo-{aid}", f"alvo-{aid}.pcap")
        atk, alvo = ip_eth0(iplist, f"atk-{aid}"), ip_eth0(iplist, f"alvo-{aid}")
        row.update({"inicio_rel_t0": (m["inicio"] - ready) if "inicio" in m else "",
                    "rc": m.get("rc", ""), "pulado": "pulado" in m, "ip_atacante": atk, "ip_alvo": alvo})
        if "inicio" not in m or not pcap:
            row["erro"] = "sem_inicio" if "inicio" not in m else "sem_pcap"
            linhas.append(row)
            continue
        jan = (m["inicio"] - 1, m["inicio"] + dur + 10 + 2)
        win = TMP / f"{exec_id}__{pos}__{nome}.pcap"
        win.parent.mkdir(parents=True, exist_ok=True)
        sh(["tshark", "-r", str(pcap), "-Y", f"frame.time_epoch>={jan[0]} && frame.time_epoch<={jan[1]}", "-w", str(win)])
        row["pacotes_janela"] = len(campos(win, "frame", ["frame.number"]))
        row["pacotes_atacante"] = len(campos(win, f"ip.addr=={atk}", ["frame.number"]))
        # Duração efetiva e taxa: no A6 o syn_flood rodava ~dur+10 s (o sf.py vira PID 1 e
        # ignora o SIGTERM do timeout do busybox; quem parava era o `docker rm -f` do driver).
        # No A7 o wrapper é o PID 1 e o DURATION_S é respeitado. Por isso o syn se compara por pps.
        if "fim" in m:
            row["duracao_efetiva_s"] = m["fim"] - m["inicio"]
            row["pps_janela"] = round(row["pacotes_janela"] / max(1, row["duracao_efetiva_s"]), 1)
        rtt = [float(x[0]) * 1000 for x in campos(win, f"ip.src=={atk} && tcp.flags==0x010 && tcp.seq==1 && tcp.ack==1",
                                                    ["tcp.analysis.ack_rtt"]) if x and x[0]]
        row["rtt_ms_mediana"] = round(statistics.median(rtt), 3) if rtt else ""
        if aid in ("coap", "web"):
            row["iat_fwd_ms_mediana"], row["iat_n_fluxos"] = iat_por_fluxo_ms(win, jan, atk, "udp" if aid == "coap" else "tcp")
        for e in ENGINES:
            sigs = a6_driver.run_engine(e, win.resolve())
            row[f"{e}_alertas"] = len(sigs)
            row[f"{e}_sigs"] = "|".join(sorted(set(sigs)))
            row[f"{e}_detectou"] = bool(tipos(sigs) & s0.get(nome, {}).get(e, set()))
        linhas.append(row)
        print(f"  [{exec_id} {pos}] {nome:20s} pacotes={row['pacotes_janela']:>7} atk={row['pacotes_atacante']:>7} "
              f"rtt={row['rtt_ms_mediana']!s:>7} detectou={','.join(e for e in ENGINES if row[f'{e}_detectou']) or '-'}",
              flush=True)
    return linhas


def num(v):
    if v in (None, ""):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def verdade(v):
    return v is True or str(v) == "True"


def atribuir_rodadas(linhas):
    """rodada = ordem da execução dentro do posicionamento; retenção contra o GO-GO da MESMA rodada."""
    ids = {}
    for r in linhas:
        ids.setdefault(r["posicionamento"], set()).add(int(r["exec"]))
    ordem = {p: {e: i + 1 for i, e in enumerate(sorted(v))} for p, v in ids.items()}
    for r in linhas:
        r["rodada"] = ordem[r["posicionamento"]][int(r["exec"])]
    # posicionamento = <atacante>-<alvo>; a linha de base de cada alvo é <alvo>-<alvo> (mesmo sítio)
    alvo = lambda pos: pos.split("-")[-1]                                          # noqa: E731
    base = {(r["ataque"], r["rodada"], alvo(r["posicionamento"])): num(r.get("pacotes_janela"))
            for r in linhas if r["posicionamento"] == f"{alvo(r['posicionamento'])}-{alvo(r['posicionamento'])}"}
    for r in linhas:
        b, p = base.get((r["ataque"], r["rodada"], alvo(r["posicionamento"]))), num(r.get("pacotes_janela"))
        r["retencao_vs_gogo_rodada"] = round(p / b, 4) if (p is not None and b and b >= 10) else ""


def faixa(vals, fmt="{:.0f}", escala=1.0):
    v = [x * escala for x in vals if x is not None]
    if not v:
        return "—"
    return f"{fmt.format(statistics.median(v))} [{fmt.format(min(v))}–{fmt.format(max(v))}]"


def resumo(linhas, pac_a6, saida_csv):
    print("\n=== Resumo por ataque × posicionamento: mediana [mín–máx] das rodadas ===")
    rtt = {}
    for r in linhas:
        if num(r.get("rtt_ms_mediana")) is not None:
            rtt.setdefault(r["posicionamento"], []).append(num(r["rtt_ms_mediana"]))
    r0_de = lambda pos: (statistics.median(rtt[f"{pos.split('-')[-1]}-{pos.split('-')[-1]}"])          # noqa: E731
                         if rtt.get(f"{pos.split('-')[-1]}-{pos.split('-')[-1]}") else 0.0)
    grupos, out = {}, []
    for r in linhas:
        grupos.setdefault((r["ataque"], r["posicionamento"]), []).append(r)
    ordem_pos = {"go-go": 0, "mg-go": 1, "rs-go": 2, "pe-pe": 3, "rs-pe": 4}
    for (nome, pos), rs in sorted(grupos.items(), key=lambda k: (k[0][0], ordem_pos.get(k[0][1], 9))):
        ok = [r for r in rs if num(r.get("pacotes_janela")) is not None]
        aid = [k for k, v in A6_NOME.items() if v == nome][0]
        a6_30 = (pac_a6[(nome, 30, 0)] / pac_a6[(nome, 0, 0)]) if pac_a6.get((nome, 0, 0)) else None
        rtt_pos = statistics.median(rtt[pos]) if rtt.get(pos) else None
        r0 = r0_de(pos)
        prev = (r0 + C_MODELO_MS[aid]) / (rtt_pos + C_MODELO_MS[aid]) if (aid in C_MODELO_MS and rtt_pos is not None) else None
        rec = {"ataque": nome, "posicionamento": pos, "n": len(ok),
               "pacotes": faixa([num(r["pacotes_janela"]) for r in ok]),
               "retencao_pct": faixa([num(r.get("retencao_vs_gogo_rodada")) for r in ok], escala=100),
               "previsao_modelo_pct": f"{100 * prev:.0f}" if prev is not None else "",
               "a6_30ms_pct": f"{100 * a6_30:.0f}" if a6_30 else "",
               "rtt_ms": faixa(rtt.get(pos, []), "{:.1f}"),
               "iat_fwd_ms": faixa([num(r.get("iat_fwd_ms_mediana")) for r in ok], "{:.1f}") if aid in ("coap", "web") else "",
               "pps": faixa([num(r.get("pps_janela")) for r in ok]) if aid == "syn" else ""}
        for e in ENGINES:
            rec[f"det_{e}"] = f"{sum(verdade(r.get(f'{e}_detectou')) for r in ok)}/{len(ok)}"
        out.append(rec)
        print(f"{nome:19s} {pos:6s} n={rec['n']} pacotes={rec['pacotes']:>22s} retenção={rec['retencao_pct']:>15s}% "
              f"prev={rec['previsao_modelo_pct'] or '—':>3} A6@30={rec['a6_30ms_pct'] or '—':>3} "
              f"det(s/su/z)={rec['det_snort']},{rec['det_suricata']},{rec['det_zeek']} rtt={rec['rtt_ms']}"
              + (f" iat={rec['iat_fwd_ms']}" if rec["iat_fwd_ms"] else ""))
    with open(saida_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader()
        w.writerows(out)
    print(f"[a7] resumo em {saida_csv}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("entrada", nargs="?", help=".tar.gz, pasta com .tar.gz, ou pasta já extraída/simulada")
    ap.add_argument("--posicionamento", help="go-go/mg-go/rs-go quando não há EXPERIMENT_DEFINITION (simulação)")
    ap.add_argument("--csv", default=str(OUT_CSV))
    ap.add_argument("--somente-resumo", action="store_true", help="recalcula o resumo a partir do --csv, sem rodar motores")
    ap.add_argument("--incremental", action="store_true", help="reaproveita do --csv as execuções já analisadas")
    a = ap.parse_args()
    s0, pac_a6 = baseline_a6()
    if a.somente_resumo:
        linhas = list(csv.DictReader(open(a.csv)))
    else:
        linhas = list(csv.DictReader(open(a.csv))) if (a.incremental and Path(a.csv).exists()) else []
        feitas = {r["exec"] for r in linhas}
        for d, pos, exec_id in execucoes(a.entrada, a.posicionamento):
            if exec_id in feitas:
                continue
            if exec_id in EXCLUIR:
                print(f"[a7] execução {exec_id} EXCLUÍDA: {EXCLUIR[exec_id]}")
                continue
            print(f"[a7] execução {exec_id} ({pos}): {d}")
            linhas += analisar_execucao(d, pos, exec_id, s0)
    atribuir_rodadas(linhas)
    cols = []
    for r in linhas:
        cols += [k for k in r if k not in cols]
    with open(a.csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(linhas)
    print(f"[a7] {len(linhas)} linhas em {a.csv}")
    resumo(linhas, pac_a6, str(Path(a.csv).with_name("a7_resumo.csv")))


if __name__ == "__main__":
    main()
