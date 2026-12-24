#!/usr/bin/env python3
"""Item 3 (teste de duas amostras por classificador) — extração de fluxos das janelas de ataque já recortadas.

Lê, sem alterar, as janelas da dissertação e roda sobre cada uma o mesmo NTLFlowLyzer da Frente C (código em
/home/leonardo/Dissertacao/attackzoo-sbseg26/NTLFlowLyzer, venv do attackzoo-sbseg26), com a configuração canônica
da Frente C (rótulo "Unknown"; timeouts padrão do extrator: 5.000 s de inatividade e 120.000 s de duração máxima,
que não atuam em janelas de até ~80 s). Nenhuma análise entre ambientes é feita aqui: só a extração e a contagem
de linhas, para não contaminar o pré-registro das previsões.

Fontes (ver PREPARACAO_ITENS_3_E_6.md, Seção 1.1):
  A. janelas estrat__<braço>__<tag>__<ataque>.pcap: docker, k8s (MENTORED, mesmo sítio), ufrgs-nos-distintos,
     ufrgs-mesmo-no, ufrgs-netem-rtt0, ufrgs-netem-rtt30 (camada 2 excluída);
  B. janelas <exec>__<posição>__<ataque>.pcap do MENTORED entre sítios (go-go, mg-go, rs-go, pe-pe, rs-pe);
  C. capturas do A6 (Docker, netem; lat0 e lat30, sem limite de vazão, r1–r2) e do A6b (referência R30, r1–r3).
  D. fase 2 (PREREG_C2ST_PHASE2.md): janelas da sessão 2 do braço Docker, recortadas por
     experiments/network_mitigation/cut_windows.py com a regra da sessão 1 (docker-s2, docker-mtu1450,
     docker-mtu1450-end). Só acrescenta linhas: as fontes A–C ficam como na fase 1.
  E. teste causal da resolução de nomes (PREREG_C2ST_NAMES.md): janelas da sessão 3 do braço Docker, recortadas
     pela mesma regra (docker-end-s3, docker-end-nolookup). Só acrescenta linhas: as fontes A–D não mudam.

Saídas (em analysis/c2st/):
  window_manifest.csv   uma linha por janela: fonte, braço, rodada, ataque, pcap, bytes
  flows/<braço>/<rodada>__<ataque>.csv[N]   saída do NTLFlowLyzer (+ .json da configuração)
  extraction_status.csv     uma linha por janela processada: rc, linhas, segundos, RSS máx. (KB)

Uso (retomável; cria PARAR para interromper após as tarefas em curso):
  python3 extract_flows.py --workers 8 [--somente-manifesto] [--limite N]
"""
import argparse
import csv
import json
import os
import re
import signal
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
ART = Path("/home/leonardo/claude-projects/dissertacao/artefatos")
JAN = ART / "a7_mentored/execucoes/analise"
A6 = ART / "a6_sensibilidade/execucoes/a6_sensibilidade/capturas"
A6B = ART / "a6_sensibilidade/execucoes/a6b_perturbacoes/capturas"
JAN_D = HERE.parent.parent / "experiments/network_mitigation/windows"
BRACOS_D = {"docker-s2", "docker-mtu1450", "docker-mtu1450-end"}
JAN_E = HERE.parent.parent / "experiments/name_resolution/windows"
BRACOS_E = {"docker-end-s3", "docker-end-nolookup"}
NTL_SRC = Path("/home/leonardo/Dissertacao/attackzoo-sbseg26/NTLFlowLyzer")
NTL_PY = Path("/home/leonardo/Dissertacao/attackzoo-sbseg26/.venv/bin/python")
OUT = HERE / "flows"
MANIFESTO = HERE / "window_manifest.csv"
STATUS = HERE / "extraction_status.csv"
TMP = HERE / "tmp_pcap"
THREADS = 4
TIMEOUT_S = 1800  # a maior janela levou 208 s

# Execuções do MENTORED por YAML/posição, em ordem de rodada (a7_estrat_resultados.csv; README do A7).
K8S_RODADAS = {
    "a7-piloto-go-go": ["456", "460", "463", "466", "469"],
    "a7-estrat-a-go-go": ["498", "501", "503", "505", "507"],
    "a7-estrat-b-go-go": ["499", "502", "504", "506", "508"],
}
ENTRE_SITIOS = {
    "go-go": ["456", "460", "463", "466", "469"],
    "mg-go": ["458", "462", "465", "468", "471"],
    "rs-go": ["457", "461", "464", "467", "470"],
    "pe-pe": ["473", "475", "481", "494", "495"],
    "rs-pe": ["474", "476", "480", "496", "497"],
}
# Nomes curtos do A6/A7 -> nomes do catálogo.
NOMES = {"web_simple_scanner": "recon_web_simple_scanner", "port_scanner_tcp": "recon_port_scanner_tcp",
         "ssh_bruteforce": "bf_ssh", "coap_get_flood": "iot_coap_get_flood", "icmp_flood": "dos_icmp_flood",
         "syn_flood": "dos_syn_flood"}
BRACOS_A = {"docker", "k8s", "ufrgs-nos-distintos", "ufrgs-mesmo-no", "ufrgs-netem-rtt0", "ufrgs-netem-rtt30"}


def nome(atk):
    return NOMES.get(atk, atk)


def montar_manifesto():
    linhas = []
    exec_rodada = {e: f"r{i + 1}" for lst in K8S_RODADAS.values() for i, e in enumerate(lst)}
    for p in sorted(JAN.glob("estrat__*.pcap")):
        m = re.match(r"estrat__([a-z0-9-]+)__(.+)__([a-z0-9_]+)\.pcap$", p.name)
        if not m:
            continue
        braco, tag, atk = m.groups()
        if braco not in BRACOS_A or atk.startswith("net_") or tag.startswith("ufrgs-l2"):
            continue
        if braco == "k8s":
            if tag not in exec_rodada:
                continue
            rod = exec_rodada[tag]
        else:
            mr = re.search(r"_r(\d)$", tag)
            if not mr:
                continue
            rod = f"r{mr.group(1)}"
        linhas.append({"fonte": "A", "braco": braco, "rodada": rod, "ataque": nome(atk), "tag": tag,
                       "pcap": str(p), "bytes": p.stat().st_size})
    for pos, execs in ENTRE_SITIOS.items():
        for i, e in enumerate(execs):
            for p in sorted(JAN.glob(f"{e}__{pos}__*.pcap")):
                atk = p.name.split("__")[2][:-5]
                linhas.append({"fonte": "B", "braco": f"mentored-{pos}", "rodada": f"r{i + 1}", "ataque": nome(atk),
                               "tag": e, "pcap": str(p), "bytes": p.stat().st_size})
    for p in sorted(A6.glob("*__lat*__rateinf__r*.pcap")):
        atk, lat, _, rep = p.stem.split("__")
        if lat not in ("lat0", "lat30"):
            continue
        linhas.append({"fonte": "C", "braco": f"docker-netem-{lat[3:]}-a6", "rodada": rep, "ataque": nome(atk),
                       "tag": p.stem, "pcap": str(p), "bytes": p.stat().st_size})
    for p in sorted(A6B.glob("*__R30__r*.pcap")):
        atk, _, rep = p.stem.split("__")
        linhas.append({"fonte": "C", "braco": "docker-netem-30-a6b", "rodada": rep, "ataque": nome(atk),
                       "tag": p.stem, "pcap": str(p), "bytes": p.stat().st_size})
    for p in sorted(JAN_D.glob("estrat__*.pcap")):
        m = re.match(r"estrat__([a-z0-9-]+)__(.+)_(r\d)__([a-z0-9_]+)\.pcap$", p.name)
        if m and m.group(1) in BRACOS_D:
            linhas.append({"fonte": "D", "braco": m.group(1), "rodada": m.group(3), "ataque": nome(m.group(4)),
                           "tag": f"{m.group(2)}_{m.group(3)}", "pcap": str(p), "bytes": p.stat().st_size})
    for p in sorted(JAN_E.glob("estrat__*.pcap")):
        m = re.match(r"estrat__([a-z0-9-]+)__(.+)_(r\d)__([a-z0-9_]+)\.pcap$", p.name)
        if m and m.group(1) in BRACOS_E:
            linhas.append({"fonte": "E", "braco": m.group(1), "rodada": m.group(3), "ataque": nome(m.group(4)),
                           "tag": f"{m.group(2)}_{m.group(3)}", "pcap": str(p), "bytes": p.stat().st_size})
    with open(MANIFESTO, "w", newline="") as h:
        w = csv.DictWriter(h, fieldnames=list(linhas[0]), lineterminator="\n")
        w.writeheader(); w.writerows(linhas)
    return linhas


def saida_de(j):
    return OUT / j["braco"] / f"{j['rodada']}__{j['ataque']}.csv"


def contar_linhas(outcsv: Path) -> int:
    n = 0
    for parte in sorted([outcsv] + list(outcsv.parent.glob(outcsv.name + "[0-9]*"))):
        if parte.is_file():
            with open(parte) as h:
                n += max(0, sum(1 for _ in h) - 1)
    return n


def extrair(j):
    outcsv = saida_de(j)
    outcsv.parent.mkdir(parents=True, exist_ok=True)
    for velho in [outcsv] + list(outcsv.parent.glob(outcsv.name + "[0-9]*")):
        if velho.is_file():
            velho.unlink()
    # As janelas são pcapng (extensão .pcap) e o leitor do NTLFlowLyzer (dpkt) só lê pcap clássico: converte-se
    # para um pcap Ethernet temporário, como na reextração canônica da Frente C (avaliar_ntlflowlyzer.py).
    TMP.mkdir(parents=True, exist_ok=True)
    tmp = TMP / (outcsv.parent.name + "__" + outcsv.stem + ".pcap")
    conv = subprocess.run(["editcap", "-F", "pcap", j["pcap"], str(tmp)], capture_output=True, text=True, timeout=600)
    if conv.returncode != 0:
        return {"braco": j["braco"], "rodada": j["rodada"], "ataque": j["ataque"], "pcap": j["pcap"], "rc": "editcap",
                "linhas": 0, "segundos": "", "maxrss_kb": "", "stderr_fim": conv.stderr.strip()[-200:]}
    npk = subprocess.run(["capinfos", "-c", "-M", str(tmp)], capture_output=True, text=True).stdout
    mpk = re.search(r"Number of packets:\s*(\d+)", npk)
    if mpk and int(mpk.group(1)) == 0:  # o NTLFlowLyzer não termina com pcap vazio: registra 0 fluxos
        tmp.unlink(missing_ok=True)
        return {"braco": j["braco"], "rodada": j["rodada"], "ataque": j["ataque"], "pcap": j["pcap"], "rc": 0,
                "linhas": 0, "segundos": 0, "maxrss_kb": "", "stderr_fim": "janela vazia (0 pacotes); NTL não executado"}
    cfg = {"pcap_file_address": str(tmp), "output_file_address": str(outcsv), "label": "Unknown",
           "number_of_threads": THREADS}
    cfgp = outcsv.with_suffix(".json")
    cfgp.write_text(json.dumps({**cfg, "origem": j["pcap"], "conversao": "editcap -F pcap"}, indent=2) + "\n")
    cfg_exec = cfgp.with_suffix(".exec.json")
    cfg_exec.write_text(json.dumps(cfg, indent=2) + "\n")
    t0 = time.time()
    try:  # grupo de processos próprio, para matar também os filhos do NTLFlowLyzer se estourar o tempo
        pr = subprocess.Popen(["/usr/bin/time", "-f", "MAXRSS_KB=%M", str(NTL_PY), "-m", "NTLFlowLyzer", "-c",
                               str(cfg_exec)], cwd=str(NTL_SRC), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, start_new_session=True)
        try:
            _, err = pr.communicate(timeout=TIMEOUT_S)
            rc = pr.returncode
        except subprocess.TimeoutExpired:
            os.killpg(pr.pid, signal.SIGKILL)
            _, err = pr.communicate()
            rc = "timeout"
    finally:
        tmp.unlink(missing_ok=True)
        cfg_exec.unlink(missing_ok=True)
    r = type("R", (), {"returncode": rc, "stderr": err or ""})
    m = re.search(r"MAXRSS_KB=(\d+)", r.stderr)
    return {"braco": j["braco"], "rodada": j["rodada"], "ataque": j["ataque"], "pcap": j["pcap"],
            "rc": r.returncode, "linhas": contar_linhas(outcsv), "segundos": round(time.time() - t0, 1),
            "maxrss_kb": int(m.group(1)) if m else "", "stderr_fim": r.stderr.strip()[-200:].replace("\n", " | ")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--somente-manifesto", action="store_true")
    ap.add_argument("--limite", type=int, default=0, help="processa só as N primeiras pendentes (teste)")
    ap.add_argument("--filtro", default="", help="regex sobre o caminho do pcap (teste)")
    a = ap.parse_args()
    jobs = montar_manifesto()
    commit = subprocess.run(["git", "-C", str(NTL_SRC), "rev-parse", "--short", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    print(f"manifesto: {len(jobs)} janelas; NTLFlowLyzer {commit}", flush=True)
    if a.somente_manifesto:
        return 0
    feitos = set()
    if STATUS.exists():
        feitos = {r["pcap"] for r in csv.DictReader(open(STATUS)) if r["rc"] == "0"}
    pend = [j for j in jobs if j["pcap"] not in feitos and re.search(a.filtro, j["pcap"])]
    pend.sort(key=lambda j: -int(j["bytes"]))  # maiores primeiro: melhor balanceamento
    if a.limite:
        pend = pend[: a.limite]
    print(f"pendentes: {len(pend)}; workers={a.workers}, threads/tarefa={THREADS}", flush=True)
    novo = not STATUS.exists()
    campos = ["braco", "rodada", "ataque", "pcap", "rc", "linhas", "segundos", "maxrss_kb", "stderr_fim"]
    with open(STATUS, "a", newline="") as h, ProcessPoolExecutor(max_workers=a.workers) as ex:
        w = csv.DictWriter(h, fieldnames=campos, lineterminator="\n")
        if novo:
            w.writeheader()
        futs, fila = {}, list(pend)
        while fila or futs:
            while fila and len(futs) < a.workers and not (HERE / "PARAR").exists():
                j = fila.pop(0)
                futs[ex.submit(extrair, j)] = j
            if not futs:
                break
            for f in as_completed(list(futs)):
                j = futs.pop(f)
                try:
                    r = f.result()
                except Exception as e:  # registra e segue
                    r = {"braco": j["braco"], "rodada": j["rodada"], "ataque": j["ataque"], "pcap": j["pcap"],
                         "rc": "erro", "linhas": 0, "segundos": "", "maxrss_kb": "", "stderr_fim": repr(e)[-200:]}
                w.writerow(r); h.flush()
                print(f"{time.strftime('%H:%M:%S')} {r['braco']} {r['rodada']} {r['ataque']}: rc={r['rc']} "
                      f"linhas={r['linhas']} {r['segundos']}s rss={r['maxrss_kb']}KB", flush=True)
                break
    print("fim", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
