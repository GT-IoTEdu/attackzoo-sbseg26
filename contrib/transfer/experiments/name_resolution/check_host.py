#!/usr/bin/env python3
"""Teste causal da resolução de nomes (analysis/c2st/PREREG_C2ST_NAMES.md): verificação da manipulação.

Para cada janela da varredura web (nikto), conta as requisições HTTP e confere o cabeçalho Host:
  * docker-end-nolookup: Host = IP de destino da requisição (o nikto não resolve o nome);
  * docker-end-s3:       Host = nome do DNS embutido do Docker (ms<pid>-alvo-web-0-server.ms<pid>-net).
Não entram na fração as requisições sem Host (HTTP/1.0; 4 por janela na fase 2) nem as 2 requisições TRACE com o
valor fixo "Host: Nikto", que a ferramenta envia igual em todos os ambientes (visto na fase 2, Docker e MENTORED).

Saída: <janelas>/host_check.csv. Código de saída 1 se alguma janela falhar (fração < 1 ou sem requisições).
Uso: /usr/bin/python3 -I check_host.py janelas
"""
import csv
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

NOME = re.compile(r"^ms\d+-alvo-web-0-server\.ms\d+-net$")
ESPERADO = {"docker-end-nolookup": "ip", "docker-end-s3": "nome"}
FIXO = "Nikto"  # Host constante das requisições TRACE do nikto


def main():
    jan = Path(sys.argv[1]).resolve()
    linhas, falhas = [], 0
    for p in sorted(jan.glob("estrat__*__recon_web_simple_scanner.pcap")):
        braco = p.name.split("__")[1]
        if braco not in ESPERADO:
            continue
        out = subprocess.run(["tshark", "-r", str(p), "-Y", "http.request", "-T", "fields", "-e", "ip.dst",
                              "-e", "http.host"], capture_output=True, text=True, check=True).stdout
        reqs = [ln.split("\t") for ln in out.splitlines() if ln]
        com_host = [(d, h) for d, h in reqs if h and h != FIXO]
        if ESPERADO[braco] == "ip":
            ok = sum(1 for d, h in com_host if h == d)
        else:
            ok = sum(1 for _, h in com_host if NOME.match(h))
        frac = ok / len(com_host) if com_host else 0.0
        modal, n_modal = Counter(h for _, h in com_host).most_common(1)[0] if com_host else ("", 0)
        passou = bool(com_host) and frac == 1.0
        falhas += not passou
        linhas.append({"janela": p.name, "braco": braco, "requisicoes": len(reqs), "com_host": len(com_host),
                       "host_modal": modal, "comprimento_host": len(modal), "fracao_esperada": round(frac, 6),
                       "passou": passou})
        print(f"{braco:20s} {p.name.split('__')[2]:22s} req={len(reqs):6d} host={modal} ({len(modal)}) "
              f"fração={frac:.4f} {'OK' if passou else 'FALHA'}", flush=True)
    if not linhas:
        print("nenhuma janela da varredura web encontrada", flush=True)
        return 1
    with open(jan / "host_check.csv", "w", newline="") as h:
        w = csv.DictWriter(h, fieldnames=list(linhas[0]), lineterminator="\n")
        w.writeheader(); w.writerows(linhas)
    return 1 if falhas else 0


if __name__ == "__main__":
    sys.exit(main())
