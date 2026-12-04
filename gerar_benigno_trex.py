#!/usr/bin/env python3
"""Tráfego benigno corporativo padronizado com o Cisco T-Rex (perfil SFR), sem placa de rede.

Pré-registro: dissertacao/protocolo/criterio_fp_institucional.md, Adendo B.
- Gerador: T-Rex v2.41 (imagem trexcisco/trex:latest), simulador stateful `bp-sim-64`, perfil `cap2/sfr.yaml`
  (15 modelos de aplicações reais; ~1,06 Gbit/s nominais).
- Três escalas: cps de todos os modelos x 0,001 / 0,01 / 0,1 (~1 / ~10 / ~100 Mbit/s), 60 s cada.
- Saída ERF convertida para pcap Ethernet (`editcap -F pcap -T ether`), sem alterar o conteúdo.
Saída: experiments/benign_trex/<escala>/sfr.pcap + sfr_<escala>.yaml (perfil usado) + previa_<escala>.txt
(estatísticas do bp-sim por modelo: fluxos, pps, Mbit/s), que servem de validação de mecanismo.

Uso: python3 gerar_benigno_trex.py [--only baixo|medio|alto]
"""
from __future__ import annotations

import argparse
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "experiments" / "benign_trex"
IMG = "trexcisco/trex:latest"
TREX = "/var/trex/v2.41"
ESCALAS = {"baixo": 0.001, "medio": 0.01, "alto": 0.1}
DURACAO_S = 60


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", choices=sorted(ESCALAS))
    a = ap.parse_args(argv)
    OUT.mkdir(parents=True, exist_ok=True)
    OUT.chmod(0o777)
    base = sh(["docker", "run", "--rm", "--entrypoint", "cat", IMG, f"{TREX}/cap2/sfr.yaml"]).stdout
    assert "cap_info" in base, "perfil SFR não encontrado na imagem"
    for nome, fator in ESCALAS.items():
        if a.only and nome != a.only:
            continue
        perfil = re.sub(r"(cps\s*:\s*)([0-9.]+)", lambda m: f"{m.group(1)}{float(m.group(2)) * fator:.6f}", base)
        (OUT / f"sfr_{nome}.yaml").write_text(perfil)
        (OUT / nome).mkdir(exist_ok=True)
        (OUT / nome).chmod(0o777)
        prev = sh(["docker", "run", "--rm", "-v", f"{OUT}:/out", "--workdir", TREX, "--entrypoint", "./bp-sim-64",
                   IMG, "-f", f"/out/sfr_{nome}.yaml", "-d", str(DURACAO_S), "-v", "1"], timeout=600)
        (OUT / f"previa_{nome}.txt").write_text(prev.stdout + prev.stderr)
        gen = sh(["docker", "run", "--rm", "-v", f"{OUT}:/out", "--workdir", TREX, "--entrypoint", "sh", IMG, "-c",
                  f"./bp-sim-64 -f /out/sfr_{nome}.yaml -d {DURACAO_S} -o /out/{nome}/sfr.erf >/out/{nome}/bpsim.log 2>&1;"
                  f" chmod -R a+rwX /out/{nome}"], timeout=1800)
        erf = OUT / nome / "sfr.erf"
        if not erf.is_file():
            print(f"{nome}: FALHOU ({gen.stderr[-300:]})"); return 1
        conv = sh(["editcap", "-F", "pcap", "-T", "ether", str(erf), str(OUT / nome / "sfr.pcap")])
        if conv.returncode != 0:
            print(f"{nome}: editcap falhou: {conv.stderr[-300:]}"); return 1
        erf.unlink()
        info = sh(["capinfos", "-c", "-u", "-d", "-E", str(OUT / nome / "sfr.pcap")]).stdout
        print(f"== {nome} (x{fator}):", " | ".join(l.strip() for l in info.splitlines()[1:]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
