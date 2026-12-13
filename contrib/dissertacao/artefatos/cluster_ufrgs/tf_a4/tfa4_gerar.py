#!/usr/bin/env python3
"""TF-A4 — origem do excesso de ACKs no cluster da UFRGS (pré-registro: PROPOSTA_TF_A4.md).

Gera dois ExperimentDefinitions (formato MENTORED, executados por `tfa4_executar.py`) com o par da varredura web do
piloto A7 (mesma imagem, parâmetros e janela do F1) e um contêiner `observa` (nicolaka/netshoot) no pod do
atacante, que:
  * registra kernel, rotas, offloads (ethtool -k) e sysctls TCP do namespace;
  * na variante `quickack`, marca as rotas do pod com `quickack 1` (ACK imediato forçado) antes da janela;
  * durante a janela do ataque, captura no lado do pod (tcpdump -s 128) e amostra `ss -tin` a cada 0,2 s.
A captura no lado do nó (veth do pod no hospedeiro) é feita pelo executor, com um pod hostNetwork.

Uso:  /usr/bin/python3 tfa4_gerar.py   -> experimentos/tfa4-web-padrao.yaml, tfa4-web-quickack.yaml
"""
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "a7_mentored"))
import a7_gerar_yamls as ger  # noqa: E402

IMG_OBS = "docker.io/nicolaka/netshoot:v0.13"
RES_OBS = {"requests": {"cpu": "50m", "memory": "32Mi"}, "limits": {"cpu": "500m", "memory": "256Mi"}}
INICIO = 20

OBSERVA = r"""mkdir -p /app/results; L=/app/results/observa.txt
echo "kernel `uname -r`" > $L; echo "--- rotas" >> $L; ip route >> $L
echo "--- ethtool -k eth0" >> $L; ethtool -k eth0 >> $L 2>&1
echo "--- sysctl tcp" >> $L; sysctl -a 2>/dev/null | grep '^net.ipv4.tcp_' >> $L
if [ "{modo}" = quickack ]; then
  ip route show | while read r; do ip route change $r quickack 1 >> $L 2>&1; done
  echo "--- rotas (quickack)" >> $L; ip route >> $L
fi
while [ ! -s /MENTORED_READY ]; do sleep 1; done
R=`tr -dc 0-9 < /MENTORED_READY`; S=`expr $R + {inicio} - 1`; E=`expr $R + {inicio} + {teto} + 2`
while [ `date +%s` -lt $S ]; do sleep 0.2; done
tcpdump -i eth0 -U -s 128 -w /app/results/atk-lado-pod.pcap 2>> $L &
P=$!
while [ `date +%s` -lt $E ]; do echo "T `date +%s.%N`"; ss -tin state established; sleep 0.2; done > /app/results/ss.txt
kill $P; echo "fim `date +%s`" >> $L
while :; do sleep 3600; done
"""


def gerar(modo):
    sp = next(s for s in ger.spec_piloto() if s["aid"] == "web")
    sp = dict(sp, ini=INICIO)
    nas = ger.pares([sp], "ids-go", "ids-go")
    for na in nas:
        if na["name"].startswith("atk-"):
            na["containers"].append({
                "name": "observa", "image": IMG_OBS, "imagePullPolicy": "IfNotPresent",
                "command": ["/bin/sh", "-c"],
                "args": [OBSERVA.replace("{modo}", modo).replace("{inicio}", str(INICIO))
                         .replace("{teto}", str(sp["teto"]))],
                "securityContext": {"privileged": True}, "resources": RES_OBS})
            na["persistent_volume_path"] = ["/app/results/"] * len(na["containers"])
    return {"Experiment": {"name": f"tfa4-web-{modo}", "nodeactors": nas}}, sp


def main():
    ger.SemAlias.add_representer(ger.LiteralStr, ger._literal)
    os.makedirs(os.path.join(HERE, "experimentos"), exist_ok=True)
    for modo in ("padrao", "quickack"):
        exp, sp = gerar(modo)
        for na in exp["Experiment"]["nodeactors"]:
            for c in na["containers"]:
                if "args" in c:
                    c["args"] = [ger.LiteralStr(x) for x in c["args"]]
        path = os.path.join(HERE, "experimentos", f"tfa4-web-{modo}.yaml")
        with open(path, "w") as f:
            f.write(f"# TF-A4 — GERADO por tfa4_gerar.py. Janela do ataque: t0+{INICIO} s, teto {sp['teto']} s. "
                    f"Duração sugerida: {INICIO + sp['teto'] + 15} s.\n")
            yaml.dump(exp, f, Dumper=ger.SemAlias, sort_keys=False, allow_unicode=True, width=1000)
        assert yaml.safe_load(open(path)) == gerar(modo)[0]
        print("ok", path)


if __name__ == "__main__":
    main()
