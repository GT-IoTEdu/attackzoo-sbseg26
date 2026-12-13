#!/usr/bin/env python3
"""F3 do ponto 2 (PROPOSTA_CLUSTER_UFRGS.md): o MESMO ExperimentDefinition no cluster da UFRGS com latência emulada (netem).

Reusa `executar_ufrgs.py` SEM alterá-lo (a F1 o executa em paralelo). Acrescenta a cada pod um initContainer
privilegiado (`nicolaka/netshoot`) que aplica `tc qdisc add dev eth0 root netem delay <RTT/2>ms` no netns do pod;
como o atraso vale para a saída de alvo e atacante, a ida e volta soma o RTT. No A6 o mesmo atraso (RTT/2) foi
aplicado na veth do lado do hospedeiro de cada contêiner (entrada); aqui é na saída do pod, porque não há acesso aos
nós. Rótulo, nós e NetworkPolicy próprios: app=attackzoo-ufrgs-netem, alvo e atacante no node03 (mesmo nó, sem
passar pela rede física).

Uso:  python3 executar_ufrgs_netem.py <yaml> --duracao 265 --rtt-ms 30 --saida <dir>
"""
import argparse
import copy
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import executar_ufrgs as ex  # noqa: E402
sys.path.pop(0)

IMG = "docker.io/nicolaka/netshoot:v0.13"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("yaml")
    ap.add_argument("--duracao", type=int, required=True)
    ap.add_argument("--rtt-ms", type=float, required=True)
    ap.add_argument("--saida", required=True)
    a = ap.parse_args()

    ex.APP = "attackzoo-ufrgs-netem"
    ex.NO_ALVO = "kube-node03.cluster-ufrgs.example"
    ex.NO_ATK = {"mesmo-no": "kube-node03.cluster-ufrgs.example"}
    ex.POLITICA = copy.deepcopy(ex.POLITICA)
    ex.POLITICA["metadata"]["name"] = "contencao-attackzoo-netem"
    ex.POLITICA["spec"]["podSelector"] = {"matchLabels": {"app": ex.APP}}
    meio = f"{a.rtt_ms / 2:g}ms"
    original = ex.manifesto

    def manifesto(exp, tag, posic, dur):
        pods = original(exp, tag, posic, dur)
        for p in pods:
            # nomes próprios: o mesmo YAML roda na F1 em paralelo, e nomes de pod são únicos no namespace
            p["metadata"]["name"] = "n-" + p["metadata"]["name"]
            p["spec"]["initContainers"] = [{
                "name": "netem", "image": IMG, "imagePullPolicy": "IfNotPresent",
                "command": ["/bin/sh", "-c", f"tc qdisc add dev eth0 root netem delay {meio} && tc qdisc show dev eth0"],
                "securityContext": {"privileged": True},
                "resources": {"requests": dict(ex.REQ), "limits": {"cpu": "1", "memory": "128Mi"}}}]
        return pods

    ex.manifesto = manifesto
    sys.argv = [sys.argv[0], a.yaml, "--duracao", str(a.duracao), "--posicionamento", "mesmo-no", "--politica", "com",
                "--saida", a.saida]
    rc = ex.main()
    f = Path(a.saida) / "execucao.json"
    if f.exists():
        meta = json.load(open(f))
        meta.update({"netem": {"rtt_ms": a.rtt_ms, "delay_por_lado": meio, "onde": "saída da eth0 de cada pod",
                               "imagem": IMG}})
        json.dump(meta, open(f, "w"), indent=1, ensure_ascii=False)
    return rc


if __name__ == "__main__":
    sys.exit(main())
