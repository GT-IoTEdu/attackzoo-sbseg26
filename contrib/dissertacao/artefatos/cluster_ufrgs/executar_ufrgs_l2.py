#!/usr/bin/env python3
"""F2 do ponto 2 (PROPOSTA_CLUSTER_UFRGS.md): executor com ENLACE L2 por par (VXLAN ponto a ponto), no cluster do cluster da UFRGS.

Reusa `executar_ufrgs.py` SEM alterá-lo (a F1 o executa em paralelo) e acrescenta o que, no MENTORED, é feito pela
plataforma para cada link da topologia (enlace vx1-*, VXLAN L2 ponto a ponto, UDP 9999):
  * um initContainer privilegiado (`nicolaka/netshoot`) em cada pod renomeia a interface do Calico para `cal0`,
    refaz as rotas e cria uma VXLAN chamada `eth0` (VNI próprio do par, dstport 9999) com IP de overlay
    10.99.<k>.1/24 (alvo, papel de gateway) ou 10.99.<k>.2/24 (atacante). Assim, as imagens dos ataques, que
    escrevem em `eth0`, e a captura do alvo (`tcpdump -i eth0`) passam a usar o domínio de difusão do par;
  * o executor descobre os IPs dos pods e escreve o IP do par no initContainer, que instala a entrada de FDB e sai;
  * o MENTORED_IP_LIST informa o IP de overlay como `eth0` (máscara 24), de modo que o wrapper deriva alvo e rede.
Rótulo, nós e NetworkPolicy próprios (não interferem na F1): app=attackzoo-ufrgs-l2, alvos no node01, atacantes no
node03 (nós distintos) ou no node01 (mesmo nó).

Uso:
  python3 executar_ufrgs_l2.py experimentos/ufrgs-l2-go-go.yaml --duracao 225 --posicionamento nos-distintos \
      --saida execucoes/braco_ufrgs_l2/ufrgs-l2-go-go/nos-distintos/r1
"""
import argparse
import copy
import hashlib
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import executar_ufrgs as ex  # noqa: E402
sys.path.pop(0)

ex.APP = "attackzoo-ufrgs-l2"
ex.NO_ALVO = "kube-node01.cluster-ufrgs.example"
ex.NO_ATK = {"nos-distintos": "kube-node03.cluster-ufrgs.example", "mesmo-no": "kube-node01.cluster-ufrgs.example"}
POLITICA = copy.deepcopy(ex.POLITICA)
POLITICA["metadata"]["name"] = "contencao-attackzoo-l2"
POLITICA["spec"]["podSelector"] = {"matchLabels": {"app": ex.APP}}
IMG_ENLACE = "docker.io/nicolaka/netshoot:v0.13"
ENLACE = r"""set -e
ip link set eth0 down
ip link set eth0 name cal0
ip link set cal0 up
ip route replace 169.254.1.1 dev cal0 scope link
ip route replace default via 169.254.1.1 dev cal0
ip link add eth0 type vxlan id "$VNI" dstport 9999 dev cal0
ip addr add "$OVL/24" dev eth0
ip link set eth0 up
echo "[enlace] VNI=$VNI OVL=$OVL; aguardando o IP do par"
while [ ! -s /tmp/par ]; do sleep 0.5; done
bridge fdb append 00:00:00:00:00:00 dev eth0 dst "$(cat /tmp/par)"
ip -d -o link show eth0; bridge fdb show dev eth0
"""


def pares_l2(exp):
    """aid -> k (ordem do YAML), a partir dos nomes alvo-<aid>/atk-<aid>."""
    aids = []
    for na in exp["nodeactors"]:
        m = re.match(r"(?:alvo|atk)-(.+)$", na["name"])
        if m and m.group(1) not in aids:
            aids.append(m.group(1))
    return {a: i + 1 for i, a in enumerate(aids)}


def overlay(na_name, k_de):
    papel, aid = na_name.split("-", 1)
    k = k_de[aid]
    return k, f"10.99.{k}.{1 if papel == 'alvo' else 2}", aid


def esperar_init(tag, n, limite=420):
    """Espera os n pods terem IP e o initContainer 'enlace' em execução."""
    t0 = time.time()
    while time.time() - t0 < limite:
        items = ex.estado(tag)
        prontos = []
        for p in items:
            st = [c for c in (p["status"].get("initContainerStatuses") or []) if c["name"] == "enlace"]
            if p["status"].get("podIP") and st and "running" in (st[0].get("state") or {}):
                prontos.append(p)
            w = (st[0].get("state") or {}).get("waiting", {}) if st else {}
            if w.get("reason") in ("ErrImagePull", "ImagePullBackOff", "CrashLoopBackOff", "CreateContainerError"):
                raise RuntimeError(f"{p['metadata']['name']}/enlace: {w.get('reason')} {w.get('message', '')[:200]}")
        if len(prontos) == n:
            return prontos, time.time() - t0
        time.sleep(2)
    raise RuntimeError("timeout esperando os initContainers de enlace")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("yaml")
    ap.add_argument("--duracao", type=int, required=True)
    ap.add_argument("--posicionamento", choices=sorted(ex.NO_ATK), required=True)
    ap.add_argument("--saida", required=True)
    a = ap.parse_args()

    texto = open(a.yaml, "rb").read()
    exp = yaml.safe_load(texto)["Experiment"]
    saida = Path(a.saida)
    saida.mkdir(parents=True, exist_ok=True)
    tag = f"l{int(time.time())}"
    k_de = pares_l2(exp)
    meta = {"yaml": os.path.relpath(a.yaml, HERE), "yaml_sha256": hashlib.sha256(texto).hexdigest(),
            "experimento": exp["name"], "posicionamento": a.posicionamento, "politica": "com (contencao-attackzoo-l2)",
            "no_alvo": ex.NO_ALVO, "no_atacante": ex.NO_ATK[a.posicionamento], "duracao_s": a.duracao, "tag": tag,
            "requests": ex.REQ, "enlace": {"imagem": IMG_ENLACE, "dstport": 9999, "vni_base": 100},
            "inicio": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "top_nos_antes": ex.top_nos()}

    ex.limpar(f"app={ex.APP}")
    ex.kc("apply", "-f", "-", inp=json.dumps(POLITICA))
    pods = ex.manifesto(exp, tag, a.posicionamento, a.duracao)
    for p in pods:
        na = p["metadata"]["labels"]["node-actor"]
        k, ovl, _ = overlay(na, k_de)
        p["spec"]["initContainers"] = [{
            "name": "enlace", "image": IMG_ENLACE, "imagePullPolicy": "IfNotPresent",
            "command": ["/bin/sh", "-c", ENLACE], "env": [{"name": "VNI", "value": str(100 + k)},
                                                          {"name": "OVL", "value": ovl}],
            "securityContext": {"privileged": True},
            "resources": {"requests": dict(ex.REQ), "limits": {"cpu": "1", "memory": "256Mi"}}}]
    try:
        ex.kc("apply", "-f", "-", inp=json.dumps({"apiVersion": "v1", "kind": "List", "items": pods}))
        items, t_init = esperar_init(tag, len(pods))
        ip_pod = {p["metadata"]["labels"]["node-actor"]: p["status"]["podIP"] for p in items}
        nome_pod = {p["metadata"]["labels"]["node-actor"]: p["metadata"]["name"] for p in items}
        falhas = []
        for na, pod in nome_pod.items():
            papel, aid = na.split("-", 1)
            par = f"{'atk' if papel == 'alvo' else 'alvo'}-{aid}"
            falhas += ex.injetar([(pod, "enlace")], "tmp/par", ip_pod[par])
        if falhas:
            raise RuntimeError("falha ao informar o par: " + " | ".join(falhas))
        items, t_sub = ex.esperar_running(tag, len(pods))
        ex.log(f"{len(items)} pods Running (init {t_init:.0f} s + {t_sub:.0f} s)")
        ip_list, info, alvos = {}, [], []
        por_nome = {p["metadata"]["name"]: p for p in items}
        for pm in pods:
            p = por_nome[pm["metadata"]["name"]]
            na = p["metadata"]["labels"]["node-actor"]
            k, ovl, _ = overlay(na, k_de)
            ip_list.setdefault(na, []).append([[ovl, "24", "eth0"]])
            log_enlace = ex.kc("logs", p["metadata"]["name"], "-c", "enlace", check=False).stdout.strip()
            info.append({"pod": p["metadata"]["name"], "node_actor": na, "no": p["spec"]["nodeName"],
                         "ip_pod": p["status"]["podIP"], "ip_overlay": ovl, "vni": 100 + k,
                         "imagens": {c["name"]: c.get("imageID", "") for c in p["status"]["containerStatuses"]},
                         "imagem_enlace": (p["status"].get("initContainerStatuses") or [{}])[0].get("imageID", ""),
                         "log_enlace": log_enlace[-600:]})
            alvos += [(p["metadata"]["name"], c["name"]) for c in p["spec"]["containers"]]
        falhas = ex.injetar(alvos, "MENTORED_IP_LIST.json", json.dumps(ip_list))
        falhas += ex.injetar(alvos, "MENTORED_IP_LIST.yaml", yaml.safe_dump(ip_list))
        ready = int(time.time()) + 6
        falhas += ex.injetar(alvos, "MENTORED_READY", f"{ready}\n")
        if falhas:
            ex.log("AVISO falhas de injeção: " + " | ".join(falhas))
        ex.log(f"IPs (overlay): {json.dumps(ip_list)}")
        ex.log(f"MENTORED_READY={ready}; aguardando {a.duracao} s...")
        time.sleep(max(0, ready - time.time()) + a.duracao)
        ex.injetar(alvos, "MENTORED_STOP", f"{int(time.time())}\n")
        time.sleep(3)
        with ThreadPoolExecutor(max_workers=8) as pool:
            resumo = list(pool.map(lambda pc: ex.coletar(pc[0], pc[1], str(
                saida / por_nome[pc[0]]["metadata"]["labels"]["node-actor"] / f"{pc[0]}_{pc[1]}")), alvos))
        meta.update({"pods": info, "falhas_injecao": falhas, "ready": ready, "top_nos_depois": ex.top_nos(),
                     "fim": time.strftime("%Y-%m-%dT%H:%M:%S%z")})
        json.dump(meta, open(saida / "execucao.json", "w"), indent=1, ensure_ascii=False)
        json.dump(ip_list, open(saida / "MENTORED_IP_LIST.json", "w"))
        open(saida / "MENTORED_READY.txt", "w").write(f"{ready}\n")
        ex.log("resultados em " + str(saida))
        print("\n".join(resumo), flush=True)
        return 0
    finally:
        ex.limpar(f"ufrgs-run={tag}")


if __name__ == "__main__":
    sys.exit(main())
