#!/usr/bin/env python3
"""TF-A2b — camada 2 entre sítios no MENTORED (plano de ação de 09/12/2026, PLANO_DE_TRABALHO.md, Seção 1b).

Leva ao MENTORED os oito ataques de camada 2 da F2 (artefatos/cluster_ufrgs, `ufrgs_gerar_l2.py`): mesmas imagens
(yersinia v0.2 corrigidas, IPv6 e ARP v0.1), mesmos parâmetros, janelas e salvaguardas do A7. O domínio de difusão
é um enlace VXLAN ponto a ponto por par, declarado como `topology.link`.

As imagens de ataque escrevem em `eth0` (fixo) e não têm `ip`. Por isso cada pod ganha um contêiner auxiliar
`enlace` (nicolaka/netshoot, o mesmo do initContainer da F2). Os pilotos 582–584 e a coleta 588–597 mostraram que a
plataforma cria uma interface `vxN-<par>` por link (N = posição do link na topologia), com o /30 do enlace, mas
configura só a ponta de destino (`vxlan id 99`, porta 9999, remote = IP da origem no Calico); a de origem fica como
esqueleto (`vxlan id 0`, porta 8472, sem remote). O auxiliar, então, nas DUAS pontas e como na F2:
  1. lê do MENTORED_IP_LIST o próprio endereço /30 do enlace e o IP do par no Calico (jq);
  2. registra e remove a `vxN-*` da plataforma, renomeia a `eth0` do Calico para `cal0` (refazendo as rotas) e cria
     a `eth0` como VXLAN ponto a ponto (id 99, porta 9999, remote = IP do par no Calico, MTU 1400, endereço /30);
  3. no atacante, limita a saída da `eth0` a CAP_MBIT Mbit/s (tbf), salvaguarda para o backbone compartilhado;
  4. sinaliza o fim criando a interface dummy `enlace-ok` (ou `enlace-sem`, se não houver endereço de enlace no
     IP_LIST, como no simulador sem `--vxlan-mentored`);
  5. em t0+16 s, com as duas pontas prontas, faz um ping ao par pelo enlace e registra tudo em enlace.txt.
A captura do alvo e o ataque só começam depois do sinal: sem isso o tcpdump ficaria preso à interface do Calico.
No ARP spoof, o alvo (papel de gateway) é o outro endereço do /30 do enlace, calculado no próprio wrapper.

Arquivos (experimentos-l2/):
  a7l2-00-enlace.yaml  piloto: um par RS→GO só com o ARP spoof (13 quadros), valida a troca de interfaces;
  a7l2-go-go.yaml      oito ataques, atacante e alvo no mesmo sítio (referência intra-sítio);
  a7l2-rs-go.yaml      oito ataques, atacante em RS e alvo em GO (camada 2 entre sítios, ~31 ms).
Uso:  /usr/bin/python3 a7l2_gerar_yamls.py
"""
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import a7_gerar_yamls as ger  # noqa: E402
sys.path.insert(0, os.path.join(HERE, "..", "cluster_ufrgs"))
import ufrgs_gerar_l2 as f2  # noqa: E402

CAP_MBIT = 10            # teto de saída do atacante (mesmo nível de vazão do A6)
IMG_ENLACE = "docker.io/nicolaka/netshoot:v0.13"
RES_ENLACE = {"requests": {"cpu": "50m", "memory": "32Mi"}, "limits": {"cpu": "250m", "memory": "128Mi"}}
DURACAO_UI_S = 240
POSICIONAMENTOS = {"go-go": ("ids-go", "ids-go"), "rs-go": ("ids-rs", "ids-go")}

ENLACE = r"""mkdir -p /app/results; L=/app/results/enlace.txt
echo "[enlace] papel={papel} cap={cap} kernel=`uname -r`" | tee -a $L
while [ ! -s /MENTORED_IP_LIST.json ] || [ ! -s /MENTORED_READY ]; do sleep 1; done
R=`tr -dc 0-9 < /MENTORED_READY`
J=/MENTORED_IP_LIST.json
ME=`jq -r --arg n "{self}" '.[$n][0][] | select(.[2]|startswith("vx")) | "\(.[0])/\(.[1])"' $J 2>/dev/null | head -1`
PIP=`jq -r --arg n "{par}" '.[$n][0][] | select(.[2]=="eth0") | .[0]' $J 2>/dev/null | head -1`
POV=`jq -r --arg n "{par}" '.[$n][0][] | select(.[2]|startswith("vx")) | .[0]' $J 2>/dev/null | head -1`
echo "[enlace] IP_LIST: proprio=$ME par_calico=$PIP par_enlace=$POV" >> $L
# interface vxN-* da plataforma (N = posição do link na topologia): só registrada e removida
while :; do
  V=`ls /sys/class/net | grep '^vx[0-9]*-' | head -1`; [ -n "$V" ] && break
  [ `date +%s` -gt `expr $R + 15` ] && break; sleep 1
done
for v in `ls /sys/class/net | grep '^vx[0-9]*-'`; do
  echo "[enlace] plataforma: $v `ip -d -o link show $v | grep -o 'vxlan id [0-9]*.*dstport [0-9]*'`" >> $L
done
if [ -n "$ME" ] && [ -n "$PIP" ]; then
  for v in `ls /sys/class/net | grep '^vx[0-9]*-'`; do ip link del "$v"; done
  ip link set eth0 down; ip link set eth0 name cal0; ip link set cal0 up
  ip route replace 169.254.1.1 dev cal0 scope link; ip route replace default via 169.254.1.1 dev cal0
  ip link add eth0 type vxlan id 99 remote "$PIP" dstport 9999 dev cal0
  ip link set eth0 mtu 1400; ip addr add "$ME" dev eth0; ip link set eth0 up
  M=enlace-ok; echo "[enlace] VXLAN ponto a ponto id 99 remote $PIP dstport 9999 ($ME)" | tee -a $L
else
  M=enlace-sem; echo "[enlace] sem endereço de enlace no MENTORED_IP_LIST; eth0 mantida" | tee -a $L
fi
if [ "{papel}" = atacante ] && [ {cap} -gt 0 ]; then tc qdisc replace dev eth0 root tbf rate {cap}mbit burst 32kbit latency 400ms; fi
ip link add $M type dummy
date +%s >> $L; ip -d -o link >> $L 2>&1; ip -o addr >> $L 2>&1; ip route >> $L 2>&1; tc -s qdisc show dev eth0 >> $L 2>&1
if [ "$M" = enlace-ok ] && [ -n "$POV" ]; then
  while [ `date +%s` -lt `expr $R + 16` ]; do sleep 1; done  # as duas pontas prontas
  echo "[enlace] par no enlace: $POV (`date +%s`)" >> $L; ping -c 5 -W 2 $POV >> $L 2>&1; ip -d -o link show eth0 >> $L 2>&1
fi
while :; do sleep 3600; done
"""

ESPERA = ("mkdir -p /app/results; while [ ! -e /sys/class/net/enlace-ok ] && [ ! -e /sys/class/net/enlace-sem ]; do sleep 1; done; "
          "echo \"enlace `ls /sys/class/net | grep '^enlace-'`\" >> /app/results/a7_marcas.txt\n")

# ARP spoof: o "gateway" é o outro endereço do /30 do enlace (sem enlace, como no simulador, segue o IP_LIST e /24)
T_OVERLAY = ("if [ -e /sys/class/net/enlace-ok ]; then IP=`awk '/32 host LOCAL/{print p} {p=$2}' /proc/net/fib_trie"
             " | grep -v '^127\\.' | grep -v '^10\\.50\\.' | head -1`; o=${IP##*.}; b=$((o / 4 * 4)); "
             "if [ $o -eq $((b + 1)) ]; then T=${IP%.*}.$((b + 2)); else T=${IP%.*}.$((b + 1)); fi; "
             "N=${IP%.*}.$b/30; else N=`echo $T | sed 's|[0-9]*$|0/24|'`; fi\n")


def enlace_container(papel, eu, par):
    return {"name": "enlace", "image": IMG_ENLACE, "imagePullPolicy": "IfNotPresent",
            "command": ["/bin/sh", "-c"],
            "args": [ENLACE.replace("{papel}", papel).replace("{self}", eu).replace("{par}", par)
                     .replace("{cap}", str(CAP_MBIT if papel == "atacante" else 0))],
            "securityContext": {"privileged": True}, "resources": RES_ENLACE}


def specs(somente=None):
    out = []
    for sp in f2.spec_l2(somente):
        sp = dict(sp)
        if sp["aid"] == "arp":
            sp["cmd"] = "/tmp/arpspoof/entrypoint.sh $T $N"
        out.append(sp)
    return out


def gerar(nome, regiao_atk, regiao_alvo, somente=None):
    sps = specs(somente)
    nas = ger.pares(sps, regiao_atk, regiao_alvo)
    links = []
    for na in nas:
        for c in na["containers"]:
            img = c["image"].rsplit(":", 1)[0]
            if img.rsplit("/", 1)[-1] in f2.TAG_IMG:
                c["image"] = f"{img}:{f2.TAG_IMG[img.rsplit('/', 1)[-1]]}"
            if c["name"] == "capture":   # captura só depois da troca de interfaces
                c["args"] = [ESPERA + c["args"][0]]
            if c["name"] == "attacker":  # ataque só depois da troca; T/N do enlace no ARP spoof
                s = c["args"][0]
                s = s.replace("while [ ! -s /MENTORED_READY ]", ESPERA + "while [ ! -s /MENTORED_READY ]", 1)
                linha_t = next(x for x in s.splitlines() if x.startswith("T=`"))
                s = s.replace(linha_t + "\n", linha_t + "\n" + T_OVERLAY, 1)
                c["args"] = [s]
        papel = "alvo" if na["name"].startswith("alvo-") else "atacante"
        par = ("atk-" + na["name"][len("alvo-"):]) if papel == "alvo" else ("alvo-" + na["name"][len("atk-"):])
        na["containers"].append(enlace_container(papel, na["name"], par))
        na["persistent_volume_path"] = ["/app/results/"] * len(na["containers"])
        if papel == "atacante":
            aid = na["name"][len("atk-"):]
            links.append({"id": f"l2-{aid}", "source": na["name"], "target": f"alvo-{aid}", "interaction": "network"})
    return {"Experiment": {"name": nome, "topology": {"links": links}, "nodeactors": nas}}


def escrever(nome, regiao_atk, regiao_alvo, somente=None, cab_extra="", duracao=DURACAO_UI_S):
    ger.SemAlias.add_representer(ger.LiteralStr, ger._literal)
    exp = gerar(nome, regiao_atk, regiao_alvo, somente)
    for na in exp["Experiment"]["nodeactors"]:
        for c in na["containers"]:
            if "args" in c:
                c["args"] = [ger.LiteralStr(x) for x in c["args"]]
    sps = specs(somente)
    fim = sps[-1]["ini"] + sps[-1]["teto"] + 10
    cab = (f"# TF-A2b — camada 2 no MENTORED pelo enlace VXLAN da topologia ({regiao_atk} -> {regiao_alvo}).\n"
           f"# GERADO por a7l2_gerar_yamls.py — não editar à mão. Tempo de Execução na UI: {duracao} s"
           f" (último ataque termina em t0+{fim} s).\n"
           f"# Teto de saída do atacante: {CAP_MBIT} Mbit/s. Janelas (s após t0): "
           + ", ".join(f"{sp['cat']}@{sp['ini']}+{sp['teto']}" for sp in sps) + "\n" + cab_extra)
    d = os.path.join(HERE, "experimentos-l2")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, f"{nome}.yaml")
    with open(path, "w") as f:
        f.write(cab)
        yaml.dump(exp, f, Dumper=ger.SemAlias, sort_keys=False, allow_unicode=True, width=1000)
    assert yaml.safe_load(open(path)) == gerar(nome, regiao_atk, regiao_alvo, somente), "round-trip divergente"
    print("ok", path, f"último ataque termina em t0+{fim} s")


def main():
    escrever("a7l2-00-enlace", "ids-rs", "ids-go", {"arp"},
             "# PILOTO: rodar primeiro; conferir enlace.txt dos dois pods (troca vx1 -> eth0 e ping ao par).\n",
             duracao=90)
    for pos, (ra, rt) in POSICIONAMENTOS.items():
        escrever(f"a7l2-{pos}", ra, rt)


if __name__ == "__main__":
    main()
