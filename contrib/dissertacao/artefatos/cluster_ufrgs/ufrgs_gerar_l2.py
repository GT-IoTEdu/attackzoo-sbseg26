#!/usr/bin/env python3
"""F2 do ponto 2 (PROPOSTA_CLUSTER_UFRGS.md): ExperimentDefinition da família de camada 2 (interceptação de rede).

Mesmo formato, wrapper, janelas e salvaguardas do A7 (`a7_gerar_yamls.pares`), um par alvo/atacante por ataque.
Parâmetros iguais aos da campanha canônica (padrões do catálogo: ACTIVE_S=5, NICE_LEVEL=10; o ARP spoof recebe
gateway e rede). Os ataques escrevem em `eth0` (fixo nas imagens), então o domínio de difusão vem do ambiente:
  * Docker (simular_mentored.py): `eth0` já está numa bridge L2;
  * UFRGS (executar_ufrgs_l2.py): a plataforma troca a `eth0` do pod por um enlace VXLAN ponto a ponto por par,
    como o enlace vx1-* que o MENTORED cria por link da topologia.
O alvo faz o papel do gateway da rede (como a docker0 na campanha canônica): GW = IP do alvo, rede = /24 do alvo.

Uso:  /usr/bin/python3 ufrgs_gerar_l2.py [--somente arp,stpconf,...]   -> experimentos/ufrgs-l2-go-go[-<sub>].yaml
"""
import argparse
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "a7_mentored"))
import a7_gerar_yamls as ger  # noqa: E402
sys.path.pop(0)

ENV_L2 = {"DURATION_S": "10", "ACTIVE_S": "5", "NICE_LEVEL": "10"}
L2 = [
    dict(aid="arp", cat="net_arp_spoof", img="attack-arp-spoof",
         cmd="/tmp/arpspoof/entrypoint.sh $T `echo $T | sed 's|[0-9]*$|0/24|'`", env={}),
    dict(aid="cdp", cat="net_cdp_table_flood", img="attack-cdp-table-flood", cmd="/tmp/entrypoint.sh", env=ENV_L2),
    dict(aid="dhcp", cat="net_dhcp_starvation", img="attack-dhcp-starvation", cmd="/tmp/entrypoint.sh", env=ENV_L2),
    dict(aid="mld", cat="net_ipv6_mld_flood", img="attack-ipv6-mld-flood", cmd="/tmp/entrypoint.sh", env=ENV_L2),
    dict(aid="ns", cat="net_ipv6_ns_flood", img="attack-ipv6-ns-flood", cmd="/tmp/entrypoint.sh", env=ENV_L2),
    dict(aid="ra", cat="net_ipv6_ra_flood", img="attack-ipv6-ra-flood", cmd="/tmp/entrypoint.sh", env=ENV_L2),
    dict(aid="stpconf", cat="net_stp_conf_flood", img="attack-stp-conf-flood", cmd="/tmp/entrypoint.sh", env=ENV_L2),
    dict(aid="stptcn", cat="net_stp_tcn_flood", img="attack-stp-tcn-flood", cmd="/tmp/entrypoint.sh", env=ENV_L2),
]
TETO_S = 20
SRV = "server-http-server"  # serviço do alvo, como na campanha canônica
# Imagens do yersinia reconstruídas do código atual (correção do stdin, commit cca6e17 de 21/11/2026) e publicadas
# como v0.2 em 05/12/2026; as de 06/09 enviavam 0–1 quadro por execução. As demais seguem v0.1.
TAG_IMG = {"attack-stp-conf-flood": "v0.2", "attack-stp-tcn-flood": "v0.2", "attack-cdp-table-flood": "v0.2",
           "attack-dhcp-starvation": "v0.2"}


def spec_l2(somente=None):
    out, ini = [], 20
    for sp in L2:
        if somente and sp["aid"] not in somente:
            continue
        out.append(dict(sp, srv=SRV, teto=TETO_S, ini=ini))
        ini += TETO_S + 5
    return out


def gerar(somente=None, nome="ufrgs-l2-go-go"):
    nas = ger.pares(spec_l2(somente), "ids-go", "ids-go")
    for na in nas:
        for c in na["containers"]:
            img = c["image"].rsplit(":", 1)[0]
            if img.rsplit("/", 1)[-1] in TAG_IMG:
                c["image"] = f"{img}:{TAG_IMG[img.rsplit('/', 1)[-1]]}"
    return {"Experiment": {"name": nome, "nodeactors": nas}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--somente", help="ids separados por vírgula (ex.: arp)")
    ap.add_argument("--um-por-yaml", action="store_true",
                    help="um YAML por ataque (no Docker os pares dividem a bridge; sem isso as inundações de um "
                         "ataque esgotariam o teto de captura dos outros)")
    a = ap.parse_args()
    if a.um_por_yaml:
        for sp in L2:
            escrever({sp["aid"]})
        return
    escrever(set(a.somente.split(",")) if a.somente else None)


def escrever(somente):
    nome = "ufrgs-l2-go-go" + (f"-{'-'.join(sorted(somente))}" if somente else "")
    ger.SemAlias.add_representer(ger.LiteralStr, ger._literal)
    exp = gerar(somente, nome)
    for na in exp["Experiment"]["nodeactors"]:
        for c in na["containers"]:
            if "args" in c:
                c["args"] = [ger.LiteralStr(x) for x in c["args"]]
    sps = spec_l2(somente)
    dur = sps[-1]["ini"] + TETO_S + 10
    cab = (f"# Ponto 2 / F2 — camada 2 (interceptação de rede), alvos e atacantes no mesmo sítio.\n"
           f"# GERADO por ufrgs_gerar_l2.py — não editar à mão. Roda no Docker local (simular_mentored.py) e no cluster da UFRGS\n"
           f"# (executar_ufrgs_l2.py, enlace VXLAN por par). Duração sugerida: {dur} s. Janelas (s após t0): "
           + ", ".join(f"{sp['cat']}@{sp['ini']}+{sp['teto']}" for sp in sps) + "\n")
    os.makedirs(os.path.join(HERE, "experimentos"), exist_ok=True)
    path = os.path.join(HERE, "experimentos", f"{nome}.yaml")
    with open(path, "w") as f:
        f.write(cab)
        yaml.dump(exp, f, Dumper=ger.SemAlias, sort_keys=False, allow_unicode=True, width=1000)
    assert yaml.safe_load(open(path)) == gerar(somente, nome), "round-trip divergente"
    print("ok", path, f"duração {dur} s")


if __name__ == "__main__":
    main()
