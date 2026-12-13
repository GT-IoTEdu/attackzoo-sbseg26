#!/usr/bin/env python3
"""Gera os ExperimentDefinitions do piloto A7 (MENTORED), um por posicionamento.

Desenho (ver PROPOSTA_PILOTO_A7.md): os 6 ataques do A6, com as MESMAS imagens
(docker.io/leftredshift/*:v0.1, IDs idênticos aos do A6), os mesmos parâmetros e a
mesma ferramenta de captura (capture-sidecar/tcpdump no netns do alvo). Cada ataque
tem seu próprio par alvo/atacante; os ataques são escalonados no tempo dentro de uma
execução (1 execução = 1 repetição dos 6). O alvo fica sempre em ids-go; o atacante
varia por posicionamento.

Salvaguardas (pedido do autor: RAM e encerramento automático garantido):
  * todo ataque roda sob `timeout -k 5 <dur+10>` (mesmo teto do a6_driver);
  * o wrapper NUNCA sai após o ataque (dorme), porque um container que sai seria
    reiniciado pelo Kubernetes e repetiria o ataque; há também uma marca de
    idempotência em /app/results/a7_marcas.txt;
  * o ataque só começa dentro da sua janela: se o container iniciar com mais de
    20 s de atraso, o ataque é pulado e registrado como tal;
  * a captura tem teto de pacotes (tcpdump -c);
  * todos os containers têm requests/limits de CPU e memória;
  * a execução inteira termina pela duração escolhida na UI (DURACAO_UI_S).

Uso:
  /usr/bin/python3 a7_gerar_yamls.py            # escreve experimentos-piloto/a7-*.yaml
"""
import os

import yaml

REG = "docker.io/leftredshift"
TAG = "v0.1"
# nome -> (região do atacante, região do alvo). Nome = <atacante>-<alvo>; a linha de base de
# cada alvo é o posicionamento <alvo>-<alvo> (mesmo sítio), usado como denominador da retenção.
POSICIONAMENTOS = {
    "go-go": ("ids-go", "ids-go"),   # linha de base real (intra-sítio), alvo GO
    "mg-go": ("ids-mg", "ids-go"),   # ~14 ms
    "rs-go": ("ids-rs", "ids-go"),   # ~31 ms (célula 30 ms do A6)
    # 4º ponto (26/11): o maior RTT publicado entre as regiões disponíveis é RS–PE (68 ms)
    "pe-pe": ("ids-pe", "ids-pe"),   # linha de base real, alvo PE
    "rs-pe": ("ids-rs", "ids-pe"),   # ~68 ms (publicado)
}
ATRASO_MAX_S = 20            # tolerância de início; além disso o ataque é pulado
CAPTURA_MAX_PACOTES = 1_000_000
DURACAO_UI_S = 280

# id curto, imagem do atacante, entrypoint original, alvo, porta (None = só IP),
# env (= a6_driver.SUBSET), duração A6, início da janela (s após t0)
ATAQUES = [
    ("syn",   "attack-syn-flood",          "/tmp/entrypoint.sh", "server-http-server", 80,   {"DURATION_S": "15", "RATE_PPS": "2000"}, 15, 20),
    ("coap",  "attack-coap-get-flood",     "/tmp/entrypoint.sh", "server-coap-server", 5683, {"DURATION_S": "15", "DELAY_MS": "0"},    15, 50),
    ("pscan", "attack-port-scanner-tcp",   "/entrypoint.sh",     "server-http-server", None, {},                                      30, 80),
    ("web",   "attack-web-simple-scanner", "/entrypoint.sh",     "server-http-server", 80,   {},                                      30, 125),
    ("ssh",   "attack-ssh-bruteforce",     "/tmp/entrypoint.sh", "server-ssh-server",  22,   {},                                      40, 170),
    ("icmp",  "attack-icmp-flood",         "/tmp/entrypoint.sh", "server-http-server", None, {"DURATION_S": "15", "RATE_PPS": "2000"}, 15, 225),
]
CATALOGO = {"syn": "dos_syn_flood", "coap": "iot_coap_get_flood", "pscan": "recon_port_scanner_tcp",
            "web": "recon_web_simple_scanner", "ssh": "bf_ssh", "icmp": "dos_icmp_flood"}

RES_PEQ = {"requests": {"cpu": "100m", "memory": "512Mi"}, "limits": {"cpu": "1", "memory": "512Mi"}}
RES_SRV = {"requests": {"cpu": "100m", "memory": "512Mi"}, "limits": {"cpu": "1", "memory": "1Gi"}}

WRAPPER = r"""mkdir -p /app/results; M=/app/results/a7_marcas.txt
if grep -q '^inicio' $M 2>/dev/null; then echo "[a7] ataque ja executado neste pod; nao repete"; while :; do sleep 3600; done; fi
while [ ! -s /MENTORED_READY ] || [ ! -s /MENTORED_IP_LIST.json ]; do sleep 1; done
R=`tr -dc 0-9 < /MENTORED_READY`
T=`tr -d ' \t\r\n' < /MENTORED_IP_LIST.json | sed -n 's/.*"{alvo}":\[\[\["\([0-9.]*\)".*/\1/p'`
S=`expr $R + {inicio}`
while [ `date +%s` -lt $S ]; do sleep 1; done
A=`date +%s`; D=`expr $A - $S`
if [ $D -gt {atraso} ] || [ -z "$T" ]; then echo "pulado $A {id} atraso=$D alvo=$T" >> $M; echo "[a7] PULADO {id} atraso=$D alvo=$T"; while :; do sleep 3600; done; fi
echo "inicio $A {id} alvo=$T" >> $M; echo "[a7] inicio $A {id} alvo=$T"
timeout -k 5 {teto} {cmd}; RC=$?
echo "fim `date +%s` {id} rc=$RC" >> $M; echo "[a7] fim {id} rc=$RC"
while :; do sleep 3600; done
"""

CAPTURA = "mkdir -p /app/results; exec tcpdump -i eth0 -U -s 0 -c {maxp} -w /app/results/{arq}"


def alvo_na(aid):
    return f"alvo-{aid}"


def atk_na(aid):
    return f"atk-{aid}"


def spec_piloto():
    """Especificações dos 6 ataques do piloto (mesmos parâmetros do A6)."""
    return [dict(aid=aid, cat=CATALOGO[aid], img=img, srv=srv, env=env, teto=dur + 10, ini=ini,
                 cmd=f"{ep} $T" + (f" {porta}" if porta else ""))
            for aid, img, ep, srv, porta, env, dur, ini in ATAQUES]


def pares(specs, regiao_atk, regiao_alvo):
    """Um par (alvo com servidor + captura; atacante com wrapper) por especificação."""
    nas = []
    for sp in specs:
        aid, img, srv, env = sp["aid"], sp["img"], sp["srv"], sp["env"]
        nas.append({
            "name": alvo_na(aid), "replicas": 1, "region": regiao_alvo,
            # POSICIONAL: uma entrada por container (execução 455: com uma só, o portal
            # coletou apenas o container 0 e as capturas do container 1 se perderam).
            "persistent_volume_path": ["/app/results/", "/app/results/"],
            "containers": [
                {"name": "server", "image": f"{REG}/{srv}:{TAG}", "imagePullPolicy": "Always",
                 "resources": RES_SRV},
                {"name": "capture", "image": f"{REG}/capture-sidecar:{TAG}", "imagePullPolicy": "Always",
                 "command": ["/bin/sh", "-c"],
                 "args": [CAPTURA.format(maxp=CAPTURA_MAX_PACOTES, arq=f"alvo-{aid}.pcap")],
                 "securityContext": {"privileged": True}, "resources": RES_PEQ},
            ],
        })
        script = (WRAPPER.replace("{alvo}", alvo_na(aid)).replace("{inicio}", str(sp["ini"]))
                  .replace("{atraso}", str(ATRASO_MAX_S)).replace("{id}", sp["cat"])
                  .replace("{teto}", str(sp["teto"])).replace("{cmd}", sp["cmd"]))
        nas.append({
            "name": atk_na(aid), "replicas": 1, "region": regiao_atk,
            "persistent_volume_path": ["/app/results/"],
            "containers": [
                {"name": "attacker", "image": f"{REG}/{img}:{TAG}", "imagePullPolicy": "Always",
                 "command": ["/bin/sh", "-c"], "args": [script],
                 "env": [{"name": k, "value": v} for k, v in env.items()],
                 "securityContext": {"privileged": True}, "resources": RES_PEQ},
            ],
        })
    return nas


def gerar(pos, regiao_atk, regiao_alvo):
    return {"Experiment": {"name": f"a7-piloto-{pos}", "nodeactors": pares(spec_piloto(), regiao_atk, regiao_alvo)}}


# ---------------------------------------------------------------------------------------------
# Subconjunto ESTRATIFICADO (A2/A3: contêineres × cluster), registrado em 25/11/2026.
# 10 ataques novos (2 por família viável + controle), argumentos iguais aos manifestos do A1
# (artefatos/a1_portabilidade_k8s/manifests-registry/); inundações a 2000 pps como no A6.
# Excluídos: camada 2 (exige domínio de difusão; rede roteada), exf_dns_tunneling (política:
# resolvedores públicos), exf_icmp_tunnel (defeito do catálogo: 0 pacotes ICMP já no A1),
# recon_snmp_scanner (entrypoint fixa TARGET=192.168.0.0/24: varreria rede compartilhada),
# recon_ping_sweep/arp_scan (varrem sub-rede compartilhada).
# Mesmo YAML roda nos dois braços: MENTORED (cluster k8s/Calico, GO-GO) e Docker local
# (simular_mentored.py, bridge num hospedeiro único).
ESTRATIFICADO = {
    "a": [  # reconhecimento, web, força bruta
        dict(aid="smb", cat="recon_smb_enum", img="attack-smb-enumerating", srv="server-smb-server",
             cmd="python enum4linux-ng.py -A $T", env={}, teto=20),
        dict(aid="osscan", cat="recon_port_scanner_os", img="attack-port-scanner-os", srv="server-http-server",
             cmd="/entrypoint.sh $T", env={}, teto=60),
        dict(aid="sqli", cat="web_sql_injection", img="attack-sql-injection", srv="server-http-server",
             cmd="/sqlmap/entrypoint.sh $T 80", env={}, teto=20),
        dict(aid="dirb", cat="web_dir_enumeration", img="attack-web-dir-enumeration", srv="server-http-server",
             cmd="/entrypoint.sh $T 80", env={}, teto=20),
        dict(aid="telnet", cat="bf_telnet", img="attack-telnet-bruteforce", srv="server-telnet-server",
             cmd="/tmp/entrypoint.sh $T 23", env={}, teto=20),
    ],
    "b": [  # DoS (com o controle fin_flood) e IoT
        dict(aid="udp", cat="dos_udp_flood", img="attack-udp-flood", srv="server-http-server",
             cmd="/tmp/entrypoint.sh $T 80", env={"DURATION_S": "10", "RATE_PPS": "2000"}, teto=20),
        dict(aid="slowl", cat="dos_http_slowloris", img="attack-dos-http-slowloris", srv="server-http-server",
             cmd="/tmp/slowloris/entrypoint.sh $T 80", env={"DURATION_S": "10"}, teto=20),
        dict(aid="fin", cat="dos_fin_flood", img="attack-fin-flood", srv="server-http-server",
             cmd="/tmp/entrypoint.sh $T 80", env={"DURATION_S": "10", "RATE_PPS": "2000"}, teto=20),
        dict(aid="mqttbf", cat="iot_mqtt_bruteforce", img="attack-mqtt-bruteforce", srv="server-mqtt-broker",
             cmd="/ralmqtt/entrypoint.sh $T 1883", env={}, teto=20),
        dict(aid="mqttpub", cat="iot_mqtt_publisher", img="attack-mqtt-publisher", srv="server-mqtt-broker",
             cmd="/tmp/entrypoint.sh $T 1883", env={}, teto=20),
    ],
}
DURACAO_UI_ESTRAT_S = 240


def spec_estrat(grupo):
    """Janelas sequenciais: início em t0+20 s; cada ataque começa 5 s após o teto do anterior."""
    out, ini = [], 20
    for sp in ESTRATIFICADO[grupo]:
        out.append(dict(sp, ini=ini))
        ini += sp["teto"] + 5
    return out


def gerar_estrat(grupo, pos, regiao_atk, regiao_alvo):
    return {"Experiment": {"name": f"a7-estrat-{grupo}-{pos}",
                           "nodeactors": pares(spec_estrat(grupo), regiao_atk, regiao_alvo)}}


class LiteralStr(str):
    pass


def _literal(dumper, s):
    return dumper.represent_scalar("tag:yaml.org,2002:str", s, style="|" if "\n" in s else None)


class SemAlias(yaml.SafeDumper):
    """Sem âncoras/aliases (&id001): o portal e o editor web podem não aceitá-los."""
    def ignore_aliases(self, data):
        return True


def main():
    SemAlias.add_representer(LiteralStr, _literal)
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.join(here, "experimentos-piloto")
    os.makedirs(out, exist_ok=True)
    for pos, (reg, reg_alvo) in POSICIONAMENTOS.items():
        exp = gerar(pos, reg, reg_alvo)
        for na in exp["Experiment"]["nodeactors"]:
            for c in na["containers"]:
                if "args" in c:
                    c["args"] = [LiteralStr(a) for a in c["args"]]
        cab = (f"# A7 — piloto MENTORED, posicionamento {pos}: alvos em {reg_alvo}, atacantes em {reg}.\n"
               f"# GERADO por a7_gerar_yamls.py — não editar à mão.\n"
               f"# Tempo de Execução na UI: {DURACAO_UI_S} s. Uma execução = uma repetição dos 6 ataques.\n"
               f"# Janelas (s após t0): " + ", ".join(f"{CATALOGO[a[0]]}@{a[7]}+{a[6] + 10}" for a in ATAQUES) + "\n")
        path = os.path.join(out, f"a7-{pos}.yaml")
        with open(path, "w") as f:
            f.write(cab)
            yaml.dump(exp, f, Dumper=SemAlias, sort_keys=False, allow_unicode=True, width=1000)
        # verificação: o YAML relido tem que reproduzir exatamente o script gerado
        back = yaml.safe_load(open(path))
        assert back == gerar(pos, reg, reg_alvo), f"round-trip divergente em {path}"
        print("ok", path)
    for grupo in ESTRATIFICADO:
        pos, (reg, reg_alvo) = "go-go", POSICIONAMENTOS["go-go"]
        exp = gerar_estrat(grupo, pos, reg, reg_alvo)
        for na in exp["Experiment"]["nodeactors"]:
            for c in na["containers"]:
                if "args" in c:
                    c["args"] = [LiteralStr(x) for x in c["args"]]
        jan = ", ".join(f"{sp['cat']}@{sp['ini']}+{sp['teto']}" for sp in spec_estrat(grupo))
        cab = (f"# A7 — ESTRATIFICADO grupo {grupo} (A2/A3), posicionamento {pos}: alvos em {reg_alvo}, atacantes em {reg}.\n"
               f"# GERADO por a7_gerar_yamls.py — não editar à mão. O mesmo YAML roda no Docker local (simular_mentored.py).\n"
               f"# Tempo de Execução na UI: {DURACAO_UI_ESTRAT_S} s. Janelas (s após t0): {jan}\n")
        path = os.path.join(out, f"a7-estrat-{grupo}-{pos}.yaml")
        with open(path, "w") as f:
            f.write(cab)
            yaml.dump(exp, f, Dumper=SemAlias, sort_keys=False, allow_unicode=True, width=1000)
        assert yaml.safe_load(open(path)) == gerar_estrat(grupo, pos, reg, reg_alvo), f"round-trip divergente em {path}"
        print("ok", path)


if __name__ == "__main__":
    main()
