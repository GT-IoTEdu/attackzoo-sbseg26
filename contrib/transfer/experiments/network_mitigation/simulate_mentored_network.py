#!/usr/bin/env python3
"""Simulador LOCAL (Docker) de um ExperimentDefinition do MENTORED Testbed.

>>> CÓPIA para a fase 2 do item 3 do artigo (PREREG_C2ST_PHASE2.md). Original intocado em
>>> dissertacao/artefatos/a7_mentored/simular_mentored.py (SHA-256 2884a6b9…d123), usado na sessão 1 do braço Docker
>>> (25/11/2026). Diferenças, todas opcionais (sem elas o comportamento é o do original):
>>>   --mtu N         rede criada com -o com.docker.network.driver.mtu=N (chega ao eth0 dos contêineres);
>>>   --subnet/--ip-range/--gateway   plano de endereçamento explícito da rede;
>>>   --sem-pull      não executa `docker pull` mesmo com imagePullPolicy: Always (fixa as imagens locais v0.1);
>>>   network.json       registro da rede (opções, MTU lido em /sys/class/net/eth0/mtu de cada pod, IPs).

Objetivo: validar um YAML (imagens, command/args/env, nomes de node-actor,
temporização e o que cai em /app/results) ANTES de gastar uma rodada no
testbed real. Não substitui o MENTORED: não há regiões, WAN, Multus/net1,
cotas, nem o coletor real de resultados.

O que é imitado (com base em mentored-base-utils/entry.sh e utils/bin):
  * cada réplica de node-actor vira um "pod": o 1º container tem a rede, os
    demais compartilham o namespace de rede (--network container:<1º>);
  * semântica Kubernetes de command/args (command -> ENTRYPOINT, args -> CMD)
    e expansão $(VAR) a partir do env do container;
  * /MENTORED_IP_LIST.json e .yaml (formato {na: [[[ip, mask, iface]]]})
    injetados em todos os containers e, por último, /MENTORED_READY
    (timestamp de início sincronizado) — o entry.sh só avança quando ele existe;
  * coleta de /app/results + stdout/stderr de cada container, na estrutura
    <saida>/<node-actor>/<pod>_<container>/ (parecida com o .tar.gz do portal).

Rede: como no cluster real medido em 24/11/2026 (execução 451), cada pod tem eth0 e o
IP_LIST rotula os IPs como eth0 (/32). O enlace VXLAN (vx1-*) que a plataforma cria por
link da topologia NÃO é simulado. Por compatibilidade, CAPTURE_IFACE=net1 vira eth0
(--iface-map).

Uso (requer PyYAML; o python3 do sistema já tem):
  /usr/bin/python3 simular_mentored.py experimentos-portal/01-web-dos-attackzoo.yaml \
      --duracao 75 --saida runs/simulation/01
"""
import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time

import yaml


def run(cmd, check=True, capture=True):
    r = subprocess.run(cmd, capture_output=capture, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"falhou: {' '.join(cmd)}\n{r.stderr}")
    return r


def expand_k8s(s, env):
    """Expansão $(VAR) do Kubernetes; referências não resolvidas ficam intactas; $$ -> $."""
    def rep(m):
        name = m.group(1)
        return env.get(name, m.group(0))
    s = re.sub(r"(?<!\$)\$\(([A-Za-z_][A-Za-z0-9_]*)\)", rep, str(s))
    return s.replace("$$", "$")


def mem_k8s_para_docker(v):
    """'512Mi' -> '512m', '1Gi' -> '1g', '500M' -> '500m' (aprox.), número puro = bytes."""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([KMGT]i?)?", str(v))
    if not m:
        return str(v)
    num, suf = m.groups()
    return f"{num}{(suf or '')[:1].lower()}" if suf else num


def cpu_k8s_para_docker(v):
    v = str(v)
    return str(int(v[:-1]) / 1000) if v.endswith("m") else v


def amostrar_memoria(tag, pico, parar):
    unid = {"B": 1 / 2**20, "KiB": 1 / 1024, "MiB": 1, "GiB": 1024, "kB": 1 / 1048.576, "MB": 1 / 1.048576, "GB": 953.674}
    while not parar.is_set():
        r = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}"],
                           capture_output=True, text=True)
        for ln in r.stdout.splitlines():
            nome, _, uso = ln.partition("\t")
            m = re.match(r"([\d.]+)\s*([A-Za-z]+)", uso)
            if nome.startswith(tag) and m and m.group(2) in unid:
                mib = float(m.group(1)) * unid[m.group(2)]
                pico[nome] = max(pico.get(nome, 0.0), mib)
        parar.wait(5)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("yaml")
    ap.add_argument("--duracao", type=int, default=120, help="segundos após o MENTORED_READY (≈ 'Tempo de Execução' da UI)")
    ap.add_argument("--saida", default="runs/simulation")  # runs/ fica fora do git
    ap.add_argument("--iface-map", default="net1=eth0", help="troca de interface para CAPTURE_IFACE (ex.: net1=eth0)")
    ap.add_argument("--manter", action="store_true", help="não remove containers/rede ao final")
    ap.add_argument("--vxlan-mentored", action="store_true",
                    help="imita os enlaces de topology.links observados no MENTORED (pilotos 582-584, coleta 588-597): "
                         "vxN-* por link; ponta de destino configurada (vxlan, remote = IP da origem, dstport 9999, "
                         "/30, MTU 1400) e ponta de origem como esqueleto (vxlan id 0, dstport 8472, sem remote)")
    ap.add_argument("--mtu", type=int, default=None, help="MTU da rede Docker (com.docker.network.driver.mtu)")
    ap.add_argument("--subnet", default=None)
    ap.add_argument("--ip-range", default=None)
    ap.add_argument("--gateway", default=None)
    ap.add_argument("--sem-pull", action="store_true", help="não puxa imagens (imagePullPolicy ignorado)")
    a = ap.parse_args()

    exp = yaml.safe_load(open(a.yaml))["Experiment"]
    src_if, dst_if = a.iface_map.split("=")
    tag = f"ms{os.getpid()}"
    net = f"{tag}-net"
    criar = ["docker", "network", "create"]
    if a.mtu:
        criar += ["-o", f"com.docker.network.driver.mtu={a.mtu}"]
    for opt, val in (("--subnet", a.subnet), ("--ip-range", a.ip_range), ("--gateway", a.gateway)):
        if val:
            criar += [opt, val]
    run(criar + [net])
    pods = []  # (na_name, podname, [container_names])
    try:
        for na in exp["nodeactors"]:
            for i in range(int(na.get("replicas", 1))):
                pod = f"{na['name']}-{i}"
                names = []
                for c in na["containers"]:
                    cname = f"{tag}-{pod}-{c['name']}"
                    env = {e["name"]: str(e.get("value", "")) for e in c.get("env", []) or []}
                    if env.get("CAPTURE_IFACE") == src_if:
                        env["CAPTURE_IFACE"] = dst_if
                    cmd = ["docker", "create", "--name", cname]
                    if not names:
                        cmd += ["--network", net, "--hostname", pod]
                    else:
                        cmd += ["--network", f"container:{names[0]}"]
                    sc = c.get("securityContext", {}) or {}
                    if sc.get("privileged"):
                        cmd.append("--privileged")
                    for cap in (sc.get("capabilities", {}) or {}).get("add", []) or []:
                        cmd += ["--cap-add", cap]
                    for k, v in env.items():
                        cmd += ["-e", f"{k}={v}"]
                    lim = ((c.get("resources") or {}).get("limits")) or {}
                    if lim.get("memory"):
                        cmd += ["--memory", mem_k8s_para_docker(lim["memory"])]
                    if lim.get("cpu"):
                        cmd += ["--cpus", cpu_k8s_para_docker(lim["cpu"])]
                    command = [expand_k8s(x, env) for x in (c.get("command") or [])]
                    args = [expand_k8s(x, env) for x in (c.get("args") or [])]
                    if command:
                        cmd += ["--entrypoint", command[0], c["image"]] + command[1:] + args
                    else:
                        cmd += [c["image"]] + args
                    if c.get("imagePullPolicy") == "Always" and not a.sem_pull:
                        run(["docker", "pull", "-q", c["image"]], check=False)
                    run(cmd)
                    names.append(cname)
                pods.append((na["name"], pod, names))

        for _, _, names in pods:
            for n in names:
                run(["docker", "start", n])
        pico = {}                     # container -> pico de memória (MiB), amostrado a cada 5 s
        parar = threading.Event()
        threading.Thread(target=amostrar_memoria, args=(tag, pico, parar), daemon=True).start()
        time.sleep(3)

        ip_list = {}
        for na_name, pod, names in pods:
            ip = run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", names[0]]).stdout.strip()
            ip_list.setdefault(na_name, []).append([[ip, "32", "eth0"]])
        # registro da manipulação: MTU efetivo do eth0 de cada pod (lido no namespace de rede do pod)
        mtus = {}
        for na_name, pod, names in pods:  # antes do MENTORED_READY: os ataques são temporizados a partir dele
            r = run(["docker", "exec", names[0], "cat", "/sys/class/net/eth0/mtu"], check=False)
            if r.returncode != 0:
                r = run(["docker", "run", "--rm", f"--network=container:{names[0]}", "nicolaka/netshoot:v0.13",
                         "cat", "/sys/class/net/eth0/mtu"], check=False)
            mtus[pod] = r.stdout.strip()
        rede = {"opcoes": {"mtu": a.mtu, "subnet": a.subnet, "ip_range": a.ip_range, "gateway": a.gateway,
                           "sem_pull": a.sem_pull},
                "ipam": json.loads(run(["docker", "network", "inspect", "-f", "{{json .IPAM}}", net]).stdout),
                "mtu_eth0": mtus, "ips": {k: v[0][0][0] for k, v in ip_list.items()}}
        os.makedirs(a.saida, exist_ok=True)
        json.dump(rede, open(os.path.join(a.saida, "network.json"), "w"), indent=1)
        print(f"[sim] rede: mtu_eth0={sorted(set(mtus.values()))} ips={sorted(rede['ips'].values())}", flush=True)
        if a.vxlan_mentored:
            primeiro = {na_name: names[0] for na_name, pod, names in pods}
            ipde = {na_name: ip_list[na_name][0][0][0] for na_name in ip_list}
            cauda = lambda n: re.sub(r"[^a-z0-9]", "", n.lower())[-5:] + "0"  # noqa: E731
            for k, ln in enumerate((exp.get("topology") or {}).get("links", []) or []):
                src, dst = ln["source"], ln["target"]
                # coleta 589: vxN por posição do link; /30 a cada 32 endereços (10.0.0.32 ... 10.0.1.0); a VNI dos
                # links 2+ não foi observada: 99 + k aqui, para exigir que o auxiliar não dependa dela
                base = 32 * (k + 1)
                ip_d = f"10.0.{base // 256}.{base % 256 + 2}"
                ip_s = f"10.0.{base // 256}.{base % 256 + 1}"
                vd, vs = f"vx{k + 1}-{cauda(src)}", f"vx{k + 1}-{cauda(dst)}"
                cmd_d = (f"ip link add {vd} type vxlan id {99 + k} remote {ipde[src]} dstport 9999 dev eth0 && "
                         f"ip link set {vd} mtu 1400 && ip addr add {ip_d}/30 dev {vd} && ip link set {vd} up")
                cmd_s = (f"ip link add {vs} type vxlan id 0 dstport 8472 && "
                         f"ip addr add {ip_s}/30 dev {vs} && ip link set {vs} up")
                for na_name, c in ((dst, cmd_d), (src, cmd_s)):
                    run(["docker", "run", "--rm", f"--network=container:{primeiro[na_name]}", "--cap-add", "NET_ADMIN",
                         "nicolaka/netshoot:v0.13", "sh", "-c", c])
                ip_list[dst][0].append([ip_d, "30", vd])
                ip_list[src][0].append([ip_s, "30", vs])
            print(f"[sim] enlaces VXLAN imitando o MENTORED: {len((exp.get('topology') or {}).get('links', []) or [])}")
        tmp = os.path.join(os.path.abspath(a.saida), "_inject")
        os.makedirs(tmp, exist_ok=True)
        json.dump(ip_list, open(f"{tmp}/MENTORED_IP_LIST.json", "w"))
        yaml.safe_dump(ip_list, open(f"{tmp}/MENTORED_IP_LIST.yaml", "w"))
        ready = int(time.time()) + 5
        open(f"{tmp}/MENTORED_READY", "w").write(f"{ready}\n")
        all_names = [n for _, _, ns in pods for n in ns]
        for f in ("MENTORED_IP_LIST.json", "MENTORED_IP_LIST.yaml", "MENTORED_READY"):  # READY por último
            for n in all_names:
                run(["docker", "cp", "-q", f"{tmp}/{f}", f"{n}:/{f}"], check=False)
        print(f"[sim] IPs: {json.dumps(ip_list)}")
        print(f"[sim] MENTORED_READY={ready}; aguardando {a.duracao}s de execução...", flush=True)
        time.sleep(max(0, ready - time.time()) + a.duracao)

        # Fim da execução: o entry.sh publicado (nov/2026) observa /MENTORED_STOP e encerra
        # comando + dumpcap antes da coleta (o entry.sh antigo simplesmente ignora o arquivo).
        open(f"{tmp}/MENTORED_STOP", "w").write(f"{int(time.time())}\n")
        for n in all_names:
            run(["docker", "cp", "-q", f"{tmp}/MENTORED_STOP", f"{n}:/MENTORED_STOP"], check=False)
        time.sleep(3)
        parar.set()

        os.makedirs(a.saida, exist_ok=True)
        with open(os.path.join(a.saida, "memoria_pico.csv"), "w") as f:
            f.write("container,pico_MiB\n")
            for n, v in sorted(pico.items()):
                f.write(f"{n[len(tag) + 1:]},{v:.1f}\n")
        if pico:
            maior = max(pico, key=pico.get)
            print(f"[sim] memória: soma dos picos = {sum(pico.values()):.0f} MiB em {len(pico)} containers; "
                  f"maior pico = {pico[maior]:.0f} MiB ({maior[len(tag) + 1:]})")
        resumo = []
        pvp = {na["name"]: na.get("persistent_volume_path", na.get("persitent_volume_path")) for na in exp["nodeactors"]}
        for na_name, pod, names in pods:
            p = pvp.get(na_name)
            n_coletados = 0 if p is None else (1 if isinstance(p, str) else len(p))
            for idx, n in enumerate(names):
                if idx >= n_coletados:
                    print(f"[sim] AVISO: {na_name} container #{idx} ({n[len(tag) + 1 + len(pod) + 1:]}) NÃO seria coletado "
                          f"pelo portal: persistent_volume_path é posicional (uma entrada por container) e tem {n_coletados}.")
                cont = n[len(tag) + 1 + len(pod) + 1:]
                dest = os.path.join(a.saida, na_name, f"{pod}_{cont}")
                os.makedirs(dest, exist_ok=True)
                run(["docker", "cp", "-q", f"{n}:/app/results/.", dest], check=False)
                logs = run(["docker", "logs", n], check=False)
                open(dest + ".log", "w").write(logs.stdout + logs.stderr)
                st = run(["docker", "inspect", "-f", "{{.State.Status}} exit={{.State.ExitCode}}", n], check=False).stdout.strip()
                files = sorted(f"{x}({os.path.getsize(os.path.join(dest, x))}B)" for x in os.listdir(dest))
                resumo.append(f"{na_name}/{pod}_{cont}: {st} | {', '.join(files) or '(vazio)'}")
        json.dump(ip_list, open(os.path.join(a.saida, "MENTORED_IP_LIST.json"), "w"))
        open(os.path.join(a.saida, "MENTORED_READY.txt"), "w").write(f"{ready}\n")
        print("[sim] resultados em", os.path.abspath(a.saida))
        print("\n".join(resumo))
    finally:
        if not a.manter:
            for _, _, names in pods:
                for n in names:
                    run(["docker", "rm", "-f", n], check=False)
            run(["docker", "network", "rm", net], check=False)


if __name__ == "__main__":
    sys.exit(main())
