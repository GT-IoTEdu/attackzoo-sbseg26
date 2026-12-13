#!/usr/bin/env python3
"""Executor de um ExperimentDefinition do MENTORED no cluster Kubernetes da UFRGS (ponto 2; PROPOSTA_CLUSTER_UFRGS.md).

Faz no Kubernetes o que `a7_mentored/simular_mentored.py` faz no Docker, reproduzindo o contrato do MENTORED:
  * um pod por réplica de node-actor, com os contêineres, command/args/env, securityContext e limits do YAML
    (o próprio Kubernetes faz a expansão $(VAR), como no MENTORED);
  * espera todos os pods em Running; injeta /MENTORED_IP_LIST.json e .yaml (formato {na: [[[ip, mask, iface]]]})
    em todos os contêineres e, por último, /MENTORED_READY (início sincronizado);
  * ao fim da duração, /MENTORED_STOP, coleta de /app/results e dos logs de cada contêiner no MESMO layout do
    simulador (<saida>/<node-actor>/<pod>_<contêiner>/ + .log), e remoção dos pods.

Diferenças operacionais declaradas (PROPOSTA_CLUSTER_UFRGS.md §2), nenhuma altera o conteúdo do tráfego:
  1. imagePullPolicy IfNotPresent (limite de pulls anônimos do Docker Hub); o digest efetivo de cada contêiner é
     registrado em execucao.json;
  2. requests reduzidos (REQ), limits inalterados (workers de ~8 GB);
  3. posicionamento explícito por nó: node-actors "atk-*" no nó do atacante, os demais no nó do alvo;
  4. NetworkPolicy de contenção opcional (--politica com|sem).
Salvaguardas: activeDeadlineSeconds no pod, limpeza de pods órfãos antes e de todos os pods ao fim.

Uso:
  python3 executar_ufrgs.py ../a7_mentored/experimentos-piloto/a7-go-go.yaml --duracao 265 \
      --posicionamento nos-distintos --saida execucoes/braco_ufrgs/a7-piloto-go-go/nos-distintos/r1
"""
import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
KCFG = HERE.parents[1] / "kubeconfig-cluster-ufrgs.yaml"
NS = "leonardobitzki"
APP = "attackzoo-ufrgs"
NO_ALVO = "kube-node02.cluster-ufrgs.example"
NO_ATK = {"nos-distintos": "kube-node04.cluster-ufrgs.example", "mesmo-no": "kube-node02.cluster-ufrgs.example"}
REQ = {"cpu": "50m", "memory": "64Mi"}
POLITICA = {
    "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
    "metadata": {"name": "contencao-attackzoo"},
    "spec": {
        "podSelector": {"matchLabels": {"app": APP}},
        "policyTypes": ["Ingress", "Egress"],
        "ingress": [{"from": [{"podSelector": {}}]}],
        "egress": [{"to": [{"podSelector": {}}]},
                   {"to": [{"namespaceSelector": {}, "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
                    "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}],
    },
}


def kc(*args, inp=None, timeout=180, check=True, binary=False):
    cmd = ["kubectl", "--kubeconfig", str(KCFG), "-n", NS, "--request-timeout=90s", *args]
    if inp is not None and not binary and isinstance(inp, bytes):
        inp = inp.decode()
    r = subprocess.run(cmd, input=inp, capture_output=True, timeout=timeout, text=not binary)
    if check and r.returncode != 0:
        err = r.stderr if not binary else r.stderr.decode(errors="replace")
        raise RuntimeError(f"falhou: kubectl {' '.join(args[:4])}...\n{err[-800:]}")
    return r


def log(msg):
    print(f"[ufrgs {time.strftime('%H:%M:%S')}] {msg}", flush=True)


def limpar(seletor, esperar=True):
    kc("delete", "pods", "-l", seletor, "--grace-period=2", "--ignore-not-found",
       f"--wait={'true' if esperar else 'false'}", "--timeout=180s", check=False, timeout=240)


def manifesto(exp, tag, posic, dur):
    pods = []
    for na in exp["nodeactors"]:
        no = NO_ATK[posic] if na["name"].startswith("atk-") else NO_ALVO
        for i in range(int(na.get("replicas", 1))):
            conts = []
            for c in na["containers"]:
                c = json.loads(json.dumps(c))  # cópia profunda
                c["imagePullPolicy"] = "IfNotPresent"
                res = c.setdefault("resources", {}) or {}
                res["requests"] = dict(REQ)
                c["resources"] = res
                if not c.get("env"):
                    c.pop("env", None)
                conts.append(c)
            pods.append({
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": f"{na['name']}-{i}",
                             "labels": {"app": APP, "ufrgs-run": tag, "node-actor": na["name"]}},
                "spec": {"restartPolicy": "Never", "activeDeadlineSeconds": dur + 900,
                         "terminationGracePeriodSeconds": 2,
                         "nodeSelector": {"kubernetes.io/hostname": no}, "containers": conts},
            })
    return pods


def estado(tag):
    return json.loads(kc("get", "pods", "-l", f"ufrgs-run={tag}", "-o", "json").stdout)["items"]


def esperar_running(tag, n, limite=420):
    t0 = time.time()
    while time.time() - t0 < limite:
        items = estado(tag)
        ok, ruins = 0, []
        for p in items:
            cs = p.get("status", {}).get("containerStatuses") or []
            if p["status"].get("phase") == "Running" and cs and all("running" in (c.get("state") or {}) for c in cs):
                ok += 1
            for c in cs:
                w = (c.get("state") or {}).get("waiting") or {}
                if w.get("reason") in ("ErrImagePull", "ImagePullBackOff", "CrashLoopBackOff", "CreateContainerError",
                                       "InvalidImageName", "CreateContainerConfigError"):
                    ruins.append(f"{p['metadata']['name']}/{c['name']}: {w.get('reason')} {w.get('message', '')[:200]}")
            if p["status"].get("phase") in ("Failed", "Succeeded"):
                ruins.append(f"{p['metadata']['name']}: fase {p['status'].get('phase')}")
        if ruins:
            raise RuntimeError("pods com problema: " + "; ".join(ruins))
        if ok == n and len(items) == n:
            return items, time.time() - t0
        time.sleep(3)
    raise RuntimeError(f"timeout esperando {n} pods Running")


def injetar(alvos, nome, conteudo):
    """Escreve /<nome> em cada (pod, contêiner); devolve a lista de falhas."""
    def um(pc):
        pod, cont = pc
        r = kc("exec", "-i", pod, "-c", cont, "--", "sh", "-c", f"cat > /{nome}", inp=conteudo, check=False, timeout=60)
        return None if r.returncode == 0 else f"{pod}/{cont}: {r.stderr.strip()[-160:]}"
    with ThreadPoolExecutor(max_workers=16) as ex:
        return [x for x in ex.map(um, alvos) if x]


def coletar(pod, cont, dest):
    os.makedirs(dest, exist_ok=True)
    r = kc("exec", pod, "-c", cont, "--", "sh", "-c", "cd /app/results 2>/dev/null && tar cf - . || true",
           check=False, binary=True, timeout=600)
    n = 0
    if r.returncode == 0 and r.stdout:
        with tarfile.open(fileobj=io.BytesIO(r.stdout)) as t:
            membros = [m for m in t.getmembers() if m.isfile()]
            t.extractall(dest, members=membros, filter="data")
            n = len(membros)
    lg = kc("logs", pod, "-c", cont, check=False, timeout=120)
    open(dest + ".log", "w").write((lg.stdout or "") + (lg.stderr or ""))
    files = sorted(f"{x}({os.path.getsize(os.path.join(dest, x))}B)" for x in os.listdir(dest))
    return f"{pod}_{cont}: {n} arquivo(s) {', '.join(files) or '(vazio)'}"


def top_nos():
    r = subprocess.run(["kubectl", "--kubeconfig", str(KCFG), "--request-timeout=30s", "top", "nodes", "--no-headers"],
                       capture_output=True, text=True)
    return r.stdout.strip().splitlines()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("yaml")
    ap.add_argument("--duracao", type=int, required=True, help="segundos após o MENTORED_READY")
    ap.add_argument("--posicionamento", choices=sorted(NO_ATK), required=True)
    ap.add_argument("--politica", choices=("com", "sem"), default="com")
    ap.add_argument("--saida", required=True)
    a = ap.parse_args()

    texto = open(a.yaml, "rb").read()
    exp = yaml.safe_load(texto)["Experiment"]
    saida = Path(a.saida)
    saida.mkdir(parents=True, exist_ok=True)
    tag = f"r{int(time.time())}"
    meta = {"yaml": os.path.relpath(a.yaml, HERE), "yaml_sha256": hashlib.sha256(texto).hexdigest(),
            "experimento": exp["name"], "posicionamento": a.posicionamento, "politica": a.politica,
            "no_alvo": NO_ALVO, "no_atacante": NO_ATK[a.posicionamento], "duracao_s": a.duracao, "tag": tag,
            "requests": REQ, "inicio": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "top_nos_antes": top_nos()}

    limpar(f"app={APP}")  # órfãos de execuções anteriores
    if a.politica == "com":
        kc("apply", "-f", "-", inp=json.dumps(POLITICA))
    else:
        kc("delete", "networkpolicy", "contencao-attackzoo", "--ignore-not-found", check=False)

    pods = manifesto(exp, tag, a.posicionamento, a.duracao)
    try:
        kc("apply", "-f", "-", inp=json.dumps({"apiVersion": "v1", "kind": "List", "items": pods}))
        items, t_sub = esperar_running(tag, len(pods))
        log(f"{len(items)} pods Running em {t_sub:.0f} s")
        ip_list, info, alvos = {}, [], []
        por_nome = {p["metadata"]["name"]: p for p in items}
        for pm in pods:  # ordem do YAML
            p = por_nome[pm["metadata"]["name"]]
            na = p["metadata"]["labels"]["node-actor"]
            ip_list.setdefault(na, []).append([[p["status"]["podIP"], "32", "eth0"]])
            info.append({"pod": p["metadata"]["name"], "node_actor": na, "no": p["spec"]["nodeName"],
                         "ip": p["status"]["podIP"],
                         "imagens": {c["name"]: c.get("imageID", "") for c in p["status"]["containerStatuses"]}})
            alvos += [(p["metadata"]["name"], c["name"]) for c in p["spec"]["containers"]]
        falhas = injetar(alvos, "MENTORED_IP_LIST.json", json.dumps(ip_list))
        falhas += injetar(alvos, "MENTORED_IP_LIST.yaml", yaml.safe_dump(ip_list))
        ready = int(time.time()) + 6
        t_inj = time.time()
        falhas += injetar(alvos, "MENTORED_READY", f"{ready}\n")  # READY por último
        t_inj = time.time() - t_inj
        if falhas:
            log("AVISO falhas de injeção: " + " | ".join(falhas))
        log(f"IPs: {json.dumps(ip_list)}")
        log(f"MENTORED_READY={ready} (injeção do READY em {t_inj:.1f} s); aguardando {a.duracao} s...")
        time.sleep(max(0, ready - time.time()) + a.duracao)
        injetar(alvos, "MENTORED_STOP", f"{int(time.time())}\n")
        time.sleep(3)
        with ThreadPoolExecutor(max_workers=8) as ex:
            resumo = list(ex.map(lambda pc: coletar(pc[0], pc[1], str(saida / por_nome[pc[0]]["metadata"]["labels"]
                                                                           ["node-actor"] / f"{pc[0]}_{pc[1]}")),
                                 alvos))
        meta.update({"pods": info, "falhas_injecao": falhas, "ready": ready, "t_subida_s": round(t_sub, 1),
                     "t_injecao_ready_s": round(t_inj, 1), "top_nos_depois": top_nos(),
                     "fim": time.strftime("%Y-%m-%dT%H:%M:%S%z")})
        json.dump(meta, open(saida / "execucao.json", "w"), indent=1, ensure_ascii=False)
        json.dump(ip_list, open(saida / "MENTORED_IP_LIST.json", "w"))
        open(saida / "MENTORED_READY.txt", "w").write(f"{ready}\n")  # marca de execução completa (por último)
        log("resultados em " + str(saida))
        print("\n".join(resumo), flush=True)
        return 0
    finally:
        limpar(f"ufrgs-run={tag}")


if __name__ == "__main__":
    sys.exit(main())
