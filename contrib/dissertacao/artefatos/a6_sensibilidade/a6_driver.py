#!/usr/bin/env python3
"""A6 — varredura de sensibilidade (latencia x vazao), ataque AO VIVO sob netem.

Para cada celula (ataque x latencia x vazao x rep): sobe alvo+atacante na rede
Docker dedicada `a6-net`, aplica netem ISOLADO nos veths host-side (A5), roda o
ataque ao vivo, captura o trafego degradado no netns do alvo (capture-sidecar),
e roda os 3 motores GT v1 (as mesmas imagens casadas de B5) sobre a captura,
coletando TODAS as assinaturas disparadas (GID:SID / Module::Type).

Padrao B8: este e o COLETOR (gera pcaps + assinaturas cruas). A interpretacao
confirmatoria (mapeamento_confirmatorio_v1) + o envelope sao calculados por
`a6_envelope.py` sobre o CSV, sem re-rodar.

netem SO na a6-net (nunca docker0/NIC do host); teardown garantido. Guardrail de load.
Resumivel por celula (pula se ja ha linha no CSV). Determinismo: ordem fixa, reps numeradas.

Uso:
  python3 a6_driver.py --smoke                 # 1 celula (syn_flood, 0ms, sem limite) p/ validar
  python3 a6_driver.py                          # grade reduzida (3 lat x 3 vazao x 6 ataques x 2 reps)
  python3 a6_driver.py --dry-run                # imprime o plano
"""
from __future__ import annotations
import argparse, csv, json, os, re, shutil, subprocess, sys, tempfile, time
from pathlib import Path

import a5_netem as netem

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]                    # claude-projects/
IDSDIR = ROOT / "dissertacao" / "analises" / "ids"
OUTDIR = HERE / "execucoes" / "a6_sensibilidade"
CAPDIR = OUTDIR / "capturas"
CSV = OUTDIR / "a6_coleta.csv"

IMG = {"snort": "dissertacao/ids-iotedu-clean-snort:3.10.0.0-v1",
       "suricata": "dissertacao/ids-iotedu-clean-suricata:8.0.6-v1",
       "zeek": "dissertacao/ids-iotedu-clean-zeek:8.2.2-v1"}
CAP_IMG = "capture-sidecar:latest"

# subconjunto sensivel a timing/banda (imagens locais; alvo + porta + duracao + env do atacante)
SUBSET = {
    # port=None -> atacante recebe SO o IP (entrypoints que exigem exatamente 1 argumento)
    "syn_flood":        dict(att="attack-syn-flood",         srv="server-http-server", port=80,   dur=15, env={"DURATION_S":"15","RATE_PPS":"2000"}),
    "icmp_flood":       dict(att="attack-icmp-flood",        srv="server-http-server", port=None, dur=15, env={"DURATION_S":"15","RATE_PPS":"2000"}),
    "coap_get_flood":   dict(att="attack-coap-get-flood",    srv="server-coap-server", port=5683, dur=15, env={"DURATION_S":"15","DELAY_MS":"0"}),
    "ssh_bruteforce":   dict(att="attack-ssh-bruteforce",    srv="server-ssh-server",  port=22,   dur=40, env={}),
    "port_scanner_tcp": dict(att="attack-port-scanner-tcp",  srv="server-http-server", port=None, dur=30, env={}),
    "web_simple_scanner":dict(att="attack-web-simple-scanner",srv="server-http-server",port=80,   dur=30, env={}),
}
LATENCIES_MS = [0, 30, 170]      # reduzida: LAN, mediana nacional, extrema
RATES_MBIT   = [0, 10, 1]        # reduzida: sem limite, 10 mbit, 1 mbit
REPS = 2

SID_RE = re.compile(r"\[\d+:(\d+):\d+\]")
NOTICE_RE = re.compile(r"([A-Za-z0-9]+::[A-Za-z0-9_]+)")


def sh(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def guard(max_load=16.0):
    while os.getloadavg()[0] > max_load:
        print(f"  [guard] load {os.getloadavg()[0]:.1f} > {max_load}; aguardando 30s", flush=True)
        time.sleep(30)


def srv_ip(name):
    return sh(["docker","inspect","-f",
               '{{(index .NetworkSettings.Networks "'+netem.NET+'").IPAddress}}', name]).stdout.strip()


def run_engine(engine, pcap: Path) -> list[str]:
    """Roda o motor GT v1 (regras institucionais ja na imagem) e devolve as assinaturas disparadas."""
    tmp = Path(tempfile.mkdtemp(prefix="a6ids_")); tmp.chmod(0o777)
    sigs: list[str] = []
    try:
        if engine == "suricata":
            sh(["docker","run","--rm","-v",f"{pcap}:/input.pcap:ro","-v",f"{tmp}:/out",
                "--entrypoint","/usr/bin/suricata",IMG["suricata"],
                "-c","/etc/suricata/suricata.yaml","-k","none","-r","/input.pcap","-l","/out"], timeout=300)
            fl = tmp/"fast.log"
            if fl.is_file():
                sigs=[m.group(1) for ln in fl.read_text(errors="replace").splitlines() if (m:=SID_RE.search(ln))]
        elif engine == "snort":
            sh(["docker","run","--rm","-v",f"{pcap}:/input.pcap:ro","-v",f"{tmp}:/out",
                "--entrypoint","/opt/snort3/bin/snort",IMG["snort"],
                "-c","/opt/snort3/etc/snort/snort.lua","-r","/input.pcap","-l","/out"], timeout=300)
            cat=sh(["docker","run","--rm","-v",f"{tmp}:/out","--entrypoint","/bin/cat",IMG["snort"],
                    "/out/alert_fast.txt"], timeout=60)
            sigs=[m.group(1) for ln in cat.stdout.splitlines() if (m:=SID_RE.search(ln))]
        else:  # zeek
            sh(["docker","run","--rm","-v",f"{pcap}:/input.pcap:ro","-v",f"{tmp}:/out","--workdir","/out",
                "--entrypoint","/usr/local/zeek/bin/zeek",IMG["zeek"],
                "-C","-r","/input.pcap","/usr/local/zeek/share/zeek/site/local.zeek"], timeout=300)
            nl=tmp/"notice.log"
            if nl.is_file():
                for ln in nl.read_text(errors="replace").splitlines():
                    if ln.startswith("#"): continue
                    m=NOTICE_RE.search(ln)
                    if m: sigs.append(m.group(1))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return sigs


def run_cell(attack, cfg, lat, rate, rep) -> dict:
    netem.create_net()
    srv, att, cap = "a6-srv", "a6-att", "a6-cap"
    for c in (srv, att, cap): sh(["docker","rm","-f",c])
    pcap_name = f"{attack}__lat{lat}__rate{rate or 'inf'}__r{rep}.pcap"
    CAPDIR.mkdir(parents=True, exist_ok=True)
    row = {"attack":attack,"latencia_ms":lat,"vazao_mbit":rate or 0,"rep":rep,"pcap":pcap_name}
    try:
        # alvo
        sh(["docker","run","-d","--name",srv,"--network",netem.NET,f"{cfg['srv']}:latest"])
        ip=""
        for _ in range(20):
            ip=srv_ip(srv)
            if ip: break
            time.sleep(1)
        if not ip: row["erro"]="alvo_sem_ip"; return row
        netem.apply(srv, lat, rate)                      # molda atacante->alvo (caminho do ataque)
        # captura (compartilha netns do alvo)
        sh(["docker","run","-d","--name",cap,f"--net=container:{srv}",
            "-v",f"{CAPDIR}:/captures","-e",f"CAPTURE_FILE={pcap_name}",CAP_IMG])
        time.sleep(2)
        # atacante
        envflags=[];
        for k,v in cfg["env"].items(): envflags+=["-e",f"{k}={v}"]
        att_args=[ip] if cfg["port"] is None else [ip,str(cfg["port"])]
        sh(["docker","run","-d","--name",att,"--network",netem.NET,*envflags,
            f"{cfg['att']}:latest",*att_args])
        try: netem.apply(att, lat, rate)                 # molda alvo->atacante (retorno)
        except Exception: pass
        # espera o ataque (duracao + folga), com teto
        t0=time.time(); dur=cfg["dur"]
        while time.time()-t0 < dur+10:
            st=sh(["docker","inspect","-f","{{.State.Running}}",att]).stdout.strip()
            if st!="true": break
            time.sleep(2)
        sh(["docker","rm","-f",att])
        time.sleep(1)
        sh(["docker","rm","-f",cap])                      # fecha a captura (-U = flush continuo)
        time.sleep(1)
        pcap=CAPDIR/pcap_name
        if not pcap.is_file() or pcap.stat().st_size==0:
            row["erro"]="pcap_vazio"; return row
        # metrica de captura
        ci=sh(["capinfos","-c","-M",str(pcap)], timeout=30).stdout
        m=re.search(r"Number of packets:\s*([\d,]+)", ci)
        row["pacotes_cap"]=int(m.group(1).replace(",","")) if m else 0
        row["pcap_bytes"]=pcap.stat().st_size
        # 3 motores GT
        for eng in ("snort","suricata","zeek"):
            sigs=run_engine(eng, pcap)
            row[f"{eng}_alertas"]=len(sigs)
            row[f"{eng}_sigs"]="|".join(sorted(set(sigs)))
        return row
    finally:
        netem.clear(srv);
        for c in (att,cap,srv): sh(["docker","rm","-f",c])


def load_done():
    done=set()
    if CSV.is_file():
        for r in csv.DictReader(open(CSV)):
            done.add((r["attack"],int(r["latencia_ms"]),int(r["vazao_mbit"]),int(r["rep"])))
    return done


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--only", help="apenas este ataque")
    ap.add_argument("--max-load", type=float, default=16.0)
    a=ap.parse_args(argv)

    attacks = {"syn_flood":SUBSET["syn_flood"]} if a.smoke else (
        {a.only:SUBSET[a.only]} if a.only else SUBSET)
    lats=[0] if a.smoke else LATENCIES_MS
    rates=[0] if a.smoke else RATES_MBIT
    reps=1 if a.smoke else REPS
    cells=[(at,lat,rate,rep) for at in attacks for lat in lats for rate in rates for rep in range(1,reps+1)]
    print(f"A6: {len(attacks)} ataques x {len(lats)} lat x {len(rates)} vazao x {reps} rep = {len(cells)} celulas"
          f"  (x3 motores = {len(cells)*3} execucoes IDS){'  [DRY]' if a.dry_run else ''}")
    if a.dry_run:
        for c in cells: print("  ", c)
        return 0

    OUTDIR.mkdir(parents=True, exist_ok=True)
    done=load_done()
    cols=["attack","latencia_ms","vazao_mbit","rep","pcap","pacotes_cap","pcap_bytes",
          "snort_alertas","suricata_alertas","zeek_alertas","snort_sigs","suricata_sigs","zeek_sigs","erro"]
    new=not CSV.is_file()
    h=open(CSV,"a",newline=""); w=csv.DictWriter(h,fieldnames=cols,lineterminator="\n",extrasaction="ignore")
    if new: w.writeheader(); h.flush()
    t0=time.time()
    for i,(at,lat,rate,rep) in enumerate(cells,1):
        if (at,lat,rate,rep) in done:
            print(f"[{i}/{len(cells)}] {at} lat{lat} rate{rate or 'inf'} r{rep}  (ja feito, pula)",flush=True); continue
        guard(a.max_load)
        ta=time.time()
        row=run_cell(at,SUBSET[at],lat,rate,rep)
        w.writerow(row); h.flush()
        det=f"snort={row.get('snort_alertas','?')} suri={row.get('suricata_alertas','?')} zeek={row.get('zeek_alertas','?')}"
        print(f"[{i}/{len(cells)}] {at} lat{lat} rate{rate or 'inf'} r{rep}  "
              f"pkts={row.get('pacotes_cap','?')} {det} {row.get('erro','')}  {time.time()-ta:.0f}s",flush=True)
    h.close()
    print(f"\nOK -> {CSV}  ({time.time()-t0:.0f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
