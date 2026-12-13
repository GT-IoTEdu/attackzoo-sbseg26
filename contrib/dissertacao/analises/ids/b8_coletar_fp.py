#!/usr/bin/env python3
"""B8 — Coletor de falso positivo benigno (condicao ajustada GT+B7).

Roda snort, suricata e zeek (GT + regras/politicas B7) OFFLINE sobre os 135 PCAPs da
campanha benigna (experiments/benign_135/<servico>/<perfil>/run0N/*.pcap) e conta, por
caso e por motor, quantas vezes cada regra B7 dispara (SID 99xxxxx no snort/suricata;
Notice B7_*:: no zeek). Grava `resultados_semanticos/b8_fp/fp_por_caso.csv`.

O veredito por regra (X/Y, criterio de rejeicao) e calculado por `b8_veredito_fp.py`
sobre esse CSV (separado para re-analise sem re-rodar os motores).
"""
from __future__ import annotations
import csv, re, shutil, subprocess, sys, tempfile
from pathlib import Path

IDS = Path(__file__).resolve().parent
# claude-projects/ e o avo de .../dissertacao/analises/ids; attackzoo-sbseg26 e irmao de dissertacao
CAMP = IDS.parents[2] / "attackzoo-sbseg26" / "experiments" / "benign_135"
B7DIR = IDS / "b7_regras_novas"
SURI_RULES = B7DIR / "b7_todas.rules"
SNORT_RULES = B7DIR / "b7_snort.rules"
OUTDIR = IDS / "resultados_semanticos" / "b8_fp"

IMG = {"snort": "dissertacao/ids-iotedu-clean-snort:3.10.0.0-v1",
       "suricata": "dissertacao/ids-iotedu-clean-suricata:8.0.6-v1",
       "zeek": "dissertacao/ids-iotedu-clean-zeek:8.2.2-v1"}
ZEEK_POLICIES = ["b7-web.zeek", "b7-dos.zeek", "b7-network.zeek",
                 "b7-reconnaissance.zeek", "b7-iot.zeek"]
SID_RE = re.compile(r"\[1:(99\d+):")
NOTICE_RE = re.compile(r"(B7_[A-Za-z0-9]+::[A-Za-z0-9_]+)")


def duration_s(pcap: Path) -> float:
    r = subprocess.run(["capinfos", "-u", "-M", str(pcap)], capture_output=True, text=True, timeout=30)
    for ln in r.stdout.splitlines():
        if "Capture duration" in ln:
            try:
                return float(ln.split(":")[-1].strip().split()[0])
            except Exception:
                return 0.0
    return 0.0


def run_engine(engine: str, pcap: Path) -> dict:
    """Retorna {rule_id: count} das regras B7 que dispararam."""
    tmp = Path(tempfile.mkdtemp(prefix="b8_"))
    tmp.chmod(0o777)
    counts: dict = {}
    try:
        if engine == "suricata":
            cmd = ["docker","run","--rm","-v",f"{pcap}:/input.pcap:ro","-v",f"{SURI_RULES}:/b7.rules:ro",
                   "-v",f"{tmp}:/out","--entrypoint","/usr/bin/suricata",IMG["suricata"],
                   "-c","/etc/suricata/suricata.yaml","-S","/b7.rules","-k","none","-r","/input.pcap","-l","/out"]
            subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            fl = tmp / "fast.log"
            if fl.is_file():
                for ln in fl.read_text(errors="replace").splitlines():
                    m = SID_RE.search(ln)
                    if m: counts[m.group(1)] = counts.get(m.group(1), 0) + 1
        elif engine == "snort":
            cmd = ["docker","run","--rm","-v",f"{pcap}:/input.pcap:ro","-v",f"{SNORT_RULES}:/b7.rules:ro",
                   "-v",f"{tmp}:/out","--entrypoint","/opt/snort3/bin/snort",IMG["snort"],
                   "-c","/opt/snort3/etc/snort/snort.lua","-R","/b7.rules","-r","/input.pcap","-l","/out"]
            subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            # alert_fast.txt e escrito pelo usuario do container (permissao restrita no host);
            # le via container root para evitar PermissionError.
            cat = subprocess.run(["docker","run","--rm","-v",f"{tmp}:/out","--entrypoint","/bin/cat",
                                  IMG["snort"],"/out/alert_fast.txt"], capture_output=True, text=True, timeout=60)
            for ln in cat.stdout.splitlines():
                m = SID_RE.search(ln)
                if m: counts[m.group(1)] = counts.get(m.group(1), 0) + 1
        else:  # zeek
            pol = [f"/b7/{p}" for p in ZEEK_POLICIES]
            cmd = ["docker","run","--rm","-v",f"{pcap}:/input.pcap:ro","-v",f"{B7DIR}:/b7:ro",
                   "-v",f"{tmp}:/out","--workdir","/out","--entrypoint","/usr/local/zeek/bin/zeek",IMG["zeek"],
                   "-C","-r","/input.pcap","/usr/local/zeek/share/zeek/site/local.zeek",*pol]
            subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            nl = tmp / "notice.log"
            if nl.is_file():
                for ln in nl.read_text(errors="replace").splitlines():
                    if ln.startswith("#"): continue
                    m = NOTICE_RE.search(ln)
                    if m: counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return counts


def main() -> int:
    only = sys.argv[1] if len(sys.argv) > 1 else None   # opcional: so um servico
    pcaps = sorted(CAMP.rglob("*.pcap"))
    if only:
        pcaps = [p for p in pcaps if f"/{only}/" in str(p)]
    OUTDIR.mkdir(parents=True, exist_ok=True)
    rows = []
    for i, pcap in enumerate(pcaps, 1):
        parts = pcap.relative_to(CAMP).parts  # servico/perfil/runNN/arquivo
        service, profile, run_id = parts[0], parts[1], parts[2]
        dur = duration_s(pcap)
        for engine in ("snort", "suricata", "zeek"):
            counts = run_engine(engine, pcap)
            for rule_id, n in sorted(counts.items()):
                apm = round(n / (dur / 60.0), 2) if dur > 0 else 0.0
                rows.append({"service": service, "profile": profile, "run_id": run_id,
                             "engine": engine, "rule_id": rule_id, "alerts": n,
                             "duration_s": round(dur, 2), "alerts_per_min": apm})
        print(f"[{i}/{len(pcaps)}] {service}/{profile}/{run_id}  done", flush=True)
    out = OUTDIR / ("fp_por_caso.csv" if not only else f"fp_por_caso_{only}.csv")
    with out.open("w", newline="", encoding="utf-8") as h:
        cols = ["service","profile","run_id","engine","rule_id","alerts","duration_s","alerts_per_min"]
        w = csv.DictWriter(h, fieldnames=cols, lineterminator="\n")
        w.writeheader(); w.writerows(rows)
    print(f"OK: {len(rows)} linhas de disparo B7 -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
