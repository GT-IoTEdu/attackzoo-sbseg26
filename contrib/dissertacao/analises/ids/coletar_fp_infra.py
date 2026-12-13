#!/usr/bin/env python3
"""FP das 4 regras de infraestrutura nao cobertas pelo B8 (dhcp/dns/arp).

Roda snort, suricata e zeek (GT+B7) sobre as capturas benignas de infraestrutura
(experiments/benign_infra/<svc>/run0N.pcap) e conta, por captura, quantas vezes cada
uma das 4 regras-alvo dispara. Fecha a lacuna "4 NAO COBERTO" do B8.

Regras-alvo:
  9903001  (snort/suricata) B7 DHCP Starvation (volume de Discover)
  9906001  (snort/suricata) B7 DNS Tunneling (rotulo hex longo)
  B7_Net::ARP_Spoof       (zeek) ARP reply com MAC localmente-administrado
  B7_Net::DHCP_Starvation (zeek) chaddr distintos  [NOTA: evento DHCP comentado no .zeek]

Saida: resultados_semanticos/fp_infra/fp_infra_por_caso.csv + FP_INFRA_RESULTADO.md
"""
from __future__ import annotations
import csv, re, shutil, subprocess, tempfile
from pathlib import Path

IDS = Path(__file__).resolve().parent
CAMP = IDS.parents[2] / "attackzoo-sbseg26" / "experiments" / "benign_infra"
B7DIR = IDS / "b7_regras_novas"
SURI_RULES = B7DIR / "b7_todas.rules"
SNORT_RULES = B7DIR / "b7_snort.rules"
OUTDIR = IDS / "resultados_semanticos" / "fp_infra"
IMG = {"snort": "dissertacao/ids-iotedu-clean-snort:3.10.0.0-v1",
       "suricata": "dissertacao/ids-iotedu-clean-suricata:8.0.6-v1",
       "zeek": "dissertacao/ids-iotedu-clean-zeek:8.2.2-v1"}
ZEEK_POLICIES = ["b7-web.zeek", "b7-dos.zeek", "b7-network.zeek",
                 "b7-reconnaissance.zeek", "b7-iot.zeek"]
TARGET_SIDS = {"9903001", "9906001"}
TARGET_NOTICES = {"B7_Net::ARP_Spoof", "B7_Net::DHCP_Starvation"}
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
    tmp = Path(tempfile.mkdtemp(prefix="fpinfra_")); tmp.chmod(0o777)
    counts: dict = {}
    try:
        if engine == "suricata":
            subprocess.run(["docker", "run", "--rm", "-v", f"{pcap}:/input.pcap:ro", "-v", f"{SURI_RULES}:/b7.rules:ro",
                            "-v", f"{tmp}:/out", "--entrypoint", "/usr/bin/suricata", IMG["suricata"],
                            "-c", "/etc/suricata/suricata.yaml", "-S", "/b7.rules", "-k", "none",
                            "-r", "/input.pcap", "-l", "/out"], capture_output=True, text=True, timeout=300)
            fl = tmp / "fast.log"
            if fl.is_file():
                for ln in fl.read_text(errors="replace").splitlines():
                    m = SID_RE.search(ln)
                    if m and m.group(1) in TARGET_SIDS:
                        counts[m.group(1)] = counts.get(m.group(1), 0) + 1
        elif engine == "snort":
            subprocess.run(["docker", "run", "--rm", "-v", f"{pcap}:/input.pcap:ro", "-v", f"{SNORT_RULES}:/b7.rules:ro",
                            "-v", f"{tmp}:/out", "--entrypoint", "/opt/snort3/bin/snort", IMG["snort"],
                            "-c", "/opt/snort3/etc/snort/snort.lua", "-R", "/b7.rules",
                            "-r", "/input.pcap", "-l", "/out"], capture_output=True, text=True, timeout=300)
            cat = subprocess.run(["docker", "run", "--rm", "-v", f"{tmp}:/out", "--entrypoint", "/bin/cat",
                                  IMG["snort"], "/out/alert_fast.txt"], capture_output=True, text=True, timeout=60)
            for ln in cat.stdout.splitlines():
                m = SID_RE.search(ln)
                if m and m.group(1) in TARGET_SIDS:
                    counts[m.group(1)] = counts.get(m.group(1), 0) + 1
        else:  # zeek
            pol = [f"/b7/{p}" for p in ZEEK_POLICIES]
            subprocess.run(["docker", "run", "--rm", "-v", f"{pcap}:/input.pcap:ro", "-v", f"{B7DIR}:/b7:ro",
                            "-v", f"{tmp}:/out", "--workdir", "/out", "--entrypoint", "/usr/local/zeek/bin/zeek",
                            IMG["zeek"], "-C", "-r", "/input.pcap",
                            "/usr/local/zeek/share/zeek/site/local.zeek", *pol], capture_output=True, text=True, timeout=300)
            nl = tmp / "notice.log"
            if nl.is_file():
                for ln in nl.read_text(errors="replace").splitlines():
                    if ln.startswith("#"):
                        continue
                    m = NOTICE_RE.search(ln)
                    if m and m.group(1) in TARGET_NOTICES:
                        counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return counts


def main() -> int:
    pcaps = sorted(CAMP.rglob("*.pcap"))
    OUTDIR.mkdir(parents=True, exist_ok=True)
    rows = []
    for i, pcap in enumerate(pcaps, 1):
        svc = pcap.relative_to(CAMP).parts[0]
        dur = duration_s(pcap)
        rec = {"service": svc, "capture": pcap.name, "duration_s": round(dur, 2)}
        fired = {}
        for engine in ("snort", "suricata", "zeek"):
            for rule_id, n in run_engine(engine, pcap).items():
                fired[f"{engine}:{rule_id}"] = n
        rec["fp_total"] = sum(fired.values())
        rec["regras_disparadas"] = "; ".join(f"{k}={v}" for k, v in sorted(fired.items())) or "nenhuma"
        rows.append(rec)
        print(f"[{i}/{len(pcaps)}] {svc}/{pcap.name}  dur={dur:.1f}s  FP={rec['fp_total']}  {rec['regras_disparadas']}", flush=True)
    out = OUTDIR / "fp_infra_por_caso.csv"
    with out.open("w", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=["service", "capture", "duration_s", "fp_total", "regras_disparadas"],
                           lineterminator="\n")
        w.writeheader(); w.writerows(rows)
    print(f"\nOK: {len(rows)} capturas -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
