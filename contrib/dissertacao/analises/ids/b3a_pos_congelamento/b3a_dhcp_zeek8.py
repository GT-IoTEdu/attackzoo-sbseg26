#!/usr/bin/env python3
"""TF-B3a — verificação após o congelamento (pré-registro: protocolo/criterio_dhcp_zeek8_b3a.md).

Parte A: condição GT + regras novas CONGELADAS (coletar_fp_infra.run_engine, sem alteração) nas 10 capturas da
         exaustão DHCP corrigida (F2): regra 9903001 (Snort, Suricata) e B7_Net::DHCP_Starvation (Zeek).
Parte B: Zeek com as políticas congeladas + o porte (b7-network-dhcp-zeek8.zeek) nas 10 capturas de ataque e nas
         288 benignas: B7_Net::DHCP_Starvation.
Nada nos arquivos congelados é alterado; o porte não é aplicado à campanha canônica.
Saídas: resultados_b3a.csv e RESULTADO_B3A.md nesta pasta.
Uso:  python3 -u b3a_dhcp_zeek8.py
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
IDS = HERE.parent
ROOT = IDS.parents[1]                     # dissertacao/
sys.path.insert(0, str(IDS))
import coletar_fp_infra as fp  # noqa: E402

PRE_REG = ROOT / "protocolo" / "criterio_dhcp_zeek8_b3a.md"
PORTE = HERE / "b7-network-dhcp-zeek8.zeek"
CLUSTER_UFRGS = ROOT / "artefatos" / "cluster_ufrgs" / "execucoes"
EXP = ROOT.parent / "attackzoo-sbseg26" / "experiments"
OUT_CSV = HERE / "resultados_b3a.csv"
OUT_MD = HERE / "RESULTADO_B3A.md"
NOTICE = "B7_Net::DHCP_Starvation"


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def ataques() -> list[tuple[str, Path]]:
    out = []
    for r in range(1, 6):
        out.append((f"f2-docker-r{r}", CLUSTER_UFRGS / "braco_docker_l2" / "ufrgs-l2-go-go-dhcp" / f"r{r}" / "alvo-dhcp" /
                    "alvo-dhcp-0_capture" / "alvo-dhcp.pcap"))
    for r in range(1, 6):
        out.append((f"f2-cluster-r{r}", CLUSTER_UFRGS / "braco_ufrgs_l2" / "ufrgs-l2-go-go-dhcp" / "mesmo-no" / f"r{r}" /
                    "alvo-dhcp" / "alvo-dhcp-0_capture" / "alvo-dhcp.pcap"))
    return out


def benignas() -> list[tuple[str, Path]]:
    out = []
    for camp in ("benign_infra", "benign_infra_dns", "benign_135", "benign_135_dns", "benign_trex"):
        for p in sorted((EXP / camp).rglob("*.pcap")):
            out.append((f"{camp}/{p.relative_to(EXP / camp)}", p))
    return out


def zeek_porte(pcap: Path) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="b3a_")); tmp.chmod(0o777)
    try:
        pol = [f"/b7/{p}" for p in fp.ZEEK_POLICIES] + ["/b3a/" + PORTE.name]
        subprocess.run(["docker", "run", "--rm", "-v", f"{pcap.resolve()}:/input.pcap:ro", "-v", f"{fp.B7DIR}:/b7:ro",
                        "-v", f"{HERE}:/b3a:ro", "-v", f"{tmp}:/out", "--workdir", "/out",
                        "--entrypoint", "/usr/local/zeek/bin/zeek", fp.IMG["zeek"], "-C", "-r", "/input.pcap",
                        "/usr/local/zeek/share/zeek/site/local.zeek", *pol],
                       capture_output=True, text=True, timeout=600)
        nl = tmp / "notice.log"
        if not nl.is_file():
            return 0
        return sum(1 for ln in nl.read_text(errors="replace").splitlines()
                   if not ln.startswith("#") and NOTICE in ln)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    amb = {"inicio": dt.datetime.now().isoformat(), "pre_registro_sha256": sha(PRE_REG),
           "porte_sha256": sha(PORTE), "b7_network_zeek_sha256": sha(fp.B7DIR / "b7-network.zeek"),
           "b7_suricata_rules_sha256": sha(fp.SURI_RULES), "b7_snort_rules_sha256": sha(fp.SNORT_RULES),
           "script_sha256": sha(Path(__file__))}
    print(json.dumps(amb), flush=True)
    rows = []
    for nome, p in ataques():
        if not p.is_file():
            rows.append({"parte": "A+B", "caso": nome, "erro": "pcap ausente"}); continue
        rec = {"parte": "A+B", "tipo": "ataque", "caso": nome}
        for eng in ("snort", "suricata", "zeek"):
            c = fp.run_engine(eng, p.resolve())
            if eng == "zeek":
                rec["A_zeek_dhcp_congelada"] = c.get(NOTICE, 0)
            else:
                rec[f"A_{eng}_9903001"] = c.get("9903001", 0)
        rec["B_zeek_dhcp_porte"] = zeek_porte(p)
        rows.append(rec)
        print(json.dumps(rec), flush=True)
    for nome, p in benignas():
        rec = {"parte": "B", "tipo": "benigno", "caso": nome, "B_zeek_dhcp_porte": zeek_porte(p)}
        rows.append(rec)
        if rec["B_zeek_dhcp_porte"]:
            print("FP:", json.dumps(rec), flush=True)
    cols = list(dict.fromkeys(k for r in rows for k in r))
    with OUT_CSV.open("w", newline="") as h:
        w = csv.DictWriter(h, fieldnames=cols, lineterminator="\n")
        w.writeheader(); w.writerows(rows)
    atk = [r for r in rows if r.get("tipo") == "ataque"]
    ben = [r for r in rows if r.get("tipo") == "benigno"]
    n = len(atk)
    p1 = all(r["A_snort_9903001"] > 0 and r["A_suricata_9903001"] > 0 for r in atk) and n == 10
    p2 = all(r["A_zeek_dhcp_congelada"] == 0 for r in atk) and n == 10
    p3 = all(r["B_zeek_dhcp_porte"] > 0 for r in atk) and n == 10
    fps = [r for r in ben if r["B_zeek_dhcp_porte"] > 0]
    p4 = not fps and len(ben) == 288
    ver = lambda ok: "confirmada" if ok else "refutada"  # noqa: E731
    md = ["# TF-B3a — política DHCP do Zeek 8 e regra 9903001 sobre a exaustão DHCP corrigida (resultado)", "",
          "> Gerado por `b3a_dhcp_zeek8.py`. Pré-registro: `protocolo/criterio_dhcp_zeek8_b3a.md` "
          f"(SHA-256 `{amb['pre_registro_sha256'][:16]}…`). Verificação após o congelamento: nenhum número da QP5 muda.",
          "", f"- Arquivos congelados conferidos por hash (b7-network.zeek `{amb['b7_network_zeek_sha256'][:12]}…`); "
          f"porte `{amb['porte_sha256'][:12]}…`.",
          f"- **P1** (9903001 dispara nas 10 capturas, Snort e Suricata): {ver(p1)}",
          f"- **P2** (política congelada do Zeek inerte nas 10): {ver(p2)}",
          f"- **P3** (porte dispara nas 10): {ver(p3)}",
          f"- **P4** (porte sem falso positivo nas 288 benignas): {ver(p4)}"
          + (f" — FP em: {[r['caso'] for r in fps]}" if fps else ""), "",
          "| Captura de ataque | Snort 9903001 | Suricata 9903001 | Zeek congelada | Zeek com porte |",
          "|---|---|---|---|---|"]
    for r in atk:
        md.append(f"| {r['caso']} | {r['A_snort_9903001']} | {r['A_suricata_9903001']} | "
                  f"{r['A_zeek_dhcp_congelada']} | {r['B_zeek_dhcp_porte']} |")
    por_camp = {}
    for r in ben:
        k = r["caso"].split("/")[0]
        por_camp.setdefault(k, [0, 0])
        por_camp[k][0] += 1
        por_camp[k][1] += r["B_zeek_dhcp_porte"] > 0
    md += ["", "| Campanha benigna | Capturas | Com `B7_Net::DHCP_Starvation` (porte) |", "|---|---|---|"]
    md += [f"| {k} | {v[0]} | {v[1]} |" for k, v in por_camp.items()]
    md += ["", "Contagens: alertas da regra (Snort/Suricata) e notificações (Zeek) por captura.", "",
           "## Interpretação", "", "_A redigir após a leitura dos dados._", ""]
    OUT_MD.write_text("\n".join(md))
    print("B3A_FIM", json.dumps({"P1": p1, "P2": p2, "P3": p3, "P4": p4}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
