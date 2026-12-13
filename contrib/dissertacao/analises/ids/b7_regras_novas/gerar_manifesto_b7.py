#!/usr/bin/env python3
"""Gera o manifesto de congelamento do conjunto B7 (regras/politicas novas).

Congela por CONTEUDO (SHA-256 de cada arquivo de regra + hash agregado), com versao,
changelog e inventario com o status de FP de cada regra. Reexecutavel: recomputa os
hashes a partir dos arquivos atuais. Saida: MANIFESTO_B7.json.
"""
from __future__ import annotations
import hashlib, json, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERSION = "1.1"
DATE = "2026-11-08"
# arquivos de regra/politica que compoem o conjunto congelado (exclui docs e este script)
EXTS = (".rules", ".zeek", ".sig")

CHANGELOG = [
    {"version": "1.0", "date": "2026-11-04",
     "note": "14 regras/politicas novas (2/familia), desenvolvidas em run01-03; "
             "regressao benigna B8 = 0 FP nos 9 servicos de aplicacao (135 casos); "
             "correcao unica do perfil SSH (recalibracao)."},
    {"version": "1.1", "date": "2026-11-08",
     "note": "Correcao da politica Zeek B7_Net::ARP_Spoof (b7-network.zeek): removido o gatilho "
             "por MAC localmente-administrado (FP estrutural em ambientes Docker/VM/nuvem, que usam "
             "MAC LA; medido em FP_INFRA_RESULTADO.md), mantido o gatilho de >=3 IPs distintos->alvo. "
             "Re-execucao: benigno 0 FP; net_arp_spoof detectado 15/15 (L1-L3 x run01-05). "
             "Campanha benigna de infraestrutura confirmou 0 FP tambem p/ 9906001 (DNS) e 9903001 (DHCP)."},
]

# inventario (regra -> status) consolidado de B8 + FP_infra
INVENTORY_NOTE = {
    "snort/suricata SID 9901-9907xxx": "regressao B8: 0 FP em 135 casos benignos de aplicacao (MANTER).",
    "9906001 (DNS tunneling) / 9903001 (DHCP starvation)": "FP_infra: 0 FP em trafego benigno de DNS/DHCP (MANTER).",
    "B7_Net::ARP_Spoof (zeek)": "corrigida v1.1: 0 FP benigno, deteccao 15/15 do net_arp_spoof.",
    "B7_Net::DHCP_Starvation (zeek)": "INERTE: evento dhcp_message comentado (incompat. Zeek 8.2.2); requer port da API.",
}


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> int:
    files = sorted(p for p in HERE.iterdir() if p.suffix in EXTS and p.is_file())
    entries = [{"file": p.name, "bytes": p.stat().st_size, "sha256": sha(p)} for p in files]
    # hash agregado canonico (ordenado por nome)
    agg = hashlib.sha256()
    for e in entries:
        agg.update(f"{e['file']}\0{e['bytes']}\0{e['sha256']}\n".encode())
    manifest = {
        "artifact": "conjunto_b7_regras_novas",
        "version": VERSION,
        "frozen_on": DATE,
        "engines": ["snort 3.10.0.0", "suricata 8.0.6", "zeek 8.2.2"],
        "sid_range": "9900000+ (blocos por familia; ver README_B7.md)",
        "provenance": "desenvolvido em run01-03; regressao B8 (aplicacao) + FP_infra (infraestrutura)",
        "file_count": len(entries),
        "aggregate_sha256": agg.hexdigest(),
        "files": entries,
        "changelog": CHANGELOG,
        "fp_status": INVENTORY_NOTE,
        "generated_by": "gerar_manifesto_b7.py",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    }
    out = HERE / "MANIFESTO_B7.json"
    out.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    print(f"OK: B7 v{VERSION} congelado -> {out.name}")
    print(f"  {len(entries)} arquivos | hash agregado: {agg.hexdigest()}")
    for e in entries:
        print(f"    {e['sha256'][:12]}  {e['file']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
