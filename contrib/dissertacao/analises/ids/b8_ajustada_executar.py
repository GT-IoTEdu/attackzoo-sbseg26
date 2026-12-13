#!/usr/bin/env python3
"""Condição ajustada (institucional + B7) sobre run04/run05 — ganho de cobertura.

Pré-registro: protocolo/criterio_ganho_ajustada_run05.md (fixado antes desta execução).

Reutiliza `executar_matriz_ids_b2.py` sem alterá-lo: importa o módulo e substitui, só nesta
execução, `pilot.build_command` por uma versão que acrescenta as regras B7 congeladas ao comando
institucional (Suricata `-s`, Snort `-R`, Zeek com as políticas B7 após local.zeek). Todo o resto
(inspeção de PCAP com SHA-256, conversão SLL2->Ethernet só para o Snort, validação de saída,
retomada) é o mesmo mecanismo do B5.

Também gera `mapeamento_ajustada_b7_v1.json` = mapeamento confirmatório + créditos B7, cada um
apenas ao ataque-alvo declarado (tabela do pré-registro).

Uso (desassistido):
  cd dissertacao/analises/ids
  nohup python3 -u -B b8_ajustada_executar.py > execucoes/b8_ajustada.log 2>&1 &
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

IDS = Path(__file__).resolve().parent
B7DIR = IDS / "b7_regras_novas"
ENV = IDS / "ambiente_ids_institucional_clean_v1.json"
OUT = IDS / "execucoes" / "b8_ajustada_matriz"
MAP_IN = IDS / "mapeamento_confirmatorio_v1.json"
MAP_OUT = IDS / "mapeamento_ajustada_b7_v1.json"
AGG_ESPERADO = "d942717a42f3e6de411f8c39f4e9509d1332be1eac2eacc146da143709f82f71"
ZEEK_POLICIES = ["b7-web.zeek", "b7-dos.zeek", "b7-network.zeek", "b7-reconnaissance.zeek", "b7-iot.zeek"]

ALVOS = {
    "php_lfi_enumeration": (["9901001", "9901002"], ["B7_Web::LFI_Attempt"]),
    "web_dir_enumeration": (["9901003", "9901004"], ["B7_Web::Dir_Enumeration"]),
    "dos_http_simple": (["9902001"], ["B7_DoS::HTTP_Conn_Flood"]),
    "dos_http_slowloris": ([], ["B7_DoS::Slowloris"]),
    "net_arp_spoof": ([], ["B7_Net::ARP_Spoof"]),
    "net_dhcp_starvation": (["9903001"], ["B7_Net::DHCP_Starvation"]),
    "iot_xrce_dds_discovery_poison": (["9904001"], ["B7_IoT::XRCE_Discovery_Poison"]),
    "iot_zenoh_pico_memory_exhaustion": (["9904002", "9904003"], ["B7_IoT::Zenoh_Memory_Exhaustion"]),
    "recon_port_scanner_tcp": (["9905001"], ["B7_Recon::Port_Scan_TCP"]),
    "recon_port_scanner_os": (["9905002", "9905003"], ["B7_Recon::Port_Scan_OS"]),
    "exf_dns_tunneling": (["9906001"], []),
    "exf_icmp_tunnel": ([], []),
    "bf_ssh": (["9907001"], []),
    "bf_telnet": (["9907002"], []),
}


def conferir_congelamento() -> None:
    m = json.loads((B7DIR / "MANIFESTO_B7.json").read_text())
    if m.get("aggregate_sha256") != AGG_ESPERADO:
        sys.exit("ABORTA: hash agregado do manifesto B7 difere do pré-registrado")
    for f in m["files"]:
        h = hashlib.sha256((B7DIR / f["file"]).read_bytes()).hexdigest()
        if h != f["sha256"]:
            sys.exit(f"ABORTA: {f['file']} difere do manifesto congelado")


def gerar_mapeamento() -> None:
    base = json.loads(MAP_IN.read_text())
    base["mapping_id"] = "semantic_mapping_ajustada_b7_v1"
    base["derived_from"] = base.get("mapping_id_original", "semantic_mapping_confirmatory_v1")
    base["created_on"] = "2026-12-06"
    base["note_b7"] = ("Mapeamento confirmatório v1 inalterado + créditos B7 (specific_detection) apenas "
                       "ao ataque-alvo declarado; ver protocolo/criterio_ganho_ajustada_run05.md")
    extra = []
    for ataque, (sids, notices) in ALVOS.items():
        for sid in sids:
            for eng in ("snort", "suricata"):
                extra.append({"attack_id": ataque, "engine": eng, "signature": f"1:{sid}",
                              "outcome": "specific_detection", "source": "B7"})
        for n in notices:
            extra.append({"attack_id": ataque, "engine": "zeek", "signature": n,
                          "outcome": "specific_detection", "source": "B7"})
    base["mappings"] = list(base["mappings"]) + extra
    MAP_OUT.write_text(json.dumps(base, indent=2, ensure_ascii=False) + "\n")
    print(f"mapeamento: {len(extra)} créditos B7 acrescentados -> {MAP_OUT.name}")


def main() -> int:
    conferir_congelamento()
    gerar_mapeamento()
    spec = importlib.util.spec_from_file_location("matriz_b2", IDS / "executar_matriz_ids_b2.py")
    matriz = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(matriz)  # type: ignore[union-attr]
    pilot = matriz.pilot
    original = pilot.build_command

    def build_command_ajustada(engine, image, input_pcap, engine_output, environment, container_name):
        cmd = original(engine, image, input_pcap, engine_output, environment, container_name)
        cmd[2:2] = ["-v", f"{B7DIR}:/b7:ro"]  # logo após "docker run"
        if engine == "suricata":
            cmd += ["-s", "/b7/b7_todas.rules"]
        elif engine == "snort":
            cmd += ["-R", "/b7/b7_snort.rules"]
        elif engine == "zeek":
            cmd += [f"/b7/{p}" for p in ZEEK_POLICIES]
        return cmd

    pilot.build_command = build_command_ajustada
    argv = ["--environment-file", str(ENV), "--output-dir", str(OUT),
            "--levels", "L0", "L1", "L2", "L3", "--runs", "run04", "run05"]
    for a in ALVOS:
        argv += ["--attack", a]
    argv += sys.argv[1:]
    return matriz.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
