#!/usr/bin/env python3
"""Gera o SUPLEMENTO DE REVISAO ZEEK: as 33 assinaturas de notice que o gerador
original havia perdido (bug de parse de comentario '##' no enum Notice::Type) e
que, portanto, nao estavam no mapeamento_proposto_revisado.csv do Leonardo.

Cada linha ja vem com SUGESTAO (sugerido_attack_id + sugerido_outcome +
observacao com a evidencia de runtime), espelhando as decisoes que o Leonardo
tomou nas regras snort/suricata analogas. O Leonardo so confirma (deixa em
branco) ou corrige (preenche attack_id_corrigido / outcome_corrigido).

Formato de revisao identico ao mapeamento_proposto_revisado.csv.
Saida: mapeamento_zeek_suplementar.csv
"""
from __future__ import annotations
import csv
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REGEN = SCRIPT_DIR / "mapeamento_proposto.csv"            # regen COM a correcao do bug
USER = SCRIPT_DIR / "mapeamento_proposto_revisado.csv"
OUT = SCRIPT_DIR / "mapeamento_zeek_suplementar.csv"

# sugestao por assinatura: (attack_id, outcome, observacao)
S = "specific_detection"
G = "generic_semantically_related_detection"
U = "unrelated"
SUG = {
 "Heartbleed::SSL_Heartbleed_Request":  ("web_https_heartbleed", S, "Evento nativo ssl_heartbeat; dispara 3000x em web_https_heartbleed. Deteccao especifica."),
 "Heartbleed::SSL_Heartbleed_Response": ("web_https_heartbleed", S, "Resposta heartbeat grande (vazamento); 3000x em web_https_heartbleed. Especifica."),
 "Heartbleed::SSL_Heartbleed_Flood":    ("web_https_heartbleed", S, "10+ heartbeats/min; dispara em web_https_heartbleed. Especifica."),
 "DHCPStarvation::DHCP_Discover_Flood": ("net_dhcp_starvation", S, "Flood de DHCP Discover; especifica do starvation. (nao disparou na amostra run01)"),
 "DHCPStarvation::DHCP_MAC_Spoofing":   ("net_dhcp_starvation", S, "MAC spoofing do starvation DHCP. (nao disparou na amostra run01)"),
 "ICMP::ICMPAddressScan":    ("recon_ping_sweep", S, "Varredura de enderecos ICMP = ping sweep. (nao disparou na amostra run01)"),
 "ICMP::ICMPConnectionPair": ("recon_ping_sweep", G, "Heuristica de pares de conexao ICMP; relacionada ao sweep. (nao disparou na amostra)"),
 "PortScan::Aggressive_Port_Scan": ("recon_port_scanner_aggressive", G, "Dispara em varios recon_port_scanner_*; generico (como vc marcou o aggressive no snort)."),
 "PortScan::OS_Fingerprint":       ("recon_port_scanner_os", S, "Fingerprint de OS; especifica. (nao disparou na amostra run01)"),
 "PortScan::TCP_Invalid_Flags":    ("recon_port_scanner_tcp", G, "Flags TCP invalidas (scan tecnicas); generico. (nao disparou na amostra)"),
 "PortScan::UDP_Sensitive_Port_Probe": ("recon_port_scanner_udp", G, "Sondagem UDP; dispara em recon_snmp_scanner e port_scanner_udp. Generico."),
 "PortScan::HTTP_Scanner_UA":      ("web_simple_scanner", G, "UA de scanner HTTP; dispara em varios web/recon. Generico."),
 "PortScan::RST_Flood_Outbound":   ("recon_port_scanner_tcp", U, "Heuristica de RST outbound; nao e deteccao de scan nem disparou. Sugiro unrelated."),
 "WebScannerDetector::Web_Simple_Scanner_Rate": ("web_simple_scanner", G, "Baseada em taxa; dispara em varios ataques web. Generico."),
 "WebScannerDetector::Web_Simple_Scanner_UA":   ("web_simple_scanner", S, "UA de scanner simples; especifica. (nao disparou na amostra run01)"),
 "WebScannerDetector::Web_Wide_Scanner":        ("web_wide_scanner", S, "Scanner amplo; especifica. (nao disparou na amostra run01)"),
 "BruteForce::SSH_Brute_Force":  ("bf_ssh", S, "Dispara em bf_ssh (especifica); tambem em exf_icmp_tunnel (trafego SSH incidental) - se incomodar, rebaixe p/ generic."),
 "BruteForce::Generic_Brute_Force": ("bf_telnet", G, "Principal em bf_telnet (80x); tambem em recon. Generico."),
 "BruteForce::HTTP_Brute_Force": ("bf_ssh", U, "Nao ha brute-force HTTP no testbed; so aparece em recon_port_scanner_vuln. Sugiro unrelated."),
 "BruteForce::FTP_Brute_Force":  ("bf_ssh", U, "Nao ha brute-force FTP no testbed; nao disparou. Sugiro unrelated."),
 "BruteForce::Successful_After_Failures": ("bf_ssh", G, "Heuristica de sucesso pos-falhas; relacionada a brute force. (nao disparou na amostra)"),
}
# zenoh: todos especificos do respectivo ataque
ZEN = {
 "Zenoh_Fragment_Bomb": "iot_zenoh_pico_fragments_reassembly",
 "Zenoh_Keepalive_Flood": "iot_zenoh_pico_keepalive_flood",
 "Zenoh_Memory_Exhaustion": "iot_zenoh_pico_memory_exhaustion",
 "Zenoh_Proto_Fuzzer": "iot_zenoh_pico_proto_fuzzer",
 "Zenoh_Sequence_Exhaustion": "iot_zenoh_pico_sequence_exhaustion",
 "Zenoh_Timestamp_Manipulation": "iot_zenoh_pico_timestamp_mess",
}
for mod, aid in ZEN.items():
    for suffix in ("Attack", "Flood", "Volume", "Overflow", "Underflow"):
        SUG.setdefault(f"{mod}::{mod}_{suffix}",
                       (aid, S, f"Detector Zeek dedicado; dispara limpo em {aid}. Especifica."))
# Proto_Fuzzer_Underflow tambem em keepalive -> nota extra
if "Zenoh_Proto_Fuzzer::Zenoh_Proto_Fuzzer_Underflow" in SUG:
    a, o, _ = SUG["Zenoh_Proto_Fuzzer::Zenoh_Proto_Fuzzer_Underflow"]
    SUG["Zenoh_Proto_Fuzzer::Zenoh_Proto_Fuzzer_Underflow"] = (a, o, "Dispara em proto_fuzzer e tambem em keepalive_flood; se preferir, marque generic.")


def main() -> int:
    user_sigs = {r["signature"] for r in csv.DictReader(USER.open(encoding="utf-8")) if r["engine"] == "zeek"}
    regen = [r for r in csv.DictReader(REGEN.open(encoding="utf-8")) if r["engine"] == "zeek"]
    new = [r for r in regen if r["signature"] not in user_sigs]

    cols = ["engine", "gt_file", "signature", "msg_ou_notice",
            "sugerido_attack_id", "sugerido_outcome", "sugerido_observacao",
            "attack_id_corrigido", "outcome_corrigido", "observacao"]
    out_rows = []
    sem_sug = []
    for r in sorted(new, key=lambda x: (x["gt_file"], x["signature"])):
        sig = r["signature"]
        mod = sig.split("::")[0]
        if sig in SUG:
            aid, out, obs = SUG[sig]
        elif mod in ZEN:                      # qualquer notice Zenoh -> especifica do seu ataque
            aid, out, obs = ZEN[mod], S, f"Detector Zeek dedicado; especifica de {ZEN[mod]}."
        else:
            aid, out, obs = r["proposto_attack_id"], "", "SEM SUGESTAO - revisar"
            sem_sug.append(sig)
        out_rows.append({"engine": "zeek", "gt_file": r["gt_file"], "signature": sig,
                         "msg_ou_notice": r["msg_ou_notice"],
                         "sugerido_attack_id": aid, "sugerido_outcome": out, "sugerido_observacao": obs,
                         "attack_id_corrigido": "", "outcome_corrigido": "", "observacao": ""})
    with OUT.open("w", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=cols, lineterminator="\n")
        w.writeheader(); w.writerows(out_rows)
    print(f"novas assinaturas zeek: {len(out_rows)}")
    import collections
    c = collections.Counter(r["sugerido_outcome"] for r in out_rows)
    print("sugestao de outcome:", dict(c))
    if sem_sug:
        print("SEM SUGESTAO (revisar manualmente):", sem_sug)
    print(f"-> {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
