# Matriz de elegibilidade do NTLFlowLyzer

**Gerada em:** 2026-08-21T16:31:43+00:00  
**Corpus:** `all_5runs_4levels`  
**Dados observacionais:** somente `L1/run01`, `run02` e `run03`; `run04` e `run05` não foram acessados.

## Síntese

- Elegíveis IPv4/TCP: **23**
- Representação parcial: **4**
- Não elegíveis: **33**
- Revisão manual pendente: **0**
- Exceções observacionais documentadas: **3**

A decisão primária deriva da implementação do ataque. A observação dos CSVs TShark na fase adversarial é uma validação independente e não substitui a semântica declarada pelo gerador.

## Matriz

| Ataque | Protocolos adversariais | Classe | Validação em desenvolvimento | Recomendação |
|---|---|---|---:|---|
| `bf_ssh` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `bf_telnet` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `dos_fin_flood` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `dos_http_simple` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `dos_http_slowloris` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `dos_icmp_flood` | IPv4 / ICMP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `dos_psh_flood` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `dos_rst_flood` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `dos_syn_flood` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `dos_udp_flood` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `exf_dns_tunneling` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `exf_icmp_tunnel` | IPv4 / ICMP | não elegível | 0/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_coap_get_flood` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_coap_resource_exhaustion` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_coap_response_fuzz` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_coap_token_collision` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_mqtt_bruteforce` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `iot_mqtt_lwt_abuse` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `iot_mqtt_publisher` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `iot_mqtt_qos_amplification` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `iot_xrce_dds_discovery_poison` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_xrce_dds_entity_flood` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_xrce_dds_fragment_abuse` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_xrce_dds_malformed_inject` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_xrce_dds_session_hijack` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_xrce_dds_time_desync` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_xrce_dds_udp_dos` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_zenoh_pico_fragments_reassembly` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_zenoh_pico_keepalive_flood` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_zenoh_pico_memory_exhaustion` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_zenoh_pico_proto_fuzzer` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_zenoh_pico_sequence_exhaustion` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `iot_zenoh_pico_timestamp_mess` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `net_arp_spoof` | L2 / ARP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `net_cdp_table_flood` | L2 / CDP | não elegível | 1/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `net_dhcp_starvation` | IPv4/L2 / UDP+DHCP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `net_ipv6_mld_flood` | IPv6 / ICMPv6+MLD | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `net_ipv6_ns_flood` | IPv6 / ICMPv6+NS | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `net_ipv6_ra_flood` | IPv6 / ICMPv6+RA | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `net_stp_conf_flood` | L2 / STP | não elegível | 0/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `net_stp_tcn_flood` | L2 / STP | não elegível | 0/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `php_lfi_enumeration` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `recon_arp_scan` | L2 / ARP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `recon_ping_sweep` | IPv4 / ICMP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `recon_port_scanner_aggressive` | IPv4 / TCP+UDP+ICMP | parcial | 3/3 | Não reextrair em escala antes de definir filtro e interpretação específicos. |
| `recon_port_scanner_os` | IPv4 / TCP+UDP+ICMP | parcial | 3/3 | Não reextrair em escala antes de definir filtro e interpretação específicos. |
| `recon_port_scanner_tcp` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `recon_port_scanner_udp` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `recon_port_scanner_vuln` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `recon_smb_enum` | IPv4 / TCP+UDP | parcial | 3/3 | Não reextrair em escala antes de definir filtro e interpretação específicos. |
| `recon_snmp_scanner` | IPv4 / UDP | não elegível | 3/3 | Excluir da trilha NTLFlowLyzer; manter TShark/Scapy. |
| `web_dir_enumeration` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `web_https_heartbleed` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `web_idor_path_traversal` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `web_idor_url_parameter` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `web_post_bruteforce` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `web_simple_scanner` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `web_sql_injection` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |
| `web_wide_scanner` | IPv4 / TCP+UDP | parcial | 3/3 | Não reextrair em escala antes de definir filtro e interpretação específicos. |
| `web_xss_scanner` | IPv4 / TCP | elegível | 3/3 | Incluir no piloto de reextração IPv4/TCP. |

## Exceções observacionais documentadas

- `exf_icmp_tunnel`: O BPF 'port 2222' da campanha excluiu o ICMP externo; os PCAPs conservam apenas o SSH/TCP local.
- `net_stp_conf_flood`: Nenhum quadro STP foi encontrado nos PCAPs L1/run01-run03, embora o BPF fosse 'stp or port 8080'.
- `net_stp_tcn_flood`: Nenhum quadro STP foi encontrado nos PCAPs L1/run01-run03, embora o BPF fosse 'stp or port 8080'.

## Critério de uso

Somente a classe **elegível** deve entrar no próximo piloto de reextração. A classe **parcial** exige filtro e interpretação específicos; a classe **não elegível** permanece representada apenas pelas trilhas TShark e Scapy.
