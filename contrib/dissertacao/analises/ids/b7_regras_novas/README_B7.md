# B7 — Regras novas (CONGELADO v1.1 — ver `MANIFESTO_B7.json`)

Regras/políticas novas para os 14 ataques selecionados no B6 (2/família), desenvolvidas
**somente em run01–run03** (conjunto de desenvolvimento). Fundadas no tráfego real (tshark sobre
run01–03) e guiadas pela intenção das regras GT (descrição interna, não publicada aqui porque deriva do conjunto
institucional de regras, que é privado).

**Estado: congelado (v1.1, 2026-11-08).** Revisadas pelo autor e regressadas contra tráfego benigno:
B8 (9 serviços de aplicação, 135 casos) = 0 FP após uma correção única (perfil SSH); e campanha
benigna de infraestrutura (DNS/DHCP/ARP) = 0 FP após a correção da política `B7_Net::ARP_Spoof`
(remoção do gatilho por MAC localmente-administrado — ver `../FP_INFRA_RESULTADO.md`). O conjunto e
seus hashes estão fixados em `MANIFESTO_B7.json` (regenerável por `gerar_manifesto_b7.py`).

## Convenções (seguem o padrão GT)
- Snort/Suricata: `.rules` com `msg`, `flow`, `content`/`http_*`, `detection_filter`, `classtype`, `sid`, `rev`.
- Zeek: política em `.zeek` declarando `redef enum Notice::Type += { ... }` e gerando `NOTICE` nomeado.
- Comentário acima de cada regra: ataque-alvo, sinal discriminante observado no tráfego, limiar e sua justificativa.

## Faixa de SID reservada para o B7: 9900000+ (livre; GT usa até 94xxxxx)
Blocos por família:
| família | bloco SID | Zeek module |
|---|---|---|
| web_application | 9901xxx | `B7_Web` |
| denial_of_service | 9902xxx | `B7_DoS` |
| network_interception | 9903xxx | `B7_Net` |
| iot_protocol | 9904xxx | `B7_IoT` |
| reconnaissance | 9905xxx | `B7_Recon` |
| exfiltration | 9906xxx | `B7_Exfil` |
| remote_access_brute_force | 9907xxx | `B7_BF` |

## 14 alvos (confirmados)
1. web: `php_lfi_enumeration`, `web_dir_enumeration` (c2)
2. dos: `dos_http_simple`, `dos_http_slowloris` (c2)
3. network: `net_arp_spoof` (c2), `net_dhcp_starvation` (c3 ajuste de limiar)
4. iot: `iot_xrce_dds_discovery_poison`, `iot_zenoh_pico_memory_exhaustion` (c3 predicado)
5. reconnaissance: `recon_port_scanner_os`, `recon_port_scanner_tcp` (c4 precisar)
6. exfiltration: `exf_icmp_tunnel` (c4), `exf_dns_tunneling`→específico
7. remote_access_brute_force: `bf_ssh`→específico, `bf_telnet`→específico

## Estado (preenchido conforme as famílias saem)
- [x] web_application — `b7-web.rules` (sids 9901001-04) + `b7-web.zeek` (B7_Web::LFI_Attempt, Dir_Enumeration)
- [x] denial_of_service — `b7-dos.rules` (9902001-03) + `b7-dos.zeek` (B7_DoS::HTTP_Conn_Flood, Slowloris)
- [x] network_interception — `b7-network.rules` (9903001 DHCP; ARP via preproc/Zeek) + `b7-network.zeek` (B7_Net::ARP_Spoof, DHCP_Starvation)
- [x] iot_protocol — `b7-iot.rules` (9904001-03) + `b7-iot.zeek` + `b7-iot.sig` (XRCE "uxrce_probe_"; Zenoh 0x20)
- [x] reconnaissance — `b7-reconnaissance.rules` (9905001-03) + `b7-reconnaissance.zeek` (portas distintas por origem)
- [x] exfiltration — `b7-exfiltration.rules` (9906001 DNS hex; icmp_tunnel = limitação de captura, sem regra)
- [x] remote_access_brute_force — `b7-brute_force.rules` (9907001 SSH 22/2222; 9907002 Telnet 23/2323)

## Achados de validação que alteram o escopo (para a redação do B7/B8)
- `exf_icmp_tunnel`: SEM ICMP na captura (tráfego é TCP:2222) — perna ICMP do túnel fora do segmento monitorado → não assinaturável; limitação de captura (como L2/STP/CDP/MLD).
- `net_arp_spoof`, `recon_port_scanner_*`, `net_dhcp_starvation` (contagem de MAC): sinais que Snort/Suricata não expressam por `detection_filter` (ARP, portas/chaddr distintos) → detecção vai para Zeek; registrar como limitação de expressividade do motor.
- `iot_zenoh_pico_memory_exhaustion`: regra GT correta no predicado, mas `dsize:>60000` não casa datagrama jumbo FRAGMENTADO → fix robusto (marcador 0x20 + taxa) + garantir defrag de IP.
- `iot_xrce_dds_discovery_poison`: GT mira "RTPS"; tráfego é Micro-XRCE ("uxrce_probe_").
- `bf_telnet`: alvo real é porta 2323 (não 23).
