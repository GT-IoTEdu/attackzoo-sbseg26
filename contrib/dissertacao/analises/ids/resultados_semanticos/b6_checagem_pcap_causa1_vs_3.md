# B6 — Checagem PCAP: causa 1 (sem tráfego) vs causa 3 (regra não acionada)

**Método:** para cada ataque classificado como causa 3 na primeira passada (regra
existe + 0 eventos na janela + pacotes>0), contei os **frames característicos do
ataque** na janela do ataque (e no PCAP inteiro) com `tshark`, nas capturas do B5.
Se há tráfego característico porém abaixo do limiar/predicado da regra → **causa 3**.
Se não há tráfego característico na captura → **causa 1**.

Capturas em `attackzoo-sbseg26/experiments/all_5runs_4levels/<attack>/.../http-*.pcap`
(encapsulamento SLL/Linux cooked, rede Docker bridge).

## Resultado

| ataque | filtro característico | frames (L3 / L1) | veredito | observação |
|---|---|---|---|---|
| net_dhcp_starvation | `bootp` (DHCP) | 16 / 2 | **causa 3** | regra exige 150/10s; tráfego muito abaixo do limiar |
| iot_xrce_dds_discovery_poison | `udp.port 8888/7400` | 60 / 60 | **causa 3** | tráfego XRCE presente; predicado da regra não casa o executor |
| iot_xrce_dds_fragment_abuse | `udp.port 8888/7400` | 96 / 93 | **causa 3** | idem |
| iot_xrce_dds_session_hijack | `udp.port 8888/7400` | 214 / 216 | **causa 3** | idem |
| iot_zenoh_pico_memory_exhaustion | `udp.port 7447` | 7646 / 7558 | **causa 3** | tráfego Zenoh abundante; predicado não casa |
| **net_ipv6_mld_flood** | `icmpv6 MLD (130/131/132/143)` | **0 / 0** | **causa 1** | 16 ICMPv6 no PCAP, nenhum MLD (só NDP de fundo) |
| **net_stp_tcn_flood** | `stp` | **0 / 0** | **causa 1** | PCAP só tem `sll→ip→tcp→http`; zero BPDU |
| **net_stp_conf_flood** | `stp` | **0** | **causa 1** | zero BPDU |
| **net_cdp_table_flood** | `cdp` | **0** | **causa 1** | zero CDP |

Controle (não é causa 1): `net_arp_spoof` tem **318 frames ARP** no PCAP — tráfego
existe, logo sua lacuna é causa 2 (snort/suricata, sem regra) / causa 4 (zeek, cross-fire).

## Reclassificações vs. a primeira passada do b6_diagnostico_b5.csv
- `net_ipv6_mld_flood` (snort, suricata, zeek): **causa 3 → causa 1**.
- `net_stp_tcn_flood` (zeek): **causa 3 → causa 1**. (snort/suricata permaneciam causa 2 "sem regra"; porém, como também não há tráfego, a causa **operante** é a 1.)
- `net_stp_conf_flood`, `net_cdp_table_flood`: estavam causa 2/4; a causa **operante/fundamental** é a **causa 1** (sem tráfego na captura) — um motor não detecta o que não chega a ele.

## Causa raiz comum (4 ataques L2/multicast) e implicação para B7
A rede **Docker bridge** (captura SLL) **não propaga BPDUs STP, frames CDP nem
multicast link-local IPv6 (MLD)** até o ponto de captura; já **ARP** e **broadcast
UDP (DHCP)** são capturados. Portanto `net_stp_conf_flood`, `net_stp_tcn_flood`,
`net_cdp_table_flood` e `net_ipv6_mld_flood` **não têm tráfego efetivo na captura**.

**Implicação:** esses 4 **NÃO são candidatos a autoria de regra (B7)** — uma regra
não detecta tráfego que não chega ao sensor. São uma **limitação de captura/ambiente**
(domínio de broadcast / visibilidade L2), que se fundamenta em `REFERENCIAS_DETECCAO_L2.md`
(RFC 6104/6105/7113; IEEE doc 1628088; defesa de L2 no switch, não no NIDS). Devem ser
**documentados** como tal, não "corrigidos".

**Candidatos a B7 que permanecem causa 3 (tráfego presente, ajustar limiar/predicado):**
`net_dhcp_starvation` (baixar limiar), e os `iot_xrce_dds_*` / `iot_zenoh_pico_memory_exhaustion`
(predicado que case o executor). Avaliar custo/benefício dentro do orçamento de 14 regras.

_Checagem feita em 2026-11-03 (tshark sobre B5)._
