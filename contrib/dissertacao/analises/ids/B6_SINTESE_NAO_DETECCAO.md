# B6 — Síntese do diagnóstico de não-detecção (consolidado)

_Escrito para: uso do autor na redação da QP5/B6 e como base do B7._

## Método
Para cada célula **ataque × motor** da condição institucional **B5** (`iotedu_on_clean_v1`,
regras GT sobre engines em versão casada), classificou-se a não-detecção em uma de quatro
causas (critério do cronograma):

1. **sem tráfego efetivo na captura** — o tráfego característico do ataque não aparece na captura;
2. **ausência de regra** — não há assinatura GT para o ataque naquele motor;
3. **regra não acionada** — a regra existe, mas o tráfego não satisfaz limiar/predicado;
4. **semântica incorreta** — dispara alerta na janela, mas não é a assinatura do ataque (cross-fire / rótulo incompatível).

Fontes de evidência: matriz confirmatória B5 (casamento GID:SID / `Module::Type`, janela+endpoint,
com correção L2-aware para quadros sem IP), inventário "regra existe por ataque×motor" derivado do
mapeamento revisado, e **inspeção de PCAP** (`tshark`) para separar causa 1 de causa 3. A atribuição
foi **validada manualmente pelo autor** confrontando com a intenção inferida de cada regra GT
(`protocolo/descricao_por inferencia_regras_ids.csv`, 627 assinaturas) — sem correções.

Artefatos: `resultados_semanticos/b6_diagnostico_b5.csv` (por célula, causa+evidência+`lacuna_tipo`),
`b6_checagem_pcap_causa1_vs_3.md`, `b6_resumo.json`, e `b6_diagnostico.py` (reprodutível).

## Resultado (B5 — 180 células = 60 ataques × 3 motores)
**112 detectadas + 68 lacunas:**

| causa | células | natureza |
|---|---|---|
| 1 — sem tráfego na captura | 12 | limitação de captura/ambiente |
| 2 — ausência de regra | 17 | lacuna do conjunto de regras |
| 3 — regra não acionada | 13 | ajuste de limiar/predicado |
| 4 — semântica incorreta | 26 | precisão da regra (dispara genérico) |

Por motor (det / c1 / c2 / c3 / c4): **snort** 34/4/5/6/11 · **suricata** 40/4/6/3/7 · **zeek** 38/4/6/4/8.

## Causa 1 — limitação de captura (não é lacuna de regra)
Quatro ataques **estritamente L2 / multicast link-local** não têm tráfego característico na captura,
confirmado por PCAP: `net_stp_conf_flood`, `net_stp_tcn_flood` (0 BPDU), `net_cdp_table_flood`
(0 CDP), `net_ipv6_mld_flood` (0 MLD). Causa raiz: a rede **Docker bridge** (captura SLL) **não
propaga BPDU STP, CDP nem multicast link-local IPv6** até o ponto de captura — enquanto ARP
(`net_arp_spoof`: 318 frames) e broadcast UDP/DHCP (16 frames) **são** capturados.

→ **Não são candidatos a autoria de regra**: uma assinatura não detecta tráfego que não chega ao
sensor. Devem ser **documentados** como limitação de domínio de broadcast / visibilidade L2,
fundamentada em `REFERENCIAS_DETECCAO_L2.md` (RFC 6104/6105/7113; IEEE doc 1628088; defesa de L2
reconhecidamente no switch — DAI, DHCP snooping, BPDU/RA-Guard — não no NIDS).

## Distinção exigida pelo critério: conjunto-de-regras vs motor vs captura
- **captura/ambiente** (`lacuna_tipo=captura_ambiente`): as 12 células de causa 1 acima.
- **conjunto de regras** (causas 2/3/4): o GT não escreveu a regra, ou escreveu com
  limiar/predicado/semântica inadequados ao executor. É onde o B7 atua.
- **limitação de motor**: a rever caso a caso na redação (ex.: expressar por byte de payload é
  natural em Snort/Suricata e menos no modelo de eventos do Zeek) — não houve célula em que o
  motor fosse comprovadamente incapaz; as lacunas são de conjunto ou de captura.

## Candidatos ao B7 (autoria; orçamento 14 regras, 2/família, run01–03)
Excluídos os 4 de causa 1. Priorização por causa e por família:

**Causa 2 (escrever regra nova):**
- web_application: `php_lfi_enumeration`, `web_dir_enumeration`, `web_post_bruteforce` (3 — escolher 2)
- denial_of_service: `dos_http_simple`, `dos_http_slowloris`
- network_interception: `net_arp_spoof` (ARP presente; snort/suricata sem regra dedicada)

**Causa 3 (ajustar limiar/predicado de regra existente):**
- network_interception: `net_dhcp_starvation` (baixar limiar 150/10s — tráfego real ~16)
- iot_protocol: `iot_xrce_dds_discovery_poison`, `iot_zenoh_pico_memory_exhaustion` (predicado que case o executor)

**Causa 4 (converter genérico→específico com assinatura precisa):**
- reconnaissance: `recon_port_scanner_os`, `recon_port_scanner_tcp`, `recon_ping_sweep`
- exfiltration: `exf_icmp_tunnel`

O teto de 2/família obriga escolher dentro de web, iot, reconnaissance. Seleção final dos 14 a
definir no início do B7 (ver matriz de candidatos). B8 fará a regressão em run04/run05.
