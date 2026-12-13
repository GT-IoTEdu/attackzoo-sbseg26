# TF-C1, etapa a — diagnóstico do mecanismo das sondas em L0 (resultado)

> Gerado por `diagnostico_sondas_c1.py --resumo`; somente leitura, nenhum modelo reajustado.

## Por categoria da E2

| Categoria da E2 | Pares | Regra dispara em L0 (≥ 1 de 5 repetições) | Fração média de sondas entre as linhas de ataque do treino |
|---|---|---|---|
| codifica o cenário | 14 | 9 | 0,276 |
| intermediário | 20 | 8 | 0,161 |
| sem indício | 25 | 4 | 0,019 |

## Por par

| Par | Grupo da regra | Categoria E2 | r0 | Regra em L0 (rep.) | Janelas + em L0 | Linhas de L0 rotuláveis | das quais sonda | Sondas no treino (ponderado) | Sondas casadas |
|---|---|---|---|---|---|---|---|---|---|
| bf_ssh/ntlflowlyzer | connection_attempt_burst | codifica o cenário | 1,000 | 5/5 | 20/20 | 0,497 | 1,000 | 0,704 | 0,987 |
| bf_ssh/scapy | connection_attempt_burst | codifica o cenário | 1,000 | 5/5 | 20/20 | 1,000 | 1,000 | 0,380 | 0,987 |
| bf_ssh/tshark | connection_attempt_burst | codifica o cenário | 1,000 | 5/5 | 20/20 | 1,000 | 1,000 | 0,380 | 0,987 |
| bf_telnet/ntlflowlyzer | connection_attempt_burst | codifica o cenário | 0,500 | 5/5 | 100/100 | 0,500 | 1,000 | 0,556 | 0,986 |
| dos_http_simple/ntlflowlyzer | short_connection_activity | codifica o cenário | 0,500 | 5/5 | 100/100 | 0,500 | 0,998 | 0,303 | 0,986 |
| dos_http_slowloris/ntlflowlyzer | slow_connection_pressure | codifica o cenário | 0,500 | 1/5 | 1/100 | 0,005 | 1,000 | 0,072 | 0,980 |
| dos_psh_flood/ntlflowlyzer | direct_tcp_flag_signature | codifica o cenário | 0,500 | 0/5 | 0/0 | 0,000 | — | 0,000 | 0,335 |
| iot_coap_get_flood/scapy | volumetric_packet_rate | codifica o cenário | 1,000 | 0/5 | 0/100 | 0,000 | — | 0,000 | 0,985 |
| iot_coap_get_flood/tshark | volumetric_packet_rate | codifica o cenário | 1,000 | 0/5 | 0/100 | 0,000 | — | 0,000 | 0,985 |
| recon_port_scanner_os/ntlflowlyzer | destination_port_diversity | codifica o cenário | 0,500 | 0/5 | 0/100 | 0,000 | — | 0,008 | 0,983 |
| recon_port_scanner_tcp/ntlflowlyzer | destination_port_diversity | codifica o cenário | 0,513 | 0/5 | 0/100 | 0,000 | — | 0,004 | 0,985 |
| recon_smb_enum/ntlflowlyzer | service_enumeration_burst | codifica o cenário | 0,500 | 5/5 | 100/100 | 0,249 | 1,000 | 0,625 | 0,988 |
| recon_smb_enum/scapy | service_enumeration_burst | codifica o cenário | 1,000 | 5/5 | 100/100 | 0,328 | 1,000 | 0,413 | 0,988 |
| recon_smb_enum/tshark | service_enumeration_burst | codifica o cenário | 1,000 | 5/5 | 100/100 | 0,328 | 1,000 | 0,413 | 0,988 |
| dos_http_simple/scapy | short_connection_activity | intermediário | 0,400 | 5/5 | 100/100 | 1,000 | 1,000 | 0,304 | 0,986 |
| dos_http_simple/tshark | short_connection_activity | intermediário | 0,400 | 5/5 | 100/100 | 1,000 | 1,000 | 0,304 | 0,986 |
| dos_http_slowloris/scapy | slow_connection_pressure | intermediário | 0,200 | 0/5 | 0/100 | 0,000 | — | 0,044 | 0,980 |
| dos_http_slowloris/tshark | slow_connection_pressure | intermediário | 0,200 | 0/5 | 0/100 | 0,000 | — | 0,044 | 0,980 |
| iot_mqtt_bruteforce/ntlflowlyzer | connection_attempt_burst | intermediário | 0,250 | 5/5 | 100/100 | 0,250 | 1,000 | 0,138 | 0,986 |
| iot_mqtt_bruteforce/scapy | connection_attempt_burst | intermediário | 0,398 | 5/5 | 100/100 | 0,338 | 1,000 | 0,139 | 0,986 |
| iot_mqtt_bruteforce/tshark | connection_attempt_burst | intermediário | 0,398 | 5/5 | 100/100 | 0,338 | 1,000 | 0,139 | 0,986 |
| iot_mqtt_publisher/ntlflowlyzer | short_connection_activity | intermediário | 0,250 | 5/5 | 99/100 | 0,248 | 1,000 | 0,036 | 0,985 |
| iot_mqtt_publisher/scapy | short_connection_activity | intermediário | 0,396 | 5/5 | 100/100 | 0,337 | 1,000 | 0,039 | 0,986 |
| iot_mqtt_publisher/tshark | short_connection_activity | intermediário | 0,396 | 5/5 | 100/100 | 0,337 | 1,000 | 0,039 | 0,986 |
| recon_port_scanner_aggressive/scapy | destination_port_diversity | intermediário | 0,200 | 0/5 | 0/20 | 0,000 | — | 0,143 | 0,983 |
| recon_port_scanner_aggressive/tshark | destination_port_diversity | intermediário | 0,200 | 0/5 | 0/20 | 0,000 | — | 0,143 | 0,983 |
| recon_port_scanner_os/scapy | destination_port_diversity | intermediário | 0,200 | 0/5 | 0/100 | 0,000 | — | 0,048 | 0,983 |
| recon_port_scanner_os/tshark | destination_port_diversity | intermediário | 0,200 | 0/5 | 0/100 | 0,000 | — | 0,048 | 0,983 |
| recon_port_scanner_tcp/scapy | destination_port_diversity | intermediário | 0,400 | 0/5 | 0/100 | 0,000 | — | 0,020 | 0,985 |
| recon_port_scanner_tcp/tshark | destination_port_diversity | intermediário | 0,400 | 0/5 | 0/100 | 0,000 | — | 0,020 | 0,985 |
| recon_port_scanner_udp/scapy | destination_port_diversity | intermediário | 0,200 | 0/5 | 0/100 | 0,000 | — | 0,767 | 0,983 |
| recon_port_scanner_udp/tshark | destination_port_diversity | intermediário | 0,200 | 0/5 | 0/100 | 0,000 | — | 0,767 | 0,983 |
| recon_port_scanner_vuln/scapy | destination_port_diversity | intermediário | 0,200 | 0/5 | 0/100 | 0,000 | — | 0,019 | 0,986 |
| recon_port_scanner_vuln/tshark | destination_port_diversity | intermediário | 0,200 | 0/5 | 0/100 | 0,000 | — | 0,019 | 0,986 |
| bf_telnet/scapy | connection_attempt_burst | sem indício | 0,000 | 5/5 | 100/100 | 1,000 | 1,000 | 0,138 | 0,986 |
| bf_telnet/tshark | connection_attempt_burst | sem indício | 0,000 | 5/5 | 100/100 | 1,000 | 1,000 | 0,138 | 0,986 |
| dos_fin_flood/ntlflowlyzer | direct_tcp_flag_signature | sem indício | 0,000 | 0/5 | 0/0 | 0,000 | — | 0,000 | 0,726 |
| dos_fin_flood/scapy | direct_tcp_flag_signature | sem indício | 0,000 | 0/5 | 0/0 | 0,000 | — | 0,000 | 0,604 |
| dos_fin_flood/tshark | direct_tcp_flag_signature | sem indício | 0,000 | 0/5 | 0/0 | 0,000 | — | 0,000 | 0,604 |
| dos_icmp_flood/scapy | volumetric_packet_rate | sem indício | 0,050 | 0/5 | 0/100 | 0,000 | — | 0,000 | 0,969 |
| dos_icmp_flood/tshark | volumetric_packet_rate | sem indício | 0,050 | 0/5 | 0/100 | 0,000 | — | 0,000 | 0,969 |
| dos_psh_flood/scapy | direct_tcp_flag_signature | sem indício | 0,000 | 0/5 | 0/0 | 0,000 | — | 0,000 | 0,754 |
| dos_psh_flood/tshark | direct_tcp_flag_signature | sem indício | 0,000 | 0/5 | 0/0 | 0,000 | — | 0,000 | 0,754 |
| dos_rst_flood/ntlflowlyzer | direct_tcp_flag_signature | sem indício | 0,000 | 0/5 | 0/0 | 0,000 | — | 0,000 | 0,710 |
| dos_rst_flood/scapy | direct_tcp_flag_signature | sem indício | 0,000 | 0/5 | 0/0 | 0,000 | — | 0,000 | 0,710 |
| dos_rst_flood/tshark | direct_tcp_flag_signature | sem indício | 0,000 | 0/5 | 0/0 | 0,000 | — | 0,000 | 0,710 |
| dos_syn_flood/ntlflowlyzer | direct_tcp_flag_signature | sem indício | 0,000 | 0/5 | 0/0 | 0,000 | — | 0,000 | 0,986 |
| dos_syn_flood/scapy | direct_tcp_flag_signature | sem indício | 0,000 | 5/5 | 0/0 | 0,200 | 1,000 | 0,083 | 0,986 |
| dos_syn_flood/tshark | direct_tcp_flag_signature | sem indício | 0,000 | 5/5 | 0/0 | 0,200 | 1,000 | 0,083 | 0,986 |
| dos_udp_flood/scapy | volumetric_packet_rate | sem indício | 0,000 | 0/5 | 0/100 | 0,000 | — | 0,000 | 0,833 |
| dos_udp_flood/tshark | volumetric_packet_rate | sem indício | 0,000 | 0/5 | 0/100 | 0,000 | — | 0,000 | 0,833 |
| iot_xrce_dds_udp_dos/scapy | volumetric_packet_rate | sem indício | 0,000 | 0/5 | 0/100 | 0,000 | — | 0,000 | 0,496 |
| iot_xrce_dds_udp_dos/tshark | volumetric_packet_rate | sem indício | 0,000 | 0/5 | 0/100 | 0,000 | — | 0,000 | 0,496 |
| recon_ping_sweep/scapy | destination_host_diversity | sem indício | 0,000 | 0/5 | 0/100 | 0,000 | — | 0,000 | 0,985 |
| recon_ping_sweep/tshark | destination_host_diversity | sem indício | 0,000 | 0/5 | 0/100 | 0,000 | — | 0,000 | 0,985 |
| recon_port_scanner_aggressive/ntlflowlyzer | destination_port_diversity | sem indício | 0,000 | 0/5 | 0/20 | 0,000 | — | 0,037 | 0,983 |
| recon_port_scanner_vuln/ntlflowlyzer | destination_port_diversity | sem indício | 0,000 | 0/5 | 0/100 | 0,000 | — | 0,004 | 0,986 |
| recon_snmp_scanner/scapy | request_burst | sem indício | 0,000 | 0/5 | 0/100 | 0,000 | — | 0,000 | 0,979 |
| recon_snmp_scanner/tshark | request_burst | sem indício | 0,000 | 0/5 | 0/100 | 0,000 | — | 0,000 | 0,979 |

## Interpretação

> Seção redigida à mão em 2026-12-09, depois da execução (`execucoes/diagnostico_sondas_c1.log`, 20:47–21:25,
> 59/59 pares, sem falhas). `--resumo` regenera as seções acima e preserva esta.

**O que foi medido.** Sem reajustar modelo e sem tocar em artefato congelado: (A) a regra de rotulagem congelada
de cada par aplicada às capturas de L0 (sem ataque), nas 5 repetições; (B) a fração das linhas rotuladas como
ataque na amostra de ajuste (run01–run03, L1–L3) que pertence a conexões de sonda. As sondas foram identificadas
pelos instantes de `probe_<serviço>.csv`: a conexão mais cedo com handshake (≥ 3 pacotes) que começa até 60 ms
depois do instante registrado, seguida, nas sondas HTTP, da segunda conexão do redirecionamento
(`GET /` → 302 → `GET /login.php`). Casamento de 98–99% das sondas nas capturas sem inundação; nas
inundações com regra direta de *flags* (FIN, PSH, RST, UDP, XRCE-DDS) cai para 34–83%, mas nesses pares as sondas
não podem ser rotuladas como ataque por construção, e a conclusão não depende do casamento.

**Por que as sondas viram "ataque" na rotulagem.** Os limiares das regras agregadas foram fixados como o máximo
observado nos controles benignos mais um, numa campanha benigna sem sondas. As sondas abrem uma conexão a cada
0,5 s (duas no HTTP, pelo redirecionamento), ritmo que já supera vários desses limiares. Resultado: em L0, sem
ataque, a regra congelada dispara em 21 dos 59 pares (em ≥ 1 das 5 repetições; quase sempre em todas). No
`bf_ssh`, por exemplo, são 10 conexões por janela de 5 s contra o limiar 4, e todas as linhas de L0 rotuláveis são
de sonda.

**Dois mecanismos para os 14 pares que codificam o cenário (E2).**

1. **Contaminação do rótulo pelas sondas (8 pares):** `bf_ssh` (3 trilhas), `bf_telnet`/fluxo,
   `dos_http_simple`/fluxo e `recon_smb_enum` (3 trilhas). Nos oito, a regra dispara em L0 em 5/5 repetições, e as
   sondas são de 30% a 70% das linhas rotuladas como ataque no treino (`bf_ssh`/fluxo 70%; `recon_smb_enum`/fluxo
   62%; `bf_telnet`/fluxo 56%). O modelo aprendeu as sondas como ataque porque elas foram rotuladas assim.
2. **Linhas fora da distribuição de treino, com controle benigno pouco diverso (5 pares):**
   - fluxo de `recon_port_scanner_os`, `recon_port_scanner_tcp` e `dos_psh_flood`: sondas < 1% do treino. Em L0, os
     fluxos marcados são todos do sentido do serviço e de **1 pacote** (restos das conexões de sonda separados
     pelo NTLFlowLyzer). Fluxos de 1 pacote não existem no treino, em nenhuma das classes (benigno HTTP: só 3 e 17
     pacotes; ataque: 3 pacotes na varredura, 36–39 na inundação PSH), porque a rotulagem restritiva deixa esses
     restos como indeterminados. O modelo extrapola para "ataque";
   - pacote de `iot_coap_get_flood` (Scapy e TShark): sondas ≈ 0% do treino. Os quadros da sonda (71 e 83 bytes)
     caem na faixa de tamanhos do ataque (52–83), e o controle benigno CoAP tem só dois tamanhos (64 e 149).
3. **Indeterminado (1 par):** `dos_http_slowloris`/fluxo, com regra quase inerte em L0 (1 de 100 janelas) e 7% de
   sondas no treino.

**A contaminação não basta sozinha.** Nos pares de pacote do `bf_telnet` (sem indício) e do `dos_http_simple`
(intermediário), a regra também rotula as sondas e elas são 14–30% do treino, mas o modelo marca pouco ou nada de
L0: o controle benigno contém quadros dos mesmos tamanhos. O efeito aparece quando as sondas entram como ataque
**e** o controle benigno não cobre a mesma região. Nas categorias da E2, a fração média de sondas no treino é 28%
(codifica), 16% (intermediário) e 2% (sem indício).

**Consequência para a etapa b (E3).** O mecanismo 1 é testável por reajuste: excluir as linhas de sonda da classe
ataque e repetir o teste de cenário. Previsão: r0 cai nos 8 pares do mecanismo 1 e não muda nos 5 do mecanismo 2. O
mecanismo 2 já tem evidência direta aqui (tipos de linha ausentes do treino); não precisa de reajuste.

**Leitura para a QP6.** A separação alta da trilha de fluxo mistura três sinais: o do ataque, o das sondas
rotuladas como ataque e o da baixa diversidade do controle benigno (por exemplo, dois tamanhos de quadro no CoAP e
dois formatos de fluxo no HTTP). Nos pares sem indício, em geral os de regra direta de *flags* e as inundações
volumétricas, nenhum dos dois mecanismos aparece.
