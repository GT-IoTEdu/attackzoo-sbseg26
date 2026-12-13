# E3 — rotulagem das sondas nos pipelines congelados (resultado)

> Gerado por `rotulagem_sondas_e3.py --resumo`. Pré-registro: `protocolo/criterio_rotulagem_sondas_e3.md`
> (SHA-256 `79a05b51c15c5a53…`).

- Pares reajustados: 51; reajuste R reproduz o modelo congelado: 51/51; braço R reproduz as métricas publicadas: 51/51
- **P1** (B, mecanismo 1: r0 ≤ 0,25, queda ≥ 0,25 e sai de "codifica"): 7/8 (confirmada)
- **P2** (B, mecanismo 1: ta′ ≥ 0,90): 4/8 (refutada)
- **P3** (mecanismo 2: |Δr0| < 0,10 em X e B): 3/3 (confirmada)
- **P4** (fb ≤ fb(E2) + 0,05 em X e B): 51/51 (confirmada)

Categorias (regra da E2, run05) nos pares reajustados: E2: codifica o cenário 12, intermediário 20, sem indício 19; X: codifica o cenário 9, intermediário 18, sem indício 24; B: codifica o cenário 4, intermediário 3, sem indício 44

| Par | Grupo | Sondas no treino | r0 E2 | r0 X | r0 B | cat. B | BA R | BA X | BA B | ta′ R | ta′ B | pa R | pa B | fb B |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| bf_ssh/ntlflowlyzer | M1 | 359/510 | 1,000 | 1,000 | 0,500 | codifica o cenário | 1,000 | 1,000 | 0,650 | 1,000 | 1,000 | 1,000 | 0,000 | 0,000 |
| bf_ssh/scapy | M1 | 3033/7994 | 1,000 | 0,000 | 0,000 | sem indício | 0,724 | 0,655 | 0,648 | 0,921 | 0,474 | 1,000 | 0,000 | 0,000 |
| bf_ssh/tshark | M1 | 3033/7994 | 1,000 | 0,000 | 0,000 | sem indício | 0,724 | 0,655 | 0,648 | 0,921 | 0,474 | 1,000 | 0,000 | 0,000 |
| bf_telnet/ntlflowlyzer | M1 | 360/648 | 0,500 | 0,000 | 0,000 | sem indício | 1,000 | 0,718 | 0,718 | 1,000 | 1,000 | 1,000 | 0,008 | 0,000 |
| dos_http_simple/ntlflowlyzer | M1 | 718/2373 | 0,500 | 0,500 | 0,138 | intermediário | 1,000 | 1,000 | 0,898 | 1,000 | 0,974 | 1,000 | 0,389 | 0,000 |
| recon_smb_enum/ntlflowlyzer | M1 | 360/576 | 0,500 | 0,500 | 0,025 | sem indício | 0,984 | 0,984 | 0,664 | 0,917 | 0,917 | 1,000 | 0,000 | 0,017 |
| recon_smb_enum/scapy | M1 | 7200/17424 | 1,000 | 1,000 | 0,000 | sem indício | 0,759 | 0,751 | 0,548 | 0,702 | 0,492 | 1,000 | 0,000 | 0,192 |
| recon_smb_enum/tshark | M1 | 7200/17424 | 1,000 | 1,000 | 0,000 | sem indício | 0,759 | 0,751 | 0,548 | 0,702 | 0,492 | 1,000 | 0,000 | 0,192 |
| recon_port_scanner_os/ntlflowlyzer | M2 | 72/9160 | 0,500 | 0,500 | 0,500 | codifica o cenário | 1,000 | 1,000 | 0,996 | 1,000 | 0,999 | 1,000 | 0,000 | 0,000 |
| recon_port_scanner_tcp/ntlflowlyzer | M2 | 37/9037 | 0,513 | 0,513 | 0,513 | codifica o cenário | 1,000 | 0,998 | 0,998 | 1,000 | 1,000 | 1,000 | 0,000 | 0,000 |
| dos_psh_flood/ntlflowlyzer | M2 | 52/589624 | 0,500 | 0,500 | 0,500 | codifica o cenário | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 0,000 |
| bf_telnet/scapy |  | 2991/21620 | 0,000 | 0,000 | 0,000 | sem indício | 0,713 | 0,713 | 0,713 | 0,495 | 0,495 | 0,000 | 0,000 | 0,000 |
| bf_telnet/tshark |  | 2991/21620 | 0,000 | 0,000 | 0,000 | sem indício | 0,713 | 0,713 | 0,713 | 0,495 | 0,495 | 0,000 | 0,000 | 0,000 |
| dos_fin_flood/ntlflowlyzer |  | 293/589823 | 0,000 | 0,000 | 0,000 | sem indício | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 0,905 | 0,000 |
| dos_fin_flood/scapy |  | 5/900000 | 0,000 | 0,000 | 0,000 | sem indício | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 0,000 |
| dos_fin_flood/tshark |  | 8/900000 | 0,000 | 0,000 | 0,000 | sem indício | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 0,000 |
| dos_http_simple/scapy |  | 7200/23690 | 0,400 | 0,400 | 0,000 | sem indício | 0,600 | 0,600 | 0,569 | 0,400 | 0,199 | 0,400 | 0,003 | 0,000 |
| dos_http_simple/tshark |  | 7200/23690 | 0,400 | 0,400 | 0,000 | sem indício | 0,600 | 0,600 | 0,569 | 0,400 | 0,199 | 0,400 | 0,003 | 0,000 |
| dos_http_slowloris/ntlflowlyzer |  | 104/1454 | 0,500 | 0,000 | 0,000 | sem indício | 1,000 | 0,985 | 0,963 | 1,000 | 1,000 | 1,000 | 0,000 | 0,000 |
| dos_http_slowloris/scapy |  | 806/18320 | 0,200 | 0,100 | 0,000 | sem indício | 0,687 | 0,686 | 0,683 | 0,383 | 0,383 | 0,170 | 0,000 | 0,000 |
| dos_http_slowloris/tshark |  | 806/18320 | 0,200 | 0,100 | 0,000 | sem indício | 0,687 | 0,686 | 0,683 | 0,383 | 0,383 | 0,170 | 0,000 | 0,000 |
| dos_psh_flood/scapy |  | 12/900000 | 0,000 | 0,000 | 0,000 | sem indício | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 0,000 |
| dos_psh_flood/tshark |  | 14/900000 | 0,000 | 0,000 | 0,000 | sem indício | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 0,000 |
| dos_rst_flood/ntlflowlyzer |  | 2/900000 | 0,000 | 0,000 | 0,000 | sem indício | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 0,000 |
| dos_rst_flood/scapy |  | 9/900000 | 0,000 | 0,000 | 0,000 | sem indício | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 0,000 |
| dos_rst_flood/tshark |  | 11/900000 | 0,000 | 0,000 | 0,000 | sem indício | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 0,000 |
| dos_syn_flood/ntlflowlyzer |  | 5/12717 | 0,000 | 0,000 | 0,000 | sem indício | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | — | — | 0,000 |
| dos_syn_flood/scapy |  | 1441/17446 | 0,000 | 0,000 | 0,000 | sem indício | 0,960 | 0,960 | 0,960 | 1,000 | 1,000 | 0,000 | 0,000 | 0,000 |
| dos_syn_flood/tshark |  | 1441/17446 | 0,000 | 0,000 | 0,000 | sem indício | 0,960 | 0,960 | 0,960 | 1,000 | 1,000 | 0,000 | 0,000 | 0,000 |
| dos_udp_flood/scapy |  | 22/900000 | 0,000 | 0,000 | 0,000 | sem indício | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 0,000 |
| dos_udp_flood/tshark |  | 28/900000 | 0,000 | 0,000 | 0,000 | sem indício | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 0,000 |
| iot_mqtt_bruteforce/ntlflowlyzer |  | 358/2599 | 0,250 | 0,250 | 0,106 | intermediário | 1,000 | 1,000 | 0,953 | 1,000 | 0,983 | 1,000 | 0,433 | 0,000 |
| iot_mqtt_bruteforce/scapy |  | 3673/26355 | 0,398 | 0,398 | 0,299 | sem indício | 0,560 | 0,560 | 0,548 | 0,400 | 0,388 | 0,395 | 0,297 | 0,279 |
| iot_mqtt_bruteforce/tshark |  | 3673/26355 | 0,398 | 0,398 | 0,299 | sem indício | 0,560 | 0,560 | 0,548 | 0,400 | 0,388 | 0,395 | 0,297 | 0,279 |
| iot_mqtt_publisher/ntlflowlyzer |  | 336/9330 | 0,250 | 0,250 | 0,138 | intermediário | 1,000 | 1,000 | 0,984 | 1,000 | 0,988 | 1,000 | 0,430 | 0,000 |
| iot_mqtt_publisher/scapy |  | 3642/94015 | 0,396 | 0,396 | 0,297 | sem indício | 0,560 | 0,560 | 0,558 | 0,399 | 0,398 | 0,393 | 0,302 | 0,279 |
| iot_mqtt_publisher/tshark |  | 3642/94015 | 0,396 | 0,396 | 0,297 | sem indício | 0,560 | 0,560 | 0,558 | 0,399 | 0,398 | 0,393 | 0,302 | 0,279 |
| iot_xrce_dds_udp_dos/scapy |  | 97/900000 | 0,000 | 0,000 | 0,000 | sem indício | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 0,000 |
| iot_xrce_dds_udp_dos/tshark |  | 108/900000 | 0,000 | 0,000 | 0,000 | sem indício | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | 0,000 |
| recon_port_scanner_aggressive/ntlflowlyzer |  | 362/9754 | 0,000 | 0,500 | 0,000 | sem indício | 1,000 | 1,000 | 0,980 | 0,999 | 0,994 | 1,000 | 0,084 | 0,000 |
| recon_port_scanner_aggressive/scapy |  | 7202/50358 | 0,200 | 0,200 | 0,050 | sem indício | 0,888 | 0,888 | 0,877 | 0,872 | 0,871 | 0,200 | 0,050 | 0,000 |
| recon_port_scanner_aggressive/tshark |  | 7202/50358 | 0,200 | 0,200 | 0,050 | sem indício | 0,888 | 0,888 | 0,877 | 0,872 | 0,871 | 0,200 | 0,050 | 0,000 |
| recon_port_scanner_os/scapy |  | 2160/45158 | 0,200 | 0,200 | 0,050 | sem indício | 0,920 | 0,920 | 0,915 | 0,872 | 0,870 | 0,200 | 0,050 | 0,000 |
| recon_port_scanner_os/tshark |  | 2160/45158 | 0,200 | 0,200 | 0,050 | sem indício | 0,920 | 0,920 | 0,915 | 0,872 | 0,870 | 0,200 | 0,050 | 0,000 |
| recon_port_scanner_tcp/scapy |  | 720/36756 | 0,400 | 0,200 | 0,200 | sem indício | 0,894 | 0,892 | 0,892 | 0,999 | 0,999 | 0,400 | 0,200 | 0,200 |
| recon_port_scanner_tcp/tshark |  | 720/36756 | 0,400 | 0,200 | 0,200 | sem indício | 0,894 | 0,892 | 0,892 | 0,999 | 0,999 | 0,400 | 0,200 | 0,200 |
| recon_port_scanner_udp/scapy |  | 8640/11354 | 0,200 | 0,100 | 0,000 | sem indício | 0,691 | 0,652 | 0,614 | 0,986 | 0,986 | 0,200 | 0,000 | 0,000 |
| recon_port_scanner_udp/tshark |  | 8640/11354 | 0,200 | 0,100 | 0,000 | sem indício | 0,691 | 0,652 | 0,614 | 0,986 | 0,986 | 0,200 | 0,000 | 0,000 |
| recon_port_scanner_vuln/ntlflowlyzer |  | 36/9155 | 0,000 | 0,000 | 0,000 | sem indício | 1,000 | 1,000 | 0,997 | 1,000 | 0,998 | 1,000 | 0,000 | 0,000 |
| recon_port_scanner_vuln/scapy |  | 720/38730 | 0,200 | 0,200 | 0,050 | sem indício | 0,973 | 0,973 | 0,972 | 0,961 | 0,961 | 0,200 | 0,050 | 0,000 |
| recon_port_scanner_vuln/tshark |  | 720/38730 | 0,200 | 0,200 | 0,050 | sem indício | 0,973 | 0,973 | 0,972 | 0,961 | 0,961 | 0,200 | 0,050 | 0,000 |

BA: acurácia balanceada no teste run05 com os rótulos originais (as sondas contam como ataque no teste).
ta′: sensibilidade nas linhas de ataque que não são de sonda. pa: fração das linhas de sonda rotuladas como
ataque em run05 que o modelo marca como ataque.

## Interpretação

> Redigida à mão em 2026-12-10, depois da execução (`execucoes/rotulagem_sondas_e3.log`, 07:00–07:51, 51/51 pares,
> sem falhas; interpretador `attackzoo-sbseg26/.venv`, o mesmo da E2). `--resumo` regenera as seções acima e
> preserva esta.

**Conferências.** O reajuste sem mudança (R) reproduziu o hash semântico do modelo congelado e as métricas
publicadas nos 51 pares. As comparações usam, portanto, os próprios modelos congelados como referência.

**Previsões.**
- **P1, confirmada (7/8).** Com as sondas rotuladas como benignas (B), r0 cai de 0,50–1,0 para 0–0,14 nos pares do
  mecanismo 1. A exceção é `bf_ssh`/fluxo (1,0 → 0,5): o que resta marcado são os fluxos de 1 pacote no sentido do
  serviço, isto é, o mecanismo 2 no mesmo par.
- **P2, refutada (4/8).** Na trilha de fluxo, a sensibilidade nas linhas de ataque que não são de sonda (ta′) fica
  entre 0,92 e 1,00, com falso positivo benigno ≤ 0,02. Nas quatro trilhas de pacote (`bf_ssh` e `recon_smb_enum`,
  Scapy e TShark), ta′ cai de 0,92 para 0,47 e de 0,70 para 0,49, e o falso positivo cai de 0,50 para 0 e de 0,31
  para 0,19. O tamanho do quadro não distingue o ataque das sondas em metade dos quadros. O modelo congelado de
  pacote dessas duas trilhas marcava quase tudo como ataque, inclusive metade do benigno.
- **P3, confirmada (3/3).** Nos pares do mecanismo 2 reajustados (varreduras OS e TCP e inundação PSH, no fluxo),
  r0 não muda em X nem em B.
- **P4, confirmada (51/51).** O falso positivo benigno não sobe mais que 0,05 em nenhum par, em nenhum braço.

**Braço X (descritivo).** Só excluir as sondas zera o efeito em 3 dos 8 pares do mecanismo 1 (`bf_ssh` nas duas
trilhas de pacote e `bf_telnet`/fluxo). Nos outros 5, r0 não muda: sem as sondas no treino, elas continuam caindo do
lado do ataque, porque o controle benigno não tem nada parecido. Os dois mecanismos se somam nesses pares, e só o
braço B, que dá ao modelo exemplos benignos desse tráfego, os desfaz.

**Slowloris/fluxo (sem previsão).** Indeterminado na etapa a, o par perde o efeito já no braço X (r0 0,50 → 0).
Mesmo com 7% de sondas no treino, a contaminação do rótulo basta para explicá-lo.

**Categorias (regra da E2, nos 51 pares).** "Codifica o cenário": 12 na E2, 9 em X e 4 em B. Os 4 restantes em B
são todos do mecanismo 2 (fluxos de 1 pacote). Os dois pares de pacote do CoAP, também do mecanismo 2, não têm
sondas no treino e não foram reajustados.

**Leitura para a QP6.** A codificação do cenário vista na E2 decorre de dois artefatos do método, e não de uma
propriedade do ataque:
1. a regra de rotulagem tomou por ataque as sondas do experimento;
2. o controle benigno não cobre esse tráfego, nem os restos de conexão de 1 pacote.

Corrigido o rótulo, a trilha de fluxo mantém a separação nos pares afetados, enquanto a de pacote perde metade da
sensibilidade. Portanto, a vantagem do fluxo sobre o pacote não vem das sondas, e a separação do pacote, nesses
pares, vinha em parte delas. Os números publicados (pipelines congelados) mantêm os rótulos originais; a E3 é uma
verificação feita depois do teste.
