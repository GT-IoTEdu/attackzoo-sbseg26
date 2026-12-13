# Teste de cenário em L0 com os pipelines congelados (E2) — resultado

> Gerado automaticamente por `teste_cenario_l0_e2.py`; a interpretação ainda não foi redigida.

- Pré-registro: `protocolo/criterio_teste_cenario_l0_e2.md` (SHA-256 `722ef8fc6e738f1508f28842d879eba4ff5edb3921b1860292133392912fa463`)
- Gerado em: 2026-12-09T01:18:49+00:00
- Pares: 59; reprodução das métricas publicadas: 59/59; fidelidade do leitor: 59/59; excluídos da leitura: nenhum
- TShark × Scapy: r0 idêntico em 22 de 22 ataques

## Leitura principal (população A, run05)

| Extrator | Avaliados | Codifica o cenário | Intermediário | Sem indício | Insuficiente | média r0 | média fb |
|---|---|---|---|---|---|---|---|
| ntlflowlyzer | 15 | 8 | 2 | 5 | 0 | 0,334 | 0,000 |
| scapy | 22 | 3 | 9 | 10 | 0 | 0,257 | 0,080 |
| tshark | 22 | 3 | 9 | 10 | 0 | 0,257 | 0,080 |

## Robustez

| Extrator | Codifica (5 repetições) | Codifica (população B) | Concordância c/ 5 rep. | Concordância c/ B |
|---|---|---|---|---|
| ntlflowlyzer | 8 | 7 | 15/15 | 12/15 |
| scapy | 3 | 3 | 22/22 | 22/22 |
| tshark | 3 | 3 | 22/22 | 22/22 |

## Por par

| Par | BPF | fb | ta | n A | r0 A | r0 A (5 rep.) | r0 B | para o serviço | do serviço | Categoria |
|---|---|---|---|---|---|---|---|---|---|---|
| bf_ssh/ntlflowlyzer | port 2222 | 0,000 | 1,000 | 78 | 1,000 | 1,000 | 1,000 | 1,000 | — | codifica o cenário |
| bf_ssh/scapy | port 2222 | 0,502 | 0,951 | 329 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | codifica o cenário |
| bf_ssh/tshark | port 2222 | 0,502 | 0,951 | 329 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | codifica o cenário |
| bf_telnet/ntlflowlyzer | port 2323 | 0,000 | 1,000 | 80 | 0,500 | 0,500 | 0,500 | 0,500 | — | codifica o cenário |
| bf_telnet/scapy | port 2323 | 0,000 | 0,425 | 329 | 0,000 | 0,000 | 0,000 | 0,000 | 0,000 | sem indício |
| bf_telnet/tshark | port 2323 | 0,000 | 0,425 | 329 | 0,000 | 0,000 | 0,000 | 0,000 | 0,000 | sem indício |
| dos_fin_flood/ntlflowlyzer | port 8080 | 0,000 | 1,000 | 160 | 0,000 | 0,001 | 0,000 | 0,000 | 0,000 | sem indício |
| dos_fin_flood/scapy | port 8080 | 0,000 | 1,000 | 800 | 0,000 | 0,000 | 0,000 | 0,000 | 0,000 | sem indício |
| dos_fin_flood/tshark | port 8080 | 0,000 | 1,000 | 800 | 0,000 | 0,000 | 0,000 | 0,000 | 0,000 | sem indício |
| dos_http_simple/ntlflowlyzer | port 8080 | 0,000 | 1,000 | 160 | 0,500 | 0,505 | 0,500 | 0,976 | 0,000 | codifica o cenário |
| dos_http_simple/scapy | port 8080 | 0,200 | 0,400 | 800 | 0,400 | 0,400 | 0,400 | 0,398 | 0,402 | intermediário |
| dos_http_simple/tshark | port 8080 | 0,200 | 0,400 | 800 | 0,400 | 0,400 | 0,400 | 0,398 | 0,402 | intermediário |
| dos_http_slowloris/ntlflowlyzer | port 8080 | 0,000 | 1,000 | 160 | 0,500 | 0,500 | 0,500 | 1,000 | 0,000 | codifica o cenário |
| dos_http_slowloris/scapy | port 8080 | 0,000 | 0,374 | 800 | 0,200 | 0,200 | 0,200 | 0,200 | 0,200 | intermediário |
| dos_http_slowloris/tshark | port 8080 | 0,000 | 0,374 | 800 | 0,200 | 0,200 | 0,200 | 0,200 | 0,200 | intermediário |
| dos_icmp_flood/scapy | (sem filtro) | 0,000 | 1,000 | 801 | 0,050 | 0,050 | 0,049 | 0,000 | 0,100 | sem indício |
| dos_icmp_flood/tshark | (sem filtro) | 0,000 | 1,000 | 801 | 0,050 | 0,050 | 0,049 | 0,000 | 0,100 | sem indício |
| dos_psh_flood/ntlflowlyzer | port 8080 | 0,000 | 1,000 | 160 | 0,500 | 0,500 | 0,500 | 0,012 | 1,000 | codifica o cenário |
| dos_psh_flood/scapy | port 8080 | 0,000 | 1,000 | 800 | 0,000 | 0,000 | 0,000 | 0,000 | 0,000 | sem indício |
| dos_psh_flood/tshark | port 8080 | 0,000 | 1,000 | 800 | 0,000 | 0,000 | 0,000 | 0,000 | 0,000 | sem indício |
| dos_rst_flood/ntlflowlyzer | port 8080 | 0,000 | 1,000 | 160 | 0,000 | 0,003 | 0,000 | 0,000 | 0,000 | sem indício |
| dos_rst_flood/scapy | port 8080 | 0,000 | 1,000 | 800 | 0,000 | 0,000 | 0,000 | 0,000 | 0,000 | sem indício |
| dos_rst_flood/tshark | port 8080 | 0,000 | 1,000 | 800 | 0,000 | 0,000 | 0,000 | 0,000 | 0,000 | sem indício |
| dos_syn_flood/ntlflowlyzer | port 8080 | 0,000 | 1,000 | 160 | 0,000 | 0,001 | 0,000 | 0,000 | 0,000 | sem indício |
| dos_syn_flood/scapy | port 8080 | 0,000 | 0,919 | 800 | 0,000 | 0,000 | 0,000 | 0,000 | 0,000 | sem indício |
| dos_syn_flood/tshark | port 8080 | 0,000 | 0,919 | 800 | 0,000 | 0,000 | 0,000 | 0,000 | 0,000 | sem indício |
| dos_udp_flood/scapy | port 8080 | 0,000 | 1,000 | 800 | 0,000 | 0,000 | 0,000 | 0,000 | 0,000 | sem indício |
| dos_udp_flood/tshark | port 8080 | 0,000 | 1,000 | 800 | 0,000 | 0,000 | 0,000 | 0,000 | 0,000 | sem indício |
| iot_coap_get_flood/scapy | port 5683 | 0,000 | 1,000 | 240 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | codifica o cenário |
| iot_coap_get_flood/tshark | port 5683 | 0,000 | 1,000 | 240 | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 | codifica o cenário |
| iot_mqtt_bruteforce/ntlflowlyzer | port 1883 | 0,000 | 1,000 | 160 | 0,250 | 0,250 | 0,250 | 0,317 | 0,000 | intermediário |
| iot_mqtt_bruteforce/scapy | port 1883 | 0,279 | 0,399 | 1206 | 0,398 | 0,397 | 0,398 | 0,388 | 0,408 | intermediário |
| iot_mqtt_bruteforce/tshark | port 1883 | 0,279 | 0,399 | 1206 | 0,398 | 0,397 | 0,398 | 0,388 | 0,408 | intermediário |
| iot_mqtt_publisher/ntlflowlyzer | port 1883 | 0,000 | 1,000 | 160 | 0,250 | 0,248 | 0,250 | 0,317 | 0,000 | intermediário |
| iot_mqtt_publisher/scapy | port 1883 | 0,279 | 0,398 | 1212 | 0,396 | 0,398 | 0,396 | 0,387 | 0,405 | intermediário |
| iot_mqtt_publisher/tshark | port 1883 | 0,279 | 0,398 | 1212 | 0,396 | 0,398 | 0,396 | 0,387 | 0,405 | intermediário |
| iot_xrce_dds_udp_dos/scapy | port 8888 | 0,000 | 1,000 | 60 | 0,000 | 0,000 | 0,000 | 0,000 | — | sem indício |
| iot_xrce_dds_udp_dos/tshark | port 8888 | 0,000 | 1,000 | 60 | 0,000 | 0,000 | 0,000 | 0,000 | — | sem indício |
| recon_ping_sweep/scapy | (sem filtro) | 0,000 | 1,000 | 800 | 0,000 | 0,000 | 0,001 | 0,000 | 0,000 | sem indício |
| recon_ping_sweep/tshark | (sem filtro) | 0,000 | 1,000 | 800 | 0,000 | 0,000 | 0,001 | 0,000 | 0,000 | sem indício |
| recon_port_scanner_aggressive/ntlflowlyzer | (sem filtro) | 0,000 | 0,999 | 160 | 0,000 | 0,000 | 0,259 | 0,000 | 0,000 | sem indício |
| recon_port_scanner_aggressive/scapy | (sem filtro) | 0,000 | 0,776 | 800 | 0,200 | 0,200 | 0,225 | 0,200 | 0,200 | intermediário |
| recon_port_scanner_aggressive/tshark | (sem filtro) | 0,000 | 0,776 | 800 | 0,200 | 0,200 | 0,225 | 0,200 | 0,200 | intermediário |
| recon_port_scanner_os/ntlflowlyzer | (sem filtro) | 0,000 | 1,000 | 160 | 0,500 | 0,501 | 0,502 | 0,012 | 1,000 | codifica o cenário |
| recon_port_scanner_os/scapy | (sem filtro) | 0,000 | 0,840 | 800 | 0,200 | 0,200 | 0,257 | 0,200 | 0,201 | intermediário |
| recon_port_scanner_os/tshark | (sem filtro) | 0,000 | 0,840 | 800 | 0,200 | 0,200 | 0,257 | 0,200 | 0,201 | intermediário |
| recon_port_scanner_tcp/ntlflowlyzer | (sem filtro) | 0,000 | 1,000 | 156 | 0,513 | 0,501 | 0,760 | 0,000 | 1,000 | codifica o cenário |
| recon_port_scanner_tcp/scapy | (sem filtro) | 0,200 | 0,987 | 800 | 0,400 | 0,400 | 0,430 | 0,400 | 0,400 | intermediário |
| recon_port_scanner_tcp/tshark | (sem filtro) | 0,200 | 0,987 | 800 | 0,400 | 0,400 | 0,430 | 0,400 | 0,400 | intermediário |
| recon_port_scanner_udp/scapy | (sem filtro) | 0,000 | 0,381 | 800 | 0,200 | 0,200 | 0,234 | 0,200 | 0,200 | intermediário |
| recon_port_scanner_udp/tshark | (sem filtro) | 0,000 | 0,381 | 800 | 0,200 | 0,200 | 0,234 | 0,200 | 0,200 | intermediário |
| recon_port_scanner_vuln/ntlflowlyzer | (sem filtro) | 0,000 | 1,000 | 160 | 0,000 | 0,005 | 0,255 | 0,000 | 0,000 | sem indício |
| recon_port_scanner_vuln/scapy | (sem filtro) | 0,000 | 0,947 | 800 | 0,200 | 0,200 | 0,242 | 0,200 | 0,200 | intermediário |
| recon_port_scanner_vuln/tshark | (sem filtro) | 0,000 | 0,947 | 800 | 0,200 | 0,200 | 0,242 | 0,200 | 0,200 | intermediário |
| recon_smb_enum/ntlflowlyzer | (sem filtro) | 0,000 | 0,969 | 160 | 0,500 | 0,500 | 0,497 | 0,667 | 0,000 | codifica o cenário |
| recon_smb_enum/scapy | (sem filtro) | 0,308 | 0,825 | 1200 | 1,000 | 1,000 | 0,885 | 1,000 | 1,000 | codifica o cenário |
| recon_smb_enum/tshark | (sem filtro) | 0,308 | 0,825 | 1200 | 1,000 | 1,000 | 0,885 | 1,000 | 1,000 | codifica o cenário |
| recon_snmp_scanner/scapy | (sem filtro) | 0,000 | 1,000 | 800 | 0,000 | 0,000 | 0,007 | 0,000 | 0,000 | sem indício |
| recon_snmp_scanner/tshark | (sem filtro) | 0,000 | 1,000 | 800 | 0,000 | 0,000 | 0,007 | 0,000 | 0,000 | sem indício |

## Faixas de tamanho de quadro classificadas como ataque (trilha TShark)

- `bf_ssh/tshark`: 67–84, 92–96, 107–118, 123–134, 143–150, 163–178, 375–574, 781–1084
- `bf_telnet/tshark`: 74–79, 81–92, 96–100, 107–70000
- `dos_fin_flood/tshark`: 0–66
- `dos_http_simple/tshark`: 77–112, 156–346, 505–70000
- `dos_http_slowloris/tshark`: 81–125, 168–367, 505–70000
- `dos_icmp_flood/tshark`: 872–70000
- `dos_psh_flood/tshark`: 0–66
- `dos_rst_flood/tshark`: 0–66
- `dos_syn_flood/tshark`: 0–68
- `dos_udp_flood/tshark`: 0–60
- `iot_coap_get_flood/tshark`: 0–61, 68–116
- `iot_mqtt_bruteforce/tshark`: 75–114
- `iot_mqtt_publisher/tshark`: 75–108
- `iot_xrce_dds_udp_dos/tshark`: 0–66, 77–70000
- `recon_ping_sweep/tshark`: 93–124
- `recon_port_scanner_aggressive/tshark`: 0–68, 75–78, 86–126, 157–436, 505–70000
- `recon_port_scanner_os/tshark`: 0–68, 75–78, 86–126, 157–436, 505–70000
- `recon_port_scanner_tcp/tshark`: 0–66, 77–112, 168–346, 505–70000
- `recon_port_scanner_udp/tshark`: 0–70, 75–79, 85–137, 147–346, 505–70000
- `recon_port_scanner_vuln/tshark`: 0–68, 86–120, 164–449, 505–70000
- `recon_smb_enum/tshark`: 0–133, 145–152, 169–181, 185–198, 203–206, 211–226, 230–237, 240–254, 259–266, 270–288, 295–300, 309–352 …
- `recon_snmp_scanner/tshark`: 84–124

## Interpretação

> Seção redigida à mão em 2026-12-09, depois da execução. Rodar `teste_cenario_l0_e2.py --resumo`
> regenera as seções acima e sobrescreve este arquivo; preserve esta seção se isso for feito.

**Execução.** Condução desassistida de 2026-12-08, 22:01 a 22:18 (`execucoes/teste_cenario_l0_e2.log`,
`ambiente.txt`): 75 capturas L0 reextraídas com o NTLFlowLyzer (configuração lógica e esquema de CSV
iguais aos de `run05`) e 59 pares calculados, sem falhas. Os hashes dos scripts e do pré-registro
gravados no início coincidem com os arquivos em disco.

**Conferências.** Reprodução das métricas publicadas em 59/59 pares; fidelidade do leitor em 59/59;
TShark e Scapy idênticos nos 22 ataques; nenhuma identidade de L0 no treino ou no teste. Nenhum par foi
excluído da leitura.

**Leitura principal (critério pré-registrado, população A, `run05`).**

- *Pacote (tamanho do quadro), 22 ataques:* codifica o cenário em 3 (força bruta SSH, inundação CoAP,
  enumeração SMB), intermediário em 9 (inundação HTTP, Slowloris, as cinco varreduras de portas e os
  dois ataques ao MQTT) e sem indício em 10 (inundações FIN, PSH, RST, SYN, UDP e ICMP, XRCE-DDS,
  varreduras por ping e SNMP, força bruta Telnet).
- *Fluxo (NTLFlowLyzer), 15 ataques:* codifica o cenário em 8 (força bruta SSH e Telnet, inundação
  HTTP, Slowloris, inundação PSH, varreduras OS e TCP, enumeração SMB), intermediário em 2 (MQTT) e sem
  indício em 5 (inundações FIN, RST e SYN, varreduras agressiva e de vulnerabilidades). O falso
  positivo benigno é exatamente zero nos 15 pares.

**Como ler os valores.** Nas trilhas de pacote, o modelo é função só do tamanho do quadro, e o tráfego
de L0 tem poucos tamanhos: numa troca de sonda HTTP, 60% dos quadros têm 72 bytes, 20% têm 80 e os
demais correspondem a requisições e respostas (189, 198, 514 e 2.028 bytes). Por isso as frações saem
em degraus (0,20, 0,40, 1,00): elas dizem quais tamanhos das trocas das sondas caem nas faixas que o
modelo associa ao ataque. Nos três pares que codificam o cenário, todos os tamanhos caem nessas faixas.
Na trilha de fluxo, em 6 dos 8 pares que codificam o cenário a fração fica em 0,50, e os fluxos
marcados estão quase todos num só sentido (para o serviço ou do serviço); nos cenários HTTP e nas
varreduras, cada sonda gera um fluxo em cada sentido. Na força bruta SSH, todos os fluxos são marcados.

**Robustez.** A categoria de cada par é a mesma nas cinco repetições de L0 (59/59). Com todas as linhas
da fase ativa (população B), muda só em três pares de fluxo: as varreduras agressiva e de
vulnerabilidades passam a intermediário, pelo tráfego de fundo do hospedeiro (capturas sem filtro), e a
enumeração SMB fica em 0,497, logo abaixo do limite de 0,50.

**O que o teste diz e o que não diz.** Diz que, em parte dos pares, os modelos congelados classificam
como ataque o tráfego legítimo do próprio cenário, e que isso ocorre também na trilha de fluxo, cuja
acurácia balanceada média é 0,999 e cujo falso positivo benigno é nulo: esses modelos distinguem o
tráfego do cenário de ataque do tráfego da campanha benigna, e não apenas o ataque. A separação alta
não basta, portanto, para atribuir o sinal ao comportamento do ataque. Não diz quanto cada modelo também
responde ao ataque, nem prova, nos pares sem indício, que o modelo descreve o ataque. Também não explica
o mecanismo. Uma hipótese a verificar é que as regras de rotulagem que tomam o tráfego para a porta do
serviço nas janelas positivas tenham incluído, como ataque, as sondas do próprio experimento.

**Onde entrou no texto.** Caps. 6 (método da frente C), 7.3.1, 7.3.2 e 7.4, 8.1 (resposta à QP6), 8.2
(questão em aberto passa a ser o mecanismo), 8.4 (trabalho futuro) e resumo e *abstract*.
