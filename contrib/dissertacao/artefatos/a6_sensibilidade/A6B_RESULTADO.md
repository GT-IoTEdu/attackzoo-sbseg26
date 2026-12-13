# A6b — perda, jitter e MTU sobre 30 ms: resultado

> Gerado por `a6b_analise.py` a partir de `execucoes/a6b_perturbacoes/a6b_coleta.csv`. Pré-registro:
> `protocolo/criterio_perturbacoes_a6b.md`. A interpretação é redigida à mão abaixo.

- Execuções válidas: 90 de 90; faltantes: nenhuma
- Sanidade de R30 contra o A6 (30 ms, sem limite): coap_get_flood 1,00, icmp_flood 1,00, port_scanner_tcp 1,00, ssh_bruteforce 0,87, syn_flood 0,99, web_simple_scanner 1,00 — dentro da faixa (exceto SSH, sem critério)
- **H1 (detecção em todas as 24 células perturbadas):** confirmada
- **H4 monotonicidade web (P5 < P1 < 1):** confirmada

| Ataque | Condição | Retenção | Faixa | Veredito | Snort | Suricata | Zeek |
|---|---|---|---|---|---|---|---|
| coap_get_flood | R30 | 1,000 |  |  | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| coap_get_flood | P1 | 0,420 | [0.34; 0.75] | confirmada | 3/3 (0,90) | 3/3 (0,89) | 3/3 (1,00) |
| coap_get_flood | P5 | 0,056 | [0.09; 0.31] | refutada | 3/3 (0,60) | 3/3 (0,67) | 3/3 (1,00) |
| coap_get_flood | J10 | 0,999 | [0.9; 1.1] | confirmada | 3/3 (0,97) | 3/3 (1,00) | 3/3 (1,00) |
| coap_get_flood | M1280 | 1,000 | [0.95; 1.05] | confirmada | 3/3 (0,97) | 3/3 (1,00) | 3/3 (1,00) |
| icmp_flood | R30 | 1,000 |  |  | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| icmp_flood | P1 | 0,995 | [0.95; 1.03] | confirmada | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| icmp_flood | P5 | 0,936 | [0.9; 1.0] | confirmada | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| icmp_flood | J10 | 1,007 | [0.95; 1.05] | confirmada | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| icmp_flood | M1280 | 1,007 | [0.95; 1.05] | confirmada | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| port_scanner_tcp | R30 | 1,000 |  |  | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| port_scanner_tcp | P1 | 1,016 |  |  | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| port_scanner_tcp | P5 | 1,052 |  |  | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| port_scanner_tcp | J10 | 1,001 |  |  | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| port_scanner_tcp | M1280 | 1,000 |  |  | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| ssh_bruteforce | R30 | 1,000 |  |  | 3/3 (0,92) | 3/3 (0,92) | 3/3 (0,78) |
| ssh_bruteforce | P1 | 1,143 |  |  | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| ssh_bruteforce | P5 | 1,189 |  |  | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| ssh_bruteforce | J10 | 1,165 |  |  | 3/3 (0,92) | 3/3 (0,92) | 3/3 (1,00) |
| ssh_bruteforce | M1280 | 1,038 |  |  | 3/3 (0,92) | 3/3 (0,92) | 3/3 (0,78) |
| syn_flood | R30 | 1,000 |  |  | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| syn_flood | P1 | 1,012 | [0.95; 1.03] | confirmada | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| syn_flood | P5 | 0,988 | [0.9; 1.0] | confirmada | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| syn_flood | J10 | 1,010 | [0.95; 1.05] | confirmada | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| syn_flood | M1280 | 1,021 | [0.95; 1.05] | confirmada | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| web_simple_scanner | R30 | 1,000 |  |  | 3/3 (0,96) | 3/3 (0,98) | 3/3 (1,00) |
| web_simple_scanner | P1 | 0,868 | [0.55; 0.97] | confirmada | 3/3 (0,83) | 3/3 (0,98) | 3/3 (0,95) |
| web_simple_scanner | P5 | 0,558 | [0.15; 0.7] | confirmada | 3/3 (0,88) | 3/3 (0,73) | 3/3 (0,71) |
| web_simple_scanner | J10 | 1,042 | [0.85; 1.15] | confirmada | 3/3 (1,00) | 3/3 (1,00) | 3/3 (1,00) |
| web_simple_scanner | M1280 | 1,005 | [0.95; 1.25] | confirmada | 3/3 (0,96) | 3/3 (0,98) | 3/3 (1,00) |

Colunas dos motores: repetições com ao menos uma assinatura de S0 (retenção média de assinaturas).

## Interpretação

> Redigida à mão em 2026-12-09, depois da coleta (`execucoes/a6b_perturbacoes/rodar_a6b.log`: 21:25:45–22:20:42,
> 90/90 execuções, sem falhas nem reexecuções). Calibração prévia 5/5 (`calibracao.csv`). `a6b_analise.py`
> regenera as seções acima e preserva esta.

**Sanidade.** R30 reproduz a célula de 30 ms do A6 (razão de pacotes 0,99–1,00 nos cinco ataques com critério;
SSH 0,87, sem critério). A coleta é comparável ao A6.

**Detecção (H1): confirmada.** Nas 24 células perturbadas, os três motores detectaram em 3/3 repetições, sempre
com assinaturas de S0. A perda reduziu a parcela de S0 que dispara no CoAP a 5% (Snort 0,60; Suricata 0,67) e na
varredura web a 5% (0,71–0,88), mas nunca a zero. Como no A6, a detecção por assinatura sobrevive enquanto chega
qualquer parcela do tráfego do ataque.

**Fidelidade de captura: 15 de 16 faixas confirmadas, uma refutada; a ordem monotônica da H4 também se confirmou.**
- *Inundações sem resposta (H2):* ICMP 0,995 (P1) e 0,936 (P5), perto de 1 − p; SYN 1,012 e 0,988, acima de
  1 − p, pelas retransmissões de SYN/ACK, como previsto. *Jitter* e MTU: 1,00–1,02.
- *Varredura web (H4):* 0,868 (P1) e 0,558 (P5), queda monotônica, dentro das faixas. *Jitter* 1,04 e MTU 1,01.
- *CoAP (H3):* P1 = 0,420, dentro de [0,34; 0,75], na metade inferior (≈ k = 4 pacotes no caminho crítico).
  **P5 = 0,056, abaixo de [0,09; 0,31]: refutada.** *Jitter* 1,00 e MTU 1,00, confirmadas.
- *Sem previsão (H5):* varredura TCP 1,02 (P1) e 1,05 (P5), pelas retransmissões do `nmap`; força bruta SSH
  1,14 e 1,19 sob perda e 1,17 sob *jitter* (retransmissões TCP; volume do SSH já não era robusto no A6/A7).

**Por que o modelo do CoAP errou a 5% (exploratório, depois da coleta).** O modelo supunha que cada perda custa o
*timeout* de 2,0 s do cliente e que o cliente segue para a próxima requisição. Uma execução diagnóstica da célula
P5, com o log do atacante preservado (16 requisições, 6 erros em 15,6 s), e as capturas mostram outro mecanismo. Os erros
do cliente são *timeouts* do `wait_for` (mensagem vazia). Mas a camada de mensagens do aiocoap continua
retransmitindo a mensagem confirmável perdida (mesmo MID cerca de 2,2 s depois), com recuo exponencial, como prevê
o CoAP (RFC 7252). Ela também rejeita com RST as respostas que chegam depois do *timeout* e registra eventos de
erro em trocas já encerradas. Nas capturas, as pausas depois de uma perda vão de 2,2 a 4,6 s, e a 5% isso domina a
execução: na repetição 1 só 8 requisições chegaram ao alvo. O desvio vai na direção prevista (requisição e
resposta sequencial é a mais sensível à perda), mas o modelo subestima o custo por usar só o *timeout* da
aplicação, sem o controle de retransmissão do próprio protocolo. A 1%, com poucas perdas por execução, a
aproximação ainda vale.

**Leitura para a QP4.** Perda, *jitter* e MTU confirmam a taxonomia por padrão de tráfego do A6/A7:
- inundações e varreduras quase não mudam (perda ≈ 1 − p, ou compensada por retransmissão);
- requisição e resposta sequencial perde tráfego de forma desproporcional à taxa de perda (CoAP 0,42 a 1% e 0,06
  a 5%; web 0,87 e 0,56);
- *jitter* de ±5 ms e MTU 1.280 não mudam nada nesses ataques;
- a detecção se mantém em todas as condições.

Limites: só 30 ms de RTT, perda aleatória independente (sem rajadas), 3 repetições e o mesmo subconjunto de seis
ataques.
