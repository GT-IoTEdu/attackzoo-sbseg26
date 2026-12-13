# Ponto 2 — Cluster Kubernetes local (UFRGS): resultado

_Escrito para: autor e orientadores._ Coleta em 05/12/2026, das 09:15 às 11:40; análise concluída às 12:19.
O desenho e as previsões (fixadas antes da F1) estão em `PROPOSTA_CLUSTER_UFRGS.md`, que também traz o registro de execução
(§9).

## O que foi executado

| Fase | Conteúdo | Execuções | Onde |
|---|---|---|---|
| F0 | Viabilidade, fumaça com e sem `NetworkPolicy` | 2 + testes | node02/04 |
| F1 | `a7-go-go` + `estrat-a` + `estrat-b` (16 ataques), 2 posicionamentos × 5 rodadas | 30 | alvo node02; atacante node04 ou node02 |
| F2 | 8 ataques de camada 2, enlace VXLAN por par, mesmo nó × 5 + braço Docker local × 5 | 40 + 40 | node01 / local |
| F3 | `a7-go-go` com `netem` 0 e 30 ms, mesmo nó × 5 | 10 | node03 |

Os 294 ataques começaram nas janelas, sem nenhum pulado, sem falha de injeção e sem execução falha. A coleta
sobreviveu a uma queda da sessão porque as filas rodavam desacopladas. O *namespace* ficou limpo, sem *pods* nem
políticas. Os scripts estão listados no fim deste documento.

## F1 — três ambientes, 16 ataques (`ufrgs_resumo.csv`, `ufrgs_resultados.csv`)

Razão da mediana de pacotes na janela sobre o hospedeiro único (Docker); n = 5 por braço.

| Ataque | Docker | MENTORED | UFRGS nós distintos | UFRGS mesmo nó |
|---|---|---|---|---|
| Varredura de portas TCP | 2.009 | 1,00 | 1,00 | 1,00 |
| Varredura de SO | 2.413 | 1,06 | 1,06 | 1,06 |
| Enumeração SMB | 560 | 1,01 | **1,45** | **1,44** |
| Varredura web | 48.000 | 1,00 | **1,38** | **1,47** |
| Injeção SQL | 1.074 | 1,00 | **1,57** | **1,77** |
| Enumeração de diretórios | 140.436 | **0,69** | **1,43** | **1,14** |
| SSH | 705 | 0,94 | 1,08 | **1,33** |
| Telnet | 2.168 | 0,98 | 1,10 | **1,11** |
| ICMP | 54.631 | 0,94 | 1,00 | 1,01 |
| UDP | 18.285 | 0,94 | 0,99 | 1,01 |
| Slowloris | 2.105 | 1,00 | 1,00 | 1,00 |
| FIN sem conexão | 18.449 | 0 | 0 | 0 |
| SYN forjado | 3.671 | 0 | 0 | 0 |
| CoAP | 4.005 | 1,00 | 1,00 | 1,00 |
| MQTT força bruta | 2.524 | 1,00 | 1,00 | 1,00 |
| MQTT publicação | 10.388 | 1,03 | 0,97 | 0,98 |

**Detecção:** disparos idênticos (5/5) nos quatro braços em todos os ataques que alcançam o alvo, salvo o
Suricata na inundação UDP no mesmo nó (4/5). Nos ataques de varredura, os tipos disparados no cluster da UFRGS coincidem com os
do MENTORED (Jaccard 1,0): identificação de SO por ICMP.

**Decomposição TCP (`ufrgs_acks.csv`):** a aplicação é a mesma e a diferença está nos ACKs sem dados.

| Ataque | Braço | Conexões | Dados cli/srv | ACK puro cli/srv |
|---|---|---|---|---|
| Varredura web | Docker / MENTORED | 491 | 22.026 / 22.026 | ~1.000 / 982 |
| | UFRGS nós dist. / mesmo nó | 491 | 22.026 / 22.026 | 15.416–19.282 / 4.954–5.431 |
| Enumeração de diretórios | Docker | 706 | 65.430 | 5.287 / 1.422 |
| | MENTORED | 493 | 44.326 | 4.932 / 962 |
| | UFRGS nós dist. / mesmo nó | 737 / 547 | 64.808 / 49.934 | cli 52.692 / 46.053; srv 15.714 / 12.746 |
| Enumeração SMB | todos | 26 | 168 / ~171 | Docker 76/25; UFRGS 196–198/153 |
| MQTT força bruta | todos | 252 | 252 / 252 | 504 / 504 (idêntico) |

**P5:** tempo de resposta do servidor na enumeração de diretórios de 0,094–0,095 ms no cluster da UFRGS, contra 0,110 ms
no Docker e 0,225 ms no MENTORED. O número de requisições no cluster da UFRGS com nós distintos (64.808) é igual ao do
Docker (65.430). No mesmo nó caiu para 49.934, com o mesmo tempo de resposta do servidor, sem explicação
verificada.

**Teste com sondas (mecanismo dos ACKs):**
- *offloads* da interface do *pod*: GRO ligado no cluster da UFRGS (kernel 5.4) e desligado no Docker local (kernel 6.8);
- num `iperf3` em bloco no mesmo nó, o receptor do cluster da UFRGS recebe quadros agregados (até 64.308 B), como no Docker
  (65.160 B). Logo, o caminho do *cluster* não segmenta.

A hipótese restante, não verificada, é a política de confirmação (ACK atrasado ou imediato) da pilha TCP dos
nós.

## F3 — latência emulada no cluster (`ufrgs_netem_resumo.csv`)

| Ataque | UFRGS 0 ms (pacotes) | UFRGS 30 ms | Retenção UFRGS | A6 (Docker, 30 ms) | MENTORED RS→GO (30,8 ms) |
|---|---|---|---|---|---|
| CoAP | 4.004 | 985 | **25%** | 25% | 24% |
| Varredura web | 70.912 | 2.865 | **4%** | 6% | 5% |
| ICMP | 54.779 | 57.147 | 104% | 103% | 102% |
| Varredura de portas | 2.015 | 2.015 | 100% | 100% | 100% |
| SSH | 890 | 680 | 76% | 178% | 95% |
| SYN forjado | 1 | 1 | — | 104% | — |

- RTT no *handshake* de 30,1 ms.
- Detecção 5/5 por motor, exceto no SYN (sem pacotes).
- A linha de base da varredura web está inflada pelos ACKs, o que baixa a retenção relativa.

## F2 — camada 2 (`ufrgs_l2_resumo.csv`, `ufrgs_l2_resultados.csv`)

| Ataque | Docker (quadros) | UFRGS (quadros) | Razão | Disparo / creditada (Snort · Suricata · Zeek), igual nos 2 ambientes | B5 L1–L3 (referência) |
|---|---|---|---|---|---|
| ARP spoof | 13 | 12 | 0,92 | 0 · 0 · 5/5 (não creditada) | 0/15 nos 3 |
| CDP | 302.795 | 133.317 | 0,44 | 0 · 0 · 5/5 creditada | 0/15 nos 3 |
| DHCP | 247.007 | 132.572 | 0,54 | 5/5 creditada nos 3 | 0/15 nos 3 |
| MLD | 732.917 | 168.535 | 0,23 | 5/5 · 0 · 5/5 creditada | 0/15 nos 3 |
| NS | 632.855 | 163.707 | 0,26 | 5/5 creditada nos 3 | 15/15 nos 3 |
| RA | 112.481 | 16.398 | 0,15 | 5/5 creditada nos 3 | 15/15 nos 3 |
| STP conf | 327.056 | 137.749 | 0,42 | 0 · 0 · 5/5 (não creditada) | 0/15 nos 3 |
| STP TCN | 322.471 | 138.419 | 0,43 | 0 · 0 · 5/5 creditada | 0/15 nos 3 |

**Ressalva para a leitura do B5:** a F2 usa as 4 imagens do yersinia **reconstruídas** com a correção `cca6e17`
(as de 06/09 enviavam 0–1 quadro) e captura no próprio domínio L2 do par. A coluna do B5 é só referência. A
diferença entre F2 e B5 não tem causa única atribuída, e o texto da dissertação não faz essa comparação
(decisão a tomar com o autor).

## Veredito das previsões (§5 da proposta)

| Previsão | Veredito |
|---|---|
| P1 (FIN e SYN forjado ~0) | **Confirmada** (0–1 pacote nos dois posicionamentos) |
| P2 (descoberta por ICMP e assinaturas de SO) | **Confirmada** (razão 1,06; tipos iguais aos do MENTORED) |
| P3 (DNS do Telnet dispara a regra institucional) | **Confirmada** (Snort 1000039, Suricata 1000019) |
| P4 (≥ 12 de 14 na margem de 0,9–1,1; disparos idênticos) | **Detecção confirmada** (1 exceção: Suricata UDP 4/5); **captura refutada**: 10 de 14 (nós distintos) e 8 de 14 (mesmo nó), pelos ACKs |
| P5 (enumeração de diretórios: hardware × *pod*) | **Hardware do MENTORED** (UFRGS 0,095 ms, igual ao Docker) |
| P6 (RTT entre nós < 1 ms; CoAP 100%) | **Confirmada** (0,19–0,58 ms; CoAP 1,00 nos dois) |
| P7 (`netem` 30 ms: CoAP 24–25%, web 5–6%) | CoAP **confirmada** (25%); web **4%**, um ponto abaixo, com a linha de base inflada pelos ACKs |
| P8 (excesso de ACKs some no mesmo nó) | **Refutada** (o excesso aparece nos dois posicionamentos) |

## Arquivos

- **Executores:** `executar_ufrgs.py` (F1); `executar_ufrgs_l2.py` (F2; importa o da F1 sem alterá-lo);
  `executar_ufrgs_netem.py` (F3).
- **YAMLs da F2:** gerados por `ufrgs_gerar_l2.py --um-por-yaml`, em `experimentos/`.
- **Filas:** `rodar_braco_ufrgs.sh`, `rodar_braco_ufrgs_l2.sh`, `rodar_braco_docker_l2.sh`, `rodar_f3_netem.sh`.
- **Análises:** `ufrgs_analise.py`, `ufrgs_analise_l2.py`, `ufrgs_analise_netem.py`, `ufrgs_acks.py`.
- **Execuções:** `execucoes/` (fora do git, como no A7).
- **Imagens publicadas em 05/12** (`docker.io/leftredshift`): `attack-ipv6-{mld,ns,ra}-flood:v0.1` (imagens
  locais de 06/09) e `attack-{stp-conf,stp-tcn,cdp-table}-flood:v0.2` e `attack-dhcp-starvation:v0.2`
  (reconstruídas do código atual). O enlace e o `netem` usam `nicolaka/netshoot:v0.13`.
