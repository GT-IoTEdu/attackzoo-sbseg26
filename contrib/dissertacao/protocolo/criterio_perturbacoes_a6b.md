# Perda, jitter e MTU na emulação (A6b) — pré-registro

Fixado em 2026-12-09, antes de qualquer coleta deste experimento e antes de escrever o driver. O hash
SHA-256 deste arquivo é gravado pelo driver no início da execução e no resultado; uma alteração
posterior ao início fica visível.

Origem: item TF-A3 do plano de ação de 09/12/2026 (`PLANO_DE_TRABALHO.md`, Seção 1b), que trata de um
trabalho futuro da Seção 8.4. A grade executada do A6 variou só latência e vazão
(`artefatos/a6_sensibilidade/A6_RESULTADO.md`), e a Seção 8.2 lista perda, *jitter* e MTU como pontos
em aberto da QP4. O A6b é uma extensão do A6 e não altera nenhum resultado publicado.

## Pergunta

Perda de pacotes, *jitter* e MTU reduzido, aplicados sobre um caminho de 30 ms de RTT, alteram a
detecção e a fidelidade de captura dos seis ataques do A6? A alteração segue o padrão de tráfego já
identificado (inundações sem resposta insensíveis; requisição e resposta sequencial sensível ao tempo
de cada troca)?

## Objeto e o que não muda

- Os mesmos seis ataques do A6 (`SUBSET` de `a6_driver.py`): `syn_flood`, `icmp_flood`,
  `coap_get_flood`, `ssh_bruteforce`, `port_scanner_tcp` e `web_simple_scanner`, com as mesmas imagens
  locais, os mesmos argumentos e as mesmas variáveis de ambiente.
- Os mesmos três motores, com as imagens da condição GT v1 usadas no A6 e no B5, e a mesma extração
  de assinaturas (`run_engine` de `a6_driver.py`).
- A mesma captura: `capture-sidecar` no *namespace* de rede do alvo.
- O mesmo isolamento: `netem` só nos veths do lado do hospedeiro de uma rede Docker dedicada, nunca no
  `docker0` nem na interface física; remoção garantida ao fim de cada célula.
- Como no A6, o `netem` é aplicado nos dois veths (alvo e atacante), com metade do atraso em cada
  sentido. A perda e o *jitter* valem, portanto, para cada sentido.
- Os scripts do A6 não são alterados. Um driver novo (`a6b_driver.py`) importa as funções do A6 e
  acrescenta só os parâmetros de perda, *jitter* e MTU.

## Condições

Todas com RTT de 30 ms (atraso de 15 ms em cada sentido) e sem limite de vazão:

| Código | Condição | `netem` em cada veth |
|---|---|---|
| R30 | referência, repetição da célula de 30 ms do A6 na mesma sessão | `delay 15ms` |
| P1 | perda de 1% em cada sentido | `delay 15ms loss 1%` |
| P5 | perda de 5% em cada sentido | `delay 15ms loss 5%` |
| J10 | *jitter* de ±5 ms em cada sentido (RTT entre 20 e 40 ms) | `delay 15ms 5ms` |
| M1280 | MTU 1280 nos dois lados | `delay 15ms`, rede com `com.docker.network.driver.mtu=1280` |

No `netem`, o *jitter* reordena pacotes. Isso faz parte da condição J10 e é medido na calibração.

**Repetições:** 3 por célula: 6 ataques × 5 condições × 3 = 90 execuções. A ordem é intercalada por
repetição (repetição 1 de todas as condições e ataques, depois a 2, depois a 3) para diluir deriva do
hospedeiro.

**Calibração (antes da coleta, registrada):** entre dois contêineres de cada rede, 500 `ping` com
intervalo de 10 ms por condição. Tolerâncias:
- RTT médio de 30 ± 3 ms em todas as condições;
- desvio-padrão do RTT acima de 2 ms em J10;
- perda de ida e volta entre 0,5% e 4% em P1 e entre 6% e 14% em P5 (esperado ≈ 2,0% e 9,8%);
- em M1280, `ping -M do -s 1252` passa e `-s 1253` falha.

Se alguma tolerância falhar, a coleta não começa e o problema é registrado.

## Medidas

- **S0(ataque, motor):** conjunto de assinaturas que disparam em R30, na união das três repetições.
  No Zeek, `Notice::ACTION_LOG` não conta como assinatura: é uma ação do *framework*, e não uma
  detecção (mesma exclusão do A7).
- **Detecção** de uma célula por um motor: ao menos uma assinatura de S0 dispara. "Qualquer motor"
  é a disjunção dos três.
- **Retenção de pacotes:** média dos pacotes capturados nas três repetições da condição dividida pela
  média de R30, do mesmo ataque.
- **Retenção de assinaturas:** |assinaturas da célula ∩ S0| / |S0|, média das repetições.
- **Sanidade de R30:** a razão entre os pacotes de R30 e os da célula de 30 ms sem limite do A6 deve
  ficar entre 0,8 e 1,25, exceto no `ssh_bruteforce`, cujo volume não se mostrou robusto no A6 nem no
  A7. Se mais de um dos outros cinco ataques falhar, a coleta é declarada não comparável ao A6 e assim
  relatada.

## Previsões

Todas relativas a R30, pela média das três repetições.

**H1 — detecção.** Em todas as 24 células perturbadas (6 ataques × 4 condições), qualquer motor
detecta. Se alguma célula não detectar, relatar o ataque, a condição, o motor e as assinaturas de S0
que não dispararam.

**H2 — inundações sem resposta (`syn_flood`, `icmp_flood`).** A captura no alvo perde só o que se perde
no sentido de chegada, e as respostas do alvo são capturadas antes da perda no sentido de volta. Logo,
a retenção é ≈ 1 − p.
- P1 ∈ [0,95; 1,03] e P5 ∈ [0,90; 1,00]. A faixa é mais larga que 1 − p ± 0,02 porque,
  no `syn_flood`, retransmissões de SYN/ACK dependem da perda no sentido de volta.
- J10 e M1280 ∈ [0,95; 1,05].

**H3 — CoAP (requisição e resposta sequencial).** O cliente (`client.py` do `attack-coap-get-flood`,
aiocoap) envia uma requisição por vez, espera a resposta até `REQUEST_TIMEOUT_S` = 2,0 s e segue
adiante sem retransmitir dentro desse prazo. Cada requisição gera 4 pacotes e leva dois RTTs (A6 a
30 ms: 1.002 pacotes em 15 s ≈ 246 requisições). Modelo mecânico do A7 estendido para perda: cada
pacote do caminho crítico (k entre 2 e 4) é perdido com probabilidade p; uma perda custa o *timeout*
de 2,0 s; sem perda, a troca leva 2 × (RTT + 0,78 ms). Simulação de Monte Carlo (4.000 ensaios de três
repetições, semente 20261209, k = 2, 3 e 4), intervalo de 90% da união:
- P1: retenção ∈ [0,34; 0,75], centro 0,52 (k = 3);
- P5: retenção ∈ [0,09; 0,31], centro 0,17 (k = 3);
- J10: ∈ [0,90; 1,10], porque o RTT médio não muda;
- M1280: ∈ [0,95; 1,05], porque os datagramas são menores que 1.280 bytes.

O modelo estendido é considerado confirmado se P1 e P5 caírem nas faixas.

**H4 — varredura web (`nikto`, TCP, requisições em sequência).** A perda de um segmento de dados ou de um
SYN só se recupera por *timeout* de retransmissão: no mínimo 200 ms para dados e 1 s para SYN no Linux,
contra ~30 ms por troca. A retenção cai com a perda, de forma monotônica:
- retenção(P5) < retenção(P1) < 1;
- P1 ∈ [0,55; 0,97] e P5 ∈ [0,15; 0,70];
- J10 ∈ [0,85; 1,15];
- M1280 ∈ [0,95; 1,25], porque respostas maiores que o MSS se dividem em mais segmentos.

**H5 — varredura TCP (`nmap`) e força bruta SSH (`hydra`).** Sem previsão de volume: as duas ferramentas
adaptam o ritmo, e o volume do SSH não foi robusto no A6 nem no A7. Para elas vale só H1; o volume é
relatado de forma descritiva.

## Leitura

- Cada faixa é **confirmada** se a média das três repetições cair nela e **refutada** caso contrário;
  os valores são relatados em ambos os casos.
- A leitura por padrão de tráfego (H2 contra H3 e H4) é o resultado principal para a QP4. As faixas
  servem para não ajustar a interpretação depois de ver os dados.
- O A6b responde só às perturbações listadas, a 30 ms. Combinações com outras latências ou vazões
  ficam fora.

## Execução e desvios

- Driver `artefatos/a6_sensibilidade/a6b_driver.py`. Saídas em
  `artefatos/a6_sensibilidade/execucoes/a6b_perturbacoes/` (`calibracao.csv`, `a6b_coleta.csv`,
  capturas) e resultado em `artefatos/a6_sensibilidade/A6B_RESULTADO.md`.
- Uma célula com erro é reexecutada uma vez, ao final da coleta. Se falhar de novo, fica como faltante.
  Os dois casos são registrados no resultado.
- Guarda de carga do hospedeiro como no A6. Execução sem acompanhamento, retomável por célula.
