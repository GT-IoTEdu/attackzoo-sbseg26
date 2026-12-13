# Ablação com e sem porta/protocolo nos pipelines congelados (E1) — resultado

Executado em 2026-12-08, conforme o pré-registro `protocolo/criterio_ablacao_visoes_preditores_e1.md`,
fixado antes da execução. Script: `ablacao_visoes_preditores_e1.py`; saídas em
`execucoes/ablacao_visoes_e1/` (`pairs/*/*.json`, `resumo.json`, `cache/`); log em
`execucoes/ablacao_visoes_e1.log`. Duração: cerca de 40 min.

## Conferências

- **Avaliação:** com os modelos congelados, o caminho de avaliação reproduziu as métricas publicadas de
  `run05` em 59 de 59 pares (diferença absoluta < 1e-9).
- **Ajuste:** a floresta reajustada pelo mesmo caminho reproduziu a congelada (mesmo
  `model_semantic_sha256`) em 59 de 59 pares. A comparação usa, portanto, os modelos publicados como R.
- **Junção:** os campos de porta e protocolo vieram dos CSV de origem pela chave
  (`source_part`, `source_row_number`). Um preditor congelado foi comparado linha a linha com a origem em
  114.834.064 linhas, sem nenhuma divergência. Nas origens em várias partes, a numeração é acumulada
  entre partes (cada parte com cabeçalho próprio), e o índice foi ajustado para isso.
- **Campos retidos:** as regras congeladas de transformação descartaram o protocolo quando ele era
  constante no par. Ficaram, conforme o par, as portas de origem e de destino, seus indicadores de
  ausência (TCP × UDP nas trilhas de pacote) e o protocolo.

## Resultado por extrator (`run05`, L1–L3; macro média dos pares)

| Extrator | Pares | R (publicado) | P (R + porta/protocolo) | O (só porta/protocolo) | Pares com O ≥ 0,95 |
|---|---:|---:|---:|---:|---:|
| NTLFlowLyzer | 15 | 0,9989 | 0,9989 | 0,8943 | 10 |
| Scapy | 22 | 0,8603 | 0,8792 | 0,8068 | 12 |
| TShark | 22 | 0,8603 | 0,8794 | 0,8068 | 12 |

Acurácia balanceada. As outras métricas seguem o mesmo padrão (`resumo.json`).

- **O (só identificadores):** porta e protocolo, sozinhos, alcançam acurácia balanceada ≥ 0,95 na maioria
  dos pares: 10 de 15 no fluxo e 12 de 22 em cada trilha de pacote (todas as inundações, as forças brutas
  SSH e Telnet, o Slowloris, a varredura ICMP e a varredura SNMP). Abaixo de 0,95 ficam o MQTT, a
  enumeração SMB e as varreduras de portas, cujas portas variam com a varredura.
- **P − R no fluxo:** nenhuma diferença (0,9989 nas duas versões; nenhum par com |Δ| > 0,01).
- **P − R no pacote:** média de +0,019, com efeitos opostos.
  - Aumento em 6 pares: força bruta SSH (0,72 → 1,0), força bruta Telnet (0,71 → 1,0), inundação HTTP
    (0,60 → 1,0), Slowloris (0,69 → 1,0), inundação SYN (0,96 → 1,0) e varredura TCP (0,89 → 0,91).
  - Redução em 7 pares: varreduras de vulnerabilidades (0,97 → 0,69), de identificação de SO
    (0,92 → 0,69), agressiva (0,89 → 0,75), UDP (0,69 → 0,62), enumeração SMB (0,76 → 0,61) e os dois
    MQTT (0,56 → 0,53–0,54). Nesses ataques, os valores de porta aprendidos em `run01`–`run03` não se
    repetem em `run05`.

## Leitura pelas regras fixadas antes

- Regra 1 (O ≥ 0,95 na maioria dos pares) atendida nos três extratores: porta e protocolo, sozinhos,
  separam ataque e benigno; uma visão permissiva estaria sujeita a medir o cenário, e a escolha da
  visão restritiva fica justificada empiricamente.
- Regra 2: P − R é nulo no fluxo, e, no pacote, a média é pequena (+0,02) porque esconde efeitos opostos.
  Onde a porta é estável entre repetições, ela leva a acurácia a 1,0; onde varia, piora a generalização.
  Nos dois casos, o sinal é do cenário (ferramenta e pilha), e não do comportamento do ataque.
- Nada muda nos números publicados nem na escolha dos subconjuntos.

## O que continua fora

- O teste de cenário em L0 com os pipelines congelados. A ablação não responde se o tamanho do quadro,
  único preditor restritivo das trilhas de pacote, também codifica o cenário; o diagnóstico preliminar
  de 02/11 (TShark, sete ataques) indicou que sim no CoAP.
- A ablação dos esquemas de rotulagem (permissivo × restritivo) além do piloto.
