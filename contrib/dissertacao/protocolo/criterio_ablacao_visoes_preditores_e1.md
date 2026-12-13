# Ablação com e sem porta/protocolo nos pipelines congelados da frente C (E1) — pré-registro

Fixado em 2026-12-08, antes de qualquer execução da ablação. Cumpre a exigência do
`PROTOCOLO_ANALITICO_V1.md`, §8.2: "Resultados com/sem porta-protocolo e permissivo/restritivo
são ablações obrigatórias". Este documento trata da primeira (visões de preditores). A segunda
(esquemas de rotulagem) só foi feita no piloto (`L1/run01`, seis pares) e continua registrada
como limitação.

## Objeto e o que não muda

- Os 59 pares congelados (15 NTLFlowLyzer, 22 Scapy, 22 TShark), com os subconjuntos escolhidos
  em `run04` e avaliados uma vez em `run05`. Nada é reselecionado nem reajustado nos pipelines
  publicados. Os resultados desta ablação são descritivos e não alteram os números publicados.
- Mesmas amostras de desenvolvimento (`run01`–`run03`, 18 amostras por par), mesmo peso total por
  caso, mesmas regras de transformação (mediana, indicador de ausência, descarte com ausência ≥ 99%,
  variância nula ou valor dominante ≥ 99,5%, ponderados por caso) e mesma floresta (300 árvores,
  Gini, profundidade livre, `min_samples_leaf=2`, `max_features=sqrt`,
  `class_weight=balanced_subsample`, semente 20260901). O `n_jobs` pode ser maior que 4, o que não
  altera a floresta.
- Mesmo teste: os seis casos de `run05` de cada par (ataque em L1–L3 e os três perfis benignos),
  linhas com `analysis_included`, limiar 0,5, métricas por nível contra os três perfis com peso igual
  por caso, média dos três níveis, e macro média dos pares por extrator. O motor de métricas é o
  mesmo dos pipelines congelados (`aplicar_pipelines_confirmacao_validacao_a2_run04_catalogo_v2.py`).

## As três versões de cada par

- **R (restritiva, publicada):** o subconjunto congelado de cada par, com o modelo congelado.
- **P (permissiva):** o subconjunto congelado acrescido dos campos de porta e protocolo do extrator,
  transformados pelas mesmas regras, ajustadas no desenvolvimento.
- **O (só identificadores):** apenas os campos de porta e protocolo, para medir quanto eles sozinhos
  separam ataque e benigno no par.

Campos de porta e protocolo, recuperados dos CSV de origem pela chave
(`source_part`, `source_row_number`) gravada em cada linha materializada:

| Extrator | Campos |
|---|---|
| NTLFlowLyzer | `src_port`, `dst_port`, `protocol` (TCP = 6, UDP = 17, ICMP = 1; outros, ausente) |
| Scapy | `src_port`, `dst_port`, `ip_proto` |
| TShark | `tcp.srcport`, `tcp.dstport`, `udp.srcport`, `udp.dstport`, `ip.proto` |

"Serviço" não entra: dentro de cada par, ataque e benigno são do mesmo serviço, e o campo seria
constante. Campos textuais redundantes (`l4`, `_ws.col.protocol`) também não entram; o protocolo
já está em forma numérica. Endereços IP e MAC continuam excluídos, como no protocolo.

## Medidas (primárias)

1. Por extrator, a macro média das quatro métricas em R, P e O, e a diferença P − R.
2. Por par, a diferença P − R na acurácia balanceada; contagem de pares com aumento maior que
   0,01 e com redução maior que 0,01.
3. Por extrator, a contagem de pares em que O, só com porta e protocolo, alcança acurácia balanceada
   de pelo menos 0,95.

## Conferências antes da leitura

- O caminho de avaliação, aplicado aos modelos congelados (R), deve reproduzir as métricas
  publicadas de `run05` em todos os pares (diferença absoluta menor que 1e-9).
- O caminho de ajuste, reaplicado a R com os mesmos dados, deve reproduzir a floresta congelada
  (mesmo `model_semantic_sha256`) em ao menos um par de cada extrator; se não reproduzir, o
  resultado é relatado, e P e O são comparados com o R reajustado pelo mesmo caminho.
- Pares em que algum campo de porta ou protocolo não for encontrado na origem são relatados à parte,
  sem imputação extra.

## Regras de leitura (fixadas antes)

- Se O alcançar acurácia balanceada ≥ 0,95 na maioria dos pares de um extrator, porta e protocolo,
  sozinhos, separam ataque e benigno nesse extrator; uma visão permissiva estaria sujeita a medir o
  cenário, e a escolha da visão restritiva fica justificada empiricamente.
- Se P − R for pequeno (|Δ| ≤ 0,01) na trilha de fluxo e grande nas de pacote, a visão permissiva
  inflaria sobretudo os resultados de pacote, em que o tamanho do quadro é o único preditor restritivo.
- Nenhum resultado desta ablação muda os números publicados nem a escolha dos subconjuntos.

## Fora do escopo

- A ablação dos esquemas de rotulagem (permissivo × restritivo) além do piloto.
- O teste de cenário em L0 com os pipelines congelados (aplicar os modelos às capturas de L0, em que
  o ataque não é acionado). O diagnóstico preliminar de 02/11 (TShark, sete ataques) continua sendo a
  única evidência desse tipo e é citado como preliminar.
