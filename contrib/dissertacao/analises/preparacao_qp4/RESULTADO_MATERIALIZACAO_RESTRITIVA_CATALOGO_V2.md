# Resultado — materialização restritiva do catálogo v2 em L1

## Resultado executivo

A aplicação das 63 regras congeladas a `L1/run01`--`run03` foi concluída e
auditada. O lote contém 378 Parquets: 189 casos adversariais e 189 controles
benignos deduplicados. Os 96 checkpoints anteriores à correção do alias legado
foram preservados por migração controlada; as 282 tarefas restantes foram
materializadas pela revisão corrigida.

A auditoria independente aprovou 378/378 artefatos, sem erros. Ela recalculou
hashes das fontes e saídas, percorreu os Parquets em blocos, conferiu esquemas,
domínios, cardinalidades, rótulos, proveniência e proteção dos splits.

| Medida | Resultado |
|---|---:|
| Parquets adversariais | 189 |
| Parquets benignos | 189 |
| Linhas totais | 141.862.920 |
| Linhas incluídas | 118.285.060 |
| Rótulos de ataque | 118.253.914 |
| Rótulos benignos | 31.146 |
| Linhas indeterminadas | 23.577.860 |
| Volume Parquet | 1.159.548.848 bytes |

## Trilhas independentes

| Extrator | Tarefas | Linhas | Incluídas | Ataque | Benigno |
|---|---:|---:|---:|---:|---:|
| NTLFlowLyzer | 90 | 7.657.002 | 7.579.066 | 7.578.180 | 886 |
| Scapy | 144 | 67.102.959 | 55.352.997 | 55.337.867 | 15.130 |
| TShark | 144 | 67.102.959 | 55.352.997 | 55.337.867 | 15.130 |

As contagens entre extratores não são tratadas como unidades equivalentes. Os
nove casos NTL de varredura agressiva, varredura de sistema operacional e
enumeração SMB preservam obrigatoriamente a interpretação `tcp_subset_only`.

## Integridade e limitações

- Nenhum caso adversarial materializado ficou sem linha positiva.
- Nenhum controle benigno recebeu rótulo de ataque ou proveniência adversarial.
- Identificadores absolutos, portas e protocolo não aparecem como preditores na
  visão restritiva.
- Os 117 pares estruturalmente indisponíveis permanecem fora do conjunto; não
  houve imputação entre extratores.
- Somente `run01`--`run03` foram observados. Validação e teste continuam
  protegidos.

Artefato de auditoria:

- `resultado_auditoria_materializacao_restritiva_catalogo_v2.json` — SHA-256
  `0e2316510724834431e488447ac8606bcb6010ea63fc96344b6adc7b83d61211`.

## Próxima etapa

O protocolo exige presença de atributos em pelo menos dois níveis antes da
declaração de estabilidade. Portanto, a próxima etapa é aplicar as mesmas 63
regras, sem recalibração, a `L2/L3` nos três runs de desenvolvimento. Os
controles benignos já auditados serão reutilizados por referência. Só depois
dessa extensão começa a seleção A2.
