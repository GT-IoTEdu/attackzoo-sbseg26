# Inventário real de atributos

**Gerado em:** 2026-09-01T12:45:36+00:00

Este inventário lê os cabeçalhos de todos os CSVs disponíveis e até 5 linhas por arquivo somente para inferência preliminar de tipo. A descrição semântica de cada atributo permanece pendente de revisão manual.

| Extrator | Arquivos-fonte | Com cabeçalho | Vazios | Esquemas | União de atributos |
|---|---:|---:|---:|---:|---:|
| ntlflowlyzer | 75 | 75 | 0 | 1 | 347 |
| tshark | 1200 | 1200 | 0 | 1 | 14 |
| scapy | 1200 | 1200 | 0 | 1 | 12 |

## Interpretação

- NTLFlowLyzer usa somente os CSVs reparados e persistidos da execução `L1/run01-run03`; os 1.200 CSVs originais vazios permanecem documentados no manifesto.
- TShark e Scapy usam os 1.200 arquivos da campanha canônica.
- Variações de esquema são preservadas; a união de atributos não autoriza preencher protocolos estruturalmente ausentes como se fossem observações zero.
- Tipos inferidos derivam de uma amostra operacional e devem ser confirmados pelo pipeline de preparação em leitura por blocos.

Os nomes, frequências de presença, posições e tipos amostrados estão em `dicionario_atributos.csv`; os cabeçalhos completos de cada variante estão em `esquemas_atributos.json`.
