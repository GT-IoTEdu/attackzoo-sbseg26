# Auditoria integral do corpus canônico

**Campanha:** `all_5runs_4levels`

**Data da auditoria:** 01/09/2026

**Protocolo:** `dissertacao-qp4-qp5-v1.0`

## Resultado executivo

O corpus canônico passou na auditoria de integridade com uma única limitação
esperada e já diagnosticada: os 1.200 CSVs NTLFlowLyzer originais são vazios
porque o NTLFlowLyzer 0.1.0 não interpreta o encapsulamento
`DLT_LINUX_SLL2`. Não houve ausência, vazio, erro de leitura ou divergência de
matriz em PCAP, `meta.json`, TShark, Scapy ou dataset consolidado.

O auditor bruto informa `audit_pass_count: 0` porque seu critério exige sucesso
simultâneo dos três extratores. Os únicos códigos encontrados em todos os 1.200
casos foram `empty_ntlflowlyzer` e `reported_failure_ntlflowlyzer`; a contagem de
qualquer problema não relacionado ao NTLFlowLyzer é zero. Portanto, esse número
bruto não deve ser descrito como 1.200 casos corrompidos.

## Cobertura da matriz

| Verificação | Resultado |
|---|---:|
| Ataques | 60 |
| Níveis | 4 |
| Repetições | 5 |
| Casos esperados/encontrados | 1.200/1.200 |
| Chaves duplicadas | 0 |
| Chaves ausentes | 0 |
| Desenvolvimento (`run01`–`run03`) | 720 casos |
| Validação (`run04`) | 240 casos |
| Teste protegido (`run05`) | 240 casos |

Cada nível possui 300 casos. A auditoria calculou hashes, tamanhos, contagens de
linhas e esquemas de 7.200 artefatos, totalizando 491.815.957.049 bytes
(aproximadamente 458,0 GiB lidos).

## Artefatos

| Artefato | Presentes | Não vazios | Linhas de dados | Esquemas | Bytes |
|---|---:|---:|---:|---:|---:|
| `meta.json` | 1.200 | 1.200 | — | — | 438.792.826 |
| PCAP | 1.200 | 1.200 | — | — | 165.178.524.845 |
| TShark | 1.200 | 1.200 | 636.600.466 | 1 × 14 colunas | 52.226.802.537 |
| Scapy | 1.200 | 1.200 | 636.600.466 | 1 × 12 colunas | 38.134.550.708 |
| Dataset consolidado | 1.200 | 1.200 | 1.273.200.932 | 1 × 34 colunas | 235.837.286.133 |
| NTLFlowLyzer original | 1.200 | 0 | 0 | 0 | 0 |

PCAPs, metadados, TShark, Scapy e datasets possuem 1.200 hashes SHA-256
distintos dentro de cada classe. O dataset consolidado contém exatamente a soma
das linhas TShark e Scapy, mas permanece um artefato derivado; as duas unidades
não serão tratadas como uma única amostra na QP6.

## Qualificação reparada do NTLFlowLyzer

A trilha reparada externa à campanha original cobre os 23 ataques compatíveis
com IPv4/TCP em `L1/run01`–`run03`: 69/69 casos válidos, 24.764.678 pacotes,
7.721.746 fluxos e 10.644.377.112 bytes em 75 CSVs. O esquema possui 347
colunas. Esse conjunto qualifica o pipeline e não substitui os 1.200 arquivos
originais nem representa os protocolos incompatíveis.

## Decisão de passagem

O corpus pode avançar para a T02 observando quatro regras:

1. nunca usar os CSVs NTLFlowLyzer originais;
2. declarar o escopo restrito de qualquer resultado NTLFlowLyzer reparado;
3. manter TShark e Scapy como trilhas separadas;
4. preservar `run05` apenas para o teste final definido no protocolo.

## Reprodução

Na raiz do repositório da dissertação:

```bash
python3 -B ../attackzoo-sbseg26/contrib/scripts/campaign_manifest.py \
  --campaign-dir ../attackzoo-sbseg26/experiments/all_5runs_4levels \
  --output-dir analises/manifesto_canonico \
  --content full \
  --workers 8 \
  --progress-interval 100 \
  --overwrite
```

O comando abre as fontes somente para leitura. Os resultados congelados desta
execução são:

| Arquivo | SHA-256 |
|---|---|
| `manifest.csv` | `8f41d5d98c49e3a5c0ff5ffc0ab4dd4c7062f5fee9a7f6e9358a19a1ff3daa1a` |
| `summary.json` | `b93b7cb1e92de62748035d52f3c45b299566c331b45e1b4c0a0771b5acd3f60a` |

`summary_interpretado.json` contém a mesma decisão em formato legível por
máquina. O inventário dos cabeçalhos encontra-se em
`analises/dicionarios_atributos/`.
