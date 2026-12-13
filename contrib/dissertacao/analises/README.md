# Artefatos analíticos da dissertação

Este diretório reúne scripts, manifestos e resultados compactos produzidos a
partir da campanha canônica. Os PCAPs e demais fontes do AttackZoo são tratados
somente para leitura.

| Caminho | Conteúdo |
|---|---|
| `manifesto_canonico/` | Manifesto de 1.200 casos, hashes, tamanhos, linhas, esquemas e interpretação das falhas. |
| `dicionarios_atributos/` | Inventário real dos cabeçalhos e tipos amostrados de NTLFlowLyzer, TShark e Scapy. |
| `ntlflowlyzer/` | Diagnóstico SLL2, matriz de elegibilidade, piloto e controlador de reextração. |
| `ids/` | Ambiente congelado, seleção e controlador retomável do piloto offline dos três IDSs. |
| `campanha_benigna/` | Ambiente, controladores, auditores e resultados da linha de base benigna independente. |
| `preparacao_qp4/` | Seleção prévia, controlador em lotes com guardrails e auditor do primeiro piloto da QP6. O nome do diretório preserva a numeração anterior à renumeração das QPs (06/10/2026), referenciada por caminhos em scripts e manifestos. |
| `inventariar_atributos.py` | Gerador reexecutável dos dicionários de atributos. |

O protocolo que governa o uso desses dados está em
`protocolo/PROTOCOLO_ANALITICO_V1.md`.

## Verificações rápidas

```bash
python3 -B protocolo/validar_protocolo.py \
  --attackzoo-root ../attackzoo-sbseg26 \
  --strict-provenance

python3 -B analises/inventariar_atributos.py --overwrite

python3 -B analises/validar_artefatos_t02.py
```

As saídas volumosas e retomáveis sob `analises/ntlflowlyzer/execucoes/`,
`analises/ids/execucoes/` e `analises/preparacao_qp4/execucoes/` não são
versionadas. Manifestos, resumos, dicionários e relatórios compactos devem ser
registrados no Git.
