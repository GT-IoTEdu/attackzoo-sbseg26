# Compatibilidade do piloto com o catálogo v2

## Resultado

Os 21 pares ataque--extrator da matriz piloto v1 foram projetados no contrato
da matriz de catálogo v2 e aprovados sem divergência. Foram executadas 203
verificações sobre identidade, família, unidade amostral, cobertura dos três
runs de desenvolvimento, escopo das fontes, hashes, linhas, agregação, domínio
das decisões e compatibilidade de transporte do NTLFlowLyzer.

| Decisão preservada | Pares |
|---|---:|
| `eligible_direct` | 3 |
| `eligible_after_aggregation` | 5 |
| `partial_protocol_after_reextraction_and_aggregation` | 1 |
| `structurally_unavailable_current_schema` | 12 |
| **Total compatível** | **21** |

Nenhuma decisão nova do catálogo foi tomada nesta passagem. O resultado contém
uma semente v2 para cada par, copiada da matriz congelada v1 e ligada às fontes
correspondentes do inventário de desenvolvimento.

## Tratamento da reextração parcial

Na matriz v1, o par
`recon_port_scanner_aggressive`--NTLFlowLyzer registrava zero linhas porque a
reextração parcial ainda era necessária. O inventário v2 contém os três
artefatos TCP posteriormente recuperados. O verificador aceita essa evolução de
evidência, mas preserva a decisão
`partial_protocol_after_reextraction_and_aggregation`: UDP e ICMP continuam
fora da trilha e não são imputados.

## Proteção dos splits

As fontes ligadas às sementes pertencem somente a `L1/run01`--`run03`. O
resultado registra zero artefatos protegidos abertos; `run04` e `run05` não
foram usados.

## Reprodução

```bash
python3 -B \
  analises/preparacao_qp4/verificar_compatibilidade_piloto_catalogo_v2.py \
  --dry-run

python3 -B \
  analises/preparacao_qp4/verificar_compatibilidade_piloto_catalogo_v2.py
```

O resultado verificável está em
`resultado_compatibilidade_piloto_catalogo_v2.json`. O próximo passo é revisar
os 159 pares ainda não classificados, por família e com os três extratores do
mesmo ataque avaliados em conjunto.
