# Consolidação final A2 — Frente C / QP6

Este relatório é uma projeção descritiva de manifestos versionados e auditados. Não houve nova inferência, ajuste, seleção ou decisão orientada pelo teste.

## Escopo

- 59 pares analisáveis, 22 ataques e quatro das sete famílias do catálogo;
- 119 atribuições de atributos finais e 23 nomes exatos distintos;
- 29 pares com valor 1,0 nas quatro métricas agregadas de teste;
- 22/22 ataques com métricas idênticas entre Scapy e TShark.

## Resultados por extrator

| Extrator | Pares | BA | Macro-F1 | MCC | PR-AUC |
|---|---:|---:|---:|---:|---:|
| NTLFlowLyzer | 15 | 0,9989 | 0,9993 | 0,9986 | 0,9992 |
| Scapy | 22 | 0,8603 | 0,8571 | 0,7428 | 0,8046 |
| TShark | 22 | 0,8603 | 0,8571 | 0,7428 | 0,8046 |

## Atributos NTLFlowLyzer mais recorrentes

- `ack_flag_counts`: 11/15 pares, 4 famílias e 5 serviços.
- `ack_flag_percentage_in_total`: 11/15 pares, 4 famílias e 5 serviços.
- `bwd_ack_flag_counts`: 8/15 pares, 3 famílias e 3 serviços.
- `bwd_ack_flag_percentage_in_total`: 8/15 pares, 3 famílias e 3 serviços.
- `bwd_bytes_rate`: 6/15 pares, 3 famílias e 3 serviços.

Scapy e TShark conservaram somente `frame_len` e `frame.len`, respectivamente. A recorrência integral desses atributos decorre do espaço elegível unitário e não prova, isoladamente, generalidade discriminativa.

## Limites

- Os resultados cobrem 59 pares ataque-extrator, 22 ataques e quatro das sete famílias.
- As trilhas dos extratores têm unidades observacionais distintas e suas linhas não foram reunidas.
- Scapy e TShark conservaram apenas o comprimento do quadro; a recorrência é estruturalmente trivial.
- Os resultados do NTLFlowLyzer aplicam-se somente ao subconjunto IPv4/TCP elegível.
- Os rótulos derivam de regras de tráfego congeladas e não comprovam isoladamente o sucesso do ataque.
- As métricas de teste e os intervalos bootstrap são descritivos e não alteraram qualquer pipeline.
- Não se reivindica um núcleo universal de atributos nos três extratores e nas sete famílias.
- A interpretação SHAP e a comparação permissiva versus restritiva estão fora desta consolidação.

Manifesto de teste: `959596d0de6a16fc386707d5b813f7718668417dd86a107bed4f4a94a08ab5f9`.
