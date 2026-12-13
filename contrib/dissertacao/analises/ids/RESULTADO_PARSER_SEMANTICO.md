# Resultado do parser semântico comum

**Data:** 6 de setembro de 2026

**Ambiente:** `ids_clean_upstream_environment_v1`

**Escopo:** piloto exploratório `L1/run01`, com 12 ataques × 3 motores.

## Validações aplicadas

- 36/36 tarefas estavam concluídas;
- cada `image_id` coincidiu com o inventário limpo congelado;
- cada tarefa foi ligada ao `meta.json` e ao SHA-256 de seu PCAP;
- detecção exigiu simultaneamente janela do ataque com tolerância de ±1 s,
  endpoint declarado e assinatura previamente presente no mapeamento;
- eventos de decoder/diagnóstico foram contabilizados separadamente e não
  puderam produzir um desfecho de detecção;
- logs de protocolo do Zeek foram tratados como visibilidade, não detecção.

## Desfechos exploratórios

| Desfecho por caso × motor | Tarefas |
|---|---:|
| Detecção específica | 2 |
| Detecção genérica semanticamente relacionada | 1 |
| Alerta não relacionado | 3 |
| Somente visibilidade | 30 |
| Nenhuma evidência | 0 |
| **Total** | **36** |

As duas detecções específicas pertencem ao
`recon_port_scanner_aggressive`: SID `122:1:1` no Snort e SID `1:2024364:5`
no Suricata. O Snort produziu a detecção genérica relacionada do
`web_sql_injection` por duas assinaturas que reconhecem elementos do payload,
mas não identificam especificamente SQL injection.

## Limite metodológico

O mapeamento `mapeamento_semantico_piloto_v1.json` foi derivado depois da
execução de `L1/run01`; por isso serve para testar o parser e documentar o
piloto, não como resultado confirmatório. O mapeamento da matriz de base deverá
ser revisado usando somente `run01`–`run04` e congelado antes de abrir
`run05`.

## Reprodução

```bash
python3 -B analises/ids/parsear_resultados_semanticos.py
```

As saídas compactas ficam em
`analises/ids/resultados_semanticos/piloto_limpo_l1_run01/`.
