# Consolidação dos resultados finais A2 — Frente C / QP6

Esta etapa projeta, em artefatos analíticos e tabelas, os resultados finais já
congelados e auditados da seleção A2. O nome histórico do diretório
`preparacao_qp4` é preservado somente para manter a proveniência dos arquivos;
na estrutura vigente da dissertação, a investigação corresponde à Frente C e à
QP6.

## Contrato analítico

O consolidador lê exclusivamente oito JSONs versionados: seleção e respectiva
auditoria, plano pré-confirmação e respectiva auditoria, confirmação em
`run04` e respectiva auditoria, além do teste final em `run05` e sua auditoria.
Seus SHA-256 normativos estão fixados nos dois mecanismos.

A operação não abre Parquets, modelos ou checkpoints ignorados pelo Git. Ela
não realiza nova inferência, ajuste, seleção de atributos, recalibração de
limiar, escolha orientada pelo teste, união de linhas entre extratores ou
ajuste de modelo entre pares. As médias são macroagregações descritivas: primeiro
entre níveis dentro de cada par, como já congelado nos manifestos, e depois
entre pares do grupo pertinente.

O universo consolidado contém 59 pares analisáveis, distribuídos entre 15
pares NTLFlowLyzer, 22 Scapy e 22 TShark. Ele cobre 22 ataques e quatro das sete
famílias do catálogo. Essa cobertura parcial permanece explícita para impedir
uma alegação de núcleo universal de atributos.

O auditor não importa o consolidador. Ele reconstrói de forma independente os
59 registros por par, as macroagregações, o catálogo de atributos, a
reconciliação entre extratores e os bytes esperados de cada artefato derivado.

## Verificações antes do commit

As quatro ações abaixo são rápidas e não materializam resultados:

```bash
analises/preparacao_qp4/executar_consolidacao_resultados_finais_a2_catalogo_v2.sh dry-run
analises/preparacao_qp4/executar_consolidacao_resultados_finais_a2_catalogo_v2.sh smoke-test
analises/preparacao_qp4/executar_consolidacao_resultados_finais_a2_catalogo_v2.sh audit-dry-run
analises/preparacao_qp4/executar_consolidacao_resultados_finais_a2_catalogo_v2.sh audit-smoke-test
```

As ações que escrevem resultados são bloqueadas enquanto consolidador,
auditor, lançador e este documento não estiverem versionados e idênticos ao
`HEAD`.

## Execução após o commit

A consolidação processa apenas metadados e normalmente termina em menos de um
segundo, portanto não requer `tmux`:

```bash
analises/preparacao_qp4/executar_consolidacao_resultados_finais_a2_catalogo_v2.sh all
analises/preparacao_qp4/executar_consolidacao_resultados_finais_a2_catalogo_v2.sh status
```

Também é possível executar `build` e `audit` separadamente. A conclusão
esperada é uma consolidação `completed` com 59 pares e 23 nomes exatos de
atributos, seguida por auditoria `approved`.

## Artefatos versionáveis

O construtor produz:

- `consolidacao_resultados_finais_a2_catalogo_v2.json`, manifesto canônico com
  resultados por par, agrupamentos, catálogo de atributos e limites de
  interpretação;
- `resultados_finais_a2_por_par_catalogo_v2.csv`, visão tabular dos 59 pares;
- `catalogo_atributos_finais_a2_catalogo_v2.csv`, recorrência e evidências dos
  23 atributos exatos;
- três tabelas LaTeX de teste final por extrator, variação entre validação e
  teste e atributos recorrentes;
- `RESULTADO_CONSOLIDACAO_FINAL_A2_CATALOGO_V2.md`, síntese humana dos números.

O auditor acrescenta
`resultado_auditoria_consolidacao_resultados_finais_a2_catalogo_v2.json`.
Somente após sua aprovação as tabelas e conclusões devem ser incorporadas aos
capítulos da dissertação.

SHAP e a comparação entre políticas permissiva e restritiva não fazem parte
desta primeira consolidação, pois o fluxo atual não contém entradas finais
congeladas e auditadas para essas duas análises. A exclusão evita misturar
evidências com graus de maturidade distintos.
