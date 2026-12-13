# Aplicação final A2 no teste `run05`

Esta etapa aplica uma única vez ao `run05` os 59 pipelines finais congelados e
aprovados na confirmação `run04`. Ela não ajusta modelos ou transformadores,
não seleciona atributos, não compara candidatos, não troca o pipeline final e
não recalibra o limiar de decisão de 0,5.

## Contrato analítico

Cada par usa exatamente o `final_choice` do manifesto de confirmação com
SHA-256
`0606910b045e26643d10d447bfb40b31d6d7ade1fe670cfb0d704d2f96090d5f`.
Os 59 pipelines são subconjuntos reduzidos: cinco atributos nos 15 pares
NTLFlowLyzer, `frame_len` nos 22 pares Scapy e `frame.len` nos 22 pares TShark.
Seus modelos continuam os
artefatos ajustados somente com `run01`--`run03`; a aplicação apenas fixa
`n_jobs=1` em memória para a inferência determinística, sem regravar o modelo.

O teste usa os 234 Parquets `run05` materializados e auditados, SHA-256
`4b20b23f523fc3090a68db2cdd814931877edb31508ca4830475d58fc7444531` e
`89fc09079c2485a9a5dd48027df39ca17c2af51346a9b31fc15bca3224bb9520`.
Por par são seis casos: três ataques, um por nível, e três controles benignos
pareados por serviço. Somente linhas com `analysis_included=true` entram na
avaliação.

As métricas são balanced accuracy, macro-F1, MCC e average precision como
PR-AUC. Cada ataque é comparado aos três controles com peso igual por caso, e o
resultado do par é a média aritmética de `L1`, `L2` e `L3`. Os intervalos
percentis de 95% usam as 2.000 reamostragens estratificadas de casos físicos já
definidas, exclusivamente como descrição de incerteza. Nenhuma métrica ou
intervalo do teste participa de aceitação, escolha, correção ou fallback.

O aplicador persiste um checkpoint atômico por par e pode retomar uma execução
interrompida. O auditor usa outro motor de transformação e cálculo, recompõe
previsões, hashes, métricas, bootstrap e agregações e exige igualdade semântica
integral. Dados intermediários de probabilidade são temporários e removidos ao
fim de cada par.

## Verificações antes do commit

Os ensaios abaixo conferem contratos e arquivos de pipeline, mas não abrem os
Parquets de teste nem acessam seus valores:

```bash
analises/preparacao_qp4/executar_teste_final_a2_run05_catalogo_v2.sh dry-run
analises/preparacao_qp4/executar_teste_final_a2_run05_catalogo_v2.sh smoke-test
analises/preparacao_qp4/executar_teste_final_a2_run05_catalogo_v2.sh audit-dry-run
analises/preparacao_qp4/executar_teste_final_a2_run05_catalogo_v2.sh audit-smoke-test
```

O launcher impede a execução longa enquanto aplicador, auditor, launcher e
este documento não estiverem versionados e idênticos ao `HEAD`.

## Execução persistente

Após o commit, iniciar a aplicação em `tmux`:

```bash
analises/preparacao_qp4/executar_teste_final_a2_run05_catalogo_v2.sh start
analises/preparacao_qp4/executar_teste_final_a2_run05_catalogo_v2.sh status
```

O andamento também pode ser acompanhado com `log` ou `attach`. Uma interrupção
externa é retomada com `resume`; pausas do guardrail retornam código 75 e são
retentadas automaticamente após 300 segundos. A conclusão esperada é:

```text
[test] state=finished exit=0
[test] controller_state=completed phase=finished pairs=59/59 current_pair=None
```

O resultado versionável será
`manifesto_teste_final_a2_run05_catalogo_v2.json`. Além das médias, ele preserva
métricas por nível, contagens dos casos, diagnósticos dos atributos selecionados
e digests das previsões. Ele deve ser avaliado antes da auditoria. A auditoria
é iniciada separadamente e o launcher só a libera quando reconhece uma
aplicação completa produzida pelo aplicador corrente:

```bash
analises/preparacao_qp4/executar_teste_final_a2_run05_catalogo_v2.sh audit-dry-run
analises/preparacao_qp4/executar_teste_final_a2_run05_catalogo_v2.sh audit-start
analises/preparacao_qp4/executar_teste_final_a2_run05_catalogo_v2.sh audit-status
```

A saída esperada da auditoria é:

```text
[test-audit] state=finished exit=0
[test-audit] controller_state=approved phase=finished pairs=59/59 approved=59 rejected=0 current_pair=None
```

Seu resultado versionável será
`resultado_auditoria_teste_final_a2_run05_catalogo_v2.json`. O diretório
`execucoes/teste_final_a2_run05_catalogo_v2/` permanece ignorado pelo Git e
contém apenas checkpoints, logs, locks e arquivos de estado retomáveis.
