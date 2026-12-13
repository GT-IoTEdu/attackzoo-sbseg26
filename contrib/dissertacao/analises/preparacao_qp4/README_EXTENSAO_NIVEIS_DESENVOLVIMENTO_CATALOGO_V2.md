# Extensão restritiva aos níveis L2/L3 de desenvolvimento

Esta etapa antecede a seleção A2 porque o protocolo exige presença do atributo
em pelo menos dois níveis. As 63 regras congeladas em `L1` serão aplicadas sem
recalibração a `L2` e `L3`, usando apenas `run01`--`run03`.

O primeiro passo é o inventário íntegro das fontes. O dry-run resolve somente
os 378 casos permitidos e confirma 666 arquivos físicos: 144 metadados, 144
PCAPs e 378 CSVs. A leitura completa para SHA-256 soma aproximadamente 65 GiB,
por isso é executada em `tmux` e possui checkpoint por arquivo.

## Execução do inventário

```bash
cd /home/leonardo/Dissertacao/Overleaf
analises/preparacao_qp4/executar_inventario_extensao_niveis_catalogo_v2.sh dry-run
analises/preparacao_qp4/executar_inventario_extensao_niveis_catalogo_v2.sh start
```

Acompanhamento:

```bash
analises/preparacao_qp4/executar_inventario_extensao_niveis_catalogo_v2.sh status
analises/preparacao_qp4/executar_inventario_extensao_niveis_catalogo_v2.sh attach
```

Para desacoplar a visualização sem interromper, use `Ctrl-b`, depois `d`. Em
caso de interrupção ou guardrail, retome com:

```bash
analises/preparacao_qp4/executar_inventario_extensao_niveis_catalogo_v2.sh resume
```

O estado final esperado é `state=finished exit=0` e
`hash_checkpoints=666/666`. O resultado versionável será
`inventario_fontes_extensao_niveis_catalogo_v2.json`; logs e checkpoints ficam
no diretório ignorado
`analises/preparacao_qp4/execucoes/inventario_extensao_niveis_catalogo_v2`.

## Auditoria independente do inventário

O auditor não reutiliza os hashes produzidos pelo construtor. Ele recalcula os
64,23 GiB de entradas e mantém seus próprios 666 checkpoints. Antes da execução
longa:

```bash
analises/preparacao_qp4/executar_auditoria_inventario_extensao_niveis_catalogo_v2.sh dry-run
```

Execução persistente e acompanhamento:

```bash
analises/preparacao_qp4/executar_auditoria_inventario_extensao_niveis_catalogo_v2.sh start
analises/preparacao_qp4/executar_auditoria_inventario_extensao_niveis_catalogo_v2.sh status
analises/preparacao_qp4/executar_auditoria_inventario_extensao_niveis_catalogo_v2.sh attach
```

Em caso de interrupção:

```bash
analises/preparacao_qp4/executar_auditoria_inventario_extensao_niveis_catalogo_v2.sh resume
```

O estado esperado é `state=finished exit=0`, `checkpoints=666/666` e resultado
`approved` em
`resultado_auditoria_inventario_extensao_niveis_catalogo_v2.json`.

## Resultado auditado de disponibilidade

- 144 fontes TShark prontas, totalizando 12.358.377.967 bytes;
- 144 fontes Scapy prontas, totalizando 9.138.109.676 bytes;
- 90 saídas NTLFlowLyzer originais vazias;
- 90 PCAPs destinados à reextração NTL, totalizando 3.443.375.049 bytes.

A auditoria independente foi aprovada em 666/666 fontes, sem erros. O resultado
versionável é
`resultado_auditoria_inventario_extensao_niveis_catalogo_v2.json`, SHA-256
`9ab3d7dc87add521072d9b8432f57d30b6e98cdea883dba508d5584ca6068b5d`.

## Reextração NTLFlowLyzer L2/L3

O controlador possui escopo fixo: 15 ataques, níveis `L2` e `L3` e somente
`run01`--`run03`, perfazendo 90 casos. Não existe parâmetro para selecionar
outros níveis ou runs. Antes da execução persistente:

```bash
cd /home/leonardo/Dissertacao/Overleaf
analises/ntlflowlyzer/executar_reextracao_niveis_catalogo_v2.sh dry-run
```

O `dry-run` verifica integralmente os 3.443.375.049 bytes de PCAPs pelos hashes
auditados, além do plano, inventário, gate de auditoria e código. Execução e
acompanhamento:

```bash
analises/ntlflowlyzer/executar_reextracao_niveis_catalogo_v2.sh start
analises/ntlflowlyzer/executar_reextracao_niveis_catalogo_v2.sh status
analises/ntlflowlyzer/executar_reextracao_niveis_catalogo_v2.sh attach
```

Desconecte do `tmux` com `Ctrl-b`, depois `d`. O log também pode ser acompanhado
sem anexar a sessão:

```bash
analises/ntlflowlyzer/executar_reextracao_niveis_catalogo_v2.sh log
```

Após interrupção, falha ou pausa por guardrail, retome sem perder os casos já
validados:

```bash
analises/ntlflowlyzer/executar_reextracao_niveis_catalogo_v2.sh resume
```

Conclusão normal aparece como `state=finished exit=0` e
`controller_state=complete completed=90/90`. O código 75 e o estado
`paused_guardrail` indicam pausa segura; código 1 e estado `failed` indicam que
há casos a repetir após examinar o log. O diretório ignorado de saídas,
relatórios por caso e logs é
`analises/ntlflowlyzer/execucoes/ntlflowlyzer_l2_l3_catalog_v2_development`.

O limite `max_process_rss_gib` é aplicado ao maior RSS individual observado na
árvore multiprocessada. O pico da soma dos RSS também é registrado para
diagnóstico, mas não é usado como memória física porque contabiliza repetidas
vezes páginas compartilhadas pelos workers. A pressão agregada permanece
limitada pelos guardrails de memória disponível e percentual usado do host.

Todos os casos usam a conversão temporária SLL2 para Ethernet e o filtro
operacional IPv4/TCP. A varredura global de linktypes do avaliador é
explicitamente desativada, de modo que somente o PCAP exato de cada caso
permitido seja aberto. A interpretação científica permanece separada: 72 casos
representam `full_declared_transport_support`, enquanto os 18 casos dos três
pares mistos permanecem `tcp_subset_only`, sem imputação entre protocolos.

O `dry-run` de 13/09/2026 estimou 132,65 horas (aproximadamente 5,53 dias) por
extrapolação linear de 75 casos históricos e 2.778.131.570 bytes. É uma
heurística, não um prazo garantido.

## Auditoria das reextrações

O auditor também é retomável, mantém um checkpoint independente por caso e lê
os CSVs em passagem única para recalcular simultaneamente SHA-256, esquema e
cardinalidade. O contrato pode ser conferido antes das saídas existirem:

```bash
analises/ntlflowlyzer/executar_auditoria_reextracao_niveis_catalogo_v2.sh dry-run
```

Depois que a reextração atingir 90/90:

```bash
analises/ntlflowlyzer/executar_auditoria_reextracao_niveis_catalogo_v2.sh start
analises/ntlflowlyzer/executar_auditoria_reextracao_niveis_catalogo_v2.sh status
analises/ntlflowlyzer/executar_auditoria_reextracao_niveis_catalogo_v2.sh attach
```

Em caso de interrupção, use a ação `resume`. O resultado versionável esperado é
`resultado_auditoria_reextracao_niveis_catalogo_v2.json`; checkpoints e log
ficam no diretório ignorado
`analises/ntlflowlyzer/execucoes/auditoria_reextracao_niveis_catalogo_v2`.

A auditoria foi concluída e aprovada em 90/90 casos e 97/97 verificações. O
resultado versionável possui SHA-256
`a0fcc5008df70ebdc117e865d22b22d2ee1cd4aa5e7d8a4e27e1faeb86bb6aad`.

## Materialização restritiva L2/L3

O gate das reextrações libera a aplicação, sem recalibração, das 63 regras L1
congeladas aos níveis `L2` e `L3`. São 378 tarefas adversariais; os 189 controles
benignos L1 já auditados são reutilizados por referência e não são duplicados.

Antes da execução persistente:

```bash
cd /home/leonardo/Dissertacao/Overleaf
analises/preparacao_qp4/executar_materializacao_restritiva_niveis_catalogo_v2.sh dry-run
analises/preparacao_qp4/executar_materializacao_restritiva_niveis_catalogo_v2.sh audit-dry-run
```

O `dry-run` completo de 27/09/2026 aprovou as 378 tarefas após verificar 39,44
GiB de fontes. A leitura estimada é 52,71 GiB porque regras agregadas exigem uma
passagem para identificar janelas positivas e outra para atribuir linhas. A
faixa de I/O bruto foi estimada em 9--45 minutos, sem incluir o custo de CPU,
análise linha a linha e compressão Parquet; portanto, a execução pode ser
substancialmente mais longa.

Execução e acompanhamento:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_niveis_catalogo_v2.sh start
analises/preparacao_qp4/executar_materializacao_restritiva_niveis_catalogo_v2.sh status
analises/preparacao_qp4/executar_materializacao_restritiva_niveis_catalogo_v2.sh attach
```

Desconecte do `tmux` com `Ctrl-b`, depois `d`. O log pode ser acompanhado sem
anexar a sessão:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_niveis_catalogo_v2.sh log
```

Após interrupção ou pausa por guardrail:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_niveis_catalogo_v2.sh resume
```

Conclusão normal aparece como `state=finished exit=0` e
`state=completed completed=378/378`. Uma regra que não produza linha positiva
em determinado caso é registrada terminalmente como
`no_positive_under_frozen_rule`; o limiar não é alterado. Saídas, relatórios por
tarefa e logs ficam no diretório ignorado
`analises/preparacao_qp4/execucoes/materializacao_restritiva_catalogo_v2_development_levels`.

Após 378/378, a auditoria independente também deve ser executada em terminal
persistente:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_niveis_catalogo_v2.sh audit-start
analises/preparacao_qp4/executar_materializacao_restritiva_niveis_catalogo_v2.sh audit-status
```

Em caso de interrupção da auditoria, use `audit-resume`. O resultado versionável
será `resultado_auditoria_materializacao_restritiva_niveis_catalogo_v2.json`.

A materialização foi concluída em 378/378 tarefas, todas com estado
`completed`. A auditoria independente aprovou 378/378 artefatos, sem erros, e
confirmou 279.677.444 linhas, das quais 232.199.800 estão incluídas na análise,
em 2.261.261.261 bytes de Parquet. Nenhum dado de validação (`run04`) ou teste
(`run05`) foi acessado. O resultado versionável possui SHA-256
`4372de96a14cf5664b301efd874efd4856c80fbe4fe326114276f97349d11a1e`.

Esse resultado encerra a extensão da rotulagem restritiva aos três níveis de
desenvolvimento. O próximo gate é congelar o plano de consolidação e
pré-processamento analítico da QP6 antes de calcular estatísticas, selecionar
atributos ou abrir a validação.
