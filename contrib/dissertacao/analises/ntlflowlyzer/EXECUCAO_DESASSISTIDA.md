# Execução desassistida do NTLFlowLyzer

## Escopo preparado

O controlador `executar_reextracao_desassistida.py` processa os 23 ataques classificados como elegíveis em `L1/run01`, `run02` e `run03`, totalizando 69 casos e aproximadamente 2,58 GiB de PCAPs de entrada.

Esse recorte usa somente as execuções de desenvolvimento. O programa aceita apenas `run01`, `run02` e `run03`; portanto, `run04` e `run05` não podem ser selecionados pela interface. Os PCAPs e demais artefatos do AttackZoo são abertos somente para leitura.

Cada caso é processado isoladamente e produz:

- CSV persistente com os 347 atributos do NTLFlowLyzer;
- relatório JSON com hashes, contagens, versões e duração por etapa;
- telemetria do GNU `time`, incluindo pico de memória residente;
- log próprio;
- atualização atômica do `summary.json`.

Os resultados ficam em `analises/ntlflowlyzer/execucoes/ntlflowlyzer_l1_development/`, área ignorada pelo Git devido ao potencial volume dos CSVs. Quando a execução terminar, um relatório agregado compacto poderá ser produzido e versionado separadamente.

## Conferência sem executar

No repositório `Overleaf`:

```bash
cd /home/leonardo/Dissertacao/Overleaf

python3 -B analises/ntlflowlyzer/executar_reextracao_desassistida.py \
  --dry-run \
  | jq '{eligible_attack_count, runs, planned_cases, planned_source_bytes}'
```

O resultado esperado contém 23 ataques, as três execuções de desenvolvimento e 69 casos.

## Opção recomendada: tmux

Crie a sessão:

```bash
tmux new -s ntlflowlyzer-l1
```

Dentro da sessão:

```bash
cd /home/leonardo/Dissertacao/Overleaf

mkdir -p analises/ntlflowlyzer/execucoes/ntlflowlyzer_l1_development

python3 -B analises/ntlflowlyzer/executar_reextracao_desassistida.py \
  2>&1 | tee -a analises/ntlflowlyzer/execucoes/ntlflowlyzer_l1_development/runner.console.log
```

Para deixar a sessão executando, pressione `Ctrl-b` e depois `d`. Para retornar:

```bash
tmux attach -t ntlflowlyzer-l1
```

## Alternativa: background com nohup

```bash
cd /home/leonardo/Dissertacao/Overleaf

mkdir -p analises/ntlflowlyzer/execucoes/ntlflowlyzer_l1_development

nohup python3 -B analises/ntlflowlyzer/executar_reextracao_desassistida.py \
  > analises/ntlflowlyzer/execucoes/ntlflowlyzer_l1_development/runner.console.log \
  2>&1 &
```

O PID do controlador é gravado em `summary.json` logo no início. Não é necessário manter o terminal aberto.

## Monitoramento

Resumo atualizado a cada caso:

```bash
watch -n 30 "jq '{state, counts, totals_completed}' \
  analises/ntlflowlyzer/execucoes/ntlflowlyzer_l1_development/summary.json"
```

Saída do controlador:

```bash
tail -f analises/ntlflowlyzer/execucoes/ntlflowlyzer_l1_development/runner.console.log
```

Uso de espaço:

```bash
du -sh analises/ntlflowlyzer/execucoes/ntlflowlyzer_l1_development
df -h /home/leonardo/Dissertacao
```

Casos ainda pendentes:

```bash
jq '[.cases[] | select(.status != "completed") | .case_id]' \
  analises/ntlflowlyzer/execucoes/ntlflowlyzer_l1_development/summary.json
```

## Interrupção e retomada

No `tmux`, use `Ctrl-c`. Para uma execução iniciada com `nohup`:

```bash
kill -INT "$(jq -r '.pid' \
  analises/ntlflowlyzer/execucoes/ntlflowlyzer_l1_development/summary.json)"
```

O controlador encaminha o sinal ao NTLFlowLyzer ativo, aguarda seu encerramento e marca o caso como pendente. Para retomar, execute exatamente o mesmo comando inicial. Relatórios e CSVs já concluídos e coerentes são ignorados; somente casos pendentes ou inválidos são reprocessados.

Não use `--overwrite` na retomada normal, pois essa opção força a repetição inclusive dos casos válidos.

## Critério de conclusão

A execução terminou integralmente quando:

```bash
jq '{state, counts}' \
  analises/ntlflowlyzer/execucoes/ntlflowlyzer_l1_development/summary.json
```

retornar `state: "complete"`, `completed: 69` e `pending: 0`.

O tempo total pode chegar a muitas horas ou dias. A execução é intencionalmente sequencial, com oito threads internos por PCAP, para que duração e pico de memória permaneçam interpretáveis e um flood denso não concorra com outro.

## Recuperação dos shards RST — 26 a 30/08/2026

A auditoria da primeira execução constatou que os 66 casos não RST foram preservados integralmente. Nos três `dos_rst_flood`, o NTLFlowLyzer criou arquivos adicionais após o limite interno de 900.000 linhas, mas a versão inicial do avaliador copiou somente o arquivo-base. Os três relatórios registraram 7.200.218 fluxos, dos quais 2.712.000 ficaram no arquivo-base e 4.488.218 permaneceram nos shards temporários.

O avaliador agora descobre, contabiliza, verifica e persiste todos os shards. O controlador também exige igualdade entre os fluxos reportados e a soma das linhas persistidas. Com essa regra, em 26/08 os resultados foram classificados como 66 válidos e três pendentes.

A recuperação foi executada sobre o plano completo, sem `--attack` e sem `--overwrite`, para manter o resumo com todos os 69 casos. O procedimento empregado foi:

```bash
tmux new -s ntlflowlyzer-rst-recovery
```

Dentro da sessão:

```bash
cd /home/leonardo/Dissertacao/Overleaf

python3 -B analises/ntlflowlyzer/executar_reextracao_desassistida.py \
  2>&1 | tee -a analises/ntlflowlyzer/execucoes/ntlflowlyzer_l1_development/runner.console.log
```

O controlador percorreu o plano, ignorou os 66 casos válidos e reexecutou apenas:

- `L1-run01-dos_rst_flood`;
- `L1-run02-dos_rst_flood`;
- `L1-run03-dos_rst_flood`.

Durante a recuperação, cada arquivo-base foi substituído atomicamente somente depois que a nova extração terminou, e os shards numerados foram acrescentados ao mesmo diretório.

A execução terminou em 30/08/2026, após aproximadamente 103 horas de parede para os três reparos. O `summary.json` registra `completed: 69`, `pending: 0`, 72 tentativas concluídas e nenhuma falha. A auditoria física confirmou 7.721.746 fluxos e 10.644.377.112 bytes em 75 CSVs; os nove shards RST conferem em tamanho, linhas, esquema e SHA-256 com seus relatórios.
