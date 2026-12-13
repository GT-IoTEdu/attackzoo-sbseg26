# Primeiro piloto de preparação da QP6

Este diretório implementa o primeiro lote operacional da T04. A seleção
`amostra_piloto_run01_v1.json` foi congelada antes de observar resultados
analíticos: sete ataques em `L1/run01`, um por família, e controles benignos
de intensidade média deduplicados por serviço. TShark e Scapy permanecem como
trilhas independentes.

O piloto produz Parquet particionado, remove timestamps absolutos, endereços
IP/MAC e índices originais do conjunto de preditores, preserva os campos de
rótulo e registra a lista exata de atributos em cada relatório. A fase central
recebe o valor protocolar `attack` inclusive nos controles benignos; a coluna
`condition` distingue `attack_present` de `benign_control`.

Nesta primeira passagem somente o esquema permissivo é materializado. Nos
casos de ataque, linhas da janela ativa compatíveis com os protocolos declarados
são positivas. Quando a porta-alvo está explicitamente registrada, o sentido
separa `attacker_generated` e `target_response`; linhas sem relação com essa
porta ficam `indeterminate`. Ataques sem porta explícita usam a compatibilidade
de protocolo como aproximação permissiva, que deverá ser contrastada com regras
restritivas específicas na continuação da T04.

## Guardrails e proteção do teste

Antes de cada tarefa e depois de cada lote, o controlador verifica:

- tamanho acumulado da saída (padrão: até 100 GiB);
- espaço livre no sistema de arquivos (mínimo: 256 GiB);
- carga de um minuto (máximo: 30, igual à campanha experimental);
- memória disponível e percentual usado no host (mínimo de 8 GiB e máximo de 85%);
- RSS do processo (máximo: 8 GiB).

Ao violar um limite, o arquivo Parquet temporário da tarefa corrente é
descartado, o resumo recebe `status=paused_guardrail` e o processo termina com
código 75. Uma nova execução retoma apenas relatórios completos e validados. O
controlador recusa qualquer seleção diferente de `run01`; portanto, não existe
caminho de linha de comando para abrir `run05` neste piloto.

## Pré-validação

```bash
../attackzoo-sbseg26/.venv/bin/python -B \
  analises/preparacao_qp4/executar_piloto_preparacao.py --dry-run
```

## Execução retomável

```bash
tmux new -s piloto-qp4
cd /home/leonardo/Dissertacao/Overleaf
set -o pipefail
../attackzoo-sbseg26/.venv/bin/python -u -B \
  analises/preparacao_qp4/executar_piloto_preparacao.py \
  2>&1 | tee analises/preparacao_qp4/execucoes/piloto_run01_v1.log
```

Os limites podem ser tornados mais conservadores com `--max-load1`,
`--min-free-gib`, `--min-available-memory-gib`,
`--max-used-memory-percent`, `--max-process-rss-gib` e `--max-output-gib`.
Para verificar retomada sem executar o lote integral, use `--limit 1`.
Os filtros `--attack` e `--extractor` servem apenas a diagnósticos em outro
diretório de saída; o auditor não os aceita como conclusão do piloto congelado.

## Auditoria

```bash
../attackzoo-sbseg26/.venv/bin/python -B \
  analises/preparacao_qp4/auditar_piloto_preparacao.py
```

O auditor recalcula hashes, compara o número de linhas, inspeciona os lotes
Parquet, confirma os domínios dos rótulos e reprova identificadores absolutos ou
qualquer referência a `run05`. Uma trilha que não represente o protocolo
declarado preserva zero linhas elegíveis e gera um aviso de indisponibilidade
estrutural, em vez de imputar observações ou misturá-las com outro extrator.

O resultado canônico concluído em 08/09/2026 está sintetizado em
`RESULTADO_PILOTO_PREPARACAO.md` e pode ser verificado no arquivo compacto
`resultado_auditoria_piloto_v1.json`.

A elegibilidade da próxima rotulagem restritiva está congelada em
`MATRIZ_ELEGIBILIDADE_ROTULAGEM_RESTRITIVA_V1.md`; a tabela normativa e
consumível por scripts é `matriz_elegibilidade_rotulagem_restritiva_v1.csv`,
cujo hash e fontes estão em `manifesto_matriz_rotulagem_restritiva_v1.json`.

## Limiares das regras agregadas

O plano `plano_limiares_agregados_v1.json` congela a caracterização das regras
de varredura agressiva e força bruta SSH. O mecanismo usa somente
`L1/run01`–`run03`, compara cada ataque aos controles benignos pareados nos três
perfis e escolhe deterministicamente a menor janela candidata que separa todos
os runs adversariais sem aceitar janelas benignas de desenvolvimento.

```bash
python3 -B analises/preparacao_qp4/caracterizar_limiares_agregados.py --dry-run
python3 -B analises/preparacao_qp4/caracterizar_limiares_agregados.py
python3 -B analises/preparacao_qp4/auditar_limiares_agregados.py
```

Os guardrails verificam espaço livre, tamanho da saída, carga, memória do host
e RSS do processo antes de cada fonte. A violação pausa a execução com código
75. O resultado aprovado está em `limiares_agregados_restritivos_v1.json` e é
resumido em `RESULTADO_LIMIARES_AGREGADOS_V1.md`.

A parcela TCP da varredura no NTLFlowLyzer permanece semanticamente parcial e
foi reextraída em diretório separado. Para reconstruí-la:

```bash
python3 -B analises/ntlflowlyzer/executar_reextracao_desassistida.py \
  --include-partial \
  --attack recon_port_scanner_aggressive \
  --output-dir analises/ntlflowlyzer/execucoes/ntlflowlyzer_partial_l1_development \
  --threads 8 --fail-fast
```

## Materialização restritiva

O plano `plano_materializacao_restritiva_v1.json` fixa a propagação dos rótulos
para o piloto `L1/run01`. O controlador produz Parquet apenas para os nove pares
de ataque elegíveis e para seis controles benignos deduplicados. Os 12 pares
indisponíveis recebem relatórios auditáveis sem artefato de dados.

```bash
../attackzoo-sbseg26/.venv/bin/python -B \
  analises/preparacao_qp4/materializar_rotulagem_restritiva.py --dry-run
../attackzoo-sbseg26/.venv/bin/python -u -B \
  analises/preparacao_qp4/materializar_rotulagem_restritiva.py --fail-fast
../attackzoo-sbseg26/.venv/bin/python -B \
  analises/preparacao_qp4/auditar_materializacao_restritiva.py
```

O resultado aprovado e as contagens estão em
`RESULTADO_MATERIALIZACAO_RESTRITIVA_V1.md`; a evidência compacta encontra-se em
`resultado_auditoria_materializacao_restritiva_v1.json`.

## Comparação pareada dos esquemas

O plano `plano_comparacao_rotulagens_piloto_v1.json` exige igualdade da fonte,
identidade das linhas e fases, subconjunto dos positivos restritivos e igualdade
dos controles benignos. Ausências estruturais e a falta do permissivo NTL são
mantidas fora do denominador comparável.

```bash
../attackzoo-sbseg26/.venv/bin/python -B \
  analises/preparacao_qp4/comparar_rotulagens_piloto.py
../attackzoo-sbseg26/.venv/bin/python -B \
  analises/preparacao_qp4/auditar_comparacao_rotulagens_piloto.py
```

A comparação foi aprovada em 10/10 verificações e está resumida em
`RESULTADO_COMPARACAO_ROTULAGENS_PILOTO_V1.md`.
