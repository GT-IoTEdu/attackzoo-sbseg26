# Plano da seleção de atributos A2 — catálogo restritivo v2

O pré-processamento de desenvolvimento foi concluído e auditado em 756/756
amostras físicas e 567/567 células, sem erros e sem acesso a `run04` ou
`run05`. Das 567 células, 531 permanecem analisáveis; 36, correspondentes a
quatro pares ataque–extrator, não têm preditor após os filtros congelados e
continuam explicitamente fora dos rankings, sem fallback.

O arquivo `plano_selecao_atributos_a2_catalogo_v2.json` congela a próxima
etapa antes de observar qualquer ranking. O escopo produz:

- 1.593 rankings célula–método nas 531 células analisáveis;
- 108 registros célula–método explicitamente não analisáveis, totalizando
  1.701 registros;
- 4.779 registros célula–método–top-k para `k` 5, 10 e 20;
- 177 artefatos de estabilidade par–método;
- 12 registros par–método explicitamente não analisáveis, totalizando 189;
- 531 registros de estabilidade par–método–top-k para os 59 pares
  analisáveis.

Os três métodos permanecem os definidos no protocolo: informação mútua,
mRMR e importância por permutação de floresta aleatória. Os rankings são
calculados separadamente por ataque, extrator, nível e run.

## Decisões operacionais congeladas

A API congelada de informação mútua não recebe pesos de linha. Por isso, os
dois filtros usam uma visão adicional sem reposição em que cada um dos quatro
casos físicos contribui com o mesmo número de linhas, igual à menor amostra da
célula. As linhas são escolhidas pelas mesmas chaves SHA-256 determinísticas do
pré-processamento. A floresta usa todas as linhas e os pesos de caso já
persistidos.

O mRMR é implementado localmente, sem pacote externo. A relevância é a
informação mútua normalizada pela entropia do alvo; a redundância é informação
mútua normalizada após discretização determinística em até 16 bins; o critério
sequencial é a diferença entre relevância e redundância média.

A floresta mantém os 300 estimadores, Gini, profundidade livre,
`min_samples_leaf=2`, `max_features=sqrt`,
`class_weight=balanced_subsample` e semente `20260901`. A permutação usa dez
repetições e balanced accuracy ponderada. Como uma célula possui apenas um caso
físico positivo, a importância é medida nas próprias linhas de ajuste: ela é
somente um ranking e não uma estimativa de generalização.

Um atributo é estável quando aparece no top-k em pelo menos dois runs e dois
níveis. Jaccard e Kuncheva generalizada são calculados para os 36 pares de
células, inclusive nos estratos mesmo run/níveis diferentes e mesmo
nível/runs diferentes. Subconjuntos sem atributos estáveis permanecem vazios;
nenhum atributo é acrescentado para completar `k`.

## Ambiente

O ambiente operacional contém Python 3.12.3, NumPy 2.5.0, SciPy 1.18.0,
PyArrow 24.0.0 e pandas 3.0.4. Ele ainda não contém scikit-learn. As quatro
dependências adicionais e os hashes dos wheels estão congelados em
`requirements_selecao_atributos_a2_catalogo_v2.txt`:

- scikit-learn 1.9.1;
- joblib 1.6.0;
- threadpoolctl 3.7.0;
- cloudpickle 3.1.2.

Elas somente devem ser instaladas depois do commit do plano, com verificação de
hash e sem resolver ou atualizar as dependências científicas já presentes.
O controlador usará uma célula por vez, quatro workers scikit-learn com backend
de threads e apenas uma thread nas bibliotecas numéricas nativas, evitando
processos que dupliquem a matriz em memória.

## Auditoria do plano

Executar:

```bash
cd /home/leonardo/Dissertacao/Overleaf
../attackzoo-sbseg26/.venv/bin/python -B \
  analises/preparacao_qp4/auditar_plano_selecao_atributos_a2_catalogo_v2.py
```

A auditoria aprovada verifica hashes normativos, denominadores, métodos,
hiperparâmetros, desempates, estabilidade, guardrails e proteção de splits. O
campo `environment_ready_for_implementation=false` é esperado antes da
instalação controlada e não invalida o plano.

Depois do commit desses artefatos, a próxima ação é criar o instalador
verificável das quatro dependências, registrar um manifesto do ambiente e
somente então implementar o controlador retomável dos rankings. Nenhuma
execução A2 longa deve começar antes dos smoke tests limitados.

## Implementação retomável

Depois do commit do plano, o ambiente foi preparado sem resolução de
dependências e registrado em
`ambiente_selecao_atributos_a2_catalogo_v2.json`. A reauditoria do plano
encontrou as oito versões exatas e passou nas 88 verificações. O controlador
`selecionar_atributos_a2_catalogo_v2.py` grava um checkpoint atômico por
célula–método e por par–método, sob
`execucoes/selecao_atributos_a2_catalogo_v2`. O auditor
`auditar_selecao_atributos_a2_catalogo_v2.py` reconstitui as matrizes, os três
rankings, os subconjuntos e a estabilidade sem importar o seletor e mantém
seus próprios 1.890 checkpoints.

O smoke test passou em uma célula Scapy de um atributo e em uma célula
NTLFlowLyzer de 286 atributos. MI e mRMR usam todos os 286 atributos no smoke;
somente a importância por permutação é limitada às primeiras 20 colunas nesse
teste rápido. A execução normal não contém esse limite e sempre processa o
espaço integral congelado.

O launcher usa sessões `tmux` e, se um guardrail devolver o código 75, espera
cinco minutos e tenta retomar automaticamente. Um erro analítico ou de
integridade diferente de 75 encerra a sessão com o código preservado.

Após commitar a implementação, iniciar a seleção longa com:

```bash
cd /home/leonardo/Dissertacao/Overleaf
analises/preparacao_qp4/executar_selecao_atributos_a2_catalogo_v2.sh start
```

Consultar o progresso e o log sem depender da sessão interativa:

```bash
analises/preparacao_qp4/executar_selecao_atributos_a2_catalogo_v2.sh status
analises/preparacao_qp4/executar_selecao_atributos_a2_catalogo_v2.sh log
```

Se a máquina ou a sessão for interrompida, o mesmo conjunto de checkpoints é
retomado com:

```bash
analises/preparacao_qp4/executar_selecao_atributos_a2_catalogo_v2.sh resume
```

A conclusão esperada é `state=finished exit=0`,
`controller_state=completed`, `cell_methods=1701/1701` e
`pair_methods=189/189`. Somente depois disso se inicia a auditoria longa:

```bash
analises/preparacao_qp4/executar_selecao_atributos_a2_catalogo_v2.sh audit-start
analises/preparacao_qp4/executar_selecao_atributos_a2_catalogo_v2.sh audit-status
```

A auditoria termina com `state=finished exit=0`,
`controller_state=completed` e `checkpoints=1890/1890`. Até a seleção existir,
`audit-dry-run` deve informar `state=awaiting_selection`.
