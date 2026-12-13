# Plano de confirmação A2 na validação `run04`

O plano `plano_confirmacao_validacao_a2_run04_catalogo_v2.json` congela a
confirmação dos subconjuntos A2 antes de qualquer resolução ou leitura de
artefato de validação. Sua construção consumiu somente protocolo, regras,
amostras, transformadores, rankings e auditorias de desenvolvimento já
versionados. `run05` permanece fechado.

## Escopo congelado

Dos 63 pares materializáveis, 59 permanecem analisáveis e quatro continuam
explicitamente sem preditor:

- `iot_zenoh_pico_keepalive_flood/scapy`;
- `iot_zenoh_pico_keepalive_flood/tshark`;
- `iot_zenoh_pico_memory_exhaustion/scapy`;
- `iot_zenoh_pico_memory_exhaustion/tshark`.

Os quatro pares não serão inventariados nem abertos em `run04`. Os 59 pares
analisáveis cobrem 22 ataques: 15 pares NTLFlowLyzer, 22 Scapy e 22 TShark.
Eles exigirão 177 artefatos adversariais e 57 controles benignos únicos,
totalizando 234 artefatos físicos de validação.

Os 531 aliases método–top-k aprovados em desenvolvimento correspondem a 174
conjuntos de atributos realmente distintos. Quarenta e quatro pares de pacote
têm um único conjunto de um atributo; treze pares têm nove conjuntos, um tem
oito e um tem cinco. A ordem usada nos modelos é sempre o nome exato crescente,
de modo que listas com o mesmo conjunto e ordens de consenso diferentes não
produzam modelos artificialmente distintos.

## Ajuste exclusivamente em desenvolvimento

Cada par terá um transformador agrupado ajustado somente em seus 18 casos
físicos de desenvolvimento: nove casos adversariais, formados por três níveis
e três runs, e nove controles benignos, formados por três perfis e três runs.
Os controles não são duplicados entre níveis. As amostras, chaves e hashes são
os já aprovados pelo pré-processamento.

O transformador agrupado repete os filtros de vazamento e os limiares
congelados, ajusta medianas e indicadores somente no desenvolvimento e persiste
o espaço completo. Um candidato que não pertença integralmente a esse espaço é
marcado como não avaliável; atributos não são restaurados, sintetizados ou
intersectados silenciosamente.

Todos os modelos são florestas de 300 árvores com os mesmos hiperparâmetros da
seleção. Há 59 referências completas e 174 conjuntos reduzidos, totalizando no
máximo 233 ajustes distintos. Um conjunto reduzido idêntico ao espaço completo
reutiliza exatamente o mesmo modelo e resultado. Nenhuma linha de `run04` é
usada para ajustar transformador ou modelo.

## Aplicação em `run04`

A validação usa todas as linhas incluídas, sem amostragem, em blocos de 100.000.
Cada par contém seis casos físicos: três ataques, um por nível, e três controles
benignos pareados por serviço. Para cada nível, o ataque é comparado aos três
controles com peso total igual por caso.

As métricas congeladas são balanced accuracy, macro-F1, MCC e average precision
como implementação operacional da PR-AUC. O limiar de classe é 0,5. A métrica
do par é a média aritmética dos três níveis; nenhum nível ou métrica inválida
pode ser omitido.

Um candidato é suficiente apenas quando:

1. todos os casos, níveis e métricas são válidos;
2. todos os seus atributos passam a presença previamente definida em `run04`;
3. a perda de balanced accuracy contra o espaço completo é no máximo 0,02;
4. a perda de macro-F1 contra o espaço completo é no máximo 0,02.

Presença em validação não cria um novo ranking. O atributo deve ser emitido
pelo transformador congelado para os seis casos e ter ao menos dois valores
transformados distintos no conjunto. Cada atributo também deve totalizar
presença em pelo menos três de `run01`–`run04`, usando os runs de desenvolvimento
já persistidos. Se um atributo falhar, rejeita-se o candidato inteiro; não se
cria um subconjunto removendo-o.

Entre candidatos aceitos, escolhe-se primeiro o menor tier solicitado (5, 10,
20) e depois a maior estabilidade de desenvolvimento: Jaccard, Kuncheva quando
definida e frequência média nas nove células. Métricas de validação não
desempatam candidatos. Se nenhum reduzido passar, o espaço completo é congelado
como resultado válido.

## Incerteza e correção

Os intervalos percentis de 95% usam 2.000 reamostragens pareadas dos casos
físicos: três ataques e três controles benignos, estratificados e com
reposição. Eles são descritivos; a aceitação usa as perdas pontuais congeladas.

Existe no máximo uma rodada de correção, restrita a defeito técnico, corrupção
ou extração incompleta reparável sem alterar regras, limiares, atributos,
subconjuntos, hiperparâmetros ou casos. Desempenho insuficiente de um reduzido
leva à referência completa e não autoriza correção analítica.

### Rodada técnica de correção consumida

A primeira auditoria da aplicação terminou no segundo par, `bf_ssh/scapy`,
com `semantic_result_sha256_mismatch` e `semantic_result_value_mismatch`. A
comparação campo a campo mostrou igualdade de presença, classes previstas,
acurácia balanceada, macro-F1, MCC, aceitação e escolha. As diferenças estavam
nos últimos bits das probabilidades e, por consequência, no PR-AUC e em seus
intervalos.

O modelo congelado conserva `n_jobs=4`. Em `RandomForestClassifier`, a
inferência paralela acumula as probabilidades das 300 árvores em ordem
concorrente. Cinco recomputações inalteradas de `bf_ssh/scapy` produziram cinco
digests semânticos e PR-AUCs diferentes. Scores teoricamente empatados ficaram
separados por poucos ULPs; isso altera materialmente o PR-AUC, embora não altere
a classificação no limiar 0,5.

A única rodada técnica permitida é, portanto, consumida da seguinte forma:

- os 59 checkpoints e o manifesto da primeira aplicação são invalidados;
- o manifesto invalidado tem SHA-256
  `42141c6eff683fe1fabb9242261c113777c7edc500c7d2fedcc410cfef632d38`;
- os artefatos de modelo permanecem intactos, ajustados somente com
  `run01`--`run03`, e não são regravados nem reajustados;
- imediatamente após carregar cada modelo, aplicador e auditor verificam o
  `n_jobs=4` congelado e usam `n_jobs=1` apenas para a inferência, fixando a
  ordem de redução das árvores;
- o contexto do digest registra explicitamente essa execução serial;
- todos os 59 pares, referências completas e candidatos serão reaplicados uma
  vez na rodada `correction_round=1`;
- regras, limiares, atributos, subconjuntos, hiperparâmetros de ajuste, casos,
  sementes e critérios de escolha não mudam; métricas de validação continuam
  sem participar do desempate.

O auditor reconhece somente o hash exato do manifesto da primeira passagem
como invalidado enquanto aguarda a aplicação corrigida; qualquer outra
divergência continua sendo erro. Antes de novo processamento longo, aplicador,
auditor, launcher e este registro devem ser commitados juntos. Enquanto os
resumos da primeira passagem existirem, `validation-status` e `audit-status`
os identificam explicitamente como `obsolete_first_pass`, em vez de apresentar
o término antigo como estado atual.

## Auditoria do plano

O auditor reconstruiu independentemente os 567 aliases e os 174 conjuntos a
partir dos checkpoints A2, conferiu todos os hashes e contratos e terminou com:

```text
[audit] status=approved checks=2458 failures=0 run04_accessed=false run05_accessed=false
```

Depois do commit do plano, construtor, auditor e resultado, a próxima etapa é
implementar primeiro o inventário estritamente metadado dos 234 artefatos
permitidos. Esse inventário poderá registrar somente identidade, caminho,
existência, tamanho e SHA-256; valores e esquemas serão abertos apenas nas fases
posteriores já regidas pelo plano auditado.

## Inventário auditável das fontes `run04`

O mecanismo `inventariar_fontes_validacao_a2_run04_catalogo_v2.py` reconstrói a
lista fechada de 234 identidades a partir do plano e dos inventários de
desenvolvimento auditados. Para os 45 casos adversariais NTLFlowLyzer, a fonte é
o PCAP que alimentará a reextração congelada. Para os demais 132 casos
adversariais Scapy/TShark e os 57 controles benignos, a fonte é o CSV específico
do extrator. Isso evita tratar os CSVs NTLFlowLyzer adversariais originalmente
vazios como insumo válido.

Cada registro final contém exatamente `identity`, `path`, `exists`, `bytes` e
`sha256`. O inventariador lê os bytes da fonte exclusivamente para calcular o
SHA-256: não abre `meta.json`, não interpreta cabeçalho, esquema ou valor de
atributo e não constrói caminhos de `run04` para os quatro pares excluídos.
Nenhum caminho `run05` é construído. Hashes são retomáveis por fonte, as
escritas são atômicas e uma pausa operacional por guardrail retorna código 75.

O auditor `auditar_inventario_fontes_validacao_a2_run04_catalogo_v2.py`
reconstrói independentemente as 234 identidades e caminhos, exige o conjunto
exato de cinco campos e recalcula existência, tamanho e SHA-256 em checkpoints
próprios. Ele também não lê esquemas ou valores. Fonte ausente ou vazia,
metadado divergente, referência excluída ou qualquer exposição de `run05`
rejeita a prontidão do inventário.

Antes do primeiro acesso a `run04`, os três mecanismos desta seção devem estar
commitados. O ensaio abaixo é seguro antes desse commit porque apenas constrói
as strings esperadas em memória; não consulta, resolve, abre ou hasheia os
caminhos de validação:

```bash
analises/preparacao_qp4/executar_inventario_fontes_validacao_a2_run04_catalogo_v2.sh dry-run
analises/preparacao_qp4/executar_inventario_fontes_validacao_a2_run04_catalogo_v2.sh audit-dry-run
```

Após o commit, iniciar o inventário em terminal persistente:

```bash
analises/preparacao_qp4/executar_inventario_fontes_validacao_a2_run04_catalogo_v2.sh start
analises/preparacao_qp4/executar_inventario_fontes_validacao_a2_run04_catalogo_v2.sh status
```

Uma interrupção externa pode ser retomada com `resume`; pausas de guardrail são
retentadas automaticamente a cada 300 segundos. O log pode ser acompanhado com
`log`. A conclusão esperada é:

```text
[inventory] state=finished exit=0
[inventory] controller_state=completed phase=finished sources=234/234
[inventory] present=234 missing=0 empty=0
```

Somente depois de verificar essa conclusão deve-se iniciar a auditoria
independente, também persistente:

```bash
analises/preparacao_qp4/executar_inventario_fontes_validacao_a2_run04_catalogo_v2.sh audit-dry-run
analises/preparacao_qp4/executar_inventario_fontes_validacao_a2_run04_catalogo_v2.sh audit-start
analises/preparacao_qp4/executar_inventario_fontes_validacao_a2_run04_catalogo_v2.sh audit-status
```

A auditoria esperada termina com `exit=0`, `approved=234/234` e zero erros. O
inventário e o resultado de auditoria devem então ser avaliados e commitados
antes da implementação da materialização restritiva de validação.

## Materialização restritiva da validação

O inventário e sua auditoria foram aprovados e versionados, ambos com 234/234
fontes. A materialização mantém o escopo físico congelado: 177 artefatos
adversariais (59 pares por três níveis) e 57 controles benignos (19 estratos
serviço--extrator por três perfis). Os controles são materializados uma única
vez, em `L1`, e posteriormente referenciados pelos três níveis da avaliação.

Para os 45 casos adversariais NTLFlowLyzer, o PCAP inventariado é reextraído
com o mesmo motor auditado do desenvolvimento, oito threads, filtro IPv4/TCP e
CSV persistente. Os nove casos dos ataques `recon_port_scanner_aggressive`,
`recon_port_scanner_os` e `recon_smb_enum` preservam a interpretação parcial
TCP; os outros 36 preservam o suporte de transporte declarado, embora a
extração operacional também seja o subconjunto IPv4/TCP. Não há imputação entre
protocolos.

Os CSVs reextraídos e as 189 fontes diretas restantes recebem exatamente as
regras e os limiares congelados. Todas as linhas são preservadas no Parquet, e
somente `attack`, `benign` e `indeterminate` são atribuídos segundo a regra
restritiva. Se uma regra adversarial congelada não produzir positivo em um
caso, o estado terminal é `no_positive_under_frozen_rule`; não ocorre
recalibração. Os quatro pares Zenoh excluídos nunca têm caminho construído, e
`run05` permanece fechado.

Na primeira execução, após os 45 casos NTLFlowLyzer, o primeiro caso Scapy
revelou que os `meta.json` da campanha preservam o prefixo absoluto histórico
`/home/leonardo/attackzoo-sbseg26`, enquanto as fontes inventariadas residem no
repositório atual `/home/leonardo/Dissertacao/attackzoo-sbseg26`. A correção
técnica não troca a fonte: o inventário continua sendo a autoridade, e o
`meta.json` é validado pela identidade completa relativa a
`experiments/all_5runs_4levels`. Os 132 caminhos Scapy/TShark foram cruzados
com sucesso por esse critério. A compatibilidade com o mecanismo anterior é
explicitamente limitada aos 45 relatórios NTLFlowLyzer já concluídos, cujo ramo
de execução não foi alterado; o caso Scapy que falhou não é reutilizável.

Os quatro novos mecanismos desta fase devem ser commitados antes da primeira
reextração, pois é ela que abre valores dos PCAPs `run04`. Os ensaios abaixo são
seguros antes do commit: eles validam hashes normativos e constroem somente as
identidades e strings de caminho, sem consultar, abrir ou hashear nenhuma fonte
`run04` ou `run05`. O launcher recusa qualquer ação `start` ou `resume` se os
mecanismos não estiverem rastreados e idênticos ao `HEAD`:

```bash
cd /home/leonardo/Dissertacao/Overleaf
analises/preparacao_qp4/executar_materializacao_restritiva_run04_catalogo_v2.sh reextract-dry-run
analises/preparacao_qp4/executar_materializacao_restritiva_run04_catalogo_v2.sh materialize-dry-run
analises/preparacao_qp4/executar_materializacao_restritiva_run04_catalogo_v2.sh audit-dry-run
```

O processamento longo foi separado em três gates retomáveis. Primeiro, após o
commit dos mecanismos, iniciar somente a reextração NTLFlowLyzer:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_run04_catalogo_v2.sh reextract-start
analises/preparacao_qp4/executar_materializacao_restritiva_run04_catalogo_v2.sh reextract-status
```

Ela executa em `tmux`, retoma casos concluídos e repete automaticamente, após
300 segundos, qualquer pausa de guardrail (código 75). O log pode ser
acompanhado com `reextract-log`, e uma interrupção externa é retomada com
`reextract-resume`. A extrapolação linear do histórico observável estimou cerca
de 72 horas para os 1,75 GiB de PCAP, mas é apenas uma heurística operacional.
A conclusão esperada é `state=finished exit=0` e
`controller_state=completed completed=45/45 pending=0`.

Depois de avaliar os 45 relatórios concluídos, iniciar a materialização dos 234
Parquets:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_run04_catalogo_v2.sh materialize-start
analises/preparacao_qp4/executar_materializacao_restritiva_run04_catalogo_v2.sh materialize-status
```

Também há `materialize-log`, `materialize-attach` e `materialize-resume`. A
conclusão normal é `state=finished exit=0` e
`controller_state=completed completed=234/234`. O resultado versionável desta
fase é `manifesto_materializacao_restritiva_run04_catalogo_v2.json`; os
Parquets, relatórios por tarefa, checkpoints e logs permanecem no diretório
ignorado `analises/preparacao_qp4/execucoes/materializacao_restritiva_run04_catalogo_v2`.

Por fim, a auditoria independente revalida os 234 vínculos com o inventário,
fontes e metadados temporais, recalcula hashes, verifica esquema, domínios,
constantes, numeração de linhas, coerência entre rótulo, proveniência e
inclusão e confere o estado `no_positive_under_frozen_rule`. Ela também é longa,
retomável por checkpoint e executada em `tmux`:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_run04_catalogo_v2.sh audit-start
analises/preparacao_qp4/executar_materializacao_restritiva_run04_catalogo_v2.sh audit-status
```

Use `audit-resume`, `audit-log` ou `audit-attach` quando necessário. A saída
esperada é `state=finished exit=0`, `checkpoints=234/234` e
`approved=234 rejected=0`. O resultado versionável será
`resultado_auditoria_materializacao_restritiva_run04_catalogo_v2.json`.

## Ajuste agrupado exclusivamente em desenvolvimento

A materialização e a auditoria de validação foram aprovadas e versionadas em
234/234 artefatos. O próximo gate volta a usar somente as amostras auditadas de
`run01`--`run03`: nenhum valor dos Parquets de `run04` é aberto durante o
ajuste ou sua auditoria, e `run05` permanece fechado.

O controlador
`ajustar_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.py`
reconstrói os 59 pares analisáveis e suas 18 amostras físicas exatas. Para cada
par, ele:

1. verifica os hashes das nove amostras adversariais e dos nove controles;
2. ajusta medianas, indicadores e descartes de dominância, ausência e variância
   usando o conjunto agrupado completo de desenvolvimento;
3. ordena o espaço completo pelo nome exato do atributo;
4. ajusta a referência completa e cada candidato integralmente presente;
5. registra como alias qualquer candidato exatamente igual ao espaço completo
   e como não avaliável qualquer candidato com atributo ausente, sem
   interseção, preenchimento ou substituição;
6. escreve atomicamente transformador, modelo, proveniência e checkpoint antes
   de avançar ao próximo modelo ou par.

As matrizes temporárias são `float32`, representação que a implementação
congelada de `RandomForestClassifier` já usa internamente, e ficam mapeadas em
arquivo para limitar a memória residente. Os pesos permanecem `float64`, com
peso total idêntico para cada um dos 18 casos e média global igual a um. Há uma
floresta por vez, paralelismo externo igual a um, quatro jobs da floresta e uma
única matriz temporária, removida ao término ou após interrupção. O estado
retomável fica em
`execucoes/confirmacao_validacao_a2_run04_catalogo_v2/development_fit`.

A primeira execução revelou, após sete pares completos, um defeito técnico na
aplicação desses pesos ao transformador agrupado. Em
`dos_fin_flood/scapy`, as nove amostras adversariais somavam 900.000 linhas e
os nove controles físicos somavam 2.100. Embora `frame_len` fosse válido nas
nove células de desenvolvimento, sua dominância calculada por linha bruta era
99,767%, eliminando o único preditor. O mesmo artefato de desbalanceamento
esvaziaria dez pares Scapy/TShark; com contribuição total igual por caso,
nenhum dos 44 pares de pacote fica vazio.

A correção aplica os pesos congelados por caso às frações de ausência,
dominância e indicadores usadas nos descartes. Os limiares 0,99 e 0,995 não
mudam, a mediana continua sendo a mediana não ponderada de todas as linhas de
desenvolvimento, e contagens/frações brutas permanecem registradas para
auditoria. A regra é uniforme para os 59 pares e o auditor a reconstrói por
código independente. Como o hash do mecanismo e os transformadores mudam, os
sete checkpoints de par e 38 registros lógicos anteriores são
automaticamente invalidados e refeitos por `fit-resume`; nenhuma remoção
manual é necessária. Nenhum valor de `run04` foi usado para detectar ou
corrigir o defeito, portanto a rodada opcional de correção da validação não foi
consumida.

O preflight integral dos 59 transformadores após a correção terminou sem
espaço vazio e sem candidato ausente. Os 44 pares Scapy/TShark retêm um
atributo e reutilizam a referência completa para seu único candidato. Nos 15
pares NTLFlowLyzer, os espaços completos têm entre 212 e 286 atributos, e os
130 candidatos permanecem integralmente presentes. Assim, os 233 registros
lógicos correspondem a 189 ajustes físicos esperados: 59 referências, 130
reduzidos e 44 aliases.

O auditor
`auditar_ajuste_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.py`
não importa o ajustador. Ele relê as amostras de desenvolvimento, reconstrói
independentemente cada transformador e matriz, carrega o modelo persistido e
reajusta a mesma floresta. A aprovação exige igualdade do digest semântico das
300 árvores, além dos hashes, atributos, pesos, hiperparâmetros, aliases e
estados não avaliáveis. A auditoria também é retomável por par.

Antes do commit, os seguintes ensaios são seguros e não abrem valores de
`run04` ou qualquer caminho de `run05`:

```bash
cd /home/leonardo/Dissertacao/Overleaf
analises/preparacao_qp4/executar_ajuste_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.sh fit-dry-run
analises/preparacao_qp4/executar_ajuste_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.sh fit-smoke-test
analises/preparacao_qp4/executar_ajuste_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.sh audit-dry-run
```

O launcher recusa `fit-start`, `fit-resume`, `audit-start` e `audit-resume`
enquanto os dois mecanismos, o próprio launcher e este README não estiverem
rastreados e idênticos ao `HEAD`. Depois do commit, iniciar o ajuste longo em
`tmux`:

```bash
analises/preparacao_qp4/executar_ajuste_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.sh fit-start
analises/preparacao_qp4/executar_ajuste_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.sh fit-status
```

Há também `fit-log`, `fit-attach` e `fit-resume`. Pausas operacionais com código
75 são retentadas automaticamente após 300 segundos. A conclusão esperada é:

```text
[fit] state=finished exit=0
[fit] controller_state=completed phase=finished pairs=59/59 logical_models=233/233
```

Somente após avaliar o manifesto interno do ajuste deve-se iniciar a auditoria,
que pode durar aproximadamente tanto quanto o próprio ajuste porque reproduz
as florestas:

```bash
analises/preparacao_qp4/executar_ajuste_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.sh audit-start
analises/preparacao_qp4/executar_ajuste_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.sh audit-status
```

A saída esperada é `state=finished exit=0`, `pairs=59/59`, `approved=59` e
`rejected=0`. Só depois dessa aprovação o mecanismo posterior poderá voltar a
abrir valores dos 234 Parquets de `run04` para aplicação sem reajuste.

## Aplicação auditável em `run04`

Depois da aprovação integral do ajuste, o mecanismo
`aplicar_pipelines_confirmacao_validacao_a2_run04_catalogo_v2.py` aplica os
transformadores e modelos persistidos aos seis casos físicos de cada um dos 59
pares. Ele não expõe seletor de run, não reajusta transformador ou floresta e
recusa qualquer artefato `run05`.

Todos os registros incluídos são processados em blocos determinísticos de
100.000 linhas. As previsões temporárias ficam limitadas ao par corrente e são
apagadas depois do checkpoint. O checkpoint atômico por par conserva hashes
das matrizes transformadas e probabilidades, presença dos atributos, métricas
nos três níveis, médias do par, 2.000 reamostragens pareadas, decisões dos 174
candidatos, propagação dos 531 aliases e a escolha final. Um reduzido só é
aceito pelos gates congelados; na ausência de aceito, a referência completa é
mantida como resultado válido.

O auditor
`auditar_confirmacao_validacao_a2_run04_catalogo_v2.py` não importa o
aplicador. Para os 59 pares, ele relê os Parquets, reaplica o transformador,
recalcula previsões, presença, métricas, bootstrap, aceitação e escolha final,
exigindo igualdade do digest semântico integral. A saída consolidada do
aplicador é `manifesto_confirmacao_validacao_a2_run04_catalogo_v2.json`; a do
auditor é
`resultado_auditoria_confirmacao_validacao_a2_run04_catalogo_v2.json`.

Os preflights e testes sintéticos não abrem valores de `run04`:

```bash
cd /home/leonardo/Dissertacao/Overleaf
analises/preparacao_qp4/executar_confirmacao_validacao_a2_run04_catalogo_v2.sh validation-dry-run
analises/preparacao_qp4/executar_confirmacao_validacao_a2_run04_catalogo_v2.sh validation-smoke-test
analises/preparacao_qp4/executar_confirmacao_validacao_a2_run04_catalogo_v2.sh audit-dry-run
analises/preparacao_qp4/executar_confirmacao_validacao_a2_run04_catalogo_v2.sh audit-smoke-test
```

O launcher recusa as execuções longas enquanto aplicador, auditor, launcher e
este README não estiverem rastreados e idênticos ao `HEAD`. Depois do commit,
iniciar a aplicação persistente em `tmux`:

```bash
analises/preparacao_qp4/executar_confirmacao_validacao_a2_run04_catalogo_v2.sh validation-start
analises/preparacao_qp4/executar_confirmacao_validacao_a2_run04_catalogo_v2.sh validation-status
```

Também estão disponíveis `validation-log`, `validation-attach` e
`validation-resume`. O código 75 é retomado automaticamente depois de 300
segundos. A conclusão esperada é:

```text
[validation] state=finished exit=0
[validation] controller_state=completed phase=finished pairs=59/59
```

Somente depois de avaliar o manifesto final deve-se iniciar a auditoria longa:

```bash
analises/preparacao_qp4/executar_confirmacao_validacao_a2_run04_catalogo_v2.sh audit-start
analises/preparacao_qp4/executar_confirmacao_validacao_a2_run04_catalogo_v2.sh audit-status
```

A saída esperada é `state=finished exit=0`, estado `approved`, 59/59 pares
aprovados e zero rejeições. `run05` só poderá ser inventariado depois dessa
aprovação e do congelamento versionado das escolhas finais.
