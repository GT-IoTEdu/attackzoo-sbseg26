# Protocolo analítico v1.1 — QP4 e QP5

**Identificador:** `dissertacao-qp4-qp5-v1.1`

**Congelamento:** 6 de setembro de 2026

**Estado:** congelado para execução após decisão metodológica autorizada pelo orientador

**Configuração operacional:** `protocolo/configuracao_analitica_v1.json`

**Taxonomia:** `protocolo/taxonomia_ataques.csv`

## 1. Finalidade e controle

Este protocolo fixa, antes da análise confirmatória, o corpus, a separação das
repetições, as unidades amostrais, os rótulos, a taxonomia, o pré-processamento,
as métricas e a definição de detecção. Seu objetivo é responder:

- **QP4:** quais atributos de tráfego discriminam ataques de tráfego benigno
  pareado, com estabilidade entre execuções e níveis e sem depender apenas de
  identificadores do ambiente?
- **QP5:** qual é a cobertura de base de Snort, Suricata e Zeek e em que medida
  uma condição ajustada melhora lacunas previamente selecionadas sem aumentar
  indevidamente os falsos positivos?

A v1.1 entra em vigor com este registro. O orientador concedeu liberdade para a
decisão metodológica e foi adotado exclusivamente o ambiente IDS novo, limpo e
reexecutável. Qualquer mudança em
corpus, split, rótulo, família, pré-processamento, métrica, limiar ou semântica
de detecção deve receber nova versão e justificativa. Não se substitui
silenciosamente uma decisão após observar resultados.

## 2. Corpus e denominadores

A única fonte canônica é a campanha `all_5runs_4levels`, iniciada em
13/07/2026 e armazenada em
`attackzoo-sbseg26/experiments/all_5runs_4levels`. O estado de referência do
AttackZoo é o commit
`be02d1ce61df4d8349c2c7a1bfea588d897bd07f`.
O checkout operacional utilizado na campanha benigna e na preparação é
`793f5d888901762831fe6e06696b96786e5211ab`, descendente do estado de referência
e diferente dele apenas pela correção do cliente CoAP benigno. Essa distinção
preserva a proveniência histórica do corpus de ataques sem fazer o validador
exigir que o repositório permaneça artificialmente destacado no commit antigo.

O denominador inicial é:

| Unidade | Quantidade |
|---|---:|
| Ataques | 60 |
| Níveis por ataque | 4 (`L0`–`L3`) |
| Repetições por nível | 5 (`run01`–`run05`) |
| Casos/PCAPs/`meta.json` | 1.200 |
| Saídas originais de atributos | 3.600 |
| Datasets consolidados | 1.200 |

Todo material de campanha anterior a 13/07/2026 é preliminar, não integra os
artigos nem a dissertação e fica excluído. Toda análise deve informar o número
inicial de casos, o número válido e as perdas por motivo; ausência estrutural de
suporte de um extrator não será tratada como zero nem imputada.

`L0` representa execução sem acionamento do ataque. `L1`, `L2` e `L3`
representam condições com ataque; o nome do nível, isoladamente, não prova uma
intensidade crescente. Afirmações de intensidade dependem dos parâmetros
registrados no `meta.json` e no comando do hook.

## 3. Separação de desenvolvimento, validação e teste

| Repetições | Papel | Uso permitido |
|---|---|---|
| `run01`–`run03` | Desenvolvimento | Exploração, ajuste do pré-processamento, seleção de atributos, limiares, modelos, mapeamentos e regras IDS. |
| `run04` | Validação | Avaliar o pipeline já definido; permite no máximo uma rodada documentada de correção, seguida de novo congelamento. |
| `run05` | Teste final protegido | Uma aplicação após o congelamento; somente cálculo e relato das métricas finais. |

É proibido usar `run05` para escolher colunas, imputadores, codificadores,
hiperparâmetros, limiares, mapeamentos semânticos, regras IDS ou ataques da
condição ajustada. Estatísticas descritivas capazes de orientar essas escolhas
também contam como acesso analítico. Inventário de existência, tamanho e hash é
permitido porque não revela o resultado analítico.

Os pipelines novos devem consumir `configuracao_analitica_v1.json` e abortar
quando uma operação proibida for solicitada para `run04` ou `run05`.

## 4. Taxonomia congelada

A família primária é a categoria declarada no catálogo do AttackZoo antes da
análise. Os 60 mapeamentos estão em `taxonomia_ataques.csv` e cobrem sete
famílias:

1. reconhecimento e descoberta;
2. interceptação e exploração de rede;
3. ataques a aplicações Web;
4. força bruta contra acesso remoto;
5. exfiltração e tunelamento;
6. negação de serviço e impacto;
7. ataques a protocolos IoT.

Essas famílias são heterogêneas. Portanto, a análise primária é ataque
individual versus benigno pareado pelo serviço. A síntese por família deve ser
estratificada por serviço e protocolo; não se interpreta a simples separação de
serviços como reconhecimento da família. Agregações por técnica ou tática MITRE
ATT&CK são exploratórias devido ao mapeamento muitos-para-muitos.

As colunas `campaign_service` e `target_services` têm significados distintos:
a primeira registra o serviço/probe da campanha, enquanto a segunda descreve o
alvo declarado do ataque. Em ataques L2/L3, varreduras amplas e túneis, o
serviço da campanha não deve ser confundido com o protocolo malicioso.

## 5. Unidades amostrais e trilhas de extração

Cada extrator constitui uma trilha independente:

| Extrator | Unidade amostral | Regra de escopo |
|---|---|---|
| NTLFlowLyzer | Registro de fluxo produzido pelo extrator | Apenas casos compatíveis documentados na matriz de elegibilidade; indisponibilidade para protocolos não suportados é estrutural. |
| TShark | Quadro capturado, uma linha por `frame.number` | Cobertura auditada por PCAP e por esquema. |
| Scapy | Pacote interpretado pelo parser | Cobertura auditada por PCAP e por esquema. |

Não se concatenam linhas dos três extratores e não se compara contagem de
linhas como se as unidades fossem equivalentes. A comparação entre trilhas usa
cobertura, utilidade preditiva preservada, estabilidade e limitações.

A reextração NTLFlowLyzer em `L1/run01`–`run03` é uma qualificação do pipeline,
não a resposta final da QP4: 69 casos compatíveis foram concluídos, com
7.721.746 fluxos e persistência integral dos shards. A matriz de elegibilidade
e as regras de protocolo ficam congeladas pelos hashes registrados no JSON.

## 6. Esquema de rótulos

Os campos abaixo permanecem separados:

| Campo | Valores/semântica |
|---|---|
| `phase` | `warmup`, `attack`, `cooldown`, derivados dos tempos do `meta.json`. |
| `condition` | `benign_control` ou `attack_present`, referente à condição experimental. |
| `provenance` | `attacker_generated`, `target_response`, `benign_probe_or_client` ou `indeterminate`. |
| `attack_id` | Identificador do catálogo; vazio para a campanha benigna independente. |
| `family_id` | Família congelada na taxonomia; vazia para o benigno independente. |
| `level`, `run_id`, `campaign_id` | Proveniência experimental, nunca atributos preditores. |

Estar na janela de ataque não transforma automaticamente toda linha em tráfego
malicioso. Linhas com proveniência indeterminada permanecem nos relatórios de
qualidade, mas não entram no ajuste supervisionado primário.

Serão mantidos dois esquemas:

- **permissivo:** janela temporal e relação com os endpoints/protocolos
  declarados para o caso, incluindo resposta do alvo;
- **restritivo:** exige compatibilidade com a direção e a assinatura de tráfego
  definida para o ataque; ambiguidades permanecem `indeterminate`.

As regras específicas por ataque serão implementadas a partir da taxonomia e
do `meta.json`, sem consulta a `run05`, e auditadas antes do piloto analítico.
A matriz do primeiro piloto foi congelada em
`analises/preparacao_qp4/matriz_elegibilidade_rotulagem_restritiva_v1.csv`, com
21 combinações ataque--extrator. Ela separa aplicação direta, necessidade de
agregação, cobertura parcial por protocolo e indisponibilidade estrutural; seu
hash e os hashes das evidências estão registrados no manifesto adjacente.
Para as seis combinações dependentes de agregação, as janelas e os limiares
foram congelados em
`analises/preparacao_qp4/limiares_agregados_restritivos_v1.json`. A seleção usa
somente `L1/run01`--`run03` e controles benignos pareados desses mesmos runs; o
auditor reproduz as regras e verifica os hashes de todas as entradas.
O primeiro materializador restritivo aplica esses limiares e a regra direta de
SYN flood à seleção `L1/run01`. Pares estruturalmente indisponíveis produzem
relatório de ausência, não um conjunto de dados imputado. Os campos usados para
decidir direção e assinatura são removidos antes da formação da visão preditiva
restritiva.

## 7. Pré-processamento e prevenção de vazamento

Todos os transformadores são ajustados somente em `run01`–`run03` e depois
aplicados sem reajuste à validação e ao teste.

1. Remover timestamp absoluto, IP e MAC absolutos, caminhos, hashes,
   identificadores de execução/campanha e os próprios rótulos.
2. Manter duas visões: permissiva, com porta/serviço/protocolo; restritiva, sem
   esses campos. Duração e estatísticas temporais relativas podem permanecer.
3. Converter `+inf` e `-inf` em ausente. Não remover uma linha apenas porque
   contém `nan` ou infinito.
4. Para numéricos, ajustar mediana no desenvolvimento e criar indicador de
   ausência por coluna. Para categóricos, ajustar moda e reservar a categoria
   explícita `unknown`.
5. Remover, com base apenas no desenvolvimento, colunas com pelo menos 99% de
   ausentes, variância zero ou valor dominante em pelo menos 99,5% das linhas.
6. Para ajuste, amostrar sem reposição no máximo 100.000 linhas por combinação
   caso × fase × condição, com semente `20260901`, e atribuir peso total igual a
   cada caso na comparação. O teste é processado integralmente em blocos de
   100.000 linhas.
7. Imputação, codificação, amostragem e balanceamento acontecem depois da
   separação por `run_id`; linhas do mesmo caso nunca são divididas
   aleatoriamente entre treino e teste.

As taxas de ausência, infinito, descarte de colunas e amostragem devem ser
reportadas por extrator, caso e split. O grande volume de `dos_rst_flood` não
pode dominar o modelo apenas por possuir mais fluxos.

## 8. QP4 — seleção, estabilidade e avaliação

### 8.1. Ordem das comparações

1. ataque individual versus benigno pareado pelo mesmo serviço;
2. família versus benigno, estratificando por serviço;
3. generalização entre níveis;
4. generalização para ataque não visto da mesma família, quando houver suporte;
5. síntese MITRE apenas exploratória.

### 8.2. Métodos congelados

- filtros: informação mútua e mRMR;
- modelo: floresta aleatória;
- importância principal do modelo: permutação;
- SHAP: apenas interpretação de modelos finalistas;
- subconjuntos: top-5, top-10 e top-20;
- métricas: balanced accuracy, macro-F1, MCC e PR-AUC;
- incerteza: reamostragem por caso/execução, nunca por linha;
- agregação principal: macro média das métricas calculadas por caso.

A informação mútua usa três vizinhos. O mRMR usa informação mútua como medida
de relevância. A floresta é fixa, sem busca orientada pela validação: 300
árvores, critério Gini, profundidade livre, mínimo de duas amostras por folha,
`max_features=sqrt`, `class_weight=balanced_subsample` e semente `20260901`.
A importância por permutação usa dez repetições. Intervalos de 95% são obtidos
por bootstrap percentil com 2.000 reamostragens de casos/execuções.

Um atributo candidato deve aparecer no mesmo top-k em pelo menos duas das três
repetições de desenvolvimento e em pelo menos dois níveis. Para ser declarado
estável, deve também aparecer na validação e totalizar presença em ao menos três
das quatro repetições `run01`–`run04`. Reportar Jaccard e Kuncheva.

Um subconjunto reduzido é suficiente se, na validação, perder no máximo 0,02 em
balanced accuracy e 0,02 em macro-F1 em relação ao espaço completo. O menor
top-k que satisfizer ambos os limites é congelado. Empates favorecem o menor
subconjunto; persistindo empate, favorece-se maior estabilidade média.

O teste `run05` é executado uma única vez com o subconjunto e o pipeline
congelados. Resultados com/sem porta-protocolo e permissivo/restritivo são
ablações obrigatórias, não escolhas feitas após o teste.

## 9. Campanha benigna independente

A campanha terá nove serviços × três perfis × cinco repetições, totalizando 135
casos. Cada caso mantém 10 s de aquecimento, 20 s de geração ativa e 10 s de
resfriamento.

| Perfil | Máximo de acessos | Intervalo | Janela ativa |
|---|---:|---:|---:|
| baixo | 5 | 4 s | 20 s |
| médio | 10 | 2 s | 20 s |
| alto | 20 | 1 s | 20 s |

Serviços: HTTP, HTTPS, SSH, Telnet, SMB, MQTT, CoAP, XRCE-DDS e Zenoh. O gerador
é `client-super`. Tentativas e sucessos são registrados separadamente; uma
tentativa com falha não é convertida em tráfego benigno bem-sucedido, mas
permanece na auditoria operacional.

Os perfis representam carga benigna controlada, não níveis de ataque. O plano
de execução deverá congelar endpoint, porta, imagem, comando e hash antes da
campanha.

O ambiente operacional foi congelado em 06/09/2026 no inventário
`analises/campanha_benigna/ambiente_benigno_v1.json`. O controlador retomável
resolve os IPs efêmeros por nome de contêiner, confere os IDs das dez imagens e
registra PCAP, logs, tentativas, sucessos e hashes por caso. O smoke final dos
nove serviços foi aprovado antes do início da execução integral.

## 10. QP5 — cobertura de IDS

### 10.1. Ambiente de base congelado

O único ambiente admissível na avaliação da QP5 é o perfil
`clean_upstream_v1`, inventariado em
`analises/ids/containers_limpos/ambiente_ids_limpos_v1.json`.

| Motor | Versão | ID imutável da imagem derivada |
|---|---|---|
| Snort | 3.10.0.0 | `sha256:cee6eeaeaa0bdefcf548948c643102494d4caca340fc6dbef445eb65c665b95a` |
| Suricata | 8.0.6 | `sha256:603bea8be3defa08b191a33ff70d29a7b0a6e41c1a3198c00025048b0617f1f7` |
| Zeek | 8.2.2 | `sha256:eb7fa2b060cdbff4d8b18fd925f4f6357f3f598b45afc806c4efbbd4282572e0` |

Os IDs, digests upstream, configurações, regras/políticas, hashes e comandos de
replay estão congelados no inventário. Tags móveis não identificam o ambiente.

As imagens, regras, políticas e detectores anteriormente existentes no projeto
IoTEdu ficam expressamente fora da evidência experimental da dissertação. A
comparação executada em 01/09 é apenas exploratória e documenta a escolha do
ambiente; seus resultados não entram nos denominadores nem nas métricas da QP5.
Não será construído o perfil híbrido anteriormente recomendado.

### 10.2. Unidade e desfechos

A unidade primária é caso × motor, mantendo nível e repetição separados. A
linha de base compreende os 1.200 PCAPs nos três motores. Cada evento é ligado
ao caso somente se satisfizer simultaneamente:

1. tempo dentro da janela do ataque, com tolerância máxima de ±1 s;
2. endpoint ou fluxo compatível, respeitando exceções prévias para broadcast,
   multicast, spoofing e protocolos L2;
3. semântica da assinatura, regra ou `Notice::Type` compatível com o ataque ou
   sua técnica.

Classificar cada caso/motor em:

- `specific_detection`: assinatura específica do ataque;
- `generic_semantically_related_detection`: alerta genérico, mas relacionado à
  técnica;
- `unrelated_alert`: coincidência sem compatibilidade semântica;
- `visibility_only`: protocolo/conexão observados sem detecção;
- `no_evidence`: nenhuma evidência pertinente.

Somente as duas primeiras classes contam como detecção, sempre reportadas
separadamente. `conn.log`, `http.log`, `dns.log` e equivalentes do Zeek são
visibilidade; só um `Notice` ou política explícita semanticamente mapeada pode
contar como detecção.

Reportar por motor, ataque e nível: taxa de detecção semântica, parcelas
específica e genérica relacionada, visibilidade sem detecção e alertas não
relacionados. Na campanha benigna, reportar alertas por minuto e proporção de
casos com algum alerta semântico. Todo denominador excluído deve ter motivo.

### 10.3. Condição ajustada

As lacunas são escolhidas usando `run01`–`run04`, antes de abrir `run05`, com no
máximo dois ataques por família e 14 ataques no total. Regras e políticas são
desenvolvidas em `run01`–`run03`; `run04` permite uma única correção
documentada. Configurações e hashes são então congelados e aplicados uma vez à
`run05` e à campanha benigna.

Qualquer regra ou política dessa condição será criada do zero no escopo da
dissertação. É proibido copiar, portar ou adaptar regras, configurações ou
detectores do IoTEdu. Fontes públicas que já integram o ambiente de base
congelado permanecem permitidas e imutáveis.

## 11. Critérios de passagem

O protocolo está operacionalmente pronto quando:

- `python3 -B protocolo/validar_protocolo.py` termina com código zero;
- os 60 ataques aparecem exatamente uma vez na taxonomia;
- os splits correspondem a desenvolvimento 1–3, validação 4 e teste 5;
- `run05` está marcado como protegido e sem permissões de ajuste;
- os hashes das fontes auxiliares conferem;
- qualquer alteração solicitada pelos orientadores foi incorporada em nova
  versão antes do primeiro uso confirmatório de `run05`.

Com esta passagem, a conclusão do piloto T02 e o encerramento auditado da linha
de base benigna T03, a próxima entrega operacional é T04: preparação dos dados
em trilhas separadas, iniciada pelo piloto `L1/run01` de TShark e Scapy. Esta
atualização de estado, registrada em 08/09/2026, não altera as decisões
metodológicas congeladas na versão 1.1.

## 12. Histórico

| Versão | Data | Mudança |
|---|---|---|
| 1.0 | 01/09/2026 | Congelamento inicial de corpus, splits, taxonomia, rótulos, pré-processamento, QP4, campanha benigna e semântica da QP5. |
| 1.1 | 06/09/2026 | Congela `clean_upstream_v1` como único ambiente da QP5, exclui artefatos IDS do IoTEdu e rejeita o perfil híbrido; mantém corpus, splits e métricas da v1.0. |
| 1.1 (reconciliação administrativa) | 08/09/2026 | Registra separadamente o commit histórico do corpus de ataques e o checkout operacional descendente usado na campanha benigna; atualiza o estado T03→T04 sem mudar decisões metodológicas. |
| 1.1 (congelamento operacional A1) | 09/09/2026 | Congela, dentro da metodologia já aprovada, janelas e limiares das regras agregadas de varredura agressiva e força bruta SSH, exclusivamente com desenvolvimento e controles benignos pareados. |
| 1.1 (piloto restritivo A1) | 09/09/2026 | Materializa e audita o esquema restritivo em `L1/run01`: 9 pares de ataque, 6 controles benignos deduplicados e 12 indisponibilidades estruturais preservadas no denominador. |
| 1.1 (comparação pareada A1) | 09/09/2026 | Confirma, em seis pares TShark/Scapy, que positivos restritivos são subconjuntos dos permissivos e que os quatro controles benignos comparáveis permanecem idênticos; registra separadamente oito indisponibilidades e sete pares NTL sem permissivo. |
