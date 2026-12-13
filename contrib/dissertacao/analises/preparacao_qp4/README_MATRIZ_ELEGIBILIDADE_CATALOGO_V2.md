# Plano da matriz de elegibilidade restritiva do catálogo — v2

O plano `plano_matriz_elegibilidade_restritiva_catalogo_v2.json` congela a
ampliação da matriz piloto para os 60 ataques do catálogo nas trilhas
independentes TShark, Scapy e NTLFlowLyzer. A unidade de decisão é o par
ataque--extrator, totalizando 180 combinações.

## Escopo congelado

- a decisão usa evidência observacional somente de `L1/run01`--`run03`;
- `run04` permanece reservado à validação e `run05` ao teste final protegido;
- a matriz descreve elegibilidade sem executar reextração, enriquecimento,
  escolha de limiar ou materialização Parquet;
- métricas de classificação, rankings, resultados de IDS e resultados dos runs
  protegidos não podem fundamentar uma decisão;
- os 21 pares do piloto v1 formam uma linha de base obrigatória de
  compatibilidade e seus artefatos não serão sobrescritos.

A observação em L1 segue o precedente da matriz de transporte do NTLFlowLyzer.
A elegibilidade resultante descreve a capacidade semântica do extrator. Uma
materialização posterior poderá aplicar a decisão congelada a outros níveis,
mas não poderá reabrir a classificação usando esses resultados.

## Estados de decisão

| Estado | Interpretação |
|---|---|
| `eligible_direct` | A unidade atual contém direção e assinatura suficientes para uma regra determinística. |
| `eligible_after_aggregation` | Os campos atuais são suficientes somente após agregação; janela e limiar serão congelados em etapa posterior. |
| `partial_protocol_direct` | Somente um subconjunto protocolar declarado é diretamente representável. |
| `partial_protocol_after_reextraction_and_aggregation` | O subconjunto representável exige reextração parcial explícita e agregação. |
| `structurally_unavailable_current_schema` | Falta evidência protocolar ou semântica essencial no esquema atual. |

Suporte de transporte, agregação, reextração e enriquecimento permanecem campos
separados. Assim, uma possibilidade futura de enriquecer o extrator não promove
um par indisponível a elegível na matriz corrente.

## Sequência controlada

1. validar hashes, revisão do AttackZoo, taxonomia e protocolo;
2. construir o inventário observacional dos 60 ataques em desenvolvimento;
3. reproduzir a semântica dos 21 pares da matriz piloto;
4. revisar os ataques por família, sempre decidindo os três extratores juntos;
5. consolidar e congelar os 180 pares;
6. executar auditoria independente;
7. atualizar a referência normativa no protocolo somente após aprovação.

Cada passagem possui um gate explícito no plano JSON. Falha de proveniência,
fonte fora de `run01`--`run03`, incompatibilidade não documentada com o piloto ou
par ausente interrompe o fluxo antes do congelamento.

## Pré-validação do item 1

Executar a partir da raiz `Overleaf`:

```bash
python3 -m json.tool \
  analises/preparacao_qp4/plano_matriz_elegibilidade_restritiva_catalogo_v2.json \
  >/dev/null

python3 -B protocolo/validar_protocolo.py \
  --attackzoo-root ../attackzoo-sbseg26 \
  --strict-provenance
```

## Inventário de evidências

O item 2 foi materializado por
`construir_inventario_elegibilidade_catalogo_v2.py`. O controlador falha de
forma fechada se qualquer entrada normativa ou a revisão do AttackZoo divergir
do plano. Ele não possui opção de linha de comando para selecionar runs: o
escopo aceito é fixo em `L1/run01`--`run03`.

```bash
python3 -B \
  analises/preparacao_qp4/construir_inventario_elegibilidade_catalogo_v2.py \
  --dry-run

python3 -B \
  analises/preparacao_qp4/construir_inventario_elegibilidade_catalogo_v2.py
```

O artefato resultante é
`inventario_evidencias_elegibilidade_catalogo_v2.json`. Ele contém 60 ataques,
180 casos ataque--run, 180 pares ataque--extrator e 540 registros
ataque--extrator--run. Para cada ataque, preserva taxonomia, hashes dos arquivos
do gerador, evidência de protocolo e os três casos de desenvolvimento. Para cada
caso, registra `meta.json`, PCAP e saídas dos três extratores com hashes, linhas,
esquemas e a proveniência desses valores.

Os hashes dos artefatos originais TShark, Scapy, NTLFlowLyzer e PCAP são
herdados do manifesto canônico já auditado. Os 180 `meta.json`, os 300 arquivos
de evidência dos geradores e os relatórios das reextrações NTL são verificados
novamente durante a construção. A trilha NTL registra separadamente o artefato
original vazio da campanha e, quando existente, a reextração recuperada: 69
casos completos e três casos parciais.

## Compatibilidade com o piloto

O gate de compatibilidade é implementado por
`verificar_compatibilidade_piloto_catalogo_v2.py`. Ele projeta as decisões da
matriz v1 no contrato v2, liga cada par às três fontes de desenvolvimento do
inventário e reprova mudanças de identidade, família, unidade amostral, suporte
de transporte, agregação ou decisão.

```bash
python3 -B \
  analises/preparacao_qp4/verificar_compatibilidade_piloto_catalogo_v2.py \
  --dry-run

python3 -B \
  analises/preparacao_qp4/verificar_compatibilidade_piloto_catalogo_v2.py
```

O resultado foi aprovado para os 21 pares em 203/203 verificações e está em
`resultado_compatibilidade_piloto_catalogo_v2.json`. A síntese metodológica é
apresentada em `RESULTADO_COMPATIBILIDADE_PILOTO_CATALOGO_V2.md`.

O próximo passo é revisar os 159 pares ainda não classificados, por família e
sempre avaliando os três extratores de cada ataque em conjunto.

## Revisão por família

A primeira família concluída é `reconnaissance_discovery`. O artefato
`revisao_elegibilidade_reconnaissance_discovery_v2.json` cobre os nove ataques
e 27 pares: três herdados do piloto e 24 revisados nesta passagem. Nenhum limiar
foi escolhido.

```bash
python3 -B \
  analises/preparacao_qp4/auditar_revisao_familia_elegibilidade_v2.py \
  --dry-run

python3 -B \
  analises/preparacao_qp4/auditar_revisao_familia_elegibilidade_v2.py
```

A auditoria foi aprovada em 149/149 verificações. A família contém 18 pares
elegíveis após agregação, três pares com cobertura parcial de protocolo após
reextração e agregação e seis pares estruturalmente indisponíveis no esquema
atual.

A família `network_interception_exploitation` também foi concluída. O arquivo
`revisao_elegibilidade_network_interception_exploitation_v2.json` cobre oito
ataques e 24 pares: três herdados do piloto e 21 revisados nesta passagem. Os
24 pares permanecem estruturalmente indisponíveis no esquema atual. A decisão
decorre da ausência de campos ARP, CDP, DHCP, IPv6/ICMPv6 e STP específicos;
nos dois ataques STP, também não houve quadro adversarial observado nos três
runs de desenvolvimento. A auditoria foi aprovada em 132/132 verificações.

Durante esta passagem, o auditor familiar foi corrigido para derivar as
cardinalidades do próprio escopo, em vez de manter os números da primeira
família fixados no código. A auditoria de `reconnaissance_discovery` foi
regenerada e continua aprovada em 149/149 verificações.

A família `web_application_attacks` foi concluída em
`revisao_elegibilidade_web_application_attacks_v2.json`: dez ataques, 30 pares,
três herdados do piloto e 27 revisados nesta passagem. Todos permanecem
estruturalmente indisponíveis para rotulagem restritiva no esquema atual. Os
campos presentes comprovam transporte e volume, mas não preservam URI, método,
corpo, parâmetros, resultado de autenticação, semântica TLS/heartbeat ou outro
marcador de aplicação necessário. `web_wide_scanner` também não apresentou
tráfego adversarial observável além das 800 linhas de base em cada run.

O construtor `construir_revisao_web_application_attacks_v2.py` materializa essa
revisão de forma determinística e falha se plano, inventário ou compatibilidade
do piloto divergirem. A auditoria familiar foi aprovada em 166/166
verificações. Essa construção é curta e não exige execução desassistida.

A família `remote_access_brute_force` foi concluída em
`revisao_elegibilidade_remote_access_brute_force_v2.json`. Os seis pares são
elegíveis após agregação: três herdados de `bf_ssh` e três decisões novas para
`bf_telnet`. A regra candidata mantém o contrato do piloto e agrupa conexões
TCP iniciadas pelo cliente; janela e limiar serão congelados somente na etapa
posterior de caracterização com controles benignos de desenvolvimento.

A família `exfiltration_tunneling` foi concluída em
`revisao_elegibilidade_exfiltration_tunneling_v2.json`. Os seis pares permanecem
estruturalmente indisponíveis: três herdados de `exf_dns_tunneling` e três
decisões novas para `exf_icmp_tunnel`. Neste último, o filtro BPF `port 2222`
excluiu o ICMP externo nos três runs; o TCP/SSH interno preservado não foi
reinterpretado como evidência do túnel. Nenhum limiar ou correção de captura foi
executado.

A família `denial_of_service_impact` foi concluída em
`revisao_elegibilidade_denial_of_service_impact_v2.json`. Dos 24 pares, 12 são
elegíveis diretamente, incluindo os três pares herdados de `dos_syn_flood` e
as assinaturas TCP FIN, PSH sem ACK e RST sem ACK; dez são elegíveis após
agregação, para representar volume, concorrência ou persistência; e dois são
estruturalmente indisponíveis, pois o NTLFlowLyzer não representa os floods
ICMP e UDP desta campanha. Nenhum limiar foi escolhido.

O construtor `construir_revisao_denial_of_service_impact_v2.py` vincula a
revisão às fontes congeladas e verifica a composição e o suporte de transporte
da família. A auditoria familiar foi aprovada em 132/132 verificações. Tanto a
construção quanto a auditoria são curtas e não exigem execução desassistida.

A família `iot_protocol_attacks` foi concluída em
`revisao_elegibilidade_iot_protocol_attacks_v2.json`. O artefato cobre 21
ataques e 63 pares: três herdados de `iot_mqtt_lwt_abuse` e 60 revisados nesta
passagem. Quatorze pares são elegíveis após agregação e 49 permanecem
estruturalmente indisponíveis.

A elegibilidade foi limitada aos comportamentos preservados pelos campos
atuais: floods CoAP e MQTT, força bruta MQTT, DoS UDP de XRCE-DDS e padrões
Zenoh de keepalive e quadros próximos do tamanho máximo. Ataques cuja identidade
depende de token, recurso, fuzzing, QoS, entidade, fragmento, sessão, sequência,
timestamp ou outro conteúdo de aplicação foram mantidos indisponíveis. Nos 16
ataques UDP, o NTLFlowLyzer permanece estruturalmente sem representação.

O construtor `construir_revisao_iot_protocol_attacks_v2.py` materializa as
decisões e valida as fontes congeladas, a composição da família e a cobertura
de transporte NTL. A auditoria foi aprovada em 353/353 verificações. Nenhum
limiar foi escolhido e `run04`/`run05` permaneceram protegidos.

## Consolidação global

As sete revisões foram consolidadas pelo mecanismo
`consolidar_matriz_elegibilidade_restritiva_catalogo_v2.py`. A matriz normativa
`matriz_elegibilidade_rotulagem_restritiva_catalogo_v2.csv` contém exatamente
180 pares únicos: 60 por extrator e três para cada ataque da taxonomia. A
síntese resultante contém 12 pares elegíveis diretamente, 48 elegíveis após
agregação, três parciais após reextração e agregação e 117 estruturalmente
indisponíveis.

O relatório `MATRIZ_ELEGIBILIDADE_ROTULAGEM_RESTRITIVA_CATALOGO_V2.md` apresenta
os totais por família e extrator. O manifesto
`manifesto_matriz_elegibilidade_restritiva_catalogo_v2.json` vincula o CSV, o
relatório, as sete revisões e auditorias familiares, o inventário, a
compatibilidade do piloto e as entradas normativas por SHA-256.

A auditoria independente é implementada por
`auditar_matriz_elegibilidade_restritiva_catalogo_v2.py` e foi aprovada em
2.091/2.091 verificações. Ela confirmou completude, unicidade, coerência das
decisões, correspondência integral com as fontes familiares, preservação dos
21 pares do piloto, proveniência dos 159 pares novos e ausência de caminhos
observacionais para `run04`/`run05`.

## Plano de regras e parâmetros

O congelamento posterior à matriz é especificado em
`plano_regras_parametros_restritivos_catalogo_v2.json`. Seu escopo contém os 63
pares materializáveis: 12 regras diretas e 51 pares dependentes de agregação,
dos quais três têm cobertura NTL explicitamente parcial. Os 117 pares
indisponíveis não entram na caracterização.

O plano importa sem nova seleção seis limiares agregados e três regras diretas
do piloto. Para os pares novos, fixa previamente controles benignos, grupos de
métricas, janelas candidatas, função de limiar, critérios de aprovação e
política de falha fechada. Também identifica seis reextrações NTL parciais ainda
necessárias para `recon_port_scanner_os` e `recon_smb_enum`, com checkpoints e
guardrails próprios.

O próximo passo é construir e auditar o inventário de fontes de ataques e
controles benignos `L1/run01`–`run03`, antes de executar qualquer caracterização
ou reextração. `run04` e `run05` continuam apenas como metadados protegidos.

## Inventário de fontes para regras e parâmetros

O mecanismo `construir_inventario_fontes_regras_parametros_catalogo_v2.py`
materializou `inventario_fontes_regras_parametros_catalogo_v2.json`. O
inventário liga os 63 pares materializáveis a 189 casos adversariais e normaliza
72 controles benignos únicos, correspondentes a oito serviços, três perfis e
três runs. Esses controles fornecem 189 artefatos de atributos específicos por
extrator.

Dos 189 vínculos adversariais ataque--extrator--run, 183 estão prontos. As seis
lacunas restantes são exatamente os subconjuntos TCP parciais de
`recon_port_scanner_os` e `recon_smb_enum` no NTLFlowLyzer. O inventário não
executou nem simulou essas reextrações; apenas registrou seus destinos e a
interpretação obrigatória `tcp_subset_only`.

O auditor independente
`auditar_inventario_fontes_regras_parametros_catalogo_v2.py` confrontou os
vínculos adversariais com o inventário de evidências congelado e recalculou os
hashes, esquemas e cardinalidades dos controles benignos. A auditoria foi
aprovada em 555/555 verificações, sem caminhos observacionais para
`run04`/`run05`.

O próximo passo é produzir o mecanismo retomável para as seis reextrações NTL
parciais. Essa execução pode ser mais demorada e deverá usar checkpoints por
caso antes da caracterização dos 45 pares agregados novos.

## Reextração parcial e caracterização concluídas

As seis reextrações TCP parciais de `recon_port_scanner_os` e `recon_smb_enum`
foram concluídas e auditadas. A caracterização subsequente congelou os 63 pares:
nove importados do piloto, nove regras diretas novas e 45 regras agregadas
novas. O resultado normativo é
`regras_parametros_restritivos_catalogo_v2.json`; a auditoria independente foi
aprovada em 131/131 verificações. O relatório metodológico e as limitações de
cobertura estão em `RESULTADO_REGRAS_PARAMETROS_RESTRITIVOS_CATALOGO_V2.md`.

## Próxima materialização restritiva

O plano `plano_materializacao_restritiva_catalogo_v2.json` congela a aplicação
das regras somente a `L1/run01`--`run03`. Seu denominador contém 378 Parquets:
189 casos adversariais e 189 controles benignos deduplicados. Os 117 pares
estruturalmente indisponíveis continuam excluídos e a cobertura NTL parcial
permanece `tcp_subset_only`.

O mecanismo retomável é
`materializar_rotulagem_restritiva_catalogo_v2.py`; o lançador persistente e os
comandos de operação estão em
`README_MATERIALIZACAO_RESTRITIVA_CATALOGO_V2.md`. O dry-run integral foi
aprovado antes da execução longa. Depois da conclusão, o lote deve ser validado
por `auditar_materializacao_restritiva_catalogo_v2.py`.

A execução foi concluída e a auditoria aprovou 378/378 Parquets, conforme
`RESULTADO_MATERIALIZACAO_RESTRITIVA_CATALOGO_V2.md`. Como a estabilidade da
QP6 exige ao menos dois níveis, o passo seguinte foi congelado em
`plano_extensao_niveis_desenvolvimento_catalogo_v2.json`. O procedimento de
inventário retomável de `L2/L3` está documentado em
`README_EXTENSAO_NIVEIS_DESENVOLVIMENTO_CATALOGO_V2.md`.
