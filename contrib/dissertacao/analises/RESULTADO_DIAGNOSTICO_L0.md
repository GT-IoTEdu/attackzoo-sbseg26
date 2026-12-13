# Diagnóstico do L0 — vazamento de contexto (FRENTE C / QP6)

Resultado **preliminar** dos três testes baratos pedidos pela banca:
(1) diagnóstico do L0 (João), (2) comparação permissiva × restritiva e
(3) interpretação por importância de atributos (proxy de SHAP).

- Data: 2026-11-02
- Script: `diagnostico_l0_frente_c.py`
- Resultado bruto (JSON): `resultado_diagnostico_l0/diagnostico_l0_resultado.json`
- Interpretador: `/home/leonardo/Dissertacao/attackzoo-sbseg26/.venv/bin/python`
  (pandas 3.0.4, scikit-learn 1.9.1; **SHAP não está instalado** nessa venv).

## O que é este diagnóstico

Pergunta de João: treinar o classificador **ataque × benigno** nos moldes da
frente C e **aplicá-lo sobre o L0** (ataque *não acionado*). Se o L0 for
classificado como "ataque", o modelo aprende o **contexto/ambiente** do cenário
(porta/serviço/protocolo, temporização, tamanho de janela) e não a **ação** do
ataque. Métrica-chave: **fração de frames/capturas L0 classificados como ataque**.

## Natureza preliminar e simplificações (ler antes de citar)

Este script **não** reusa o pipeline congelado de `preparacao_qp4/` (travado em
`L1/run01`, dependente de `meta.json` de timing e dos JSONs de protocolo com
hash). Ele é **autocontido** e lê diretamente:

- atributos brutos por frame do pacote figshare
  `attackzoo-sbseg26/datasets/all_5runs_4levels/` (extrator **tshark**, filtrado
  por `source_tool == tshark_packets`);
- features benignas já extraídas em
  `benign_campaign_v1/features_v1/tshark/<serviço>/<perfil>/run*.csv`.

Replica as **duas visões** do pipeline:

- **permissiva** = `RAW_EXCLUDED` (mantém portas, protocolo/`ip.proto`;
  remove só identificadores absolutos — frame.number, timestamps, MAC/IP):
  features `frame.len, ip.proto, tcp_flags, tcp.srcport, tcp.dstport,
  udp.srcport, udp.dstport`;
- **restritiva** = `RESTRICTIVE_EXCLUDED` (remove também portas, protocolo, IPs,
  `flow_id`, `label`): features `frame.len, tcp_flags`.

Simplificação assumida: como o pacote figshare **não traz `meta.json`**, não há
janela de ataque por frame. Rotulamos a **captura inteira**: L1–L3 = "ataque"
(acionado), campanha benigna = "benigno", **L0 = conjunto de diagnóstico**
(mesmo ambiente de ataque, não acionado). Isso basta para o *rastreio* de
vazamento de contexto; a rotulagem por janela ativa (via `meta.json`) refina mas
não é necessária para o sinal. **Os números abaixo são de rastreio, não finais.**

### Subconjunto representativo (7 ataques, 6 famílias, 5 serviços benignos)

| attack_id | família | serviço (benigno pareado) |
|---|---|---|
| bf_ssh | remote_access_brute_force | ssh |
| bf_telnet | remote_access_brute_force | telnet |
| dos_http_slowloris | denial_of_service_impact | http |
| recon_port_scanner_tcp | reconnaissance_discovery | http |
| web_sql_injection | web_application_attacks | http |
| iot_mqtt_publisher | iot_protocol_attacks | mqtt |
| iot_coap_get_flood | iot_protocol_attacks | coap |

Treino: ataque L1–L3 runs 01–03 (572.309 frames) + benigno runs 01–03
(9.164). Teste honesto do classificador: runs 04–05 (381.071 ataque + 6.196
benigno). Diagnóstico: L0, todos os runs (64.881 frames). `class_weight=balanced`,
RandomForest 200 árvores, `n_jobs=4`. Guardrail de `load1 <= 16` respeitado
(load ~1,5–2,8 durante a execução; roda em segundos).

## Resultados

### Qualidade do classificador (teste runs 04–05)

| Visão | acurácia | acur. balanceada | recall ataque | especif. benigno | ROC-AUC |
|---|---|---|---|---|---|
| **permissiva** | 0,978 | 0,806 | 0,984 | 0,629 | 0,806 |
| **restritiva** | 0,502 | 0,700 | 0,496 | 0,905 | 0,805 |

> A acurácia "crua" é enganosa (teste muito desbalanceado, ataque >> benigno);
> usar **acurácia balanceada** e **ROC-AUC**. As duas visões têm AUC ~0,805 —
> capacidade de ordenação parecida —, mas a permissiva consegue isso **via
> identificadores de cenário**, como o diagnóstico abaixo revela.

### Diagnóstico do L0 (métrica-chave)

| Visão | frames L0 como ataque | capturas L0 como ataque |
|---|---|---|
| **permissiva** | **0,982** | **1,000** (7/7) |
| **restritiva** | **0,329** | **0,714** (5/7) |

Fração de frames L0 classificados como ataque, por ataque:

| attack_id | permissiva | restritiva |
|---|---|---|
| bf_ssh | 1,000 | 0,117 |
| bf_telnet | 1,000 | 0,121 |
| dos_http_slowloris | 1,000 | 0,300 |
| web_sql_injection | 1,000 | 0,300 |
| iot_mqtt_publisher | 0,990 | 0,298 |
| recon_port_scanner_tcp | 0,964 | 0,351 |
| iot_coap_get_flood | 1,000 | 1,000 |

### Importância de atributos (proxy de SHAP: Gini + permutação com AUC)

**Permissiva** — importância concentrada nas **portas**:

| atributo | Gini | permutação (AUC) |
|---|---|---|
| tcp.dstport | 0,413 | 0,130 |
| tcp.srcport | 0,380 | 0,105 |
| frame.len | 0,153 | 0,012 |
| ip.proto | 0,008 | 0,016 |
| demais | ~0 | ~0 |

**Restritiva** — resta tamanho de pacote + flags:

| atributo | Gini | permutação (AUC) |
|---|---|---|
| frame.len | 0,765 | 0,285 |
| tcp_flags | 0,235 | 0,208 |

## Interpretação

1. **Vazamento de contexto confirmado (permissiva).** Um classificador que
   parece ótimo (recall de ataque 0,984, AUC 0,806) classifica **98,2% dos
   frames L0 e 100% das capturas L0 como ataque**, mesmo sem o ataque ter sido
   acionado. Ou seja, o modelo **não aprende a ação** do ataque — ele aprende o
   **cenário**. A interpretação mostra a causa: ~79% da importância (Gini) está
   em `tcp.dstport` + `tcp.srcport`. O modelo identifica o ataque pela **porta
   do serviço-alvo**, que é idêntica no L0.

2. **A visão restritiva reduz muito o vazamento.** Removidos porta/protocolo, o
   L0-como-ataque cai de 0,982 → 0,329 (frames) e de 1,000 → 0,714 (capturas), e
   para a maioria dos ataques a fração de frames despenca (bf_ssh 1,00→0,12;
   bf_telnet 1,00→0,12). O preço é recall de ataque menor (0,98→0,50), mas a
   **especificidade benigna sobe** (0,63→0,91) e o AUC permanece ~0,805. Isto
   **quantifica o vazamento por identificadores de cenário**: a diferença entre
   as visões é quase inteiramente contexto.

3. **Exceção informativa — `iot_coap_get_flood`.** Permanece 1,000 no L0 mesmo
   na visão restritiva. Indício de que, para esse ataque, há vazamento também no
   **tamanho de pacote** (o ambiente/flood CoAP imprime um `frame.len`
   característico já no L0, não só na porta). Merece inspeção dedicada.

**Conclusão de rastreio:** o diagnóstico de João se confirma com força. O bom
desempenho da frente C na visão permissiva é, em larga medida, aprendizado de
ambiente; a visão restritiva é a defesa metodológica correta e deve ser a
reportada, acompanhada da interpretação de atributos.

## Limitações

- Rotulagem por captura inteira (sem janela ativa de `meta.json`); frames de
  warmup/cooldown entram como "ataque" em L1–L3.
- Só o extrator **tshark** (figshare mistura tshark+scapy por `source_tool`).
- Benigno vem de **campanha independente** — parte da separação ataque×benigno
  pode refletir diferença entre campanhas; é justamente o que o teste do L0
  isola, mas convém confirmar com a tabela rotulada oficial.
- **SHAP não rodou** (ausente na venv): usados Gini + permutação como proxy.

## Próximos passos (para resultado final, não só rastreio)

1. **Materializar as tabelas rotuladas oficiais** com o pipeline de
   `preparacao_qp4/` estendido a L0/L2/L3 e todos os runs (hoje travado em
   `L1/run01`). O pipeline exige diretórios de campanha com `meta.json` (timing
   warmup/attack por captura). Verificação feita:
   - As tabelas rotuladas **não estão materializadas** em lugar nenhum (nenhum
     `.parquet` de saída existe hoje).
   - O pacote figshare `all_5runs_4levels` **não traz `meta.json`**.
   - `meta.json` existe apenas em **subconjuntos pequenos**
     (`experiments/claim3_http`, `claim3_mini`, `_smoke_safe_local_attacks`); o
     `experiments/full_campaign_20260713_231602/_campaign` só tem
     `campaign_config.json` / `catalog_snapshot.json`, **sem** capturas por
     ataque com timing.
   - Portanto, materializar as tabelas oficiais para **todos** os ataques/níveis/
     runs exigiria recuperar as capturas originais com timing (PCAPs/metadados da
     campanha completa), que não estão disponíveis onde o pipeline espera. Até
     lá, a abordagem deste rastreio (figshare + rotulagem por captura) é o
     caminho pragmático.
2. Re-rodar este diagnóstico sobre as tabelas oficiais (rotulagem por janela
   ativa), permissiva × restritiva, nas duas trilhas (tshark e scapy).
3. **Instalar SHAP** na venv (ou em venv isolada) e gerar `summary_plot` do
   modelo finalista; comparar com o proxy Gini/permutação daqui.
4. Investigar `iot_coap_get_flood` (vazamento por `frame.len`).
5. Reportar como métrica de vazamento a **queda L0-como-ataque** entre
   permissiva e restritiva, por família.

## Como reproduzir

```bash
PY=/home/leonardo/Dissertacao/attackzoo-sbseg26/.venv/bin/python
$PY -I /home/leonardo/claude-projects/dissertacao/analises/diagnostico_l0_frente_c.py \
  --datasets /home/leonardo/claude-projects/attackzoo-sbseg26/datasets/all_5runs_4levels \
  --benign   /home/leonardo/Dissertacao/attackzoo-sbseg26/experiments/benign_campaign_v1/features_v1 \
  --saida    /home/leonardo/claude-projects/dissertacao/analises/resultado_diagnostico_l0 \
  --n-jobs 4
```
