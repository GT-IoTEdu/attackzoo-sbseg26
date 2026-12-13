# C6 — Interpretação SHAP dos pipelines finais e comparação das 3 trilhas de extração

Fecha a Frente C (QP6). Interpreta, com SHAP, os **59 modelos finalistas congelados** do teste
final run05 (A2, `catalogo_v2`) e compara as três trilhas de extração de atributos —
**NTLFlowLyzer** (fluxo), **TShark** e **Scapy** (pacote). Atende ao pedido explícito da banca
(Prof. Silvio Quincozes) por interpretação dos atributos via SHAP.
_Escrito para: autor + banca (QP6)._

## 1. Método (sem reajuste, sem reseleção, sem retoque de limiar)
A interpretação **reusa a infraestrutura congelada** do teste final run05, sem reimplementar nada:
- `validate_normative()` — re-verifica os **hashes normativos** de plano, ajuste, confirmação run04
  e materialização run05 (reconfirma a integridade dos artefatos) antes de qualquer leitura.
- `expected_contexts()` — resolve os **59 pares** e seus **6 casos run05** (3 níveis de ataque
  L1/L2/L3 + 3 perfis benignos baixo/médio/alto), sob o contrato `final_test` (sem reajuste).
- `load_selected_pipeline()` — carrega o **modelo finalista** (candidato congelado), o transformador
  e a `feature_order`, verificando hashes.
- `transform_block()` — monta a **matriz exata** que o modelo vê (imputação por mediana congelada,
  _missing-indicators_), idêntica à que gerou as métricas de teste.
- `prepare_model_for_inference()` — inferência serial (determinismo do RandomForest).

Sobre essa matriz roda-se **`shap.TreeExplainer`** (`feature_perturbation=tree_path_dependent`,
sem _background_; classe positiva = ataque). Amostra-se até **2000 linhas incluídas por caso**
(reservatório determinístico, _seed_ `20260901` derivada do par) e calcula-se **média de |SHAP|**
por atributo → _ranking_ de importância por par. Agregação por extrator pondera os pares igualmente.

- Script: [`c6_shap_interpretacao_catalogo_v2.py`](c6_shap_interpretacao_catalogo_v2.py)
- Saídas: `execucoes/c6_shap_catalogo_v2/consolidacao_c6_shap.json` (+ `por_par/*.json`).
- Execução: 59 pares, 122,8 s. SHAP **confirma** a seleção congelada (C3/C4) — não a redefine.

## 2. Resultado central — a representação define a semântica da decisão
A seleção congelada já havia fixado o **número de atributos por trilha**; o SHAP mostra **em quê**
a decisão se apoia dentro de cada representação:

| Trilha | Pares | `feature_count` | Atributos distintos no SHAP | Atributo dominante | test bal-acc (mín/mediana/máx) | Perfeitos em todas as métricas |
|---|---|---|---|---|---|---|
| **NTLFlowLyzer** (fluxo) | 15 | 5 | 21 | `ack_flag_percentage_in_total` (19,1%) | 0,984 / 1,000 / 1,000 | 13/15 |
| **Scapy** (pacote) | 22 | 1 | **1** — `frame_len` | `frame_len` (100%) | 0,560 / 0,960 / 1,000 | 8/22 |
| **TShark** (pacote) | 22 | 1 | **1** — `frame.len` | `frame.len` (100%) | 0,560 / 0,960 / 1,000 | 8/22 |

**Leitura:** as trilhas de **pacote colapsam numa única variável de tamanho** (`frame_len`≡`frame.len`),
que então responde por **100%** da decisão (resultado trivial do _k_=1 da seleção — o SHAP o
confirma). A trilha de **fluxo distribui** a importância por **semântica de flags TCP e temporização**.

## 3. Comparação das 3 trilhas
### 3.1 Sobreposição de atributos (Jaccard sobre nomes)
`NTLFlowLyzer∩Scapy = NTLFlowLyzer∩TShark = Scapy∩TShark = 0,00`.
Para fluxo×pacote a disjunção é **real** (famílias de atributos distintas). Para **Scapy×TShark** é
**artefato de nomenclatura**: `frame_len` (Scapy) e `frame.len` (TShark) são **a mesma grandeza
física** (comprimento do quadro). Conceitualmente as duas trilhas de pacote **convergem para o
mesmo discriminador**; o Jaccard sobre _strings_ subestima essa convergência.

### 3.2 NTLFlowLyzer — ranking global (média de participação por par)
| # | Atributo | Participação média/par | Presente em |
|---|---|---|---|
| 1 | `ack_flag_percentage_in_total` | 19,1% | 11/15 |
| 2 | `bwd_ack_flag_percentage_in_total` | 13,9% | 8/15 |
| 3 | `ack_flag_counts` | 13,8% | 11/15 |
| 4 | `bwd_ack_flag_counts` | 9,5% | 8/15 |
| 5 | `bwd_fin_flag_counts` | 5,6% | 3/15 |
| 6 | `cov_packets_delta_time` | 5,4% | 2/15 |
| 7 | `fwd_packets_IAT_max` | 5,0% | 3/15 |
| 8 | `fwd_packets_IAT_mean` | 4,5% | 3/15 |

Dominam **estatísticas de flag ACK** (contagem e proporção, nos dois sentidos) e **inter-arrival
time** — atributos de **comportamento** de fluxo (padrões de _handshake_/ACK em floods e
_bruteforce_; cadência de varredura), com clara semântica de ataque.

### 3.3 Scapy/TShark — o que o tamanho do pacote separa (e o que não separa)
Com `frame_len` como único atributo, o desempenho (Scapy; TShark idêntico) **ordena os ataques por
quão característico é o tamanho do seu pacote**:

- **Separa perfeitamente (bal-acc = 1,000):** `dos_fin_flood`, `dos_icmp_flood`, `dos_psh_flood`,
  `dos_rst_flood`, `dos_udp_flood`, `iot_coap_get_flood`, `recon_ping_sweep`, `recon_snmp_scanner`,
  `iot_xrce_dds_udp_dos` — floods volumétricos e sondas de varredura com **pacote de tamanho
  uniforme e distintivo**.
- **Separa bem (0,89–0,97):** scanners de porta (`aggressive`/`tcp`/`os`/`vuln`), `dos_syn_flood`.
- **≈ acaso (0,56–0,76):** `iot_mqtt_publisher` (0,560), `iot_mqtt_bruteforce` (0,560),
  `dos_http_simple` (0,600), `dos_http_slowloris` (0,687), `recon_port_scanner_udp` (0,691),
  `bf_telnet` (0,713), `bf_ssh` (0,724), `recon_smb_enum` (0,759) — ataques de **camada de
  aplicação/sessão autenticada**, cujos pacotes têm **tamanho indistinguível do tráfego benigno**.

A trilha de **fluxo cobre justamente a lacuna da de pacote**: os mesmos ataques de
aplicação/sessão que o tamanho não separa (MQTT, HTTP, SSH, Telnet, SMB) têm bal-acc ≥ 0,984 no
NTLFlowLyzer, porque as flags/temporização capturam o **comportamento**, não o tamanho.

## 4. Implicações e limitação (controle de trivialidade)
1. **A escolha da representação é determinante.** Extração de **fluxo** produz detectores
   semanticamente ricos e robustos (piso 0,984); extração de **pacote** reduz-se, nesta avaliação,
   a um **discriminador de tamanho**, excelente para ataques volumétricos/uniformes e **frágil**
   para ataques de aplicação.
2. **Scapy e TShark são, em efeito, a mesma trilha** para esta tarefa — ambos decidem por
   comprimento de quadro. A redundância entre as duas ferramentas de pacote é um achado em si.
3. **Trivialidade/vazamento (limitação honesta):** os 8 pares de pacote **perfeitos em todas as
   métricas** com um só atributo de tamanho são exatamente a classe que o controle de trivialidade
   do C5 sinaliza. Para ataques de carga uniforme, o detector pode estar **impressão-digitando o
   tamanho de pacote do _testbed_** (assinatura do cenário) em vez de comportamento generalizável.
   O resultado é **válido para o cenário avaliado**, mas sua **transferência** a outros ambientes
   não está garantida e deve ser lida com reserva.

## 5. Reprodutibilidade
- Determinístico: _seed_ `20260901`, reservatório por par, inferência serial.
- Reusa exclusivamente artefatos **congelados e auditados** (run04 confirmado + run05 materializado),
  validados por hash a cada execução; **não** reajusta modelo, **não** reseleciona atributo, **não**
  recalibra limiar.
- Reexecução: `.venv/bin/python c6_shap_interpretacao_catalogo_v2.py` (ou `--only <ataque>/<extrator>`).
