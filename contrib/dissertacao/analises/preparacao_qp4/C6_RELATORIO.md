# C6 — Interpretação SHAP dos pipelines finais e comparação das três trilhas de extração

Fecha a Frente C (QP6). Interpreta, por atributo, os **59 modelos finalistas congelados**
(RandomForest, teste final run05) via SHAP e compara as três trilhas de extração —
**NTLFlowLyzer** (fluxo), **TShark** e **Scapy** (pacote) — conforme solicitado pela banca
na qualificação (Prof. Silvio Quincozes).
_Escrito para: autor + banca._

## 1. Procedimento (reuso do pipeline congelado, sem reajuste)
- Reaproveita a infraestrutura auditada do teste final (`aplicar_pipelines_teste_final_a2_run05`
  + motor compartilhado): `validate_normative()` **re-verifica os 10 hashes normativos**
  (reconfirmando a integridade dos artefatos), `expected_contexts()` resolve os 59 pares × 6
  casos run05 (L1/L2/L3 de ataque + perfis baixo/médio/alto benignos), e `transform_block()`
  monta a **matriz exata que o modelo vê** (imputação por mediana congelada, missing-indicators).
- SHAP: `TreeExplainer` (`tree_path_dependent`, sem background), classe positiva = ataque.
  Importância = `mean|SHAP|` por atributo; amostragem de reservatório determinística
  (seed `20260901`, ≤2000 linhas/caso) para tratabilidade.
- **Não há reajuste, reseleção nem recalibração de limiar** — apenas interpretação dos modelos
  já congelados. Script: `c6_shap_interpretacao_catalogo_v2.py`; saídas em
  `execucoes/c6_shap_catalogo_v2/` (consolidação + 1 JSON por par). 59 pares em 123 s.

### Verificação (revisão de fechamento da Frente C)
- **Integridade C1–C5:** `consolidacao_resultados_finais_a2_catalogo_v2.json` = `completed`;
  auditorias da consolidação e do plano = `approved`, **0 erros**; 59 pares; `feature_count`
  coerente com `features` em 0/59 casos; os 23 atributos usados rastreiam ao catálogo de atributos.
  `validate_normative()` re-verificou os **10 hashes normativos** (artefatos íntegros após a
  movimentação de diretório).
- **Corretude do SHAP:** cross-check independente contra `feature_importances_` (Gini) do próprio
  RandomForest — **ordem de ranking idêntica** nos pares de fluxo testados (ex.: `bf_ssh`,
  `recon_smb_enum`).
- **Robustez à amostragem:** 3 pares de fluxo (DoS `fin/psh/rst flood`) têm casos com até ~2,45 M
  de fluxos e foram subamostrados (cap 2000/caso ≈ 0,08%). Recomputados com amostra **30× maior**
  (60 000/caso): ranking SHAP **idêntico em ordem completa** nos três — nenhuma conclusão depende
  do tamanho da amostra. Os floods são dominados por atributos de **IAT** (temporização), distintos
  das razões de flags ACK que dominam brute-force/varredura/recon.

## 2. Resultado estrutural: a seleção separou as trilhas por complexidade
| Trilha | Pares | k (nº atributos) | bal_acc teste (mediana / mín) | Macro-F1 med | MCC med |
|---|---|---|---|---|---|
| NTLFlowLyzer (fluxo) | 15 | **5** (fixo) | **1.000 / 0.984** | 1.000 | 1.000 |
| TShark (pacote) | 22 | **1** (fixo) | 0.940 / **0.560** | 0.958 | 0.919 |
| Scapy (pacote) | 22 | **1** (fixo) | 0.940 / **0.560** | 0.958 | 0.919 |

A seleção congelada (MI + mRMR + permutação RF) convergiu, **sem intervenção**, para dois
regimes nítidos: a trilha de **fluxo** reteve conjuntos de 5 atributos; as trilhas de **pacote**
colapsaram para **um único atributo — o tamanho do quadro** (`frame.len`/`frame_len`) em
**todos os 44 pares**. O SHAP, por construção, atribui 100% da importância a esse único
atributo nos modelos de pacote; o achado interpretável está em *quais* atributos a seleção
preservou e no *contraste de desempenho* que isso acarreta.

## 3. Interpretação por trilha (SHAP)
**NTLFlowLyzer (fluxo) — rico e estável.** Dominam as **estatísticas de flags TCP ACK** e taxas:
`ack_flag_counts` e `ack_flag_percentage_in_total` (share médio ~19% e ~14%; presentes em 11/15
pares), seguidas das contrapartes *backward* (`bwd_ack_flag_*`, 8/15) e de `bwd_bytes_rate` (6/15);
na cauda, tempos entre pacotes (`fwd_packets_IAT_mean/max`) e taxas de *bulk*. A semântica é
coerente: brute-force, varreduras e DoS perturbam a **razão de ACKs e as taxas do handshake**,
mensuráveis em nível de fluxo. Desempenho quase perfeito e homogêneo (bal_acc mín 0.984).

**TShark e Scapy (pacote) — um só sinal, o tamanho do pacote.** O decisor é inteiramente o
**comprimento do quadro**. Funciona bem quando o ataque tem assinatura de tamanho distinta
(16/44 pares com bal_acc = 1.000: floods, heartbleed, DoS com payload característico), mas
**degrada** quando o tamanho não separa ataque de tráfego legítimo:

| Par (ambas trilhas de pacote) | Família | bal_acc |
|---|---|---|
| iot_mqtt_publisher / iot_mqtt_bruteforce | iot_protocol_attacks | 0.560 |
| dos_http_simple | denial_of_service_impact | 0.600 |
| dos_http_slowloris | denial_of_service_impact | 0.687 |
| recon_port_scanner_udp | reconnaissance_discovery | 0.691 |
| bf_telnet / bf_ssh | remote_access_brute_force | 0.713 / 0.724 |

14/44 pares de pacote ficam abaixo de 0.75 — justamente MQTT, brute-force e DoS aplicacional,
cujos pacotes têm **tamanho indistinguível** do tráfego benigno; o sinal discriminante desses
ataques é **temporal/relacional** (razão de flags, IAT), que só a trilha de fluxo captura.

## 4. Comparação das três trilhas
- **Fluxo ≫ pacote** em desempenho e, sobretudo, em **robustez**: a pior métrica de fluxo (0.984)
  supera a mediana de pacote (0.940), e as trilhas de pacote têm casos quase aleatórios (0.56).
- **Scapy ≡ TShark**: resultados **idênticos** (mesmo k=1, mesmo atributo, mesmas métricas). As duas
  trilhas de pacote são **redundantes** — medem a mesma grandeza física (comprimento do pacote)
  sob nomes diferentes: o próprio catálogo congelado as unifica em
  `cross_extractor_equivalence_key = frame_length` (`frame_len` em Scapy, `frame.len` em TShark). O
  Jaccard de *nomes* entre trilhas = 0 é, portanto, artefato de nomenclatura — por equivalência
  semântica (chave do catálogo), pacote-Scapy e pacote-TShark são a mesma trilha. A escolha entre
  Scapy e TShark é indiferente ao resultado.
- **Sem sobreposição de atributos entre pacote e fluxo** (Jaccard = 0): são espaços de atributos
  disjuntos. A informação de fluxo não é derivável de um único atributo de pacote.

## 5. Controle de trivialidade / vazamento
O domínio de um único atributo (tamanho do pacote) atingindo alta acurácia **poderia** sinalizar
um identificador trivial de cenário. Três evidências afastam o vazamento como explicação:
(i) o desempenho é **variável** (0.56–1.000) — um identificador de cenário produziria ~1.0 em todos;
(ii) a seleção operou sob controle de vazamento `permissiva − restritiva` e controle de trivialidade
já auditados (consolidação `approved`); (iii) os pares que falham são semanticamente os esperados
(ataques sem assinatura de tamanho). O tamanho do pacote é, portanto, um sinal **genuíno porém
limitado**, não um rótulo disfarçado.

## 6. Implicações para a QP6 e para o GT-IoTEdu
1. **Para caracterização de ataques IoT, atributos de fluxo (flags TCP + IAT/taxas) são mais
   informativos e muito mais robustos que atributos de pacote.** A economia extrema da trilha de
   pacote (1 atributo) tem custo de robustez inaceitável em MQTT, brute-force e DoS aplicacional.
2. **Scapy e TShark são intercambiáveis** neste conjunto; não compensa manter as duas trilhas de
   pacote — recomenda-se consolidar em uma só e investir na trilha de fluxo.
3. **Atributos recomendados (fluxo), por evidência SHAP:** `ack_flag_counts`,
   `ack_flag_percentage_in_total` e as contrapartes *backward*; complementados por `*_bytes_rate`
   e `*_packets_IAT_*`. Devolver ao GT como conjunto-semente para caracterização.

## 7. Artefatos
- `c6_shap_interpretacao_catalogo_v2.py` — script (reusa o motor congelado; determinístico).
- `execucoes/c6_shap_catalogo_v2/consolidacao_c6_shap.json` — ranking por par + agregação por trilha.
- `execucoes/c6_shap_catalogo_v2/por_par/<par>.json` — SHAP por atributo, por par (59).
- Insumos congelados (inalterados): `resultados_finais_a2_por_par_catalogo_v2.csv`,
  `consolidacao_resultados_finais_a2_catalogo_v2.json` (status `completed`, auditoria `approved`).
