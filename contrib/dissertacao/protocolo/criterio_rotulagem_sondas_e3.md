# Rotulagem das sondas nos pipelines da frente C (E3) — pré-registro

Fixado em 2026-12-10, antes de qualquer reajuste deste teste. O hash SHA-256 deste arquivo é gravado pelo
script no início da execução e em cada resultado; uma alteração posterior ao início fica visível.

Origem: item TF-C1 do plano de ação de 09/12/2026 (`PLANO_DE_TRABALHO.md`, Seção 1b). A E2
(`protocolo/criterio_teste_cenario_l0_e2.md`) constatou que 14 dos 59 pares congelados codificam o cenário em L0.
A etapa a do TF-C1, somente leitura (`analises/preparacao_qp4/RESULTADO_DIAGNOSTICO_SONDAS_C1.md`), encontrou dois
mecanismos:

- **mecanismo 1, contaminação do rótulo:** a regra de rotulagem congelada marca como ataque as conexões das sondas
  do experimento. Nos 8 pares `bf_ssh` (3 trilhas), `bf_telnet`/fluxo, `dos_http_simple`/fluxo e `recon_smb_enum`
  (3 trilhas), as sondas são de 30% a 70% das linhas de ataque do treino;
- **mecanismo 2, linhas fora da distribuição de treino com controle benigno pouco diverso:** nos 5 pares
  `recon_port_scanner_os`/fluxo, `recon_port_scanner_tcp`/fluxo, `dos_psh_flood`/fluxo e `iot_coap_get_flood`
  (Scapy e TShark), as sondas são menos de 1% do treino.

## Pergunta

Se as linhas de sonda deixarem de contar como ataque no ajuste, os modelos deixam de marcar como ataque o
tráfego de L0 nos pares do mecanismo 1, sem mudar nos do mecanismo 2? O ataque continua separável depois disso?

## O que não muda

- Os 59 pares congelados: mesmos atributos (`feature_order`), mesma transformação, com as estatísticas congeladas
  de cada par, mesma floresta (hiperparâmetros e semente de `ablacao_visoes_preditores_e1.fit_forest`), mesmos
  pesos por linha (`case_weighting`), mesmo limiar de 0,5 e mesma amostra de ajuste (run01–run03, L1–L3).
- Não há reseleção de atributos nem recálculo de estatísticas. O único elemento alterado é o rótulo, ou a
  presença, das linhas de sonda.
- Os resultados são descritivos e não alteram os números publicados nem os modelos congelados. As saídas vão para
  `analises/preparacao_qp4/execucoes/rotulagem_sondas_e3/`.

## Identificação das linhas de sonda

É a mesma regra da etapa a (`diagnostico_sondas_c1.identify_probes`). Para cada sonda registrada em
`probe_<serviço>.csv`, conta a conexão mais cedo com ao menos 3 pacotes, cuja porta de cliente não apareceu nos
250 ms anteriores, e que começa entre 1 ms antes e 60 ms depois do instante da sonda. Nas sondas por URL, a cadeia
segue com a conexão nova que começa até 5 ms depois do fim da anterior (redirecionamento). Valem as pernas
loopback (porta da sonda) e proxy do Docker (origem 172.17.0.1). A identificação é a mesma no treino (run01–run03)
e no teste (run05).

## Braços

Para cada par com ao menos uma linha de sonda entre as linhas de ataque do treino:

| Braço | Linhas de sonda rotuladas como ataque no treino |
|---|---|
| R | mantidas (reajuste de conferência; deve reproduzir o modelo congelado, como na E1) |
| X (exclusão) | removidas da amostra de ajuste |
| B (benigno) | mantidas, com rótulo benigno |

Pares sem linha de sonda no treino (`dos_icmp_flood`, `iot_coap_get_flood`, `recon_ping_sweep` e
`recon_snmp_scanner`, nas trilhas de pacote) não são reajustados: os três braços seriam idênticos ao modelo
congelado.

Se o reajuste R não reproduzir o hash semântico do modelo congelado, as comparações do par usam R reajustado,
como na E1, e o par é sinalizado.

## Medidas

Para cada braço:

1. **r0:** fração da população A de L0 (`run05`) classificada como ataque. É a mesma medida e o mesmo leitor da
   E2 (`teste_cenario_l0_e2.l0_case`). Também se calcula r0 nas cinco repetições de L0.
2. **Teste run05 com os rótulos originais:** acurácia balanceada (motor de métricas congelado), ta e fb, como na
   E2.
3. **ta′:** fração das linhas de ataque de run05 que não são de sonda e foram classificadas como ataque, média de
   L1–L3. É a sensibilidade ao ataque propriamente dito.
4. **pa:** fração das linhas de sonda rotuladas como ataque em run05 que o modelo classifica como ataque.
5. **Categoria:** a regra da E2 (`categorize`) com r0 e fb do próprio braço.

## Previsões

- **P1 — braço B, mecanismo 1 (8 pares):** em pelo menos 6 dos 8 pares, r0 ≤ 0,25 e r0 ≤ r0(E2) − 0,25, e o par
  sai da categoria "codifica o cenário".
- **P2 — braço B, custo:** nos mesmos 8 pares, ta′ ≥ 0,90 em pelo menos 6, ou seja, o ataque continua separável das
  sondas. Um par com ta′ < 0,90 indica que parte do sinal do ataque se confunde com o tráfego das sondas.
- **P3 — mecanismo 2 (pares reajustados: `recon_port_scanner_os`/fluxo, `recon_port_scanner_tcp`/fluxo e
  `dos_psh_flood`/fluxo):** |r0(braço) − r0(E2)| < 0,10 nos braços X e B.
- **P4 — falso positivo benigno:** em todos os pares reajustados, fb(braço) ≤ fb(E2) + 0,05.
- **Braço X (descritivo, sem previsão direcional):** nos 8 pares do mecanismo 1, r0(X) < 0,25 indica que só a
  contaminação explica o efeito. r0(X) ≥ 0,50 indica que, mesmo sem as sondas no treino, elas caem na região de
  ataque, ou seja, o mecanismo 2 também atua no par.

`dos_http_slowloris`/fluxo (indeterminado na etapa a) é relatado sem previsão.

## Leitura

- P1 confirmada: a contaminação do rótulo pelas sondas basta para produzir o efeito da E2 nesses pares.
- P1 refutada no braço B: a contaminação não é o mecanismo suficiente, e o efeito persiste mesmo com as sondas
  rotuladas como benignas.
- P2 decide se a separação alta da trilha sobrevive à correção do rótulo.
- As faixas não são ajustadas depois de ver os dados. Desvios de execução são registrados no resultado.

## Conferências

- Reprodução: o reajuste R reproduz o hash semântico do modelo congelado (contagem por par), e o braço R avaliado
  em run05 reproduz as métricas publicadas.
- L0 nunca entra no ajuste (asserção sobre as identidades, como na E2).
- Contagens de linhas de sonda por artefato iguais às da etapa a.
