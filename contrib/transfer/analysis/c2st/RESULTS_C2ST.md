# Item 3: um classificador consegue dizer de que ambiente veio o fluxo? Resultado

_Escrito para: o autor e os orientadores._ Avaliação de 21/12/2026.

- **Pré-registro:** `PREREG_C2ST.md`, aprovado em 20/12 às 21:58. O SHA-256 foi conferido antes da execução e de
  novo depois dela.
- **Execução:** de 20/12, 22:07, a 21/12, 01:02, pelo `run_c2st.sh`, sem erros: 58 decisões e 406 linhas.
- **Tabelas completas:** `SUMMARY_C2ST.md`, gerado por `summarize_c2st.py`. Dados brutos em `results_c2st.csv`,
  `group_importance.csv` e `ttl_per_arm.csv`.
- **Correção em 22/12:** as linhas agregadas foram recalculadas depois de corrigida a ordem de treino em
  `c2st_analysis.cv` (detalhes em `AGGREGATE_FIX.md`). As AUCs mudaram em até 0,011, e nenhuma decisão mudou.
  Os números deste documento continuam valendo.

## 1. A condição de validade falhou

A previsão 1 exigia que os controles negativos dessem "indistinguível" em ≥ 80% dos ataques com todos os
atributos. **Não deram.** Os dois controles são:

- **C1:** *cluster* local, mesmo nó, sessões F3 × F1;
- **C2:** Docker, rodadas r1–r2 × r4–r5.

| Controle | Todos os atributos | Sem os temporais | Só os temporais |
|---|---|---|---|
| C1, varredura de portas | 0,299 (dobras: 0,50; 0,50; **0,00; 0,00**; 0,50) | 0,500 | 0,299 |
| C1, varredura web | 0,409 | 0,500 | 0,414 |
| C2, oito ataques | 0,000 a 0,752 | **0,456 a 0,536** | 0,000 a 0,752 |

**Consequência pela regra aprovada:** nenhuma decisão "distinguível" de P1–P4 com todos os atributos pode ser
atribuída ao ambiente. Os atributos temporais separam também rodadas do **mesmo** ambiente. No C2, metades do
mesmo Docker são separadas com AUC de 0,64 a 0,75; no C1, a separação se inverte em duas dobras.

**Defeitos do próprio pré-registro**, revelados pela execução, que precisam ser declarados:

1. **O C2 tinha só 2 dobras** (2 rodadas de cada lado). O intervalo *t* com 1 grau de liberdade dá ICs sem
   sentido, como [−2,4; 3,9]. O desenho do C2 não permitia que ele passasse.
2. **A regra de decisão é unilateral.** Uma AUC muito abaixo de 0,5 é separação perfeita com o sentido invertido
   entre dobras, e não indistinguibilidade. A regra classificou como "indistinguível" o Slowloris no C2, com AUC
   0,000 e IC [0; 0]. Essa decisão é um artefato e não deve ser usada.

## 2. Resultados, por grupo de atributos

### 2.1 Atributos temporais: separam tudo, inclusive rodadas do mesmo ambiente

Com todos os atributos, P1–P4 dão AUC de 0,90 a 1,00 em todos os ataques. O grupo temporal está sempre na frente
da importância, com quedas de AUC de +0,16 a +0,45. Como o C2 mostra o mesmo grupo separando rodadas do mesmo
Docker, esse sinal **não é específico do ambiente**. O tempo dos fluxos varia entre execuções, e isso é em si um
achado: atributos temporais não são estáveis entre rodadas de um mesmo *testbed*.

### 2.2 Sem os temporais, onde os controles passam (todos ≤ 0,54), três mecanismos aparecem

| Par | Ataques | AUC sem os temporais | Grupo que separa sozinho | Mecanismo |
|---|---|---|---|---|
| Docker × Kubernetes (P1, P2a, P2b, P4a, P4c) | varreduras de portas, MQTT, Slowloris, web, diretórios | 0,94 a 1,00 | **pilha (`init_win_bytes`) = 1,00** | **MTU do plugue de rede.** A janela inicial do SYN é 64.240 (44 × MSS 1.460, MTU 1.500) no Docker e 64.860 (46 × MSS 1.410, MTU 1.450 do VXLAN do Calico) nos dois Kubernetes, com e sem `netem`. |
| idem | varredura de SO | 0,59 | — | As sondas do `nmap -O` usam janela 1.024 em todos os ambientes. O controle interno confirma o mecanismo. |
| MENTORED × *cluster* local (P3a, P3b) | varredura web; enumeração de diretórios | 0,995; 0,88–0,89 | *flags* 0,72–0,89; tamanho 0,87–0,89 | Excesso de ACKs do *kernel* 5.4 dos nós da UFRGS (item 6, Passo 1). |
| idem | varreduras de portas, força bruta MQTT | **0,50** | — | **Indistinguíveis**: o mesmo MTU e a mesma janela, sem requisição-resposta. |
| Emulado × real (P4b: *cluster* + `netem` 30 ms × MENTORED RS→GO) | varredura de portas; agregado | **0,50; 0,58** | — | A latência emulada e a WAN real não se distinguem sem os temporais. |

**Casos sem mecanismo identificado:**

- **Publicação MQTT:** 0,78 a 0,84 nos grupos de contagem, *flags* e tamanho, em P1 e P3.
- **Slowloris:** 1,00 em P2 e P3. As contagens dele dependem de por quanto tempo cada conexão fica aberta dentro da
  janela, o que é tempo disfarçado de contagem.

### 2.3 TTL, fora do classificador (previsão 6)

| Braço | TTL do atacante visto no alvo |
|---|---|
| Docker | 64 |
| MENTORED (mesmo sítio) | 63 |
| *Cluster* local, mesmo nó | 63 |
| *Cluster* local, nós distintos | 62 |

O NTLFlowLyzer não usa o TTL, mas extratores que o usam herdariam esse atalho, o mesmo de Jacobs et al. e do
netUnicorn.

## 3. Previsões contra os resultados

| # | Previsão | Resultado |
|---|---|---|
| 1 | Controles "indistinguível" em ≥ 80%, todos os atributos | **Falhou** (Seção 1). Sem os temporais, os controles ficam em 0,46–0,54. Essa leitura é *post hoc*. |
| 2 | P1–P3 "distinguível" na maioria, temporal na frente | Confirmada **descritivamente**: AUC 0,90–1,00, temporal no topo. **Não é atribuível ao ambiente**, pela falha da 1. |
| 3 | P1 sem temporais "indistinguível" em portas, MQTT e Slowloris | **Refutada.** AUC 1,00 nos quatro, por um mecanismo não previsto: a janela inicial do TCP, que segue o MTU do plugue de rede. |
| 4 | P2/P3 sem temporais "distinguível" na varredura web e em diretórios, com *flags* e contagem na frente | **Confirmada em parte.** Separa em P2 (0,94–1,00) e P3 (0,88–0,995). Em P2, porém, o sinal se confunde com a janela inicial. Em P3, *flags* (0,72–0,89) e tamanho (0,87–0,89) separam por si, sem que as *flags* fiquem claramente na frente. |
| 5 | P4: AUC entre 0,5 e 0,7 com todos os atributos | **Refutada:** 1,00, pelos temporais e, em P4a/P4c, pela janela inicial. Sem os temporais, o P4b dá 0,50. A varredura web não foi elegível a 30 ms (< 100 fluxos por rodada). |
| 6 | TTL: 64 no Docker, menor nos Kubernetes | **Confirmada:** 64 × 63 × 62 (Seção 2.3). |

## 4. Leitura para o artigo

A resposta à pergunta é **"sim, trivialmente"** (AUC ≈ 1). O que o teste acrescenta é o **porquê**, que se decompõe
nas camadas da taxonomia do artigo:

1. **Tempo.** Os atributos temporais separam até rodadas do mesmo ambiente. Não servem como evidência de diferença
   de ambiente, e conjuntos de dados que dependem deles herdam variabilidade entre execuções.
2. **Plugue de rede (MTU do *overlay*).** Muda a janela inicial do TCP e basta para separar Docker de Kubernetes. É
   mitigável localmente com uma rede Docker de MTU 1.450.
3. **Topologia roteada.** O TTL cai a cada salto do Calico.
4. **Pilha do nó (*kernel* 5.4).** Excesso de ACKs nos ataques de requisição-resposta.

**Sem o tempo e com o mesmo MTU, os dois Kubernetes e a emulação contra a WAN real ficam indistinguíveis** nos
ataques sem requisição-resposta.

## 5. Próximos passos propostos (nada executado)

- **Confirmação pré-registrada**, como revisão declarada do protocolo:
  - tomar o conjunto "sem temporais" como principal;
  - usar regra de decisão simétrica (|AUC − 0,5|);
  - refazer o C2 com 5 dobras, por exemplo com uma sessão Docker independente, porque metades alinhadas de
    rodadas determinísticas não servem (Seção 2a do pré-registro).
- **Teste de mitigação:** repetir localmente o braço Docker com rede de MTU 1.450. A previsão é que a janela
  inicial passe a 64.860 e que P1 sem os temporais caia a ~0,5 nas varreduras de portas e no MQTT. É coleta nova
  e curta.
