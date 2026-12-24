# Item 3: um classificador consegue dizer de que ambiente veio o fluxo? Pré-registro

> **APROVADO pelo autor em 20/12/2026 21:58, para execução.** Este texto fica congelado a partir daqui; o
> SHA-256 está em `PREVISAO_C2ST.sha256`. Antes da aprovação, só foram vistas contagens de linhas por janela e o
> teste com dados nulos (Seção 2a). Nenhuma comparação entre ambientes tinha sido feita.

## 1. Dados

- **Fluxos:** saída do NTLFlowLyzer, com a configuração canônica da Frente C, sobre as 572 janelas de
  `manifesto_janelas.csv` (`extracao_status.csv`: 0 falhas; 30 janelas vazias registradas como 0 fluxos).
- **Só TCP:** o NTLFlowLyzer extrai apenas fluxos TCP. As inundações ICMP e UDP e o CoAP ficam fora.
- **Fluxos considerados:** os do par de IPs dominante na janela (atacante e alvo).
- **Atributos:** 338 colunas numéricas, mais `handshake_state` codificado como categoria.
  - **Excluídos:** os 8 identificadores (`flow_id`, `timestamp`, IPs, portas, `protocol`, `label`) e
    `delta_start`, que é a posição do fluxo na janela.
  - **Grupos:**

    | Grupo | Colunas | Conteúdo |
    |---|---|---|
    | temporal | 96 | IAT, `delta_time`, duração, taxas, *active/idle*, *bulk* |
    | tamanho | 170 | *payload*, cabeçalho, comprimentos, `delta_len` |
    | *flags* e estado | 65 | contagens e proporções de *flags*, `handshake_state` |
    | contagem | 5 | pacotes por sentido e subfluxos |
    | pilha | 2 | `fwd/bwd_init_win_bytes` |

## 2. Procedimento

- **Pares de ambientes:**
  - **P1:** `docker` × `k8s` (MENTORED, mesmo sítio).
  - **P2a/P2b:** `docker` × `ufrgs-nos-distintos` / `ufrgs-mesmo-no` (*cluster* local).
  - **P3a/P3b:** `k8s` × `ufrgs-nos-distintos` / `ufrgs-mesmo-no`.
  - **P4a:** Docker com `netem` a 30 ms (`docker-netem-30-a6`, r1–r2, mais `docker-netem-30-a6b`, r1–r3: 5
    rodadas) × `mentored-rs-go` (30,8 ms).
  - **P4b:** `ufrgs-netem-rtt30` × `mentored-rs-go`.
  - **P4c:** Docker com `netem` a 30 ms × `ufrgs-netem-rtt30`.
- **Controles negativos** (mesmo ambiente, sessões diferentes):
  - **C1:** `ufrgs-netem-rtt0` × `ufrgs-mesmo-no`. É o mesmo *cluster*, mesmo posicionamento e mesmo YAML; muda
    só a sessão (F3 × F1) e o nó.
  - **C2:** `docker` dividido ao meio (r1–r2 × r4–r5, 2 dobras).
- **Elegibilidade por ataque:** a mediana de fluxos por rodada é ≥ 100 nos dois braços do par.
  - Para P1–P3 isso dá, pela contagem prévia: varredura de portas, varredura de SO, varredura web, enumeração de
    diretórios, força bruta MQTT, publicação MQTT e Slowloris.
  - Os demais ataques TCP entram só na análise agregada.
  - FIN sem conexão e SYN forjado, com 0 fluxos em Kubernetes, ficam fora: a ausência já distingue os ambientes.
- **Análise agregada:** todos os ataques TCP com ≥ 5 fluxos por rodada nos dois braços, balanceados por ataque,
  com o ataque como atributo.
- **Classificador:**
  - Random Forest com 300 árvores, `max_features="sqrt"` e semente 2027, sem ajuste de hiperparâmetros.
  - No máximo 1.000 fluxos por braço × rodada × ataque, sorteados com a semente fixa.
  - Classes balanceadas no treino por subamostragem.
- **Validação:**
  - **Dobras:** 5, uma por rodada. A dobra *k* testa na rodada *k* de cada braço e treina nas demais, de modo que
    o teste é sempre em rodadas que o modelo não viu.
  - **Medida:** a média das AUCs das 5 dobras.
  - **IC 95%:** intervalo *t* sobre as AUCs das dobras, com 4 graus de liberdade.
  - ***p* por permutação:** os rótulos de braço são permutados por rodada inteira, 100 vezes. Usa um classificador
    mais leve (100 árvores, até 300 fluxos por célula). O menor *p* é cerca de 0,01.
  - **Por que não o *bootstrap* de rodadas, previsto no primeiro rascunho:** ele mistura escores de modelos de
    dobras diferentes e, no teste com dados nulos, deu IC de [0,18; 0,84] para uma AUC de 0,50. Com isso, o
    critério "indistinguível" ficaria inatingível.
- **Ablação por grupo** (só a AUC principal, sem permutação): todos os atributos; sem os temporais; e cada grupo
  isolado.
- **Atribuição:** importância por permutação **conjunta de cada grupo** no teste, medida como a queda da AUC.
- **Regra de decisão:**
  - **indistinguível:** limite superior do IC ≤ 0,60;
  - **distinguível:** *p* < 0,05 e AUC ≥ 0,70;
  - **inconclusivo:** os demais casos.
- **Fora do classificador:** a distribuição do TTL dos pacotes do atacante, medida no alvo por braço, com `tshark`.

## 2a. Validação do procedimento com dados nulos (20/12/2026)

`c2st_analise.py --smoke`: cada rodada do braço Docker é partida ao meio, com semente própria por rodada, e as duas
metades são tratadas como "ambientes". Os dados vêm da mesma distribuição por construção.

| Ataque | AUC média | IC 95% | Decisão |
|---|---|---|---|
| varredura de portas | 0,500 | [0,479; 0,521] | indistinguível |
| varredura web | 0,515 | [0,475; 0,554] | indistinguível |
| agregado | 0,509 | [0,487; 0,530] | indistinguível |

O mesmo teste expôs uma armadilha que precisa ficar no texto do artigo. Com a **mesma** semente em todas as
rodadas, as "metades" da varredura web ficaram separáveis (AUC 0,58–0,61). O *nikto* é determinístico: repete as
mesmas conexões na mesma ordem a cada execução, de modo que a mesma posição, isto é, o mesmo tipo de requisição,
caía sempre na mesma metade. Nas comparações entre ambientes isso não ocorre, porque os dois braços contêm o mesmo
conjunto de requisições. Mas qualquer divisão que alinhe execuções determinísticas cria sinal artificial.

## 3. Previsões

1. **Controles negativos (condição de validade).** C1 e C2 dão "indistinguível" em ≥ 80% dos ataques elegíveis,
   com todos os atributos. **Se falharem, o procedimento é sensível demais a idiossincrasias de rodada**, e
   nenhuma decisão "distinguível" de P1–P4 é atribuída ao ambiente sem revisão.
2. **P1–P3, todos os atributos:** "distinguível" na maioria dos ataques elegíveis, com o grupo temporal na frente
   da importância. O hardware muda os tempos em escala de microssegundos (o tempo de resposta do servidor é de
   0,11 ms no Docker e 0,22 ms no MENTORED).
3. **P1 sem os temporais:** "indistinguível" na varredura de portas, na força bruta MQTT, na publicação MQTT e no
   Slowloris, que não têm mecanismo de contagem conhecido entre Docker e MENTORED.
4. **P2 e P3 sem os temporais:** "distinguível" na varredura web e na enumeração de diretórios, com *flags* (ACK)
   e contagem na frente da importância. É o excesso de ACKs da pilha dos nós do *cluster* local.
5. **P4:** sem previsão direcional. A expectativa é uma AUC entre 0,5 e 0,7 na varredura web e na de portas, com
   todos os atributos. Na referência mais próxima (Clausen et al., 2019, com `netem`), o classificador ficou em
   55%.
6. **TTL:** no alvo, o Docker deve ver o TTL inicial do atacante (64), porque a ponte é de camada 2. Os dois
   Kubernetes devem ver valores menores, porque a rede do Calico é roteada no hospedeiro.

## 4. Decisões

Aprovadas como estão: margem de 0,60, regra "distinguível" (AUC ≥ 0,70 e *p* < 0,05), controles negativos C1 e C2
e as previsões da Seção 3.
