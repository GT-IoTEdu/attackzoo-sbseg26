# Item 3, fase 2: confirmação com protocolo revisto e teste de mitigação. Pré-registro

> **APROVADO pelo autor em 21/12/2026 15:37, COM o braço opcional `docker-mtu1450-end`, para execução.** As três
> decisões da Seção 10 foram aceitas como propostas. Este texto fica congelado a partir daqui; o SHA-256 está em
> `PREVISAO_C2ST_FASE2.sha256`, e o `rodar_fase2.sh` não começa sem conferir esse hash.
>
> **O que já foi visto antes deste texto:**
> - todos os resultados da fase 1 (`RESULTADO_C2ST.md`, `RESUMO_C2ST.md`);
> - nos dados da fase 1, os valores modais da janela inicial por braço, os IPs de cada janela e o conteúdo da
>   resposta HTTP do Slowloris (Seção 1);
> - testes de viabilidade sem tráfego de ataque: o MTU chega ao `eth0` dos contêineres, a alocação de IPs funciona
>   numa sub-rede 10.50.7.128/25, e o simulador alterado roda 15 s sem que nenhum ataque comece (saída descartada);
> - a reprodução, pelo código novo, de uma AUC da fase 1 (P1, varredura de SO, sem temporais: 0,5887, com as
>   mesmas cinco dobras).
>
> **Nenhum dado da sessão 2 existe ainda.**

## 1. Por que uma fase 2

A fase 1 respondeu à pergunta ("sim, trivialmente"), mas não como pré-registrado:

- os controles negativos falharam com todos os atributos, porque os temporais separam rodadas do mesmo ambiente;
- o C2 tinha só 2 dobras;
- a regra unilateral chamou de "indistinguível" uma separação invertida.

Sem os atributos temporais, apareceram mecanismos concretos. Foram identificados depois de ver os dados, ou seja,
*post hoc*:

1. **MTU do plugue de rede.** A janela inicial do TCP é um múltiplo do MSS.
   - SYN: 64.240 = 44 × 1.460 no Docker; 64.860 = 46 × 1.410 nos dois Kubernetes.
   - SYN-ACK: 65.160 = 45 × 1.448 no Docker; 64.308 = 46 × 1.398 nos dois Kubernetes (MSS menos os 12 bytes da
     opção de *timestamp*).
   - Valores modais por ataque, nos dados da fase 1: Docker 64.240/65.160; MENTORED e *cluster* local
     64.860/64.308; varredura de SO 1.024 em todos (as sondas do `nmap -O`).
2. **Endereçamento** (identificado agora, nos dados da fase 1). A página de erro do Apache do alvo termina em
   "Server at 172.20.0.4 Port 80", de modo que o tamanho da resposta depende do comprimento do IP do alvo escrito em
   texto. No Slowloris, a resposta tem 474 bytes mais esse comprimento:
   - 484 no Docker (`172.20.0.4`, 10 caracteres);
   - 483 a 485 no MENTORED (`10.50.8.9` a `10.50.7.146`, 9 a 11 caracteres);
   - 488 no *cluster* local (`192.168.98.x`, 14 caracteres).

   Na varredura web, os alvos do Docker têm 10 caracteres (`172.20.0.8`/`.9`) e os do MENTORED, 11, nas cinco
   rodadas. Isso explica de forma plausível o grupo de tamanho em P1: 0,899 no Slowloris e 0,871 na varredura web.
3. **TTL** (fora do classificador).
4. ***Kernel* 5.4** dos nós do *cluster* local (item 6).

A fase 2 tem duas partes:

- **(a) Revisão declarada do protocolo**, aplicada a dados novos.
- **(b) Teste causal dos mecanismos 1 e 2.** Cada fator é manipulado sozinho, numa coleta local nova. Isso
  transforma leituras *post hoc* em previsões testáveis fora da amostra.

## 2. Revisões do protocolo

| Item | Fase 1 | Fase 2 | Motivo |
|---|---|---|---|
| Conjunto principal | todos os atributos | **sem os temporais**; "todos" é secundário | Os temporais separam rodadas do mesmo ambiente (C1, C2). |
| Regra de decisão | unilateral: IC superior ≤ 0,60 | **simétrica** (Seção 5) | AUC 0,000 foi chamada de "indistinguível". |
| Controle de Docker × Docker | C2: metades da mesma sessão, 2 dobras | **C2s**: sessão 1 × sessão 2, 5 dobras | 2 dobras não permitem IC útil. Metades alinhadas de execuções determinísticas criam sinal (Seção 2a da fase 1). |
| *p* por permutação e importância por grupo | só "todos" | "todos" e **"sem temporais"** | O conjunto principal precisa de *p*. |

**Fica igual:** extração (mesmo NTLFlowLyzer, commit 793f5d8, mesma configuração), fluxos do par dominante,
grupos de atributos, Random Forest (300 árvores, semente 2027), teto de 1.000 fluxos por célula, balanceamento,
validação de uma dobra por rodada, IC *t* sobre as dobras, 100 permutações por rodada inteira, e elegibilidade
(mediana ≥ 100 fluxos por rodada nos dois braços; agregado com ≥ 5).

Código:

- `c2st_fase2.py` importa as funções da fase 1 sem alterá-las;
- `extrair_fluxos.py` e `ttl_por_braco.py` só ganharam uma fonte nova e argumentos opcionais;
- as linhas da fase 1 no manifesto de janelas ficam idênticas.

## 3. Dados novos: sessão 2 do braço Docker

### 3.1 Braços

| Braço | MTU | Sub-rede | IPs dos alvos HTTP | O que representa |
|---|---|---|---|---|
| `docker-s2` | 1.500 (padrão) | 172.20.0.0/16 | 10 caracteres | Repetição da sessão 1 |
| `docker-mtu1450` | **1.450** | 172.20.0.0/16 | 10 caracteres | Só o MTU muda |
| `docker-mtu1450-end` (**opcional**) | **1.450** | **10.50.7.128/25** | **11 caracteres**, como no MENTORED | MTU e comprimento dos IPs |

Os três braços têm 5 rodadas cada, com os mesmos 3 YAMLs e as mesmas durações da sessão 1 (190, 150 e 265 s). As
16 categorias de ataque são as mesmas.

**Ordem das rodadas:** em quadrado latino, de modo que cada braço ocupa cada posição:

| Rodadas | Ordem |
|---|---|
| r1 e r4 | s2, mtu1450, end |
| r2 e r5 | mtu1450, end, s2 |
| r3 | end, s2, mtu1450 |

**Recorte das janelas:** mesma regra da sessão 1, [início − 1 s, início + teto + 2 s]. O `cortar_janelas.py`
reproduz as 16 janelas da rodada r1 da sessão 1 com as mesmas contagens de pacotes.

### 3.2 Em relação à sessão 1 (25/11)

**Igual:**

- hospedeiro, *kernel* 6.8.0-147 (o mesmo *boot* desde 13/10) e Docker 29.9.0 (sem atualização desde então);
- imagens `v0.1`, todas criadas até 05/11;
- YAMLs, ordem de criação dos contêineres e, portanto, os mesmos IPs por *node-actor* em `docker-s2` e
  `docker-mtu1450`.

**Diferente, de forma declarada:**

1. `--sem-pull`: as imagens ficam as locais, com os IDs registrados antes e depois da coleta. A sessão 1 fez
   `pull`, mas as imagens locais são anteriores a ela.
2. Sub-rede explícita, igual à que a sessão 1 recebeu.
3. A leitura do MTU antes do `MENTORED_READY` acrescenta alguns segundos de espera antes do início. Os ataques são
   temporizados a partir do `READY`.
4. Coleta intercalada, e não sequencial por rodada.
5. Quatro semanas de intervalo.

### 3.3 Verificações da manipulação (por execução, automáticas)

- O `eth0` de todos os *pods* tem o MTU do braço, e todos os IPs estão na sub-rede do braço. Se não, a coleta
  aborta.
- Os IDs das imagens antes e depois da coleta são iguais. Se não, isso é registrado como desvio.

## 4. Comparações

| Par | Braços | Papel | O que isola |
|---|---|---|---|
| **C2s** | `docker` (sessão 1) × `docker-s2` | controle negativo (validade) | só a sessão |
| **M3** | `docker-s2` × `docker-mtu1450` | manipulação de um fator | só o MTU (mesma sessão) |
| **M1** | `docker-mtu1450` × `k8s` (MENTORED) | mitigação | P1 com o MTU igualado |
| **R1** | `docker-s2` × `k8s` | replicação | P1 com a sessão 2 |
| **M2a/M2b** | `docker-mtu1450` × `ufrgs-nos-distintos` / `ufrgs-mesmo-no` | mitigação | P2 com o MTU igualado |
| **E1** (opcional) | `docker-mtu1450` × `docker-mtu1450-end` | manipulação de um fator | só o comprimento dos IPs (mesma sessão) |
| **E2** (opcional) | `docker-mtu1450-end` × `k8s` | mitigação | P1 com MTU e comprimento dos IPs igualados |

Ordem de execução: C2s, M3, M1, R1, M2a, M2b, E1, E2. Depois vem a reanálise da fase 1 (Seção 8).

**M3 e E1 comparam braços da mesma sessão, coletados intercalados.** Por isso, não dependem do C2s. O controle
deles é interno: os ataques e grupos que o fator manipulado não deveria afetar precisam ficar indistinguíveis.

## 5. Regra de decisão (conjuntos "sem temporais" e "todos")

| Decisão | Condição |
|---|---|
| **invertido** | AUC ≤ 0,30: separação com sentido trocado entre dobras. É instabilidade e nunca conta como "indistinguível". Num controle, conta como falha. |
| **indistinguível** | IC 95% inteiro dentro de [0,40; 0,60] |
| **distinguível** | AUC ≥ 0,70 e *p* < 0,05 |
| **inconclusivo** | os demais casos |

Nos conjuntos de um só grupo, que não têm *p*, a leitura é descritiva com as mesmas faixas:

- "não separa": IC dentro de [0,40; 0,60];
- "separa": AUC ≥ 0,70;
- "invertido": AUC ≤ 0,30;
- "intermediário": os demais casos.

## 6. Previsões

Todas usam o conjunto sem temporais, salvo quando indicado. **[F]** é firme: há mecanismo verificado nos dados da
fase 1. **[E]** é exploratória: há direção, mas o mecanismo é incompleto.

### 6.1 Validade

1. **[F] C2s:** "indistinguível" em ≥ 80% dos ataques elegíveis e no agregado, sem nenhum "invertido". **Se
   falhar, há efeito de sessão mesmo sem os temporais.** Nesse caso, M1, M2, R1 e E2 passam a ser descritivos. M3
   e E1, que são da mesma sessão, continuam valendo.
2. **[E] C2s com todos os atributos:** não fica "indistinguível" na maioria dos ataques. É a replicação, fora da
   amostra, da instabilidade dos atributos temporais.

### 6.2 Manipulação

3. **[F] Janela inicial:**
   - Em `docker-mtu1450` (e `-end`), o valor modal de `fwd_init_win_bytes` e de `bwd_init_win_bytes`, por ataque
     elegível, é igual ao do `k8s`; ≤ 1% dos fluxos tem 64.240 ou 65.160.
   - Em `docker-s2`, os valores modais são os da sessão 1.
4. **[F] TTL:** 64 nos três braços novos (ponte de camada 2).

### 6.3 Mecanismo do MTU (M3, mesma sessão)

5. **[F]** "Distinguível" em todos os ataques elegíveis, menos a varredura de SO. Em cada um, o grupo pilha
   sozinho "separa".
6. **[F]** Na varredura de portas TCP e na força bruta MQTT, os grupos de tamanho, contagem e *flags* "não
   separam". O MTU não muda nada além da janela nesses ataques.
7. **[F]** Na varredura de SO, AUC < 0,70.

### 6.4 Mitigação: Docker com MTU 1.450 contra os Kubernetes

8. **[F] R1 (replicação do P1):** "distinguível" em todos os elegíveis, menos a varredura de SO.
9. **[F] M1, grupo pilha:** "não separa" em nenhum dos ataques elegíveis.
10. **[F] M1:** "indistinguível" na varredura de portas TCP, na varredura de SO e na força bruta MQTT. Em P1, esses
    ataques só se separavam pela pilha (tamanho, contagem e *flags*: 0,50 a 0,55).
11. **[F] M1:** "distinguível" no Slowloris e na varredura web, com o grupo de tamanho "separa". O comprimento dos
    IPs dos alvos continua diferente: 10 caracteres no Docker, 9 ou 11 no MENTORED.
12. **[F] M2a/M2b:**
    - "indistinguível" na varredura de portas TCP, na de SO e na força bruta MQTT (P3 deu 0,50 a 0,54 nesses
      ataques);
    - "distinguível" na varredura web, na enumeração de diretórios e no Slowloris, pelo excesso de ACKs do *kernel*
      5.4 e pelos IPs de 14 caracteres (`192.168.98.x`).

### 6.5 Endereçamento (braço opcional)

13. **[F] E1, mesma sessão:**
    - "distinguível" no Slowloris e na varredura web, com o grupo de tamanho "separa";
    - "indistinguível" nas varreduras de portas TCP e de SO e na força bruta e publicação MQTT, que não levam IP no
      conteúdo.
14. **[E] E1:** "distinguível" na enumeração de diretórios. O `dirb` envia o IP no cabeçalho `Host`, e as
    respostas 301/404 do Apache o repetem.
15. **[E] E2:** "indistinguível" na varredura web. As 5 rodadas do MENTORED têm alvos com 11 caracteres, como os
    do braço `-end`.
16. **[F] E2:** AUC do Slowloris menor que em M1. Em E2, 4 das 5 rodadas do MENTORED têm alvo com o mesmo
    comprimento; a exceção é a r3, com 9 caracteres.

### 6.6 Sem previsão firme (registrado para não ser lido como confirmação depois)

- **Publicação MQTT:** 0,78 a 0,84 em P1 e P3, nos grupos de tamanho, contagem e *flags*, sem mecanismo
  identificado. A expectativa [E] é que continue ≥ 0,70 em M1 e E2, porque não deve depender nem de MTU nem de
  endereço.
- **Enumeração de diretórios em M1:** contagem e *flags* separavam em P1 (0,76), sem mecanismo.
- **Grupo de tamanho em M3 na varredura web:** se separar, a segmentação diferente das respostas maiores que o MSS
  também contribui, ao lado do endereçamento.

## 7. Regras de interpretação (fixadas agora)

- **Mecanismo do MTU confirmado:** as previsões 3, 5, 6 e 9 se cumprem.
- **MTU basta como mitigação** nos ataques sem requisição-resposta: a previsão 10 se cumpre.
- **Mecanismo do endereçamento confirmado:** a previsão 13 se cumpre.
- **MTU e endereçamento juntos bastam na varredura web:** a previsão 15 se cumpre.
- **Se o C2s falhar** (previsão 1): M3 e E1 continuam como testes causais. As comparações com outros ambientes
  passam a ser descritivas.
- **Número de testes:** há várias decisões por par e não se aplica correção de multiplicidade. As conclusões do
  artigo serão sobre os padrões das previsões 5–16 (quais ataques e grupos separam), e não sobre um *p* isolado.

## 8. Reanálise da fase 1 (descritiva)

Os pares P1–P4 e C1 são recalculados no conjunto sem temporais (mesma AUC, mais importância e *p*) e decididos
pela regra nova. O C2 de 2 dobras é descartado e substituído pelo C2s.

**São dados já vistos**, e o texto do artigo os apresentará assim. As afirmações confirmatórias virão só das
comparações da Seção 4.

## 9. Execução, custo e alterações no servidor

Tudo roda desacoplado e retomável por `experimentos/mitigacao_rede/rodar_fase2.sh`, nesta ordem: hash, preparação,
coleta, recorte, extração, TTL e classificador.

| Etapa | Com o braço opcional | Sem ele |
|---|---|---|
| Coleta | ~3 h 10 (15 rodadas de braço × ~12,5 min) | ~2 h 05 |
| Recorte e extração | ~30 min | ~20 min |
| Classificador | ~7 h (novos ~5,5 h, depois reanálise ~1,5 h) | ~6 h (novos ~4,5 h, depois reanálise ~1,5 h) |
| **Total** | **~11 h** | **~8,5 h** |

**Carga e tráfego:** a mesma da sessão 1, que já rodou neste servidor. Tudo fica em pontes Docker locais, sem
tráfego externo. São cerca de 3 GB a mais em disco; há 1,6 TB livres, e o *script* aborta com menos de 50 GB.

**Alterações no servidor** (vão para `experimentos/ALTERACOES_NO_SERVIDOR.md` na execução):

- remoção da rede `acks-net`, criada por mim no item 6, para liberar 172.20.0.0/16;
- redes Docker temporárias `ms<pid>-net`, removidas ao fim de cada YAML. Uma delas é a 10.50.7.128/25 do braço
  opcional. Nenhuma conexão ativa do servidor usa 10.50.x; a rota padrão sai por 143.54.4.254.

## 10. Decisões pedidas ao autor

1. **Incluir o braço opcional `docker-mtu1450-end`** (E1, E2): +1 h de coleta e ~1,5 h de classificador. Recomendo
   incluir. É o único teste causal do mecanismo de endereçamento, e sem ele esse mecanismo fica como leitura
   *post hoc*.
2. **Margem de [0,40; 0,60]** para "indistinguível", simétrica à margem de 0,60 da fase 1.
3. **Reanálise da fase 1 como descritiva** (Seção 8), e não confirmatória.
