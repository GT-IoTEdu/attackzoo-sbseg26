# Item 3, fase 2: confirmação com protocolo revisto e teste de mitigação. Resultado

Avaliação de 22/12/2026.

- **Pré-registro:** `PREREG_C2ST_PHASE2.md`, aprovado em 21/12 às 15:37 com o braço opcional. O SHA-256 foi
  conferido no início, na retomada e de novo agora.
- **Execução:** `experiments/network_mitigation/run_phase2.sh`, sem erros, de 21/12 15:37 a 22/12 12:39.
  - Coleta, recorte, extração e TTL terminaram em 21/12, às 18:51, no *kernel* 6.8.0-147.
  - O classificador foi interrompido pelo desligamento forçado do servidor, um incidente no Proxmox, e retomado
    em 22/12 às 06:53, no *kernel* 6.8.0-155. Antes da retomada, o teste de fumaça deu saída idêntica.
- **Tabelas completas:** `SUMMARY_C2ST_PHASE2.md`, gerado por `summarize_c2st_phase2.py`. Dados brutos em
  `results_c2st_phase2.csv` (518 linhas), `group_importance_phase2.csv` e `ttl_phase2.csv`.
- **Correção em 22/12:** as linhas agregadas das duas fases foram recalculadas depois de corrigida a ordem de
  treino (Seção 7, item 2; `AGGREGATE_FIX.md`). Os números deste documento já são os corrigidos.

## 1. Síntese

1. **A condição de validade passou.** O controle C2s, mesmo Docker em sessões separadas por quatro semanas, deu
   "indistinguível" sem os temporais em 7 de 8 ataques e no agregado. As comparações entre ambientes desta fase
   são, portanto, confirmatórias.
2. **Os atributos temporais medem a sessão, não o ambiente.** No C2s, eles sozinhos separam as duas sessões do
   mesmo Docker (AUC de 0,65 a 1,00). Dentro de uma mesma sessão, entre braços coletados intercalados (M3, E1),
   ficam em 0,46 a 0,61.
3. **O MTU é causa e é mitigável.** Mudando só o MTU (M3), apenas o grupo pilha (janela inicial) separa, e só nos
   ataques com *handshake*. Com o Docker em MTU 1.450 contra o MENTORED (M1), a varredura de portas e a força bruta
   MQTT passam de AUC 1,00 (R1, que replica o P1) a **0,50**, e a varredura de SO de 0,59 a 0,54: as três ficam
   **indistinguíveis**.
4. **O que sobra depois do MTU é conteúdo de aplicação gerado pelo próprio ambiente:**
   - **Endereçamento:** o comprimento do IP do alvo, escrito no cabeçalho `Host` ou na página de erro do Apache.
     Foi confirmado causalmente no Slowloris e na enumeração de diretórios.
   - **Resolução de nomes:** um mecanismo novo, identificado *post hoc* com evidência direta nos pacotes. No Docker,
     o `nikto` envia o nome DNS do contêiner, e no MENTORED, o IP. Isso dá 28 bytes a mais por requisição e explica
     a varredura web.
5. **Fica um caso aberto: a publicação MQTT.** O MENTORED difere tanto do Docker quanto do *cluster* local. A
   assinatura está no fluxo de encerramento das conexões, e não no MTU nem no endereço.

## 2. Validade e verificação da manipulação

| Verificação | Resultado |
|---|---|
| **C2s sem temporais** (previsão 1) | "Indistinguível" em 7 de 8 ataques (87,5%) e no agregado (0,532 [0,519; 0,544]); nenhum "invertido". **Passou.** A exceção é a enumeração de diretórios: 0,633 [0,610; 0,656], "inconclusivo", por tamanho, contagem e *flags* (~0,63). Ela tem variação própria entre sessões, e isso pesa na leitura desse ataque nos demais pares. |
| **C1 sem temporais** (reanálise; dados já vistos) | "Indistinguível" nos 3 casos (0,493–0,500). |
| **Janela inicial** (previsão 3) | Nos braços com MTU 1.450, os valores modais são iguais aos do MENTORED em todos os 7 ataques, e **0,0%** dos fluxos tem 64.240 ou 65.160. No `docker-s2`, os valores são os da sessão 1. **Confirmada.** |
| **TTL** (previsão 4) | 64 em todos os pacotes dos três braços novos (30 janelas por braço). **Confirmada.** |
| **Durante a coleta** | MTU e IPs conferidos nos 45 YAMLs. Os IPs por *node-actor* de `docker-s2` e `docker-mtu1450` são iguais aos da sessão 1. As imagens não mudaram. |

## 3. Previsões contra os resultados (conjunto sem temporais)

| # | Previsão | Resultado |
|---|---|---|
| 1 | [F] C2s "indistinguível" em ≥ 80%, sem "invertido" | **Confirmada** (Seção 2). |
| 2 | [E] C2s com todos os atributos não fica "indistinguível" na maioria | **Confirmada:** "distinguível" em 7 de 8; os temporais sozinhos dão 0,65–1,00. |
| 3 | [F] Janela inicial igual à do `k8s` com MTU 1.450 | **Confirmada.** |
| 4 | [F] TTL 64 nos braços novos | **Confirmada.** |
| 5 | [F] M3 "distinguível" em todos, menos na varredura de SO, com a pilha separando | **Confirmada em 6 de 7**, todos com pilha ≥ 0,998. A exceção não foi prevista: a **inundação FIN** dá 0,500. Ela só é elegível nos pares Docker × Docker e não abre conexão, de modo que não há janela inicial. É coerente com o mecanismo, mas a previsão escrita falha nesse ataque. |
| 6 | [F] M3: tamanho, contagem e *flags* "não separam" na varredura de portas e na força bruta MQTT | **Confirmada** (IC dentro de [0,49; 0,50]). Mais do que isso: em M3, esses grupos ficam em 0,48–0,52 em **todos** os ataques. O MTU só muda a janela inicial. |
| 7 | [F] M3, varredura de SO < 0,70 | **Confirmada** (0,587). |
| 8 | [F] R1 replica o P1 | **Confirmada.** Os números repetem o P1 na segunda ou terceira casa (varredura de SO 0,589; os demais 0,997–1,000). |
| 9 | [F] M1: a pilha "não separa" em nenhum ataque | **Refutada por um ataque:** na publicação MQTT, a pilha dá 0,782. Nos outros 6 e no agregado, fica em 0,50–0,57. A causa não é a janela do SYN, que é igual nos dois braços, mas a do fluxo de encerramento (Seção 5.2). |
| 10 | [F] M1 "indistinguível" nas varreduras de portas e de SO e na força bruta MQTT | **Confirmada:** 0,501, 0,536 e 0,498. Em R1, os mesmos ataques dão 1,000, 0,589 e 1,000. |
| 11 | [F] M1 "distinguível" no Slowloris e na varredura web, pelo tamanho | **Confirmada:** 0,900 (*p* = 0,0495, no limite; dobras 1, 1, **0,5**, 1, 1) e 0,880, com tamanho 0,900 e 0,879. O mecanismo da varredura web, porém, não era o previsto (previsões 13 e 15). |
| 12 | [F] M2a/M2b: indistinguível nas varreduras de portas e de SO e na força bruta MQTT; distinguível na web, em diretórios e no Slowloris | **Confirmada nos 12 casos:** 0,494–0,545 nos três primeiros; 0,881–1,000 nos três últimos. |
| 13 | [F] E1: "distinguível" no Slowloris e na varredura web, pelo tamanho; "indistinguível" nos ataques sem IP no conteúdo | **Confirmada em parte.** Slowloris 1,000, só pelo tamanho. Varreduras de portas e de SO e força bruta e publicação MQTT: 0,464–0,500, "indistinguível". A varredura web dá **0,685 [0,670; 0,700], "inconclusivo"**: o efeito existe (*p* = 0,0099), mas fica abaixo de 0,70. |
| 14 | [E] E1: enumeração de diretórios "distinguível" | **Confirmada** (0,792, tamanho 0,797). O `dirb` envia `Host: <IP>:80`. |
| 15 | [E] E2: varredura web "indistinguível" | **Refutada** (0,857). A causa é a resolução de nomes (Seção 5.1). |
| 16 | [F] E2: Slowloris com AUC menor que em M1 | **Confirmada:** 0,553 contra 0,900. Nas dobras 1, 2, 4 e 5, entre 0,46 e 0,54. Na 3, 0,761: é a única rodada do MENTORED com IP do alvo de 9 caracteres. |

**Sem previsão firme (Seção 6.6 do pré-registro):**

- **Publicação MQTT:** continua ≥ 0,70 em M1 (0,796) e E2 (0,802), como esperado. Não vem do MTU: em M3, os grupos
  fora da pilha ficam em 0,486. Também não vem do endereço: em E1, dá 0,464.
- **Enumeração de diretórios em M1:** 0,758. Parte disso é variação entre sessões (C2s 0,633) e parte é endereço
  (E1 0,792). Mesmo com IPs de comprimento igual, E2 ainda dá 0,724.
- **Tamanho em M3 na varredura web:** 0,512. A segmentação diferente das respostas maiores que o MSS não contribui.

## 4. Regras de interpretação fixadas no pré-registro

| Regra | Condição | Veredito |
|---|---|---|
| Mecanismo do MTU confirmado | 3, 5, 6 e 9 | **Não integralmente.** 3 e 6 se cumprem; a 5 tem uma exceção (inundação FIN) e a 9 falha (publicação MQTT). Nos dois casos, o grupo pilha não contém um valor determinado pelo MTU: sem SYN no FIN; janela do fluxo de encerramento na publicação. A leitura defensável para o artigo é "confirmado para fluxos com *handshake*", com as duas exceções declaradas. |
| MTU basta como mitigação nos ataques sem requisição-resposta | 10 | **Confirmada** nos três ataques da previsão (varreduras de portas e de SO, força bruta MQTT). A publicação MQTT, que também não é requisição-resposta, continua separando por outro motivo (Seção 5.2). |
| Mecanismo do endereçamento confirmado | 13 | **Em parte.** Confirmado no Slowloris (E1 1,000; E2 cai para 0,553) e, de forma exploratória, no `dirb`. Na varredura web, o efeito do IP é pequeno (0,685), porque o `nikto` usa nome, e não IP. |
| MTU e endereçamento juntos bastam na varredura web | 15 | **Refutada.** Falta igualar a resolução de nomes. |
| Validade (C2s) | 1 | **Passou.** M1, M2, R1 e E2 são confirmatórios. |

## 5. Achados *post hoc* (identificados depois de ver os dados; para o artigo, como tais)

### 5.1 Resolução de nomes: o `nikto` usa o nome DNS do contêiner

No Docker, o cabeçalho `Host` de 22.014 requisições é `ms390681-alvo-web-0-server.ms390681-net`, com 39
caracteres. É o nome que o DNS embutido do Docker devolve na resolução reversa do IP do alvo, e inclui o prefixo do
simulador. No MENTORED, o `Host` é o IP (`10.50.7.172`, 11 caracteres).

- As requisições do Docker têm exatamente 28 bytes a mais: modas de 174 contra 146.
- O Apache repete esse nome em 21.576 das 21.767 páginas de erro ("Server at <nome> Port 80"). Só 189 respostas
  trazem o IP, o que explica o efeito pequeno do endereçamento em E1.

**A ferramenta de ataque muda o conteúdo do ataque conforme o serviço de nomes do ambiente.** A mitigação possível
é rodar o `nikto` sem resolução reversa ou numa rede sem DNS embutido. Ela não foi testada.

### 5.2 Publicação MQTT: o encerramento das conexões difere no MENTORED

Cada conexão gera dois fluxos no extrator. O primeiro, com *handshake*, tem as mesmas janelas nos três ambientes
(64.860/64.308). O segundo tem janela inicial diferente:

| Ambiente | Janela inicial do segundo fluxo |
|---|---|
| Docker | 0 em 47,5% dos fluxos (típico de RST) |
| *Cluster* local | 0 em 48% |
| MENTORED | 507 em 40% |

Daí vêm a separação pela pilha (0,782) e pelas *flags* (`fwd_ack_flag_percentage`, 0,79). Contra o *cluster*
local, a publicação fica em 0,54–0,57 (M2). É um traço do MENTORED, compatível com outra ordem de pacotes no
fechamento da conexão, ou seja, tempo aparecendo como *flags* e janela. O mecanismo não foi confirmado.

### 5.3 O tempo é efeito de sessão

Os atributos temporais sozinhos dão:

| Par | AUC |
|---|---|
| Mesma sessão, braços intercalados (M3, E1) | 0,46–0,61 |
| Mesmo Docker, sessões diferentes (C2s) | 0,65–1,00 |
| Ambientes diferentes | 0,99–1,00 |

Conjuntos de dados que dependem de atributos temporais carregam, portanto, a assinatura da sessão de coleta. Isso
vale mesmo quando o ambiente é o mesmo.

## 6. Reanálise da fase 1 pela regra nova (descritiva)

Sem os temporais:

- **P1 e P2 (Docker × Kubernetes):** "distinguível" em todos os ataques, menos a varredura de SO (0,588–0,589,
  "indistinguível" pela margem).
- **P3 (MENTORED × *cluster* local):** "indistinguível" nas varreduras de portas e de SO e na força bruta MQTT;
  "distinguível" na web, em diretórios, no Slowloris e na publicação MQTT.
- **P4:** P4a e P4c (Docker com `netem`, MTU 1.500) "distinguível", pela pilha. P4b (*cluster* com `netem` × WAN
  real) "indistinguível": 0,500 na varredura de portas e 0,580 [0,573; 0,587] no agregado.
- **C1:** "indistinguível" nos 3 casos.

Com todos os atributos e a regra nova, os pares P1–P4 continuam "distinguível". O C1 passa a "invertido" (0,299)
e "inconclusivo", e o C2 de 2 dobras a "invertido" (Slowloris, 0,000) e "inconclusivo". O conjunto com todos os
atributos continua inutilizável para atribuir diferença ao ambiente.

## 7. Desvios e limitações

1. **Interrupção:** o desligamento forçado do servidor interrompeu o classificador em M1. A retomada foi pelo
   mesmo *script*, e os arquivos estavam íntegros. Como o cálculo é determinístico (teste de fumaça idêntico após o
   reinício), o resultado não depende da interrupção.
2. **Reprodutibilidade das análises agregadas** (defeito herdado da fase 1; **corrigido em 22/12**). Em
   `c2st_analysis.cv`, a ordem de treino dos ataques vinha de um `set` de *strings*, que depende da semente de *hash*
   do Python.
   - Com a mesma semente, o resultado era idêntico; com outra, mudava a terceira casa. A dobra 1 do agregado C1 ia
     de 0,523 a 0,477.
   - Só as análises agregadas eram afetadas. Na primeira execução da reanálise, 3 das 49 AUCs diferiram da fase 1,
     todas agregadas, em até 0,006.
   - Correção: `sorted()` sobre o `set`. Depois dela, o agregado C1 dá o mesmo resultado com as sementes 1, 2 e 3, e
     as análises de um só ataque não mudam.
   - Recálculo: só as 135 linhas agregadas (70 da fase 1, 65 da fase 2), com os mesmos dados, parâmetros e
     sementes. As AUCs mudaram em até 0,011 na fase 1 e 0,004 na fase 2; **nenhuma decisão mudou**. A reanálise
     agora reproduz a fase 1 em 49 de 49 casos. Originais em `before_aggregate_fix/`.
3. **Previsão 5 mal especificada:** a inundação FIN é elegível nos pares Docker × Docker e não foi considerada.
4. **Slowloris em M1:** *p* = 0,0495, no limite, e IC [0,62; 1,18], largo pela dobra 3.
5. **Varredura web e publicação MQTT:** os mecanismos (Seções 5.1 e 5.2) foram identificados *post hoc*. O primeiro
   tem evidência direta no conteúdo dos pacotes; o segundo é só compatível com os dados.
6. ***Kernel*:** a coleta da fase 2 foi feita inteira no 6.8.0-147. Uma coleta nova deve voltar a ele.

## 8. Leitura para o artigo

| Fonte de divergência | Camada | Evidência | Efeito | Mitigação local | Estado |
|---|---|---|---|---|---|
| Tempo (sessão de coleta) | — | C2s: temporais 0,65–1,00; M3/E1: 0,46–0,61 | separa até sessões do mesmo Docker | excluir os temporais ou balancear sessões | confirmado (prev. 2) |
| MTU do *overlay* (janela inicial do TCP) | plugue de rede | M3: só a pilha separa, só com *handshake*; M1: 1,00 → 0,50 | AUC 1,00 | rede Docker com MTU 1.450 | confirmado para fluxos com *handshake* (prev. 3, 5, 6 e 10) |
| Endereçamento (comprimento do IP no conteúdo) | aplicação × plano de endereços | E1: Slowloris 1,00, `dirb` 0,79; E2: Slowloris 0,90 → 0,55 | ~0,8–1,0 | plano de endereços com IPs do mesmo comprimento | confirmado (prev. 13 em parte, 14, 16) |
| Resolução de nomes (DNS reverso do Docker) | serviço de nomes | `Host` = nome do contêiner (+28 bytes); E2 web 0,857 | ~0,86–0,88 | não testada | *post hoc*, evidência direta |
| Pilha do nó (*kernel* 5.4) | nó | M2: web 0,995, diretórios 0,88–0,89; item 6 | 0,88–1,00 | VM com o mesmo *kernel* (item 6) | confirmado (prev. 12 e item 6) |
| TTL (roteamento do CNI) | topologia | 64 / 63 / 62 | fora do NTLFlowLyzer | — | confirmado |
| Encerramento das conexões MQTT | ? | publicação 0,80 contra o MENTORED; 0,54–0,57 contra o *cluster* local | ~0,80 | desconhecida | aberto |

**Mensagem central sustentada pelos dados:**

- Sem os temporais e com o MTU igualado, o Docker local fica indistinguível do MENTORED em 3 dos 7 ataques
  elegíveis: as varreduras de portas e de SO e a força bruta MQTT (0,50–0,54, a partir de 1,00 nas duas primeiras
  e de 0,59 na de SO).
- As diferenças restantes têm causa nomeável, e em sua maioria configurável: o endereço e o nome que o ambiente dá
  ao alvo, que as ferramentas de ataque escrevem no conteúdo.
- A emulação de enlace é necessária, mas não suficiente; há camadas inteiras (plugue de rede, nomes, endereços,
  pilha do nó) a igualar.

## 9. Próximos passos propostos

1. **Corrigir a ordem do `set`** e recalcular só as linhas agregadas. **Feito em 22/12** (Seção 7, item 2):
   ~2 h 30 de cálculo, sem coleta.
2. **(Opcional) Teste causal da resolução de nomes:** um braço Docker com o `nikto` sem resolução reversa,
   comparado ao `docker-mtu1450-end`. Exige coleta nova, que deve ser feita no *kernel* 6.8.0-147. A evidência
   direta da Seção 5.1 talvez baste para o artigo, dado o prazo.
   **Feito em 23/12** (`PREREG_C2ST_NAMES.md`, `RESULTS_C2ST_NAMES.md`): mecanismo confirmado, 10 de 10
   previsões; a varredura web fica indistinguível do MENTORED (0,525).
3. **Redação:** levar a tabela da Seção 8 para as seções de desenvolvimento e resultados do artigo.
