# Ponto 2 — Cluster Kubernetes local (UFRGS): proposta (rascunho de pré-registro)

_Escrito para: autor e orientadores._ Rascunho de 05/12/2026. As previsões da §5 serão fixadas
antes da primeira coleta da Fase 1; a Fase 0 só verifica a viabilidade e não produz resultado.

## 1. Pergunta

O orientador pediu três cenários: **local** (contêineres num hospedeiro único), **semi-local**
(cluster Kubernetes da UFRGS, na rede do campus) e **real** (MENTORED, rede da RNP). Hoje a QP4 tem
dois: o braço Docker e o MENTORED (`tab:a7-estrat`, `tab:a7-validacao`). No MENTORED, o cluster
diferiu do hospedeiro único em cinco mecanismos (Cap. 7, "Contêineres *versus* *cluster*"):
(i) descarte da inundação FIN sem conexão e do SYN com origem forjada pelo plugue de rede;
(ii) enumeração de diretórios 31% menor, porque o servidor respondeu duas vezes mais devagar;
(iii) inundações ICMP e UDP 6% menores, por taxa de emissão menor no *pod*;
(iv) troca da descoberta do alvo pelo `nmap`, de ARP para sondas ICMP;
(v) consultas DNS reversas do servidor Telnet ao resolvedor do cluster.

**Pergunta:** quais dessas diferenças vêm da orquestração (Kubernetes + Calico), e portanto devem
aparecer em qualquer cluster, e quais são próprias da infraestrutura do MENTORED? A detecção pelos
três motores se mantém nos três ambientes? O cluster da UFRGS usa o mesmo plugue de rede (Calico), mas outro
hardware, outra rede física e posicionamento de *pods* controlável. Por isso, serve de terceiro
braço discriminante.

## 2. Desenho: o mesmo arquivo de definição nos três braços

- **Definições:** os YAMLs já executados no MENTORED e no simulador local, byte a byte:
  `a7_mentored/experimentos-piloto/a7-go-go.yaml` (6 ataques do A6), `a7-estrat-a-go-go.yaml` e
  `a7-estrat-b-go-go.yaml` (10 ataques). São 16 ataques de 5 famílias, com as mesmas janelas e o
  mesmo *wrapper* com encerramento garantido.
- **Imagens:** as mesmas (`docker.io/leftredshift/*:v0.1`). O *digest* efetivo de cada contêiner
  (`status.containerStatuses[].imageID`) é registrado em toda execução e conferido contra os dos
  outros braços.
- **Executor novo (`executar_ufrgs.py`):** faz para o Kubernetes o que o `simular_mentored.py` faz
  para o Docker, reproduzindo o contrato do MENTORED:
  - cria um *pod* por réplica de *node-actor*, com os contêineres, `command`/`args`/`env`,
    `securityContext` e `limits` do YAML;
  - espera todos os *pods* ficarem `Running`;
  - injeta `/MENTORED_IP_LIST.json` e, por último, `/MENTORED_READY` em todos os contêineres;
  - ao fim da duração, coleta `/app/results` e os logs, e apaga os *pods*.

  A saída segue o mesmo layout do braço Docker (`execucoes/braco_ufrgs/<yaml>/<posicionamento>/rN/`),
  de modo que `a7_analise.py` e `a7_estrat_analise.py` a leem com uma extensão pequena (terceiro
  braço).
- **Análise:** a mesma do A7 (motores GT v1 nas mesmas imagens, janelas pelas marcas do *wrapper*,
  Mann–Whitney exato com Holm, margem de equivalência 0,9–1,1, Jaccard dos disparos). Fluxos com o
  NTLFlowLyzer congelado (`a7_fluxo_web_ntl.py`).
- **Diferenças operacionais declaradas** (nenhuma altera o conteúdo do tráfego):
  1. `imagePullPolicy: IfNotPresent` em vez de `Always`, para não esbarrar no limite de *pulls*
     anônimos do Docker Hub. A identidade das imagens é garantida pelo *digest* registrado.
  2. `requests` de CPU e memória reduzidos, com `limits` inalterados. Os *workers* do cluster da UFRGS têm cerca
     de 8 GB, e os `requests` somados de uma execução (7–9 GiB) não caberiam num nó; os `limits` são
     o que governa o contêiner.
  3. Posicionamento explícito por nó (`nodeSelector` por *hostname*). O YAML só traz a região.
  4. Uma `NetworkPolicy` de contenção no *namespace*, como salvaguarda: tráfego só entre *pods* do
     próprio *namespace* e DNS do cluster. A Fase 0 verifica que ela não altera a captura.

## 3. Fases

| Fase | O que | Tempo de cluster | Decisão ao fim |
|---|---|---|---|
| **F0 — viabilidade** | *Pull* do Docker Hub; *pod* privilegiado com `tcpdump`; injeção e coleta; nenhum contêiner injetado por *webhook* (Istio/monitoramento); RTT no mesmo nó e entre nós; disponibilidade de `netem` e `vxlan` (criar e remover uma interface); uma execução de fumaça do `a7-go-go`, com e sem a `NetworkPolicy` | ~30 min | Segue para F1? Ajustes no executor? |
| **F1 — terceiro braço** | `a7-go-go` + `estrat-a` + `estrat-b`, 5 rodadas intercaladas, em **dois posicionamentos**: atacante e alvo em **nós distintos** (rede física do campus) e no **mesmo nó** (só veth) | ~3 h (30 execuções × ~6 min) | — |
| **F2 — camada 2 via VXLAN** (condicionada à F0) | Reproduz o mecanismo de enlace do MENTORED (VXLAN L2 ponto a ponto entre *pods*, UDP 9999) e executa os **8 ataques de interceptação de rede**, 5 rodadas. Os YAMLs novos rodam também no simulador local (braço Docker) | ~2 h | Entra no texto se a F0 confirmar o `vxlan` |
| **F3 — latência emulada no cluster** (opcional) | `a7-go-go` com `netem` de RTT/2 por sentido, a 30 ms, como no A6, 5 rodadas | ~30 min | — |

A F1 é o núcleo e responde diretamente ao orientador. A F2 é o maior ganho potencial: a família de
camada 2 é a mais fraca na QP5 (20,8%) e ficou fora de toda comparação em cluster por exigir domínio
de difusão. A F3 separa "emulação × rede real" de "Docker × cluster". Ela compara Docker + `netem`
(A6), Kubernetes + `netem` (UFRGS) e a rede real a 30,8 ms (MENTORED).

## 4. O que cada frente ganha

- **Frente A (QP4):** os três cenários pedidos, com atribuição de cada diferença a uma causa
  (orquestração, plugue de rede, hardware ou posicionamento). Se a F2 der certo, ganha também a
  portabilidade da família de camada 2 para clusters, hoje declarada impossível.
- **Frente B (QP5):** se os disparos dos três motores se mantêm em três ambientes; replicação, num
  segundo cluster, do falso positivo institucional de DNS reverso do Telnet; e, com a F2, a primeira
  detecção de ataques de camada 2 em cluster.
- **Frente C (QP6):** deslocamento dos atributos de fluxo (número de fluxos e IAT da varredura web e
  da enumeração de diretórios) em escala submilissegundo, com o extrator congelado e sem retreino.
  Isso complementa o eixo "transferência" do Cap. 7.

Nada disso altera regras, *pipelines* ou transformadores (congelamento de 06/12). O executor é
instrumentação de coleta, como o simulador do A7.

## 5. Previsões (FIXADAS em 05/12/2026, antes da primeira execução da F1)

**Mudanças da F0, antes da F1.** A F0 foi feita em 05/12, das 09:15 às 09:45. Resultados:
- *pull* do Docker Hub em 5–7 s, sem contêiner injetado por *webhook*;
- *digest* da `capture-sidecar` igual ao local;
- relógios dos *pods* em sincronia com o controlador, dentro de 1 s;
- RTT entre nós de 0,19–0,58 ms; MTU da `eth0` do *pod* de 1450;
- `netem` e `vxlan` funcionam em *pod* privilegiado (com `iproute2`); quadros L2 (ARP *broadcast*,
  NS/MLD/RS do IPv6) atravessam a VXLAN entre nós.

A fumaça do `a7-go-go` (nós distintos, com política) pôs os 6 ataques nas janelas:
- SYN forjado com 0 pacotes;
- CoAP 4.005, varredura de portas 2.015 e ICMP 55.144, todos com razão sobre o Docker entre 1,00 e 1,01;
- varredura web 66.293 (Docker 48.000; MENTORED 48.003), com os mesmos 22.020 pedidos, as mesmas 491
  conexões e os mesmos segmentos de dados, mas 16.227 ACKs puros do atacante contra cerca de 1.980;
- SSH 1.195 (Docker 705).

Disso vem a **P8**, registrada aqui *depois* da fumaça e *antes* da F1. A fumaça sem política roda
antes da F1, para comparação.

- **P8, ACKs e posicionamento.** O excesso de quadros da varredura web em nós distintos é de ACKs
  puros, por ACK atrasado sob RTT de ~0,3 ms. No **mesmo nó**, a contagem volta a ~48 mil (razão
  sobre o Docker entre 0,9 e 1,1). Em nós distintos, fica acima de 1,2 nas 5 rodadas.

- **P1, plugue de rede.** FIN sem conexão e SYN forjado: zero ou quase zero pacotes no alvo, como
  no MENTORED. O SYN forjado já entregou 0 pacotes no próprio UFRGS em 21/09
  (`a1_portabilidade_k8s/TENTATIVA_KUBERNETES_REAL_CLUSTER_UFRGS.md`). Entrega no cluster da UFRGS indicaria
  configuração própria do MENTORED.
- **P2, descoberta do `nmap`.** Sondas ICMP no lugar de ARP e as mesmas assinaturas de
  identificação de SO do MENTORED, nos dois posicionamentos (a rede de *pods* do Calico é roteada).
- **P3, DNS do cluster.** O servidor Telnet consulta o resolvedor do cluster, e a regra
  institucional de tunelamento DNS dispara, como no MENTORED.
- **P4, equivalência.** Nos 14 ataques que alcançam o alvo, razão UFRGS/Docker entre 0,9 e 1,1 em
  pelo menos 12, e disparos idênticos nos três motores.
- **P5, enumeração de diretórios (discriminante).** Razão UFRGS/Docker em torno de 1,0 indicaria que
  os 0,69 do MENTORED vieram do hardware do nó. Razão em torno de 0,7, com o tempo de resposta por
  requisição dobrado, indicaria custo do *pod*/Calico. O tempo por requisição é medido como no A7.
- **P6, posicionamento.** RTT entre nós maior que no mesmo nó, mas abaixo de 1 ms. Pelo modelo
  $\min\{1, D/[N(\mathrm{RTT}+s)]\}$, a inundação CoAP retém 100% em ambos (limite em ~6,7 ms).
- **P7 (F3).** Com `netem` a 30 ms, CoAP 24–25% e varredura web 5–6%, como no A6 e no MENTORED.
- **F2:** previsões escritas depois da F0, conforme a VXLAN funcione ou não.

## 6. Recursos e autorizações

1. **Autorização do cluster da UFRGS para tráfego de ataque contido.** Varreduras de um único IP e inundações de
   baixa taxa (2.000 pps), só entre *pods* do *namespace* `leonardobitzki`, com encerramento
   garantido (`timeout -k` no *wrapper* e `activeDeadlineSeconds` no *pod*) e limpeza ao fim de
   cada execução. É o pré-requisito principal, porque o cluster é compartilhado.
2. **Saída do cluster para o Docker Hub.** Verificada na F0. Se faltar ou houver limite de *pulls*,
   a alternativa é o registry do GitLab da UFRGS já usado em 21/09
   (`registry.cluster-ufrgs.example:5050/attackzoo`), com um *deploy token* de leitura.
3. **Memória.** Com os `requests` reduzidos, uma execução deve caber num nó com 3,5–5,5 GiB livres.
   Se o cluster da UFRGS preferir reservas formais, cerca de 4 GiB por nó durante as janelas de coleta.
4. **Posicionamento e privilégios.** `nodeSelector` por *hostname*, *pods* privilegiados (aceitos
   em *dry-run* em 04/12), criação de interfaces `vxlan` (F2) e `netem` (F3) dentro do próprio
   *pod*.

Não é preciso armazenamento persistente: cerca de 90 MB por execução, copiados para cá ao fim de
cada uma.

## 7. Cronograma

| Data | Entrega |
|---|---|
| 05–06/12 | Executor + F0; previsões da §5 fixadas |
| 07–09/12 | F1 (30 execuções) e análise com três braços |
| 09–11/12 | F2 (se viável); F3 se houver folga |
| 11–14/12 | Texto: Cap. 6 (método, uma frase), Cap. 7 QP4 ("Contêineres *versus* *cluster*" → três ambientes, coluna UFRGS na `tab:a7-estrat`), Cap. 8 (limitações e trabalhos futuros) |
| 15/12 | Corte de escopo: o que não estiver feito vira trabalho futuro |

## 8. Riscos

- **Limite do Docker Hub ou rede bloqueada:** mitigado pelo registry da UFRGS (§6.2).
- **Ataque que não encerra:** em 21/09, o SYN forjado ignorou o `timeout` no cluster da UFRGS. O *wrapper* do A7
  usa `timeout -k`; somam-se `activeDeadlineSeconds` e a limpeza por rótulo.
- **Janelas perdidas por atraso de agendamento:** o *wrapper* já pula e registra (`pulado`) ataques
  fora da janela; a execução é repetida.
- **Interferência de vizinhos no nó:** registra-se a carga do nó (`kubectl top`) antes e depois de
  cada execução. Pode afetar sobretudo P5 e as inundações.
- **VXLAN indisponível (F2):** a F2 vira trabalho futuro, com o resultado negativo da F0 registrado.

## 9. Registro de execução (05/12/2026)

- **Autorização:** uso do cluster em 05 e 06/12, informada pelo autor. Imagens pelo Docker Hub.
- **F0:** concluída (§5). A fumaça sem `NetworkPolicy` deu as mesmas contagens que a fumaça com ela.
  O SSH (1.195 contra 820) é um ataque de sessão, com dispersão típica, e as assinaturas que mudam
  também variam entre execuções do mesmo braço. A F1 roda com a política.
- **F1:** `rodar_braco_ufrgs.sh` (alvos no node02; atacantes no node04 ou no node02), iniciada às 09:38.
- **F2, decisões tomadas antes da coleta:**
  - **Imagens:** só `attack-arp-spoof:v0.1` estava publicada. As 3 de IPv6 foram publicadas como
    `v0.1`, a partir das imagens locais de 06/09. As 4 do yersinia (STP conf/tcn, CDP, DHCP) foram
    **reconstruídas do código atual**, com a correção do `stdin` do commit `cca6e17` (21/11), e
    publicadas como `v0.2`, por decisão do autor; as de 06/09 enviavam 0 ou 1 quadro por execução.
    Os dois braços usam as mesmas imagens. A F2 não se compara numericamente à campanha canônica.
  - **Enlace:** VXLAN por par, com a `eth0` do *pod* trocada pelo enlace (`executar_ufrgs_l2.py`).
    Teste com ARP: os quadros atravessam e o alvo responde.
  - **Posicionamento: só no mesmo nó (node01).** As inundações reconstruídas chegam a cerca de 80
    mil quadros/s (teste local: 252.666 BPDUs e 176.954 DHCP em 3 s), muito acima dos 2.000 pps
    descritos na §6.1. No mesmo nó, o tráfego VXLAN não sai do nó. Teste no cluster da UFRGS: 133.156 BPDUs no
    alvo.
  - **Um YAML por ataque:** no Docker, os pares dividem a mesma bridge, e as inundações de um ataque
    esgotariam o teto de captura (`-c 1000000`) dos outros. Os YAMLs são gerados por
    `ufrgs_gerar_l2.py --um-por-yaml`, com duração de 50 s cada.
- **F3:** `executar_ufrgs_netem.py`, com `netem` de RTT/2 na saída da `eth0` de cada *pod*. No A6, o
  atraso foi aplicado na veth do lado do hospedeiro, que não é acessível aqui. A F3 roda no node03,
  no mesmo nó, intercalando 0 e 30 ms, 5 rodadas, em paralelo à F1 e à F2, em nós diferentes. A
  primeira tentativa foi interrompida aos 2 minutos, sem coleta, porque os nomes de *pod* coincidiam
  com os da F1 (mesmo YAML). Os *pods* da F3 passaram a usar o prefixo `n-`.
