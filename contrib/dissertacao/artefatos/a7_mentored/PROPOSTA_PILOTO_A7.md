# A7 — Proposta do piloto no MENTORED (Frente A / QP4)

_Escrito para: autor + orientadores. Proposta de 24/11/2026; **aprovada pelo autor em 24/11/2026**.
Prazo de congelamento estendido de 30/11 para **06/12/2026**._

## 1. Objetivo

Testar com medições em WAN real as previsões do **envelope de transferência do A6**
(`artefatos/a6_sensibilidade/A6_RESULTADO.md`), que foram obtidas com emulação `tc/netem`:

1. a detecção por assinatura é robusta à degradação (A6: 6/6 ataques, 8/8 células, 3 motores);
2. a fidelidade de captura depende do mecanismo do ataque: request-response cai com o RTT,
   floods de pacote pequeno são insensíveis e ataques de sessão aumentam o volume;
3. o IAT de fluxos request-response acompanha o RTT (D1 §2.3).

Só o ambiente muda: em vez de netem numa bridge Docker, enlaces reais entre sítios da RNP.
Os ataques, as imagens, os parâmetros, a ferramenta de captura e os motores IDS são os mesmos do A6.

## 2. Por que é viável agora

- **Quatro execuções de validação no portal funcionaram** (451–454, 24/11): conectividade,
  `dos_http_simple`, SYN via hping3 e cenário DVWA. Ver `README.md` e o guia.
- **RTTs reais medidos (handshake TCP):** ids-rs↔ids-go **30,7–30,9 ms** (n = 533) e
  ids-mg↔ids-go **14,9 ms** (n = 37). O primeiro cai sobre a célula de 30 ms do A6. O segundo é
  um ponto intermediário que o A6 não emulou.
- **As imagens do A6 já estão publicadas** em `docker.io/leftredshift/*:v0.1` e são **bit a bit
  idênticas** às usadas no A6 (IDs de imagem conferidos). Isso vale para alvos, atacantes e
  `capture-sidecar`. **Exceção: `attack-icmp-flood`**, que existe localmente mas não foi publicada.
- **Nenhuma imagem nova precisa ser construída.** Todas têm `sh`/`sed`/`tr`/`date`, então um
  wrapper de uma linha no `args` do YAML espera o `/MENTORED_READY`, extrai o IP `eth0` do alvo do
  `/MENTORED_IP_LIST.json` e chama o entrypoint original com os mesmos argumentos do A6.

## 3. Subconjunto proposto: os 6 ataques do A6

| # | Ataque (catálogo) | Família | Na frente C (22)? | Mecanismo (A6) | Args / env (= A6) | Dur. A6 | Fidelidade A6 a 30 ms |
|---|---|---|---|---|---|---|---|
| 1 | `dos_syn_flood` | DoS | sim | orientado a taxa, pacote pequeno, **IP de origem forjado** | `IP 80`; `DURATION_S=15 RATE_PPS=2000` | 15 s | ~104% |
| 2 | `iot_coap_get_flood` | IoT | sim | request-response (UDP) | `IP 5683`; `DURATION_S=15 DELAY_MS=0` | 15 s | 25% |
| 3 | `recon_port_scanner_tcp` | Recon | sim | connect scan | `IP` | 30 s | ~100% |
| 4 | `recon_web_simple_scanner` | Recon/web | **não** | request-response (HTTP) | `IP 80` | 30 s | 6% |
| 5 | `bf_ssh` | Força bruta | sim | sessão/timeout | `IP 22` | 40 s | ~178% |
| 6 | `dos_icmp_flood` | DoS | sim | limitado por banda (1.200 B) | `IP`; `DURATION_S=15 RATE_PPS=2000` | 15 s | ~103% |

**Por que este recorte:**
- O A7 serve para **validar a emulação**. Só ataques com contraparte emulada permitem isso, e os
  6 do A6 são exatamente esses.
- O recorte cobre os quatro regimes que o A6 distinguiu (latência, banda, insensível, sessão) e
  4 das 7 famílias.
- 5 dos 6 estão entre os 22 ataques da frente C. Isso permite reaproveitar os extratores de fluxo
  (NTLFlowLyzer; `a6_fluxo_udp_coap.py` para CoAP) para o item 3 do objetivo.
- **`dos_syn_flood` entra como controle com resultado previsto.** O `sf.py` do attackzoo forja o IP
  de origem, e o Calico (CNI do MENTORED) descarta tráfego com origem forjada na saída do pod.
  Esperamos perto de zero pacotes no alvo, a mesma falha observada no A1. É uma diferença ambiental
  real (filtragem de ingresso, no espírito do BCP 38) que o netem não modela. A execução 453 já
  mostrou o contraste: o SYN do hping3 **sem** forjar origem chegou inteiro (2.915/2.916).

**Fora do piloto:**
- Ataques L2: o VXLAN do MENTORED é ponto a ponto por link; um segmento compartilhado exigiria
  `bridges`, e não há ponto A6 para comparar.
- `dos_fin/psh/rst_flood`: falha já conhecida do A1 (`ctstate INVALID`).
- `exf_dns_tunneling`: política de segurança.
- `dos_http_simple`: já validado nas execuções 452/454 com a imagem portada, mas sem ponto A6.

## 4. Desenho

**Três posicionamentos**, sempre com o alvo em `ids-go`:

| Posicionamento | RTT esperado | Papel |
|---|---|---|
| GO→GO | intra-sítio (≪ 1 ms, a medir) | **linha de base real** na mesma infraestrutura (equivale à célula 0 ms) |
| MG→GO | ~15 ms | ponto intermediário (teste do mecanismo) |
| RS→GO | ~31 ms | **comparação direta com a célula 30 ms / sem limite do A6** |

**Uma execução equivale a uma repetição dos 6 ataques.** Cada ataque tem seu próprio par de
node-actors: alvo com 2 containers (servidor + `capture-sidecar`) e atacante. As capturas não se
misturam. Os ataques são escalonados no tempo para não competirem pelo enlace:

| Janela (t0 = fim do aquecimento) | Ataque | Teto (dur + 10 s, como no A6) |
|---|---|---|
| t0+20 s | syn_flood | 25 s |
| t0+50 s | coap_get_flood | 25 s |
| t0+80 s | port_scanner_tcp | 40 s |
| t0+125 s | web_simple_scanner | 40 s |
| t0+170 s | ssh_bruteforce | 50 s |
| t0+225 s | icmp_flood | 25 s |

- Duração na UI: **280 s**. São 12 node-actors e 18 containers, abaixo da cota de pods.
- **5 repetições por posicionamento, 15 execuções** (cerca de 5 min cada), como as 5 repetições da
  campanha canônica. O A6 usou 2. O núcleo são as 3 primeiras rodadas (9 execuções); as rodadas
  4–5 entram se o prazo de 06/12 permitir.
- **Ordem intercalada** (GO→GO, RS→GO, MG→GO, e repete) para não confundir posicionamento com
  horário do dia ou carga da rede.
- **Captura:** `capture-sidecar` (o mesmo `tcpdump -i eth0 -U` do A6) como segundo container no
  pod do alvo, gravando em `/app/results` (coletado no download). Enquadramento Ethernet.
- **Rótulo:** o wrapper registra o instante de início (stdout e `/app/results/a7_marcas.txt`).
  A janela de análise é \[início, início + dur + 10 s\], filtrada pelo IP do atacante.

## 5. Previsões a confrontar (falsificáveis)

**H1 (detecção).** Os 5 ataques sem origem forjada são detectados pelos 3 motores GT v1 em todos
os posicionamentos, como no A6 (0/48 quebras).

**H2 (fidelidade por mecanismo).** A retenção é medida como pacotes no posicionamento ÷ pacotes em GO→GO.

| Ataque | Previsão RS→GO (31 ms) | Previsão MG→GO (15 ms) | Base da previsão |
|---|---|---|---|
| coap_get_flood | **~24%** | **~40%** | modelo request-response, abaixo |
| web_simple_scanner | **~6%** | **~11%** | idem |
| port_scanner_tcp | ~100% | ~100% | insensível no A6 |
| icmp_flood | ~100% | ~100% | sensível só à banda; o enlace real não limita a ~20 Mbit/s |
| ssh_bruteforce | ≥100% | ≥100% | sessão: o A6 mediu 123–187% (ruidoso) |
| syn_flood (controle) | ~0% | ~0% | Calico descarta origem forjada |

*Modelo request-response:* numa janela fixa, as operações concluídas são ∝ 1/(RTT + c), logo a
retenção ≈ (r₀ + c)/(RTT + c), com r₀ = RTT da linha de base. Ajustado no ponto de 30 ms do A6, o
modelo dá **c ≈ 10 ms (CoAP)** e **c ≈ 1,9 ms (varredura web)**. Ele **acerta o ponto de 170 ms do
A6 fora do ajuste** (CoAP: previsto 5,6%, medido 5%; web: 1,1% contra 1%). A previsão final usa
o r₀ medido em GO→GO.

**H3 (temporização, D1 §2.3).** O IAT forward por fluxo de CoAP e da varredura web fica em torno
do RTT do posicionamento (~15 ms e ~31 ms). Floods e varreduras de 1 pacote ficam invariantes.

**H4 (controle).** `syn_flood` com origem forjada não chega ao alvo, logo não há detecção.

**Leitura.** Se H1–H3 se confirmarem, o envelope do A6 passa a ter validação externa em WAN real
para estes mecanismos. Uma divergência sistemática, por exemplo retenção real bem acima da prevista,
indicaria que o netem é pessimista e delimitaria a validade da emulação. Os dois resultados respondem à QP4.

## 6. Plano até o congelamento (06/12)

| Quando | O quê | Quem | Estado |
|---|---|---|---|
| 24/11 | Publicar `attack-icmp-flood:v0.1` (só `tag` + `push` da imagem local do A6, sem rebuild) | Claude | **feito** (digest `sha256:2907a042…` = ID local) |
| 24/11 | Gerador dos YAMLs (`a7_gerar_yamls.py` → `experimentos-piloto/`) + validação no simulador | Claude | **feito** |
| a partir de 25/11 | **1ª execução = GO→GO rep. 1**, que também serve de *smoke*: valida a injeção do `/MENTORED_IP_LIST.json` em containers sem `entry.sh`, o 2º container de captura, UDP (CoAP), `resources` e o descarte da origem forjada | autor (portal) | |
| 25–30/11 | As demais execuções, em ordem intercalada; pacotes em `execucoes/piloto/` | autor (portal) | |
| em paralelo | `a7_analise.py` (reaproveita `a6_driver.run_engine` e os extratores de fluxo do A6/D1) → `A7_RESULTADO.md` | Claude | |
| até 06/12 | Texto: estado do A7 no Cap. 6, parágrafo da QP4 no Cap. 7, Cap. 8 | autor + Claude | |

O A7 **não altera pipeline, regras nem imagens**: reaproveita os artefatos congelados do A6/B5.
Por isso é compatível com o congelamento como coleta e análise.

## 7. Riscos e contingências

| Risco | Contingência |
|---|---|
| ~~`/MENTORED_*` não são injetados em containers sem `entry.sh`~~ | **Resolvido (exec. 455):** são injetados em todos os containers; os 6 wrappers atacaram nas janelas |
| ~~O portal rejeita 2 containers por node-actor~~ | **Resolvido (exec. 455):** aceita, e o `tcpdump` do 2º container rodou no netns do alvo. Atenção: `persistent_volume_path` precisa de uma entrada por container, senão o 2º não é coletado (corrigido no gerador) |
| `icmp_flood` a 2.000 pps × 1.242 B ≈ **20 Mbit/s por 15 s** entre sítios | O autor tem aval do MENTORED para os experimentos. As restrições são RAM total e garantia de encerramento, atendidas pelas salvaguardas da §8 |
| Variabilidade da rede compartilhada | 3 repetições e RTT medido por execução (handshakes no próprio pcap) |
| Volume: ~75 MB de pcap de ICMP por execução, ~0,7 GB no total | `execucoes/` fica fora do git; guardar uma cópia fora da máquina |
| O tempo não fecha até 06/12 | Ficar nas 3 primeiras rodadas (9 execuções); no limite, só RS→GO e GO→GO (6). Mantém H1, H2 a 30 ms e H4 |

## 8. Salvaguardas: RAM e encerramento garantido

Pedido do autor (24/11): limitar o uso total de RAM e não deixar nenhum experimento sem
encerramento automático. Implementado em `a7_gerar_yamls.py` e verificado localmente:

| Salvaguarda | Como | Verificação |
|---|---|---|
| Ataque limitado no tempo | `timeout -k 5 <dur+10>` em volta do entrypoint original (mesmo teto do `a6_driver`) | simulação: os 6 terminaram sozinhos (rc 0/124/143) |
| Ataque nunca repete | depois do ataque o container **dorme** em vez de sair (um container que sai seria reiniciado pelo Kubernetes) e há uma marca de idempotência em `/app/results/a7_marcas.txt` | teste: container reiniciado após o ataque registrou "já executado" e não atacou |
| Ataque fora de hora não roda | se o container chega à janela com mais de 20 s de atraso, o ataque é pulado e registrado | teste: container 80 s atrasado → "PULADO", nenhum processo de ataque |
| Alvo inexistente não roda | IP do alvo vazio → pulado | lógica do wrapper |
| Captura com teto | `tcpdump -c 1000000` | — |
| RAM | todo container com `requests`/`limits` (512 MiB; servidores 1 GiB; CPU ≤ 1). Teto total por execução: 12 GiB | simulação: **soma dos picos = 581 MiB** em 18 containers; maior pico 96 MiB |
| Execução inteira | termina pela duração definida na UI (280 s) | comportamento do portal (execuções 451–454) |

**Achado durante a validação (afeta a leitura do A6).** Na imagem `attack-syn-flood`, o `sh` (busybox)
faz `exec` do `timeout`, que faz `exec` do `python3 sf.py`. O python vira o **PID 1 do container** e
ignora o SIGTERM do `timeout`. Rodada sozinha, a imagem **não termina** (reproduzido: continuava
ativa após 3 min com `DURATION_S=5`). No A6, quem encerrava o syn era o `docker rm -f` do driver em
dur+10, então o syn rodou cerca de **25 s, e não 15 s** (6.630 pacotes ÷ 25 s ≈ 265 pps; A7 simulado:
3.831 ÷ 15 s ≈ 255 pps, mesma taxa). Os outros 5 ataques não são afetados (o ICMP usa o `timeout` do
coreutils, o CoAP controla a duração internamente, ssh/scan/web têm o mesmo teto nos dois casos), e
as contagens simuladas batem com o A6. No A7 o wrapper é o PID 1, então o `DURATION_S` é respeitado e
o `timeout -k 5` garante SIGKILL. O syn passa a ser comparado ao A6 por **taxa (pps)**, coluna
`pps_janela` de `a7_analise.py`.

## 9. Extensão: 4º ponto de RTT, RS→PE (registrada em 25/11/2026, ANTES da coleta)

**Motivação.** O piloto cobriu RTT ≈ 0, 14 e 31 ms; entre 31 e 170 ms só havia emulação. O maior RTT
publicado entre as regiões disponíveis (RS, GO, MG, PE, RN) é **RS–PE, 68 ms** (RS–RN: 62 ms).

**Desenho.** O mesmo das 15 execuções (imagens, parâmetros, janelas, captura, motores, salvaguardas),
mudando só o posicionamento: **alvo em PE**. Como a retenção é medida contra o mesmo alvo sem enlace
longo, entra uma nova linha de base **PE-PE** (mesmo sítio). Definições `experimentos-piloto/a7-pe-pe.yaml`
e `a7-rs-pe.yaml`; as três anteriores ficaram byte a byte idênticas. São **5 rodadas intercaladas**
(PE-PE, RS-PE), 10 execuções de 280 s.

**Previsões (modelos fixados; nenhum parâmetro será reajustado com estes dados).** A retenção é avaliada
com o RTT medido em cada execução. Valores ao RTT publicado, 68 ms, com faixa para 60–75 ms:

| Grandeza | Previsão @ 68 ms | Faixa 60–75 ms | Origem |
|---|---|---|---|
| Retenção CoAP | **10,9%** | 12,3–9,9% | modelo mecânico min(1, D/(N·(RTT+s))), D = 15 s, N = 2000, s = 0,78 ms |
| (idem, modelo registrado na proposta original) | 12,9% | 14,3–11,8% | (r₀ + c)/(RTT + c), c = 10 ms |
| Retenção varredura web | **2,8%** | 3,2–2,5% | (r₀ + c)/(RTT + c), c = 1,915 ms |
| IAT forward CoAP | **≈ RTT + 1,5 ms** (~70 ms) | — | A7: 14,7 ms a 13,4; 32,2 ms a 30,7 |
| IAT por fluxo, varredura web (NTLFlowLyzer) | entre 0,7×RTT e 1,0×RTT (~48–68 ms) | — | A6/A7: 0,71–0,96×RTT |
| ICMP, port scan | ~100% | — | insensíveis ao RTT |
| SSH | ~100%, com dispersão (78–130% no piloto) | — | sem efeito robusto do RTT |
| SYN com origem forjada | 0 pacotes | — | anti-spoofing do Calico |
| Detecção (3 motores) | 5/5 ataques que alcançam o alvo | — | H1 |
| RTT RS–PE medido | próximo dos 68 ms publicados (GO–RS medido = 30,8 contra 34 publicados) | — | perfil A4 |

**Critério de leitura.** A previsão da retenção se confirma se o erro mediano for ≤ 2 pontos percentuais
(o desempenho do modelo nas 8 rodadas típicas do piloto). Se o modelo mecânico errar mais, ele está
incompleto para RTTs maiores (por exemplo, por timeout ou retransmissão no cliente CoAP).

## 10. Extensão: subconjunto estratificado, contêineres × cluster (A2/A3), registrada em 25/11/2026 ANTES da coleta

**Pergunta.** A orquestração em cluster (Kubernetes/Calico, MENTORED, mesmo sítio, sem latência
adicional) altera o que se captura e se detecta, em relação à composição de contêineres num hospedeiro
único? Esta é a comparação A2/A3 do plano, que a §8 do resultado só antecipou para 6 ataques.

**Desenho: o mesmo YAML nos dois braços.** Os pcaps da campanha canônica não servem de linha de base:
lá o atacante alcançava o alvo pelo loopback do hospedeiro, por porta publicada, e a captura usava filtro
BPF. O braço Docker é, por isso, o **mesmo ExperimentDefinition executado em `simular_mentored.py`**:
mesmas imagens, wrapper, janelas, captura no netns do alvo e motores. Só muda o ambiente. São 5
repetições por braço.
- **Ataques novos (10):** recon_smb_enum, recon_port_scanner_os, web_sql_injection, web_dir_enumeration,
  bf_telnet (grupo A); dos_udp_flood, dos_http_slowloris, dos_fin_flood (controle), iot_mqtt_bruteforce,
  iot_mqtt_publisher (grupo B). Argumentos iguais aos manifestos do A1; inundações a 2.000 pps.
- **Mais os 6 do piloto:** o GO-GO já coletado contra 5 repetições do `a7-go-go.yaml` no simulador
  (substitui a comparação com a linha de base do A6, que tinha 2 repetições).
- **Cobertura:** 16 ataques de 5 das 7 famílias, que foram as viáveis. Excluídos, com motivo: camada 2
  (exige domínio de difusão); exf_dns_tunneling (política); exf_icmp_tunnel (defeito do catálogo, 0
  pacotes ICMP já no A1); recon_snmp_scanner (o entrypoint fixa `TARGET=192.168.0.0/24` e varreria uma
  rede compartilhada; é também defeito do catálogo); recon_ping_sweep/arp_scan (varrem sub-rede).
- **Imagens:** as 13 novas foram publicadas em 25/11 por `tag` + `push` das imagens locais da campanha
  (digest = ID local, conferido); http-server e capture-sidecar já estavam.
- **Execução no MENTORED:** `a7-estrat-a-go-go.yaml` e `a7-estrat-b-go-go.yaml`, 240 s cada, 5 rodadas
  intercaladas (A, B), 10 execuções.

**Expectativas (registradas antes):**
- **H5, captura.** Ataques sem dependência de adjacência L2 nem de origem forjada têm captura equivalente
  (razão k8s/Docker de 0,9 a 1,1, sem diferença significativa após Holm). Exceções esperadas: força bruta
  (telnet, MQTT), cujo volume depende do ritmo do servidor, como no SSH (17–21 contra 17 conexões); e a
  varredura de SO (`nmap -A`), em que a descoberta de host muda de ARP para sondas ICMP quando o alvo é
  roteado, como no port scan.
- **H6, detecção.** Mesmos disparos nos 3 motores quando o Docker dispara, com Jaccard alto. Exceção
  esperada: assinaturas de fingerprint de SO só no cluster para a varredura de SO.
- **Controle dos_fin_flood.** No A1 (minikube) o FIN sem conexão foi descartado por `ctstate INVALID`;
  a expectativa é descarte também no Calico (poucos ou nenhum pacote no alvo). Um resultado contrário
  mostraria que esse descarte depende do plugue de rede.

**Análise:** `a7_estrat_analise.py` (Mann–Whitney exato, Holm, Jaccard).
