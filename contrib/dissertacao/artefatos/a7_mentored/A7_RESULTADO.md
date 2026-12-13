# A7 — Resultado do piloto MENTORED (validação externa do envelope A6)

_Escrito para: autor + orientadores. Estado em 25/11/2026: **coleta e análise concluídas**
(5 rodadas × 3 posicionamentos = 15 execuções, 90 ataques analisados)._

Desenho e previsões registrados antes da coleta: `PROPOSTA_PILOTO_A7.md` (24/11). Dados:
`a7_resultados.csv` (por ataque × execução), `a7_resumo.csv` (por célula) e `a7_fluxo_web.csv`
(fluxos NTLFlowLyzer). Scripts: `a7_analise.py`, `a7_fluxo_web_ntl.py`.

## 1. Execuções e rede medida

| Posicionamento | Execuções (rodadas 1–5) | RTT por handshake TCP, mediana [mín–máx] |
|---|---|---|
| GO-GO (linha de base real) | 456, 460, 463, 466, 469 | 0,03 ms [0,03–0,2] |
| MG-GO | 458, 462, 465, 468, 471 | **13,7 ms** [13,4–38,6]¹ |
| RS-GO | 457, 461, 464, 467, 470 | **30,8 ms** [30,6–31,9] |

Ordem intercalada GO→RS→MG em cada rodada. Os 90 ataques começaram exatamente nas janelas
programadas, e nenhum foi pulado ou repetido. A execução 455 (smoke) foi excluída (sem capturas).

¹ A rodada 5 de MG teve um aumento transitório de RTT: o port scan mediu 38,6 ms, enquanto o ssh e
a web, na mesma execução, mediram 13,7. É variabilidade real da rede compartilhada (ver §3).

## 2. H1: detecção é robusta ao WAN real — confirmada

Os 3 motores GT v1 (mesmas imagens de B5/A6) detectaram os **5 ataques sem origem forjada em
75/75 casos cada** (5 ataques × 3 posicionamentos × 5 rodadas). O critério é assinaturas ∩ S0, com
S0 = assinaturas do baseline do A6, como no A6. A previsão do A6 (0/48 quebras de detecção sob
degradação) se mantém no WAN real.

## 3. H2: fidelidade de captura por mecanismo — confirmada

Retenção = pacotes no alvo ÷ pacotes no GO-GO **da mesma rodada**. Valores: mediana [mín–máx] em 5 rodadas.

| Ataque | Mecanismo (A6) | MG-GO | RS-GO | Previsto MG / RS² | A6 @ 30 ms |
|---|---|---|---|---|---|
| coap_get_flood | request-response | **50%** [37–51] | **24%** [23–24] | 42% / 25% | 25% |
| web_simple_scanner | request-response | **11%** [10–11] | **5%** [5–6] | 13% / 6% | 6% |
| icmp_flood | limitado por banda | 101% [100–101] | 102% [100–102] | ~100% | 103% |
| port_scanner_tcp | connect scan | 100% [100–101] | 100% [100–100] | ~100% | 100% |
| ssh_bruteforce | sessão | 101% [78–130] | 95% [84–100] | ≥100% | **178%** |

² Previsões registradas na proposta, pelo modelo de um parâmetro ajustado no A6
(retenção ≈ (r₀ + c)/(RTT + c)).

**Request-response: o A6 previu o WAN real.** Em RS-GO, o erro da previsão por rodada fica entre
−0,4 e −1,3 ponto percentual (CoAP e web). Na web em MG-GO, entre −1,3 e −2,2. O modelo
registrado **subestima o CoAP em MG-GO** (+9 pontos na mediana).

**O desvio do CoAP aponta o mecanismo exato.** O cliente CoAP envia N = 2000 requisições
sequenciais com teto de D = 15 s. Na LAN termina pela contagem (2 s); na WAN, pelo tempo. Logo,
**retenção = min(1, D / (N · (RTT + s)))**, com s = 0,78 ms (tempo de serviço e cliente medido no
GO-GO). **Esse modelo não tem parâmetro ajustado** e:
- explica o A6 (30 ms: previsto 24,4%, medido 25%; 170 ms: 4,4% contra 5%);
- explica 8 das 10 rodadas WAN do A7 com erro ≤ 2 pontos;
- nas outras 2 (468 e 471), o IAT do próprio CoAP mostra que a rede estava mais lenta no minuto do
  CoAP do que no handshake usado como RTT; com o IAT do ataque, a retenção bate exatamente
  (37,2% previsto contra 37% medido na 471).

**ICMP e port scan: insensíveis ao RTT**, como no A6. No ICMP, o enlace real não limita os
~20 Mbit/s, então não aparece o efeito de banda que o A6 só produziu com 1–10 Mbit emulados.

**SSH: o aumento do A6 não se reproduz.** O A6 mediu 123–187% sob latência e atribuiu a timeouts e
retransmissões. No WAN real, a mediana fica em ~100% (101% e 95%), com dispersão grande entre
rodadas (78–130%), e até o GO-GO varia de 607 a 782 pacotes. O volume do hydra é ruidoso por natureza.
**Conclusão: o "aumento sob latência" do A6 (2 repetições) não é um efeito robusto.** Com 5
repetições, o volume do SSH não depende do RTT dentro da sua variabilidade.

## 4. H3: temporização de fluxo acompanha o RTT — confirmada, com equivalência numérica ao netem

| Métrica | GO-GO | MG-GO | RS-GO | A6 0 ms | A6 30 ms |
|---|---|---|---|---|---|
| CoAP: IAT forward (1 fluxo UDP), mediana | 0,8 ms | 15,1 ms | 32,2 ms | 0,41 ms³ | 30,5 ms³ |
| Web: nº de fluxos (NTLFlowLyzer) | **982** | 95 | **71** | **982** | **71** |
| Web: IAT forward por fluxo (NTLFlowLyzer)⁴ | 0,61 ms | 11,9 ms | **22,3 ms** | 0,34 ms | **21,4 ms** |

³ D1 §2.3 (`bloco_d/D1_MEDICAO_FLUXO.md`). ⁴ Mesmo extrator, venv e configuração da trilha C/D1, e
mesma agregação (média de `fwd_packets_IAT_mean` nos fluxos com ≥ 2 pacotes forward, sem o
sentinela). Ela reproduz exatamente os números do D1 sobre as capturas do A6.

**Na WAN real a 30,7 ms, a varredura web gera o mesmo número de fluxos que o netem a 30 ms (71) e
IAT por fluxo a 4% do emulado.** O risco de transferência de atributos de temporização para
ataques request-response, medido no D1 sob emulação, se confirma em rede real, e com a mesma
magnitude.

## 5. H4: origem forjada não atravessa a infraestrutura real — confirmada

O `syn_flood` do AttackZoo (origem forjada) entregou **0 ou 1 pacote** ao alvo em todas as 15
execuções, inclusive intra-sítio (GO-GO), e **0/15 detecções**. No A6 o mesmo ataque entregava ~100%.
O Calico, CNI do MENTORED, descarta na saída do pod o tráfego com IP de origem que não pertence a
ele (anti-spoofing, no espírito do BCP 38). Isso confirma a falha do mesmo ataque no A1. O SYN do
hping3 **sem** forjar origem chegou inteiro (2.915/2.916, execução 453).

## 6. Leitura para a QP4

1. **O envelope A6 tem validação externa** para os mecanismos testados. Detecção robusta (H1),
   retenção request-response (H2, erro ~1 ponto a 30 ms), insensibilidade de floods e scans (H2) e
   temporização de fluxo (H3: mesmos fluxos e IAT a 4%) se reproduzem em enlaces reais entre sítios da RNP.
2. **A emulação acerta a física do enlace, mas não modela a política da infraestrutura.** Ataques
   com origem forjada são inviáveis numa infraestrutura com anti-spoofing (H4). O testbed local
   superestima o alcance dessa classe de ataque, e o netem não captura isso.
3. **Uma leitura do A6 precisa ser corrigida:** o aumento de volume do SSH sob latência não é
   robusto; com 5 repetições, o volume é ruidoso e não depende do RTT.
4. **Escopo:** 6 ataques, 3 posicionamentos (≈0, 14 e 31 ms), um alvo (ids-go), 5 repetições,
   um cluster. Latências maiores (como os 170 ms do A6) e outras famílias ficam fora.

## 7. Notas metodológicas (achados durante o A7)

1. **`Notice::ACTION_LOG` não é detecção.** O token é a ação do notice do Zeek e aparece até em
   janela vazia. Estava no S0 de todos os ataques e foi removido (`a7_analise.tipos`). No A6 isso
   afetou 1 de 96 linhas (uma repetição falha, com 21 pacotes) sem mudar o veredito da célula.
2. **syn_flood no A6 rodou ~25 s, e não 15 s** (o `sf.py` vira PID 1 e ignora o SIGTERM). As
   retenções relativas do A6 não mudam.
3. **`persistent_volume_path` é posicional** (uma entrada por container); custou a execução 455.
4. **O NTLFlowLyzer só lê pcap (libpcap)**: janelas em pcapng dão 0 fluxos sem erro. O script
   converte com `editcap -F pcap`.
5. **Reordenação RST/ACK** (execução 462, port scan) impediu o RTT pelo handshake nessa janela. O
   RTT da rodada vem do ssh e da web da mesma execução.

## 8. Contêineres × cluster Kubernetes: evidência parcial para A2/A3 (verificado em 25/11)

A linha de base GO-GO do A7 roda as **mesmas imagens com os mesmos parâmetros** da linha de base do A6
(0 ms, sem limite), mas noutro ambiente de execução. A6: composição de contêineres num hospedeiro
único, bridge Docker, 2 repetições. A7: cluster Kubernetes do MENTORED, rede Calico, mesmo sítio,
5 repetições. Nenhum dos dois tem latência adicional, então a comparação isola, em parte, o ambiente
de orquestração.

| Ataque | Docker (2 reps) | Kubernetes GO-GO, mediana [mín–máx] | Dif. | Detecção (3 motores) | Assinaturas |
|---|---|---|---|---|---|
| coap_get_flood | 4.011 / 4.012 | 4.004 [4.004–4.004] | −0,2% | 2/2 e 5/5 | Snort: 2 SIDs a mais no Docker (CoAP exhaustion/fuzz, sensíveis a limiar) |
| web_simple_scanner | 48.012 / 48.013 | 48.003 [48.001–48.012] | −0,0% | 2/2 e 5/5 | Snort/Zeek: 1 tipo a mais no Docker (DoS HTTP; SYN flood) |
| port_scanner_tcp | 2.015 / 2.014 | 2.015 [2.014–2.015] | +0,0% | 2/2 e 5/5 | **3 tipos só no Kubernetes, 5/5** (fingerprint de SO por ICMP timestamp) |
| icmp_flood | 53.972 / 54.463 | 51.165 [51.103–51.332] | −5,6% | 2/2 e 5/5 | idênticas |
| ssh_bruteforce | 599 / 598 | 666 [607–782] | +11,3% | 2/2 e 5/5 | Zeek: PSH flood em 1/5 no Kubernetes |
| syn_flood (origem forjada) | 6.630 / 6.900 | 1 [0–1] | −100% | 2/2 e **0/5** | — |

**Causas verificadas nos pcaps:**
- **ICMP:** 100% das requisições foram respondidas nos dois ambientes (sem perda). A diferença está na
  **taxa do emissor**: 1.798 req/s no Docker contra ~1.708 req/s no pod (alvo nominal 2.000 req/s;
  nenhum dos dois o atinge). É desempenho do hospedeiro/pod (limite de 1 CPU), e não captura.
- **SSH:** o hydra abriu **17 conexões nas 2 repetições Docker e 17 a 21 no cluster** na mesma janela
  de 50 s. O volume maior vem de mais tentativas (ritmo do ataque contra o servidor), e não de captura.
- **Port scan:** no Docker o alvo está no mesmo segmento L2, e o nmap (root) descobre o host por **ARP**
  (7 quadros, nenhuma sonda ICMP). No Calico o alvo é roteado (/32), e o nmap usa **ICMP echo + ICMP
  timestamp + SYN/443**. O ICMP timestamp dispara as regras de fingerprint de SO (Snort 9220010,
  Suricata 2910010, Zeek `PortScan::OS_Fingerprint`) em todas as execuções do cluster. **O ambiente
  alterou o tráfego do próprio ataque, e não o da rede.**
- **SYN forjado:** barrado pelo anti-spoofing do Calico (§5).

**Leitura:** em três ataques a orquestração preserva a captura (≤ 0,2%) e, nos cinco que alcançam o
alvo, a detecção. As diferenças têm causa identificada: desempenho do emissor, ritmo de um ataque de
sessão, comportamento de descoberta de uma ferramenta que depende da adjacência L2, e filtragem de
origem forjada. **Limites:** são seis ataques, 5 repetições contra 2, sem teste estatístico formal, e a
comparação confunde orquestração com hardware dos hospedeiros. O A2/A3 (subconjunto estratificado
com comparação estatística) continua em aberto; isto é evidência parcial.

## 9. Extensão: 4º ponto de RTT, RS→PE (coletado em 26/11; previsões registradas em 25/11)

Execuções: PE-PE (linha de base) 473, 475, 481, 494, 495; RS-PE 474, 476, 480, 496, 497. Todos os 60 ataques
começaram nas janelas, e as capturas foram todas coletadas.

**RTT medido RS↔PE: 52,8 ms** (mediana; faixa 51,9–57,0), e não os 68 ms publicados. A expectativa registrada
("próximo dos 68 ms") **não se confirmou**: a matriz da Rede Ipê superestima este par em ~22%. Com os três pares
medidos (GO–MG 13,7 contra 13; GO–RS 30,8 contra 34; RS–PE 52,8 contra 68 ms), o perfil publicado acerta pares
próximos e superestima os longos, o que torna o perfil adotado na emulação *conservador* (latências iguais ou
maiores que as reais). Como registrado na §9 da proposta, as previsões são confrontadas no RTT **medido** de cada
execução.

| Grandeza | Previsto (no RTT medido) | Medido (mediana [mín–máx]) | Veredito |
|---|---|---|---|
| Retenção CoAP, modelo mecânico | 14,0% (13,1–14,2% por execução) | **14% [13–14]**; erro por execução +0,0 ponto (−0,0 a +0,2) | **confirmada** |
| (modelo registrado na proposta original, c = 10 ms) | 16% | 14% | erro de −2 pontos |
| Retenção varredura web | 3,6% | **3% [3–3]**; erro −0,4 ponto | **confirmada** |
| IAT forward CoAP | ≈ RTT + 1,5 ms | 54,1 ms com RTT de 52,8 ms (RTT + 1,3) | confirmada |
| IAT por fluxo web (NTLFlowLyzer) | 0,7–1,0 × RTT | **51,6 ms ≈ 0,98 × RTT**, com ~21 fluxos (982 em PE-PE) | confirmada |
| ICMP / port scan | ~100% | 102% / 100% | confirmada |
| SSH | ~100%, ruidoso | 98% [95–110] | confirmada |
| SYN com origem forjada | 0 pacotes | 0–1 pacote, sem detecção | confirmada |
| Detecção (3 motores) | 5/5 | 5/5 em todas as execuções | confirmada |

**Leitura.** No único ponto genuinamente fora da amostra (o modelo foi fixado antes desta coleta), o modelo
mecânico do CoAP acertou a retenção com erro mediano de **0,0 ponto percentual** em cinco execuções, inclusive
na que teve RTT de 56,5 ms (previsto e medido: 13,1%). A curva de retenção × RTT fica coberta com
dados reais em 0, 14, 31 e 53 ms, e a emulação só é necessária acima disso. O IAT por fluxo da varredura web
seguiu o RTT também a 53 ms. A linha de base PE-PE reproduziu a GO-GO (CoAP 4.004, web 48.012, port scan 2.015
pacotes), o que indica que a infraestrutura de sítios diferentes não muda a linha de base.

## 10. Estratificado: contêineres × cluster Kubernetes (A2/A3), 16 ataques, 5 × 5 repetições

Coletado em 26/11 (k8s: 498–508; Docker: `execucoes/braco_docker/`, o mesmo YAML no simulador local).
Desenho e expectativas registrados antes (proposta §10). Dados: `a7_estrat_resultados.csv` e
`a7_estrat_resumo.csv`. Todos os 160 ataques (16 × 5 × 2 braços) começaram nas janelas.

| Ataque | Docker, mediana [mín–máx] | Kubernetes | Razão k8s/Docker | Detecção (s/su/z) | Leitura |
|---|---|---|---|---|---|
| recon_smb_enum | 560 [559–561] | 563 [562–563] | 1,005 | 5/5 nos dois* | equivalente |
| recon_port_scanner_os | 2.413 [2.388–2.413] | 2.559 [2.558–2.559] | 1,061 | 5/5 nos dois (Jaccard 0,55–0,69) | equivalente; assinaturas mudam (descoberta ICMP no cluster), **como previsto** |
| recon_port_scanner_tcp | 2.009 [2.008–2.009] | 2.015 [2.014–2.015] | 1,003 | 5/5 (Jaccard 0,83–0,89) | idem |
| recon_web_simple_scanner | 48.000 [47.998–48.001] | 48.003 [48.001–48.012] | 1,000 | 5/5 | equivalente |
| web_sql_injection | 1.074 [1.024–1.178] | 1.072 [1.067–1.094] | 0,998 | 5/5 | equivalente |
| **web_dir_enumeration** | 140.436 [133.728–145.514] | 96.541 [93.518–100.369] | **0,687** | 5/5 | **fora da margem** (ver abaixo) |
| bf_telnet | 2.168 [1.986–2.284] | 2.132 [2.128–2.143] | 0,983 | 5/5 (Jaccard 0,5 em s/su) | equivalente; **+ FP de DNS no cluster** (abaixo) |
| bf_ssh | 705 [567–722] | 666 [607–782] | 0,945 | 5/5 | equivalente (p = 1,0) |
| dos_icmp_flood | 54.631 [54.191–54.683] | 51.165 [51.103–51.332] | 0,937 | 5/5 | equivalente; taxa do emissor (1.708 contra ~1.800 req/s) |
| dos_udp_flood | 18.285 [17.811–18.362] | 17.160 [17.090–17.183] | 0,938 | su/z 5/5 (Snort 0/5 nos dois) | equivalente; mesma causa (1.710 contra 1.780–1.830 pkt/s) |
| dos_http_slowloris | 2.105 [2.105–2.105] | 2.104 [2.104–2.105] | 1,000 | 5/5 | equivalente |
| iot_coap_get_flood | 4.005 [4.004–4.005] | 4.004 [4.004–4.004] | 1,000 | 5/5 | equivalente |
| iot_mqtt_bruteforce | 2.524 [2.523–2.525] | 2.525 [2.524–2.527] | 1,000 | 5/5 | equivalente |
| iot_mqtt_publisher | 10.388 [10.376–10.398] | 10.668 [10.603–10.757] | 1,027 | 5/5 | equivalente |
| **dos_fin_flood** (controle) | 18.449 [18.387–18.471] | 0 [0–1] | 0 | 5/5 × **0/5** | descartado pelo Calico (`ctstate INVALID`), **como previsto** |
| **dos_syn_flood** (origem forjada) | 3.671 [2.488–3.872] | 1 [0–1] | 0 | 5/5 × **0/5** | descartado pelo Calico (anti-spoofing) |

\* No Zeek, recon_smb_enum não dispara em nenhum dos braços.

**H5, captura, confirmada.** 13 dos 14 ataques que alcançam o alvo ficam na margem registrada (0,9–1,1). Os
desvios de 6% (ICMP e UDP) vêm da taxa de envio do `hping3` no pod, sem perda. As exceções previstas (força bruta,
varredura de SO) também ficaram dentro da margem, e o SSH, comparado agora com o mesmo YAML em Docker
(5 repetições), não difere (p = 1,0). Isso corrige a leitura da §8, que comparava com a linha de base do A6
(2 repetições) e via +11%.
**Nota estatística:** com 16 testes e n = 5 por braço, o menor p exato (0,0079) vira 0,127 após Holm, então
nenhuma diferença poderia ser significativa corrigida. Ataques quase determinísticos dão p = 0,0079 com
diferenças desprezíveis (port scan: 2.009 contra 2.015 pacotes). Por isso o critério operante é a margem de
equivalência registrada, e não o teste.

**A exceção não prevista: web_dir_enumeration (−31%).** O `gobuster` usa um número fixo de requisições simultâneas
e é limitado pelo tempo (teto de 20 s). No cluster, o tempo de resposta do servidor é o dobro (mediana de
0,22–0,25 ms contra 0,11 ms), e o ataque faz ~33% menos requisições (42.884–46.140 contra 65.430–67.856). É o
**mesmo mecanismo request-response** da §3, em escala submilissegundo: um ataque limitado pelo tempo é sensível
ao tempo por requisição, inclusive à sobrecarga do caminho de rede do cluster. Os request-response que terminam
pela contagem (CoAP, varredura web simples) não são afetados.

**H6, detecção, confirmada.** Os disparos são idênticos (5/5 × 5/5) em todos os ataques que alcançam o alvo. Os
conjuntos de assinaturas mudam em dois casos explicáveis: (i) fingerprint de SO por ICMP no port scan e na
varredura de SO (descoberta de host roteada); (ii) **telnet: a regra institucional "DNS Tunneling: 5+
subdomínios" (Snort 1000039 / Suricata 1000019) dispara em 5/5 execuções no cluster.** O servidor telnet faz
consultas DNS reversas (PTR) sobre o IP do atacante ao DNS do cluster (32 consultas a
`163.7.50.10.in-addr.arpa`, com 6 rótulos), e o padrão `([a-zA-Z0-9-]+\.){5,}` casa qualquer PTR IPv4. **É um
falso positivo causado por tráfego benigno de infraestrutura**, invisível no Docker porque o DNS embutido
(127.0.0.11) responde dentro do contêiner, fora da interface capturada. **Implicação para a QP5:** o resultado de
0 falso positivo da B8 foi medido num ambiente em que o DNS do serviço não aparecia na captura. Em produção,
essa regra dispararia em qualquer consulta reversa.

**Controle e infraestrutura.** O FIN sem conexão (controle) e o SYN com origem forjada não chegam ao alvo no
cluster, confirmando no Calico o que o A1 viu no kindnet. São **políticas da infraestrutura** que o ambiente de
contêineres não aplica.

**Leitura para a QP4 (portabilidade).** Para 16 ataques de 5 famílias, a orquestração em cluster **preserva a
captura e a detecção**. As exceções são de três tipos, todos com mecanismo identificado: (a) **política** (FIN
inválido, origem forjada); (b) **tempo por requisição** em ataques limitados pelo tempo (gobuster); (c)
**comportamento da ferramenta ou do serviço** que depende do ambiente (descoberta de host por ARP ou ICMP; DNS
reverso do telnetd, que gera falso positivo). Ficam fora a camada 2, exf_dns_tunneling, exf_icmp_tunnel e
recon_snmp_scanner (proposta §10).
