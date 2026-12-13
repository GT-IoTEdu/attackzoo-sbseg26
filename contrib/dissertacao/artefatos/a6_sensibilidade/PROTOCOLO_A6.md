# A6 — Experimento de sensibilidade (latência × vazão) — protocolo (rascunho)

Fecha a cadeia **A4 (perfil RNP) → A5 (emulação `tc`/`netem`) → A6 (varredura de
sensibilidade)** da Frente A (QP4). Alimenta o **envelope de transferência** (A8) e a
convergência D1 (A6+B8+C5). _Escrito para: autor (decisão de escopo pendente antes de executar)._

## 0. Pergunta que A6 responde
Até que ponto a **detecção** de um ataque capturado no testbed (bridge Docker, LAN) **se
transfere** para condições de rede realistas (WAN nacional)? Isto é: como a detecção pelos 3
motores varia quando o caminho atacante↔alvo sofre **latência** (RTT da Rede Ipê/RNP) e
**limitação de vazão** (enlaces mais estreitos que o datacenter)? O resultado define o
**envelope** — a região (latência, vazão) em que o resultado do testbed permanece válido.

## 1. A4 — fecha o perfil de rede (níveis de RTT)
Da matriz 27×27 da Rede Ipê (`../a4_perfil_rede/latencias_rede_ipe.csv`; recorte de 15 PoPs do
cluster: mín 3 ms, mediana 30 ms, máx 99 ms; matriz completa máx 173 ms). Para a emulação o que
importa são **níveis representativos de RTT**, não a lista exata de PoPs — assim a divergência
"15 ícones no mapa × 12 capitais no texto" vira **nota de rodapé** (documentada), não bloqueio.
- **Níveis de latência propostos (RTT):** `LAN(0)` · `nacional_mediana(30 ms)` · `nacional_alta(80 ms)` · `extrema(170 ms)`.
  Justificativa: 30 = mediana do recorte; 80 ≈ pior par do recorte (PA–SC 79, PE/ES–PR 75); 170 ≈ máx da matriz completa (rota Norte).
- netem aplica `delay = RTT/2` em cada sentido (ida+volta = RTT). Jitter opcional de 2ª ordem (±10%).

## 2. A5 — emulação `tc`/`netem` calibrada (apparatus)
Host tem `tc` (iproute2 6.1.0) e `sch_netem` (kernel 6.8). **Isolamento obrigatório** (servidor
compartilhado no virtualizador — não degradar vizinhos): netem aplicado **apenas** a uma
**rede Docker dedicada** (bridge própria `a6-net`) ou a um par `veth` em netns isolado, **nunca**
na NIC do host. O `docker0` da campanha benigna não é tocado.
- **Latência:** `tc qdisc add dev <veth> root netem delay <RTT/2>ms`.
- **Vazão:** `tbf`/`netem rate` — `... netem delay Xms rate <R>mbit` (limita banda do enlace).
- **Calibração (curta, obrigatória antes do full):** para cada (RTT, R) medir RTT real (`ping`) e
  vazão real (`iperf3` entre 2 contêineres na `a6-net`) → confirmar que netem entrega o alvo
  (tolerância ±10%). Grava `calibracao_netem.csv`. Isto também responde ao **teto da bridge**
  pedido pela banca (Marcelo/Tiago): a curva vazão-alvo × vazão-medida mostra onde satura.

## 3. A6 — varredura de sensibilidade
**Mecanismo (recomendado = ataque ao vivo).** Para cada célula da grade: sobe alvo+atacante na
`a6-net` com netem aplicado, roda o ataque ao vivo (harness AttackZoo, mesmos clientes da
campanha), **captura** o tráfego degradado, e roda os **3 motores** (imagens GT casadas v1, as
mesmas de B5) sobre a captura. Mede-se detecção **sob condição de rede**, não só re-replay.
> Alternativa barata (replay offline das PCAPs B5 sob netem) foi considerada e **preterida**:
> atrasar pacotes já capturados quase não muda a detecção por assinatura; só perda por banda
> teria efeito. O ataque ao vivo é o que responde a transferabilidade (o comportamento/timing do
> ataque muda sob WAN). Ver decisão de escopo (§5).

**Grade (cartesiano):** `latência{4} × vazão{4} × ataques{subconjunto} × repetições × 3 motores`.
- **Vazão proposta:** `sem_limite` · `100 mbit` · `10 mbit` · `1 mbit`.
- **Subconjunto de ataques (sensíveis a timing/banda):** reutilizar o subconjunto estratificado já
  publicado (A1/A2, `leftredshift/`): priorizar floods (syn/icmp), brute-force (ssh), scan (tcp),
  e 1 IoT (coap-get-flood) — onde degradação de rede plausivelmente altera captura/detecção.
- **Métricas por célula:** (a) detecção confirmatória (reusa `parsear_matriz_semantica.py` +
  `mapeamento_confirmatorio_v1.json` + regras GT/B7); (b) fidelidade de captura (pacotes
  capturados/enviados, drops); (c) proxy de sucesso do ataque (ex.: respostas do alvo).
- **Saída:** `resultado_a6_sensibilidade.csv` (uma linha por ataque×motor×latência×vazão×rep) +
  `A6_RESULTADO.md` (superfícies de detecção; fronteira do envelope).

## 4. Guardrails e reexecução
- `tc` só na `a6-net`; teardown garantido (`tc qdisc del`) em `finally`; verificação de que
  `docker0`/NIC do host ficam intactos. Guardrail de load (como B2/B5). Determinismo: seeds fixas,
  ordem fixa das células, resumível por célula (checkpoint).
- Custo estimado por célula ≈ (warmup+attack+cooldown ~40 s) + 3 IDS (segundos). Grade cheia
  `4×4×6×3×` ⇒ 288 capturas → **horas** (execução longa → avisar/commitar antes; desassistida).

## 5. DECISÕES DE ESCOPO PENDENTES (antes de executar)
1. **Mecanismo:** ataque ao vivo sob netem (recomendado) × replay offline (barato/mais fraco) × ambos.
2. **Tamanho da grade:** cheia (4 lat × 4 vazão) × reduzida (3 lat × 3 vazão) para caber no prazo.
3. **Local:** este host (netem isolado em `a6-net`) × UFRGS (agrega valor de portabilidade; mais custo).
4. **Nº de ataques no subconjunto e repetições** (afeta diretamente o tempo total).

## 6. Estado da execução (2026-11-07)
- **Decisões de escopo (§5) tomadas:** mecanismo = **ataque ao vivo sob netem**; grade **reduzida**
  primeiro; local = **este host**, netem isolado em `a6-net`.
- **A4 FECHADO:** níveis de RTT {0, 30, 170} ms (reduzida) definidos da matriz RNP; divergência
  15×12 PoPs rebaixada a nota (não afeta níveis).
- **A5 FEITO + CALIBRADO:** `a5_netem.py` (netem no veth host-side via `sudo -n tc`, isolado).
  `calibracao_netem.csv`: **15/16 células dentro da tolerância**; RTT cravado (0/30/80/170 ms),
  rate fiel (100→~94, 10→~9.4, 1→~0.9 mbit). A única "fora" (170 ms/100 mbit→73.7) **não é falha
  do netem** — é TCP limitado por RTT (produto banda×atraso em teste curto); a queda da vazão
  "sem limite" com o RTT (15707→980→352→139 mbit) confirma reprodução fiel do WAN. **Também
  responde ao teto da bridge** pedido pela banca.
- **A6 driver FEITO + SMOKE OK:** `a6_driver.py` (coletor padrão B8: gera pcaps + assinaturas
  cruas; isolado; teardown garantido; resumível; guardrail de load). Smoke syn_flood (0 ms/sem
  limite): 6630 pkts, snort 1816 / suricata 3 / zeek `Flood::SYN_Flood_Attack`+`DDoS` — detecção
  GT correta no baseline. 0 qdiscs/contêineres residuais.
- **A6 CONCLUÍDO (2026-11-07):** grade reduzida rodada (108 células, ~55 min; 2 ataques tiveram bug
  de args no driver — passavam porta a entrypoints de 1 arg — corrigidos e re-rodados; teardown
  sempre limpo). `a6_envelope.py` + `A6_RESULTADO.md` + `a6_envelope_por_celula.csv`.
  **Resultado:** detecção robusta em toda a grade (0/48 quebras); o envelope real está na
  fidelidade de captura, específica por ataque (CoAP/web caem com latência; ICMP com banda; SYN
  insensível). Testbed LAN = conservador para detecção, não para volume. **A6 fecha a Frente A para
  D1.**
