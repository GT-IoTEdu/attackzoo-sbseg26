# TF-A2b — camada 2 entre sítios no MENTORED: resultado

> Pré-registro e registro de execução: `PROPOSTA_A7_L2.md`. Números de `a7l2_analise.py`
> (`a7l2_resultados.csv`, `a7l2_resumo.csv`), análise em 11/12/2026. A interpretação é redigida à mão abaixo.
> Verificação após o congelamento: nenhum número publicado na QP4–QP6 muda.

## Execuções

- **Válidas:** `a7l2-go-go` 603, 607, 610, 612, 613; `a7l2-rs-go` 598, 604, 606, 609, 611 (5 de cada, 240 s), e o
  braço local (`docker-sim`, simulador com `--vxlan-mentored`, 5 repetições). Excluídas: 588–597 (defeito do
  auxiliar, registrado na proposta). Os pilotos 582–584 só serviram para validar o enlace.
- **Enlace:** nas 10 execuções, os 16 *pods* têm `enlace-ok` e a `eth0` como VXLAN ponto a ponto (id 99, porta 9999).
  O ping ao par teve 5/5 em 157 de 160 *pods*. Nos outros 3 (603 DHCP; 611 NS e RA), o primeiro pacote demorou
  1,2–1,7 s e o segundo se perdeu, pela resolução ARP na subida do enlace. O enlace estava estabelecido.
- **RTT mínimo RS→GO:** 30,6–30,8 ms em 598 e 611, e 36,0–36,3 ms em 604, 606 e 609 (A7: 30,7 ms). No `go-go`,
  0,13–0,25 ms.
- **Janelas:** 8/8 ataques iniciados em todas as execuções. Os códigos de saída repetem a F2: o ARP spoof é
  encerrado pelo teto (`rc=124`), e os demais saem com `rc=0`.
- **Desvio de ordem:** a ordem foi 598 rs, 603 go, 604 rs, 606 rs, 607 go, 609 rs, 610 go, 611 rs, 612 go, 613 go.
  Ela não foi estritamente intercalada (dois pares seguidos do mesmo braço).

## Veredito

| Previsão | Critério | Resultado |
|---|---|---|
| **P1 — alcance** | quadros do ataque > 0 nos 8 ataques, 5 repetições de `rs-go` | **confirmada:** 40/40 (ARP 5; inundações de 9,7 mil a 88,6 mil quadros) |
| **P2 — detecção** | detecção creditada de `rs-go` = F2 = `go-go` em ≥ 7 de 8 ataques | **confirmada:** 8/8, nas 5 repetições, e igual também no braço local |
| **P3 — volume sob o teto** | razão `rs-go`/`go-go` entre 0,9 e 1,1 nas inundações; quadros abaixo do teto | **refutada em parte:** 5 de 7 inundações dentro da faixa; RA 0,82 e TCN do STP 0,89. Todos os volumes ficaram no teto ou abaixo dele |

A P3 fala em "seis inundações", mas, excluído o ARP spoof, são sete ataques. O veredito não depende da leitura:
qualquer subconjunto de seis inclui o RA ou o TCN.

## Volume e detecção por ataque

Quadros do protocolo do ataque na janela: mediana [mín–máx] de 5 repetições. Taxa em Mbit/s: mediana dos bytes dos
quadros pelo tempo entre o primeiro e o último. O teto é de 10 Mbit/s, ou 6,25 MB nos 5 s ativos. A detecção
creditada pelo mapeamento confirmatório v1 foi idêntica nos três braços e nas 15 execuções de cada ataque.

| Ataque | Local (Docker) | MENTORED `go-go` | MENTORED `rs-go` | rs/go | Mbit/s (go / rs) | Creditada (S / Su / Z) | F2 |
|---|---|---|---|---|---|---|---|
| ARP spoof | 3 [3–5] | 5 [3–5] | 5 [5–5] | — | — | – / – / – | igual |
| CDP | 31.671 [31.587–31.791] | 29.265 [29.204–30.049] | 29.455 [28.924–30.093] | 1,01 | 4,99 / 4,99 | – / – / ✓ | igual |
| DHCP | 10.724 [10.594–10.824] | 9.967 [9.939–10.070] | 9.899 [9.654–10.051] | 0,99 | 5,00 / 5,01 | ✓ / ✓ / ✓ | igual |
| MLD | 72.684 [72.672–72.742] | 72.311 [71.455–72.405] | 72.286 [72.063–72.373] | 1,00 | 9,98 / 10,00 | ✓ / – / ✓ | igual |
| NS | 72.685 [72.628–72.696] | 72.298 [72.104–72.465] | 72.415 [72.269–72.528] | 1,00 | 10,00 / 10,00 | ✓ / ✓ / ✓ | igual |
| RA | 15.908 [14.789–16.625] | 14.167 [12.381–14.799] | 11.665 [11.613–11.735] | **0,82** | 2,64 / 1,98 | ✓ / ✓ / ✓ | igual |
| STP conf | 58.508 [58.194–58.759] | 54.569 [53.798–54.968] | 53.829 [53.070–55.590] | 0,99 | 4,99 / 4,98 | – / – / – | igual |
| STP TCN | 131.080 [130.088–133.970] | 89.415 [81.131–90.859] | 79.208 [77.510–88.618] | **0,89** | 3,31 / 2,97 | – / – / ✓ | igual |

S = Snort, Su = Suricata, Z = Zeek. No STP conf, o Zeek notifica (`STPFlood::STP_BPDU_Flood`) em 15/15, mas a
notificação não é creditada pelo mapeamento, como na F2.

### ARP spoof: sem a notificação do Zeek, pelo /30

A proposta previa o ARP spoof "sem crédito, só com notificações do Zeek". O crédito (nenhum) se manteve, mas o Zeek
não notificou em nenhum dos três braços, inclusive no local. Na F2, a sub-rede era um /24, e o ataque varria o
segmento (`Who has 10.99.1.3…11`, 12 quadros na janela), o que disparava `SCAN::Ataque_ARP_Scan`. No /30 ponto a
ponto que a plataforma atribui, não há outros endereços a varrer: ficam a resolução do par e o anúncio (3–5 quadros).
A diferença vem do endereçamento do enlace, não da distância entre sítios.

### RA: o alvo limita o volume, e o posicionamento decide onde o excedente fica (diagnóstico pós-hoc)

O `flood_router6` imprime um ponto a cada 1.000 RAs enviados. Nas três condições:

| Braço | RAs enviados | RAs na captura do alvo |
|---|---|---|
| local (mesmo host) | 14–16 mil | 14,8–16,6 mil |
| `go-go` (atacante e alvo no mesmo bloco /26 do Calico, 10.50.7.128/26, ou seja, no mesmo nó) | 12–14 mil | 12,4–14,8 mil |
| `rs-go` (nós distintos, em sítios distintos) | 52 mil (em todas as 5) | 11,6–11,7 mil |

Nos três braços, a taxa de chegada cai a cada segundo (de ~5,5 mil para ~1,5 mil RAs/s). A F2 dá a pista: no
Docker, onde a `eth0` do contêiner tem IPv6 desligado, chegaram 112 mil RAs; no *cluster*, com a VXLAN criada pelo
auxiliar (IPv6 ativo), 16,4 mil.

**Diagnóstico local** (`a7l2_diag_ra.sh`, não pré-registrado; 3 repetições por condição, intercaladas): mesmo par,
VXLAN, teto, imagem e limite de 1 CPU, num único host.

| Condição do alvo | RAs enviados | RAs capturados | Taxa (RAs/s, s1…s5) | Rotas IPv6 do alvo ao fim |
|---|---|---|---|---|
| `accept_ra` herdado (1), como no TF-A2b | 14–16 mil | 14,5–16,1 mil | 5,6k → 1,8k | 15,5–17,1 mil (16 endereços) |
| `accept_ra=0` | 52–53 mil | 52,9–53,1 mil | 10,6k constante (= teto) | 1 |

O alvo processa cada RA: cria uma rota por prefixo anunciado (até ~17 mil) e endereços SLAAC (até o limite de 16).
O custo por RA cresce com a tabela. No mesmo host, esse processamento ocorre no caminho de envio do próprio atacante
(veth), que é freado, e nada se perde. Sem o processamento, o atacante vai ao teto: 52–53 mil, exatamente o que ele
enviou no `rs-go`. Entre nós distintos, o atacante não é freado. O alvo continua processando no mesmo ritmo
decrescente, e o excedente se perde na fila de recepção, antes do ponto de captura (o `tcpdump` na `eth0` do alvo vê
o quadro depois da desencapsulação VXLAN). A explicação da perda entre nós é uma inferência, não uma medida direta:
ela é coerente com as contagens e com o diagnóstico, mas os contadores de descarte do alvo no MENTORED não foram
registrados.

Consequência para a P3: a premissa ("o teto governa o volume") não vale para o RA. O volume do RA é governado pelo
alvo, que é o efeito pretendido do ataque. A razão 0,82 reflete o posicionamento (mesmo nó contra nós distintos), não
o RTT. A detecção do RA foi creditada nos três motores em 15/15.

### TCN do STP: gerador abaixo do teto

O TCN fica a 3–4,5 Mbit/s, abaixo do teto, nos três braços. O volume é ditado pelo gerador (`yersinia`, quadros de
21 bytes) e, portanto, pela CPU do nó do atacante. As faixas de `go-go` e `rs-go` se sobrepõem (604 e 606 ficam
dentro da faixa do `go-go`), e a mediana fica 11% abaixo. Não houve diagnóstico adicional. A detecção (Zeek) foi
creditada em 15/15.

### Outras observações (sem previsão)

- CDP, DHCP e STP conf estabilizam em 5,0 Mbit/s nos três braços, e MLD e NS em 10,0 Mbit/s (o teto). A causa do
  patamar dos três ataques do `yersinia` não foi investigada. Ela é a mesma nos três braços e não afeta as razões.
- Razão MENTORED/local (`go-go`/Docker): 0,92–1,00 nas inundações limitadas pelo teto ou pelo patamar, 0,89 no RA e
  0,68 no TCN (gerador mais lento no nó do MENTORED do que na máquina local).
- Com o teto, os volumes ficam uma ordem de grandeza abaixo dos da F2 sem teto (Docker: 112–733 mil quadros), e
  mesmo assim a detecção creditada não mudou.

## Leitura

P1 e P2 confirmadas: a camada 2 sai da lista de pontos em aberto da QP4. A detecção dos oito ataques de camada 2 se
transfere para um enlace de camada 2 entre sítios (RS→GO, ~31–36 ms, VXLAN ponto a ponto sobre o Calico, teto de
10 Mbit/s, 5 repetições), com o mesmo crédito da F2 e da referência no mesmo sítio. A P3 foi refutada em parte:
duas inundações não seguem o teto. O RA é limitado pelo próprio alvo, e o TCN pelo gerador. A detecção não muda, mas
o volume que o IDS vê no RA depende de onde atacante e alvo estão, e não da distância. Esse é um efeito de
posicionamento, a registrar ao comparar volumes entre arranjos.

Limites: um par de sítios (RS→GO), um teto (10 Mbit/s), 5 repetições, um enlace VXLAN montado pelo auxiliar sobre a
rede do Calico (a plataforma configura só a ponta de destino), o /30 da plataforma (que muda o ARP spoof) e a
inferência sobre o local da perda do RA entre nós.

## Arquivos

- `a7l2_analise.py` → `a7l2_resultados.csv` (123 linhas: 15 execuções × 8 ataques + 3 pilotos), `a7l2_resumo.csv`.
- Taxa e bytes por janela: `a7l2_taxa.py` → `a7l2_taxa.csv` (lê os recortes de `execucoes/analise/`).
- Diagnóstico do RA: `a7l2_diag_ra.sh` → `execucoes/diag_ra/resultado.tsv` (fora do git).
- Pacotes: `execucoes/l2/` (fora do git desde 11/12; tamanho e SHA-256 no `README.md`).
