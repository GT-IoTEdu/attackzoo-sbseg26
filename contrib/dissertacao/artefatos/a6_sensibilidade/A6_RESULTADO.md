# A6 — Experimento de sensibilidade (latência × vazão): resultado e envelope de transferência

Fecha a cadeia A4→A5→A6 (Frente A / QP4). Mede como a **detecção** de ataques
capturados no testbed (bridge Docker, LAN) se transfere para condições WAN emuladas
(`tc`/`netem`, perfil RNP). Alimenta A8 (envelope) e D1 (convergência A6+B8+C5).
_Escrito para: autor + banca._

> **Resultado-chave:** a **detecção por assinatura é robusta em toda a grade** (6/6 ataques
> detectados em 8/8 células degradadas, pelos 3 motores) — porque as regras GT disparam mesmo
> sobre uma fração residual do tráfego do ataque. O que a degradação muda fortemente é a
> **fidelidade/volume de captura**, de modo **específico por ataque**: ataques
> request-response/sequenciais (CoAP flood, varredura web) perdem a maior parte do tráfego com a
> **latência** (5–6% a 170 ms); floods limitados por banda (ICMP) perdem com a **vazão** (5% a
> 1 mbit); floods orientados a taxa e de pacote pequeno (SYN) são **insensíveis** a ambos. Logo,
> o testbed LAN é **conservador** para detecção (captura MAIS tráfego que uma implantação WAN
> real; se detecta na LAN, detecta na WAN enquanto chegar qualquer tráfego do ataque) — mas
> **não** para estimar volume/intensidade do ataque.

## 1. Desenho (reexecutável)
- **Ataque ao vivo sob netem**, isolado em rede Docker `a6-net` (nunca docker0/NIC do host).
- Grade reduzida: **6 ataques × 3 latências {0,30,170} ms × 3 vazões {sem limite,10,1 mbit} × 2 reps = 108 células**, × 3 motores GT v1 (mesmas imagens de B5).
- Métrica **auto-calibrada pelo baseline** (0 ms/sem limite) e independente de mapeamento: `S0` = assinaturas no baseline; `detectado` = a célula re-dispara ∩ `S0`; retenções de assinatura/alertas/pacotes relativas ao baseline.
- A5 calibrado (`calibracao_netem.csv`): RTT cravado (0/30/80/170 ms), rate fiel; 15/16 células na tolerância (a exceção 170 ms/100 mbit é TCP limitado por RTT, não falha do netem).

## 2. Envelope por ataque — `qualquer_motor_detectou` (✓ transfere / ✗ quebra)

### coap_get_flood (`iot_coap_get_flood`)
| RTT\vazão | sem lim. | 1 mbit | 10 mbit |
|---|---|---|---|
| **0 ms** | ✓ | ✓ | ✓ |
| **30 ms** | ✓ | ✓ | ✓ |
| **170 ms** | ✓ | ✓ | ✓ |

Fidelidade de captura (pacotes relativos ao baseline):
| RTT\vazão | sem lim. | 1 mbit | 10 mbit |
|---|---|---|---|
| **0 ms** | 100% | 100% | 100% |
| **30 ms** | 25% | 24% | 25% |
| **170 ms** | 5% | 5% | 5% |

### icmp_flood (`dos_icmp_flood`)
| RTT\vazão | sem lim. | 1 mbit | 10 mbit |
|---|---|---|---|
| **0 ms** | ✓ | ✓ | ✓ |
| **30 ms** | ✓ | ✓ | ✓ |
| **170 ms** | ✓ | ✓ | ✓ |

Fidelidade de captura (pacotes relativos ao baseline):
| RTT\vazão | sem lim. | 1 mbit | 10 mbit |
|---|---|---|---|
| **0 ms** | 100% | 5% | 58% |
| **30 ms** | 103% | 5% | 54% |
| **170 ms** | 103% | 5% | 59% |

### port_scanner_tcp (`recon_port_scanner_tcp`)
| RTT\vazão | sem lim. | 1 mbit | 10 mbit |
|---|---|---|---|
| **0 ms** | ✓ | ✓ | ✓ |
| **30 ms** | ✓ | ✓ | ✓ |
| **170 ms** | ✓ | ✓ | ✓ |

Fidelidade de captura (pacotes relativos ao baseline):
| RTT\vazão | sem lim. | 1 mbit | 10 mbit |
|---|---|---|---|
| **0 ms** | 100% | 100% | 100% |
| **30 ms** | 100% | 100% | 100% |
| **170 ms** | 100% | 119% | 102% |

### ssh_bruteforce (`bf_ssh`)
| RTT\vazão | sem lim. | 1 mbit | 10 mbit |
|---|---|---|---|
| **0 ms** | ✓ | ✓ | ✓ |
| **30 ms** | ✓ | ✓ | ✓ |
| **170 ms** | ✓ | ✓ | ✓ |

Fidelidade de captura (pacotes relativos ao baseline):
| RTT\vazão | sem lim. | 1 mbit | 10 mbit |
|---|---|---|---|
| **0 ms** | 100% | 187% | 136% |
| **30 ms** | 178% | 149% | 179% |
| **170 ms** | 123% | 162% | 133% |

### syn_flood (`dos_syn_flood`)
| RTT\vazão | sem lim. | 1 mbit | 10 mbit |
|---|---|---|---|
| **0 ms** | ✓ | ✓ | ✓ |
| **30 ms** | ✓ | ✓ | ✓ |
| **170 ms** | ✓ | ✓ | ✓ |

Fidelidade de captura (pacotes relativos ao baseline):
| RTT\vazão | sem lim. | 1 mbit | 10 mbit |
|---|---|---|---|
| **0 ms** | 100% | 104% | 101% |
| **30 ms** | 104% | 104% | 105% |
| **170 ms** | 104% | 104% | 104% |

### web_simple_scanner (`recon_web_simple_scanner`)
| RTT\vazão | sem lim. | 1 mbit | 10 mbit |
|---|---|---|---|
| **0 ms** | ✓ | ✓ | ✓ |
| **30 ms** | ✓ | ✓ | ✓ |
| **170 ms** | ✓ | ✓ | ✓ |

Fidelidade de captura (pacotes relativos ao baseline):
| RTT\vazão | sem lim. | 1 mbit | 10 mbit |
|---|---|---|---|
| **0 ms** | 100% | 25% | 100% |
| **30 ms** | 6% | 5% | 3% |
| **170 ms** | 1% | 1% | 1% |

## 3. Síntese por motor (robustez à degradação)
Fração das 8 células degradadas (exclui o baseline) de cada ataque em que o motor manteve a detecção:

| Ataque | snort | suricata | zeek | qualquer |
|---|---|---|---|---|
| coap_get_flood | 8/8 | 8/8 | 8/8 | 8/8 |
| icmp_flood | 8/8 | 8/8 | 8/8 | 8/8 |
| port_scanner_tcp | 8/8 | 8/8 | 8/8 | 8/8 |
| ssh_bruteforce | 8/8 | 8/8 | 8/8 | 8/8 |
| syn_flood | 8/8 | 8/8 | 8/8 | 8/8 |
| web_simple_scanner | 8/8 | 8/8 | 8/8 | 8/8 |

## 4. Leitura

**4.1 Envelope de DETECÇÃO = grade completa.** Nenhum dos 6 ataques perde a detecção em
qualquer célula (0/48 quebras). As assinaturas GT disparam por *presença* de tráfego
característico, não por volume: basta uma fração do ataque atravessar o enlace degradado para a
regra acionar. Consequência metodológica: a detecção binária é um **discriminador fraco** de
envelope neste regime — o sinal rico está na fidelidade de captura (§4.2).

**4.2 Envelope de FIDELIDADE = fortemente dependente, e específico por ataque** (retenção de
pacotes vs. baseline LAN):
- **Sensíveis à LATÊNCIA** (request-response / sequencial): `coap_get_flood` cai para 25% (30 ms)
  e 5% (170 ms); `web_simple_scanner` para 6% (30 ms) e 1% (170 ms). Cada operação espera um RTT,
  então o número de operações concluídas na janela fixa desaba com o atraso.
- **Sensível à VAZÃO** (banda): `icmp_flood` (payload 1200 B) cai para 5% a 1 mbit e ~58% a
  10 mbit, mas é **insensível à latência** (fire-and-forget).
- **Insensíveis a ambos**: `syn_flood` (~100% em toda a grade — pacote pequeno, orientado a taxa
  de 2000 pps que cabe até em 1 mbit) e `port_scanner_tcp` (~100%). `ssh_bruteforce` até **aumenta**
  o volume sob latência (120–187%): timeouts/retransmissões de sessão geram mais pacotes.

**4.3 Implicação para a QP4 (envelope de transferência).** O testbed LAN é **conservador para
detecção** — captura mais tráfego de ataque do que uma implantação WAN real entregaria; se um
ataque é detectado na LAN (volume cheio), permanece detectável na WAN enquanto *qualquer* tráfego
do ataque chegar ao sensor. **Não** é conservador para **medir intensidade/volume** do ataque:
estimativas de taxa/volume do testbed superestimam o que ocorreria sob RTT/banda realistas, de
forma específica ao mecanismo do ataque (latência para request-response; banda para floods de
payload grande). A fronteira (RTT, banda) acima deve acompanhar qualquer afirmação de volume.

**4.4 Ressalva.** Grade reduzida (3×3), 6 ataques, 2 reps; latências {0,30,170} ms e vazões
{sem limite,10,1} mbit. O netem foi calibrado (§1); a exceção 170 ms/100 mbit da calibração é
efeito de TCP (produto banda×atraso), não do apparatus. Expansões (mais ataques/níveis, jitter e
perda) ficam como trabalho futuro declarado.

## 5. Artefatos
- `a6_driver.py` (coletor), `a5_netem.py` (+ `calibracao_netem.csv`), `a6_envelope.py` (este).
- `execucoes/a6_sensibilidade/a6_coleta.csv` (108 células, assinaturas cruas) +
  `a6_envelope_por_celula.csv` (detecção/retenções por célula).
