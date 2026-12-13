# TF-A4 — origem do excesso de ACKs no cluster da UFRGS: resultado

> Pré-registro: `PROPOSTA_TF_A4.md` (10/12; H2 revista antes da coleta, H3 retirada). Coleta em 12/12/2026, 08:24–08:34,
> com `rodar_tfa4.sh` (executor `../executar_ufrgs.py`, nós distintos: alvo no node02, atacante no node04, kernel
> 5.4.0-216-generic). Números de `tfa4_analise.py` (`tfa4_resultados.csv`). Verificação após o congelamento: nenhum
> número publicado muda, e a detecção não está em jogo.

## Execuções

6 de 6 válidas (3 × padrão, 3 × `quickack`, intercaladas). Em todas, o ataque ficou na janela (`rc=0`), a
`tcpdump` não descartou nenhum pacote e as duas rotas do *pod* do Calico (`default via 169.254.1.1` e
`169.254.1.1 scope link`) receberam `quickack 1` na variante `quickack`. O *namespace* ficou vazio ao final.

| Modo | Rep. | Dados cli / srv | ACKs puros do cliente (lado do *pod* = alvo) | ACKs puros do servidor | GRO no *pod* |
|---|---|---|---|---|---|
| padrão | r1 | 22.026 / 22.026 | 15.376 | 4.998 | on |
| padrão | r2 | 22.026 / 22.026 | 16.360 | 5.087 | on |
| padrão | r3 | 22.026 / 22.026 | 14.877 | 5.121 | on |
| `quickack` | r1 | 22.026 / 22.026 | 23.008 | 4.896 | on |
| `quickack` | r2 | 22.026 / 22.026 | 23.008 | 4.979 | on |
| `quickack` | r3 | 22.026 / 22.026 | 23.008 | 4.967 | on |
| local, padrão (10/12; ensaio 11/12) | — | 22.026 / 22.026 | 1.000–1.002; 998 | 984–992 | off |
| local, `quickack` (10/12; ensaio 11/12) | — | 22.026 / 22.026 | 23.008 | 981–986 | off |
| F1 no cluster (referência) | — | 22.026 / 22.026 | 15.416–19.282 | 4.954–5.431 | on |

## Veredito

- **H1 (origem) — confirmada, 6/6.** As contagens de ACKs puros do cliente no lado do *pod* do atacante e na captura
  do alvo são idênticas em todas as execuções (diferença de 0%, contra o critério de ≤ 2%). Os ACKs saem do
  *namespace* do atacante.
- **H2 (política) — confirmada, 3/3 + 3/3.** No modo padrão, o cluster fica entre os dois regimes locais: 14.877–16.360,
  entre ~1.000 (ACK atrasado) e 23.008 (ACK imediato), dentro da faixa da F1. Com `quickack 1`, os ACKs vão a
  23.008 nas três repetições (critério: 23.008 ± 5%), com os mesmos 22.026 segmentos de dados de cada lado. O lado
  do servidor não muda (~5 mil nos dois modos).

Leitura pré-registrada: o excesso vem da política de confirmação da pilha TCP. No cluster, ela é parcialmente
imediata e, forçada, chega ao regime imediato medido localmente.

## Análise descritiva (pós-hoc, não pré-registrada)

**Os ACKs são imediatos, não temporizador expirado.** Pelo tempo entre o segmento de dados recebido e o ACK puro
(`tcp.analysis.ack_rtt`, captura no lado do *pod*), os 15.376 e 16.360 ACKs puros do cliente de r1 e r2 saem em
menos de 1 ms, assim como os 23.008 do `quickack` e os 998 do local. Nenhum sai perto dos 40 ms do ACK atrasado.
O excesso não vem de a aplicação demorar a enviar a próxima requisição.

**Onde ocorrem** (`tfa4_posicao_acks.py`). São 491 conexões em todas as execuções: 242 com uma resposta e 195
persistentes, com 101 respostas cada. Para a k-ésima resposta do servidor numa conexão, conta-se se o cliente a
confirma com ACK puro:

| Execução | k = 1 | k = 2 | k = 3 | k = 4–8 | k > 8 |
|---|---|---|---|---|---|
| cluster, padrão (r1 / r2 / r3) | 491/491 | 249/249 | 246/246 | 100% | 65% / 70% / 63% (de 19.832) |
| cluster, `quickack` | 491/491 | 249/249 | 246/246 | 100% | 100% |
| local, padrão | 491/491 | 5/248 | 2/245 | ≤ 2% | 1% |

No local, a conexão passa ao ACK atrasado depois da primeira troca, e a confirmação segue junto da requisição
seguinte. No cluster, o ACK imediato persiste nas primeiras oito respostas e em cerca de dois terços das demais.

**Duas causas candidatas, testadas e descartadas no local** (YAML padrão no simulador, 2 repetições cada,
previsões registradas antes de rodar em `../execucoes/tfa4_diag_pingpong_PREVISAO.txt`; YAMLs em
`experimentos/diag/`):

| Diagnóstico | Por que era candidato | ACKs puros do cliente | Padrão por resposta | Veredito |
|---|---|---|---|---|
| `net.ipv4.tcp_pingpong_thresh=3` nos dois *pods* | o 6.8 local usa 1; no 5.4, o limiar é fixo no código, até onde sei em 3 desde o 5.1 | 1.490; 1.490 | imediato em k = 1–3, depois atrasado | refutada: explica só as 3 primeiras respostas |
| GRO ligado no atacante (`ethtool -K eth0 gro on`) | ligado no cluster, desligado no local | 999; 998 | igual ao padrão local | refutada: sem efeito |

O MENTORED (kernel 5.15.0-203) mediu ~1.000 ACKs puros na F1, como o local (6.8). A diferença é, portanto, própria
do kernel 5.4 dos nós da UFRGS, ou da sua configuração. A causa exata no código, isto é, por que a conexão
persistente sai repetidamente do modo de ACK atrasado, não foi identificada. O servidor, também num nó 5.4, confirma
~5 mil vezes, contra ~1 mil no local, o que é coerente com uma política do kernel dos nós, e não da aplicação.

## Consequência para o texto

A hipótese do Cap. 7 ("atribuído, como hipótese não verificada diretamente, à política de confirmação da pilha TCP
dos nós") passa a mecanismo verificado. Os ACKs saem do atacante e são imediatos; no kernel 5.4 do cluster, a
política é parcialmente imediata, e forçar o ACK imediato reproduz o regime completo. Pela leitura pré-registrada, o
item sai da Seção 8.4. Fica registrado como limite que a linha exata do kernel não foi isolada: limiar de pingpong e
GRO foram descartados.

## Arquivos

- Coleta: `../execucoes/tfa4/{padrao,quickack}/r{1,2,3}/` (fora do git), log `../execucoes/tfa4/rodar_tfa4.log`.
- `tfa4_analise.py` → `tfa4_resultados.csv`; `tfa4_posicao_acks.py` (posição dos ACKs; descritivo).
- Ensaio (11/12): `../execucoes/tfa4_ensaio/`. Diagnósticos (12/12): `../execucoes/tfa4_diag_pingpong/`,
  `../execucoes/tfa4_diag_gro/`, YAMLs em `experimentos/diag/`.
