# TF-A4 — origem do excesso de ACKs no cluster da UFRGS: proposta e pré-registro

Fixado em 2026-12-10, antes da execução no cluster (acesso previsto para 12–13/12). Origem: item TF-A4 do plano de
ação de 09/12/2026 (`dissertacao/PLANO_DE_TRABALHO.md`, Seção 1b). A Seção 8.4 pede para "confirmar, com captura
no próprio nó, a origem do excesso de ACKs observado no cluster da UFRGS".

## O que já se sabe (F1, `CLUSTER_UFRGS_RESULTADO.md`)

- Na varredura web, o cliente envia 15.416–19.282 ACKs puros para 22.026 segmentos de dados no cluster, contra
  ~1.000 no Docker local e no MENTORED. A aplicação é idêntica (mesmas conexões e segmentos de dados).
- Os ACKs foram contados na captura do **alvo**: eles atravessam a rede, e não são artefato da captura.
- O GRO está ligado no pod do cluster (kernel 5.4) e desligado no Docker local (kernel 6.8). Um `iperf3` mostrou
  que o caminho do cluster não segmenta. Resta a hipótese da política de confirmação da pilha TCP.

## Pergunta e hipóteses

Os ACKs a mais vêm da política de confirmação do TCP no atacante, isto é, ACK imediato a cada segmento recebido em
vez de ACK atrasado aproveitado pela requisição seguinte?

- **H1 (origem):** os ACKs puros saem do namespace do atacante. A captura do lado do pod do atacante tem a mesma
  contagem de ACKs puros do cliente que a captura do alvo (diferença ≤ 2%).
- **H2 (política) — versão revista em 10/12, depois do teste local e antes da coleta no cluster (ver registro
  abaixo):** no cluster, o modo padrão fica entre os dois regimes medidos localmente (~1.000 ACKs puros do cliente
  com ACK atrasado; ~23.000 com ACK imediato forçado). Forçar ACK imediato leva os ACKs puros do cliente ao regime
  imediato: 23.008 ± 5%, com os mesmos 22.026 segmentos de dados de cada lado.
- ~~H3~~ **retirada:** neste kernel, o `ss -tin` não expõe o estado de ACK imediato (`qack` não aparece em nenhuma
  amostra local, nem com `quickack 1`; `ato` fica em 40 ms nas duas condições). As amostras continuam registradas,
  só de forma descritiva.

## Teste preliminar local (antes do fim de semana, exploratório)

`tf_a4_local_quickack.py`: a mesma varredura contra o mesmo servidor no Docker local, com e sem `quickack 1` na
rota do atacante (2 repetições cada), com contagem de ACKs puros e amostras de `ss -tin`. Ele diz se o ACK
imediato reproduz, no kernel do hospedeiro, a ordem de grandeza do cluster (15–19 mil para ~22 mil segmentos). O
resultado é registrado abaixo antes da coleta no cluster, e H2 e H3 são lidas à luz dele.

## Desenho no cluster

- YAMLs `experimentos/tfa4-web-{padrao,quickack}.yaml` (`tfa4_gerar.py`): o par da varredura web do piloto A7
  (mesma imagem, parâmetros e janela da F1) e um contêiner `observa` (netshoot) no pod do atacante. Ele registra
  kernel, rotas, offloads e sysctls TCP; na variante `quickack`, marca as rotas com `quickack 1`; durante a janela,
  captura do lado do pod e amostra `ss -tin` a cada 0,2 s.
- Executor da F1 (`executar_ufrgs.py`), nós distintos (alvo no node02, atacante no node04), política de contenção
  ligada, 3 repetições × 2 variantes, intercaladas (`rodar_tfa4.sh`, desacoplado da sessão).
- Análise: `tfa4_analise.py`, com contagens no lado do pod e no alvo, estatísticas do `ss` e registro do
  `observa.txt`.

## Leitura

- H1 e H2 confirmadas: o excesso vem da política de confirmação da pilha TCP dos nós, que no cluster é
  parcialmente imediata e, forçada, chega ao regime imediato medido localmente. A hipótese do Cap. 7 passa a
  mecanismo verificado, e o item sai da Seção 8.4.
- H2 refutada, com o padrão do cluster igual ao regime imediato ou o `quickack` sem efeito: a política de
  confirmação não explica sozinha a diferença, e o item permanece em aberto com esse resultado registrado.
- Nada altera os resultados de detecção, que já eram idênticos entre os ambientes.

## Registro do teste local

Executado em 2026-12-10 (`../execucoes/tf_a4_local/resultado.csv`), Docker local, kernel do hospedeiro, rede
isolada `a6-net`, 2 repetições por condição. Uma primeira tentativa foi descartada por defeito do script: o ataque
começou antes de o servidor (DVWA) responder, e a rota ficou sem `quickack`. O script foi corrigido para esperar o
HTTP e aplicar `quickack 1` às linhas completas de `ip route`.

| Condição | Segmentos de dados cli / srv | ACKs puros do cliente | ACKs puros do servidor |
|---|---|---|---|
| padrão (r1, r2) | 22.026 / 22.026 | 1.002; 1.000 | 992; 986 |
| `quickack 1` no atacante (r1, r2) | 22.026 / 22.026 | 23.008; 23.008 | 986; 986 |
| F1, cluster da UFRGS (referência) | 22.026 / 22.026 | 15.416–19.282 | 4.954–5.431 |

Leitura: o modo padrão local reproduz exatamente o Docker da F1. Forçar ACK imediato no atacante, sem mudar a
aplicação, produz o excesso de ACKs puros do cliente, até acima do nível do cluster (23.008, contra 15–19 mil), e
não muda o lado do servidor. A política de confirmação da pilha TCP basta, portanto, para gerar o fenômeno. O
cluster, entre os dois regimes, indica um modo parcialmente imediato. Seu servidor também confirma mais (~5 mil,
contra ~1 mil), o que sugere que a política é do kernel dos nós, e não da aplicação. Daí a revisão de H2 acima.

## Ensaio dos arquivos de definição (11/12, antes da coleta)

Os dois YAMLs da coleta (`experimentos/tfa4-web-{padrao,quickack}.yaml`) rodaram de ponta a ponta no simulador
local do orquestrador (`../../a7_mentored/simular_mentored.py --duracao 75`), com saída em
`../execucoes/tfa4_ensaio/` (fora do git e fora de `../execucoes/tfa4/`, para o `rodar_tfa4.sh` não pular
execuções). A análise rodou com `tfa4_analise.py --runs ../execucoes/tfa4_ensaio --saida
../execucoes/tfa4_ensaio/tfa4_ensaio_resultados.csv`. As opções `--runs` e `--saida` foram acrescentadas nesta data;
os padrões continuam os da coleta.

| Modo | Dados cli / srv | ACKs puros do cliente | ACKs puros do servidor | Rotas com `quickack` | `ato` |
|---|---|---|---|---|---|
| padrão | 22.026 / 22.026 | 998 | 984 | 0 | 40 ms |
| `quickack` | 22.026 / 22.026 | 23.008 | 981 | 2 (default e rede local) | 40 ms |

Ataque na janela nos dois modos (`rc=0`). A captura do lado do *pod* do atacante coincide com a do alvo, e a
`tcpdump` não descartou nada. O `observa` registrou kernel, offloads e sysctls TCP. Os números reproduzem o teste
local de 10/12. O executor do cluster (`../executar_ufrgs.py`) é compatível: tem o mesmo layout de saída, coleta
`/app/results` por `tar` em cada contêiner (o netshoot tem `tar`) e injeta `/MENTORED_READY` em todos os
contêineres, inclusive no `observa`. O ensaio não testa o que só existe no cluster: o acesso, o kernel 5.4, as
rotas do Calico (`169.254.1.1`) e o posicionamento em nós distintos.

## Coleta e resultado (12/12)

Coleta das 6 execuções em 12/12, 08:24–08:34, nós distintos (node02/node04, kernel 5.4.0-216), sem desvio. Resultado
em `TF_A4_RESULTADO.md`: **H1 confirmada** (contagem idêntica no *pod* e no alvo, 6/6) e **H2 confirmada**
(padrão 14.877–16.360, entre os regimes; `quickack` 23.008 em 3/3). Análise descritiva pós-hoc: os ACKs puros saem
em menos de 1 ms (imediatos). No cluster, o cliente confirma de imediato as 8 primeiras respostas e ~2/3 das demais
nas conexões persistentes; no local, só a 1ª. Dois diagnósticos locais pós-hoc, com previsão registrada antes,
foram refutados: `tcp_pingpong_thresh=3` (1.490 ACKs; imediato só em k = 1–3) e GRO ligado (999). A causa exata
no kernel 5.4 não foi isolada.
