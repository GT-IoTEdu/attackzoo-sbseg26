# TF-A2b — camada 2 entre sítios no MENTORED: proposta e pré-registro

Fixado em 2026-12-10, antes de qualquer execução no MENTORED. Origem: item TF-A2b do plano de ação de 09/12/2026
(`dissertacao/PLANO_DE_TRABALHO.md`, Seção 1b). A Seção 8.2 lista "a camada 2 na rede real entre sítios" como
ponto em aberto da QP4. A camada 2 foi executada até aqui no hospedeiro único (campanha canônica e braço Docker da
F2) e num *cluster* com enlace VXLAN no mesmo nó (F2, `artefatos/cluster_ufrgs/CLUSTER_UFRGS_RESULTADO.md`).

## Pergunta

Os oito ataques de camada 2 do catálogo chegam ao alvo e são detectados como no hospedeiro único e no *cluster*
quando atacante e alvo estão em sítios diferentes da RNP, ligados pelo enlace de camada 2 que o MENTORED cria entre
pares de *pods*?

## Desenho

- **Ataques e imagens:** os oito da F2 (`ufrgs_gerar_l2.py`), com as mesmas imagens publicadas
  (`leftredshift/*`: yersinia v0.2 corrigidas; IPv6 e ARP v0.1), os mesmos parâmetros (`DURATION_S=10`,
  `ACTIVE_S=5`, `NICE_LEVEL=10`), as mesmas janelas (início em t0+20 s, teto de 20 s, intervalo de 5 s) e as
  mesmas salvaguardas do A7: `timeout`, nunca repete, pula se atrasar mais de 20 s, captura com teto de pacotes.
- **Domínio de difusão:** um `topology.link` por par atacante–alvo. O MENTORED cria uma interface `vx1-<par>`
  (VXLAN ponto a ponto, /30, VNI 99, UDP 9999 sobre a rede do Calico), verificada nas execuções 451 e 454. As
  imagens de ataque escrevem em `eth0` e não têm `ip`. Por isso um contêiner auxiliar `enlace`
  (`nicolaka/netshoot:v0.13`, o mesmo da F2) troca as interfaces em cada *pod*: o `eth0` do Calico vira `cal0`, com
  as rotas refeitas, e a `vx1-*` vira `eth0`. A troca é sinalizada por uma interface *dummy* (`enlace-ok`), e a
  captura do alvo e o ataque só começam depois dela. Sem `vx1-*` até t0+10 s, o auxiliar sinaliza `enlace-sem` e
  mantém a `eth0`; é o caminho do simulador local, em que a `eth0` já está numa ponte.
- **Salvaguarda de vazão:** a saída do atacante pelo enlace é limitada a **10 Mbit/s** (`tc tbf`), o mesmo nível de
  vazão do A6. As inundações da F2 chegaram a 130–730 mil quadros por execução, volume que não deve atravessar o
  *backbone* compartilhado sem limite.
- **Posicionamentos e repetições:** `a7l2-go-go` (referência intra-sítio) e `a7l2-rs-go` (entre sítios, ~31 ms),
  5 repetições cada, intercaladas (go-go r1, rs-go r1, go-go r2, …). Tempo de Execução na UI: 240 s.
- **Piloto antes da coleta:** `a7l2-00-enlace` (RS→GO, só o ARP spoof, 90 s) valida a troca de interfaces no
  MENTORED. Critério para seguir: `enlace.txt` dos dois *pods* com `vx1-… -> eth0`, ping ao par no /30 com
  resposta, e a captura do alvo com quadros ARP do atacante. Se o piloto falhar, a coleta não começa, e o desvio é
  registrado e o desenho revisto.
- **Referências:** `a7l2-go-go` no MENTORED (mesmo teto, mesmo sítio) e a F2 (Docker sem teto e *cluster* no mesmo
  nó). O simulador local só valida o YAML, como foi feito em 10/12: todos os ataques rodaram nas janelas e o teto
  foi aplicado. Ele não serve de referência de volume, porque, com os oito pares numa mesma ponte, cada alvo
  captura as inundações de todos (a F2 contornou isso com um YAML por ataque). No MENTORED, cada par tem seu enlace
  ponto a ponto.

## Medidas

Por execução e ataque, com a mesma função da F2 (`a7_estrat_analise.analisar`, via `a7l2_analise.py`):
- janela [início − 1, início + teto + 2] pelas marcas do wrapper;
- quadros do protocolo do ataque na janela (filtros da F2);
- tipos disparados pelos três motores GT v1;
- detecção creditada pelo mapeamento confirmatório v1;
- estado do enlace nos dois *pods* (`vxlan` ou `bridge`) e o ping ao par.

## Previsões

- **P1 — alcance.** Em `a7l2-rs-go`, com o enlace `vxlan` nos dois *pods*, os quadros dos oito ataques chegam ao
  alvo (quadros do ataque > 0) nas 5 repetições, como em `a7l2-go-go`.
- **P2 — detecção.** Para cada ataque e motor, a detecção creditada em `a7l2-rs-go` é a mesma da F2 e do
  `a7l2-go-go`, em todas as repetições:
  - creditadas: CDP e TCN do STP pelo Zeek; DHCP, NS e RA pelos três motores; MLD pelo Snort e pelo Zeek;
  - sem crédito: ARP spoof e STP conf, só com notificações do Zeek.

  Critério: a mesma em pelo menos 7 dos 8 ataques.
- **P3 — volume sob o teto.** Nas seis inundações, a razão de quadros `rs-go`/`go-go` fica entre 0,9 e 1,1: com a
  saída limitada a 10 Mbit/s, o RTT entre sítios não afeta inundações sem resposta. Os quadros por execução ficam
  abaixo do que o teto permite no tempo ativo do ataque.
- **Sem previsão:** o volume do ARP spoof (poucos quadros) e a razão MENTORED/Docker, por causa do custo do
  encapsulamento VXLAN sobre o Calico, já visto na F2 (15% a 92%).

## Leitura

- P1 e P2 confirmadas: a camada 2 sai da lista de pontos em aberto da QP4. A detecção dessa família se transfere
  para um enlace de camada 2 entre sítios, nas condições testadas (teto de 10 Mbit/s, ~31 ms, 5 repetições).
- P1 refutada: o enlace da plataforma não transporta a família entre sítios, e o motivo é registrado (quadros
  descartados, enlace não estabelecido).
- Os resultados não alteram os números publicados. Desvios de execução são registrados no resultado.

## Arquivos

- Gerador: `a7l2_gerar_yamls.py` → `experimentos-l2/a7l2-00-enlace.yaml`, `a7l2-go-go.yaml`, `a7l2-rs-go.yaml`.
- Análise: `a7l2_analise.py` → `a7l2_resultados.csv`, `a7l2_resumo.csv`.
- Pacotes do portal: salvar em `execucoes/l2/` (fora do git), com os nomes de download (`experiment_NNN.tar.gz`).

## Registro de execução

- **Piloto 582 (10/12), não aprovado pelo critério.** A troca de interfaces ocorreu nos dois *pods*, a captura e o
  ataque esperaram o sinal, e o teto ficou ativo. Os nós do MENTORED rodam o kernel 5.15.0-203-generic. Mas o
  ping ao par falhou nos dois sentidos. A `vx1` do alvo estava configurada (`vxlan id 99 remote <IP Calico do
  atacante> dev cal0 dstport 9999`), e a do atacante não (`vxlan id 0 dstport 8472`, sem `remote`). Causa provável:
  o auxiliar trocou os nomes assim que a `vx1` apareceu, antes de a plataforma terminar de configurá-la, e a
  configuração seguinte, feita pelo nome, não encontrou a interface. **Correção (antes de qualquer coleta):** o
  auxiliar só troca quando a `vx1` tiver `remote` (prazo até t0+15 s), registra a configuração a cada segundo e,
  se ela não ficar pronta, não troca e sinaliza `enlace-sem`. YAMLs regenerados; o piloto deve ser repetido antes
  das execuções completas.
- **Piloto 583 (10/12), não aprovado; mecanismo identificado.** Com a espera por `remote`, ficou claro que a
  plataforma **configura só a ponta de destino do `topology.link`**. O alvo recebeu `vxlan id 99 remote <IP do
  atacante no Calico> dev eth0 dstport 9999`, com entrada permanente no FDB, desde a primeira amostra. O atacante
  manteve `vxlan id 0 dstport 8472`, sem `remote`, nas 19 amostras até t0+15 s: uma VXLAN que não envia nada. O
  `MENTORED_IP_LIST` traz, por *pod*, o IP no Calico e o endereço /30 do enlace.
  **Correção de método (antes de qualquer coleta):** quando a ponta de origem fica sem configuração, o auxiliar do
  atacante a monta espelhando a ponta do alvo: `vxlan id 99`, `dstport 9999`, `remote` = IP do alvo no Calico
  (do `MENTORED_IP_LIST`), o endereço /30 que a plataforma atribuiu e MTU 1400, igual ao do alvo. O enlace
  continua sendo uma VXLAN ponto a ponto sobre a rede do Calico entre os sítios, como na F2 (que montou as duas
  pontas). O teste de ping passa a ocorrer em t0+16 s, com as duas pontas prontas. **Validação local:** o
  simulador ganhou a opção `--vxlan-mentored`, que reproduz o que foi observado (destino configurado, origem como
  esqueleto). Com ela, o piloto teve ping de 5/5 nos dois sentidos e quadros ARP do atacante na captura do alvo.
  O piloto deve ser repetido no MENTORED antes das execuções completas.
- **Piloto 584 (10/12), APROVADO.** Alvo: `vxlan id 99` da plataforma, trocada para `eth0`. Atacante: ponta montada
  pelo auxiliar (`id 99 remote <IP do alvo no Calico> dstport 9999`, 10.0.0.33/30). Ping de 5/5 nos dois sentidos
  pelo enlace RS→GO, com RTT mínimo de 31,4 ms (A7: 30,7 ms). Quadros ARP do atacante na captura do alvo. Kernel
  dos nós: 5.15.0-203-generic.
- **Próximos passos (registrados em 10/12):** o autor executa as 10 coletas na manhã de 11/12 (`a7l2-go-go` e
  `a7l2-rs-go`, intercaladas, 5 de cada, 240 s) e salva os pacotes em `execucoes/l2/`. Em seguida, o braço local
  (`rodar_braco_docker_a7l2.sh`: 5 repetições de `a7l2-go-go` com `--vxlan-mentored`, mesmo teto) e a análise
  (`a7l2_analise.py`).
- **Coleta 588–597 (11/12), DESCARTADA por defeito do auxiliar.** Nas execuções completas (8 links), a plataforma
  cria uma interface por link, numerada pela posição na topologia (`vx1-…` a `vx8-…`), com os /30 em
  10.0.0.32, .64, … e 10.0.1.0. O auxiliar só procurava `vx1-`. Assim, só o par do ARP teve enlace; nos outros
  sete, os quadros de camada 2 saíram pela rede roteada do Calico e não chegaram ao alvo (capturas de 1–2 KB). Os
  pacotes ficam em `execucoes/l2/` como registro e são excluídos da análise (`EXCLUIR` em `a7l2_analise.py`).
  **Correção (antes da nova coleta):** o auxiliar passou a montar o enlace **nas duas pontas**, como na F2, sem
  depender de nomes nem de parâmetros da plataforma. Ele lê do `MENTORED_IP_LIST` o próprio /30 e o IP do par no
  Calico, registra e remove a `vxN-*` da plataforma e cria a `eth0` como VXLAN ponto a ponto (`id 99`, porta 9999,
  `remote` = par, MTU 1400). O ping de verificação usa o endereço de enlace do par lido do IP_LIST. Validado no
  simulador com `--vxlan-mentored` atualizado (vxN por link, /30 a cada 32 endereços, VNI 99 a 106): 8/8 enlaces
  com ping de 5/5 nos dois sentidos, 8/8 ataques nas janelas e capturas só com o próprio ataque.
- **Execução de conferência 598 (`a7l2-rs-go`, 11/12), APROVADA.** A plataforma criou `vx1`…`vx8` com VNI 99 a 106
  (uma por link). O auxiliar montou as duas pontas nos 8 pares (`enlace-ok` nos 16 *pods*). Ping de 5/5 nos dois
  sentidos em todos os pares, com RTT mínimo de 30,7–30,8 ms (RS→GO). Os 8 ataques começaram nas janelas, e as
  capturas do alvo trazem só o próprio ataque: CDP 29.542, DHCP 10.051, MLD 72.306, NS 72.547, RA 11.685, STP conf
  55.590 e STP TCN 77.798 quadros; ARP 7. Ela conta como `rs-go` r1; faltam 5 `go-go` e 4 `rs-go`, intercalados.
- **Coleta completa (11/12): 603, 607, 610, 612, 613 (`go-go`) e 604, 606, 609, 611 (`rs-go`), mais a 598.** Os
  16 *pods* têm `enlace-ok` e VXLAN id 99 nas 10 execuções. O ping deu 5/5 em 157/160 *pods*; nos outros 3, o 1º
  pacote demorou e o 2º se perdeu na resolução ARP. RTT mínimo RS→GO: 30,6 ms (598, 611) e 36,0 ms (604, 606, 609).
  Desvio: a ordem não foi estritamente intercalada (604→606 `rs-go`, 612→613 `go-go`). Pacotes fora do git a partir
  desta data (tamanho e SHA-256 no `README.md`). Braço local concluído (5/5).
- **Resultado (11/12): `A7L2_RESULTADO.md`.** P1 confirmada (40/40). P2 confirmada (8/8 ataques, crédito idêntico
  à F2, ao `go-go` e ao braço local). P3 refutada em parte: 5 de 7 inundações na faixa; RA 0,82 e TCN 0,89. O
  pré-registro diz "seis inundações", mas são sete; o veredito não depende da leitura. Diagnóstico pós-hoc do RA
  (`a7l2_diag_ra.sh`, não pré-registrado): o volume é limitado pelo processamento dos RAs no alvo (~17 mil rotas
  criadas). No mesmo nó, esse processamento freia o atacante; entre nós, o atacante vai ao teto (52 mil) e o
  excedente se perde antes da captura do alvo. O ARP spoof não gerou a notificação de varredura do Zeek da F2,
  porque no /30 não há o que varrer; o crédito (nenhum) é o mesmo.
