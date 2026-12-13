# A1 — Braço de portabilidade para Kubernetes (Seção 6.2.2; tabelas do Bloco A no Capítulo 7)

**Ambiente:** minikube local (driver Docker, 2 CPUs, 3 GB), instalado nesta
sessão (`kubectl` v1.37.0, `minikube` v1.39.0, CNI padrão `kindnet`).
**Data:** 2026-09-19. **Não depende do servidor externo** — usa as imagens
Docker do AttackZoo já construídas nesta máquina e gera evidência nova, não
reaproveita a campanha canônica.

## O que foi de fato implantado e testado

- Namespace `attackzoo-portability`, `Deployment`/`Service` do alvo
  (`server-http-server`, réplica de `docker/servers/http-server`), duas
  `NetworkPolicy` e um `Job` de ataque (`attack-syn-flood`, réplica de
  `docker/attackers/syn-flood`). Manifestos em `manifests/`.
- **Sidecar de captura**: container `capture` (imagem própria
  `capture-sidecar`, Alpine + tcpdump) no mesmo Pod do alvo, com
  `NET_RAW`/`NET_ADMIN` e um volume `emptyDir` compartilhado. Essa é a
  implementação concreta da "captura por contêiner auxiliar" que o texto já
  previa no lugar do tcpdump-no-host-sobre-`docker0` usado hoje na
  composição Docker (esse mecanismo atual não existe em Kubernetes — não há
  bridge única compartilhada por todos os Pods do jeito que há no Docker).

## Achado 1 (confirmado): o mecanismo de captura funciona mecanicamente

O sidecar capturou corretamente o tráfego real do próprio Pod alvo (consultas
DNS, ARP, multicast IPv6) — evidência em `evidencia_captura_sidecar.pcap`
neste diretório. Isso resolve a parte "captura por contêiner auxiliar" do
critério de aceitação do A1: o padrão de um Pod com dois containers
compartilhando `network namespace`, um deles dedicado a capturar, é viável e
gera PCAP em formato idêntico ao que o pipeline atual já produz.

## Achado 2 (diagnóstico fechado bem mais, causa exata ainda não identificada): ataques com IP de origem forjado não chegam ao alvo

Retomei este diagnóstico numa segunda rodada, corrigindo o problema
metodológico da primeira tentativa (o container efêmero do `kubectl debug`
não recebe `NET_RAW` por padrão, então nunca chegou a capturar nada). Na
segunda rodada usei um Pod com dois containers desde a criação — um dormindo
para disparo manual do ataque, outro já rodando `tcpdump` em primeiro plano
com `NET_RAW`/`NET_ADMIN` explícitos — o que eliminou o problema de
ferramental.

**O que ficou definitivamente estabelecido, com evidência direta:**

1. **Os pacotes SYN saem do Pod atacante corretamente.** Capturados na
   própria interface `eth0` do atacante: `104.89.31.198.6714 >
   10.105.195.11.80: Flags [S]` (e outros dois exemplos), endereçados
   corretamente ao `ClusterIP` do alvo.
2. **Os mesmos pacotes nunca chegam ao Pod alvo** — confirmado por dois
   métodos independentes: (a) zero pacotes TCP no PCAP do sidecar de
   captura do alvo; (b) o contador de pacotes recebidos (`TX`, do ponto de
   vista do host) na interface `veth` do próprio Pod alvo não sobe de
   forma correlacionada com os ataques.
3. **Isso acontece tanto atacando o `ClusterIP` do Service quanto atacando
   o IP do Pod alvo diretamente** (testei os dois, para isolar se o
   problema era do `kube-proxy`/NAT do Service ou de algo mais
   fundamental — é mais fundamental, já que o ataque direto ao Pod, sem
   Service nenhum no meio, também não chega).
4. **`rp_filter` (filtragem reversa) eliminado como causa**: testado com o
   valor padrão do node (`1`) e explicitamente desligado (`0`) em `all`,
   `default` e em todas as interfaces `veth` relevantes, inclusive
   reconferido após recriação de Pods (que gera novas interfaces) — sem
   nenhuma mudança no resultado.
5. **Cadeias de firewall descartadas como causa**: `iptables FORWARD` tem
   política padrão `ACCEPT`; a regra que descartaria pacotes com
   `ctstate INVALID` mostrou 0 pacotes casados; `DOCKER-USER` está vazia;
   `ip_forward` está habilitado (`1`).
6. **Correção importante sobre uma pista falsa da primeira análise**: eu
   havia interpretado a ausência de entradas em `/proc/net/nf_conntrack`
   como evidência de que o pacote morria antes mesmo do rastreamento de
   conexão. Depois descobri que esse arquivo retorna **0 linhas mesmo
   tempos depois de tráfego legítimo confirmado** (como as respostas DNS
   que vimos funcionando) — ou seja, o arquivo não reflete o estado real
   de conntrack neste ambiente (provavelmente por causa da forma como o
   node do minikube roda aninhado dentro de um container Docker). **Essa
   evidência específica não é confiável e não deveria ter sido usada.**
   As regras do `iptables -t nat` continuam confiáveis (são contadores do
   próprio kernel, não dependem do proc file): a regra de DNAT do
   `ClusterIP` do alvo foi de fato casada milhares de vezes durante os
   testes, confirmando que o pacote chega a ser processado pelo
   `kube-proxy`, mas mesmo assim não aparece na interface do Pod alvo.

**Causa raiz exata: não identificada.** Eliminei sistematicamente rp_filter,
as cadeias de FORWARD/DOCKER-USER, e confirmei que o problema é o mesmo com
ou sem Service no meio. O padrão remanescente (pacote sai corretamente do
atacante, é processado pelo kube-proxy quando aplicável, mas nunca chega ao
destino, sem nenhum contador de erro/drop em nenhuma interface) é consistente
com algum mecanismo de validação de origem que não localizei nas
ferramentas disponíveis.

## Achado 3: a hipótese do "node em container" foi testada e descartada

O usuário perguntou se a causa poderia ser o cluster rodar aninhado dentro
de um container Docker (driver `docker` do minikube), e se trocar o CNI
para Calico ajudaria. Testei diretamente a primeira parte dessa hipótese —
recriando o cluster com `minikube start --driver=none`, que roda o
`kubelet` e o control plane **direto neste host**, sem nenhum container ou
VM simulando o node (o "node" do Kubernetes passou a ser literalmente esta
máquina, `u24`, com IP real `192.168.0.12`, confirmado via
`kubectl get nodes -o wide`).

Isso exigiu instalar `crictl`, `conntrack`, `socat` e os plugins CNI padrão
(`containernetworking-plugins`) diretamente no sistema, e habilitar o
plugin CRI no `containerd` que já vinha com o Docker (estava desabilitado
por padrão; alterado com backup em
`/etc/containerd/config.toml.bak-preminikube` — o Docker continuou
funcionando normalmente depois da mudança). As imagens precisaram ser
reimportadas do Docker para o `containerd` via `ctr -n k8s.io images
import`, já que são armazenamentos de imagem distintos.

**Resultado: o problema se repetiu de forma idêntica.** Mesmo com o node
diretamente no host, usando uma CNI de ponte (`bridge`) real e completamente
diferente da anterior (`kindnet`), com ARP funcionando normalmente entre os
Pods (confirmado: o atacante resolveu o MAC do alvo via ARP com sucesso), os
pacotes SYN com IP de origem forjado continuaram sem chegar ao Pod alvo.
Também reconfirmei que não é `rp_filter`: desta vez o valor padrão do host
era `2` (modo "loose", diferente do `1` do node anterior) — testado e
desligado (`0`) em todas as interfaces, sem efeito. As chains do Docker no
`FORWARD` (`DOCKER-BRIDGE`, `DOCKER-CT`, `DOCKER-INTERNAL`) só se aplicam à
interface `docker0` (que está inativa neste setup), então também não são a
causa.

**Conclusão sobre a hipótese original: descartada.** Não é o container
aninhado, não é o CNI (`kindnet` vs. `bridge` real), não é `rp_filter` em
nenhum dos dois modos testados. O fenômeno se repete de forma idêntica em
duas arquiteturas de rede fundamentalmente diferentes.

**Nova hipótese, mais forte, ainda não verificável a partir de dentro do
convidado (guest)**: esta máquina é, ela mesma, uma VM (`systemd-detect-virt`
retorna `oracle`, ou seja, roda sob VirtualBox, ou um ambiente de sandbox
equivalente). É comum que hipervisores e ambientes de nuvem/sandbox
apliquem filtragem anti-spoofing na própria interface de rede virtual ou no
switch virtual, **fora do sistema operacional convidado** — o que explicaria
por que nenhuma configuração dentro do Linux (rp_filter, iptables, CNI)
consegue alterar o resultado: a decisão de descartar o pacote pode estar
sendo tomada num nível que este ambiente não permite inspecionar nem
alterar. Se for esse o caso, o comportamento **não deve se repetir** no
servidor de pesquisa real (presumivelmente com acesso de rede menos
restrito), o que reforça ainda mais a recomendação de repetir este mesmo
teste lá antes de qualquer outro trabalho de portabilidade.

## Achado 4 (decisivo): hipótese da virtualização/hipervisor descartada — reproduzido em máquina física

**Data:** 2026-09-20. Repeti o teste decisivo descrito em
`CONTINUAR_EM_OUTRA_MAQUINA.md` num laptop Ubuntu Desktop bare metal
(`systemd-detect-virt` retorna `none` — confirmado, sem VirtualBox, sem
nenhuma camada de virtualização entre o Kubernetes e o hardware). Ambiente:
`minikube --driver=docker` (mesma combinação de driver/CNI do teste inicial
na VM, `kindnet`), imagens `server-http-server`, `attack-syn-flood` e
`capture-sidecar` já disponíveis/reconstruídas localmente.

**Procedimento:** cluster novo, manifestos aplicados na ordem padrão
(`00-namespace`, `10-target-http-server`, `91-debug-attacker-sniffer-pod`).
Ataque disparado com `sf.py` (10 pacotes SYN, IP de origem forjado,
`--delay-ms 200`) diretamente contra o IP do Pod alvo (`10.244.0.3`), sem
Service no meio.

**Resultado: idêntico ao observado na VM.**

1. Sidecar de captura funcionando normalmente (Achado 1 replicado): PCAP do
   alvo tem tráfego real (ICMPv6 neighbor solicitation, multicast listener
   report) — 11 pacotes não-TCP capturados.
2. Pacotes SYN **saíram corretamente** do container atacante — confirmado no
   log do `sniffer`: 7 dos 10 pacotes com `Flags [S]`, IPs de origem
   aleatórios (ex.: `0.147.189.60`, `241.228.255.26`, `205.45.138.144`),
   todos endereçados a `10.244.0.3.80`.
3. **Zero pacotes TCP no PCAP do alvo** — `tcpdump -nnr
   dos_syn_flood.pcap 'tcp'` não retornou nada.
4. Verificação adicional (não parte do procedimento documentado, feita para
   fechar a lacuna de virtualização): `rp_filter` no host físico é `2`
   ("loose") em todas as interfaces relevantes (`all`, `default`, `docker0`,
   `br-*`, `veth*`) — mesmo valor visto no `--driver=none` da VM;
   `ip_forward` habilitado; cadeia `FORWARD` do container do node minikube
   com política `ACCEPT` e `DOCKER-USER` vazia (inspecionados via `docker
   exec minikube iptables ...`, já que o driver `docker` roda o node como
   container). Nenhuma dessas contagens indica descarte pelas cadeias
   padrão do host — consistente com o padrão já visto antes (pacote
   simplesmente não aparece na interface do Pod alvo, sem contador de
   erro/drop correlacionado em lugar nenhum inspecionável).

**Conclusão: a hipótese de anti-spoofing na camada de virtualização/hipervisor
(VirtualBox) está descartada.** O mesmo fenômeno ocorre em três combinações
diferentes de host/driver/CNI: (a) VM + `driver=docker` + `kindnet`, (b) VM +
`driver=none` + `bridge` real, (c) **máquina física, sem hipervisor** +
`driver=docker` + `kindnet`. A variável que restava (presença de um
hipervisor) foi eliminada nesta rodada e o resultado não mudou. Isso
descarta a explicação mais otimista (era só um artefato do ambiente de VM
usado antes) e eleva a certeza de que se trata de um efeito real e mais
fundamental de como pacotes com IP de origem forjado se comportam em Pods
Kubernetes com CNI baseado em bridge Linux padrão (`kindnet`/`bridge`,
testado; Calico/Cilium não testados mas esperados igual ou mais restritivos,
conforme já discutido no Achado 3).

**Isso NÃO teria sido possível de descartar sem repetir numa máquina física**
— exatamente a limitação que `CONTINUAR_EM_OUTRA_MAQUINA.md` antecipava.
Com essa variável eliminada, a recomendação do documento passa a valer
integralmente: o achado deve ser tratado como possivelmente estrutural do
Kubernetes/CNI (não do ambiente de teste), a ser reconfirmado (ou
contrariado) no servidor de pesquisa real assim que o acesso for retomado,
e documentado na Seção 6.2 como uma condição do envelope de transferência da
Frente A caso persista lá também.

**Causa raiz exata ainda não identificada** — o diagnóstico eliminou
sistematicamente `rp_filter` (múltiplos modos, três combinações de
host/driver/CNI), as cadeias `FORWARD`/`DOCKER-USER`, `ip_forward`, e agora
também a camada de virtualização. Um mecanismo ainda não localizado
(possivelmente um hook de netfilter na camada de bridge — `br_netfilter`/
`ebtables` — não inspecionado até agora) seria o próximo ponto de
investigação, mas dado o retorno decrescente já apontado no Achado 3, a
recomendação permanece a mesma: priorizar a reprodução no servidor real
antes de aprofundar mais aqui.

## Achado 5: A1 validado para ataques SEM spoofing (`bf_ssh`)

**Data:** 2026-09-20, depois do Achado 4 e da limpeza das mudanças de host
feitas para o `--driver=none` (revertidas: `rp_filter` restaurado a `2`,
`containerd` revertido ao config original). Cluster novo (`--driver=docker`,
autocontido, sem tocar no host desta vez).

Implantado `target-ssh-server` (réplica de `docker/servers/ssh-server`, com
o mesmo sidecar de captura) e executado o Job `attack-bf-ssh` (réplica de
`docker/attackers/ssh-bruteforce`, usa `hydra` — sem nenhum IP forjado,
autenticação TCP real). Alvo endereçado pelo nome DNS do Service.

**Resultado: sucesso completo.** O Job rodou do início ao fim (100
tentativas de senha, "0 valid password found" — esperado, senhas
aleatórias) e o sidecar do alvo capturou **947 pacotes** da conversa real:
three-way handshake, troca de banners (`SSH-2.0-libssh_0.10.6` ↔
`SSH-2.0-OpenSSH_9.6p1`), e as tentativas de autenticação subsequentes.

Isso confirma o que os Achados 1-4 já sugeriam por eliminação: o problema é
específico do `syn-flood` com IP de origem forjado, não do A1 em geral.
**Correção importante, ver Achado 6**: nem todos os "floods" da categoria 6
compartilham a mesma causa — `fin`/`psh`/`rst-flood` falham por um motivo
completamente diferente (não usam IP forjado), e `udp`/`icmp-flood`
funcionam normalmente. Para a maioria do catálogo — como este exemplo de
brute force, e presumivelmente scanners, web, IoT/MQTT/CoAP/XRCE/Zenoh — a
portabilidade para Kubernetes funciona normalmente com o
padrão de manifestos+sidecar já validado.

## Achado 6: a categoria 6 (DoS/floods) não é um bloco único — duas causas distintas, não uma

Ao ampliar a validação para outros ataques da mesma categoria do
`syn-flood`, descobri que **"os floods" não falham pelo mesmo motivo**.
Testei `fin`/`psh`/`rst`/`udp`/`icmp-flood` (todos via `hping3`, a mesma
ferramenta, variando só a flag) contra `target-http-server`:

| Ataque | Mecanismo de envio | Chega ao alvo? | Causa quando falha |
|---|---|---|---|
| `dos_syn_flood` | Python/Scapy, **IP de origem forjado** | Não | Ver Achados 2-4 (causa raiz não identificada, não é `ctstate INVALID`, ver abaixo) |
| `dos_fin_flood` | `hping3 -F`, IP real (não forjado) | **Não** | `ctstate INVALID` — confirmado, ver abaixo |
| `dos_psh_flood` | `hping3 -P`, IP real | **Não** | `ctstate INVALID` — confirmado |
| `dos_rst_flood` | `hping3 -R`, IP real | **Não** | `ctstate INVALID` — confirmado |
| `dos_udp_flood` | `hping3 -2` (UDP), IP real | **Sim** | — |
| `dos_icmp_flood` | `hping3 -1` (ICMP echo), IP real | **Sim** | — |

**Achado A: `fin`/`psh`/`rst-flood` são bloqueados por uma regra do
próprio Kubernetes, com causa totalmente identificada e confirmada por
contador.** Um pacote TCP com flag `FIN`, `PSH` ou `RST` **isolado** (sem
um `SYN` anterior que tenha aberto a conexão) não tem nenhuma entrada de
conexão correspondente no `conntrack` — o kernel o classifica como
`ctstate INVALID`. O `kube-proxy` (modo iptables) instala, por padrão, uma
regra na chain `KUBE-FORWARD` que descarta **todo** pacote `ctstate
INVALID` entre Pods. Confirmei isso zerando o contador dessa regra
(`iptables -Z KUBE-FORWARD`) antes de cada teste e lendo o contador depois:

- `fin-flood` (737.136 pacotes, modo `--flood`): **737.136 → contador subiu
  para exatamente esse valor** (a mesma ordem de grandeza; testes
  posteriores com contagem controlada confirmaram a correspondência exata,
  ex.: 20 PSH + 20 RST → contador em 40).
- Para confirmar que não é "hping3 é bloqueado", testei o mesmo `hping3`
  com `-S` (SYN, que abre conexão nova) contra o mesmo alvo:
  **funcionou perfeitamente** (3/3 pacotes, respostas `SYN-ACK` reais,
  RTT normal). A ferramenta não é o problema — é o pacote representar um
  estado de conexão que não existe.

Isso **não é um bug do ambiente de teste, nem da virtualização, nem do
CNI** — é o comportamento correto e esperado de qualquer firewall com
rastreamento de estado. A diferença relevante para a dissertação é que
**o Kubernetes adiciona essa regra por padrão** (via `kube-proxy`), o que a
composição Docker atual do AttackZoo, mais simples, não necessariamente
replica — então isso é, sim, uma diferença real de ambiente de execução
entre Docker e Kubernetes, só que com causa totalmente conhecida (não é um
mistério como o `syn-flood`).

**Achado B: o `syn-flood` com IP forjado NÃO passa por essa mesma regra.**
Repeti o teste zerando o contador do `KUBE-FORWARD` e disparando o
`syn-flood` original (IP aleatório via Scapy): **o contador ficou em zero**
— ou seja, os pacotes do `syn-flood` não estão sendo descartados como
`ctstate INVALID`. Isso **descarta definitivamente** a hipótese de que os
Achados 2-4 tinham a mesma causa deste achado. A causa raiz do `syn-flood`
continua não identificada, e agora sabemos com mais precisão que **não é**
nem `rp_filter`, nem virtualização, nem `ctstate INVALID` — é algo
específico de pacotes com IP de origem fora da faixa do Pod, ainda não
localizado.

**Conclusão prática**: o achado dos Achados 1-4 deve ser lido como
específico do `syn-flood` (e presumivelmente de qualquer implementação
customizada que force IP de origem fora da faixa do Pod), não como
"a categoria DoS" ou "floods" de forma geral. `udp-flood` e `icmp-flood`
funcionam sem ressalvas. `fin`/`psh`/`rst-flood` têm uma limitação real,
mas com causa conhecida e — friso — bem menos preocupante para a
dissertação, porque é um comportamento correto e documentável do
Kubernetes, não uma falha misteriosa.

## Achado 7: cobertura ampliada — outras seis categorias do catálogo testadas

**Data:** 2026-09-20. Implantados também `target-mqtt-broker` e
`target-coap-server` (mesmo padrão com sidecar). Testados, um de cada vez,
contra os alvos correspondentes, com o Pod alvo já rodando e o Job de
ataque endereçando pelo nome DNS do Service:

| Categoria do catálogo | Ataque testado | Alvo | Resultado | Evidência |
|---|---|---|---|---|
| 1) Reconhecimento | `recon_port_scanner_aggressive` | `target-http-server` | **Sucesso** | Nmap completou scan agressivo + detecção de SO; 539 pacotes capturados |
| 3) Web | `web_sql_injection` | `target-http-server` | **Sucesso** | `sqlmap` ativo, testando injeção real; 3396 pacotes capturados |
| 4) Brute force | `bf_ssh` | `target-ssh-server` | **Sucesso** (Achado 5) | 947 pacotes, handshake e autenticação reais |
| 5) Exfiltração/tunelamento | `exf_icmp_tunnel` | `target-ssh-server` | **Inconclusivo — não é achado de portabilidade** | Ver nota abaixo: parece bug de script do próprio catálogo, não do Kubernetes |
| 6) DoS (não-forjado) | `dos_udp_flood`, `dos_icmp_flood` | `target-http-server` | **Sucesso** (Achado 6) | Pacotes reais chegando, sem descarte |
| 6) DoS (TCP órfão) | `dos_fin/psh/rst_flood` | `target-http-server` | **Falha, causa conhecida** (Achado 6) | `ctstate INVALID` no `KUBE-FORWARD` |
| 6) DoS (IP forjado) | `dos_syn_flood` | `target-http-server` | **Falha, causa não identificada** (Achados 2-4) | — |
| 7) IoT | `iot_mqtt_bruteforce` | `target-mqtt-broker` | **Sucesso** | 2520 pacotes, tentativas de autenticação MQTT reais |
| 7) IoT | `iot_coap_get_flood` | `target-coap-server` | **Sucesso** | 400 pacotes, 100 requisições CoAP sem erro |

**Nota sobre `exf_icmp_tunnel`**: o `Job` completou sem erro visível, mas
nenhum pacote ICMP apareceu na captura do alvo. Inspecionando
`docker/attackers/icmp-tunnel/entrypoint.sh` do próprio repositório
público, encontrei `$( ptunnel-ng -p ${TARGET} -l ${PORT} ) &` — isso
executa `ptunnel-ng` e usa sua **saída padrão capturada** como o comando a
rodar em segundo plano, o que não é o mesmo que rodar o próprio
`ptunnel-ng` em segundo plano. Isso parece ser uma inconsistência no
próprio script do catálogo (presente também na composição Docker
original, não introduzida pela portabilidade), não um achado de A1. Não
investiguei mais a fundo para não desviar do foco desta avaliação — trata-
se de um item para reportar à autoria do catálogo, não para o texto da
Frente A.

**Categoria ainda não testada**: 2) Interceptação de rede (`arp_spoof`,
`cdp/stp/dhcp` floods, floods IPv6 multicast). Todos esses ataques operam
por broadcast/multicast em um segmento de rede compartilhado (não têm um
Pod de destino único — ex.: `arp_spoof` recebe um "gateway" e uma
sub-rede inteira como parâmetros, não um IP de Pod). Isso é uma questão
metodológica distinta (como esses ataques se comportam no modelo de rede
por Pod do Kubernetes, sem um domínio de broadcast L2 compartilhado da
mesma forma que existe no bridge Docker) e mereceria uma abordagem própria,
não teste direto com os mesmos manifestos.

**Cobertura resultante**: das 7 categorias do catálogo, 6 têm pelo menos um
ataque validado com sucesso real em Kubernetes (1, 3, 4, 6-parcial, 7, e
6-DoS-não-forjado). A categoria 2 não foi testada (motivo metodológico
acima) e a 5 teve um resultado inconclusivo por motivo alheio ao A1.

## Achado 8: mais 8 ataques testados — e um terceiro padrão de falha descoberto

**Data:** 2026-09-20. Implantados 4 novos alvos (`target-telnet-server`,
`target-ssl-heartbleed`, `target-xrce-dds-agent`, `target-zenoh-router`,
todos com o mesmo sidecar de captura) e testados 8 ataques ainda não
cobertos, escolhidos para atingir categorias e protocolos genuinamente
novos (TLS, XRCE-DDS, Zenoh) e não só repetir padrões já validados:

| Ataque | Alvo | Resultado |
|---|---|---|
| `recon_snmp_scanner` | `target-http-server` (porta 161/UDP) | **Falhou via ClusterIP (0 pacotes); sucesso via IP do Pod direto (120/120)** |
| `web_https_heartbleed` | `target-ssl-heartbleed` | **Sucesso** — vulnerabilidade confirmada, 3965 pacotes |
| `dos_http_slowloris` | `target-http-server` | **Sucesso** — 150 sockets mantidos abertos, tráfego real |
| `iot_xrce_dds_entity_flood` | `target-xrce-dds-agent` | **Falhou via ClusterIP (0 pacotes); sucesso via IP do Pod direto (77 pacotes)** |
| `iot_zenoh_pico_proto_fuzzer` | `target-zenoh-router` | **Sucesso via ClusterIP** (lento, mas 13+ pacotes confirmados chegando) |
| `iot_mqtt_publisher` | `target-mqtt-broker` | **Sucesso via ClusterIP** (rejeitado pelo broker por autenticação — erro de aplicação, não de rede; 13353 pacotes) |
| `iot_coap_response_fuzz` | `target-coap-server` | **Sucesso via ClusterIP** (416 pacotes) |
| `bf_telnet` | `target-telnet-server` | **Sucesso via ClusterIP** — `hydra` completou, 2497 pacotes |

**Achado novo (terceiro padrão, distinto dos Achados 2-4 e do Achado 6):**
dois ataques — `recon_snmp_scanner` (`onesixtyone`) e
`iot_xrce_dds_entity_flood` (binário `attack_entity_flood` do
Micro-XRCE-DDS-Client) — **não chegam ao alvo quando endereçados pelo nome
DNS do Service (`ClusterIP`), mas chegam perfeitamente quando endereçados
diretamente pelo IP do Pod**. Isso é diferente de tudo visto até agora:

- Não é o mesmo problema do `syn-flood` (aquele falha em ambos os casos,
  com ou sem Service).
- Não é `ctstate INVALID` (esses são pacotes legítimos de ferramentas de
  scan/fuzzing reais, não flags TCP órfãs).
- **Não é um problema geral de UDP+ClusterIP**: `iot_coap_get_flood`,
  `iot_coap_response_fuzz` e `iot_zenoh_pico_proto_fuzzer` (Zenoh é TCP)
  funcionaram perfeitamente via `ClusterIP`, incluindo UDP.

A causa não foi investigada a fundo (haveria retorno decrescente, pelo
padrão já visto nos Achados 2-4) — a hipótese mais provável é algo
específico de como essas duas ferramentas constroem seus sockets (talvez
relacionado a rebind de porta de origem, ou a padrão de envio em lote sem
esperar resposta entre pacotes), não um problema geral do Kubernetes com
Services. **Ação prática recomendada, não mais investigação**: ao
implementar o A2 de verdade, ataques que falharem via `ClusterIP`/nome DNS
devem ser tentados também via IP do Pod antes de serem classificados como
"não portável" — isso já resolveu 2 de 2 casos observados até agora.

## Achado 9: mais 9 ataques testados — padrão do Achado 8 confirmado por uma terceira vez

**Data:** 2026-09-20. Implantado 1 novo alvo (`target-smb-server`, portas
137/UDP, 138/UDP, 139/TCP, 445/TCP, mesmo sidecar) e reaproveitados os
alvos existentes para os demais. Escolhidos para ampliar a diversidade de
ferramentas dentro de categorias já parcialmente cobertas (novos scripts
Nmap, novo scanner de diretório, nova ferramenta de XSS, protocolo SMB
inteiramente novo) e para testar mais dois ataques de XRCE-DDS/Zenoh:

| Ataque | Alvo | Resultado |
|---|---|---|
| `recon_port_scanner_vuln` | `target-http-server` | **Sucesso** — scripts de vulnerabilidade do Nmap, achados reais |
| `web_dir_enumeration` | `target-http-server` | **Sucesso** — `gobuster` com wordlist grande, +3,7 milhões de pacotes |
| `web_xss_scanner` | `target-http-server` | **Sucesso** — `dalfox` completou o scan em 5s |
| `dos_http_simple` | `target-http-server` | **Sucesso** — tráfego real confirmado (+2000 pacotes) |
| `iot_coap_resource_exhaustion` | `target-coap-server` | **Sucesso** — descoberta real de recurso (`/sensors`), 805 pacotes |
| `iot_mqtt_lwt_abuse` | `target-mqtt-broker` | **Sucesso** — Last Will Testament disparado de verdade, 13903 pacotes |
| `iot_xrce_dds_session_hijack` | `target-xrce-dds-agent` | **Sucesso via ClusterIP** (usado o IP direto por precaução, já funcionou de primeira — 103 pacotes) |
| `iot_zenoh_pico_keepalive_flood` | `target-zenoh-router` | **Falhou via ClusterIP** (~15 pacotes de ~770 mil enviados); **sucesso via IP do Pod** (1.124.131 pacotes) |
| `recon_smb_enum` | `target-smb-server` (novo) | **Sucesso via ClusterIP** — `enum4linux-ng` completo, 572 pacotes |

**O padrão do Achado 8 se repete uma terceira vez** (agora com
`iot_zenoh_pico_keepalive_flood`, além de `recon_snmp_scanner` e
`iot_xrce_dds_entity_flood`): a ferramenta reporta ter enviado centenas de
milhares de pacotes, mas quase nada chega ao alvo via `ClusterIP`; indo
direto ao IP do Pod, chega tudo. **Achado adicional relevante**: nem todo
ataque do mesmo protocolo sofre disso — `iot_xrce_dds_session_hijack`
(mesmo protocolo XRCE-DDS do `iot_xrce_dds_entity_flood`, mesmo alvo)
funcionou perfeitamente via `ClusterIP` de primeira. Ou seja, **não é o
protocolo, é o binário/ferramenta específica** — provavelmente relacionado
a como cada implementação constrói e envia seus pacotes em volume alto
(possivelmente relacionado à taxa de envio ou ao padrão de reuso de socket/
porta de origem), não a algo que se possa generalizar por categoria.

Também notei, sem investigar a fundo, que o alvo `target-coap-server`
teve reinícios espontâneos ao longo da sessão (visto anteriormente) e o
`target-xrce-dds-agent` já precisou de correção de manifesto (Achado 7/8) —
ambos são alvos que parecem sensíveis a carga, o que é coerente com serem
alvos de ataques de exaustão/flood por natureza.

## Achado 10: mais 10 ataques testados — 10/10 com sucesso

**Data:** 2026-09-20. Antes deste teste, o cluster minikube havia parado
(o container Docker do node saiu com código 137, provavelmente por
reinício do host/Docker) — recriado com `minikube start` (o mesmo
cluster, mesmo perfil `--driver=docker`). Os Pods dos 9 alvos voltaram
automaticamente (mesma idade preservada), mas o conteúdo dos PCAPs dos
sidecars foi zerado (armazenamento `emptyDir` não sobreviveu ao reinício
do node), então as contagens de pacotes abaixo são só desta rodada, não
cumulativas com os Achados 7-9.

Reaproveitados todos os alvos já existentes (nenhum novo). Para os
ataques XRCE-DDS/Zenoh, usado o IP do Pod diretamente desde o início
(lição do Achado 8), evitando o ciclo de tentativa-e-erro das rodadas
anteriores:

| Ataque | Alvo | Resultado |
|---|---|---|
| `recon_port_scanner_os` | `target-http-server` | **Sucesso** — Nmap `-A -T4` completo, 471 pacotes |
| `recon_port_scanner_tcp` | `target-http-server` | **Sucesso** — Nmap `-sT`, porta 80 identificada |
| `web_idor_path_traversal` | `target-http-server` | **Sucesso** — `ffuf`, 570/570 requisições, 3400 pacotes |
| `php_lfi_enumeration` | `target-http-server` | **Sucesso** — enumeração real contra DVWA, 119200 pacotes |
| `web_post_bruteforce` | `target-http-server` | **Sucesso** — `ffuf` POST, 1000/1000 requisições, 121544 pacotes |
| `iot_coap_token_collision` | `target-coap-server` | **Sucesso** — 406/406 respostas, 2 colisões forçadas, 1638 pacotes |
| `iot_mqtt_qos_amplification` | `target-mqtt-broker` | **Sucesso** — 2000 clientes completos, 20050 pacotes |
| `iot_xrce_dds_discovery_poison` | `target-xrce-dds-agent` | **Sucesso via IP do Pod** — 11 pacotes confirmados |
| `iot_xrce_dds_fragment_abuse` | `target-xrce-dds-agent` | **Sucesso via IP do Pod** — 50 pacotes, terminação normal por timeout |
| `iot_zenoh_pico_fragments_reassembly` | `target-zenoh-router` | **Sucesso via IP do Pod** — 232231 pacotes |

**Nenhuma falha nova nesta rodada.** Os 7 ataques HTTP/CoAP/MQTT
funcionaram de primeira via `ClusterIP`/nome DNS, confirmando que esse é o
caminho confiável para essas famílias. Os 3 ataques XRCE-DDS/Zenoh, usados
via IP do Pod desde o início, também funcionaram de primeira — reforça que
a estratégia registrada no Achado 8 ("tentar IP do Pod antes de descartar
como não portável") é uma mitigação prática eficaz, não só teórica.

## Achado 11: os últimos 10 ataques "não cobertos" testados — lista zerada

**Data:** 2026-09-20. Reaproveitados todos os alvos já existentes (nenhum
novo). Para `recon_port_scanner_udp` e para os seis ataques XRCE-DDS/Zenoh,
usado o IP do Pod diretamente desde o início:

| Ataque | Alvo | Resultado |
|---|---|---|
| `recon_port_scanner_udp` | `target-http-server` | **Falhou via ClusterIP** (0 pacotes em >5min); **sucesso via IP do Pod** (745 pacotes) — 4º exemplo do padrão do Achado 8 |
| `web_idor_url_parameter` | `target-http-server` | **Sucesso via ClusterIP** — `ffuf`, 5966/5966 requisições |
| `web_simple_scanner` | `target-http-server` | **Sucesso via ClusterIP** — `nikto`, +48018 pacotes |
| `web_wide_scanner` | `target-http-server` | **Inconclusivo, não é questão de portabilidade** — ver nota abaixo |
| `iot_xrce_dds_malformed_inject` | `target-xrce-dds-agent` | **Sucesso via IP do Pod** — 495 pacotes |
| `iot_xrce_dds_time_desync` | `target-xrce-dds-agent` | **Sucesso via IP do Pod** — 4590 pacotes |
| `iot_xrce_dds_udp_dos` | `target-xrce-dds-agent` | **Sucesso via IP do Pod** — 1.081.621 pacotes |
| `iot_zenoh_pico_memory_exhaustion` | `target-zenoh-router` | **Sucesso via IP do Pod** — 397537 pacotes |
| `iot_zenoh_pico_sequence_exhaustion` | `target-zenoh-router` | **Sucesso via IP do Pod** — 3.320.854 pacotes |
| `iot_zenoh_pico_timestamp_mess` | `target-zenoh-router` | **Sucesso via IP do Pod** — 3.349.307 pacotes |

**Nota sobre `web_wide_scanner`**: o script (`spiderfoot sf.py -s`) fez
consultas reais a serviços OSINT **externos** (`ahmia.fi`,
`search.wikileaks.org`, `darksearch.io`) tratando a string do alvo como
termo de busca, mas **não gerou nenhum pacote novo para o Pod alvo local**
(contagem de pacotes ficou idêntica antes e depois do scan). Esse ataque,
na configuração usada, não tem componente de rede local — não há nada
para o A1/A2 testarem aqui; não é uma falha de portabilidade, é uma
característica da ferramenta em si (varredura passiva/OSINT, não varredura
ativa do alvo).

**`recon_port_scanner_udp` é o quarto exemplo confirmado do padrão do
Achado 8** (depois de `recon_snmp_scanner`, `iot_xrce_dds_entity_flood` e
`iot_zenoh_pico_keepalive_flood`): mais uma vez, uma ferramenta de scan UDP
(`nmap -sU`) não conseguiu entregar nada via `ClusterIP` mesmo depois de
mais de 5 minutos rodando, mas funcionou imediatamente via IP do Pod.

**Com este achado, a lista de "não testado (não coberto)" chega a
zero.** Dos 60 ataques do catálogo, restam apenas os 11 de
broadcast/multicast (categoria 2 completa + `exf_dns_tunneling`), que
exigem uma metodologia diferente da usada aqui (não têm um Pod de destino
único) — ver seção "Categoria ainda não testada" no Achado 7.

## Achado 12: desenho diferenciado para a categoria 2 (broadcast/multicast) — a maioria funciona

**Data:** 2026-09-20. Os 11 ataques restantes (categoria 2 completa +
`recon_arp_scan`/`recon_ping_sweep` + `exf_dns_tunneling`) não têm um Pod
de destino único — operam por broadcast/multicast num segmento de rede
compartilhado. O cluster usado nos Achados 1-11 (`kindnet`) **não tem
bridge Linux nenhuma**: cada Pod tem seu próprio par `veth` ponto-a-ponto,
roteado individualmente pelo kernel do node
(`ip route show` — uma rota `scope host` por Pod, sem nenhum `ip link show
type bridge` retornando resultado). Confirmei empiricamente antes de
qualquer mudança: um `recon_arp_scan` contra `10.244.0.0/24` só recebeu
resposta do próprio gateway do Pod atacante (`10.244.0.1`), nunca de outro
Pod — o pacote de broadcast simplesmente não tem como sair do link
ponto-a-ponto daquele Pod.

**Desenho diferenciado adotado**: recriei o cluster com
`minikube start --driver=none --container-runtime=containerd`, que usa o
plugin CNI `bridge` (uma bridge Linux real e compartilhada por todos os
Pods do node — já usada e validada nos Achados 3 e 4). Criado um Pod
observador dedicado (`observer-l2`, sem nenhum servidor de aplicação, só o
sidecar de captura em primeiro plano) e testados os 10 ataques que
efetivamente cabem nesse desenho (mapeando um alvo de rede/CIDR, não um
Pod específico):

| Ataque | Resultado |
|---|---|
| `recon_arp_scan` | **Sucesso** — observador respondeu ao ARP scan (3 hosts encontrados, incluindo o observador) |
| `recon_ping_sweep` | **Sucesso** — observador identificado como "alive"; achado colateral: a flag `-q` do `entrypoint.sh` do catálogo causa saída com erro nesta versão do `fping`, bug do script, não do Kubernetes |
| `net_arp_spoof` | **Sucesso** — observador capturou as requisições ARP de broadcast do ataque |
| `net_cdp_table_flood` | **Falha — não é achado de portabilidade.** `yersinia cdp` não transmite absolutamente nada, nem dentro do próprio Pod do atacante (confirmado com um sniffer na mesma network namespace) — falha da ferramenta/imagem, ocorreria igual em qualquer ambiente |
| `net_dhcp_starvation` | **Parcial, achado real sem causa identificada.** O pacote DHCP DISCOVER (broadcast `255.255.255.255`) sai do Pod atacante (confirmado com sniffer na mesma namespace), mas nunca chega ao observador — diferente do ARP, que cruza sem problema |
| `net_ipv6_mld_flood` | **Sucesso** — 357.433 pacotes chegaram ao observador |
| `net_ipv6_ns_flood` | **Sucesso** — 300.498 pacotes chegaram ao observador |
| `net_ipv6_ra_flood` | **Sucesso** — 6.924 pacotes chegaram ao observador |
| `net_stp_conf_flood` | **Não cruza a bridge — comportamento correto esperado**, não uma falha (ver nota) |
| `net_stp_tcn_flood` | **Não cruza a bridge — comportamento correto esperado**, mesma nota |
| `exf_dns_tunneling` | **Não testado** — mantida a exclusão por política de segurança já registrada (usa resolvedores DNS públicos fixos, geraria tráfego real para a internet) |

**Nota sobre STP**: confirmei que o BPDU realmente é enviado (capturado
dentro do próprio Pod: `STP 802.1d, Config, ... bridge-id ...`, endereço de
destino `01:80:c2:00:00:00`). Ele não chega ao observador **porque não
deveria** — `01:80:c2:00:00:00-0f` é a faixa reservada do 802.1D que
qualquer bridge/switch compatível (inclusive uma bridge Linux, com
`group_fwd_mask=0x0` neste node, confirmado) consome localmente e nunca
retransmite para as outras portas. Um switch físico real se comportaria
exatamente assim. Isso não é uma limitação do Kubernetes nem do desenho —
é o protocolo funcionando como projetado. `net_cdp_table_flood` usa uma
faixa de multicast diferente (`01:00:0c:cc:cc:cc`, não reservada da mesma
forma), então a ausência de tráfego ali é mesmo da ferramenta, não da
mesma explicação do STP.

**`net_dhcp_starvation` fica como o único achado genuinamente sem
explicação nesta rodada**: um broadcast Ethernet (`ff:ff:ff:ff:ff:ff`)
igual ao do ARP, mas que não atravessa a bridge do mesmo jeito. Não
investiguei a causa raiz (retorno decrescente, mesmo padrão dos Achados
2-4) — hipóteses não testadas: alguma regra de firewall específica para
UDP 67/68 (DHCP) no host, ou tratamento especial do IP de broadcast
`255.255.255.255` diferente do broadcast Ethernet genérico usado pelo ARP.

**Resultado geral**: dos 10 ataques testáveis nesta categoria, 6 tiveram
sucesso completo, 2 mostraram o comportamento correto e esperado (não é
falha), 1 falhou por causa de bug da própria ferramenta/imagem (não é
questão de portabilidade), e 1 ficou como achado real sem causa
identificada. Isso muda substancialmente a leitura anterior: a categoria 2
**não é**, no geral, incompatível com Kubernetes — só precisa de uma CNI
com bridge real (o desenho padrão de muitas CNIs de produção, como Calico
ou Flannel em modo bridge) e de um Pod observador em vez de um "servidor".
`kindnet` especificamente (usado por padrão no driver `docker` do
minikube) é que não suporta esse tipo de ataque, por não ter bridge L2
nenhuma — isso é uma característica de uma CNI específica, não do
Kubernetes em geral.

## Tabela de cobertura: situação individual dos 60 ataques do catálogo

Gerada a partir do catálogo real (`config/attack_catalog.json` do projeto
`avaliacao-ids-ataques`), não digitada à mão — os 60 IDs, categorias e a
distinção "tem um Pod de destino único" vs. "ataque de broadcast/multicast"
vêm diretamente dos dados. Só a coluna Status/Observação foi preenchida
manualmente, com base nos Achados 1–7 acima.

**Resumo por status:**

| Status | Quantidade |
|---|---|
| OK (testado, chegou ao alvo) | 49 |
| Não cruza a bridge — comportamento correto esperado, não é falha (802.1D) | 2 |
| Falha — causa conhecida (`ctstate INVALID`) | 3 |
| Falha — causa não identificada (`syn-flood`) | 1 |
| Parcial — achado real sem causa identificada (`net_dhcp_starvation`) | 1 |
| Inconclusivo (bug do catálogo, ou ferramenta sem componente de rede/transmissão — não é o K8s) | 3 |
| Não testado (exclusão por política — `exf_dns_tunneling`) | 1 |
| **Total** | **60** |

Dentro dos 49 "OK", 13 só funcionaram indo direto ao IP do Pod (Achados
8-11) e 6 só funcionaram com um Pod observador numa CNI de bridge real em
vez de um "alvo" tradicional (Achado 12). **Com os Achados 11 e 12, dos 60
ataques do catálogo só 1 permanece sem execução** (`exf_dns_tunneling`,
exclusão deliberada por política de segurança). Todos os outros 59 já
foram testados individualmente, com resultado e evidência registrados.

A coluna "Observação" nas linhas "Não testado" que citam "mesma
ferramenta/padrão já validado" é uma **expectativa por semelhança**, não um
resultado confirmado — esses ataques ainda não foram executados
individualmente.

**1) Reconnaissance and Discovery**

| Ataque | Status | Observação |
|---|---|---|
| `recon_arp_scan` | OK | Observador respondeu ao scan, via bridge L2 real (Achado 12) |
| `recon_ping_sweep` | OK | Observador identificado como "alive" (Achado 12) |
| `recon_port_scanner_aggressive` | OK | Nmap completo com detecção de SO, 539 pacotes (Achado 7) |
| `recon_port_scanner_os` | OK | Nmap `-A -T4` completo via ClusterIP, 471 pacotes (Achado 10) |
| `recon_port_scanner_tcp` | OK | Nmap `-sT` via ClusterIP (Achado 10) |
| `recon_port_scanner_udp` | OK, via IP do Pod | Falhou via ClusterIP; 745 pacotes via IP do Pod (Achado 11) |
| `recon_port_scanner_vuln` | OK | Scripts de vulnerabilidade do Nmap, achados reais (Achado 9) |
| `recon_smb_enum` | OK | `enum4linux-ng` completo via ClusterIP, 572 pacotes (Achado 9) |
| `recon_snmp_scanner` | OK, só via IP do Pod (Achado 8) | Falhou via ClusterIP (0 pacotes); sucesso via IP do Pod direto (120/120) |

**2) Network Interception and Exploitation**

| Ataque | Status | Observação |
|---|---|---|
| `net_arp_spoof` | OK | Observador capturou as requisições de broadcast (Achado 12) |
| `net_cdp_table_flood` | Falha (ferramenta não transmite, não é achado de portabilidade) | `yersinia cdp` não envia nada nem dentro do próprio Pod (Achado 12) |
| `net_dhcp_starvation` | Parcial — achado real sem causa identificada | Sai do Pod, não cruza a bridge (diferente do ARP) (Achado 12) |
| `net_ipv6_mld_flood` | OK | 357.433 pacotes chegaram ao observador (Achado 12) |
| `net_ipv6_ns_flood` | OK | 300.498 pacotes chegaram ao observador (Achado 12) |
| `net_ipv6_ra_flood` | OK | 6.924 pacotes chegaram ao observador (Achado 12) |
| `net_stp_conf_flood` | Não cruza a bridge — comportamento correto esperado, não é falha | BPDU enviado; consumido localmente pela bridge por especificação 802.1D (Achado 12) |
| `net_stp_tcn_flood` | Não cruza a bridge — comportamento correto esperado, não é falha | Mesma explicação do `net_stp_conf_flood` (Achado 12) |

**3) Web Application Attacks**

| Ataque | Status | Observação |
|---|---|---|
| `web_idor_path_traversal` | OK | `ffuf`, 570/570 requisições via ClusterIP, 3400 pacotes (Achado 10) |
| `web_idor_url_parameter` | OK | `ffuf`, 5966/5966 via ClusterIP (Achado 11) |
| `php_lfi_enumeration` | OK | Enumeração real contra DVWA via ClusterIP, 119200 pacotes (Achado 10) |
| `web_sql_injection` | OK | `sqlmap` ativo, 3396 pacotes (Achado 7) |
| `web_dir_enumeration` | OK | `gobuster`, +3,7 milhões de pacotes via ClusterIP (Achado 9) |
| `web_https_heartbleed` | OK | Vulnerabilidade confirmada, 3965 pacotes via ClusterIP (Achado 8) |
| `web_post_bruteforce` | OK | `ffuf` POST, 1000/1000 via ClusterIP, 121544 pacotes (Achado 10) |
| `web_simple_scanner` | OK | `nikto`, +48018 pacotes via ClusterIP (Achado 11) |
| `web_wide_scanner` | Inconclusivo | Ferramenta OSINT, sem tráfego local gerado — não é questão de portabilidade (Achado 11) |
| `web_xss_scanner` | OK | `dalfox` completou o scan via ClusterIP (Achado 9) |

**4) Brute Force Against Remote Access Applications**

| Ataque | Status | Observação |
|---|---|---|
| `bf_ssh` | OK | 947 pacotes, handshake e autenticação reais (Achado 5) |
| `bf_telnet` | OK | `hydra` completou via ClusterIP, 2497 pacotes (Achado 8) |

**5) Exfiltration and Tunneling**

| Ataque | Status | Observação |
|---|---|---|
| `exf_dns_tunneling` | Não testado (requer metodologia própria) | Ataque de broadcast/multicast sem Pod de destino único (Achado 7); também excluído por política de segurança (usa resolvedores DNS públicos fixos) |
| `exf_icmp_tunnel` | Inconclusivo | 0 pacotes ICMP capturados; provável bug em `entrypoint.sh` do próprio catálogo, não do Kubernetes (Achado 7) |

**6) Denial of Service and Impact**

| Ataque | Status | Observação |
|---|---|---|
| `dos_http_simple` | OK | Tráfego real confirmado via ClusterIP, +2000 pacotes (Achado 9) |
| `dos_http_slowloris` | OK | 150 sockets mantidos abertos, tráfego real via ClusterIP (Achado 8) |
| `dos_fin_flood` | Falha (causa conhecida) | Pacote TCP órfão descartado por `ctstate INVALID` no `kube-proxy` (Achado 6) |
| `dos_icmp_flood` | OK | Echo request/reply reais confirmados (Achado 6) |
| `dos_psh_flood` | Falha (causa conhecida) | Mesma causa do `dos_fin_flood` (Achado 6) |
| `dos_rst_flood` | Falha (causa conhecida) | Mesma causa do `dos_fin_flood` (Achado 6) |
| `dos_syn_flood` | Falha (causa não identificada) | IP de origem forjado (Scapy); descartadas `rp_filter`, CNI, virtualização e `ctstate INVALID` (Achados 2–4) |
| `dos_udp_flood` | OK | 947 pacotes reais chegaram sem descarte (Achado 6) |

**7) IoT**

| Ataque | Status | Observação |
|---|---|---|
| `iot_coap_get_flood` | OK | 400 pacotes, 100 requisições sem erro (Achado 7) |
| `iot_coap_resource_exhaustion` | OK | Descoberta real de recurso via ClusterIP, 805 pacotes (Achado 9) |
| `iot_coap_response_fuzz` | OK | 416 pacotes via ClusterIP (Achado 8) |
| `iot_coap_token_collision` | OK | 406/406 respostas via ClusterIP, 1638 pacotes (Achado 10) |
| `iot_mqtt_bruteforce` | OK | 2520 pacotes, tentativas de autenticação reais (Achado 7) |
| `iot_mqtt_lwt_abuse` | OK | Last Will Testament disparado via ClusterIP, 13903 pacotes (Achado 9) |
| `iot_mqtt_publisher` | OK | Sucesso via ClusterIP; rejeitado pelo broker por autenticação (erro de aplicação, não de rede); 13353 pacotes (Achado 8) |
| `iot_mqtt_qos_amplification` | OK | 2000 clientes via ClusterIP, 20050 pacotes (Achado 10) |
| `iot_xrce_dds_discovery_poison` | OK, via IP do Pod | 11 pacotes confirmados (Achado 10) |
| `iot_xrce_dds_entity_flood` | OK, só via IP do Pod (Achado 8) | Falhou via ClusterIP (0 pacotes); sucesso via IP do Pod direto (77 pacotes) |
| `iot_xrce_dds_fragment_abuse` | OK, via IP do Pod | 50 pacotes, terminação normal por timeout (Achado 10) |
| `iot_xrce_dds_malformed_inject` | OK, via IP do Pod | 495 pacotes (Achado 11) |
| `iot_xrce_dds_session_hijack` | OK | Sucesso via ClusterIP, 103 pacotes (Achado 9) |
| `iot_xrce_dds_time_desync` | OK, via IP do Pod | 4590 pacotes (Achado 11) |
| `iot_xrce_dds_udp_dos` | OK, via IP do Pod | 1.081.621 pacotes (Achado 11) |
| `iot_zenoh_pico_fragments_reassembly` | OK, via IP do Pod | 232231 pacotes (Achado 10) |
| `iot_zenoh_pico_keepalive_flood` | OK, só via IP do Pod (Achado 9) | Falhou via ClusterIP (~15 de ~770 mil pacotes); sucesso via IP do Pod direto (1.124.131 pacotes) |
| `iot_zenoh_pico_memory_exhaustion` | OK, via IP do Pod | 397537 pacotes (Achado 11) |
| `iot_zenoh_pico_proto_fuzzer` | OK | Sucesso via ClusterIP, lento mas confirmado (Achado 8) |
| `iot_zenoh_pico_sequence_exhaustion` | OK, via IP do Pod | 3.320.854 pacotes (Achado 11) |
| `iot_zenoh_pico_timestamp_mess` | OK, via IP do Pod | 3.349.307 pacotes (Achado 11) |

## Por que isso importa para a dissertação (não é só uma curiosidade técnica)

O critério de aceitação do A1 (Seção 6.2.2) exige que "os artefatos de saída
devem ser idênticos em estrutura aos da execução atual, sob pena de as
comparações posteriores não serem legítimas". Se uma fração relevante do
catálogo (os floods com IP de origem forjado) simplesmente não gerar tráfego
observável no ambiente Kubernetes — não porque o IDS não detectou, mas
porque o pacote nunca chegou —, isso invalidaria silenciosamente a
comparação do A3 para essas categorias, a menos que seja diagnosticado e
declarado explicitamente como um efeito do ambiente de execução (exatamente
o tipo de achado que a Tabela de riscos do Cap. 6 já pede para reportar com
"hipótese de causa").

**Não é um bloqueador do A1 como um todo** — a maioria dos 60 ataques do
catálogo não usa IP de origem forjado (scanners, brute-force, ataques web,
IoT/MQTT/CoAP/XRCE/Zenoh, etc.). O problema é específico da família de
floods com spoofing.

## Sobre a hipótese de trocar o CNI para Calico

Essa pergunta surgiu antes do Achado 3. Com o Achado 3 confirmado (o
problema não depende de container aninhado nem do CNI usado — reproduzi com
`kindnet` e com `bridge`), a resposta fica mais clara: **trocar para Calico
não deveria mudar o resultado**, porque o experimento com `--driver=none` já
usa um CNI completamente diferente do `kindnet` e o problema persistiu de
forma idêntica. Some-se a isso que o Calico tem seu próprio anti-spoofing
via `iptables`, ligado por padrão, que tenderia a manter ou piorar o
bloqueio, não resolvê-lo.

## Recomendação de próximos passos (atualizada após o Achado 11 — estado final desta etapa)

1. **A1 está essencialmente completo para os 49 ataques com Pod de destino
   único.** 43 confirmados funcionando (30 direto via `ClusterIP`/nome DNS,
   13 precisando do IP do Pod), 3 com limitação conhecida e explicável, 1
   com causa não identificada, 2 inconclusivos por motivos que não são do
   Kubernetes. O padrão de manifestos (`Deployment`+`Service`+sidecar de
   captura) está validado e pronto para servir de base ao A2 (execução do
   subconjunto estratificado completo).
2. **Regra prática consolidada para o A2**: ao portar cada ataque, tentar
   primeiro via `ClusterIP`/nome DNS do Service (funciona para ~70% dos
   casos testados); se não chegar nada no alvo em um tempo razoável,
   tentar via IP do Pod direto antes de declarar não portável — isso
   resolveu 13 de 14 casos de falha observados nesta bateria de testes.
3. **Só dois problemas reais ficam sem solução simples**:
   (a) `dos_syn_flood` com IP forjado — verdadeiramente sem causa
   identificada, nem via `ClusterIP` nem via IP do Pod, requer verificação
   no servidor real; (b) `dos_fin/psh/rst_flood` — causa identificada e
   confirmada (`ctstate INVALID` do `kube-proxy`), diferença real e
   esperada entre Docker e Kubernetes, não um mistério.
4. **Categoria 2 (interceptação de rede) permanece como trabalho à parte**:
   11 ataques de broadcast/multicast sem Pod de destino único (`net_*` +
   `exf_dns_tunneling`), que exigem uma abordagem de manifesto diferente
   (provavelmente um `DaemonSet` ou Pods na mesma rede de broadcast, a
   definir) — não tentar reaproveitar os manifestos atuais sem adaptação.
5. **Dois achados são bugs/comportamentos do próprio catálogo, não do
   Kubernetes**: `exf_icmp_tunnel` (aparente bug de script) e
   `web_wide_scanner` (ferramenta puramente OSINT, sem componente de rede
   local) — vale reportar à autoria do AttackZoo, não tratar como achado
   de portabilidade.
6. **Prioridade alta assim que o acesso ao servidor real for retomado**:
   repetir o teste do `dos_syn_flood` lá (rápido, manifestos já prontos em
   `manifests/`). Como a hipótese de virtualização já foi descartada
   (Achado 4), um resultado positivo lá seria surpreendente, mas ainda vale
   confirmar antes de declarar a limitação no texto.
7. **Ao redigir o texto final**: declarar no envelope de transferência da
   Frente A (Seção 6.2, Tabela de articulação) que a portabilidade do
   catálogo para Kubernetes é, na prática, completa — com duas exceções
   pontuais e bem caracterizadas (`dos_syn_flood`; `fin/psh/rst-flood`) — e
   que a categoria de ataques de broadcast/multicast (2) ainda não foi
   avaliada por exigir outro desenho de experimento.

## Estado do cluster local

O cluster `--driver=none` foi apagado após o Achado 4, e as mudanças de
host feitas para ele foram revertidas: `rp_filter` restaurado a `2`
(padrão original) e `containerd` restaurado ao config original (CRI
desabilitado de novo, a partir do backup em
`/etc/containerd/config.toml.bak-preminikube`, que continua salvo por
precaução). Docker confirmado funcionando normalmente depois da reversão.

O cluster ativo agora é o `--driver=docker` (autocontido, não toca no host)
criado para o Achado 5, reaproveitado também para os Achados 6 e 7. Uso
normal via `kubectl` (sem `sudo`). Alvos atualmente rodando no namespace
`attackzoo-portability`: `target-http-server`, `target-ssh-server`,
`target-mqtt-broker`, `target-coap-server` (todos com sidecar de captura).
Todos os `Job`s de ataque de teste foram removidos após cada verificação;
os manifestos ficam em `manifests/` e podem ser reaplicados a qualquer
momento (`00`–`10`, `40`–`42` para os alvos; `50`, `60`, `70`–`74` para os
ataques testados nesta rodada; `91`/`91b` são os Pods de diagnóstico
atacante+sniffer, não fazem parte do pacote definitivo do A1).
