# Continuar este diagnóstico num Ubuntu Desktop nativo (sem VM)

Leia isto primeiro se você é uma sessão nova do Claude Code, rodando no
laptop do usuário (Ubuntu Desktop, bare metal, sem hipervisor). Este
documento é autossuficiente — não pressuponha acesso a nada da máquina
anterior além do que o usuário colar/copiar manualmente.

## O que estamos tentando resolver

Numa máquina virtual (VirtualBox, sem suporte a virtualização aninhada),
testamos se pacotes com **IP de origem forjado** (`scapy`, usado por vários
ataques de flood do catálogo AttackZoo: SYN/FIN/PSH/RST/UDP flood) chegam a
um Pod alvo dentro de um cluster Kubernetes local. O resultado foi **não
chegam**, em duas arquiteturas de cluster completamente diferentes:

1. `minikube --driver=docker` (node = um container Docker, CNI `kindnet`).
2. `minikube --driver=none` (node = a própria VM, CNI `bridge` real).

Em ambos os casos, eliminamos sistematicamente: `rp_filter` (testado em
modo estrito, modo "loose" e desligado, em todas as interfaces), as cadeias
`FORWARD`/`DOCKER-USER`/`DOCKER-BRIDGE`/`DOCKER-CT` do iptables, e
`ip_forward` (confirmado habilitado). Nada resolveu.

**Hipótese restante**: a filtragem anti-spoofing pode estar acontecendo na
camada de virtualização (VirtualBox), fora do alcance do sistema
operacional convidado — o que explicaria por que nenhuma configuração
dentro do Linux mudou o resultado. **Esta é a única forma de testar essa
hipótese**: repetir o experimento numa máquina sem nenhuma camada de
virtualização entre o Kubernetes e o hardware.

## O que já sabemos que NÃO precisa ser re-testado

Não repita estes passos — já foram feitos e descartados como causa, em duas
arquiteturas diferentes:
- `rp_filter` em qualquer modo/interface.
- Cadeias `FORWARD`, `DOCKER-USER`, `DOCKER-BRIDGE`, `DOCKER-CT` do iptables.
- `ip_forward` desabilitado (estava sempre habilitado).
- Trocar de CNI (`kindnet` vs. `bridge`) não mudou nada — não vale a pena
  testar Calico/Cilium como "solução", eles tendem a ser mais restritivos
  com spoofing, não menos.

## Pré-requisitos a instalar no laptop

```bash
# Docker (se ainda não tiver)
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"   # depois relogar/reabrir terminal

# kubectl
KVER=$(curl -sL https://dl.k8s.io/release/stable.txt)
curl -sLO "https://dl.k8s.io/release/${KVER}/bin/linux/amd64/kubectl"
chmod +x kubectl && sudo mv kubectl /usr/local/bin/kubectl

# minikube
curl -sLo minikube https://storage.googleapis.com/minikube/releases/latest/minikube-linux-amd64
chmod +x minikube && sudo mv minikube /usr/local/bin/minikube
```

Como é um Ubuntu Desktop nativo, **não precisa do driver `--driver=none`**
(que exige instalar `crictl`/`containernetworking-plugins`/etc. e modificar
o `containerd` do sistema) — o objetivo aqui é só eliminar a virtualização,
não o container do node. Use `minikube start --driver=docker` normalmente
(mais simples, mais limpo, fácil de apagar depois). Se o resultado aqui
ainda assim falhar, aí sim vale repetir também com `--driver=none` para
isolar completamente as duas variáveis.

## Construir as imagens necessárias

```bash
git clone https://github.com/GT-IoTEdu/attackzoo-sbseg26.git
cd attackzoo-sbseg26
docker build -t server-http-server:latest -f docker/servers/http-server/Dockerfile docker
docker build -t attack-syn-flood:latest -f docker/attackers/syn-flood/Dockerfile docker
```

(Ajuste o contexto do `docker build` conforme a estrutura real do
Dockerfile — os `Dockerfile`s originais fazem `COPY attackers/syn-flood/...`
a partir da raiz de `docker/`, então o contexto de build é a pasta
`docker/`, não a pasta do próprio ataque.)

Crie também a imagem do sidecar de captura (não existe no repositório
público, foi criada nesta investigação):

```bash
mkdir -p /tmp/capture-sidecar && cd /tmp/capture-sidecar
cat > Dockerfile <<'EOF'
FROM alpine:3.20
RUN apk add --no-cache tcpdump
ENTRYPOINT ["/bin/sh", "-c", "tcpdump -i eth0 -U -s 0 -w /captures/${CAPTURE_FILE:-out.pcap}"]
EOF
docker build -t capture-sidecar:latest .
```

## Subir o cluster e carregar as imagens

```bash
minikube start --driver=docker --cpus=2 --memory=3000mb
minikube image load server-http-server:latest
minikube image load attack-syn-flood:latest
minikube image load capture-sidecar:latest
```

## Aplicar os manifestos

Os manifestos completos (namespace, Deployment+Service do alvo com sidecar
de captura, NetworkPolicy, Job de ataque) estão em `manifests/` neste mesmo
diretório (`a1_portabilidade_k8s/manifests/`) — copie essa pasta para o
laptop junto com este arquivo. Aplique nesta ordem:

```bash
kubectl apply -f manifests/00-namespace.yaml
kubectl apply -f manifests/10-target-http-server.yaml
kubectl -n attackzoo-portability rollout status deployment/target-http-server
```

## O teste decisivo (a parte que importa)

Não use o `Job` padrão (`30-attack-syn-flood-job.yaml`) para este teste —
ele não permite ver se os pacotes SAEM do atacante, só se chegam ao alvo.
Use o Pod de diagnóstico de dois containers (`91-debug-attacker-sniffer-pod.yaml`),
que já resolve isso corretamente (o `attack` container dorme, o `sniffer`
já roda `tcpdump` com `NET_RAW`/`NET_ADMIN` desde o início):

```bash
kubectl apply -f manifests/91-debug-attacker-sniffer-pod.yaml
kubectl -n attackzoo-portability wait --for=condition=Ready pod/debug-attacker-sniffer

# IP do pod alvo (ataque direto ao IP, sem depender do Service/DNS)
TARGET_IP=$(kubectl -n attackzoo-portability get pod -l role=target -o jsonpath='{.status.podIP}' 2>/dev/null || \
  kubectl -n attackzoo-portability get pod -l role=target -o jsonpath='{.items[0].status.podIP}')
echo "IP do alvo: $TARGET_IP"

# Dispara o ataque (10 pacotes, com IP de origem forjado)
kubectl -n attackzoo-portability exec debug-attacker-sniffer -c attack -- \
  python3 /tmp/sf.py -t "$TARGET_IP" -p 80 -c 10 --rate-pps 0 --delay-ms 200 --payload-size 0

sleep 3

# Confirma que os pacotes SAÍRAM do atacante (deve mostrar "Flags [S]" com IPs aleatórios)
kubectl -n attackzoo-portability logs debug-attacker-sniffer -c sniffer --tail=30 | grep "Flags \[S\]"

# O TESTE DECISIVO: os pacotes chegaram ao alvo?
TARGET_POD=$(kubectl -n attackzoo-portability get pod -l role=target -o jsonpath='{.items[0].metadata.name}')
kubectl -n attackzoo-portability exec "$TARGET_POD" -c capture -- \
  sh -c "tcpdump -nnr /captures/dos_syn_flood.pcap 'tcp' 2>/dev/null"
```

## Como interpretar o resultado

- **Se aparecerem pacotes TCP no último comando** (com `Flags [S]` e os
  mesmos IPs de origem aleatórios vistos no atacante): a hipótese da
  virtualização estava correta — o problema era específico do ambiente de
  VM anterior. Isso é uma ótima notícia para a Frente A: significa que o
  ambiente de pesquisa real (presumivelmente sem essa camada) deve
  funcionar normalmente, e o A1/A2/A3 podem seguir sem essa reserva.
- **Se continuar vazio**: a causa é mais fundamental do que suspeitávamos —
  algo específico de como floods com IP forjado se comportam em qualquer
  ambiente Kubernetes com CNI padrão (Docker bridge, kindnet, bridge
  simples), independente de virtualização. Isso viraria um achado real a
  declarar no texto (Seção 6.2, envelope de transferência da Frente A):
  parte do catálogo (a família de floods com spoofing) pode não ser
  portável para Kubernetes sem trabalho adicional (ex.: usar SR-IOV/
  macvlan, ou aceitar a limitação e documentá-la).

Registre o resultado (qualquer que seja) em
`Dissertacao/PLANO_DE_TRABALHO.md` (seção A1) e atualize o `RESUMO.md` deste
mesmo diretório com um "Achado 4", para manter o histórico coerente quando
a dissertação retomar de onde parou.

## Limpeza ao terminar

```bash
minikube delete
```
