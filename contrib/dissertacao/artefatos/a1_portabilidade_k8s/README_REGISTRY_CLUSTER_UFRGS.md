# Frente A — re-tentativa no cluster real (UFRGS) com imagens de registry

**Data:** 31/10/2026. Operacionaliza o unblock da frente A (QP4) decidido após a
qualificação. Complementa `RESUMO.md` e `TENTATIVA_KUBERNETES_REAL_CLUSTER_UFRGS.md`.

## Por que isto existe
A tentativa anterior no `kube.cluster-ufrgs.example` falhou com **`ErrImageNeverPull`**: os
manifestos usavam imagens **locais** (`imagePullPolicy: Never`, carregadas via
`minikube image load`), que um cluster real não tem como puxar. A estrutura dos
manifestos foi aceita (Deployment/Service/Job/sidecar válidos) — faltava só
**distribuir as imagens por um registry**.

**MENTORED saiu do caminho** (problemas estruturais que provavelmente não serão
corrigidos a tempo), então o alvo passa a ser o **cluster da UFRGS**, onde **sidecar de captura
funciona** — mantemos o sidecar `capture-sidecar` dos manifestos (a captura própria
que fizemos em `portabilidade-mentored/` (hoje `artefatos/a7_mentored/imagens_portadas/`) era para contornar a proibição de sidecar
do MENTORED; não é mais necessária aqui, mas continua disponível se útil).

## O que já está pronto neste diretório
- `manifests/` — originais (imagens locais, `Never`), para minikube/registro histórico.
- **`manifests-registry/`** — gerado por `gerar_manifestos_registry.sh`: mesmas specs,
  porém com **imagens de `docker.io/leftredshift/`** e **`imagePullPolicy: Always`**,
  e namespace `leonardobitzki` (o seu no cluster da UFRGS). Pronto para `kubectl apply`.
- `gerar_manifestos_registry.sh` — regenera `manifests-registry/` (parametriza registry/namespace).
- `publicar_imagens_attackzoo.sh` — constrói e publica as imagens do AttackZoo no
  registry, usando o mapeamento autoritativo de `attackzoo-sbseg26/docker/build-images.sh`
  (70 imagens + `capture-sidecar`). Aceita subconjunto.

## Passos para a re-tentativa
### 1. Publicar as imagens (uma vez; é a etapa longa)
```bash
docker login -u leftredshift            # já autenticado
cd dissertacao/artefatos/a1_portabilidade_k8s
./publicar_imagens_attackzoo.sh --lista                 # confere o mapeamento
# Começar pelo SUBCONJUNTO ESTRATIFICADO (recomendado), ex. um alvo + alguns ataques:
./publicar_imagens_attackzoo.sh capture-sidecar server-http-server \
    attack-syn-flood attack-dos-http-simple attack-web-simple-scanner
# (ou sem argumentos para publicar todas — longo)
```
> Publicar as 70 é demorado e algumas podem falhar no build. Comece pelo subconjunto
> do experimento A2 (7 famílias × 4 níveis) e expanda conforme a necessidade.

### 2. Aplicar no cluster da UFRGS
```bash
export KUBECONFIG=~/.kube/config         # contexto do kube.cluster-ufrgs.example
kubectl apply -f manifests-registry/00-namespace.yaml      # ou usar namespace leonardobitzki já existente
kubectl apply -f manifests-registry/10-target-http-server.yaml
kubectl -n leonardobitzki rollout status deployment/target-http-server
kubectl apply -f manifests-registry/20-networkpolicy.yaml  # o cluster da UFRGS usa Calico → NetworkPolicy VALE aqui
kubectl apply -f manifests-registry/30-attack-syn-flood-job.yaml
```

### 3. Verificações que respondem à QP4 (A2/A3)
- Os pods **puxam a imagem** (sem `ErrImageNeverPull`) e sobem? *(valida o unblock)*
- O sidecar `capture` grava PCAP em `/captures`? *(captura por contêiner auxiliar)*
- **Floods com IP forjado** (SYN/FIN/…): os pacotes **chegam ao alvo** sob Calico?
  Esta é a pergunta em aberto (ver `CONTINUAR_EM_OUTRA_MAQUINA.md`): no minikube
  (kindnet/bridge) os pacotes forjados **não** chegavam. Se no cluster da UFRGS (Calico) também não,
  isso é **achado de portabilidade** a declarar (família de floods com spoofing exige
  SR-IOV/macvlan) → entra no envelope de transferência (A8).

## Observações
- `manifests-registry/` preserva `restartPolicy: Never` dos Jobs (correto) e troca só o
  `imagePullPolicy`.
- Se preferir GHCR a Docker Hub, basta rodar `gerar_manifestos_registry.sh ghcr.io/<org>/`
  e ajustar o `REGISTRY` no `publicar_imagens_attackzoo.sh`.
- Antes do spoofing no cluster da UFRGS, vale o teste bare-metal local (minikube nesta máquina, sem VM)
  para isolar se a não-travessia era artefato de virtualização (barato, §4.2 do plano).
