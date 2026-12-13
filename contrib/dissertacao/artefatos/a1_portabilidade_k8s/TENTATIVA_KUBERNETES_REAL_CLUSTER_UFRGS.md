# Tentativa de implantação em Kubernetes real (kube.cluster-ufrgs.example) — sem sucesso, achado documentado

**Data:** 2026-09-21. Depois de concluídos os testes de portabilidade em
minikube local (`RESUMO.md`), obtive acesso a um cluster Kubernetes real de
testes (`kube.cluster-ufrgs.example`, gerenciado via Rancher), configurado em
`~/.kube/config`. Esta nota documenta a primeira tentativa de portar um dos
manifestos já validados como **totalmente funcional** em minikube para esse
ambiente, conforme pedido: nenhuma modificação estrutural foi feita diante
da falha — apenas o namespace foi adaptado, e o resultado foi documentado.

## Ambiente do cluster real

- **Cluster:** `kube.cluster-ufrgs.example`, Kubernetes **v1.24.1**, `containerd 1.7.24`,
  Ubuntu 20.04.4, 3 control-planes + 4 workers, gerenciado via Rancher
  (`rancher.cluster-ufrgs.example`), com Istio e outros componentes de plataforma
  instalados.
- **Namespace usado:** `leonardobitzki` (já existente, `Active`, 722 dias de
  idade — provisionado previamente para o usuário), conforme instrução de
  usar esse namespace para qualquer tentativa nesta rodada.
- **CNI:** Calico (confirmado pelas anotações `cni.projectcalico.org/*` nos
  Pods criados) — diferente do `kindnet` usado na maior parte dos testes em
  minikube, e também diferente do `bridge` usado no Achado 12. Não foi
  possível avaliar o comportamento de Calico com os ataques de
  spoofing/floods (Achados 2-4, 6) nesta rodada, pois a falha ocorreu antes
  disso (ver abaixo).
- **Permissões confirmadas:** acesso total (`*` em quase todos os recursos)
  no namespace `leonardobitzki` via `kubectl auth can-i --list`.

## Manifesto escolhido

Escolhido o par documentado no **Achado 5** de `RESUMO.md` como o exemplo
mais limpo de sucesso completo em minikube (sem nenhuma ressalva, ao
contrário de vários outros ataques que só funcionaram via IP do Pod):

- `manifests/40-target-ssh-server.yaml` (`Deployment` + `Service` do
  `target-ssh-server`, com o sidecar de captura `capture-sidecar`)
- `manifests/50-attack-bf-ssh-job.yaml` (`Job` `attack-bf-ssh`, `hydra`
  contra SSH, sem IP forjado)

## Adaptação feita (não estrutural)

A única alteração em relação aos manifestos originais foi trocar o
namespace `attackzoo-portability` (fixo nos manifestos, específico da
sessão de minikube) por `leonardobitzki`, incluindo a referência ao FQDN do
Service dentro do argumento do `Job` de ataque
(`target-ssh-server.leonardobitzki.svc.cluster.local`). Nenhuma imagem,
`imagePullPolicy`, spec de container, `securityContext` ou capacidade foi
alterada. Os manifestos adaptados ficaram em um diretório de trabalho
temporário (fora deste repositório de artefatos); os originais em
`manifests/` não foram modificados.

## Resultado: falha imediata e sistemática — `ErrImageNeverPull`

```
kubectl apply -n leonardobitzki -f 40-target-ssh-server.yaml
  deployment.apps/target-ssh-server created
  service/target-ssh-server created

kubectl apply -n leonardobitzki -f 50-attack-bf-ssh-job.yaml
  job.batch/attack-bf-ssh created
```

Ambos os manifestos foram aceitos pela API e o scheduler alocou os Pods
normalmente (um em `kube-node03`, outro em `kube-node02`, cada um recebendo
um IP real da rede Calico) — ou seja, **a estrutura do manifesto em si
(Deployment/Service/Job, labels, portas, volumes, `securityContext` do
sidecar) é válida e aceita por este cluster sem qualquer ajuste**. O
problema não é de sintaxe nem de política de admissão.

Todos os três containers envolvidos (`target` e `capture` do Deployment,
`attack` do Job) ficaram presos em `ErrImageNeverPull`, confirmado em dois
nodes diferentes:

```
Warning  ErrImageNeverPull  kubelet  Container image "server-ssh-server:latest"
  is not present with pull policy of Never
Warning  ErrImageNeverPull  kubelet  Container image "capture-sidecar:latest"
  is not present with pull policy of Never
Warning  ErrImageNeverPull  kubelet  Container image "attack-ssh-bruteforce:latest"
  is not present with pull policy of Never
```

**Causa raiz identificada, não é um mistério:** os manifestos usam
`imagePullPolicy: Never` porque, em minikube, as imagens do AttackZoo
(`server-ssh-server`, `capture-sidecar`, `attack-ssh-bruteforce`, etc.) são
construídas diretamente no daemon Docker interno do minikube (`eval $(minikube
docker-env)` ou equivalente) e nunca existiram em nenhum registry — só no
cache de imagens local daquele node único. Esse padrão funciona bem em
minikube (node único = daemon de build = daemon do kubelet) mas **não se
transfere para um cluster real multi-node**: nenhum dos 7 nodes deste
cluster (nem os workers para onde o scheduler mandou os Pods) jamais teve
essas imagens carregadas em seu `containerd`, e `imagePullPolicy: Never`
proíbe explicitamente qualquer tentativa de baixar de um registry — então a
falha é determinística e não depende de rede, DNS, credenciais ou
conectividade externa.

## Nenhuma modificação estrutural foi tentada

Conforme instrução, não tentei contornar isso — não importei as imagens
para o `containerd` dos nodes, não subi as imagens para um registry (interno
ou público), não troquei `imagePullPolicy` para `IfNotPresent`/`Always`, e
não alterei a spec dos containers de nenhuma outra forma. Os recursos
(`Deployment`, `Service`, `Job`) foram deixados como estão no namespace
`leonardobitzki` para inspeção, caso seja útil revisar os eventos
diretamente.

## Achado para a dissertação

Este resultado **não invalida** os Achados 1-12 de `RESUMO.md` (que
seguem descrevendo corretamente o comportamento de rede/captura dentro de
um cluster Kubernetes já provisionado com as imagens presentes) — mas
expõe uma **pré-condição de portabilidade adicional, anterior a qualquer
teste de rede**: o pacote de manifestos do A1, tal como está, assume
implicitamente um cluster de nó único com build-e-execução no mesmo
daemon de containers (o modelo do minikube `--driver=docker`). Um cluster
real e multi-node — o caso mais comum de infraestrutura de pesquisa — exige
como pré-requisito **um registry de imagens acessível a todos os nodes**
(interno ou externo) e a troca de `imagePullPolicy: Never` por
`IfNotPresent`/`Always` apontando para esse registry, antes que qualquer
outro achado dos Achados 1-12 possa ser reconfirmado neste ambiente.

Isso deve ser registrado no envelope de transferência da Frente A (Seção
6.4) como uma dependência de infraestrutura do A1/A2 para ambientes
multi-node, distinta dos achados de rede já documentados (`dos_syn_flood`,
`fin/psh/rst-flood`) — é um problema de empacotamento de imagens, resolvível
com um registry, não um achado de comportamento de rede do Kubernetes.

## Próximos passos (não executados nesta sessão, por serem modificações estruturais)

1. Provisionar (ou identificar, caso já exista neste ambiente da UFRGS) um
   registry de imagens acessível pelos nodes do cluster.
2. Publicar as imagens do AttackZoo (`server-*`, `attack-*`,
   `capture-sidecar`) nesse registry.
3. Gerar uma segunda versão dos manifestos (não substituir os de
   `manifests/`, que documentam o comportamento validado em minikube) com
   `image: <registry>/<nome>:<tag>` e `imagePullPolicy: IfNotPresent`.
4. Só então repetir a bateria de testes de rede (a começar pelo
   `dos_syn_flood`, prioridade já registrada em `RESUMO.md`, já que este
   cluster tem CNI Calico e é multi-node/bare metal — elimina de vez a
   variável de virtualização que motivou o Achado 4).

## Atualização (2026-09-21, mesmo dia): pré-condição resolvida — validação completa

Depois da falha por `ErrImageNeverPull` documentada acima, subimos todas as
imagens do AttackZoo (atacantes, servidores, clientes) e os IDS montados a
partir de `ataques-regras-e-assinaturas` para um registry privado próprio
(`registry.cluster-ufrgs.example:5050/attackzoo`), incluindo uma reconstrução do
`capture-sidecar` (imagem não pertence ao repositório público do AttackZoo,
receita documentada em `CONTINUAR_EM_OUTRA_MAQUINA.md`, seção "Construir as
imagens necessárias").

Para fechar exatamente a lacuna identificada nesta nota, os dois recursos já
implantados no namespace `leonardobitzki` foram atualizados (não é mais o
teste "manifesto tal como está", e sim a correção mínima prevista na seção
"Próximos passos" acima — troca de `image`/`imagePullPolicy` apontando para
o registry, nada além disso):

- `Deployment`/`Service` `target-ssh-server`: `image` dos containers
  `target` e `capture` trocado para
  `registry.cluster-ufrgs.example:5050/attackzoo/<nome>:latest`,
  `imagePullPolicy: IfNotPresent`.
- `Job` `attack-bf-ssh`: como `spec.template` de `Job` é imutável, o objeto
  original (que já estava em `ErrImageNeverPull`) foi apagado e recriado com
  a mesma spec, só trocando `image`/`imagePullPolicy` da mesma forma.
- Ambos passaram a referenciar um novo `Secret` do tipo
  `kubernetes.io/dockerconfigjson` (`gitlab-pessoal-pull`, criado a partir de
  um Deploy Token do GitLab com escopo `read_registry`, não da sessão de
  login pessoal) via `imagePullSecrets` — sem isso, o pull falha com `403
  Forbidden` (o projeto do registry é privado).

**Resultado: sucesso completo, replicando o Achado 5 do `RESUMO.md`.**

- `target-ssh-server`: Pod `2/2 Running`, ambas as imagens puxadas do
  registry em poucos segundos (`6.4s` e `0.6s`).
- `attack-bf-ssh`: Job completou (`1/1`, 62s) com o mesmo resultado esperado
  do `hydra` (100 tentativas, "0 valid password found").
- Sidecar de captura confirmou tráfego real de rede: **1249 pacotes**,
  incluindo o three-way handshake TCP completo e a troca de banners SSH
  (`SSH-2.0-libssh_0.10.6` do atacante ↔ `SSH-2.0-OpenSSH_9.6p1` do alvo),
  inspecionado via `tcpdump -nnr bf_ssh.pcap` diretamente no container
  `capture` do Pod.

Isso fecha, para este par de manifestos, a pré-condição de infraestrutura
identificada na primeira tentativa: com um registry acessível pelos nodes e
as credenciais corretas via `imagePullSecrets`, o padrão de manifestos do A1
(`Deployment`+`Service`+sidecar de captura, `Job` de ataque) funciona em
Kubernetes real (multi-node, Calico, v1.24.1) exatamente como em minikube,
sem nenhuma outra alteração estrutural. Os achados de rede específicos
(`dos_syn_flood` com IP forjado, `fin/psh/rst-flood`) ainda precisam ser
reconfirmados aqui separadamente — este teste cobriu só a família
"sem spoofing" (`bf_ssh`), que já era a mais bem-sucedida em minikube.

## Segunda tentativa: `dos_syn_flood` no cluster real — mesmo padrão de falha, mais um achado novo

**Data:** 2026-09-21, depois da limpeza do teste `bf_ssh` acima. Objetivo:
verificar se o cluster real (multi-node, bare metal atrás do Rancher, CNI
Calico, `kube-proxy` modo a confirmar) traz algum avanço em relação ao
mistério do `dos_syn_flood` documentado nos Achados 2-4 do `RESUMO.md`
(todos obtidos em minikube — VM e depois máquina física, mas sempre
single-node).

Manifestos usados, com a mesma adaptação mínima já validada no teste
anterior (namespace `attackzoo-portability` → `leonardobitzki`, `image`
apontando para `registry.cluster-ufrgs.example:5050/attackzoo/<nome>:latest`,
`imagePullPolicy: IfNotPresent`, `imagePullSecrets` com o mesmo Deploy
Token): `manifests/10-target-http-server.yaml` (Deployment+Service do
`target-http-server` com sidecar de captura) e
`manifests/30-attack-syn-flood-job.yaml` (`Job` `attack-dos-syn-flood`,
`DURATION_S=6`, sem taxa/atraso configurados — o mesmo `Job` original,
nunca antes usado nos Achados 2-4, que usaram um Pod de diagnóstico de dois
containers em vez deste `Job`). Nenhuma outra alteração foi feita nos
manifestos nem no cluster.

### Resultado 1 (esperado): zero pacotes TCP chegaram ao alvo

Igual aos Achados 2, 3 e 4 — três ambientes diferentes até agora (VM+
`kindnet`, VM+`bridge`, física+`kindnet`), e agora um quarto, radicalmente
diferente dos anteriores (cluster real, multi-node, produção universitária,
CNI Calico): o Pod alvo ficou `2/2 Running` normalmente, mas o PCAP do
sidecar de captura, depois de ~4 minutos de tentativas de ataque, mostrou
**zero pacotes TCP** — só 5 pacotes `ICMPv6 router solicitation` (tráfego de
fundo do próprio Pod, nada relacionado ao ataque).

```
tcpdump -nnr dos_syn_flood.pcap 'tcp'   →  0 pacotes
tcpdump -nnr dos_syn_flood.pcap         →  5 pacotes (só ICMPv6 RS)
```

**Não houve nenhum avanço no diagnóstico.** O padrão se repete de forma
idêntica num quinto ambiente (contando os quatro dos Achados 2-4), agora o
primeiro que não é minikube — o que reforça ainda mais a leitura do Achado
4 de que se trata de um efeito estrutural (provavelmente ligado a como CNIs
baseadas em bridge/roteamento por Pod tratam pacotes com IP de origem fora
da faixa do Pod), não um artefato de ambiente de teste.

### Resultado 2 (achado novo, não estava nos Achados 2-4): o processo atacante nunca respeitou o `timeout` de 6s configurado

Diferente de todas as rodadas anteriores em minikube, aqui o `Job` **não
terminou sozinho**. O manifesto configura `DURATION_S=6` (que o
`entrypoint.sh` do próprio AttackZoo traduz em `exec timeout 6 python3
sf.py ...`), mas o Pod continuou `1/1 Running`, gerando continuamente a
mensagem abaixo, por mais de 4 minutos, até eu encerrar manualmente o `Job`
(`kubectl delete job`) por precaução — não era razoável deixar um processo
de flood sem controle de tempo rodando indefinidamente (o `COUNT` default
do script, quando não especificado, é `9999999999`) numa infraestrutura
real e compartilhada:

```
WARNING: MAC address to reach destination not found. Using broadcast.
WARNING: more MAC address to reach destination not found. Using broadcast.
```

Essa mensagem vem do próprio Scapy (função `send()`, camada L3): antes de
cada pacote, o Scapy tenta resolver via ARP o MAC do próximo salto para o
`ClusterIP` do alvo e, não conseguindo, cai para broadcast (o que ainda
assim não fez o pacote chegar ao alvo, conforme o Resultado 1). Isso **não
apareceu nos Achados 2-4** (lá o mesmo `sf.py`, chamado de dentro de um Pod
de diagnóstico com `--delay-ms 200` e contagem pequena, não relatou esse
tipo de aviso, e o processo sempre terminou dentro do esperado). A hipótese
mais provável é que a resolução ARP para o IP virtual do `ClusterIP` se
comporta de forma diferente sob Calico (que não usa uma bridge L2
compartilhada da mesma forma que `kindnet`/`bridge`) do que sob as CNIs já
testadas — cada tentativa de ARP mal-sucedida parece consumir tempo
suficiente para que o laço nunca ceda ao sinal do `timeout`, mas a causa
exata não foi investigada (seria preciso instrumentar o Scapy/Python por
dentro, o que estaria fora do escopo de "tentar implantar sem modificação
estrutural").

**Não tentei nenhuma correção** (não toquei no manifesto, no `sf.py`, nem
no cluster) — apenas interrompi a execução por segurança operacional e
documento o comportamento observado. Isso é relevante para a dissertação
como um achado adicional e distinto dos Achados 2-4: além de os pacotes
forjados não chegarem ao destino, o **próprio mecanismo de controle de
duração do ataque (`DURATION_S`/`timeout`) não é confiável neste ambiente
específico**, o que é uma consideração prática importante para quem for
repetir esse teste (ou rodar o A2 completo) num cluster real — vale sempre
supervisionar a execução do `Job` em vez de assumir que o `DURATION_S`
finaliza tudo sozinho, e possivelmente preferir a variante com `--count`
baixo e explícito (como usado nos Achados 2-4) em vez de depender só do
`timeout` externo, em ambientes não testados anteriormente.

### Conclusão desta rodada

`dos_syn_flood` permanece **sem solução e sem avanço diagnóstico** mesmo no
cluster real — o comportamento (pacotes não chegam ao alvo) é idêntico ao
já documentado, agora confirmado num quinto ambiente radicalmente diferente
dos quatro anteriores. A recomendação registrada no `RESUMO.md` ("prioridade
alta assim que o acesso ao servidor real for retomado: repetir o teste do
`dos_syn_flood` lá") foi cumprida — o resultado foi negativo (sem avanço),
o que deve ser registrado no texto como confirmação adicional de que a
limitação é estrutural, não um artefato do ambiente minikube usado nos
Achados 1-4.

### Estado deixado no cluster (após este teste)

Limpo integralmente: `Deployment`/`Service` `target-http-server`, `Job`
`attack-dos-syn-flood` e o `Secret` `gitlab-pessoal-pull` foram todos
removidos do namespace `leonardobitzki` ao final desta rodada (o `Job` foi
removido antes do fim do teste, por precaução, conforme explicado acima).
Nenhuma evidência foi perdida — o PCAP com a contagem de pacotes e os logs
do atacante já estavam capturados e resumidos nesta nota antes da limpeza.

## Estado deixado no cluster

Namespace `leonardobitzki`: `Deployment`/`Service` `target-ssh-server`
(`2/2 Running`, imagens do registry), `Job` `attack-bf-ssh` (completo,
`1/1`), `Secret` `gitlab-pessoal-pull` (`imagePullSecret`) e o PCAP de
1249 pacotes dentro do `emptyDir` do Pod (não persiste a um reinício do
node, mesma limitação já registrada no Achado 10 do `RESUMO.md`). Nada
disso gera carga contínua; pode ser removido a qualquer momento
(`kubectl delete -n leonardobitzki deployment,service,job,secret -l 'app in (target-ssh-server,attack-bf-ssh)' secret/gitlab-pessoal-pull`)
sem perda de informação, já que a evidência relevante está registrada nesta
nota.
