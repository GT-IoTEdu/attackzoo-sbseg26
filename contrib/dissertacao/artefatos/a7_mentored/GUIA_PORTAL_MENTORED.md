# Guia prático: rodar um ataque do attackzoo no portal do MENTORED

Levantamento de 24/11/2026, a partir de: repositório `mentoredtestbed/docker-images`
(commit `2221cd5`, 05/11/2026), repositórios de minicursos da própria equipe
(`wtestbed-minicurso-2025`, `minicurso-sbrc-2024-testbeds`), código do frontend
servido pelo portal e inspeção da API (somente leitura, sem autenticar).

**Situação:** os parâmetros de execução estão definidos e quatro ExperimentDefinitions
prontos estão em `experimentos-portal/`, todos validados localmente com
`simular_mentored.py`. O login pelo navegador funciona (botão **DEV Login**, conta
local). A tentativa automatizada falhou só porque a senha, que tem aspas, está guardada
no `.env` de um jeito que não corresponde ao texto digitado (ver §1).

**Atualização 24/11/2026:** as execuções **451 (00)** e **452 (01)** rodaram no testbed real
(ids-go ↔ ids-rs) e o primeiro ataque do attackzoo funcionou. Resultados e o layout real
de rede estão na §9. Os YAMLs já foram ajustados ao que se mediu.

---

## 1. Como o portal funciona (o que não está documentado)

| Item | Achado |
|---|---|
| Certificado TLS | Emitido por uma CA própria ("Mentored Local CA"). O navegador vai alertar; aceite a exceção para este host. |
| Frontend | React servido pelo **servidor de desenvolvimento Vite** (modo DEV). O código-fonte das telas é público, e daí vem este guia. |
| **API** | **Existe**: Django REST Framework em `/api/`, com sessão + CSRF. A raiz `/api/` lista os recursos. Detalhes em §6. |
| Login (botão na home) | Em modo DEV a home mostra **"DEV Login"**, que leva a `/api/api-auth/login/` (contas locais do Django). O botão CAFe leva a `/api/saml2/login/`. |
| Login CAFe/SAML | **Quebrado nesta implantação**: redireciona para `ds.mentored-testbed.cafeexpresso.rnp.br`, que **não tem registro DNS** (conferido em DNS público), e o retorno SAML (`/saml2/acs/`) responde **502**. |
| Credenciais do `.env` | **Funcionam no DEV Login pelo navegador** (confirmado pelo usuário em 24/11). A tentativa por script foi recusada porque a senha contém aspas simples e duplas e o valor literal do `.env` não é o texto digitado. Para automatizar, guarde a senha crua num arquivo à parte ou reaproveite o cookie de sessão do navegador (§6). |
| Pré-requisitos após login | Conta com status **Active**: senão a tela mostra "aguardando aprovação"/"inativa". Também é preciso um **projeto** (solicitado pela UI, com perfil de recursos x86/ARM) e um **cluster** associado ao projeto ou público. |
| Terminal nos pods | Há **webkubectl**: durante a execução, o ícone de monitor abre um terminal dentro de qualquer pod. Na prática substitui o `kubectl exec`. |
| **GitHub defasado** | O `entry.sh` das imagens **publicadas** em `ghcr.io/khalilsantana/*` (22/11/2026) é **mais novo que o do repositório**: roda o comando sem `eval`, encerra o dumpcap quando o comando termina e observa `/MENTORED_STOP`. A fonte de verdade é a imagem, não o repo (§4.2). |

**O que perguntar à equipe do MENTORED (Khalil Santana mantém o repo):**
1. (Resolvido: o DEV Login com a conta local funciona.)
2. (Informativo, não bloqueia.) O login CAFe aponta para o DS `ds.mentored-testbed.cafeexpresso.rnp.br`, que não existe em DNS,
   e o `/saml2/acs/` responde 502. Há outro endereço de entrada?
3. A conta já tem projeto e cluster associados? Quais regiões estão ativas hoje?
4. Qual taxa máxima é aceitável para floods entre sites? `privileged: true` é permitido em todos os papéis?
5. `persistent_volume_path`: o volume montado em `/app/results` pertence ao root? (ver armadilha 6)

---

## 2. Passo a passo na interface (rótulos em PT)

Há capturas de tela de cada passo no minicurso oficial:
<https://github.com/mentoredtestbed/wtestbed-minicurso-2025> (seção "EXTRA", imagens
`img/Criação-de-Experimento-01..09.png`).

1. **Login.** Ver §1.
2. **Projetos**, depois o seu projeto. Se não houver, faça uma solicitação de projeto: nome,
   descrição, identificador, visibilidade e recursos (x86 xlarge/large/small/xsmall, ARM large/small).
   Um administrador aprova.
3. Dentro do projeto, use **"Nova Definição"** (*Definição de novo experimento*): dê um nome e escolha
   **Upload de Arquivo** com o YAML de `experimentos-portal/`. Também há **Editor Web** e
   **templates** ("Or choose a template").
4. Clique na definição criada para ver as visualizações **YAML / Estrutura / Topologia**. Nelas dá
   para editar, clonar e baixar.
5. **"Nova Execução"** abre três blocos:
   - **Duração da execução**: valor + unidade (segundos/minutos/horas) ou seleção rápida de 1/5/15/30 min/1 h.
     Use o "Tempo de Execução sugerido" no cabeçalho de cada YAML.
   - **Cluster da execução**: a tela mostra **"Nós necessários: \<regiões do YAML\>"** e, por cluster,
     **Compatível** ou **Nós ausentes: …**. Um cluster incompatível fica desabilitado. **Se aparecer
     "Nós ausentes", edite os campos `region` do YAML** para regiões disponíveis e salve uma nova versão.
   - **Pós-processamento**: etapas opcionais. Não use na primeira execução.
   - Clique em **Executar**.
6. Acompanhe o **status**: `0 Na fila` → `1 Fase de Aquecimento` → `2 Aquecimento Concluído` →
   `3 Progresso: N%` → `4 Finalizando e executando pós-processamento` → `5 Completo` (`-1 Erro`).
   O aquecimento leva cerca de 30 s.
7. Depois do aquecimento, o **ícone de monitor** lista os pods. Clique em um deles para abrir o
   terminal web. Comandos úteis:
   `ls -la /app/results`, `tail -f /app/results/access.log`, `cat /MENTORED_IP_LIST.yaml`,
   `cat /etc/hosts`, `ip -br addr`, `ps aux | grep dumpcap`.
   **O terminal exige `/bin/bash` na imagem.** Em imagens Alpine (só `sh`) ele falha com
   `exec: "/bin/bash": stat /bin/bash: no such file or directory`. É o caso de `attack-syn-flood`,
   `attack-coap-get-flood` e `server-coap-server` (execução 455). O experimento não é afetado. Para
   inspecionar esses pods, use o **Preview** (stdout) ou um outro container do mesmo pod que tenha bash.
8. **Preview** (por execução): stdout de cada node-actor e os arquivos coletados.
9. Com status **5 (100%)**, o botão de **download** aparece (só se houver dados) e baixa um `.tar.gz`:
   ```
   <node-actor>/<pod>_<container>.tar   # conteúdo de /app/results de cada container
   experiment_logs_<id>.tar              # stdout/stderr (PID 1) de cada container
   EXPERIMENT_DEFINITION_EXECUTION_<id>.yaml
   MENTORED_IP_LIST.json / .yaml         # IPs por node-actor/réplica/interface
   MENTORED_READY.txt                    # t0: timestamp do fim do warm-up
   ```
10. Para interromper uma execução, use **Parar**.

---

## 3. Ordem recomendada de execução

| # | Arquivo | O que valida | Imagens | Duração na UI |
|---|---|---|---|---|
| 0 | `00-conectividade.yaml` | Pipeline inteiro sem ataque; registra o layout real de rede (interfaces, `/etc/hosts`, ping por nome × por `net1`) | só públicas do MENTORED | 120 s |
| 1 | `01-web-dos-attackzoo.yaml` | **Primeiro ataque do attackzoo** (`dos_http_simple` portado), alvo e atacante em regiões distintas | `leftredshift/*:v0.1` (já publicadas) | 120 s |
| 1b | `01b-syn-baixa-taxa-generic-botnet.yaml` | Família flood (SYN ~100 pps) sem build | `khalilsantana/generic-botnet` (pública) | 120 s |
| 2 | `02-cenario-web-dvwa.yaml` | Cenário completo: DVWA + cliente benigno + atacante | `leftredshift/*:v0.1` | 300 s |

O passo 0 isola problemas da plataforma de problemas das imagens. Rode-o primeiro e
leia `ifaces.txt`, `hosts`, `ping_por_nome.txt` e `ping_net1.txt` no download: eles mostram
se o nome do alvo resolve para o IP da `net1` (ver armadilha 3).

**Regiões disponíveis** (tela "Informações do Cluster", 24/11/2026): **`ids-rs`, `ids-go`,
`ids-mg`, `ids-pe`, `ids-rn`**. Os YAMLs usam `ids-go` (alvo), `ids-rs` (atacante) e `ids-mg`
(cliente). Regiões que aparecem em YAMLs antigos (`ids-es`, `whx-*`, `ufpe-master-vm*`,
`rpi-*-ufmg`) não estão disponíveis agora. As `rpi-*` seriam ARM, e as imagens `leftredshift/*`
são só amd64.

---

## 4. Os parâmetros de um experimento (a receita)

### 4.1 Estrutura do ExperimentDefinition
```yaml
Experiment:
  name: <nome>
  topology:            # opcional (só visualização/validação de ligações no editor)
    links: [{id, source, target, interaction: network}]
  nodeactors:
    - name: <na>       # nome lógico: vira hostname resolvível via /etc/hosts (entry.sh)
      replicas: 1
      region: <região> # rótulo de nó/sítio; a tela de execução valida contra o cluster
      persistent_volume_path: [/app/results/]   # o que é coletado no download
      containers:      # spec de container do Kubernetes
        - name, image, imagePullPolicy, command, args, env, securityContext, ports, resources
  drawing: ...         # opcional (gerado pelo editor visual)
```
`command` substitui o ENTRYPOINT da imagem e `args` substitui o CMD, como no Kubernetes.

### 4.2 Contrato do `/entry.sh` (`mentored-base-utils`)
Ordem: dispara a captura → espera `/MENTORED_READY` → monta `/etc/hosts` a partir de
`/MENTORED_IP_LIST.json` → topologia/DNS/FRR (opcionais) → espera o timestamp de
`/MENTORED_READY` → `sleep TIME_WAIT_START` → executa o comando → mantém o pod vivo.

Há **duas versões em circulação**, com uma diferença que muda como o YAML deve ser escrito:

| | antiga (GitHub e `leftredshift/*:v0.1`) | nova (`ghcr.io/khalilsantana/*`, 22/11/2026) |
|---|---|---|
| Execução do comando | `eval "$@ $SUFIXO"`, ou `timeout N $CMD` sem eval | argv literal (`"${ARGS[@]}"`), sem eval nos dois casos |
| Encadear comandos | uma string com `;` funciona (se `TIMEOUT_CMD=0`) | precisa de `args: [bash, -c, "cmd1; cmd2"]` |
| Captura própria | segue até o pod morrer | **para quando o comando termina**; para capturar até o fim, o comando precisa durar (ex.: `...; exec sleep infinity`) |
| `/MENTORED_STOP` | ignorado | encerra comando e dumpcap (pcap fechado limpo) e mantém o pod para coleta |

Digests validados (24/11/2026): `khalilsantana/mentored-base-utils@sha256:d7af67c8…`,
`khalilsantana/generic-botnet@sha256:e3ee7d3e…`. Se um `:latest` mudar de comportamento,
fixe o digest em `image:`.

| Variável | Padrão | Efeito |
|---|---|---|
| `SERVER_NA_NAME` | `na-server` | node-actor "alvo"; o IP da `net1` dele vai para `$SERVER` em `/MENTORED_ENV.source` |
| `ADD_SERVER_IP_TO_COMMAND` | `no` | **qualquer valor ≠ `no`** anexa `SERVER_NA_NAME` ao fim do comando |
| `TIME_WAIT_START` | 0 | atraso (s) após o t0 sincronizado |
| `TIMEOUT_CMD` | 0 | >0: `timeout N cmd` (**sem eval**); 0: `eval` do comando |
| `KILL_POD_AFTER_COMMAND` | (vazio) | vazio/`false`: `sleep infinity` após o comando |
| `ENABLE_CAPTURE` | false | `true` executa `start-capture.sh` (dumpcap em segundo plano) |
| `CAPTURE_IFACE` / `CAPTURE_FILE` / `CAPTURE_DIR` / `CAPTURE_FILTER` | `any` / `packets.pcapng` / `/app/results` / — | parâmetros do dumpcap |
| `MENTORED_PRE_CMD` | — | comando em segundo plano antes de tudo |
| `MENTORED_EXP_IFNAME` | `net1` | interface experimental |
| `MENTORED_TOPOLOGY_CONFIG`, `FRR_CONF_CONTENT`, `MENTORED_DNS_*` | — | VXLAN/bridges, BGP e DNS (cenários avançados) |

Utilitários na imagem: `mentored-get-ip --na-regex <na> --iname net1` (IPs de um
node-actor), `mentored-attack <modo> <na> <iface> <dur_s> <porta> <args...>` (modos
`hping3`, `nmap`, `slowloris`, `nikto`, `ping`, `rapidreset`, `mqttsa`) e
`mentored-registry-action`, que grava `MENTORED_REGISTRY.yaml` com início/fim e IP
alvo. Esse arquivo funciona como **rótulo de ground truth**.

### 4.3 Imagens e registries (estado em 24/11/2026)
| Imagem | Situação |
|---|---|
| `ghcr.io/mentoredtestbed/mentored-base` | pública, mas **antiga (abr/2026), sem tshark/dumpcap** |
| `ghcr.io/mentoredtestbed/mentored-base-utils` | **privada (403)** |
| `ghcr.io/khalilsantana/mentored-base`, `mentored-base-utils`, `generic-botnet`, `generic-client` | **públicas, de 22/11/2026, com tshark/dumpcap**; `generic-botnet` traz hping3 e nmap |
| `docker.io/leftredshift/{mentored-base,mentored-base-utils,attacker-web-dos,client-web-benign,server-web-dvwa,server-web-simple}:v0.1` | publicadas em 20/10, amd64, com o `entry.sh` **antigo** (com eval). Funcionam como estão (validado em §7) e **não precisam de rebuild** para o primeiro teste. Se forem reconstruídas sobre `ghcr.io/khalilsantana/`, passam à semântica nova (§4.2) |
| `ghcr.io/brunomeyer/attack-*` (attackzoo original) | só **7 de 60** públicas (as do `imagens_portadas/base-example.yaml`) e **sem entry.sh**, ou seja, sem sincronização nem resolução de alvo. Servem só como "laboratório parado" (`sleep INF` + terminal web) |

Para builds novos, use `BASE_REPO=ghcr.io/khalilsantana/`. Assim o `wireshark-common`
que cada Dockerfile portado instala deixa de ser necessário.

---

## 5. Armadilhas (verificadas no código ou na simulação local)

1. **`ADD_SERVER_IP_TO_COMMAND=false` não desliga.** Só `no` desliga. No `mentored-attack`, deixe sem definir.
2. **Comando composto depende da versão do `entry.sh`** (§4.2). Na versão nova, a forma
   portável é `args: [bash, -c, "…"]`. Na antiga, `;` e `|` só funcionam com `TIMEOUT_CMD=0`.
   Na versão nova, lembre que **a captura acaba junto com o comando**.
   Outro ponto: quando o `TIMEOUT_CMD` mata o script, o registro de *fim* no `MENTORED_REGISTRY.yaml`
   não é gravado. Para os rótulos, use fim = início registrado + `TIMEOUT_CMD`.
3. **Não existe `net1` no cluster atual** (medido na execução 451). Os nomes resolvem pelo
   `/etc/hosts` para o IP da `eth0` (rede Calico entre os sites). Tudo o que usa o padrão
   `net1` (`mentored-get-ip`, o modo `ping` do `mentored-attack`, a variável `$SERVER`) volta vazio.
   Use `eth0` como interface no `mentored-attack`. Para usar o enlace VXLAN (`vx1-*`), pegue o
   IP com `jq` no `/MENTORED_IP_LIST.json` (ver `00-conectividade.yaml`).
4. **`--na-regex` casa por substring**: `web-target` também casa com `web-target-2`. Evite nomes
   que sejam prefixo de outros.
5. **`CAPTURE_IFACE=any` gera pcapng em "Linux cooked v1"** (SLL, medido nas execuções 451/452),
   que nem registra a interface de cada pacote. Além disso, todo tráfego do VXLAN apareceria
   **duas vezes** (quadro interno no `vx1-*` e encapsulado em UDP/9999 na `eth0`). Os YAMLs agora
   usam `CAPTURE_IFACE=eth0`, que dá enquadramento Ethernet, como no pipeline da dissertação.
6. **O dumpcap como root descarta `CAP_DAC_OVERRIDE`**: ele não grava em diretório que não seja
   do root, e falha **em silêncio** (a saída vai para `/dev/null`). Reproduzido localmente. Se faltar
   `.pcapng` no download, abra o terminal do pod e rode
   `dumpcap -i any -w /app/results/t.pcapng -a duration:2` para ver o erro.
7. **Bug nas imagens portadas `server-web-*`**: `/etc/apache2/envvars` sobrescreve
   `APACHE_LOG_DIR`, então o `access.log` ia para `/var/log/apache2` e não seria coletado.
   Os YAMLs contornam com `sed` no `command`. A correção definitiva para uma `v0.2` é, em
   `start-web-target.sh` e `start-dvwa.sh`, repetir `export APACHE_LOG_DIR=/app/results`
   **depois** do `. /etc/apache2/envvars`.
8. **`persistent_volume_path` em todos os node-actors, e com UMA ENTRADA POR CONTAINER.** A lista é
   **posicional**: o portal só coleta os N primeiros containers do pod, sendo N o número de entradas.
   Medido na execução 455: pods com `server` + `capture` e uma só entrada perderam as capturas, e veio
   só o `server`. É por isso que os YAMLs oficiais com 2 containers trazem
   `['/app/results/', '/app/results/']`. O `imagens_portadas/exemplo-experimento.yaml` só tinha a chave
   no alvo. Grafia: os YAMLs de 2026 usam `persistent_volume_path`, que funcionou; os minicursos de
   2024/25 usam `persitent_volume_path`. O `simular_mentored.py` avisa quando faltam entradas.
9. **Expansão `$(VAR)` do Kubernetes** em `command`/`args`: para substituição de comando use
   crases (`` `cmd` ``), não `$(cmd)`.
10. **Alvos sem `entry.sh`** (servidores) não esperam o t0 e começam a capturar antes. Use
    `MENTORED_READY.txt` como t0 comum na análise.
11. **Cotas** (repo `MENTORED-Testbed/mentored-quotas`): limite de pods por projeto (30/60/90) e de
    CPU/RAM por container (1/2/4 CPU e GiB). Os YAMLs não declaram `resources`, como os
    oficiais de 2026. Se a execução falhar por cota, adicione valores dentro dessa faixa.
12. **Tráfego atravessa enlaces reais entre sites.** Comece em baixa taxa (os YAMLs já fazem isso)
    e combine com a equipe antes de usar `--flood` ou rodar muitas réplicas.

---

## 6. API (para automatizar os N ataques)

O frontend usa estes endpoints (cookie de sessão `sessionid`, mais cabeçalho `X-CSRFToken`
com o valor do cookie `csrftoken`, mais `Referer` do portal):

| Ação | Método e rota | Campos |
|---|---|---|
| Quem sou eu | `GET /api/get_login_data/` | → `user.status` (`Active`, …) |
| Projetos | `GET /api/projects/`, `GET /api/projects/<id>/` | |
| Clusters | `GET /api/singlecluster/`, `GET /api/get_cluster_info/` | |
| Templates | `GET /api/experiments/template_options/`, `GET /api/experiments/templates/<id>/` | |
| Criar definição | `POST /api/experiments/` (multipart) | `experiment_yaml_file`, `exp_name`, `project` |
| Atualizar definição | `PUT /api/experiments/<id>` (multipart) | idem + `user` |
| Compatibilidade | `GET /api/experiments/<id>/compatible_clusters/` | → `required_regions`, `clusters[].status/missing_regions` |
| Pós-processamento | `GET /api/experiments/<id>/post_process_options/` | |
| Executar | `POST /api/experimentexecutions/` (multipart) | `project`, `experiment`, `execution_time` (s), `cluster`, `options`=`{"post_process_ids":[]}`, `description`, `labels` |
| Status | `GET /api/experimentexecutions/` | `status` (-1..5), `progress`, `experiment_data_size` |
| Pods em execução | `GET /api/experimentexecutions/<id>/running_pods/` | |
| Preview | `GET /api/experimentexecutions/<id>/preview/` | stdout por NA + arquivos |
| Parar | `POST /api/experimentexecutions/<id>/stop/` | |
| Baixar | `GET /api/experimentexecutions/<id>/download_data/` | `.tar.gz` |
| Terminal | `GET /api/get_webkubectl_token/?execution_id=<id>`, depois `/webkubectl/terminal/?podname=…&token=…&namespace=…` | |

Com o login resolvido, dá para copiar `sessionid` e `csrftoken` do navegador e
enfileirar os N ataques por script, sem repetir os cliques.

---

## 7. Validação local (`simular_mentored.py`)

O simulador lê um ExperimentDefinition e o executa no Docker imitando o MENTORED:
`command`/`args` com semântica Kubernetes, containers do mesmo pod compartilhando a
rede, `/MENTORED_IP_LIST.*` e `/MENTORED_READY` injetados, e coleta de `/app/results`
e dos logs na estrutura do download. Não há WAN, regiões, cotas nem `net1`
(`CAPTURE_IFACE=net1` vira `eth0`).

```bash
/usr/bin/python3 simular_mentored.py experimentos-portal/01-web-dos-attackzoo.yaml \
    --duracao 75 --saida execucoes/simulacao/01
```

Resultados da validação de 24/11/2026 (t0 = `MENTORED_READY`):

| YAML | Resultado |
|---|---|
| `00` | `ifaces.txt`, `hosts`, ping por nome e por `net1` (20/20), pcaps de ambos; `/MENTORED_STOP` encerrou a captura limpa. A primeira versão (string única com `;`) **falhou** no `entry.sh` novo, e foi assim que a defasagem do GitHub apareceu. |
| `01` | 273 requisições do atacante no `access.log` do alvo, todas em **t0+30 s…t0+60 s**; `target.pcapng` (435 KB), `attacker.pcapng` e registro de início do ataque. |
| `01b` | SYN ~100 pps durante 30 s (cerca de 1 MB de pcap no alvo); registro de início/fim com o IP alvo. |
| `02` | DVWA com setup headless; cliente benigno desde t0 (302/200/404); ataque com 273 requisições em **t0+90 s…t0+120 s**; pcaps dos três NAs e `access.log` coletados. |

Antes das correções, a simulação revelou três problemas que teriam custado rodadas no testbed:
o `access.log` fora de `/app/results` (armadilha 7), a falha silenciosa do dumpcap (armadilha 6)
e a semântica nova do `entry.sh` (armadilha 2).

---

## 8. Adaptando os outros ataques do attackzoo

O padrão é o mesmo do `attacker-web-dos`:
1. Dockerfile `FROM <BASE_REPO>mentored-base` + `COPY --from=<BASE_REPO>mentored-base-utils /entry.sh` e os utilitários;
   `ENTRYPOINT ["/entry.sh"]`, `CMD ["<script>.sh"]`.
2. O script recebe o alvo em `$1` (ou `NA_TARGET` + `mentored-get-ip`). Porta e intensidade vêm
   das variáveis de ambiente correspondentes aos `intensity_params` do `attack.yaml`.
3. Marque início e fim com `mentored-registry-action` (rótulo de ground truth).
4. Publique a imagem (amd64) num registry público e teste com `simular_mentored.py`.
5. Copie `01-web-dos-attackzoo.yaml`, troque a imagem e as variáveis e envie pelo portal.

Os floods e scans (SYN/FIN/RST/PSH/UDP/ICMP flood, port scans, ping sweep) também rodam
**sem build**, via `generic-botnet` + `mentored-attack hping3|nmap` (ver `01b`). Para o braço
comparativo da dissertação (A7), porém, o ideal é portar a ferramenta exata do attackzoo.
Ataques L2 (ARP, STP, CDP, DHCP, IPv6 ND/RA/MLD) dependem de domínio de broadcast
compartilhado. Isso exige a topologia VXLAN/bridges do `MENTORED_TOPOLOGY_CONFIG`
(exemplos `EmbeddedVXLAN.yaml` e `BGP*.yaml`) e fica para depois.

---

## 9. Primeiras execuções no testbed real (24/11/2026)

Pacotes baixados em `execucoes/validacao_portal/experiment_45{1,2,3,4}.tar.gz` (fora do git; SHA-256 em `README.md`).
Todos os arquivos esperados foram coletados, de todos os node-actors, com a grafia
`persistent_volume_path`.

**Execução 452: `dos_http_simple` do attackzoo, ids-rs → ids-go**
- **267 requisições** do atacante no `access.log` do alvo, todas na janela **t0+32 s…t0+61 s**
  (planejado: t0+30…60). Todas responderam 404, como esperado com caminhos aleatórios.
- O registro do atacante marca o início em t0+31,9 s. Não há registro de fim (o `TIMEOUT_CMD` matou o script; ver armadilha 2).
- **RTT real ids-rs↔ids-go = 30,7 ms** (267 handshakes; mín. 30,6, máx. 31,0). Coincide com o nível
  de latência "30 ms" do braço emulado (A6), um dado útil para a comparação A7.
- Os pcaps do alvo e do atacante (cerca de 2,7 mil pacotes cada, 135 s) estão íntegros.

**Execução 451: conectividade**
- Ping por nome: 20/20, RTT 30,7 ms, TTL 62 (2 saltos).
- **Layout de rede de cada pod:** `eth0` com IP /32 em `10.50.x.x` (rede **Calico**: gateway
  `169.254.1.1`, MAC `ee:ee:ee:ee:ee:ee`), mais **uma interface `vx1-<peer>` por link de `topology.links`**
  (VXLAN ponto a ponto, /30 em `10.0.0.x`). Exemplo: `vx1-rigem0` no alvo e `vx1-ealvo0` na origem;
  o nome usa os 5 últimos caracteres alfanuméricos do par mais o índice da réplica. O túnel usa
  **UDP 9999, VNI 99** sobre a `eth0` (decodificar com `tshark -d udp.port==9999,vxlan`). É um
  **segmento L2 verdadeiro** entre os dois pods: ARP e ICMPv6 ND passam por ele. Ele é criado pela
  plataforma, não pelo `entry.sh`.
- `/etc/hosts` aponta para a `eth0`, e `net1` não existe (o `ping_net1.txt` falhou).
- O backend acrescentou `capabilities: [NET_ADMIN, NET_RAW]` aos containers (ver
  `EXPERIMENT_DEFINITION_EXECUTION_*.yaml`).
- O backend **não** escreveu `/MENTORED_STOP` ao final: a coleta ocorreu com o dumpcap ainda
  gravando. Mesmo assim, os pcaps abriram sem erro.
- No `entry.sh` novo, a captura do `node-origem` parou quando o comando terminou (t0+21 s), como previsto.

**Consequências para os próximos experimentos**
- Ataques L3+ (HTTP, floods, scans): use a `eth0`, com o alvo pelo nome e `CAPTURE_IFACE=eth0`.
  O tráfego cruza enlaces reais entre sites.
- Ataques **L2** (ARP spoof/scan, DHCP, STP, IPv6 ND/RA/MLD): o `vx1-*` dá um domínio L2 real entre
  pares de pods ligados por um link. Isso abre caminho para essa família, que não funcionava no
  kindnet. Falta descobrir como ter mais de dois pods no mesmo segmento (o `MENTORED_TOPOLOGY_CONFIG`
  com `bridges` dos exemplos `EmbeddedVXLAN`/`BGP*` parece ser o mecanismo).

**Execução 453: SYN em baixa taxa (`generic-botnet` + `mentored-attack hping3`, ids-rs → ids-go)**
- **2.916 SYNs enviados e 2.915 recebidos no alvo**, entre t0+31,4 s e t0+61,5 s (~97 pps, como planejado).
  O alvo respondeu SYN/ACK a todos.
- O registro tem **início (t0+31,4 s) e fim (t0+61,6 s)** com o IP alvo: rótulo completo.
  O `mentored-attack` com `eth0` resolveu o IP direto, sem fallback.
- Pcaps em **Ethernet** (efeito do `CAPTURE_IFACE=eth0`).

**Execução 454: DVWA + cliente benigno (ids-mg) + atacante (ids-rs) → alvo (ids-go)**
- Atacante: **266 requisições** em t0+91…120 s (planejado 90…120), todas 404.
- Cliente benigno: 37 requisições de t0+3 s a t0+139 s (302 para o login do DVWA, 200, 404),
  8 delas durante a janela do ataque. Setup headless do DVWA ok (as 2 requisições locais em t0−30 s).
- **RTT medido: ids-rs↔ids-go 30,9 ms; ids-mg↔ids-go 14,9 ms.** As latências são heterogêneas e reais.
- O alvo recebeu **uma interface VXLAN por link** (`vx1` → atacante, `vx2` → cliente, cada uma um /30 próprio).
- Pcaps dos três NAs em Ethernet; `access.log` e logs do cliente coletados.

**Duração da execução (medida nas 4 execuções):** o "Tempo de Execução" da UI conta **a partir do
t0** (fim do aquecimento). A coleta ocorre uns 6–12 s depois do prazo: com 120 s, a coleta foi em
t0+126…132 s. Na 454 a coleta foi em t0+139 s, então o cliente (programado para 240 s) foi cortado.
Regra: duração na UI ≥ maior `TIME_WAIT_START + TIMEOUT_CMD` do YAML, mais uma folga.
