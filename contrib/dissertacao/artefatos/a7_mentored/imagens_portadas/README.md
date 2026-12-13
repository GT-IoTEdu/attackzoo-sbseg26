# Portabilidade attackzoo → MENTORED (exercício inicial)

Exercício de adaptação de containers do **attackzoo** para o padrão de imagens do
**MENTORED Testbed**, conforme orientação do pessoal do MENTORED:

> Todos os containers devem usar a imagem base `mentored/mentored-base` e ser
> estendidos com `mentored/mentored-base-utils`, de modo que todo o ferramental
> que o MENTORED precisa (captura, resolução de IPs por *node-actor*, registry,
> sincronização de início, topologia/FRR) já esteja coberto. O MENTORED não
> constrói imagens: ele consome imagens **já publicadas** num registry.

Trabalhei com um cenário web completo:

| Papel              | Origem no attackzoo                       | Componente portado aqui  |
|--------------------|-------------------------------------------|--------------------------|
| Atacante web leve  | `attackers/dos-http-simple` (DoS HTTP)    | `attacker-web-dos/`      |
| Alvo web (DVWA)    | `servers/http-server` (DVWA)              | `server-web-dvwa/`       |
| Alvo web mínimo    | — (apoio/smoke-test)                       | `server-web-simple/`     |
| Cliente benigno    | `clients/client-random` (parte HTTP)      | `client-web-benign/`     |

**Registry de testes:** `docker.io/leftredshift/`
(ver nota sobre o nome do repositório em "Build e publicação").

> ⚠️ Exercício inicial / sandbox. Ainda **não** publicado no Docker Hub — ver
> "Pontos a discutir" no fim.

> ✅ **Validado localmente** (Docker 29.9.0): as 4 imagens buildam sobre a
> `mentored-base`, o cliente/atacante resolvem o alvo pelo node-actor via
> `entry.sh`, o DVWA sobe com setup headless (tabelas criadas, login
> `admin/password` e página de SQLi acessíveis) e a captura própria gera `.pcapng`.
> Ver "Validação local (executada)".

---

## Mudança de paradigma: attackzoo vs. MENTORED

**attackzoo** (orientado a build local + `docker run`):
```dockerfile
FROM ubuntu:24.04
RUN apt install curl -y
COPY .../entrypoint.sh /tmp/entrypoint.sh
ENTRYPOINT ["/tmp/entrypoint.sh"]      # recebe TARGET e PORT como args fixos
```
O alvo é um **IP/porta posicional** passado no `docker run ... <IP> <PORT>`.

**MENTORED** (orientado a imagens publicadas + orquestração declarativa):
```dockerfile
FROM $BASE_REPO'mentored-base-utils':$TAG AS utils
FROM $BASE_REPO'mentored-base':$TAG
COPY ./bin/* /usr/local/bin/
COPY --from=utils /entry.sh /
COPY --from=utils /usr/local/bin/* /usr/local/bin/
ENTRYPOINT ["/entry.sh"]               # orquestrador do MENTORED
CMD ["web-dos.sh"]                      # só o "comando da ferramenta"
```
O `/entry.sh` (vindo de `mentored-base-utils`):
1. espera todos os pods ficarem prontos (`/MENTORED_READY`);
2. resolve os IPs dos **node-actors** a partir de `/MENTORED_IP_LIST.json` e
   popula `/etc/hosts` — então o **nome lógico** (`SERVER_NA_NAME`) vira o alvo;
3. aplica topologia/overlay/FRR e overrides de DNS se definidos;
4. aguarda o **relógio sincronizado** do experimento (`TIME_WAIT_START`);
5. executa `"$@ $SERVER_NA_NAME"` — ou seja, anexa o nome do alvo ao comando
   quando `ADD_SERVER_IP_TO_COMMAND=true`;
6. opcionalmente dispara captura (`ENABLE_CAPTURE`) e mantém o pod vivo
   (`KILL_POD_AFTER_COMMAND`).

### O que mudou em cada script de comportamento
- Alvo deixa de ser argumento fixo → é resolvido por `SERVER_NA_NAME` /
  `NA_TARGET` + `mentored-get-ip` (igual ao `generic-client` do MENTORED).
- Porta e intensidade saem de argumentos posicionais → viram **variáveis de
  ambiente** declaradas no YAML do experimento (`TARGET_PORT`, `COUNT`, `DELAY_MS`...).
- Resultados e marcações passam para `/app/results` via `mentored-registry-action`
  (rastreabilidade/telemetria do testbed).
- Duração deixa de ser controlada no script → o `TIMEOUT_CMD` do `entry.sh` cuida.

---

## Componentes

### `attacker-web-dos/` — atacante web leve
Porte de `dos-http-simple`. Não instala nada: `curl` já vem na `mentored-base`.
Variáveis: `TARGET_PORT` (80), `COUNT` (200), `CONCURRENCY` (50), `DELAY_MS` (100),
`DURATION_S` (0), `PAYLOAD_SIZE` (16).

### `server-web-dvwa/` — alvo web **DVWA** (alvo principal)
O attackzoo usa `vulnerables/web-dvwa` (imagem pronta de terceiros) que **não
pode ser reconstruída sobre a `mentored-base`**. Como as medições importantes
acontecem no alvo e precisamos das mesmas capacidades (SQLi, path traversal/LFI,
XSS etc.), aqui o **DVWA real** é instalado sobre a base: `Apache + PHP + MariaDB`
num único container. O `start-dvwa.sh`:
1. (opcional) dispara captura própria (`ENABLE_CAPTURE=true`);
2. sobe o MariaDB e cria banco/usuário do DVWA (defaults `dvwa`/`dvwa`/`p@ssw0rd`,
   sobrescrevíveis por `DB_*`);
3. sobe o Apache;
4. faz o **setup headless** do DVWA (equivale a clicar em "Create / Reset
   Database" em `setup.php`), controlável por `DVWA_AUTO_SETUP` (default `true`).

O código do DVWA é baixado no build (`ARG DVWA_REF`, default `master` — pino uma
tag para reprodutibilidade). Como todo servidor-alvo, **não** passa pelo
`entry.sh` (que esperaria o relógio do experimento): sobe os daemons de imediato.

> Observação: o setup headless é *best-effort* (versões novas do DVWA exigem
> `user_token` anti-CSRF, que o script tenta parsear). Se falhar, basta acessar
> `http://<alvo>/setup.php` uma vez — exatamente como no DVWA original.

### `server-web-simple/` — alvo web mínimo (apoio)
Alvo enxuto `Apache + PHP` com uma página simples, no espírito do
`generic-apache-flask-webserver`. Útil como smoke-test de rede/captura quando não
se precisa das vulnerabilidades do DVWA (sobe muito mais rápido, sem MariaDB).

### `client-web-benign/` — cliente benigno de acessos aleatórios
Porte da parte HTTP do `client-random` (laço + `web-client.sh`), reduzido a web.
Faz GETs a caminhos "normais" em intervalos aleatórios, gerando ruído benigno.
Variáveis: `TARGET_PORT` (80), `PROTO` (http), `MIN_SLEEP` (1), `MAX_SLEEP` (5).

---

## Build e publicação (padrão MENTORED)

As imagens são multi-plataforma (amd64/arm64) e dependem de `mentored-base` e
`mentored-base-utils` existirem no mesmo `$REPO`. O clone local `~/claude-projects/mentored/` (cópia de `mentoredtestbed/docker-images`) já traz
`publish-container.sh`, que faz exatamente isso. Para incluir estes componentes,
basta copiá-los para dentro de `mentored/` e acrescentá-los ao `to-build.csv`:

```
mentored-base-utils,server-web-dvwa,server-web-simple,client-web-benign,attacker-web-dos
```

E então:
```bash
# dentro de mentored/
./publish-container.sh docker.io/leftredshift/ latest --only-build-list
# (ou --all para tudo; omita --enable-aarch64 para buildar só amd64 e ir mais rápido)
```

Build manual de um único componente (para validar isolado), a partir de `mentored/`:
```bash
docker buildx build \
  --build-arg BASE_REPO=docker.io/leftredshift/ \
  --build-arg BASE_IMAGE=mentored-base \
  --build-arg BASE_IMAGE_TAG=latest \
  -t docker.io/leftredshift/attacker-web-dos:latest \
  --push attacker-web-dos
```

> Importante: o `publish-container.sh` builda primeiro as dependências
> (`mentored-base`, `mentored-base-utils`) no **mesmo** `$REPO`, então rodar com
> `docker.io/leftredshift/` já publica as bases no seu namespace antes das demais.

### Nomenclatura dos repositórios no Docker Hub (decidido)
Seguimos a convenção do MENTORED: **um repositório por imagem** sob o namespace
`docker.io/leftredshift/` (o `mentored_images` foi só um nome inicial de exemplo
e fica sem uso). O Docker Hub cria cada repositório automaticamente no primeiro
`push`, então o `publish-container.sh` roda **sem alterações**.

Esquema de nomes adotado — **papel-protocolo-variante** (atacante/cliente/servidor),
para o namespace se auto-agrupar por função em ordem alfabética:

| Papel        | Repositório (`docker.io/leftredshift/`) | Diretório         |
|--------------|------------------------------------------|-------------------|
| base         | `mentored-base`, `mentored-base-utils`   | (vêm de `mentored/`) |
| atacante     | `attacker-web-dos`                       | `attacker-web-dos/` |
| cliente      | `client-web-benign`                      | `client-web-benign/` |
| alvo (DVWA)  | `server-web-dvwa`                        | `server-web-dvwa/` |
| alvo mínimo  | `server-web-simple`                      | `server-web-simple/` |

Tags sugeridas: `:latest` **e** uma tag fixa (ex.: `:v0.1` ou `:2026-10-20`) para
reprodutibilidade nos `ExperimentDefinition`.

Vale confirmar qual caminho seguir antes de publicar.

---

## Validação local (executada)

Rodado localmente com Docker 29.9.0, bases `mentored-base` (ghcr) + `mentored-base-utils`
(buildada localmente, pois é privada no ghcr). Resultados:

| Teste | Resultado |
|-------|-----------|
| Build das 4 imagens sobre `mentored-base` | ✅ OK |
| Cliente benigno resolve alvo via node-actor (`entry.sh`) e faz GETs | ✅ `GET http://web-target:80/... -> 200/404` |
| Atacante DoS atinge o alvo (caminhos aleatórios) | ✅ 34 req no access.log do alvo |
| DVWA: `/` → 302 `login.php`, título correto | ✅ |
| DVWA: setup headless criou tabelas (`users`, `guestbook`) | ✅ |
| DVWA: login `admin/password` + página SQLi | ✅ POST 302 → index 200 → `/vulnerabilities/sqli/` 200 |
| Captura própria (`ENABLE_CAPTURE=true`, `privileged`) | ✅ `dumpcap` ativo, `.pcapng` gravado em `/app/results` |

> Nota: para teste solto o `entry.sh` foi destravado criando `/MENTORED_READY`
> (ver receita abaixo). Requisições one-off com a imagem de atacante/cliente
> precisam de `--entrypoint curl`/`bash`, senão passam pelo `entry.sh` e bloqueiam.

## Validação local rápida (sem orquestrador MENTORED)

Como o `entry.sh` fica bloqueado esperando `/MENTORED_READY`, para um teste solto
dá para "enganar" o orquestrador criando os arquivos de prontidão:
```bash
docker network create labnet
# Alvo DVWA (dá ~10-20s para subir MariaDB + fazer o setup headless):
docker run -d --rm --name web-target --network labnet \
  docker.io/leftredshift/server-web-dvwa:latest
# Cliente benigno apontando direto para o nome do container:
docker run --rm --network labnet -e SERVER_NA_NAME=web-target \
  docker.io/leftredshift/client-web-benign:latest \
  bash -c 'date +%s > /MENTORED_READY; /entry.sh benign-web-client.sh web-target'
```
(É só para fumaça; o fluxo real é via `ExperimentDefinition`.)

---

## Exemplo de experimento

Ver `exemplo-experimento.yaml`: um `web-target` DVWA (com **captura própria**), um
`web-client` benigno rodando 5 min, e um `attacker-web-dos` que entra após 30s
numa janela curta de 10s. Todos em `docker.io/leftredshift/`.

---

## Decisões já tomadas (nesta rodada)
- **DVWA**: portar o DVWA **real** sobre a `mentored-base` (`server-web-dvwa`),
  para preservar as capacidades de ataque web e as medições no alvo.
- **Registry**: `docker.io/leftredshift/` (ver nota de nomenclatura acima).
- **Captura**: **própria** em cada container (`ENABLE_CAPTURE=true`); sidecar
  `network-monitor` só se surgir impossibilidade. **Achado:** a `mentored-base`
  *publicada* (ghcr) não traz `dumpcap` (nem `tshark`), que o `start-capture.sh`
  dos utils usa — só `tcpdump`. Por isso cada imagem instala `wireshark-common`
  (traz o `dumpcap`). O ideal seria o time do MENTORED incluir `wireshark`/`tshark`
  na `mentored-base`; aí removeríamos isso das nossas imagens. Captura exige
  `privileged: true`.

## Pontos ainda em aberto
1. **`dumpcap` na `mentored-base`**: falar com o time do MENTORED para incluir
   `wireshark`/`tshark` na base (hoje adicionamos `wireshark-common` por imagem).
2. **Privileged**: a captura própria exige `privileged: true`. Confirmar se a
   política do testbed permite em todos os papéis ou só no alvo (senão, sidecar).
3. **Catálogo attackzoo**: migrar `attack.yaml`/`client.yaml` para
   `ExperimentDefinition`, ou manter os dois catálogos.

## Decisões de nomenclatura (fechadas)
- **Repositórios**: um por imagem, namespace `docker.io/leftredshift/`, esquema
  `attacker-/client-/server-*` (ver "Nomenclatura dos repositórios").
- **DVWA**: tag `2.5` pinada; setup headless validado nessa tag.
