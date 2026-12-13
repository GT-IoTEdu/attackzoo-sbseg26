#!/usr/bin/env bash
# publish-initial.sh - publica as imagens iniciais (amd64) no Docker Hub.
#
# Pré-requisito: docker login
#   docker login -u leftredshift
#
# Uso:  ./publish-initial.sh [versao]      (default: v0.1)
#
# Publica bases + 4 componentes, cada um com :latest e :<versao>.
# Observação: push amd64-only (as imagens foram construídas em amd64). Para
# multi-arch (amd64+arm64), usar o publish-container.sh do mentored/ com buildx.
set -euo pipefail

REPO="docker.io/leftredshift"
VER="${1:-v0.1}"

echo "== Confirmando login no Docker Hub =="
docker login "$REPO" >/dev/null 2>&1 || {
    echo "ERRO: não autenticado. Rode:  docker login -u leftredshift" >&2
    exit 1
}

# Bases (existem localmente como mentored-base / mentored-base-utils)
docker tag mentored-base:latest        "$REPO/mentored-base:latest"
docker tag mentored-base:latest        "$REPO/mentored-base:$VER"
docker tag mentored-base-utils:latest  "$REPO/mentored-base-utils:latest"
docker tag mentored-base-utils:latest  "$REPO/mentored-base-utils:$VER"

# Componentes (já estão tagueados como $REPO/<comp>:latest)
for c in attacker-web-dos client-web-benign server-web-dvwa server-web-simple; do
    docker tag "$REPO/$c:latest" "$REPO/$c:$VER"
done

for img in mentored-base mentored-base-utils \
           attacker-web-dos client-web-benign server-web-dvwa server-web-simple; do
    echo "== push $img =="
    docker push "$REPO/$img:latest"
    docker push "$REPO/$img:$VER"
done

echo "== Concluído: 6 repositórios publicados em $REPO (tags: latest, $VER) =="
