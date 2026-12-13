#!/usr/bin/env bash
# publicar_imagens_attackzoo.sh
# Constrói as imagens do AttackZoo e publica no registry (Docker Hub leftredshift),
# para que o cluster REAL (UFRGS) consiga puxá-las (corrige o ErrImageNeverPull).
#
# Usa o mapeamento AUTORITATIVO do próprio projeto: as linhas
#   docker build -t <nome> -f <dir>/Dockerfile .
# de attackzoo-sbseg26/docker/build-images.sh. O contexto de build é docker/.
#
# Pré-requisito: docker login  (já autenticado como leftredshift).
#
# Uso:
#   ./publicar_imagens_attackzoo.sh                 # TODAS as imagens do build-images.sh (longo!)
#   ./publicar_imagens_attackzoo.sh nome1 nome2 ... # só as imagens listadas (ex.: subconjunto)
#   ./publicar_imagens_attackzoo.sh --lista         # só imprime o mapeamento e sai
set -euo pipefail

REGISTRY="docker.io/leftredshift/"
VER="v0.1"
AZ_DOCKER="$(cd "$(dirname "$0")/../../../attackzoo-sbseg26/docker" && pwd)"
BUILD_SH="$AZ_DOCKER/build-images.sh"

[ -f "$BUILD_SH" ] || { echo "ERRO: não achei $BUILD_SH" >&2; exit 1; }

# Extrai pares "nome<TAB>dockerfile" do build-images.sh (dedup, preserva ordem)
mapfile -t PARES < <(grep -oE 'docker build[^#]*-t [a-z0-9-]+ -f [a-z0-9/._-]+/Dockerfile' "$BUILD_SH" \
    | sed -E 's/.*-t ([a-z0-9-]+) -f ([a-z0-9/._-]+)\/Dockerfile/\1\t\2/' \
    | awk '!seen[$0]++')

if [ "${1:-}" = "--lista" ]; then
    printf '%s\n' "${PARES[@]}"; echo "(total: ${#PARES[@]} imagens + capture-sidecar)"; exit 0
fi

WANT=("$@")  # vazio = todas

quer() {
    [ ${#WANT[@]} -eq 0 ] && return 0
    local n="$1"; for w in "${WANT[@]}"; do [ "$w" = "$n" ] && return 0; done; return 1
}

FAILED=()
push_img() {  # $1=nome local  $2=dir do Dockerfile (relativo a docker/)
    local nome="$1" dir="$2"
    echo "== build $nome (-f $dir/Dockerfile) =="
    if docker build -t "$nome:latest" -f "$AZ_DOCKER/$dir/Dockerfile" "$AZ_DOCKER" \
       && docker tag "$nome:latest" "${REGISTRY}${nome}:latest" \
       && docker tag "$nome:latest" "${REGISTRY}${nome}:${VER}" \
       && docker push "${REGISTRY}${nome}:latest" \
       && docker push "${REGISTRY}${nome}:${VER}"; then
        echo "   OK: ${REGISTRY}${nome} (latest, ${VER})"
    else
        echo "   FALHOU: $nome" >&2; FAILED+=("$nome")
    fi
}

# capture-sidecar é custom (não está no build-images.sh); criado na investigação de portabilidade
build_capture_sidecar() {
    local d; d="$(mktemp -d)"
    cat > "$d/Dockerfile" <<'EOF'
FROM alpine:3.20
RUN apk add --no-cache tcpdump
ENTRYPOINT ["/bin/sh", "-c", "tcpdump -i eth0 -U -s 0 -w /captures/${CAPTURE_FILE:-out.pcap}"]
EOF
    docker build -t capture-sidecar:latest "$d"
    docker tag capture-sidecar:latest "${REGISTRY}capture-sidecar:latest"
    docker tag capture-sidecar:latest "${REGISTRY}capture-sidecar:${VER}"
    docker push "${REGISTRY}capture-sidecar:latest"
    docker push "${REGISTRY}capture-sidecar:${VER}"
    rm -rf "$d"
}

if quer capture-sidecar; then echo "== capture-sidecar =="; build_capture_sidecar; fi

for p in "${PARES[@]}"; do
    nome="${p%%$'\t'*}"; dir="${p##*$'\t'}"
    quer "$nome" || continue
    push_img "$nome" "$dir"
done

if [ ${#FAILED[@]} -gt 0 ]; then
    echo "== Concluído COM FALHAS (REGISTRY=$REGISTRY): ${FAILED[*]} =="
else
    echo "== Publicação concluída sem falhas (REGISTRY=$REGISTRY, tags: latest, $VER) =="
fi
