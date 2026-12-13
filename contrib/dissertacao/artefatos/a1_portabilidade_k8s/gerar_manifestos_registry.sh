#!/usr/bin/env bash
# gerar_manifestos_registry.sh
# Transforma manifests/ (imagens locais + imagePullPolicy: Never) em
# manifests-registry/ (imagens de registry + imagePullPolicy: Always), para
# re-tentativa no cluster REAL (UFRGS), onde imagens locais dão ErrImageNeverPull.
#
# Correção dos dois bloqueios documentados:
#   - ErrImageNeverPull  -> imagens vêm de registry + imagePullPolicy: Always.
#   - (sidecar)          -> no cluster da UFRGS o sidecar de captura FUNCIONA; mantido como está.
#                           (A proibição de sidecar era específica do MENTORED, que
#                            provavelmente não será usado.)
#
# Uso:  ./gerar_manifestos_registry.sh [REGISTRY] [NAMESPACE]
#   REGISTRY   (default docker.io/leftredshift/)  prefixo do registry (com barra final)
#   NAMESPACE  (default -- mantém o do manifesto)  se dado, substitui o namespace
set -euo pipefail

cd "$(dirname "$0")"
REGISTRY="${1:-docker.io/leftredshift/}"
NAMESPACE="${2:-}"
SRC=manifests
OUT=manifests-registry

rm -rf "$OUT"; mkdir -p "$OUT"

for f in "$SRC"/*.yaml; do
    base=$(basename "$f")
    sed -E \
        -e "s#^(\s*image:\s*)([a-z0-9._-]+:[a-z0-9._-]+)\s*\$#\1${REGISTRY}\2#" \
        -e "s#^(\s*imagePullPolicy:\s*)Never\s*\$#\1Always#" \
        "$f" > "$OUT/$base"
    if [ -n "$NAMESPACE" ]; then
        sed -i -E "s#^(\s*namespace:\s*)attackzoo-portability\s*\$#\1${NAMESPACE}#" "$OUT/$base"
    fi
done

echo "Gerados $(ls "$OUT"/*.yaml | wc -l) manifestos em $OUT/ (REGISTRY=${REGISTRY}${NAMESPACE:+, NAMESPACE=$NAMESPACE})"
echo "Imagens referenciadas (já com registry):"
grep -hE '^\s*image:' "$OUT"/*.yaml | sed -E 's/^\s*image:\s*//' | sort -u
