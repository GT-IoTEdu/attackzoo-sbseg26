#!/usr/bin/env bash
# benign-web-client.sh - cliente web benigno de acessos aleatórios.
#
# Porte da parte HTTP do attackzoo/docker/clients/client-random (web-client.sh +
# o laço de clients.sh), reduzido ao protocolo web para gerar "ruído" benigno.
#
# Equivale, em espírito, ao generic-client do mentored (random-requests.sh), mas
# usando curl simples em vez de métricas httpx — suficiente para exercício inicial.
#
# O laço é infinito; no mentored o TIMEOUT_CMD (tratado pelo /entry.sh) limita a
# duração, e KILL_POD_AFTER_COMMAND decide se o pod morre ao terminar.
set -x

INAME="${INAME:-net1}"

# Mesma resolução de alvo do atacante (node-actor via entry.sh / NA_TARGET)
if [ -n "$NA_TARGET" ]; then
    TARGET=$(mentored-get-ip --na-regex "$NA_TARGET" --iname "$INAME")
elif [ -n "$1" ]; then
    TARGET="$1"
else
    TARGET="$SERVER_NA_NAME"
fi

PORT="${TARGET_PORT:-80}"
PROTO="${PROTO:-http}"
MIN_SLEEP="${MIN_SLEEP:-1}"
MAX_SLEEP="${MAX_SLEEP:-5}"
RESULTS_DIR="${RESULTS_DIR:-/app/results}"

mkdir -p "$RESULTS_DIR"

OPTS=""
[ "$PROTO" = "https" ] && OPTS="--insecure"

if [ -z "$TARGET" ]; then
    echo "ERRO: alvo não resolvido (defina SERVER_NA_NAME, NA_TARGET ou passe o IP)."
    exit 1
fi

mentored-registry-action -a client-request -o "$RESULTS_DIR" \
    -n "Cliente benigno -> ${PROTO}://${TARGET}:${PORT}" 2>/dev/null || true

# Caminhos "normais" que um usuário real poderia visitar (tráfego benigno)
PATHS=("/" "/index.html" "/index.php" "/about" "/favicon.ico")
LEN=${#PATHS[@]}

while true; do
    P="${PATHS[$((RANDOM % LEN))]}"
    CODE=$(curl $OPTS -s -o /dev/null -w '%{http_code}' "${PROTO}://${TARGET}:${PORT}${P}")
    echo "$(date -Is) GET ${PROTO}://${TARGET}:${PORT}${P} -> ${CODE}" \
        | tee -a "$RESULTS_DIR/benign-web-client.log"

    # Espaçamento aleatório entre requisições (como no client-random)
    SEC=$(( MIN_SLEEP + RANDOM % (MAX_SLEEP - MIN_SLEEP + 1) ))
    CSEC=$(( RANDOM % 1000 ))
    sleep "${SEC}.${CSEC}"
done
