#!/usr/bin/env bash
# start-web-target.sh - sobe o alvo web (Apache) com captura opcional.
set -x

RESULTS_DIR="${APACHE_LOG_DIR:-/app/results}"
mkdir -p "$RESULTS_DIR"

# Captura de pacotes opcional dentro do próprio alvo (mesma convenção do entry.sh
# do mentored-base-utils). Em experimentos reais, o mais comum é usar um
# container sidecar network-monitor no mesmo node-actor.
if [ "${ENABLE_CAPTURE:-false}" = "true" ]; then
    /usr/local/bin/start-capture.sh || true
fi

# Variáveis de ambiente do Apache (APACHE_RUN_USER, APACHE_PID_FILE etc.)
# shellcheck disable=SC1091
. /etc/apache2/envvars 2>/dev/null || true

# Apache em foreground (obrigatório em container)
exec apachectl -D FOREGROUND
