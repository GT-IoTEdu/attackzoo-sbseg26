#!/usr/bin/env bash
# start-dvwa.sh - sobe MariaDB + Apache/DVWA, com captura própria opcional e
# inicialização headless do banco do DVWA (best-effort).
set -x

RESULTS_DIR="${APACHE_LOG_DIR:-/app/results}"
mkdir -p "$RESULTS_DIR"

# Captura própria (decisão: capturar no próprio alvo; sidecar só se necessário)
if [ "${ENABLE_CAPTURE:-false}" = "true" ]; then
    /usr/local/bin/start-capture.sh || true
fi

# ---------------------------------------------------------------------------
# MariaDB
# ---------------------------------------------------------------------------
mkdir -p /run/mysqld
chown -R mysql:mysql /run/mysqld /var/lib/mysql

# Primeira execução: inicializa o datadir
if [ ! -d /var/lib/mysql/mysql ]; then
    mariadb-install-db --user=mysql --datadir=/var/lib/mysql \
        --auth-root-authentication-method=normal >/dev/null 2>&1 \
        || mysql_install_db --user=mysql --datadir=/var/lib/mysql >/dev/null 2>&1 || true
fi

# Sobe o daemon em background
( mariadbd-safe --datadir=/var/lib/mysql >/dev/null 2>&1 \
    || mysqld_safe --datadir=/var/lib/mysql >/dev/null 2>&1 ) &

# Espera o banco aceitar conexões
for _ in $(seq 1 30); do
    if mariadb-admin ping >/dev/null 2>&1 || mysqladmin ping >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

# Cliente SQL (mariadb ou mysql)
DB_CLI=mariadb
command -v mariadb >/dev/null 2>&1 || DB_CLI=mysql

# Banco + usuário do DVWA (idempotente; casa com os defaults do config.inc.php)
DB_DATABASE="${DB_DATABASE:-dvwa}"
DB_USER="${DB_USER:-dvwa}"
DB_PASSWORD="${DB_PASSWORD:-p@ssw0rd}"

"$DB_CLI" <<SQL || true
CREATE DATABASE IF NOT EXISTS \`${DB_DATABASE}\`;
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASSWORD}';
CREATE USER IF NOT EXISTS '${DB_USER}'@'127.0.0.1' IDENTIFIED BY '${DB_PASSWORD}';
GRANT ALL PRIVILEGES ON \`${DB_DATABASE}\`.* TO '${DB_USER}'@'localhost';
GRANT ALL PRIVILEGES ON \`${DB_DATABASE}\`.* TO '${DB_USER}'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL

# ---------------------------------------------------------------------------
# Apache
# ---------------------------------------------------------------------------
# shellcheck disable=SC1091
. /etc/apache2/envvars 2>/dev/null || true
apache2ctl start
sleep 2

# ---------------------------------------------------------------------------
# DVWA: criação headless das tabelas (best-effort).
# Equivale a clicar em "Create / Reset Database" em setup.php. Versões novas do
# DVWA exigem user_token (anti-CSRF); versões antigas não — por isso parseamos o
# token e, se não houver, enviamos sem ele. Desligue com DVWA_AUTO_SETUP=false.
# ---------------------------------------------------------------------------
if [ "${DVWA_AUTO_SETUP:-true}" = "true" ]; then
    TOKEN=$(curl -s -c /tmp/dvwa.cookies "http://127.0.0.1/setup.php" \
        | grep -oE "user_token'[^>]*value='[a-f0-9]{32}'" \
        | grep -oE "[a-f0-9]{32}" | head -n1)
    curl -s -b /tmp/dvwa.cookies -c /tmp/dvwa.cookies \
        --data-urlencode "create_db=Create / Reset Database" \
        ${TOKEN:+--data-urlencode "user_token=${TOKEN}"} \
        "http://127.0.0.1/setup.php" -o /dev/null || true
    echo "[DVWA] auto-setup disparado (user_token=${TOKEN:-none})"
fi

# Mantém o container vivo (Apache e MariaDB seguem como daemons)
exec tail -f /dev/null
