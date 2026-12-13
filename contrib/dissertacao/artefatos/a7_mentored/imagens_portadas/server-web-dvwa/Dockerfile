ARG BASE_REPO=ghcr.io/mentoredtestbed/
ARG BASE_IMAGE=mentored-base
ARG BASE_IMAGE_TAG=latest

# Estágio intermediário: utilitários do mentored-base-utils (captura/diagnóstico)
FROM $BASE_REPO'mentored-base-utils':$BASE_IMAGE_TAG AS utils

# Imagem final sobre a mentored-base
FROM $BASE_REPO$BASE_IMAGE:$BASE_IMAGE_TAG

# Tag do DVWA pinada para reprodutibilidade (release estável mais recente).
ARG DVWA_REF=2.5

# DVWA = Apache + PHP + MariaDB, as MESMAS capacidades do attackzoo/http-server
# (que usa a imagem pronta vulnerables/web-dvwa, impossível de reconstruir sobre
# a mentored-base). Aqui instalamos o DVWA real em cima da base.
# wireshark-common traz o dumpcap (ausente na mentored-base publicada) p/ a
# captura própria via ENABLE_CAPTURE=true. Ver README (nota sobre captura).
RUN export DEBIAN_FRONTEND=noninteractive \
    && echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections \
    && apt-get update && apt-get install -y --no-install-recommends \
    apache2 \
    libapache2-mod-php \
    php php-mysqli php-gd php-pdo php-mbstring php-xml \
    mariadb-server \
    wireshark-common \
    ca-certificates \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Código-fonte do DVWA (curl já vem na mentored-base), pinado na tag DVWA_REF.
# Para usar um branch, troque refs/tags por refs/heads (ex.: DVWA_REF=master).
RUN curl -fsSL "https://github.com/digininja/DVWA/archive/refs/tags/${DVWA_REF}.tar.gz" -o /tmp/dvwa.tgz \
    && tar -xzf /tmp/dvwa.tgz -C /tmp \
    && rm -rf /var/www/html \
    && mv /tmp/DVWA-* /var/www/html \
    && rm -f /tmp/dvwa.tgz

# Config do DVWA: o config.inc.php lê variáveis de ambiente (DB_USER, DB_PASSWORD,
# ...) com fallback para os defaults (dvwa/dvwa/p@ssw0rd em 127.0.0.1); basta
# materializar o arquivo a partir do .dist.
RUN cp /var/www/html/config/config.inc.php.dist /var/www/html/config/config.inc.php

# Ajustes de PHP exigidos por alguns módulos do DVWA (file inclusion etc.)
RUN for d in /etc/php/*/apache2/conf.d; do \
        printf 'allow_url_fopen=On\nallow_url_include=On\ndisplay_errors=Off\nmagic_quotes_gpc=Off\n' \
        > "$d/99-dvwa.ini"; \
    done

# Permissões que o DVWA precisa (uploads, config, log do phpIDS)
RUN chown -R www-data:www-data /var/www/html \
    && chmod -R 0755 /var/www/html \
    && chmod -R 0777 /var/www/html/hackable/uploads /var/www/html/config 2>/dev/null || true \
    && mkdir -p /var/www/html/external/phpids/0.6/lib/IDS/tmp \
    && touch /var/www/html/external/phpids/0.6/lib/IDS/tmp/phpids_log.txt \
    && chmod 0777 /var/www/html/external/phpids/0.6/lib/IDS/tmp/phpids_log.txt 2>/dev/null || true

COPY ./bin/start-dvwa.sh /usr/local/bin/start-dvwa.sh

# Utilitários do mentored disponíveis para captura própria (ENABLE_CAPTURE)
COPY --from=utils /entry.sh /
COPY --from=utils /usr/local/bin/* /usr/local/bin/

RUN chmod +x /usr/local/bin/start-dvwa.sh

# Logs do Apache vão para o diretório de resultados do mentored
ENV APACHE_LOG_DIR=/app/results
RUN mkdir -p /app/results

EXPOSE 80

# Servidor-alvo sobe o daemon imediatamente (não passa pelo /entry.sh, que
# esperaria o relógio do experimento). Captura própria via ENABLE_CAPTURE=true.
CMD ["/usr/local/bin/start-dvwa.sh"]
