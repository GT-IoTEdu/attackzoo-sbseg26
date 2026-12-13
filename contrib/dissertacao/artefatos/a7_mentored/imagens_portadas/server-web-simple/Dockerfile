ARG BASE_REPO=ghcr.io/mentoredtestbed/
ARG BASE_IMAGE=mentored-base
ARG BASE_IMAGE_TAG=latest

# Estágio intermediário: utilitários do mentored-base-utils (p/ captura e debug)
FROM $BASE_REPO'mentored-base-utils':$BASE_IMAGE_TAG AS utils

# Imagem final sobre a mentored-base
FROM $BASE_REPO$BASE_IMAGE:$BASE_IMAGE_TAG

# O attackzoo usa a imagem pronta vulnerables/web-dvwa, que NÃO pode ser
# reconstruída sobre a mentored-base. Aqui reproduzimos um alvo web equivalente
# (Apache + PHP) em cima da base, no mesmo espírito do generic-apache-flask-webserver.
# wireshark-common traz o dumpcap (ausente na mentored-base publicada) p/ a
# captura própria via ENABLE_CAPTURE=true. Ver README (nota sobre captura).
RUN export DEBIAN_FRONTEND=noninteractive \
    && echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections \
    && apt-get update && apt-get install -y --no-install-recommends \
    apache2 \
    libapache2-mod-php \
    php \
    wireshark-common \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Aplicação web simples (página inicial + um endpoint dinâmico de exemplo)
COPY ./app/ /var/www/html/

# Script de inicialização (captura opcional + Apache em foreground)
COPY ./bin/start-web-target.sh /usr/local/bin/start-web-target.sh

# Utilitários do mentored disponíveis para captura/diagnóstico dentro do alvo
COPY --from=utils /entry.sh /
COPY --from=utils /usr/local/bin/* /usr/local/bin/

RUN chmod +x /usr/local/bin/start-web-target.sh

# Logs do Apache vão para o diretório de resultados do mentored
ENV APACHE_LOG_DIR=/app/results
RUN mkdir -p /app/results

EXPOSE 80

# Diferente de atacante/cliente, um servidor-alvo NÃO passa pelo /entry.sh
# (que espera o relógio do experimento). Ele sobe o daemon imediatamente, e a
# captura fica a cargo do sidecar network-monitor OU do ENABLE_CAPTURE abaixo.
CMD ["/usr/local/bin/start-web-target.sh"]
