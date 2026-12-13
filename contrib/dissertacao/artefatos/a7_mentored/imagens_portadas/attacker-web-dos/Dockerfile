ARG BASE_REPO=ghcr.io/mentoredtestbed/
ARG BASE_IMAGE=mentored-base
ARG BASE_IMAGE_TAG=latest

# Estágio intermediário: traz /entry.sh e os utilitários do mentored-base-utils
FROM $BASE_REPO'mentored-base-utils':$BASE_IMAGE_TAG AS utils

# Imagem final, construída sobre a mentored-base
FROM $BASE_REPO$BASE_IMAGE:$BASE_IMAGE_TAG

# Observação: curl, python3 e tcpdump JÁ vêm na mentored-base, então o ataque em
# si é "leve". Porém a mentored-base PUBLICADA não traz dumpcap (usado pelo
# start-capture.sh dos utils), então adicionamos wireshark-common para que a
# captura própria (ENABLE_CAPTURE=true) funcione. Ver README (nota sobre captura).
RUN export DEBIAN_FRONTEND=noninteractive \
    && echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections \
    && apt-get update \
    && apt-get install -y --no-install-recommends wireshark-common \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Script de comportamento do ataque (porte de attackzoo dos-http-simple)
COPY ./bin/* /usr/local/bin/

# Utilitários e orquestrador do mentored (entry.sh, mentored-get-ip,
# mentored-registry-action, start-capture.sh, create_env_from_mentored_ip_list.py ...)
COPY --from=utils /entry.sh /
COPY --from=utils /usr/local/bin/* /usr/local/bin/

RUN chmod +x /usr/local/bin/web-dos.sh

# O entrypoint é SEMPRE o /entry.sh do mentored; o CMD é só o "comando da ferramenta".
# O entry.sh anexa o SERVER_NA_NAME como último argumento quando
# ADD_SERVER_IP_TO_COMMAND != "no", e esse nome resolve via /etc/hosts.
ENTRYPOINT ["/entry.sh"]
CMD ["web-dos.sh"]
