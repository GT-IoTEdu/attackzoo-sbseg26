ARG BASE_REPO=ghcr.io/mentoredtestbed/
ARG BASE_IMAGE=mentored-base
ARG BASE_IMAGE_TAG=latest

# Estágio intermediário: utilitários do mentored-base-utils
FROM $BASE_REPO'mentored-base-utils':$BASE_IMAGE_TAG AS utils

# Imagem final sobre a mentored-base (curl já incluso)
FROM $BASE_REPO$BASE_IMAGE:$BASE_IMAGE_TAG

# wireshark-common traz o dumpcap (ausente na mentored-base publicada) para a
# captura própria via ENABLE_CAPTURE=true. Ver README (nota sobre captura).
RUN export DEBIAN_FRONTEND=noninteractive \
    && echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections \
    && apt-get update \
    && apt-get install -y --no-install-recommends wireshark-common \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

COPY ./bin/* /usr/local/bin/

COPY --from=utils /entry.sh /
COPY --from=utils /usr/local/bin/* /usr/local/bin/

RUN chmod +x /usr/local/bin/benign-web-client.sh

ENTRYPOINT ["/entry.sh"]
CMD ["benign-web-client.sh"]
