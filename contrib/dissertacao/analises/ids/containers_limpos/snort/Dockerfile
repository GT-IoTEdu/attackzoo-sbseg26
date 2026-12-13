FROM ciscotalos/snort3@sha256:f15f714fd61ade114b1039687dd43352cae26cd6401b89f2b03404e0d21e322f

LABEL org.opencontainers.image.title="Dissertacao - Snort clean baseline" \
      org.opencontainers.image.description="Snort upstream com regras comunitarias fornecidas pela imagem, sem regras locais do AttackZoo" \
      org.opencontainers.image.version="3.10.0.0-clean-v1" \
      dissertation.ids.profile="clean-v1" \
      dissertation.ids.upstream-digest="sha256:f15f714fd61ade114b1039687dd43352cae26cd6401b89f2b03404e0d21e322f"

USER root
COPY --chown=1000:1000 clean.lua /opt/dissertacao/snort/clean.lua
RUN chmod 0444 /opt/dissertacao/snort/clean.lua

USER 1000:1000
WORKDIR /home/snorty/snort3/etc/snort
ENTRYPOINT ["/home/snorty/snort3/bin/snort"]
CMD ["-V"]
