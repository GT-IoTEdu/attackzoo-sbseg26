FROM zeek/zeek:8.2.2@sha256:703f0b22af150d9418739b2a012fbfb5d01ee004aded3bd43b0175010db05928

LABEL org.opencontainers.image.title="Dissertacao - Zeek clean baseline" \
      org.opencontainers.image.description="Zeek upstream com politica local oficial e sem detectores personalizados do AttackZoo" \
      org.opencontainers.image.version="8.2.2-clean-v1" \
      dissertation.ids.profile="clean-v1" \
      dissertation.ids.upstream-digest="sha256:703f0b22af150d9418739b2a012fbfb5d01ee004aded3bd43b0175010db05928"

COPY clean.zeek /opt/dissertacao/zeek/clean.zeek
RUN chmod 0444 /opt/dissertacao/zeek/clean.zeek

WORKDIR /out
ENTRYPOINT ["/usr/local/zeek/bin/zeek"]
CMD ["--version"]
