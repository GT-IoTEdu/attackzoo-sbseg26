FROM jasonish/suricata:8.0.6@sha256:cc7fdda42b6aec84c7c0bb08109df56e339c5585e2f32f1a91522dda081d4cd9

ARG ET_OPEN_SHA256=cd554122d24f75a78218cfcd67464b249ea40e39c66a050e5243ad4b0994cb7e

LABEL org.opencontainers.image.title="Dissertacao - Suricata clean baseline" \
      org.opencontainers.image.description="Suricata upstream com snapshot verificado do Emerging Threats Open, sem regras locais do AttackZoo" \
      org.opencontainers.image.version="8.0.6-clean-v1" \
      dissertation.ids.profile="clean-v1" \
      dissertation.ids.upstream-digest="sha256:cc7fdda42b6aec84c7c0bb08109df56e339c5585e2f32f1a91522dda081d4cd9" \
      dissertation.ids.ruleset="Emerging Threats Open" \
      dissertation.ids.ruleset-sha256="${ET_OPEN_SHA256}"

USER root
RUN suricata-update \
        --no-test \
        --no-reload \
        --fail \
        --suricata-conf /etc/suricata/suricata.yaml \
        --output /var/lib/suricata/rules \
    && echo "${ET_OPEN_SHA256}  /var/lib/suricata/rules/suricata.rules" | sha256sum -c - \
    && sed -i 's/sgh-mpm-caching: yes/sgh-mpm-caching: no/' /etc/suricata/suricata.yaml \
    && chmod 0755 /etc/suricata /var/lib/suricata /var/lib/suricata/rules \
    && find /etc/suricata /var/lib/suricata/rules -type f -exec chmod a+r {} + \
    && suricata -T -c /etc/suricata/suricata.yaml

ENTRYPOINT ["/usr/bin/suricata"]
CMD ["--build-info"]
