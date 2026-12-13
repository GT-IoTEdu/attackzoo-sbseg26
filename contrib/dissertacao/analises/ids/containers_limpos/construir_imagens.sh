#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

docker build \
  --pull=false \
  --tag dissertacao/ids-clean-snort:3.10.0.0-v1 \
  "${script_dir}/snort"

docker build \
  --pull=false \
  --tag dissertacao/ids-clean-suricata:8.0.6-v1 \
  "${script_dir}/suricata"

docker build \
  --pull=false \
  --tag dissertacao/ids-clean-zeek:8.2.2-v1 \
  "${script_dir}/zeek"

docker image inspect \
  dissertacao/ids-clean-snort:3.10.0.0-v1 \
  dissertacao/ids-clean-suricata:8.0.6-v1 \
  dissertacao/ids-clean-zeek:8.2.2-v1 \
  --format '{{index .RepoTags 0}} {{.Id}}'
