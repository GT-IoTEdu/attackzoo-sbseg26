#!/usr/bin/env bash
# Item 6, Passo 1 — prepara e mede UMA VM (usado para refazer a vm-k515; ver RESULTADO/registro do Passo 1).
# Diferenças em relação a step1_pipeline.sh, motivadas pelo que ocorreu com a vm-k515 em 20/12:
#   - a VM é criada com security.secureboot=false (o shim da imagem 22.04 rejeitou o 5.15.0-203-generic);
#   - a remoção dos kernels que não são o alvo inclui as variantes -unsigned, os módulos e os metapacotes, numa só
#     transação (antes, o apt trocou linux-image-5.15.0-1116-kvm por linux-image-unsigned-5.15.0-1116-kvm, e o
#     GRUB continuou a dar boot nele).
# Uso: setsid nohup ./step1_vm.sh <vm> <imagem> <versao> [pid a esperar ...] > <log> 2>&1 < /dev/null &
set -uo pipefail
VM=$1; IMG=$2; V=$3; shift 3; ESPERAR=("$@")
AQUI="$(cd "$(dirname "$0")" && pwd)"
SAIDA="$AQUI/../runs/step1"
APT="apt-get -o Acquire::ForceIPv4=true -o Dpkg::Options::=--force-confold -y -q"
log() { echo "$(date '+%F %T') [$VM] $*"; }
agente() { for _ in $(seq 1 90); do lxc exec "$VM" -- true >/dev/null 2>&1 && return 0; sleep 5; done; return 1; }
mkdir -p "$SAIDA"

if [ ! -e "$SAIDA/$VM.PRONTA" ]; then
  if ! lxc info "$VM" >/dev/null 2>&1; then
    log "criando a partir de $IMG (secureboot desligado)"
    lxc launch "$IMG" "$VM" --vm -c limits.cpu=4 -c limits.memory=4GiB -c security.secureboot=false \
      -d root,size=20GiB || { log "ERRO ao criar"; exit 1; }
  fi
  agente || { log "ERRO: agente não respondeu"; exit 1; }
  lxc exec "$VM" -- sh -c "cloud-init status --wait >/dev/null 2>&1; \
    for _ in \$(seq 1 30); do ip -4 route | grep -q default && break; sleep 2; done; \
    echo 'linux-base linux-base/removing-running-kernel boolean false' | debconf-set-selections; \
    export DEBIAN_FRONTEND=noninteractive; $APT update && \
    $APT install linux-image-$V-generic linux-modules-$V-generic linux-modules-extra-$V-generic" \
    || { log "ERRO na instalação do kernel"; exit 1; }
  lxc exec "$VM" -- sh -c "export DEBIAN_FRONTEND=noninteractive; \
    outros=\$(dpkg-query -W -f='\${Package} \${Status}\n' 'linux-image*' 'linux-modules*' 'linux-kvm' \
      'linux-virtual' 'linux-generic' 'linux-headers*' 2>/dev/null | awk '/ installed\$/{print \$1}' \
      | grep -v -e '$V-generic\$'); \
    echo \"removendo: \$outros\"; [ -n \"\$outros\" ] && $APT purge \$outros; update-grub; \
    ls /boot/vmlinuz-*" || { log "ERRO ao remover kernels"; exit 1; }
  lxc restart "$VM" --timeout 120 || lxc restart "$VM" --force
  agente || { log "ERRO: agente não voltou após reinício"; exit 1; }
  u=$(lxc exec "$VM" -- uname -r)
  [ "$u" = "$V-generic" ] || { log "ERRO: uname -r = $u (esperado $V-generic)"; exit 1; }
  log "kernel confirmado: $u"
  lxc exec "$VM" -- sh -c "for _ in \$(seq 1 30); do ip -4 route | grep -q default && break; sleep 2; done; \
    echo 'wireshark-common wireshark-common/install-setuid boolean false' | debconf-set-selections; \
    export DEBIAN_FRONTEND=noninteractive; $APT update && $APT install docker.io tshark python3" \
    || { log "ERRO na instalação de docker/tshark"; exit 1; }
  lxc file push --quiet "$AQUI/images.tar.gz" "$VM/root/images.tar.gz" || exit 1
  lxc file push --quiet "$AQUI/../measure_acks.py" "$VM/root/measure_acks.py" || exit 1
  lxc exec "$VM" -- sh -c "systemctl start docker; gunzip -c /root/images.tar.gz | docker load >/dev/null && \
    rm -f /root/images.tar.gz && docker image inspect -f '{{.RepoTags}} {{.Id}}' server-http-server:latest \
    attack-web-simple-scanner:latest nicolaka/netshoot:v0.13" > "$SAIDA/$VM.images.txt" \
    || { log "ERRO ao carregar imagens"; exit 1; }
  lxc exec "$VM" -- sh -c "uname -a; docker --version; sysctl net.ipv4 2>/dev/null | grep -E 'tcp_'" \
    > "$SAIDA/$VM.environment.txt"
  touch "$SAIDA/$VM.PRONTA"; log "pronta"
fi

for p in "${ESPERAR[@]}"; do
  while kill -0 "$p" 2>/dev/null; do [ -e "$AQUI/PARAR" ] && { log "PARAR"; exit 1; }; sleep 30; done
done
[ -e "$AQUI/PARAR" ] && { log "PARAR"; exit 1; }
log "medindo"
lxc exec "$VM" -- python3 /root/measure_acks.py --condicoes padrao,quickack,mtu1450 --reps 3 --saida /root/step1 \
  > "$SAIDA/$VM.medicao.log" 2>&1
rm -rf "$SAIDA/$VM"; mkdir -p "$SAIDA/$VM"
lxc file pull -r "$VM/root/step1" "$SAIDA/$VM/" && log "resultados em $SAIDA/$VM/step1"
log "fim"
