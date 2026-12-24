#!/usr/bin/env bash
# Item 6, Passo 1 — medição confirmatória (measurement2): as três VMs em sequência, com o hospedeiro sem outras cargas
# (na measurement1, testes do classificador do item 3 rodaram durante as medições das VMs 6.8 e 5.4). Ordem invertida
# em relação à measurement1, para controlar efeito de ordem. Mesmas condições e repetições do pré-registro.
set -uo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
SAIDA="$AQUI/../runs/step1/measurement2"
mkdir -p "$SAIDA"
log() { echo "$(date '+%F %T') $*"; }
for vm in vm-k54 vm-k515 vm-k68; do
  [ -e "$AQUI/PARAR" ] && { log "PARAR"; exit 1; }
  log "[$vm] carga do hospedeiro antes: $(cut -d' ' -f1-3 /proc/loadavg)"
  lxc exec "$vm" -- rm -rf /root/step1_m2
  lxc exec "$vm" -- python3 /root/measure_acks.py --condicoes padrao,quickack,mtu1450 --reps 3 --saida /root/step1_m2 \
    > "$SAIDA/$vm.medicao.log" 2>&1
  mkdir -p "$SAIDA/$vm"
  lxc file pull -r "$vm/root/step1_m2" "$SAIDA/$vm/" && log "[$vm] resultados em $SAIDA/$vm/step1_m2"
  log "[$vm] carga do hospedeiro depois: $(cut -d' ' -f1-3 /proc/loadavg)"
done
log "fim"
