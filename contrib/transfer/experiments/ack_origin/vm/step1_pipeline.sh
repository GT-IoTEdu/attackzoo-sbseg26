#!/usr/bin/env bash
# Item 6, Passo 1 — pipeline desassistido (pré-registro: ../PREREG_STEP1.md).
#   1. prepara as três VMs em paralelo: kernel -generic alvo (remove os demais), reinicia e confere uname -r,
#      instala docker.io, tshark e python3, carrega as imagens (images.tar.gz) e copia measure_acks.py;
#   2. espera o fim da extração de fluxos do item 3 (para a carga do hospedeiro não interferir);
#   3. mede as VMs uma de cada vez: padrao, quickack, mtu1450 × 3 repetições, intercaladas;
#   4. traz os resultados para ../runs/step1/<vm>/step1/.
# Interromper: criar o arquivo PARAR neste diretório (vale entre etapas).
# Uso: setsid nohup ./step1_pipeline.sh > step1_pipeline.log 2>&1 < /dev/null &
set -uo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
SAIDA="$AQUI/../runs/step1"
EXTRACAO_PID_FILE="/home/leonardo/claude-projects/comparativo-ambientes-sbrc2027/analysis/c2st/extracao.pid"
APT="apt-get -o Acquire::ForceIPv4=true -o Dpkg::Options::=--force-confold -y -q"
declare -A ALVO=( [vm-k54]="5.4.0-216" [vm-k515]="5.15.0-203" [vm-k68]="6.8.0-147" )
ORDEM=(vm-k68 vm-k54 vm-k515)

log() { echo "$(date '+%F %T') $*"; }
parar() { [ -e "$AQUI/PARAR" ] && { log "PARAR encontrado; encerrando."; exit 1; }; }
agente() {  # espera o agente da VM responder
  local vm=$1
  for _ in $(seq 1 90); do lxc exec "$vm" -- true >/dev/null 2>&1 && return 0; sleep 5; done
  return 1
}

preparar() {
  local vm=$1 v=${ALVO[$1]}
  log "[$vm] preparando, kernel alvo $v-generic"
  agente "$vm" || { log "[$vm] ERRO: agente não respondeu"; return 1; }
  lxc exec "$vm" -- sh -c "cloud-init status --wait >/dev/null 2>&1; \
    echo 'linux-base linux-base/removing-running-kernel boolean false' | debconf-set-selections; \
    export DEBIAN_FRONTEND=noninteractive; $APT update && \
    $APT install linux-image-$v-generic linux-modules-$v-generic linux-modules-extra-$v-generic" \
    || { log "[$vm] ERRO na instalação do kernel"; return 1; }
  # remove todos os outros pacotes linux-image-* (inclui o sabor -kvm e os metapacotes)
  lxc exec "$vm" -- sh -c "export DEBIAN_FRONTEND=noninteractive; \
    outros=\$(dpkg-query -W -f='\${Package} \${Status}\n' 'linux-image-*' | awk '/ installed\$/{print \$1}' \
      | grep -v -x 'linux-image-$v-generic'); \
    [ -n \"\$outros\" ] && $APT purge \$outros; update-grub" || { log "[$vm] ERRO ao remover kernels"; return 1; }
  lxc restart "$vm" --timeout 120 || lxc restart "$vm" --force
  agente "$vm" || { log "[$vm] ERRO: agente não voltou após reinício"; return 1; }
  local u; u=$(lxc exec "$vm" -- uname -r)
  if [ "$u" != "$v-generic" ]; then log "[$vm] ERRO: uname -r = $u (esperado $v-generic)"; return 1; fi
  log "[$vm] kernel confirmado: $u"
  lxc exec "$vm" -- sh -c "for _ in \$(seq 1 30); do ip -4 route | grep -q default && break; sleep 2; done; \
    echo 'wireshark-common wireshark-common/install-setuid boolean false' | debconf-set-selections; \
    export DEBIAN_FRONTEND=noninteractive; $APT update && $APT install docker.io tshark python3" \
    || { log "[$vm] ERRO na instalação de docker/tshark"; return 1; }
  lxc file push "$AQUI/images.tar.gz" "$vm/root/images.tar.gz" || return 1
  lxc file push "$AQUI/../measure_acks.py" "$vm/root/measure_acks.py" || return 1
  lxc exec "$vm" -- sh -c "systemctl start docker; gunzip -c /root/images.tar.gz | docker load >/dev/null && \
    rm -f /root/images.tar.gz && docker image inspect -f '{{.RepoTags}} {{.Id}}' server-http-server:latest \
    attack-web-simple-scanner:latest nicolaka/netshoot:v0.13" > "$SAIDA/$vm.images.txt" \
    || { log "[$vm] ERRO ao carregar imagens"; return 1; }
  lxc exec "$vm" -- sh -c "uname -a; docker --version; sysctl net.ipv4 2>/dev/null | grep -E 'tcp_'" \
    > "$SAIDA/$vm.environment.txt"
  log "[$vm] pronta"
  touch "$SAIDA/$vm.PRONTA"
}

mkdir -p "$SAIDA"
log "início; pré-registro em ../PREREG_STEP1.md"
pids=()
for vm in "${ORDEM[@]}"; do
  [ -e "$SAIDA/$vm.PRONTA" ] && { log "[$vm] já preparada"; continue; }
  preparar "$vm" > "$SAIDA/$vm.preparo.log" 2>&1 &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
for vm in "${ORDEM[@]}"; do
  [ -e "$SAIDA/$vm.PRONTA" ] || { log "[$vm] não ficou pronta; ver $vm.preparo.log"; }
done
parar

# 2. espera a extração do item 3 terminar
if [ -f "$EXTRACAO_PID_FILE" ]; then
  ep=$(cat "$EXTRACAO_PID_FILE")
  while kill -0 "$ep" 2>/dev/null; do parar; sleep 30; done
fi
log "extração do item 3 encerrada (ou ausente); iniciando medições"

# 3–4. mede uma VM por vez
for vm in "${ORDEM[@]}"; do
  parar
  [ -e "$SAIDA/$vm.PRONTA" ] || continue
  [ -e "$SAIDA/$vm/step1/result.csv" ] && [ "$(wc -l < "$SAIDA/$vm/step1/result.csv")" -ge 10 ] && { log "[$vm] já medida"; continue; }
  log "[$vm] medindo"
  lxc exec "$vm" -- python3 /root/measure_acks.py --condicoes padrao,quickack,mtu1450 --reps 3 --saida /root/step1 \
    > "$SAIDA/$vm.medicao.log" 2>&1
  rm -rf "$SAIDA/$vm"; mkdir -p "$SAIDA/$vm"
  lxc file pull -r "$vm/root/step1" "$SAIDA/$vm/" && log "[$vm] resultados em $SAIDA/$vm/step1"
done
log "fim"
