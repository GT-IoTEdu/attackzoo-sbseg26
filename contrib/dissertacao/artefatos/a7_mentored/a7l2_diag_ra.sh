#!/usr/bin/env bash
# TF-A2b — diagnóstico pós-hoc (NÃO pré-registrado) do volume do RA flood (P3 refutada para o RA).
#
# Pergunta: o volume de RA que chega à captura do alvo é limitado pelo processamento dos RAs no próprio alvo?
# Mesmo par do TF-A2b, no mesmo host (como o simulador local e, no MENTORED, o go-go no mesmo nó):
# VXLAN ponto a ponto (id 99, porta 9999, MTU 1400) sobre uma rede Docker interna, teto tbf de 10 Mbit/s na eth0
# do atacante, mesma imagem e parâmetros (leftredshift/attack-ipv6-ra-flood:v0.1, ACTIVE_S=5, NICE_LEVEL=10,
# limite de 1 CPU). Duas condições, intercaladas:
#   padrao    : alvo com accept_ra herdado (1), como no TF-A2b (a eth0 VXLAN nova tem IPv6 ativo);
#   sem_ra    : alvo com net.ipv6.conf.default.accept_ra=0 (o kernel descarta o RA sem processar SLAAC/rotas).
# Medidas: RAs enviados (o flood_router6 imprime um ponto a cada 1.000), RAs na captura do alvo, quadros por segundo,
# e endereços/rotas IPv6 do alvo ao final.
#
# Uso: bash a7l2_diag_ra.sh [repetições=3]   (saída em execucoes/diag_ra/, fora do git)
set -u
REPS="${1:-3}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/execucoes/diag_ra"
NET=diag-ra-net
ALVO=diag-ra-alvo
ATK=diag-ra-atk
IMG_ATK=leftredshift/attack-ipv6-ra-flood:v0.1
IMG_NS=nicolaka/netshoot:v0.13
mkdir -p "$OUT"
RES="$OUT/resultado.tsv"
[ -s "$RES" ] || printf "cond\trep\tenviados_pontos\tra_capturados\tpor_s\tend_ipv6_alvo\trotas_ipv6_alvo\n" > "$RES"

limpar() {
  docker rm -f "$ALVO" "$ATK" >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
}

enlace() {  # $1 contêiner, $2 IP do par na rede Docker, $3 endereço /30
  docker exec "$1" sh -c "ip link set eth0 down; ip link set eth0 name cal0; ip link set cal0 up;
    ip link add eth0 type vxlan id 99 remote $2 dstport 9999 dev cal0; ip link set eth0 mtu 1400;
    ip addr add $3 dev eth0; ip link set eth0 up"
}

rodar() {  # $1 condição, $2 repetição
  local cond=$1 rep=$2 d="$OUT/$1_r$2" sc=()
  mkdir -p "$d"
  [ "$cond" = sem_ra ] && sc=(--sysctl net.ipv6.conf.default.accept_ra=0)
  limpar
  docker network create --internal "$NET" >/dev/null
  docker run -d --name "$ALVO" --network "$NET" --cap-add NET_ADMIN --cap-add NET_RAW "${sc[@]}" "$IMG_NS" sleep 900 >/dev/null
  docker run -d --name "$ATK" --network "$NET" --cap-add NET_ADMIN --cap-add NET_RAW "$IMG_NS" sleep 900 >/dev/null
  local ia ik
  ia=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$ALVO")
  ik=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$ATK")
  enlace "$ALVO" "$ik" 10.0.0.2/30
  enlace "$ATK" "$ia" 10.0.0.1/30
  docker exec "$ATK" tc qdisc add dev eth0 root tbf rate 10mbit burst 4kb latency 400ms
  sleep 3
  docker exec "$ATK" ping -c 3 -W 1 10.0.0.2 > "$d/ping.txt" 2>&1
  docker exec "$ALVO" sh -c "sysctl net.ipv6.conf.eth0.accept_ra; ip -6 addr show dev eth0" > "$d/alvo_antes.txt" 2>&1
  docker exec -d "$ALVO" tcpdump -i eth0 -w /tmp/c.pcap -U icmp6
  sleep 2
  timeout 30 docker run --rm --network "container:$ATK" --cap-add NET_ADMIN --cap-add NET_RAW --cpus 1 \
    -e DURATION_S=10 -e ACTIVE_S=5 -e NICE_LEVEL=10 -e HOLD_GRACE_S=0 "$IMG_ATK" > "$d/atacante.log" 2>&1
  sleep 3
  docker exec "$ALVO" pkill tcpdump; sleep 1
  docker cp "$ALVO:/tmp/c.pcap" "$d/alvo.pcap" >/dev/null
  docker exec "$ALVO" sh -c "ip -6 addr show dev eth0 | grep -c inet6; ip -6 route show dev eth0 | wc -l" > "$d/alvo_depois.txt" 2>&1
  docker exec "$ATK" tc -s qdisc show dev eth0 > "$d/tbf.txt" 2>&1
  limpar
  local pts ra ps ea ra6
  pts=$(grep -o '\.\.*' "$d/atacante.log" | tr -cd . | wc -c)
  ra=$(tshark -r "$d/alvo.pcap" -Y 'icmpv6.type==134' -T fields -e frame.number 2>/dev/null | wc -l)
  ps=$(tshark -r "$d/alvo.pcap" -Y 'icmpv6.type==134' -T fields -e frame.time_relative 2>/dev/null |
       awk 'NR==1{t0=$1} {c[int($1-t0)]++} END{for(i=0;i<6;i++) printf "%s%d", (i?" ":""), c[i]}')
  ea=$(sed -n 1p "$d/alvo_depois.txt"); ra6=$(sed -n 2p "$d/alvo_depois.txt")
  printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$cond" "$rep" "$pts" "$ra" "$ps" "$ea" "$ra6" | tee -a "$RES"
}

trap limpar EXIT
for r in $(seq 1 "$REPS"); do
  rodar padrao "$r"
  rodar sem_ra "$r"
done
echo "DIAG_RA_COMPLETO $(date -Iseconds)" | tee -a "$OUT/diag.log"
