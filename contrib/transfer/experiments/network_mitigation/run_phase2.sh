#!/usr/bin/env bash
# Item 3, fase 2 (analysis/c2st/PREREG_C2ST_PHASE2.md): coleta da sessão 2 do braço Docker, recorte das janelas,
# extração de fluxos, TTL e C2ST. Desacoplado da sessão do Claude Code e retomável (cada etapa pula o que já fez):
#
#   setsid nohup ./run_phase2.sh > runs/fase2_detached.log 2>&1 < /dev/null &
#
# Braços (variável BRACOS): padrão com o braço opcional de endereçamento; sem ele:
#   BRACOS="docker-s2 docker-mtu1450" setsid nohup ./run_phase2.sh ...
# Interromper: kill -- -$(cat runs/fase2.pid)   (rodar de novo retoma; repetição incompleta é refeita)
set -uo pipefail
cd "$(dirname "$0")"
A7=/home/leonardo/claude-projects/dissertacao/artefatos/a7_mentored
C2ST=$(cd ../../analysis/c2st && pwd)
VENV=/home/leonardo/Dissertacao/attackzoo-sbseg26/.venv/bin/python
BRACOS=${BRACOS:-"docker-s2 docker-mtu1450 docker-mtu1450-end"}
mkdir -p runs
LOG=runs/fase2.log
echo $$ > runs/fase2.pid
log() { echo "$(date '+%F %T') $*" >> "$LOG"; }

log "=== início; braços: $BRACOS"
( cd "$C2ST" && sha256sum -c PREREG_C2ST_PHASE2.sha256 ) >> "$LOG" 2>&1 \
    || { log "ABORTA: pré-registro ausente ou alterado depois da aprovação"; exit 1; }

rede() { case $1 in
    docker-s2)          echo "--subnet 172.20.0.0/16" ;;                    # = sessão 1 (MTU padrão 1.500)
    docker-mtu1450)     echo "--mtu 1450 --subnet 172.20.0.0/16" ;;         # só o MTU muda
    docker-mtu1450-end) echo "--mtu 1450 --subnet 10.50.7.128/25" ;;        # MTU + IPs de 11 caracteres
esac; }
mtu_esperado() { [ "$1" = docker-s2 ] && echo 1500 || echo 1450; }
prefixo_esperado() { [ "$1" = docker-mtu1450-end ] && echo "10.50.7." || echo "172.20.0."; }
ordem() { case $1 in  # quadrado latino: cada braço em cada posição ao longo das rodadas
    1|4) echo "docker-s2 docker-mtu1450 docker-mtu1450-end" ;;
    2|5) echo "docker-mtu1450 docker-mtu1450-end docker-s2" ;;
    3)   echo "docker-mtu1450-end docker-s2 docker-mtu1450" ;;
esac; }
imagens() {
    for y in a7-estrat-a-go-go a7-estrat-b-go-go a7-go-go; do grep -h 'image:' "$A7/experimentos-piloto/$y.yaml"; done \
        | awk '{print $2}' | sort -u | while read -r i; do
            echo "$i $(docker image inspect -f '{{.Id}}' "$i" 2>/dev/null || echo AUSENTE)"; done
}

# 1. Preparação (idempotente)
livre=$(df --output=avail -BG / | tail -1 | tr -dc 0-9)
[ "$livre" -ge 50 ] || { log "ABORTA: menos de 50 GB livres ($livre GB)"; exit 1; }
if docker network inspect acks-net > /dev/null 2>&1; then
    docker network rm acks-net >> "$LOG" 2>&1 && log "rede acks-net (item 6) removida: libera 172.20.0.0/16"
fi
for t in $(docker ps -a --format '{{.Names}}' | grep -E '^ms[0-9]+-' | sed -E 's/^(ms[0-9]+)-.*/\1/' | sort -u); do
    docker ps -a --format '{{.Names}}' | grep "^$t-" | xargs -r docker rm -f > /dev/null
    docker network rm "$t-net" > /dev/null 2>&1
    log "órfãos do simulador removidos: $t"
done
[ -s runs/images_before.txt ] || imagens > runs/images_before.txt
grep -q AUSENTE runs/images_before.txt && { log "ABORTA: imagem local ausente (ver images_before.txt)"; exit 1; }

# 2. Coleta: 5 rodadas × braços × 3 YAMLs, mesmas durações da sessão 1 (rodar_braco_docker.sh)
for r in 1 2 3 4 5; do
    for b in $(ordem $r); do
        case " $BRACOS " in *" $b "*) ;; *) continue ;; esac
        for spec in "a7-estrat-a-go-go:a7-estrat-a-go-go.yaml:190" \
                    "a7-estrat-b-go-go:a7-estrat-b-go-go.yaml:150" \
                    "a7-piloto-go-go:a7-go-go.yaml:265"; do
            nome=${spec%%:*}; resto=${spec#*:}; y=${resto%%:*}; d=${resto##*:}
            out=runs/$b/$nome/r$r
            [ -f "$out/MENTORED_READY.txt" ] && continue
            rm -rf "$out"
            log "r$r $b $nome"
            # shellcheck disable=SC2046
            /usr/bin/python3 -I simulate_mentored_network.py "$A7/experimentos-piloto/$y" --duracao "$d" --saida "$out" \
                --sem-pull $(rede "$b") >> runs/simulador.log 2>&1 || log "simulador rc≠0: r$r $b $nome"
            /usr/bin/python3 -I - "$out" "$(mtu_esperado "$b")" "$(prefixo_esperado "$b")" >> "$LOG" 2>&1 <<'EOF' \
                || { log "ABORTA: repetição incompleta ou manipulação não conferiu em $out"; exit 1; }
import json, os, sys
out, mtu, pref = sys.argv[1:4]
r = json.load(open(os.path.join(out, "network.json")))
m, ips = set(r["mtu_eth0"].values()), sorted(r["ips"].values())
ok = os.path.exists(os.path.join(out, "MENTORED_READY.txt")) and m == {mtu} and all(i.startswith(pref) for i in ips)
print("  manipulação", "OK" if ok else "FALHA", out, "mtu", sorted(m), "ips", ips[0], "…", ips[-1])
sys.exit(0 if ok else 1)
EOF
        done
    done
done
imagens > runs/images_after.txt
cmp -s runs/images_before.txt runs/images_after.txt || log "DESVIO: imagens mudaram durante a coleta"
log "COLETA_COMPLETA"

# 3. Recorte das janelas (mesma regra da sessão 1)
fontes=(); for b in $BRACOS; do fontes+=(--fonte "$b=runs/$b"); done
/usr/bin/python3 -I cut_windows.py "${fontes[@]}" --saida windows >> runs/corte.log 2>&1 \
    || { log "ABORTA: recorte"; exit 1; }
log "RECORTE ok: $(($(wc -l < windows/window_status.csv) - 1)) janelas; erros: $(awk -F, 'NR>1 && $NF!=""' windows/window_status.csv | wc -l)"

# 4. Extração de fluxos (mesmo NTLFlowLyzer e configuração; só as janelas novas estão pendentes)
( cd "$C2ST" && /usr/bin/python3 -I extract_flows.py --workers 8 >> extracao_fase2.log 2>&1 ) \
    || { log "ABORTA: extração"; exit 1; }
log "EXTRACAO ok: falhas na fonte D: $(awk -F, 'NR>1 && $1 ~ /^docker-(s2|mtu1450)/ && $5!="0"' "$C2ST/extraction_status.csv" | wc -l)"

# 5. TTL (fora do classificador)
if [ ! -s "$C2ST/ttl_phase2.csv" ]; then
    ( cd "$C2ST" && /usr/bin/python3 -I ttl_per_arm.py --bracos "$(echo "$BRACOS" | tr ' ' ,)" \
        --saida ttl_phase2.csv > ttl_phase2.log 2>&1 ) && log "TTL ok"
fi

# 6. Classificador: pares novos na ordem do pré-registro, depois a reanálise da fase 1
( cd "$C2ST" && OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
    "$VENV" -I c2st_phase2.py --jobs 32 >> c2st_phase2.log 2>&1 )
log "C2ST fim (rc=$?)"
log "=== FIM"
