#!/usr/bin/env bash
# Teste causal da resolução de nomes (analysis/c2st/PREREG_C2ST_NAMES.md): coleta da sessão 3 do braço Docker
# (só o YAML a7-go-go), recorte, verificação do Host, extração e C2ST. Desacoplado e retomável:
#
#   setsid nohup ./run_names.sh > runs/nomes_detached.log 2>&1 < /dev/null &
#
# Interromper: kill -- -$(cat runs/nomes.pid)   (rodar de novo retoma; repetição incompleta é refeita)
set -uo pipefail
cd "$(dirname "$0")"
A7=/home/leonardo/claude-projects/dissertacao/artefatos/a7_mentored
MIT=$(cd ../network_mitigation && pwd)
C2ST=$(cd ../../analysis/c2st && pwd)
VENV=/home/leonardo/Dissertacao/attackzoo-sbseg26/.venv/bin/python
BRACOS="docker-end-s3 docker-end-nolookup"
mkdir -p runs
LOG=runs/nomes.log
echo $$ > runs/nomes.pid
log() { echo "$(date '+%F %T') $*" >> "$LOG"; }

log "=== início"
( cd "$C2ST" && sha256sum -c PREREG_C2ST_NAMES.sha256 ) >> "$LOG" 2>&1 \
    || { log "ABORTA: pré-registro ausente ou alterado depois da aprovação"; exit 1; }
[ "$(uname -r)" = 6.8.0-147-generic ] || { log "ABORTA: kernel $(uname -r), esperado 6.8.0-147-generic"; exit 1; }

yaml_de() { case $1 in
    docker-end-s3)       echo "$A7/experimentos-piloto/a7-go-go.yaml" ;;   # = docker-mtu1450-end da fase 2
    docker-end-nolookup) echo "$PWD/a7-go-go-nolookup.yaml" ;;             # só o nikto muda (-nolookup)
esac; }
ordem() { case $1 in  # contrabalançada: cada braço abre a rodada 2 ou 3 vezes
    1|3|5) echo "docker-end-s3 docker-end-nolookup" ;;
    2|4)   echo "docker-end-nolookup docker-end-s3" ;;
esac; }
imagens() {
    grep -h 'image:' "$A7/experimentos-piloto/a7-go-go.yaml" | awk '{print $2}' | sort -u | while read -r i; do
        echo "$i $(docker image inspect -f '{{.Id}}' "$i" 2>/dev/null || echo AUSENTE)"; done
}

# 1. Preparação (idempotente)
livre=$(df --output=avail -BG / | tail -1 | tr -dc 0-9)
[ "$livre" -ge 50 ] || { log "ABORTA: menos de 50 GB livres ($livre GB)"; exit 1; }
for t in $(docker ps -a --format '{{.Names}}' | grep -E '^ms[0-9]+-' | sed -E 's/^(ms[0-9]+)-.*/\1/' | sort -u); do
    docker ps -a --format '{{.Names}}' | grep "^$t-" | xargs -r docker rm -f > /dev/null
    docker network rm "$t-net" > /dev/null 2>&1
    log "órfãos do simulador removidos: $t"
done
[ -s runs/images_before.txt ] || imagens > runs/images_before.txt
grep -q AUSENTE runs/images_before.txt && { log "ABORTA: imagem local ausente (ver images_before.txt)"; exit 1; }
# as imagens têm de ser as mesmas da fase 2
while read -r i id; do
    grep -qx "$i $id" "$MIT/runs/images_before.txt" || { log "ABORTA: imagem $i difere da fase 2"; exit 1; }
done < runs/images_before.txt

# 2. Coleta: 5 rodadas × 2 braços, só o YAML a7-go-go (265 s, como nas sessões 1 e 2)
for r in 1 2 3 4 5; do
    for b in $(ordem $r); do
        out=runs/$b/a7-piloto-go-go/r$r
        [ -f "$out/MENTORED_READY.txt" ] && continue
        rm -rf "$out"
        # o simulador usa ms<PID> no nome dos contêineres, que o nikto envia no Host (ms<pid>-alvo-web-0-server.
        # ms<pid>-net): PID de 6 dígitos dá 39 caracteres, como na fase 2 (contador avançado em 23/12, ver
        # ALTERACOES_NO_SERVIDOR.md)
        u=$(cat /proc/sys/kernel/ns_last_pid)
        [ "$u" -ge 100000 ] && [ "$u" -le 990000 ] || { log "ABORTA: contador de PIDs em $u, fora da faixa de 6 dígitos"; exit 1; }
        log "r$r $b"
        /usr/bin/python3 -I "$MIT/simulate_mentored_network.py" "$(yaml_de "$b")" --duracao 265 --saida "$out" \
            --sem-pull --mtu 1450 --subnet 10.50.7.128/25 >> runs/simulador.log 2>&1 \
            || log "simulador rc≠0: r$r $b"
        /usr/bin/python3 -I - "$out" >> "$LOG" 2>&1 <<'EOF' \
            || { log "ABORTA: repetição incompleta ou manipulação de rede não conferiu em $out"; exit 1; }
import json, os, sys
out = sys.argv[1]
r = json.load(open(os.path.join(out, "network.json")))
m, ips = set(r["mtu_eth0"].values()), sorted(r["ips"].values())
ok = os.path.exists(os.path.join(out, "MENTORED_READY.txt")) and m == {"1450"} and all(i.startswith("10.50.7.") for i in ips)
print("  rede", "OK" if ok else "FALHA", out, "mtu", sorted(m), "ips", ips[0], "…", ips[-1])
sys.exit(0 if ok else 1)
EOF
    done
done
imagens > runs/images_after.txt
cmp -s runs/images_before.txt runs/images_after.txt || log "DESVIO: imagens mudaram durante a coleta"
log "COLETA_COMPLETA"

# 3. Recorte das janelas (mesma regra das sessões 1 e 2)
fontes=(); for b in $BRACOS; do fontes+=(--fonte "$b=runs/$b"); done
/usr/bin/python3 -I "$MIT/cut_windows.py" "${fontes[@]}" --saida windows >> runs/corte.log 2>&1 \
    || { log "ABORTA: recorte"; exit 1; }
log "RECORTE ok: $(($(wc -l < windows/window_status.csv) - 1)) janelas; erros: $(awk -F, 'NR>1 && $NF!=""' windows/window_status.csv | wc -l)"

# 4. Verificação da manipulação: cabeçalho Host da varredura web (antes de qualquer classificador)
/usr/bin/python3 -I check_host.py windows >> "$LOG" 2>&1 \
    || { log "ABORTA: a manipulação do Host não conferiu (ver windows/host_check.csv)"; exit 1; }
log "HOST ok"

# 5. Extração de fluxos (mesmo NTLFlowLyzer e configuração; só as janelas novas estão pendentes)
( cd "$C2ST" && /usr/bin/python3 -I extract_flows.py --workers 8 >> extracao_nomes.log 2>&1 ) \
    || { log "ABORTA: extração"; exit 1; }
log "EXTRACAO ok: falhas na fonte E: $(awk -F, 'NR>1 && $1 ~ /^docker-end-(s3|nolookup)$/ && $5!="0"' "$C2ST/extraction_status.csv" | wc -l)"

# 6. Classificador: pares do pré-registro, na ordem C3, N1, E2r, N2
( cd "$C2ST" && OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
    "$VENV" -I c2st_phase2.py --estudo nomes --jobs 32 >> c2st_nomes.log 2>&1 )
log "C2ST fim (rc=$?)"
log "=== FIM"
