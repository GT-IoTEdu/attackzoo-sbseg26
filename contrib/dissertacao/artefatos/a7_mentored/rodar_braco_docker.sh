#!/usr/bin/env bash
# Braço Docker do A2/A3 (A7): executa, de forma RETOMÁVEL, 5 repetições de cada YAML no simulador local
# (o mesmo ExperimentDefinition que roda no MENTORED) e, ao final, a análise incremental do estratificado.
#
# Independente da sessão do Claude Code: iniciar com setsid + nohup, opcionalmente passando PIDs a esperar
# (ex.: uma fila anterior ainda em curso). Repetições com execucoes/braco_docker/<nome>/rN/MENTORED_READY.txt
# já estão completas e são puladas; contêineres/redes órfãos do simulador (prefixo ms<pid>-) são removidos.
#
# Uso:  setsid nohup ./rodar_braco_docker.sh [PID ...] > execucoes/braco_docker_detached.log 2>&1 < /dev/null &
set -u
cd "$(dirname "$0")"
LOG=execucoes/braco_docker.log

for p in "$@"; do
    while kill -0 "$p" 2>/dev/null; do sleep 15; done
done
echo "=== rodar_braco_docker.sh $(date +%F' '%H:%M:%S) ===" >> "$LOG"

for t in $(docker ps -a --format '{{.Names}}' | grep -E '^ms[0-9]+-' | sed -E 's/^(ms[0-9]+)-.*/\1/' | sort -u); do
    docker ps -a --format '{{.Names}}' | grep "^$t-" | xargs -r docker rm -f > /dev/null
    docker network rm "$t-net" > /dev/null 2>&1
    echo "órfãos removidos: $t" >> "$LOG"
done

for r in 1 2 3 4 5; do
    for spec in "a7-estrat-a-go-go:experimentos-piloto/a7-estrat-a-go-go.yaml:190" \
                "a7-estrat-b-go-go:experimentos-piloto/a7-estrat-b-go-go.yaml:150" \
                "a7-piloto-go-go:experimentos-piloto/a7-go-go.yaml:265"; do
        nome=${spec%%:*}; resto=${spec#*:}; y=${resto%%:*}; d=${resto##*:}
        [ -f "execucoes/braco_docker/$nome/r$r/MENTORED_READY.txt" ] && continue
        echo "$(date +%H:%M:%S) r$r $nome" >> "$LOG"
        /usr/bin/python3 -I simular_mentored.py "$y" --duracao "$d" --saida "execucoes/braco_docker/$nome/r$r" >> "$LOG" 2>&1 \
            || echo "FALHOU r$r $nome" >> "$LOG"
    done
done
echo "BRACO_DOCKER_COMPLETO $(date +%F' '%H:%M:%S)" >> "$LOG"

/usr/bin/python3 -I a7_estrat_analise.py --incremental > execucoes/analise/a7_estrat_final.log 2>&1
echo "ANALISE_ESTRAT_RC=$? $(date +%F' '%H:%M:%S)" >> "$LOG"
rm -rf __pycache__ ../a6_sensibilidade/__pycache__
