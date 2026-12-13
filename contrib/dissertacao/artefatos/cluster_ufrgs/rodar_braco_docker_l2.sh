#!/usr/bin/env bash
# F2, braço Docker: os 8 YAMLs de camada 2 (um ataque por YAML) no simulador local, 5 rodadas, retomável.
# Uso: setsid nohup ./rodar_braco_docker_l2.sh > execucoes/braco_docker_l2_detached.log 2>&1 < /dev/null &
set -u
cd "$(dirname "$0")"
LOG=execucoes/braco_docker_l2.log
echo "=== rodar_braco_docker_l2.sh $(date +%F' '%H:%M:%S) ===" >> "$LOG"
for r in 1 2 3 4 5; do
    for y in experimentos/ufrgs-l2-go-go-*.yaml; do
        nome=$(basename "$y" .yaml); out="execucoes/braco_docker_l2/$nome/r$r"
        [ -f "$out/MENTORED_READY.txt" ] && continue
        echo "$(date +%H:%M:%S) r$r $nome" >> "$LOG"
        /usr/bin/python3 -I ../a7_mentored/simular_mentored.py "$y" --duracao 50 --saida "$out" >> "$LOG" 2>&1 \
            || echo "FALHOU r$r $nome" >> "$LOG"
    done
done
echo "BRACO_DOCKER_L2_COMPLETO $(date +%F' '%H:%M:%S)" >> "$LOG"
