#!/usr/bin/env bash
# F3: a7-go-go no node03 (mesmo nó), intercalando RTT emulado 0 e 30 ms (netem RTT/2 na saída de cada pod), 5 rodadas.
# Uso: setsid nohup ./rodar_f3_netem.sh > execucoes/f3_netem_detached.log 2>&1 < /dev/null &
set -u
cd "$(dirname "$0")"
LOG=execucoes/f3_netem.log
echo "=== rodar_f3_netem.sh $(date +%F' '%H:%M:%S) ===" >> "$LOG"
for r in 1 2 3 4 5; do
    for rtt in 0 30; do
        out="execucoes/braco_ufrgs_netem/a7-piloto-go-go/rtt$rtt/r$r"
        [ -f "$out/MENTORED_READY.txt" ] && continue
        [ -f PARAR_F3 ] && { echo "PARAR_F3 $(date +%H:%M:%S)" >> "$LOG"; exit 0; }
        echo "$(date +%H:%M:%S) r$r rtt$rtt" >> "$LOG"
        /usr/bin/python3 -I executar_ufrgs_netem.py ../a7_mentored/experimentos-piloto/a7-go-go.yaml --duracao 265 \
            --rtt-ms "$rtt" --saida "$out" >> "$LOG" 2>&1 || echo "FALHOU r$r rtt$rtt" >> "$LOG"
    done
done
echo "F3_COMPLETO $(date +%F' '%H:%M:%S)" >> "$LOG"
