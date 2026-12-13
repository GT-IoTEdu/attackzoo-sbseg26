#!/usr/bin/env bash
# F2, braço UFRGS: os 8 YAMLs de camada 2 com enlace VXLAN por par, alvo e atacante no MESMO nó (node01: as inundações
# L2 chegam a ~80 mil quadros/s e não devem atravessar a rede física compartilhada), 5 rodadas, retomável.
# Uso: setsid nohup ./rodar_braco_ufrgs_l2.sh > execucoes/braco_ufrgs_l2_detached.log 2>&1 < /dev/null &
set -u
cd "$(dirname "$0")"
LOG=execucoes/braco_ufrgs_l2.log
echo "=== rodar_braco_ufrgs_l2.sh $(date +%F' '%H:%M:%S) ===" >> "$LOG"
for r in 1 2 3 4 5; do
    for y in experimentos/ufrgs-l2-go-go-*.yaml; do
        nome=$(basename "$y" .yaml); out="execucoes/braco_ufrgs_l2/$nome/mesmo-no/r$r"
        [ -f "$out/MENTORED_READY.txt" ] && continue
        [ -f PARAR_L2 ] && { echo "PARAR_L2 $(date +%H:%M:%S)" >> "$LOG"; exit 0; }
        echo "$(date +%H:%M:%S) r$r $nome" >> "$LOG"
        /usr/bin/python3 -I executar_ufrgs_l2.py "$y" --duracao 50 --posicionamento mesmo-no --saida "$out" >> "$LOG" 2>&1 \
            || echo "FALHOU r$r $nome" >> "$LOG"
    done
done
echo "BRACO_CLUSTER_UFRGS_L2_COMPLETO $(date +%F' '%H:%M:%S)" >> "$LOG"
