#!/usr/bin/env bash
# TF-A2b, braço local: a7l2-go-go no simulador com enlaces que imitam o MENTORED (--vxlan-mentored; mesmo teto de
# 10 Mbit/s), 5 repetições, retomável. Saída em execucoes/simulacao_l2/rN (lida por a7l2_analise.py como docker-sim).
# Disparar desacoplado:  setsid nohup bash rodar_braco_docker_a7l2.sh >/dev/null 2>&1 < /dev/null &
set -u
cd "$(dirname "$0")"
LOG=execucoes/simulacao_l2.log; mkdir -p execucoes/simulacao_l2
echo "=== $(date -Is) inicio ===" >> "$LOG"
for r in 1 2 3 4 5; do
  out="execucoes/simulacao_l2/r$r"
  [ -f "$out/MENTORED_READY.txt" ] && continue
  echo "$(date -Is) r$r" >> "$LOG"
  /usr/bin/python3 -I simular_mentored.py experimentos-l2/a7l2-go-go.yaml --duracao 240 --vxlan-mentored \
    --saida "$out" >> "$LOG" 2>&1 || echo "FALHOU r$r" >> "$LOG"
done
echo "BRACO_LOCAL_A7L2_COMPLETO $(date -Is)" >> "$LOG"
