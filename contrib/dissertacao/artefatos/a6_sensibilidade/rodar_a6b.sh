#!/usr/bin/env bash
# A6b — coleta + análise desacopladas da sessão. Disparar com:
#   setsid nohup bash rodar_a6b.sh >/dev/null 2>&1 < /dev/null &
# Espera o diagnóstico TF-C1 (diagnostico_sondas_c1.py) terminar, para não disputar CPU com a coleta.
# Retomável: rodar de novo pula as células já gravadas sem erro em a6b_coleta.csv.
# Parar: criar o arquivo execucoes/a6b_perturbacoes/PARAR (checado entre as fases) ou matar o PID gravado.
set -u
cd "$(dirname "$0")"
OUT=execucoes/a6b_perturbacoes
LOG=$OUT/rodar_a6b.log
mkdir -p "$OUT"
echo $$ > "$OUT/rodar_a6b.pid"
echo "[$(date -Is)] inicio (pid $$)" >> "$LOG"
while pgrep -f "diagnostico_sondas_c1.py" >/dev/null; do sleep 30; done
echo "[$(date -Is)] diagnostico TF-C1 encerrado; coleta comeca" >> "$LOG"
[ -e "$OUT/PARAR" ] && { echo "[$(date -Is)] PARAR encontrado" >> "$LOG"; exit 0; }
python3 -u -B a6b_driver.py >> "$LOG" 2>&1
rc=$?
echo "[$(date -Is)] coleta rc=$rc" >> "$LOG"
[ -e "$OUT/PARAR" ] && { echo "[$(date -Is)] PARAR encontrado" >> "$LOG"; exit 0; }
python3 -B a6b_driver.py --analisar >> "$LOG" 2>&1
echo "[$(date -Is)] A6B_FIM coleta_rc=$rc analise_rc=$?" >> "$LOG"
