#!/usr/bin/env bash
# Correção de 22/12/2026: recalcula só as linhas AGREGADO das fases 1 e 2 com a ordem de treino corrigida
# (c2st_analysis.cv). As demais linhas já estão nos CSVs e são puladas pelos próprios scripts (retomáveis).
# Desacoplado:  setsid nohup ./recompute_aggregates.sh > recalculo_agregados_detached.log 2>&1 < /dev/null &
# Interromper:  kill -- -$(cat recalculo_agregados.pid)   (rodar de novo retoma)
set -uo pipefail
cd "$(dirname "$0")"
PY=/home/leonardo/Dissertacao/attackzoo-sbseg26/.venv/bin/python
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
LOG=recalculo_agregados.log
echo $$ > recalculo_agregados.pid
log() { echo "$(date '+%F %T') $*" >> "$LOG"; }
log "=== início"
sha256sum -c PREREG_C2ST.sha256 PREREG_C2ST_PHASE2.sha256 >> "$LOG" 2>&1 || { log "ABORTA: pré-registro alterado"; exit 1; }
grep -q 'for atk in sorted({a for _, a, _, _ in tr}):' c2st_analysis.py || { log "ABORTA: correção ausente"; exit 1; }
"$PY" -I c2st_analysis.py --pares C1,C2,P1,P2a,P2b,P3a,P3b,P4a,P4b,P4c --jobs 32 >> recalculo_fase1.log 2>&1
log "fase 1: rc=$? ($(grep -c ',AGREGADO,' results_c2st.csv) linhas agregadas)"
"$PY" -I c2st_phase2.py --jobs 32 >> recalculo_fase2.log 2>&1
log "fase 2: rc=$? ($(grep -c ',AGREGADO,' results_c2st_phase2.csv) linhas agregadas)"
python3 -I summarize_c2st.py >> "$LOG" 2>&1
"$PY" -I summarize_c2st_phase2.py >> "$LOG" 2>&1
"$PY" -I compare_aggregates.py >> "$LOG" 2>&1
log "=== FIM"
