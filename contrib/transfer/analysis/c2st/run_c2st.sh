#!/usr/bin/env bash
# Item 3 — execução desacoplada da análise aprovada (PREREG_C2ST.md, SHA-256 em PREREG_C2ST.sha256).
# Ordem: verificação do TTL; depois o classificador, com os controles negativos primeiro.
# Retomável: c2st_analysis.py pula combinações já presentes em results_c2st.csv.
# Interromper: kill -- -$(cat run_c2st.pid)
set -uo pipefail
cd "$(dirname "$0")"
PY=/home/leonardo/Dissertacao/attackzoo-sbseg26/.venv/bin/python
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
echo "$(date '+%F %T') início; pré-registro $(cut -c1-16 PREREG_C2ST.sha256)…"
sha256sum -c PREREG_C2ST.sha256 || { echo "pré-registro alterado depois da aprovação; abortando"; exit 1; }
echo "$(date '+%F %T') TTL"
if [ -s ttl_per_arm.csv ]; then echo "TTL já feito"; else
  python3 -I ttl_per_arm.py > ttl.log 2>&1 && echo "$(date '+%F %T') TTL ok ($(($(wc -l < ttl_per_arm.csv)-1)) janelas)"; fi
echo "$(date '+%F %T') classificador"
"$PY" -I c2st_analysis.py --pares C1,C2,P1,P2a,P2b,P3a,P3b,P4a,P4b,P4c --jobs 32
echo "$(date '+%F %T') fim (rc=$?)"
