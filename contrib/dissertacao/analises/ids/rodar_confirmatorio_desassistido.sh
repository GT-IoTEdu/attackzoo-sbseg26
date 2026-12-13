#!/usr/bin/env bash
# Parse semantico CONFIRMATORIO de B2 (clean) e B5 (iotedu) + comparacao.
# Leve no servidor: 1 processo python (nao sobe containers; nao precisa de guardrail
# de load). Le apenas alert_fast.txt/fast.log/notice.log + report/meta/latest.json.
# Uso desassistido:
#   cd dissertacao/analises/ids
#   nohup ./rodar_confirmatorio_desassistido.sh > execucoes/confirmatorio.log 2>&1 &
#   echo $! > execucoes/confirmatorio.pid
# Acompanhar:  tail -f execucoes/confirmatorio.log
set -euo pipefail
cd "$(dirname "$0")"
MAP=mapeamento_confirmatorio_v1.json
ts(){ date '+%Y-%m-%d %H:%M:%S'; }

echo "[$(ts)] INICIO confirmatorio (mapping=$MAP)"

echo "[$(ts)] >>> B2 clean_upstream_v1"
python3 parsear_matriz_semantica.py \
  --run-dir execucoes/b2_clean_matriz \
  --environment-file containers_limpos/ambiente_ids_limpos_v1.json \
  --mapping-file "$MAP" \
  --output-dir resultados_semanticos/b2_clean_confirmatorio \
  --condition clean_upstream_v1
echo "[$(ts)] <<< B2 concluido"

echo "[$(ts)] >>> B5 iotedu_on_clean_v1"
python3 parsear_matriz_semantica.py \
  --run-dir execucoes/b5_iotedu_matriz \
  --environment-file ambiente_ids_institucional_clean_v1.json \
  --mapping-file "$MAP" \
  --output-dir resultados_semanticos/b5_iotedu_confirmatorio \
  --condition iotedu_on_clean_v1
echo "[$(ts)] <<< B5 concluido"

echo "[$(ts)] >>> comparacao B2 x B5"
python3 comparar_confirmatorio.py
echo "[$(ts)] FIM confirmatorio"
