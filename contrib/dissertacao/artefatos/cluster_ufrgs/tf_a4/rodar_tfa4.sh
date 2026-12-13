#!/usr/bin/env bash
# TF-A4 — fila do fim de semana (cluster da UFRGS). Disparar desacoplado:
#   setsid nohup bash rodar_tfa4.sh >/dev/null 2>&1 < /dev/null &
# 3 repetições × {padrao, quickack}, nós distintos (como na F1), intercaladas. Retomável: pula execuções já completas.
# Parar: criar ../execucoes/tfa4/PARAR.
set -u
cd "$(dirname "$0")"
OUT=../execucoes/tfa4; LOG=$OUT/rodar_tfa4.log; mkdir -p "$OUT"
echo "[$(date -Is)] inicio" >> "$LOG"
kubectl --kubeconfig ../../../kubeconfig-cluster-ufrgs.yaml -n leonardobitzki get pods >> "$LOG" 2>&1 || { echo "[$(date -Is)] SEM ACESSO" >> "$LOG"; exit 1; }
for rep in 1 2 3; do
  for modo in padrao quickack; do
    [ -e "$OUT/PARAR" ] && { echo "[$(date -Is)] PARAR" >> "$LOG"; exit 0; }
    d="$OUT/$modo/r$rep"
    [ -e "$d/MENTORED_READY.txt" ] && continue
    echo "[$(date -Is)] $modo r$rep" >> "$LOG"
    /usr/bin/python3 ../executar_ufrgs.py "experimentos/tfa4-web-$modo.yaml" --duracao 75 \
      --posicionamento nos-distintos --saida "$d" >> "$LOG" 2>&1
  done
done
echo "[$(date -Is)] TFA4_COLETA_OK" >> "$LOG"
/usr/bin/python3 tfa4_analise.py >> "$LOG" 2>&1
echo "[$(date -Is)] TFA4_FIM" >> "$LOG"
