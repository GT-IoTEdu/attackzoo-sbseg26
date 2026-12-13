#!/usr/bin/env bash
# estado_b2.sh - observa (e explica como controlar) a execução do B2/B5.
# Uso:  ./estado_b2.sh [LOG] [PIDFILE]
#   defaults: execucoes/b2_clean_full.log  execucoes/b2_clean_full.pid
# Funciona de qualquer terminal (não depende da sessão do Claude).
set -u
cd "$(dirname "$0")"

LOG="${1:-execucoes/b2_clean_full.log}"
PIDFILE="${2:-execucoes/b2_clean_full.pid}"
OUTDIR="execucoes/b2_clean_matriz"
TOTAL=3600

PID=$(cat "$PIDFILE" 2>/dev/null || echo "")
echo "=============== ESTADO B2 ==============="
if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    echo "Status  : RODANDO (PID $PID, $(ps -o etime= -p "$PID" | tr -d ' ') decorrido)"
else
    echo "Status  : NÃO está rodando (concluído, parado ou ainda não iniciado)"
fi

DONE=$(grep -c 'DONE ' "$LOG" 2>/dev/null); DONE=${DONE:-0}
ERR=$(grep -c 'ERROR ' "$LOG" 2>/dev/null); ERR=${ERR:-0}
echo "Progresso: ${DONE}/${TOTAL} tarefas DONE   |   falhas (ERROR): ${ERR}"
for e in snort suricata zeek; do
    printf '  %-9s %s\n' "$e" "$(grep -c "DONE .*/$e:" "$LOG" 2>/dev/null || echo 0)"
done

if grep -q 'Resumo:' "$LOG" 2>/dev/null; then
    echo "Encerramento: $(grep 'Resumo:' "$LOG" | tail -1)"
fi

echo "Carga   : $(cut -d' ' -f1-3 /proc/loadavg)  (guardrail: só inicia nova tarefa com load1<=16)"
CUR=$(docker ps --filter 'name=ids-pilot' --format '{{.Names}} ({{.Status}})' 2>/dev/null | head -1)
echo "Tarefa atual (container): ${CUR:-nenhum no momento}"
echo "Últimas linhas do log:"; tail -3 "$LOG" 2>/dev/null | sed 's/^/  /'

cat <<EOF

--------- COMO CONTROLAR ---------
Acompanhar ao vivo:     tail -f $(dirname "$0")/$LOG
Parar (seguro):         kill $PID        # retomável; nada do que já ficou 'completed' se perde
Retomar / continuar:    nohup python3 -u -B $(dirname "$0")/executar_matriz_ids_b2.py \\
                          --environment-file $(dirname "$0")/containers_limpos/ambiente_ids_limpos_v1.json \\
                          --output-dir $(dirname "$0")/$OUTDIR --max-load 16 \\
                          >> $(dirname "$0")/$LOG 2>&1 &
Ver este estado:        $(dirname "$0")/estado_b2.sh
Resultado por tarefa:   $OUTDIR/tasks/<ataque>__<nivel>__<run>/<motor>/latest.json
EOF
