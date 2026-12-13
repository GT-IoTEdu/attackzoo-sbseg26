#!/usr/bin/env bash
# F1 do ponto 2 (PROPOSTA_CLUSTER_UFRGS.md): 3 YAMLs do A7 × 2 posicionamentos × 5 rodadas intercaladas no cluster do cluster da UFRGS,
# de forma RETOMÁVEL (rodadas com MENTORED_READY.txt já estão completas e são puladas). Antes da F1, a fumaça da F0
# sem a NetworkPolicy (comparação com a fumaça com política).
#
# Uso:  setsid nohup ./rodar_braco_ufrgs.sh > execucoes/braco_ufrgs_detached.log 2>&1 < /dev/null &
set -u
cd "$(dirname "$0")"
LOG=execucoes/braco_ufrgs.log
PY="/usr/bin/python3 -I executar_ufrgs.py"
A7=../a7_mentored/experimentos-piloto
mkdir -p execucoes
echo "=== rodar_braco_ufrgs.sh $(date +%F' '%H:%M:%S) ===" >> "$LOG"

if [ ! -f execucoes/f0/fumaca-sem-politica/MENTORED_READY.txt ]; then
    echo "$(date +%H:%M:%S) f0 fumaca sem politica" >> "$LOG"
    $PY "$A7/a7-go-go.yaml" --duracao 265 --posicionamento nos-distintos --politica sem \
        --saida execucoes/f0/fumaca-sem-politica >> "$LOG" 2>&1 || echo "FALHOU f0 sem politica" >> "$LOG"
fi

for r in 1 2 3 4 5; do
    for pos in nos-distintos mesmo-no; do
        for spec in "a7-estrat-a-go-go:a7-estrat-a-go-go.yaml:190" \
                    "a7-estrat-b-go-go:a7-estrat-b-go-go.yaml:150" \
                    "a7-piloto-go-go:a7-go-go.yaml:265"; do
            nome=${spec%%:*}; resto=${spec#*:}; y=${resto%%:*}; d=${resto##*:}
            out="execucoes/braco_ufrgs/$nome/$pos/r$r"
            [ -f "$out/MENTORED_READY.txt" ] && continue
            [ -f PARAR ] && { echo "PARAR encontrado $(date +%H:%M:%S)" >> "$LOG"; exit 0; }
            echo "$(date +%H:%M:%S) r$r $pos $nome" >> "$LOG"
            $PY "$A7/$y" --duracao "$d" --posicionamento "$pos" --politica com --saida "$out" >> "$LOG" 2>&1 \
                || echo "FALHOU r$r $pos $nome" >> "$LOG"
        done
    done
done
echo "BRACO_CLUSTER_UFRGS_COMPLETO $(date +%F' '%H:%M:%S)" >> "$LOG"
