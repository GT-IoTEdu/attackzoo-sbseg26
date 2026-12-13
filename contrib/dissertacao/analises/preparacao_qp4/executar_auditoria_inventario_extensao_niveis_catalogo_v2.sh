#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
PYTHON="$ROOT/../attackzoo-sbseg26/.venv/bin/python"
AUDITOR="$SCRIPT_DIR/auditar_inventario_extensao_niveis_catalogo_v2.py"
RUN_DIR="$SCRIPT_DIR/execucoes/auditoria_inventario_extensao_niveis_catalogo_v2"
SESSION="qp4-auditoria-inventario-niveis-v2"
LOG="$RUN_DIR/runner.log"
EXIT_FILE="$RUN_DIR/runner.exit"

action="${1:-status}"
if [[ "$action" == "worker" ]]; then
  mkdir -p "$RUN_DIR"; set +e
  "$PYTHON" -u -B "$AUDITOR" 2>&1 | tee -a "$LOG"
  rc="${PIPESTATUS[0]}"; printf '%s\n' "$rc" > "$EXIT_FILE"; exit "$rc"
fi

case "$action" in
  dry-run) exec "$PYTHON" -u -B "$AUDITOR" --dry-run ;;
  start|resume)
    mkdir -p "$RUN_DIR"
    if tmux has-session -t "$SESSION" 2>/dev/null; then echo "[audit] sessão já ativa: $SESSION"; exit 2; fi
    rm -f "$EXIT_FILE"
    tmux new-session -d -s "$SESSION" "$SCRIPT_DIR/executar_auditoria_inventario_extensao_niveis_catalogo_v2.sh worker"
    echo "[audit] iniciado em tmux: $SESSION"; echo "[audit] log: $LOG"
    ;;
  status)
    if tmux has-session -t "$SESSION" 2>/dev/null; then echo "[audit] state=running session=$SESSION"
    elif [[ -f "$EXIT_FILE" ]]; then echo "[audit] state=finished exit=$(tr -d '[:space:]' < "$EXIT_FILE")"
    else echo "[audit] state=not_started"; fi
    count=0; [[ ! -d "$RUN_DIR/hashes" ]] || count="$(find "$RUN_DIR/hashes" -type f -name '*.json' | wc -l)"
    echo "[audit] checkpoints=$count/666"
    ;;
  attach) exec tmux attach-session -t "$SESSION" ;;
  *) echo "uso: $0 {dry-run|start|resume|status|attach}" >&2; exit 2 ;;
esac
