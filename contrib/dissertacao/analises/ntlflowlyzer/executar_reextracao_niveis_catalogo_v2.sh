#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
PYTHON="$ROOT/../attackzoo-sbseg26/.venv/bin/python"
CONTROLLER="$SCRIPT_DIR/executar_reextracao_niveis_catalogo_v2.py"
RUN_DIR="$SCRIPT_DIR/execucoes/ntlflowlyzer_l2_l3_catalog_v2_development"
SESSION="qp4-ntl-l2-l3-catalog-v2"
LOG="$RUN_DIR/runner.log"
EXIT_FILE="$RUN_DIR/runner.exit"

action="${1:-status}"
if [[ "$action" == "worker" ]]; then
  mkdir -p "$RUN_DIR"
  set +e
  "$PYTHON" -u -B "$CONTROLLER" 2>&1 | tee -a "$LOG"
  rc="${PIPESTATUS[0]}"
  exit_tmp="$EXIT_FILE.tmp.$$"
  printf '%s\n' "$rc" > "$exit_tmp"
  mv -f -- "$exit_tmp" "$EXIT_FILE"
  exit "$rc"
fi

case "$action" in
  dry-run)
    exec "$PYTHON" -u -B "$CONTROLLER" --dry-run
    ;;
  start|resume)
    mkdir -p "$RUN_DIR"
    if tmux has-session -t "$SESSION" 2>/dev/null; then
      echo "[runner] sessão já ativa: $SESSION"
      exit 2
    fi
    rm -f -- "$EXIT_FILE"
    tmux new-session -d -s "$SESSION" "$SCRIPT_DIR/executar_reextracao_niveis_catalogo_v2.sh worker"
    echo "[runner] iniciado em tmux: $SESSION"
    echo "[runner] log: $LOG"
    ;;
  status)
    if tmux has-session -t "$SESSION" 2>/dev/null; then
      echo "[runner] state=running session=$SESSION"
    elif [[ -f "$EXIT_FILE" ]]; then
      echo "[runner] state=finished exit=$(tr -d '[:space:]' < "$EXIT_FILE")"
    else
      echo "[runner] state=not_started"
    fi
    if [[ -f "$RUN_DIR/summary.json" ]]; then
      jq -r '"[runner] controller_state=\(.state) completed=\(.counts.completed)/\(.counts.planned) pending=\(.counts.pending) failed_attempts=\(.counts.failed_attempts) guardrail_pauses=\(.counts.guardrail_pauses)"' "$RUN_DIR/summary.json"
    else
      echo "[runner] checkpoints=0/90"
    fi
    ;;
  attach)
    exec tmux attach-session -t "$SESSION"
    ;;
  log)
    exec tail -n 80 -f "$LOG"
    ;;
  *)
    echo "uso: $0 {dry-run|start|resume|status|attach|log}" >&2
    exit 2
    ;;
esac
