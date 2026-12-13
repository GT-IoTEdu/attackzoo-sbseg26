#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
PYTHON="$ROOT/../attackzoo-sbseg26/.venv/bin/python"
PREPROCESSOR="$SCRIPT_DIR/preprocessar_desenvolvimento_analitico_restritivo_catalogo_v2.py"
AUDITOR="$SCRIPT_DIR/auditar_preprocessamento_analitico_restritivo_catalogo_v2.py"
RUN_DIR="$SCRIPT_DIR/execucoes/preprocessamento_analitico_restritivo_catalogo_v2"
AUDIT_DIR="$SCRIPT_DIR/execucoes/auditoria_preprocessamento_analitico_restritivo_catalogo_v2"
SESSION="qp4-preprocessamento-analitico-restritivo-v2"
AUDIT_SESSION="qp4-auditoria-preprocessamento-analitico-restritivo-v2"
LOG="$RUN_DIR/runner.log"
EXIT_FILE="$RUN_DIR/runner.exit"
AUDIT_LOG="$AUDIT_DIR/runner.log"
AUDIT_EXIT_FILE="$AUDIT_DIR/runner.exit"

action="${1:-status}"

if [[ "$action" == "worker" ]]; then
  mkdir -p "$RUN_DIR"
  set +e
  "$PYTHON" -u -B "$PREPROCESSOR" 2>&1 | tee -a "$LOG"
  rc="${PIPESTATUS[0]}"
  temporary="$EXIT_FILE.tmp.$$"
  printf '%s\n' "$rc" > "$temporary"
  mv -f -- "$temporary" "$EXIT_FILE"
  exit "$rc"
fi

if [[ "$action" == "audit-worker" ]]; then
  mkdir -p "$AUDIT_DIR"
  set +e
  "$PYTHON" -u -B "$AUDITOR" 2>&1 | tee -a "$AUDIT_LOG"
  rc="${PIPESTATUS[0]}"
  temporary="$AUDIT_EXIT_FILE.tmp.$$"
  printf '%s\n' "$rc" > "$temporary"
  mv -f -- "$temporary" "$AUDIT_EXIT_FILE"
  exit "$rc"
fi

show_summary() {
  local summary="$1"
  local prefix="$2"
  if [[ -f "$summary" ]]; then
    "$PYTHON" -B - "$summary" "$prefix" <<'PY'
import json, sys
d=json.load(open(sys.argv[1], encoding="utf-8")); p=sys.argv[2]
print(f"[{p}] controller_state={d.get('status')} phase={d.get('phase')} samples={d.get('completed_samples',0)}/{d.get('planned_samples',756)} cells={d.get('completed_cells',0)}/{d.get('planned_cells',567)}")
if d.get("error"): print(f"[{p}] error={d['error']}")
if d.get("manifest_sha256"): print(f"[{p}] manifest_sha256={d['manifest_sha256']}")
PY
  else
    echo "[$prefix] controller_state=not_started phase=none samples=0/756 cells=0/567"
  fi
}

case "$action" in
  dry-run)
    exec "$PYTHON" -u -B "$PREPROCESSOR" --dry-run
    ;;
  smoke-test)
    exec "$PYTHON" -u -B "$PREPROCESSOR" --smoke-test
    ;;
  start|resume)
    mkdir -p "$RUN_DIR"
    if tmux has-session -t "$SESSION" 2>/dev/null; then
      echo "[runner] sessão já ativa: $SESSION"
      exit 2
    fi
    rm -f -- "$EXIT_FILE"
    tmux new-session -d -s "$SESSION" "$SCRIPT_DIR/executar_preprocessamento_analitico_restritivo_catalogo_v2.sh worker"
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
    show_summary "$RUN_DIR/summary.json" "preprocess"
    ;;
  attach)
    exec tmux attach-session -t "$SESSION"
    ;;
  log)
    exec tail -n 80 -f "$LOG"
    ;;
  audit-dry-run)
    exec "$PYTHON" -u -B "$AUDITOR" --dry-run
    ;;
  audit-start|audit-resume)
    mkdir -p "$AUDIT_DIR"
    if tmux has-session -t "$AUDIT_SESSION" 2>/dev/null; then
      echo "[audit] sessão já ativa: $AUDIT_SESSION"
      exit 2
    fi
    rm -f -- "$AUDIT_EXIT_FILE"
    tmux new-session -d -s "$AUDIT_SESSION" "$SCRIPT_DIR/executar_preprocessamento_analitico_restritivo_catalogo_v2.sh audit-worker"
    echo "[audit] iniciado em tmux: $AUDIT_SESSION"
    echo "[audit] log: $AUDIT_LOG"
    ;;
  audit-status)
    if tmux has-session -t "$AUDIT_SESSION" 2>/dev/null; then
      echo "[audit] state=running session=$AUDIT_SESSION"
    elif [[ -f "$AUDIT_EXIT_FILE" ]]; then
      echo "[audit] state=finished exit=$(tr -d '[:space:]' < "$AUDIT_EXIT_FILE")"
    else
      echo "[audit] state=not_started"
    fi
    show_summary "$AUDIT_DIR/summary.json" "audit"
    ;;
  audit-attach)
    exec tmux attach-session -t "$AUDIT_SESSION"
    ;;
  audit-log)
    exec tail -n 80 -f "$AUDIT_LOG"
    ;;
  *)
    echo "uso: $0 {dry-run|smoke-test|start|resume|status|attach|log|audit-dry-run|audit-start|audit-resume|audit-status|audit-attach|audit-log}" >&2
    exit 2
    ;;
esac
