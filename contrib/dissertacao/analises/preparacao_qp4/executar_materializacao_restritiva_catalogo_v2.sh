#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
PYTHON="$ROOT/../attackzoo-sbseg26/.venv/bin/python"
MATERIALIZER="$SCRIPT_DIR/materializar_rotulagem_restritiva_catalogo_v2.py"
AUDITOR="$SCRIPT_DIR/auditar_materializacao_restritiva_catalogo_v2.py"
OUTPUT="$SCRIPT_DIR/execucoes/materializacao_restritiva_catalogo_v2_development"
SESSION="qp4-materializacao-restritiva-v2"
AUDIT_SESSION="qp4-auditoria-materializacao-v2"
LOG="$OUTPUT/runner.log"
EXIT_FILE="$OUTPUT/runner.exit"
AUDIT_LOG="$OUTPUT/auditor.log"
AUDIT_EXIT_FILE="$OUTPUT/auditor.exit"

action="${1:-status}"

if [[ "$action" == "worker" ]]; then
  mkdir -p "$OUTPUT"
  set +e
  "$PYTHON" -u -B "$MATERIALIZER" --fail-fast 2>&1 | tee -a "$LOG"
  rc="${PIPESTATUS[0]}"
  printf '%s\n' "$rc" > "$EXIT_FILE"
  exit "$rc"
fi

if [[ "$action" == "audit-worker" ]]; then
  mkdir -p "$OUTPUT"
  set +e
  "$PYTHON" -u -B "$AUDITOR" 2>&1 | tee -a "$AUDIT_LOG"
  rc="${PIPESTATUS[0]}"
  printf '%s\n' "$rc" > "$AUDIT_EXIT_FILE"
  exit "$rc"
fi

case "$action" in
  dry-run)
    exec "$PYTHON" -u -B "$MATERIALIZER" --dry-run
    ;;
  start|resume)
    mkdir -p "$OUTPUT"
    if tmux has-session -t "$SESSION" 2>/dev/null; then
      echo "[runner] sessão já ativa: $SESSION"
      exit 2
    fi
    rm -f "$EXIT_FILE"
    tmux new-session -d -s "$SESSION" "$SCRIPT_DIR/executar_materializacao_restritiva_catalogo_v2.sh worker"
    echo "[runner] iniciado em tmux: $SESSION"
    echo "[runner] log: $LOG"
    echo "[runner] acompanhar: $0 attach"
    ;;
  status)
    if tmux has-session -t "$SESSION" 2>/dev/null; then
      echo "[runner] state=running session=$SESSION"
    elif [[ -f "$EXIT_FILE" ]]; then
      rc="$(tr -d '[:space:]' < "$EXIT_FILE")"
      echo "[runner] state=finished exit=$rc"
    else
      echo "[runner] state=not_started"
    fi
    if [[ -f "$OUTPUT/summary.json" ]]; then
      "$PYTHON" -B - "$OUTPUT/summary.json" <<'PY'
import json, sys
d=json.load(open(sys.argv[1], encoding="utf-8"))
c=d.get("status_counts", {})
print(f"[summary] state={d.get('status')} completed={c.get('completed',0)+c.get('skipped_valid',0)}/{d.get('planned_tasks',378)} counts={c}")
PY
    fi
    ;;
  attach)
    exec tmux attach-session -t "$SESSION"
    ;;
  audit)
    exec "$PYTHON" -u -B "$AUDITOR"
    ;;
  audit-dry-run)
    exec "$PYTHON" -u -B "$AUDITOR" --dry-run
    ;;
  audit-start|audit-resume)
    mkdir -p "$OUTPUT"
    if tmux has-session -t "$AUDIT_SESSION" 2>/dev/null; then
      echo "[audit] sessão já ativa: $AUDIT_SESSION"
      exit 2
    fi
    rm -f "$AUDIT_EXIT_FILE"
    tmux new-session -d -s "$AUDIT_SESSION" "$SCRIPT_DIR/executar_materializacao_restritiva_catalogo_v2.sh audit-worker"
    echo "[audit] iniciado em tmux: $AUDIT_SESSION"
    echo "[audit] log: $AUDIT_LOG"
    echo "[audit] acompanhar: $0 audit-attach"
    ;;
  audit-status)
    if tmux has-session -t "$AUDIT_SESSION" 2>/dev/null; then
      echo "[audit] state=running session=$AUDIT_SESSION"
    elif [[ -f "$AUDIT_EXIT_FILE" ]]; then
      rc="$(tr -d '[:space:]' < "$AUDIT_EXIT_FILE")"
      echo "[audit] state=finished exit=$rc"
    else
      echo "[audit] state=not_started"
    fi
    if [[ -d "$OUTPUT/audit_checkpoints" ]]; then
      checkpoint_count="$(find "$OUTPUT/audit_checkpoints" -type f -name '*.json' | wc -l)"
    else
      checkpoint_count=0
    fi
    echo "[audit] checkpoints=$checkpoint_count/378"
    ;;
  audit-attach)
    exec tmux attach-session -t "$AUDIT_SESSION"
    ;;
  audit-partial)
    exec "$PYTHON" -u -B "$AUDITOR" --allow-partial
    ;;
  *)
    echo "uso: $0 {dry-run|start|resume|status|attach|audit|audit-dry-run|audit-start|audit-resume|audit-status|audit-attach|audit-partial}" >&2
    exit 2
    ;;
esac
