#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
PYTHON="$ROOT/../attackzoo-sbseg26/.venv/bin/python"
MATERIALIZER="$SCRIPT_DIR/materializar_rotulagem_restritiva_niveis_catalogo_v2.py"
AUDITOR="$SCRIPT_DIR/auditar_materializacao_restritiva_niveis_catalogo_v2.py"
OUTPUT="$SCRIPT_DIR/execucoes/materializacao_restritiva_catalogo_v2_development_levels"
SESSION="qp4-materializacao-niveis-v2"
AUDIT_SESSION="qp4-auditoria-materializacao-niveis-v2"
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
  exit_tmp="$EXIT_FILE.tmp.$$"
  printf '%s\n' "$rc" > "$exit_tmp"
  mv -f -- "$exit_tmp" "$EXIT_FILE"
  exit "$rc"
fi

if [[ "$action" == "audit-worker" ]]; then
  mkdir -p "$OUTPUT"
  set +e
  "$PYTHON" -u -B "$AUDITOR" 2>&1 | tee -a "$AUDIT_LOG"
  rc="${PIPESTATUS[0]}"
  exit_tmp="$AUDIT_EXIT_FILE.tmp.$$"
  printf '%s\n' "$rc" > "$exit_tmp"
  mv -f -- "$exit_tmp" "$AUDIT_EXIT_FILE"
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
    rm -f -- "$EXIT_FILE"
    tmux new-session -d -s "$SESSION" "$SCRIPT_DIR/executar_materializacao_restritiva_niveis_catalogo_v2.sh worker"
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
    if [[ -f "$OUTPUT/summary.json" ]]; then
      "$PYTHON" -B - "$OUTPUT/summary.json" <<'PY'
import json, sys
d=json.load(open(sys.argv[1], encoding="utf-8")); c=d.get("status_counts", {})
done=sum(c.get(k,0) for k in ("completed","no_positive_under_frozen_rule","skipped_valid_completed","skipped_valid_no_positive_under_frozen_rule"))
print(f"[summary] state={d.get('status')} completed={done}/{d.get('planned_tasks',378)} counts={c}")
PY
    else
      echo "[summary] state=not_started completed=0/378"
    fi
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
    mkdir -p "$OUTPUT"
    if tmux has-session -t "$AUDIT_SESSION" 2>/dev/null; then
      echo "[audit] sessão já ativa: $AUDIT_SESSION"
      exit 2
    fi
    rm -f -- "$AUDIT_EXIT_FILE"
    tmux new-session -d -s "$AUDIT_SESSION" "$SCRIPT_DIR/executar_materializacao_restritiva_niveis_catalogo_v2.sh audit-worker"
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
    count=0
    [[ ! -d "$OUTPUT/audit_checkpoints" ]] || count="$(find "$OUTPUT/audit_checkpoints" -type f -name '*.json' | wc -l)"
    echo "[audit] checkpoints=$count/378"
    ;;
  audit-attach)
    exec tmux attach-session -t "$AUDIT_SESSION"
    ;;
  audit-log)
    exec tail -n 80 -f "$AUDIT_LOG"
    ;;
  *)
    echo "uso: $0 {dry-run|start|resume|status|attach|log|audit-dry-run|audit-start|audit-resume|audit-status|audit-attach|audit-log}" >&2
    exit 2
    ;;
esac
