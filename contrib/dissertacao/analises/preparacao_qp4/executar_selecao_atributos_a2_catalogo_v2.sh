#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
PYTHON="$ROOT/../attackzoo-sbseg26/.venv/bin/python"
SELECTOR="$SCRIPT_DIR/selecionar_atributos_a2_catalogo_v2.py"
AUDITOR="$SCRIPT_DIR/auditar_selecao_atributos_a2_catalogo_v2.py"
ENVIRONMENT="$SCRIPT_DIR/preparar_ambiente_selecao_atributos_a2_catalogo_v2.py"
RUN_DIR="$SCRIPT_DIR/execucoes/selecao_atributos_a2_catalogo_v2"
AUDIT_DIR="$SCRIPT_DIR/execucoes/auditoria_selecao_atributos_a2_catalogo_v2"
SESSION="qp4-selecao-atributos-a2-v2"
AUDIT_SESSION="qp4-auditoria-selecao-atributos-a2-v2"
LOG="$RUN_DIR/runner.log"
EXIT_FILE="$RUN_DIR/runner.exit"
AUDIT_LOG="$AUDIT_DIR/runner.log"
AUDIT_EXIT_FILE="$AUDIT_DIR/runner.exit"
RETRY_SECONDS=300

export OMP_NUM_THREADS=1
export OPENBLAS_NUM_THREADS=1
export MKL_NUM_THREADS=1

action="${1:-status}"

write_exit() {
  local path="$1"
  local value="$2"
  local temporary="$path.tmp.$$"
  printf '%s\n' "$value" > "$temporary"
  mv -f -- "$temporary" "$path"
}

run_with_guardrail_retries() {
  local program="$1"
  local log="$2"
  local exit_file="$3"
  local label="$4"
  local attempt=0
  mkdir -p -- "$(dirname -- "$log")"
  while true; do
    attempt=$((attempt + 1))
    printf '[%s-runner] attempt=%d started_at=%s\n' "$label" "$attempt" "$(date --iso-8601=seconds)" | tee -a "$log"
    set +e
    "$PYTHON" -u -B "$program" 2>&1 | tee -a "$log"
    rc="${PIPESTATUS[0]}"
    set -e
    if [[ "$rc" -eq 75 ]]; then
      printf '[%s-runner] guardrail_pause=true retry_in_seconds=%d\n' "$label" "$RETRY_SECONDS" | tee -a "$log"
      sleep "$RETRY_SECONDS"
      continue
    fi
    write_exit "$exit_file" "$rc"
    return "$rc"
  done
}

if [[ "$action" == "worker" ]]; then
  run_with_guardrail_retries "$SELECTOR" "$LOG" "$EXIT_FILE" "selector"
  exit $?
fi

if [[ "$action" == "audit-worker" ]]; then
  run_with_guardrail_retries "$AUDITOR" "$AUDIT_LOG" "$AUDIT_EXIT_FILE" "audit"
  exit $?
fi

show_summary() {
  local path="$1"
  local label="$2"
  local kind="$3"
  if [[ ! -f "$path" ]]; then
    echo "[$label] controller_state=not_started phase=none"
    return
  fi
  "$PYTHON" -B - "$path" "$label" "$kind" <<'PY'
import json, sys
d=json.load(open(sys.argv[1], encoding="utf-8")); label=sys.argv[2]; kind=sys.argv[3]
if kind == "selection":
    print(f"[{label}] controller_state={d.get('status')} phase={d.get('phase')} "
          f"cell_methods={d.get('completed_cell_methods',0)}/{d.get('planned_cell_methods',1701)} "
          f"pair_methods={d.get('completed_pair_methods',0)}/{d.get('planned_pair_methods',189)}")
    if d.get("manifest_sha256"): print(f"[{label}] manifest_sha256={d['manifest_sha256']}")
else:
    print(f"[{label}] controller_state={d.get('status')} phase={d.get('phase')} "
          f"checkpoints={d.get('completed_checkpoints',0)}/{d.get('planned_checkpoints',1890)}")
if d.get("error"): print(f"[{label}] error={d['error']}")
PY
}

runner_state() {
  local session="$1"
  local exit_file="$2"
  local summary="$3"
  local label="$4"
  if tmux has-session -t "$session" 2>/dev/null; then
    echo "[$label] state=running session=$session"
  elif [[ -f "$exit_file" ]]; then
    echo "[$label] state=finished exit=$(tr -d '[:space:]' < "$exit_file")"
  elif [[ -f "$summary" ]]; then
    echo "[$label] state=interrupted_no_exit"
  else
    echo "[$label] state=not_started"
  fi
}

case "$action" in
  environment-dry-run)
    exec "$PYTHON" -B "$ENVIRONMENT" --dry-run
    ;;
  environment-verify)
    exec "$PYTHON" -B "$ENVIRONMENT" --verify
    ;;
  dry-run)
    exec "$PYTHON" -u -B "$SELECTOR" --dry-run
    ;;
  smoke-test)
    exec "$PYTHON" -u -B "$SELECTOR" --smoke-test
    ;;
  start|resume)
    mkdir -p "$RUN_DIR"
    if tmux has-session -t "$SESSION" 2>/dev/null; then
      echo "[runner] sessão já ativa: $SESSION"
      exit 2
    fi
    rm -f -- "$EXIT_FILE"
    tmux new-session -d -s "$SESSION" "$SCRIPT_DIR/executar_selecao_atributos_a2_catalogo_v2.sh worker"
    echo "[runner] iniciado em tmux: $SESSION"
    echo "[runner] pausas por guardrail serão retomadas automaticamente após ${RETRY_SECONDS}s"
    echo "[runner] log: $LOG"
    ;;
  status)
    runner_state "$SESSION" "$EXIT_FILE" "$RUN_DIR/summary.json" "runner"
    show_summary "$RUN_DIR/summary.json" "selector" "selection"
    ;;
  attach)
    exec tmux attach-session -t "$SESSION"
    ;;
  log)
    exec tail -n 100 -f "$LOG"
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
    tmux new-session -d -s "$AUDIT_SESSION" "$SCRIPT_DIR/executar_selecao_atributos_a2_catalogo_v2.sh audit-worker"
    echo "[audit] iniciado em tmux: $AUDIT_SESSION"
    echo "[audit] pausas por guardrail serão retomadas automaticamente após ${RETRY_SECONDS}s"
    echo "[audit] log: $AUDIT_LOG"
    ;;
  audit-status)
    runner_state "$AUDIT_SESSION" "$AUDIT_EXIT_FILE" "$AUDIT_DIR/summary.json" "audit"
    show_summary "$AUDIT_DIR/summary.json" "audit" "audit"
    ;;
  audit-attach)
    exec tmux attach-session -t "$AUDIT_SESSION"
    ;;
  audit-log)
    exec tail -n 100 -f "$AUDIT_LOG"
    ;;
  *)
    echo "uso: $0 {environment-dry-run|environment-verify|dry-run|smoke-test|start|resume|status|attach|log|audit-dry-run|audit-start|audit-resume|audit-status|audit-attach|audit-log}" >&2
    exit 2
    ;;
esac
