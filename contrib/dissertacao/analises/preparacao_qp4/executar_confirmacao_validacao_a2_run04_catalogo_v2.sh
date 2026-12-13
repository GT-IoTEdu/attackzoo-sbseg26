#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
PYTHON="$ROOT/../attackzoo-sbseg26/.venv/bin/python"
APPLICATOR="$SCRIPT_DIR/aplicar_pipelines_confirmacao_validacao_a2_run04_catalogo_v2.py"
AUDITOR="$SCRIPT_DIR/auditar_confirmacao_validacao_a2_run04_catalogo_v2.py"
EXECUTION_DIR="$SCRIPT_DIR/execucoes/confirmacao_validacao_a2_run04_catalogo_v2/validation_application"
APPLICATION_SESSION="qp4-confirmacao-validacao-a2-run04-v2"
AUDIT_SESSION="qp4-auditoria-confirmacao-validacao-a2-run04-v2"
APPLICATION_LOG="$EXECUTION_DIR/runner.log"
AUDIT_LOG="$EXECUTION_DIR/auditor.log"
APPLICATION_EXIT="$EXECUTION_DIR/runner.exit"
AUDIT_EXIT="$EXECUTION_DIR/auditor.exit"
RETRY_SECONDS=300
EXPECTED_CORRECTION_ROUND=1

export OMP_NUM_THREADS=1
export OPENBLAS_NUM_THREADS=1
export MKL_NUM_THREADS=1

action="${1:-status}"

require_committed_mechanisms() {
  local paths=(
    "analises/preparacao_qp4/aplicar_pipelines_confirmacao_validacao_a2_run04_catalogo_v2.py"
    "analises/preparacao_qp4/auditar_confirmacao_validacao_a2_run04_catalogo_v2.py"
    "analises/preparacao_qp4/executar_confirmacao_validacao_a2_run04_catalogo_v2.sh"
    "analises/preparacao_qp4/README_CONFIRMACAO_VALIDACAO_A2_RUN04_CATALOGO_V2.md"
  )
  local path
  for path in "${paths[@]}"; do
    if ! git -C "$ROOT" ls-files --error-unmatch -- "$path" >/dev/null 2>&1; then
      echo "[ERROR] mecanismo ainda não commitado: $path" >&2
      return 2
    fi
  done
  if ! git -C "$ROOT" diff --quiet HEAD -- "${paths[@]}"; then
    echo "[ERROR] mecanismos diferem do HEAD; faça o commit antes da execução longa" >&2
    return 2
  fi
}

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
  local rc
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

runner_state() {
  local session="$1"
  local exit_file="$2"
  local progress_file="$3"
  local label="$4"
  if tmux has-session -t "$session" 2>/dev/null; then
    echo "[$label] state=running session=$session"
  elif [[ -f "$exit_file" ]]; then
    echo "[$label] state=finished exit=$(tr -d '[:space:]' < "$exit_file")"
  elif [[ -f "$progress_file" ]]; then
    echo "[$label] state=interrupted_no_exit"
  else
    echo "[$label] state=not_started"
  fi
}

summary_is_current() {
  local path="$1"
  "$PYTHON" -B - "$path" "$EXPECTED_CORRECTION_ROUND" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    value = json.load(stream)
raise SystemExit(0 if value.get("correction_round") == int(sys.argv[2]) else 1)
PY
}

show_application_status() {
  if [[ -f "$EXECUTION_DIR/summary.json" ]] && ! summary_is_current "$EXECUTION_DIR/summary.json"; then
    echo "[validation] state=obsolete_first_pass expected_correction_round=$EXPECTED_CORRECTION_ROUND"
    echo "[validation] controller_state=invalidated pending=59/59"
    return
  fi
  runner_state "$APPLICATION_SESSION" "$APPLICATION_EXIT" "$EXECUTION_DIR/summary.json" "validation"
  if [[ -f "$EXECUTION_DIR/summary.json" ]]; then
    "$PYTHON" -B - "$EXECUTION_DIR/summary.json" <<'PY'
import json, sys
d=json.load(open(sys.argv[1], encoding="utf-8"))
print(f"[validation] controller_state={d.get('status')} phase={d.get('phase')} "
      f"pairs={d.get('completed_pairs',0)}/{d.get('planned_pairs',59)} "
      f"correction_round={d.get('correction_round')} current_pair={d.get('current_pair')}")
if d.get("error"): print(f"[validation] error={d['error']}")
PY
  else
    echo "[validation] controller_state=not_started phase=none pairs=0/59"
  fi
}

show_audit_status() {
  if [[ -f "$EXECUTION_DIR/audit_summary.json" ]] && ! summary_is_current "$EXECUTION_DIR/audit_summary.json"; then
    echo "[confirmation-audit] state=obsolete_first_pass expected_correction_round=$EXPECTED_CORRECTION_ROUND"
    echo "[confirmation-audit] controller_state=awaiting_corrected_application pairs=0/59"
    return
  fi
  runner_state "$AUDIT_SESSION" "$AUDIT_EXIT" "$EXECUTION_DIR/audit_summary.json" "confirmation-audit"
  if [[ -f "$EXECUTION_DIR/audit_summary.json" ]]; then
    "$PYTHON" -B - "$EXECUTION_DIR/audit_summary.json" <<'PY'
import json, sys
d=json.load(open(sys.argv[1], encoding="utf-8"))
print(f"[confirmation-audit] controller_state={d.get('status')} phase={d.get('phase')} "
      f"pairs={d.get('completed_pairs',0)}/{d.get('planned_pairs',59)} "
      f"approved={d.get('approved_pairs',0)} rejected={d.get('rejected_pairs',0)} "
      f"correction_round={d.get('correction_round')} current_pair={d.get('current_pair')}")
if d.get("error"): print(f"[confirmation-audit] error={d['error']}")
PY
  else
    echo "[confirmation-audit] controller_state=not_started phase=none pairs=0/59"
  fi
}

if [[ "$action" == "validation-worker" ]]; then
  set +e
  run_with_guardrail_retries "$APPLICATOR" "$APPLICATION_LOG" "$APPLICATION_EXIT" "validation"
  rc="$?"
  set -e
  exit "$rc"
fi

if [[ "$action" == "audit-worker" ]]; then
  set +e
  run_with_guardrail_retries "$AUDITOR" "$AUDIT_LOG" "$AUDIT_EXIT" "confirmation-audit"
  rc="$?"
  set -e
  exit "$rc"
fi

case "$action" in
  dry-run|validation-dry-run)
    exec "$PYTHON" -u -B "$APPLICATOR" --dry-run
    ;;
  smoke-test|validation-smoke-test)
    exec "$PYTHON" -u -B "$APPLICATOR" --smoke-test
    ;;
  start|resume|validation-start|validation-resume)
    require_committed_mechanisms
    mkdir -p -- "$EXECUTION_DIR"
    if tmux has-session -t "$APPLICATION_SESSION" 2>/dev/null; then
      echo "[validation] sessão já ativa: $APPLICATION_SESSION"
      exit 2
    fi
    rm -f -- "$APPLICATION_EXIT"
    tmux new-session -d -s "$APPLICATION_SESSION" "$SCRIPT_DIR/executar_confirmacao_validacao_a2_run04_catalogo_v2.sh validation-worker"
    echo "[validation] iniciado em tmux: $APPLICATION_SESSION"
    echo "[validation] pausas por guardrail serão retomadas automaticamente após ${RETRY_SECONDS}s"
    echo "[validation] log: $APPLICATION_LOG"
    ;;
  status|validation-status)
    show_application_status
    if [[ "$action" == "status" ]]; then show_audit_status; fi
    ;;
  attach|validation-attach)
    exec tmux attach-session -t "$APPLICATION_SESSION"
    ;;
  log|validation-log)
    exec tail -n 100 -f "$APPLICATION_LOG"
    ;;
  audit-dry-run)
    exec "$PYTHON" -u -B "$AUDITOR" --dry-run
    ;;
  audit-smoke-test)
    exec "$PYTHON" -u -B "$AUDITOR" --smoke-test
    ;;
  audit-start|audit-resume)
    require_committed_mechanisms
    mkdir -p -- "$EXECUTION_DIR"
    if tmux has-session -t "$AUDIT_SESSION" 2>/dev/null; then
      echo "[confirmation-audit] sessão já ativa: $AUDIT_SESSION"
      exit 2
    fi
    rm -f -- "$AUDIT_EXIT"
    tmux new-session -d -s "$AUDIT_SESSION" "$SCRIPT_DIR/executar_confirmacao_validacao_a2_run04_catalogo_v2.sh audit-worker"
    echo "[confirmation-audit] iniciado em tmux: $AUDIT_SESSION"
    echo "[confirmation-audit] pausas por guardrail serão retomadas automaticamente após ${RETRY_SECONDS}s"
    echo "[confirmation-audit] log: $AUDIT_LOG"
    ;;
  audit-status)
    show_audit_status
    ;;
  audit-attach)
    exec tmux attach-session -t "$AUDIT_SESSION"
    ;;
  audit-log)
    exec tail -n 100 -f "$AUDIT_LOG"
    ;;
  *)
    echo "uso: $0 {validation-dry-run|validation-smoke-test|validation-start|validation-resume|validation-status|validation-attach|validation-log|audit-dry-run|audit-smoke-test|audit-start|audit-resume|audit-status|audit-attach|audit-log|status}" >&2
    exit 2
    ;;
esac
