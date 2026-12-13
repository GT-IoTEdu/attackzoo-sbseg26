#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
PYTHON="$ROOT/../attackzoo-sbseg26/.venv/bin/python"
FITTER="$SCRIPT_DIR/ajustar_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.py"
AUDITOR="$SCRIPT_DIR/auditar_ajuste_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.py"
EXECUTION_DIR="$SCRIPT_DIR/execucoes/confirmacao_validacao_a2_run04_catalogo_v2/development_fit"
FIT_SESSION="qp4-ajuste-desenvolvimento-a2-run04-v2"
AUDIT_SESSION="qp4-auditoria-ajuste-desenvolvimento-a2-run04-v2"
FIT_LOG="$EXECUTION_DIR/runner.log"
AUDIT_LOG="$EXECUTION_DIR/auditor.log"
FIT_EXIT="$EXECUTION_DIR/runner.exit"
AUDIT_EXIT="$EXECUTION_DIR/auditor.exit"
RETRY_SECONDS=300

export OMP_NUM_THREADS=1
export OPENBLAS_NUM_THREADS=1
export MKL_NUM_THREADS=1

action="${1:-status}"

require_committed_mechanisms() {
  local paths=(
    "analises/preparacao_qp4/ajustar_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.py"
    "analises/preparacao_qp4/auditar_ajuste_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.py"
    "analises/preparacao_qp4/executar_ajuste_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.sh"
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

show_fit_status() {
  runner_state "$FIT_SESSION" "$FIT_EXIT" "$EXECUTION_DIR/summary.json" "fit"
  if [[ -f "$EXECUTION_DIR/summary.json" ]]; then
    "$PYTHON" -B - "$EXECUTION_DIR/summary.json" <<'PY'
import json, sys
d=json.load(open(sys.argv[1], encoding="utf-8"))
print(f"[fit] controller_state={d.get('status')} phase={d.get('phase')} "
      f"pairs={d.get('completed_pairs',0)}/{d.get('planned_pairs',59)} "
      f"logical_models={d.get('completed_logical_model_records',0)}/{d.get('planned_logical_model_records',233)} "
      f"current_pair={d.get('current_pair')} current_model={d.get('current_model')}")
if d.get("error"): print(f"[fit] error={d['error']}")
PY
  else
    echo "[fit] controller_state=not_started phase=none pairs=0/59 logical_models=0/233"
  fi
}

show_audit_status() {
  runner_state "$AUDIT_SESSION" "$AUDIT_EXIT" "$EXECUTION_DIR/audit_summary.json" "fit-audit"
  if [[ -f "$EXECUTION_DIR/audit_summary.json" ]]; then
    "$PYTHON" -B - "$EXECUTION_DIR/audit_summary.json" <<'PY'
import json, sys
d=json.load(open(sys.argv[1], encoding="utf-8"))
print(f"[fit-audit] controller_state={d.get('status')} phase={d.get('phase')} "
      f"pairs={d.get('completed_pairs',0)}/{d.get('planned_pairs',59)} "
      f"approved={d.get('approved_pairs',0)} rejected={d.get('rejected_pairs',0)} "
      f"current_pair={d.get('current_pair')}")
if d.get("error"): print(f"[fit-audit] error={d['error']}")
PY
  else
    echo "[fit-audit] controller_state=not_started phase=none pairs=0/59"
  fi
}

if [[ "$action" == "fit-worker" ]]; then
  set +e
  run_with_guardrail_retries "$FITTER" "$FIT_LOG" "$FIT_EXIT" "fit"
  rc="$?"
  set -e
  exit "$rc"
fi

if [[ "$action" == "audit-worker" ]]; then
  set +e
  run_with_guardrail_retries "$AUDITOR" "$AUDIT_LOG" "$AUDIT_EXIT" "fit-audit"
  rc="$?"
  set -e
  exit "$rc"
fi

case "$action" in
  dry-run|fit-dry-run)
    exec "$PYTHON" -u -B "$FITTER" --dry-run
    ;;
  smoke-test|fit-smoke-test)
    exec "$PYTHON" -u -B "$FITTER" --smoke-test
    ;;
  start|resume|fit-start|fit-resume)
    require_committed_mechanisms
    mkdir -p -- "$EXECUTION_DIR"
    if tmux has-session -t "$FIT_SESSION" 2>/dev/null; then
      echo "[fit] sessão já ativa: $FIT_SESSION"
      exit 2
    fi
    rm -f -- "$FIT_EXIT"
    tmux new-session -d -s "$FIT_SESSION" "$SCRIPT_DIR/executar_ajuste_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.sh fit-worker"
    echo "[fit] iniciado em tmux: $FIT_SESSION"
    echo "[fit] pausas por guardrail serão retomadas automaticamente após ${RETRY_SECONDS}s"
    echo "[fit] log: $FIT_LOG"
    ;;
  status|fit-status)
    show_fit_status
    if [[ "$action" == "status" ]]; then show_audit_status; fi
    ;;
  attach|fit-attach)
    exec tmux attach-session -t "$FIT_SESSION"
    ;;
  log|fit-log)
    exec tail -n 100 -f "$FIT_LOG"
    ;;
  audit-dry-run)
    exec "$PYTHON" -u -B "$AUDITOR" --dry-run
    ;;
  audit-start|audit-resume)
    require_committed_mechanisms
    mkdir -p -- "$EXECUTION_DIR"
    if tmux has-session -t "$AUDIT_SESSION" 2>/dev/null; then
      echo "[fit-audit] sessão já ativa: $AUDIT_SESSION"
      exit 2
    fi
    rm -f -- "$AUDIT_EXIT"
    tmux new-session -d -s "$AUDIT_SESSION" "$SCRIPT_DIR/executar_ajuste_pipelines_desenvolvimento_confirmacao_a2_run04_catalogo_v2.sh audit-worker"
    echo "[fit-audit] iniciado em tmux: $AUDIT_SESSION"
    echo "[fit-audit] pausas por guardrail serão retomadas automaticamente após ${RETRY_SECONDS}s"
    echo "[fit-audit] log: $AUDIT_LOG"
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
    echo "uso: $0 {fit-dry-run|fit-smoke-test|fit-start|fit-resume|fit-status|fit-attach|fit-log|audit-dry-run|audit-start|audit-resume|audit-status|audit-attach|audit-log|status}" >&2
    exit 2
    ;;
esac
