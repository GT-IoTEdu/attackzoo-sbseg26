#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
PYTHON="$ROOT/../attackzoo-sbseg26/.venv/bin/python"
APPLICATOR="$SCRIPT_DIR/aplicar_pipelines_teste_final_a2_run05_catalogo_v2.py"
AUDITOR="$SCRIPT_DIR/auditar_teste_final_a2_run05_catalogo_v2.py"
EXECUTION_DIR="$SCRIPT_DIR/execucoes/teste_final_a2_run05_catalogo_v2"
APPLICATION_DIR="$EXECUTION_DIR/application"
AUDIT_DIR="$EXECUTION_DIR/audit"
APPLICATION_SESSION="qp4-teste-final-a2-run05-v2"
AUDIT_SESSION="qp4-auditoria-teste-final-a2-run05-v2"
APPLICATION_LOG="$APPLICATION_DIR/runner.log"
AUDIT_LOG="$AUDIT_DIR/runner.log"
APPLICATION_EXIT="$APPLICATION_DIR/runner.exit"
AUDIT_EXIT="$AUDIT_DIR/runner.exit"
FINAL_MANIFEST="$SCRIPT_DIR/manifesto_teste_final_a2_run05_catalogo_v2.json"
RETRY_SECONDS=300

export OMP_NUM_THREADS=1
export OPENBLAS_NUM_THREADS=1
export MKL_NUM_THREADS=1

action="${1:-status}"

require_committed_mechanisms() {
  local paths=(
    "analises/preparacao_qp4/aplicar_pipelines_teste_final_a2_run05_catalogo_v2.py"
    "analises/preparacao_qp4/auditar_teste_final_a2_run05_catalogo_v2.py"
    "analises/preparacao_qp4/executar_teste_final_a2_run05_catalogo_v2.sh"
    "analises/preparacao_qp4/README_TESTE_FINAL_A2_RUN05_CATALOGO_V2.md"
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

require_completed_application() {
  if [[ ! -f "$FINAL_MANIFEST" ]]; then
    echo "[ERROR] manifesto final ausente; conclua a aplicação antes da auditoria" >&2
    return 2
  fi
  "$PYTHON" -B - "$FINAL_MANIFEST" "$APPLICATOR" <<'PY'
import hashlib
import json
import pathlib
import sys

manifest_path = pathlib.Path(sys.argv[1])
applicator = pathlib.Path(sys.argv[2])
with manifest_path.open(encoding="utf-8") as stream:
    value = json.load(stream)
digest = hashlib.sha256(applicator.read_bytes()).hexdigest()
valid = (
    value.get("status") == "completed"
    and len(value.get("pairs", [])) == 59
    and value.get("summary", {}).get("pair_status_counts") == {"completed": 59}
    and value.get("mechanism", {}).get("sha256") == digest
    and value.get("model_fit") is False
    and value.get("test_values_accessed") is True
)
raise SystemExit(0 if valid else 1)
PY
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
    printf '[%s-runner] attempt=%d started_at=%s\n' \
      "$label" "$attempt" "$(date --iso-8601=seconds)" | tee -a "$log"
    set +e
    "$PYTHON" -u -B "$program" 2>&1 | tee -a "$log"
    rc="${PIPESTATUS[0]}"
    set -e
    if [[ "$rc" -eq 75 ]]; then
      printf '[%s-runner] guardrail_pause=true retry_in_seconds=%d\n' \
        "$label" "$RETRY_SECONDS" | tee -a "$log"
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

show_application_status() {
  runner_state "$APPLICATION_SESSION" "$APPLICATION_EXIT" "$APPLICATION_DIR/summary.json" "test"
  if [[ -f "$APPLICATION_DIR/summary.json" ]]; then
    "$PYTHON" -B - "$APPLICATION_DIR/summary.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    value = json.load(stream)
print(
    f"[test] controller_state={value.get('status')} phase={value.get('phase')} "
    f"pairs={value.get('completed_pairs', 0)}/{value.get('planned_pairs', 59)} "
    f"current_pair={value.get('current_pair')}"
)
if value.get("error"):
    print(f"[test] error={value['error']}")
PY
  else
    echo "[test] controller_state=not_started phase=none pairs=0/59"
  fi
}

show_audit_status() {
  runner_state "$AUDIT_SESSION" "$AUDIT_EXIT" "$AUDIT_DIR/summary.json" "test-audit"
  if [[ -f "$AUDIT_DIR/summary.json" ]]; then
    "$PYTHON" -B - "$AUDIT_DIR/summary.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    value = json.load(stream)
print(
    f"[test-audit] controller_state={value.get('status')} phase={value.get('phase')} "
    f"pairs={value.get('completed_pairs', 0)}/{value.get('planned_pairs', 59)} "
    f"approved={value.get('approved_pairs', 0)} rejected={value.get('rejected_pairs', 0)} "
    f"current_pair={value.get('current_pair')}"
)
if value.get("error"):
    print(f"[test-audit] error={value['error']}")
PY
  else
    echo "[test-audit] controller_state=not_started phase=none pairs=0/59"
  fi
}

if [[ "$action" == "application-worker" ]]; then
  set +e
  run_with_guardrail_retries "$APPLICATOR" "$APPLICATION_LOG" "$APPLICATION_EXIT" "test"
  rc="$?"
  set -e
  exit "$rc"
fi

if [[ "$action" == "audit-worker" ]]; then
  set +e
  run_with_guardrail_retries "$AUDITOR" "$AUDIT_LOG" "$AUDIT_EXIT" "test-audit"
  rc="$?"
  set -e
  exit "$rc"
fi

case "$action" in
  dry-run|application-dry-run)
    exec "$PYTHON" -u -B "$APPLICATOR" --dry-run
    ;;
  smoke-test|application-smoke-test)
    exec "$PYTHON" -u -B "$APPLICATOR" --smoke-test
    ;;
  start|resume|application-start|application-resume)
    require_committed_mechanisms
    mkdir -p -- "$APPLICATION_DIR"
    if tmux has-session -t "$APPLICATION_SESSION" 2>/dev/null; then
      echo "[test] sessão já ativa: $APPLICATION_SESSION"
      exit 2
    fi
    rm -f -- "$APPLICATION_EXIT"
    tmux new-session -d -s "$APPLICATION_SESSION" \
      "$SCRIPT_DIR/executar_teste_final_a2_run05_catalogo_v2.sh application-worker"
    echo "[test] iniciado em tmux: $APPLICATION_SESSION"
    echo "[test] pausas por guardrail serão retomadas após ${RETRY_SECONDS}s"
    echo "[test] log: $APPLICATION_LOG"
    ;;
  status|application-status)
    show_application_status
    if [[ "$action" == "status" ]]; then
      show_audit_status
    fi
    ;;
  attach|application-attach)
    exec tmux attach-session -t "$APPLICATION_SESSION"
    ;;
  log|application-log)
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
    require_completed_application
    mkdir -p -- "$AUDIT_DIR"
    if tmux has-session -t "$AUDIT_SESSION" 2>/dev/null; then
      echo "[test-audit] sessão já ativa: $AUDIT_SESSION"
      exit 2
    fi
    rm -f -- "$AUDIT_EXIT"
    tmux new-session -d -s "$AUDIT_SESSION" \
      "$SCRIPT_DIR/executar_teste_final_a2_run05_catalogo_v2.sh audit-worker"
    echo "[test-audit] iniciado em tmux: $AUDIT_SESSION"
    echo "[test-audit] pausas por guardrail serão retomadas após ${RETRY_SECONDS}s"
    echo "[test-audit] log: $AUDIT_LOG"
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
    echo "uso: $0 {dry-run|smoke-test|start|resume|status|attach|log|audit-dry-run|audit-smoke-test|audit-start|audit-resume|audit-status|audit-attach|audit-log}" >&2
    exit 2
    ;;
esac
