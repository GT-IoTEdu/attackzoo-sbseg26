#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
PYTHON="$ROOT/../attackzoo-sbseg26/.venv/bin/python"
BUILDER="$SCRIPT_DIR/inventariar_fontes_teste_a2_run05_catalogo_v2.py"
AUDITOR="$SCRIPT_DIR/auditar_inventario_fontes_teste_a2_run05_catalogo_v2.py"
README="$SCRIPT_DIR/README_INVENTARIO_FONTES_TESTE_A2_RUN05_CATALOGO_V2.md"
RUN_DIR="$SCRIPT_DIR/execucoes/inventario_fontes_teste_a2_run05_catalogo_v2"
AUDIT_DIR="$SCRIPT_DIR/execucoes/auditoria_inventario_fontes_teste_a2_run05_catalogo_v2"
SESSION="qp4-inventario-fontes-teste-run05-v2"
AUDIT_SESSION="qp4-auditoria-inventario-fontes-teste-run05-v2"
LOG="$RUN_DIR/runner.log"
EXIT_FILE="$RUN_DIR/runner.exit"
AUDIT_LOG="$AUDIT_DIR/runner.log"
AUDIT_EXIT_FILE="$AUDIT_DIR/runner.exit"
RETRY_SECONDS=300

export OMP_NUM_THREADS=1
export OPENBLAS_NUM_THREADS=1
export MKL_NUM_THREADS=1

action="${1:-status}"

require_committed_mechanisms() {
  local paths=(
    "analises/preparacao_qp4/inventariar_fontes_teste_a2_run05_catalogo_v2.py"
    "analises/preparacao_qp4/auditar_inventario_fontes_teste_a2_run05_catalogo_v2.py"
    "analises/preparacao_qp4/executar_inventario_fontes_teste_a2_run05_catalogo_v2.sh"
    "analises/preparacao_qp4/README_INVENTARIO_FONTES_TESTE_A2_RUN05_CATALOGO_V2.md"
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

require_committed_inventory() {
  local path="analises/preparacao_qp4/inventario_fontes_teste_a2_run05_catalogo_v2.json"
  if ! git -C "$ROOT" ls-files --error-unmatch -- "$path" >/dev/null 2>&1; then
    echo "[ERROR] inventário ainda não commitado: $path" >&2
    return 2
  fi
  if ! git -C "$ROOT" diff --quiet HEAD -- "$path"; then
    echo "[ERROR] inventário difere do HEAD; faça o commit antes da auditoria" >&2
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

show_summary() {
  local path="$1"
  local label="$2"
  if [[ ! -f "$path" ]]; then
    echo "[$label] controller_state=not_started phase=none sources=0/234"
    return
  fi
  "$PYTHON" -B - "$path" "$label" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    data = json.load(stream)
label = sys.argv[2]
print(
    f"[{label}] controller_state={data.get('status')} phase={data.get('phase')} "
    f"sources={data.get('completed_sources', 0)}/{data.get('planned_sources', 234)}"
)
if label == "test-inventory":
    print(
        f"[{label}] present={data.get('present_sources', 0)} "
        f"missing={data.get('missing_sources', 0)} empty={data.get('empty_sources', 0)}"
    )
else:
    print(
        f"[{label}] approved={data.get('approved_sources', 0)} "
        f"rejected={data.get('rejected_sources', 0)}"
    )
if data.get("output_sha256"):
    print(f"[{label}] output_sha256={data['output_sha256']}")
if data.get("error"):
    print(f"[{label}] error={data['error']}")
PY
}

if [[ "$action" == "worker" ]]; then
  require_committed_mechanisms
  set +e
  run_with_guardrail_retries "$BUILDER" "$LOG" "$EXIT_FILE" "test-inventory"
  rc="$?"
  set -e
  exit "$rc"
fi

if [[ "$action" == "audit-worker" ]]; then
  require_committed_mechanisms
  require_committed_inventory
  set +e
  run_with_guardrail_retries "$AUDITOR" "$AUDIT_LOG" "$AUDIT_EXIT_FILE" "test-inventory-audit"
  rc="$?"
  set -e
  exit "$rc"
fi

case "$action" in
  dry-run)
    exec "$PYTHON" -u -B "$BUILDER" --dry-run
    ;;
  start|resume)
    require_committed_mechanisms
    mkdir -p -- "$RUN_DIR"
    if tmux has-session -t "$SESSION" 2>/dev/null; then
      echo "[test-inventory] sessão já ativa: $SESSION"
      exit 2
    fi
    rm -f -- "$EXIT_FILE"
    tmux new-session -d -s "$SESSION" "$SCRIPT_DIR/executar_inventario_fontes_teste_a2_run05_catalogo_v2.sh worker"
    echo "[test-inventory] iniciado em tmux: $SESSION"
    echo "[test-inventory] pausas por guardrail serão retomadas automaticamente após ${RETRY_SECONDS}s"
    echo "[test-inventory] log: $LOG"
    ;;
  status)
    runner_state "$SESSION" "$EXIT_FILE" "$RUN_DIR/summary.json" "test-inventory"
    show_summary "$RUN_DIR/summary.json" "test-inventory"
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
    require_committed_mechanisms
    require_committed_inventory
    mkdir -p -- "$AUDIT_DIR"
    if tmux has-session -t "$AUDIT_SESSION" 2>/dev/null; then
      echo "[test-inventory-audit] sessão já ativa: $AUDIT_SESSION"
      exit 2
    fi
    rm -f -- "$AUDIT_EXIT_FILE"
    tmux new-session -d -s "$AUDIT_SESSION" "$SCRIPT_DIR/executar_inventario_fontes_teste_a2_run05_catalogo_v2.sh audit-worker"
    echo "[test-inventory-audit] iniciado em tmux: $AUDIT_SESSION"
    echo "[test-inventory-audit] pausas por guardrail serão retomadas automaticamente após ${RETRY_SECONDS}s"
    echo "[test-inventory-audit] log: $AUDIT_LOG"
    ;;
  audit-status)
    runner_state "$AUDIT_SESSION" "$AUDIT_EXIT_FILE" "$AUDIT_DIR/summary.json" "test-inventory-audit"
    show_summary "$AUDIT_DIR/summary.json" "test-inventory-audit"
    ;;
  audit-attach)
    exec tmux attach-session -t "$AUDIT_SESSION"
    ;;
  audit-log)
    exec tail -n 100 -f "$AUDIT_LOG"
    ;;
  *)
    echo "uso: $0 {dry-run|start|resume|status|attach|log|audit-dry-run|audit-start|audit-resume|audit-status|audit-attach|audit-log}" >&2
    exit 2
    ;;
esac
