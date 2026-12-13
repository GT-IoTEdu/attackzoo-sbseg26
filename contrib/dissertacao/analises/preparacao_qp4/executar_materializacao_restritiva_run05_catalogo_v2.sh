#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
PYTHON="$ROOT/../attackzoo-sbseg26/.venv/bin/python"
NTL_DIR="$ROOT/analises/ntlflowlyzer"
REEXTRACTOR="$NTL_DIR/reextrair_ntlflowlyzer_teste_run05_catalogo_v2.py"
MATERIALIZER="$SCRIPT_DIR/materializar_rotulagem_restritiva_run05_catalogo_v2.py"
AUDITOR="$SCRIPT_DIR/auditar_materializacao_restritiva_run05_catalogo_v2.py"
REEXTRACT_DIR="$NTL_DIR/execucoes/ntlflowlyzer_run05_catalog_v2_test"
MATERIALIZE_DIR="$SCRIPT_DIR/execucoes/materializacao_restritiva_run05_catalogo_v2"
REEXTRACT_SESSION="qp4-reextracao-ntl-run05-v2"
MATERIALIZE_SESSION="qp4-materializacao-restritiva-run05-v2"
AUDIT_SESSION="qp4-auditoria-materializacao-run05-v2"
REEXTRACT_LOG="$REEXTRACT_DIR/runner.log"
MATERIALIZE_LOG="$MATERIALIZE_DIR/runner.log"
AUDIT_LOG="$MATERIALIZE_DIR/auditor.log"
REEXTRACT_EXIT="$REEXTRACT_DIR/runner.exit"
MATERIALIZE_EXIT="$MATERIALIZE_DIR/runner.exit"
AUDIT_EXIT="$MATERIALIZE_DIR/auditor.exit"
FINAL_MANIFEST="$SCRIPT_DIR/manifesto_materializacao_restritiva_run05_catalogo_v2.json"
RETRY_SECONDS=300

export OMP_NUM_THREADS=1
export OPENBLAS_NUM_THREADS=1
export MKL_NUM_THREADS=1

action="${1:-status}"

require_committed_mechanisms() {
  local paths=(
    "analises/ntlflowlyzer/reextrair_ntlflowlyzer_teste_run05_catalogo_v2.py"
    "analises/preparacao_qp4/materializar_rotulagem_restritiva_run05_catalogo_v2.py"
    "analises/preparacao_qp4/auditar_materializacao_restritiva_run05_catalogo_v2.py"
    "analises/preparacao_qp4/executar_materializacao_restritiva_run05_catalogo_v2.sh"
    "analises/preparacao_qp4/README_MATERIALIZACAO_RESTRITIVA_RUN05_CATALOGO_V2.md"
  )
  local path
  for path in "${paths[@]}"; do
    if ! git -C "$ROOT" ls-files --error-unmatch -- "$path" >/dev/null 2>&1; then
      echo "[ERROR] mecanismo ainda não commitado: $path" >&2
      return 2
    fi
  done
  if ! git -C "$ROOT" diff --quiet HEAD -- "${paths[@]}"; then
    echo "[ERROR] mecanismos diferem do HEAD; faça o commit antes de abrir valores run05" >&2
    return 2
  fi
}

require_reextraction_complete() {
  "$PYTHON" -B - "$REEXTRACT_DIR/summary.json" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
if not path.is_file():
    raise SystemExit("[ERROR] resumo da reextração run05 ausente")
with path.open(encoding="utf-8") as stream:
    data = json.load(stream)
counts = data.get("counts", {})
if data.get("state") != "completed" or counts.get("completed") != 45 or counts.get("pending") != 0:
    raise SystemExit("[ERROR] reextração run05 ainda não concluiu 45/45")
PY
}

require_materialization_complete() {
  "$PYTHON" -B - "$MATERIALIZE_DIR/summary.json" "$FINAL_MANIFEST" <<'PY'
import json, pathlib, sys
summary_path, manifest_path = map(pathlib.Path, sys.argv[1:])
if not summary_path.is_file() or not manifest_path.is_file():
    raise SystemExit("[ERROR] materialização run05 ou manifesto final ausente")
with summary_path.open(encoding="utf-8") as stream:
    summary = json.load(stream)
with manifest_path.open(encoding="utf-8") as stream:
    manifest = json.load(stream)
if summary.get("status") != "completed" or summary.get("completed_tasks") != 234:
    raise SystemExit("[ERROR] materialização run05 ainda não concluiu 234/234")
if manifest.get("status") != "completed" or manifest.get("summary", {}).get("artifacts") != 234:
    raise SystemExit("[ERROR] manifesto final run05 ainda não está completo")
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
  shift 4
  local attempt=0
  local rc
  mkdir -p -- "$(dirname -- "$log")"
  while true; do
    attempt=$((attempt + 1))
    printf '[%s-runner] attempt=%d started_at=%s\n' "$label" "$attempt" "$(date --iso-8601=seconds)" | tee -a "$log"
    set +e
    "$PYTHON" -u -B "$program" "$@" 2>&1 | tee -a "$log"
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

show_reextract_status() {
  runner_state "$REEXTRACT_SESSION" "$REEXTRACT_EXIT" "$REEXTRACT_DIR/summary.json" "reextract"
  if [[ -f "$REEXTRACT_DIR/summary.json" ]]; then
    "$PYTHON" -B - "$REEXTRACT_DIR/summary.json" <<'PY'
import json, sys
d=json.load(open(sys.argv[1], encoding="utf-8")); c=d.get("counts", {})
print(f"[reextract] controller_state={d.get('state')} completed={c.get('completed',0)}/{c.get('planned',45)} "
      f"pending={c.get('pending',45)} failed_attempts={c.get('failed_attempts',0)} "
      f"guardrail_pauses={c.get('guardrail_pauses',0)}")
PY
  else
    echo "[reextract] controller_state=not_started completed=0/45 pending=45"
  fi
}

show_materialize_status() {
  runner_state "$MATERIALIZE_SESSION" "$MATERIALIZE_EXIT" "$MATERIALIZE_DIR/summary.json" "materialize"
  if [[ -f "$MATERIALIZE_DIR/summary.json" ]]; then
    "$PYTHON" -B - "$MATERIALIZE_DIR/summary.json" <<'PY'
import json, sys
d=json.load(open(sys.argv[1], encoding="utf-8"))
print(f"[materialize] controller_state={d.get('status')} phase={d.get('phase')} "
      f"completed={d.get('completed_tasks',0)}/{d.get('planned_tasks',234)} counts={d.get('status_counts',{})}")
if d.get("error"): print(f"[materialize] error={d['error']}")
PY
  else
    echo "[materialize] controller_state=not_started phase=none completed=0/234"
  fi
}

show_audit_status() {
  runner_state "$AUDIT_SESSION" "$AUDIT_EXIT" "$MATERIALIZE_DIR/audit_summary.json" "audit"
  if [[ -f "$MATERIALIZE_DIR/audit_summary.json" ]]; then
    "$PYTHON" -B - "$MATERIALIZE_DIR/audit_summary.json" <<'PY'
import json, sys
d=json.load(open(sys.argv[1], encoding="utf-8"))
print(f"[audit] controller_state={d.get('status')} phase={d.get('phase')} "
      f"checkpoints={d.get('completed_checkpoints',0)}/{d.get('planned_checkpoints',234)} "
      f"approved={d.get('approved_checkpoints',0)} rejected={d.get('rejected_checkpoints',0)}")
PY
  else
    echo "[audit] controller_state=not_started phase=none checkpoints=0/234"
  fi
}

if [[ "$action" == "reextract-worker" ]]; then
  require_committed_mechanisms
  set +e
  run_with_guardrail_retries "$REEXTRACTOR" "$REEXTRACT_LOG" "$REEXTRACT_EXIT" "reextract" --fail-fast
  rc="$?"
  set -e
  exit "$rc"
fi

if [[ "$action" == "materialize-worker" ]]; then
  require_committed_mechanisms
  require_reextraction_complete
  set +e
  run_with_guardrail_retries "$MATERIALIZER" "$MATERIALIZE_LOG" "$MATERIALIZE_EXIT" "materialize" --fail-fast
  rc="$?"
  set -e
  exit "$rc"
fi

if [[ "$action" == "audit-worker" ]]; then
  require_committed_mechanisms
  require_materialization_complete
  set +e
  run_with_guardrail_retries "$AUDITOR" "$AUDIT_LOG" "$AUDIT_EXIT" "audit"
  rc="$?"
  set -e
  exit "$rc"
fi

case "$action" in
  reextract-dry-run)
    exec "$PYTHON" -u -B "$REEXTRACTOR" --dry-run
    ;;
  reextract-start|reextract-resume)
    require_committed_mechanisms
    mkdir -p -- "$REEXTRACT_DIR"
    if tmux has-session -t "$REEXTRACT_SESSION" 2>/dev/null; then
      echo "[reextract] sessão já ativa: $REEXTRACT_SESSION"
      exit 2
    fi
    rm -f -- "$REEXTRACT_EXIT"
    tmux new-session -d -s "$REEXTRACT_SESSION" "$SCRIPT_DIR/executar_materializacao_restritiva_run05_catalogo_v2.sh reextract-worker"
    echo "[reextract] iniciado em tmux: $REEXTRACT_SESSION"
    echo "[reextract] pausas por guardrail serão retomadas automaticamente após ${RETRY_SECONDS}s"
    echo "[reextract] log: $REEXTRACT_LOG"
    ;;
  reextract-status)
    show_reextract_status
    ;;
  reextract-attach)
    exec tmux attach-session -t "$REEXTRACT_SESSION"
    ;;
  reextract-log)
    exec tail -n 100 -f "$REEXTRACT_LOG"
    ;;
  dry-run|materialize-dry-run)
    exec "$PYTHON" -u -B "$MATERIALIZER" --dry-run
    ;;
  start|resume|materialize-start|materialize-resume)
    require_committed_mechanisms
    require_reextraction_complete
    mkdir -p -- "$MATERIALIZE_DIR"
    if tmux has-session -t "$MATERIALIZE_SESSION" 2>/dev/null; then
      echo "[materialize] sessão já ativa: $MATERIALIZE_SESSION"
      exit 2
    fi
    rm -f -- "$MATERIALIZE_EXIT"
    tmux new-session -d -s "$MATERIALIZE_SESSION" "$SCRIPT_DIR/executar_materializacao_restritiva_run05_catalogo_v2.sh materialize-worker"
    echo "[materialize] iniciado em tmux: $MATERIALIZE_SESSION"
    echo "[materialize] pausas por guardrail serão retomadas automaticamente após ${RETRY_SECONDS}s"
    echo "[materialize] log: $MATERIALIZE_LOG"
    ;;
  materialize-status)
    show_materialize_status
    ;;
  materialize-attach|attach)
    exec tmux attach-session -t "$MATERIALIZE_SESSION"
    ;;
  materialize-log|log)
    exec tail -n 100 -f "$MATERIALIZE_LOG"
    ;;
  audit-dry-run)
    exec "$PYTHON" -u -B "$AUDITOR" --dry-run
    ;;
  audit-start|audit-resume)
    require_committed_mechanisms
    require_materialization_complete
    mkdir -p -- "$MATERIALIZE_DIR"
    if tmux has-session -t "$AUDIT_SESSION" 2>/dev/null; then
      echo "[audit] sessão já ativa: $AUDIT_SESSION"
      exit 2
    fi
    rm -f -- "$AUDIT_EXIT"
    tmux new-session -d -s "$AUDIT_SESSION" "$SCRIPT_DIR/executar_materializacao_restritiva_run05_catalogo_v2.sh audit-worker"
    echo "[audit] iniciado em tmux: $AUDIT_SESSION"
    echo "[audit] pausas por guardrail serão retomadas automaticamente após ${RETRY_SECONDS}s"
    echo "[audit] log: $AUDIT_LOG"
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
  status)
    show_reextract_status
    show_materialize_status
    show_audit_status
    ;;
  *)
    echo "uso: $0 {reextract-dry-run|reextract-start|reextract-resume|reextract-status|reextract-attach|reextract-log|materialize-dry-run|materialize-start|materialize-resume|materialize-status|materialize-attach|materialize-log|audit-dry-run|audit-start|audit-resume|audit-status|audit-attach|audit-log|status}" >&2
    exit 2
    ;;
esac
