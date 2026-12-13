#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
QP6_PYTHON="${QP6_CONSOLIDATION_PYTHON:-python3}"
BUILDER="$SCRIPT_DIR/consolidar_resultados_finais_a2_catalogo_v2.py"
AUDITOR="$SCRIPT_DIR/auditar_consolidacao_resultados_finais_a2_catalogo_v2.py"
CONSOLIDATION="$SCRIPT_DIR/consolidacao_resultados_finais_a2_catalogo_v2.json"
AUDIT_RESULT="$SCRIPT_DIR/resultado_auditoria_consolidacao_resultados_finais_a2_catalogo_v2.json"
action="${1:-status}"

require_committed_mechanisms() {
  local paths=(
    "analises/preparacao_qp4/consolidar_resultados_finais_a2_catalogo_v2.py"
    "analises/preparacao_qp4/auditar_consolidacao_resultados_finais_a2_catalogo_v2.py"
    "analises/preparacao_qp4/executar_consolidacao_resultados_finais_a2_catalogo_v2.sh"
    "analises/preparacao_qp4/README_CONSOLIDACAO_RESULTADOS_FINAIS_A2_CATALOGO_V2.md"
  )
  local path
  for path in "${paths[@]}"; do
    if ! git -C "$ROOT" ls-files --error-unmatch -- "$path" >/dev/null 2>&1; then
      echo "[ERROR] mecanismo ainda não commitado: $path" >&2
      return 2
    fi
  done
  if ! git -C "$ROOT" diff --quiet HEAD -- "${paths[@]}"; then
    echo "[ERROR] mecanismos diferem do HEAD; faça o commit antes da consolidação" >&2
    return 2
  fi
}

require_consolidation() {
  if [[ ! -f "$CONSOLIDATION" ]]; then
    echo "[ERROR] consolidação ausente; execute primeiro a ação build" >&2
    return 2
  fi
}

show_status() {
  "$QP6_PYTHON" -B - "$CONSOLIDATION" "$AUDIT_RESULT" <<'PY'
import hashlib
import json
import pathlib
import sys

consolidation = pathlib.Path(sys.argv[1])
audit = pathlib.Path(sys.argv[2])

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

if consolidation.exists():
    with consolidation.open(encoding="utf-8") as stream:
        value = json.load(stream)
    print(
        f"[consolidation] state={value.get('status')} "
        f"pairs={value.get('summary', {}).get('pairs', 0)}/59 "
        f"attributes={value.get('summary', {}).get('unique_exact_attributes', 0)} "
        f"sha256={digest(consolidation)}"
    )
else:
    print("[consolidation] state=not_started pairs=0/59 attributes=0")

if audit.exists():
    with audit.open(encoding="utf-8") as stream:
        value = json.load(stream)
    print(
        f"[consolidation-audit] state={value.get('status')} "
        f"pairs={value.get('counts', {}).get('pairs', 0)}/59 "
        f"artifacts={value.get('counts', {}).get('side_artifacts', 0) + 1} "
        f"sha256={digest(audit)}"
    )
else:
    print("[consolidation-audit] state=not_started pairs=0/59 artifacts=0")
PY
}

case "$action" in
  dry-run)
    exec "$QP6_PYTHON" -u -B "$BUILDER" --dry-run
    ;;
  smoke-test)
    exec "$QP6_PYTHON" -u -B "$BUILDER" --smoke-test
    ;;
  audit-dry-run)
    exec "$QP6_PYTHON" -u -B "$AUDITOR" --dry-run
    ;;
  audit-smoke-test)
    exec "$QP6_PYTHON" -u -B "$AUDITOR" --smoke-test
    ;;
  build)
    require_committed_mechanisms
    exec "$QP6_PYTHON" -u -B "$BUILDER"
    ;;
  audit)
    require_committed_mechanisms
    require_consolidation
    exec "$QP6_PYTHON" -u -B "$AUDITOR"
    ;;
  all)
    require_committed_mechanisms
    "$QP6_PYTHON" -u -B "$BUILDER"
    "$QP6_PYTHON" -u -B "$AUDITOR"
    show_status
    ;;
  status)
    show_status
    ;;
  *)
    echo "Uso: $0 {dry-run|smoke-test|build|audit-dry-run|audit-smoke-test|audit|all|status}" >&2
    exit 2
    ;;
esac
