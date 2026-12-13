#!/usr/bin/env bash
# E2 — teste de cenário em L0: execução desassistida (reextração NTLFlowLyzer de L0 + cálculo + síntese).
# Pré-registro: protocolo/criterio_teste_cenario_l0_e2.md
#
# Iniciar (sobrevive ao fechamento do terminal):
#   cd dissertacao/analises/preparacao_qp4
#   setsid nohup bash executar_teste_cenario_l0_e2.sh > execucoes/teste_cenario_l0_e2.log 2>&1 < /dev/null &
# Acompanhar:  tail -f execucoes/teste_cenario_l0_e2.log ;  cat execucoes/teste_cenario_l0_e2/ESTADO
# Retomar após interrupção: rodar o mesmo comando; casos e pares concluídos não são refeitos.
set -u
D="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY=/home/leonardo/claude-projects/attackzoo-sbseg26/.venv/bin/python
OUT="$D/preparacao_qp4/execucoes/teste_cenario_l0_e2"
PRE="$D/../protocolo/criterio_teste_cenario_l0_e2.md"
mkdir -p "$OUT"

estado() {
  echo "$(date -Is) $1" > "$OUT/ESTADO"
  echo "[$(date +%T)] [condutor] $1"
}

estado "iniciado (pid $$)"
{
  echo "inicio: $(date -Is)"
  echo "host: $(hostname)  load: $(cut -d' ' -f1-3 /proc/loadavg)"
  echo "python: $($PY -c 'import sys,sklearn,numpy,pandas,pyarrow;print(sys.version.split()[0],"sklearn",sklearn.__version__,"numpy",numpy.__version__,"pandas",pandas.__version__,"pyarrow",pyarrow.__version__)')"
  echo "pre_registro: $(sha256sum "$PRE")"
  sha256sum "$D/preparacao_qp4/teste_cenario_l0_e2.py" "$D/ntlflowlyzer/reextrair_ntlflowlyzer_l0_e2.py" \
            "$D/preparacao_qp4/executar_teste_cenario_l0_e2.sh" "$D/ntlflowlyzer/avaliar_ntlflowlyzer.py"
} > "$OUT/ambiente.txt" 2>&1

# 1. Reextração NTLFlowLyzer de L0 (15 ataques TCP x 5 repetições); até 3 tentativas para falhas.
estado "etapa 1/2: reextração NTLFlowLyzer de L0"
cd "$D/ntlflowlyzer" || exit 1
rc=1
for tentativa in 1 2 3; do
  "$PY" -u -B reextrair_ntlflowlyzer_l0_e2.py
  rc=$?
  [ $rc -eq 0 ] && break
  if [ $rc -eq 2 ]; then
    estado "FALHA: reextração abortada (ferramentas ou pré-registro divergentes)"
    exit 2
  fi
  estado "reextração com falhas (rc=$rc); tentativa $tentativa de 3"
  sleep 60
done
[ $rc -ne 0 ] && estado "reextração terminou com falhas; segue o cálculo (casos ausentes ficam registrados)"

# 2. Cálculo dos 59 pares e síntese; uma segunda passada refaz só os pares que falharam.
estado "etapa 2/2: cálculo dos 59 pares"
cd "$D/preparacao_qp4" || exit 1
"$PY" -u -B teste_cenario_l0_e2.py
rc=$?
if [ $rc -ne 0 ]; then
  estado "cálculo com falhas (rc=$rc); segunda passada"
  sleep 30
  "$PY" -u -B teste_cenario_l0_e2.py
  rc=$?
fi
echo "fim: $(date -Is) rc=$rc" >> "$OUT/ambiente.txt"
if [ $rc -eq 0 ]; then
  estado "CONCLUÍDO: resumo em execucoes/teste_cenario_l0_e2/resumo.json e RESULTADO_TESTE_CENARIO_L0_E2.md"
else
  estado "CONCLUÍDO COM FALHAS (rc=$rc): ver execucoes/teste_cenario_l0_e2/falhas/"
fi
exit $rc
