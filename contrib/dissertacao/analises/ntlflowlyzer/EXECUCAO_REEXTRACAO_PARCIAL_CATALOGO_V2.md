# Reextração parcial NTLFlowLyzer — catálogo v2

O controlador processa exclusivamente `L1/run01`–`run03` de
`recon_port_scanner_os` e `recon_smb_enum`. A interface não permite selecionar
outros ataques, níveis, runs ou diretórios. Antes de iniciar, ele confere os
hashes congelados do plano, do inventário e dos seis PCAPs.

## Conferência sem extração

```bash
cd /home/leonardo/Dissertacao/Overleaf
python3 -B analises/ntlflowlyzer/executar_reextracao_parcial_catalogo_v2.py --dry-run
python3 -B analises/ntlflowlyzer/auditar_reextracao_parcial_catalogo_v2.py --dry-run
```

## Execução e retomada

Use uma sessão persistente:

```bash
cd /home/leonardo/Dissertacao/Overleaf
tmux new -s ntl-partial-catalog-v2
mkdir -p analises/ntlflowlyzer/execucoes/ntlflowlyzer_partial_catalog_v2_development
python3 -B analises/ntlflowlyzer/executar_reextracao_parcial_catalogo_v2.py \
  2>&1 | tee -a analises/ntlflowlyzer/execucoes/ntlflowlyzer_partial_catalog_v2_development/runner.console.log
```

O comando de retomada é idêntico. Não existe opção de sobrescrita: um caso só
é reutilizado quando coincidem os hashes do PCAP, da configuração, do código e
de todos os CSVs. `Ctrl-c` interrompe o processo ativo e preserva os casos já
concluídos.

Saídas, relatórios, telemetria incorporada e logs ficam em
`analises/ntlflowlyzer/execucoes/ntlflowlyzer_partial_catalog_v2_development/`.
O checkpoint operacional é `summary.json`; o resumo auditável final também é
registrado em `manifest.json`.

Estados de `summary.json`:

- `complete`: seis casos concluídos e nenhum pendente;
- `paused_guardrail`: execução pausada com segurança; consulte
  `last_guardrail_check` e o último registro de `attempts.jsonl`;
- `failed`: ao menos um caso continua pendente após uma falha;
- `interrupted`: interrupção solicitada pelo operador.

Após `complete`, execute a auditoria independente:

```bash
python3 -B analises/ntlflowlyzer/auditar_reextracao_parcial_catalogo_v2.py
```

A conclusão só é aprovada quando `audit.json` contém `status: "approved"`.
