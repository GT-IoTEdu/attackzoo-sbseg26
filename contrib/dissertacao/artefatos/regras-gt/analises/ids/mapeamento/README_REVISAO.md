# Revisão do mapeamento semântico confirmatório (proposto)

Rascunho gerado automaticamente a partir das regras/detectores do GT
(`ataques-regras-e-assinaturas/`) por `gerar_mapeamento_proposto.py`. Objetivo:
você **confirma/corrige/complementa** e eu transformo isso no mapeamento
confirmatório que o parser usa para classificar cada detecção por ataque.

Premissa do rascunho: **cada regra que o GT escreveu para o ataque X é, por
intenção de autoria, uma `specific_detection` de X.** O proposto já reflete isso.
Você só mexe onde estiver errado/ambíguo.

## Dois arquivos (revise nesta ordem)

### 1) `correspondencia_arquivo_ataque.csv`  ← revise ISTO primeiro (119 linhas, ~17 a olhar)
Resumo **por arquivo de regra/detector** → `proposto_attack_id`. Corrigir aqui
conserta todas as assinaturas daquele arquivo de uma vez.
- Coluna `REVISAR=sim`: baixa confiança, arquivo genérico, ou sem match. Foque nessas.
- Casos conhecidos a decidir:
  - nomes divergentes (já propostos certos, só confirme): `brute-force-ssh`→`bf_ssh`, etc.
  - `ping-flood` (proposto `recon_ping_sweep`): provavelmente é `dos_icmp_flood` — corrija se concordar.
  - arquivos que cobrem **vários ataques**: `port-scanner`, `dos-http`, `xrce`/`xrce-detector`.
    Aqui o proposto é um único ataque; o refino fino é **por assinatura** no arquivo 2.
  - detectores Zeek **genéricos** (proposto vazio): `beaconing`, `ddos`, `data-exfiltration`,
    `lateral-movement`, `protocol-anomaly`, `intelligence-framework`. Decida se entram como
    `generic_semantically_related_detection` de alguma família ou se ficam de fora.

### 2) `mapeamento_proposto.csv`  ← 1 linha por assinatura (594 linhas)
Herdam o ataque do arquivo. Use para **refinar por sid/notice** (sobretudo nos
arquivos multi-ataque) olhando a coluna `msg_ou_notice`.

## Como corrigir (vale para os dois arquivos)
Para cada linha, deixe em branco para **aceitar** o proposto, ou preencha:
- **`attack_id_corrigido`**: o `attack_id` correto (lista válida em
  `dissertacao/protocolo/taxonomia_ataques.csv`, coluna `attack_id`).
- **`outcome_corrigido`**: um de
  - `specific_detection` — detecta especificamente aquele ataque;
  - `generic_semantically_related_detection` — alerta genérico, mas semanticamente relacionado;
  - `unrelated` — dispara, mas não é detecção daquele ataque;
  - `EXCLUIR` — ignorar (ruído de decoder/preproc/diagnóstico; ex.: GID 116/112 em loopback).
- **`observacao`**: qualquer nota livre.

Não precisa mexer nas demais colunas. Pode apagar linhas que queira descartar
(equivale a `EXCLUIR`). Pode **adicionar** linhas novas (assinaturas que faltaram):
basta preencher `engine`, `signature` (ou `sid`), `attack_id_corrigido`, `outcome_corrigido`.

## Como eu interpreto quando você devolver
Para cada linha: `attack efetivo = attack_id_corrigido or proposto_attack_id`;
`outcome efetivo = outcome_corrigido or proposto_outcome`. Linhas com efetivo vazio
ou `EXCLUIR` não entram. Chaves do parser: (attack, engine, assinatura).
Observação técnica: o casamento de assinatura do Snort/Suricata será por `GID:SID`
(ignorando `rev`), para robustez — então `rev` não precisa de atenção.

## Colunas
`engine, gt_file, signature, sid, rev, msg_ou_notice, proposto_attack_id,
proposto_outcome, confianca, candidatos, REVISAR, attack_id_corrigido,
outcome_corrigido, observacao`
