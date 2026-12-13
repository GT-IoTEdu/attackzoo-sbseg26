# Materialização restritiva do teste final `run05`

Esta etapa materializa somente as 234 fontes do teste final previamente
inventariadas e auditadas. Ela não ajusta modelos, não altera atributos nem
escolhe pipelines. Os 59 pipelines finais continuam aqueles congelados no
manifesto de confirmação SHA-256
`0606910b045e26643d10d447bfb40b31d6d7ade1fe670cfb0d704d2f96090d5f`
e aprovados pela auditoria SHA-256
`5d9260d81d4c0b6154206ed555d362c0ff10a58cf0297c87ea480a3a776d1afd`.

O gate de fontes é formado pelo inventário `run05` SHA-256
`ef2aad92087335427335d2865e20e92b2a7bf69026684c447ffad248c8ebbbf6`
e por sua auditoria independente SHA-256
`88591f5f2e5ff6f88d14a8faaaf64046dff85c398bd86495ad002e969c265c1f`.

## Escopo fechado

- 59 pares ataque/extrator finais e quatro pares Zenoh excluídos;
- 177 artefatos adversariais: 59 pares em `L1`, `L2` e `L3`;
- 57 controles benignos: 19 estratos serviço/extrator em três perfis;
- 45 fontes adversariais NTLFlowLyzer em PCAP;
- 132 fontes adversariais Scapy/TShark e 57 controles em CSV;
- nenhuma seleção de run, ataque, nível, extrator ou perfil pela interface.

Os caminhos e metadados temporais são reconstruídos exclusivamente dos
contratos versionados. Não há varredura de diretórios, substituição de fonte,
recalibração de regra nem acesso a `run04`.

## Três fases retomáveis

### 1. Reextração NTLFlowLyzer

`reextrair_ntlflowlyzer_teste_run05_catalogo_v2.py` controla exatamente 45
reextrações. Ele reutiliza o motor e o avaliador já auditados, com oito threads,
filtro IPv4/TCP e CSV persistente. Trinta e seis casos preservam suporte de
transporte declarado integral e nove casos dos ataques de reconhecimento
preservam a interpretação parcial TCP. Não há imputação entre protocolos.

Cada caso possui relatório e artefatos próprios. Um checkpoint somente é
reutilizado quando caso, fonte inventariada, configuração, mecanismo e saídas
continuam idênticos.

Na primeira materialização, os 45 artefatos NTLFlowLyzer foram concluídos,
mas o primeiro caso Scapy foi bloqueado antes de abrir seu CSV. O `meta.json`
preserva um prefixo absoluto histórico e codifica `run05` no nome do arquivo,
não em um diretório. O validador foi corrigido para extrair a identidade
interna de `experiments/all_5runs_4levels`, exigir exatamente o token `run05`
e compará-la ao caminho autorizado pelo inventário. A compatibilidade com o
materializador anterior fica limitada aos 45 artefatos NTL, que não passam por
esse validador; o relatório Scapy falho não é reutilizável.

### 2. Materialização dos 234 Parquets

`materializar_rotulagem_restritiva_run05_catalogo_v2.py` aplica as regras e os
limiares congelados aos CSVs reextraídos e às 189 fontes diretas. Todas as
linhas são preservadas; os únicos rótulos são `attack`, `benign` e
`indeterminate`. Uma regra adversarial sem positivo termina explicitamente em
`no_positive_under_frozen_rule`, sem ajuste ou substituição.

Relatórios, Parquets e checkpoints permanecem no diretório ignorado
`analises/preparacao_qp4/execucoes/materializacao_restritiva_run05_catalogo_v2`.
O resultado versionável é
`manifesto_materializacao_restritiva_run05_catalogo_v2.json`.

### 3. Auditoria independente

`auditar_materializacao_restritiva_run05_catalogo_v2.py` não importa o
materializador. Ele reconstrói independentemente as 234 tarefas, revalida
fontes, reextrações, metadados temporais, regras, hashes e Parquets, percorre
todas as linhas e confere esquema, domínios, constantes, numeração,
proveniência, rótulo e inclusão.

Sua saída versionável é
`resultado_auditoria_materializacao_restritiva_run05_catalogo_v2.json`.

## Proteção antes do primeiro acesso analítico

Os cinco arquivos desta implementação devem estar rastreados e idênticos ao
`HEAD`. O launcher recusa todas as ações `start`, `resume` e seus workers
internos antes desse commit. Os três dry-runs abaixo constroem somente o plano
e não consultam, resolvem, abrem nem hasheiam fontes `run05`:

```bash
cd /home/leonardo/Dissertacao/Overleaf
analises/preparacao_qp4/executar_materializacao_restritiva_run05_catalogo_v2.sh reextract-dry-run
analises/preparacao_qp4/executar_materializacao_restritiva_run05_catalogo_v2.sh materialize-dry-run
analises/preparacao_qp4/executar_materializacao_restritiva_run05_catalogo_v2.sh audit-dry-run
```

## Execução persistente

Após o commit, iniciar primeiro somente a reextração, potencialmente longa:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_run05_catalogo_v2.sh reextract-start
analises/preparacao_qp4/executar_materializacao_restritiva_run05_catalogo_v2.sh reextract-status
```

Também estão disponíveis `reextract-log`, `reextract-attach` e
`reextract-resume`. Pausas de guardrail retornam código 75 e são repetidas
automaticamente após 300 segundos. A conclusão esperada é `exit=0` e 45/45.

Somente após avaliar a reextração, iniciar a materialização:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_run05_catalogo_v2.sh materialize-start
analises/preparacao_qp4/executar_materializacao_restritiva_run05_catalogo_v2.sh materialize-status
```

Há também `materialize-log`, `materialize-attach` e `materialize-resume`. A
conclusão esperada é `exit=0` e 234/234.

Depois de avaliar o manifesto materializado, iniciar a auditoria:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_run05_catalogo_v2.sh audit-start
analises/preparacao_qp4/executar_materializacao_restritiva_run05_catalogo_v2.sh audit-status
```

Há também `audit-log`, `audit-attach` e `audit-resume`. A conclusão esperada é
`exit=0`, 234/234 aprovados e zero rejeições.

O launcher não encadeia automaticamente as fases: cada gate deve ser avaliado
antes de o seguinte ser iniciado. Somente após a auditoria e o commit de seus
dois resultados versionáveis poderá ser implementada a aplicação, sem ajuste,
dos 59 pipelines finais ao teste.
