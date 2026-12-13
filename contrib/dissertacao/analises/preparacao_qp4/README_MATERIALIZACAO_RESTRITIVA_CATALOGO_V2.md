# Materialização restritiva do catálogo v2

Esta passagem aplica as 63 regras congeladas somente a `L1/run01`–`run03`.
Ela produz 189 Parquets adversariais e 189 controles benignos deduplicados. Os
117 pares estruturalmente indisponíveis permanecem excluídos e não são
substituídos por outro extrator. A interface não aceita seleção de run e não
alcança `run04` ou `run05`.

O plano normativo é
`plano_materializacao_restritiva_catalogo_v2.json`. O controlador usa lock
exclusivo, escrita Parquet atômica, relatório por tarefa e retomada validada por
hash. Um arquivo concluído somente é reutilizado quando plano, regra,
mecanismo, fonte, timing, saída e cardinalidade continuam idênticos.

## Execução persistente

Antes de iniciar:

```bash
cd /home/leonardo/Dissertacao/Overleaf
analises/preparacao_qp4/executar_materializacao_restritiva_catalogo_v2.sh dry-run
```

Início em uma sessão `tmux` desacoplada:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_catalogo_v2.sh start
```

Acompanhamento sem depender do terminal original:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_catalogo_v2.sh status
analises/preparacao_qp4/executar_materializacao_restritiva_catalogo_v2.sh attach
```

Para sair da visualização do `tmux` sem interromper o processo, use
`Ctrl-b`, depois `d`. O log combinado fica em
`analises/preparacao_qp4/execucoes/materializacao_restritiva_catalogo_v2_development/runner.log`.

Se o host reiniciar, um guardrail pausar o processo ou ocorrer uma falha, use:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_catalogo_v2.sh resume
```

`resume` e `start` executam o mesmo controlador retomável. Relatórios válidos
são conferidos e ignorados; a primeira tarefa ausente ou inválida é refeita.

O mecanismo contém uma migração de compatibilidade específica para a revisão
inicial `df200715...`. Ela preserva checkpoints anteriores ao corrigir apenas o
alias legado `ip_protocol_diversity` para o nome v2 equivalente
`represented_protocol_diversity`. A migração é aceita somente quando todos os
demais campos do manifesto, o plano, a regra, as fontes, o timing e o Parquet
continuam idênticos.

## Estados e auditoria

- `state=completed`: as 378 tarefas foram concluídas ou reutilizadas;
- `state=paused_guardrail`: saída 75; aguarde a normalização do recurso e use
  `resume`;
- `state=failed`: saída 1 ou 2; examine `runner.log`, corrija a causa e use
  `resume`;
- `state=partial`: somente ocorre em execução diagnóstica com `--limit`.

Após `completed`, valide o preflight da auditoria:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_catalogo_v2.sh audit-dry-run
```

Como a auditoria relê as fontes e percorre todas as linhas dos Parquets, inicie-a
em uma segunda sessão persistente:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_catalogo_v2.sh audit-start
analises/preparacao_qp4/executar_materializacao_restritiva_catalogo_v2.sh audit-status
analises/preparacao_qp4/executar_materializacao_restritiva_catalogo_v2.sh audit-attach
```

Cada relatório aprovado gera um checkpoint em `audit_checkpoints`. Se houver
interrupção, a retomada confere esses checkpoints e continua no primeiro caso
pendente:

```bash
analises/preparacao_qp4/executar_materializacao_restritiva_catalogo_v2.sh audit-resume
```

Durante uma execução interrompida, `audit-partial` verifica apenas os artefatos
já concluídos e grava o resultado dentro do diretório ignorado. A auditoria
integral grava
`resultado_auditoria_materializacao_restritiva_catalogo_v2.json`, que deve ser
versionado somente se o estado final for `approved`.
