# Consolidação e pré-processamento analítico restritivo — catálogo v2

## Finalidade

O plano
`plano_consolidacao_preprocessamento_analitico_catalogo_v2.json` congela o
próximo gate da QP6 antes de qualquer estatística descritiva, ranking ou ajuste
de modelo. Seu escopo é exclusivamente `L1`--`L3` e `run01`--`run03` para os 63
pares ataque--extrator cuja rotulagem restritiva foi materializada e auditada.

Os três extratores continuam sendo trilhas independentes. O plano referencia
567 Parquets adversariais e 189 controles benignos físicos, sem concatená-los
ou duplicá-los. Esses artefatos formam 567 células lógicas
ataque--extrator--nível--run. Cada célula combina um artefato adversarial com os
controles `low`, `medium` e `high` do serviço pareado e do mesmo `run`.

## Controle adicional de vazamento

Os 21 campos de metadados e proveniência nunca entram na matriz preditora. O
materializador já removeu timestamp e endereços absolutos, portas, protocolo e
identificadores de fluxo.

O plano acrescenta a visão primária `restrictive_rule_orthogonal`: atributos
usados direta ou deterministicamente pela regra que gerou `row_label` também
são removidos por par. Exemplos:

- flags TCP são excluídas quando a regra usa SYN, FIN, PSH ou RST;
- duração e indicadores de SYN são excluídos das regras NTL de conexões curtas
  ou pressão por conexões lentas;
- comprimento do quadro é excluído das regras de datagrama modal ou grande.

Se essa proteção esvaziar o espaço preditor, o caso será registrado como
`not_analyzable_after_leakage_control`; nenhum atributo será restaurado. Uma
visão que mantenha esses campos poderá existir somente como diagnóstico de
circularidade e não sustentará o ranking principal.

## Pré-processamento congelado

- somente `analysis_included=true` entra no ajuste supervisionado;
- `indeterminate` permanece nos relatórios de qualidade;
- infinito positivo ou negativo vira ausente;
- colunas com pelo menos 99% de ausentes são removidas;
- numéricos usam mediana e indicador de ausência ajustados na célula;
- categóricos usam moda e categoria explícita `unknown`;
- após imputação, removem-se constantes e colunas com valor dominante em pelo
  menos 99,5% das linhas;
- a amostra determinística é limitada a 100.000 linhas por caso físico, fase e
  condição, sem reposição, com semente global `20260901`;
- cada caso físico recebe peso-base total igual dentro da comparação.

Pedidos de top-5, top-10 ou top-20 maiores que o número de atributos retidos
usam `effective_k=min(k,p)` e registram explicitamente a redução.

## Denominadores e limites

O trilho restritivo cobre 63 dos 180 pares do catálogo, pertencentes a 24
ataques e quatro das sete famílias. Os 117 pares estruturalmente indisponíveis
continuam no denominador e não recebem imputação. Três pares NTL preservam a
interpretação `tcp_subset_only`.

Scapy e TShark possuem somente comprimento do quadro e flags TCP como
preditores antes da exclusão específica por regra; portanto alguns casos terão
um espaço extremamente pequeno ou vazio. Isso deve ser relatado como limite do
esquema restritivo, não corrigido após observar resultados.

A ablação permissivo versus restritivo exigida pelo protocolo ainda não está
materializada para este escopo e deverá receber plano próprio antes da
validação. Este gate não abre `run04` nem `run05`.

## Auditoria do plano

Executar:

```bash
cd /home/leonardo/Dissertacao/Overleaf
../attackzoo-sbseg26/.venv/bin/python -B \
  analises/preparacao_qp4/auditar_plano_consolidacao_preprocessamento_analitico_catalogo_v2.py
```

O próximo passo, somente após a aprovação e o commit deste plano, é construir
e auditar o inventário analítico de metadados. Essa fase verificará hashes,
esquemas, cardinalidades e os 567 vínculos lógicos sem ler valores de
`run04`/`run05` e sem calcular desempenho.

## Inventário analítico retomável

O construtor `construir_inventario_analitico_restritivo_catalogo_v2.py`
verifica os 756 Parquets aprovados, deduplica os esquemas e forma os 567
vínculos lógicos. A leitura dos Parquets limita-se ao footer e ao cálculo do
SHA-256 integral; nenhum valor preditor é percorrido nesta fase.

Antes da execução integral:

```bash
cd /home/leonardo/Dissertacao/Overleaf
analises/preparacao_qp4/executar_inventario_analitico_restritivo_catalogo_v2.sh dry-run
analises/preparacao_qp4/executar_inventario_analitico_restritivo_catalogo_v2.sh audit-dry-run
```

Execução persistente e acompanhamento:

```bash
analises/preparacao_qp4/executar_inventario_analitico_restritivo_catalogo_v2.sh start
analises/preparacao_qp4/executar_inventario_analitico_restritivo_catalogo_v2.sh status
analises/preparacao_qp4/executar_inventario_analitico_restritivo_catalogo_v2.sh log
```

Em caso de interrupção ou pausa por guardrail, executar `resume`. Os
checkpoints, resumos e logs ficam em
`analises/preparacao_qp4/execucoes/inventario_analitico_restritivo_catalogo_v2`.
O resultado versionável será
`inventario_analitico_restritivo_catalogo_v2.json`.

Depois de concluído o inventário, iniciar a auditoria independente:

```bash
analises/preparacao_qp4/executar_inventario_analitico_restritivo_catalogo_v2.sh audit-start
analises/preparacao_qp4/executar_inventario_analitico_restritivo_catalogo_v2.sh audit-status
```

Interrupções da auditoria usam `audit-resume`; o resultado versionável será
`resultado_auditoria_inventario_analitico_restritivo_catalogo_v2.json`.

O inventário foi concluído com 756/756 artefatos físicos e 567/567 células
lógicas em estado `ready`. Ele registra 421.540.364 linhas, das quais
350.484.860 estão incluídas, e referencia 3.420.810.109 bytes de Parquet. A
auditoria independente recalculou os hashes e aprovou todos os artefatos e
vínculos, sem erros e sem acesso a `run04` ou `run05`.

Artefatos versionáveis:

- `inventario_analitico_restritivo_catalogo_v2.json` — SHA-256
  `d26aff1569114242ffda350c9fd75b9e9e3be068d83545b55fd491f242465e0c`;
- `resultado_auditoria_inventario_analitico_restritivo_catalogo_v2.json` —
  SHA-256
  `26930bbd5a4d90db1f964c6b66af6735bffddbf1a5c20159e88f05bc618f9ae2`.

Esse resultado libera a implementação retomável do pré-processamento de
desenvolvimento. A próxima etapa deve produzir amostras e transformadores por
célula segundo o plano congelado, primeiro em smoke tests limitados e depois em
terminal persistente, sem executar ainda ranking ou ajuste de modelo.

## Pré-processamento retomável

O mecanismo `preprocessar_desenvolvimento_analitico_restritivo_catalogo_v2.py`
executa duas fases com checkpoints independentes:

1. gera uma amostra física determinística para cada um dos 756 Parquets;
2. ajusta os filtros, imputadores, indicadores de ausência e pesos de caso para
   cada uma das 567 células.

A seleção limitada a 100.000 linhas usa as menores chaves SHA-256 da
serialização UTF-8
`seed\0identity\0source_part\0source_row_number`. Cada amostra física é gerada
uma única vez e reutilizada por referência. Os transformadores não produzem
ranking nem ajustam modelos nesta fase. Cada transformador registra os caminhos,
os hashes dos arquivos e os hashes dos conjuntos de chaves das quatro amostras
que compõem sua célula; as chaves selecionadas permanecem nas colunas de
metadados dos Parquets amostrados.

Validação curta antes do lote:

```bash
cd /home/leonardo/Dissertacao/Overleaf
analises/preparacao_qp4/executar_preprocessamento_analitico_restritivo_catalogo_v2.sh dry-run
analises/preparacao_qp4/executar_preprocessamento_analitico_restritivo_catalogo_v2.sh smoke-test
analises/preparacao_qp4/executar_preprocessamento_analitico_restritivo_catalogo_v2.sh audit-dry-run
```

Execução persistente:

```bash
analises/preparacao_qp4/executar_preprocessamento_analitico_restritivo_catalogo_v2.sh start
analises/preparacao_qp4/executar_preprocessamento_analitico_restritivo_catalogo_v2.sh status
analises/preparacao_qp4/executar_preprocessamento_analitico_restritivo_catalogo_v2.sh log
```

Use `resume` após interrupção ou pausa por guardrail. Amostras, transformadores,
checkpoints e logs ficam no diretório ignorado
`analises/preparacao_qp4/execucoes/preprocessamento_analitico_restritivo_catalogo_v2`.
O resultado versionável será
`manifesto_preprocessamento_analitico_restritivo_catalogo_v2.json`.

Após a conclusão, a auditoria independente deve ser executada com
`audit-start`, acompanhada por `audit-status` e retomada por `audit-resume`.
Ela reproduz a seleção física e o ajuste de cada transformador; seu resultado
versionável será
`resultado_auditoria_preprocessamento_analitico_restritivo_catalogo_v2.json`.
