# Inventário metadado das fontes de teste `run05`

Esta etapa abre somente o gate metadado do teste final da QP6/A2. Os pipelines
finais já foram congelados no manifesto de confirmação SHA-256
`0606910b045e26643d10d447bfb40b31d6d7ade1fe670cfb0d704d2f96090d5f`
e sua auditoria independente 59/59 foi aprovada no resultado SHA-256
`5d9260d81d4c0b6154206ed555d362c0ff10a58cf0297c87ea480a3a776d1afd`.

O inventário não materializa tabelas, não executa extratores, não carrega
modelos e não interpreta valores ou esquemas. Para cada uma das 234 fontes, os
únicos campos permitidos são:

```text
identity, path, exists, bytes, sha256
```

Calcular SHA-256 exige ler os bytes brutos da fonte. Por isso, após a execução
real, o documento declara `run05_accessed=true` e
`run05_source_bytes_read_for_sha256=true`, mas mantém
`run05_feature_values_parsed=false` e `run05_schemas_parsed=false`. O dry-run
constrói lexicalmente os caminhos esperados sem consultar o sistema de arquivos
nesses caminhos.

## Universo congelado

O inventariador `inventariar_fontes_teste_a2_run05_catalogo_v2.py` deriva as
fontes exclusivamente dos contratos já versionados:

- 59 pares ataque/extrator finais, exatamente iguais aos do manifesto de
  confirmação;
- três níveis adversariais por par: 177 fontes;
- 19 estratos serviço/extrator e três perfis benignos: 57 fontes;
- total de 234 identidades e 234 caminhos únicos;
- NTLFlowLyzer adversarial usa o PCAP destinado à futura reextração congelada;
- Scapy, TShark e controles benignos usam o CSV do extrator;
- os dois pares excluídos permanecem inalcançáveis.

Os caminhos são reconstruídos de templates `run01` já versionados. Não há
varredura de diretórios, glob, descoberta oportunista nem substituição de fonte
ausente.

## Retomada e guardrails

O hash de cada fonte possui checkpoint atômico vinculado à identidade, caminho,
fingerprint, hashes do mecanismo, manifesto final e auditoria da confirmação.
Uma retomada reutiliza o hash apenas se todos esses vínculos permanecerem
idênticos. Pausas de guardrail retornam código 75 e o launcher tenta novamente
após 300 segundos.

O auditor `auditar_inventario_fontes_teste_a2_run05_catalogo_v2.py` não importa
o inventariador. Ele reconstrói independentemente as 234 identidades e caminhos,
rejeita campos extras e recalcula existência, tamanho e SHA-256 de cada fonte.

## Execução

Os quatro mecanismos devem ser commitados antes das ações longas. O launcher
recusa `start`, `resume`, `audit-start` e `audit-resume` enquanto qualquer um
deles estiver ausente do `HEAD` ou modificado. Os workers internos repetem
esse gate para impedir uma alteração entre a abertura da sessão e o início do
processo. Além disso, `audit-start` e `audit-resume` exigem que o inventário
gerado esteja versionado e idêntico ao `HEAD`.

Preflights seguros, sem consulta aos arquivos `run05`:

```bash
cd /home/leonardo/Dissertacao/Overleaf
analises/preparacao_qp4/executar_inventario_fontes_teste_a2_run05_catalogo_v2.sh dry-run
analises/preparacao_qp4/executar_inventario_fontes_teste_a2_run05_catalogo_v2.sh audit-dry-run
```

Depois do commit, iniciar o inventário persistente:

```bash
analises/preparacao_qp4/executar_inventario_fontes_teste_a2_run05_catalogo_v2.sh start
analises/preparacao_qp4/executar_inventario_fontes_teste_a2_run05_catalogo_v2.sh status
```

Também estão disponíveis `log`, `attach` e `resume`. A saída versionável será
`inventario_fontes_teste_a2_run05_catalogo_v2.json`. Ela deve ser avaliada e
commitada antes da auditoria longa:

```bash
analises/preparacao_qp4/executar_inventario_fontes_teste_a2_run05_catalogo_v2.sh audit-start
analises/preparacao_qp4/executar_inventario_fontes_teste_a2_run05_catalogo_v2.sh audit-status
```

Para a auditoria também existem `audit-log`, `audit-attach` e `audit-resume`.
Seu resultado versionável será
`resultado_auditoria_inventario_fontes_teste_a2_run05_catalogo_v2.json`.

Somente depois da aprovação 234/234 e do commit dos dois documentos poderá ser
projetada a materialização restritiva de `run05`. Até lá, nenhum conteúdo de
fonte pode ser interpretado e nenhum modelo pode ser aplicado ao teste final.
