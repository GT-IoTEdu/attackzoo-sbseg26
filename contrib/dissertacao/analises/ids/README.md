# Avaliação offline dos IDSs — ambiente limpo exclusivo

Este diretório prepara o piloto técnico previsto em T02, sem usar `run04` ou
`run05` e sem alterar o repositório ou as imagens do AttackZoo. A seleção fixa
12 ataques de `L1/run01`, cobre as sete famílias analíticas e resulta em 36
replays (12 PCAPs × Snort, Suricata e Zeek).

O objetivo é verificar se os motores processam os PCAPs, congelar o ambiente,
medir duração e memória e identificar falhas de configuração. Os alertas deste
piloto são exploratórios e **não** constituem a matriz confirmatória da QP5.

Desde o protocolo v1.1, somente o inventário
`containers_limpos/ambiente_ids_limpos_v1.json` é admissível na QP5. O ambiente
anterior pertence ao IoTEdu e permanece neste diretório apenas como registro
histórico do piloto comparativo; não fornece imagens, regras, políticas,
detectores nem resultados para a avaliação da dissertação.

## Arquivos versionados

| Arquivo | Função |
|---|---|
| `amostra_piloto_l1_run01.json` | seleção estratificada, anterior aos resultados |
| `ambiente_ids_v1.json` | inventário histórico do perfil IoTEdu, excluído da avaliação pela v1.1 |
| `executar_piloto_ids_desassistido.py` | controlador sequencial, retomável e validado por motor |
| `RESULTADO_SMOKE_TEST.md` | evidências dos testes mínimos e limites conhecidos |
| `containers_limpos/` | ambiente exclusivo da QP5: imagens upstream fixadas e regras/políticas limpas |
| `comparar_pilotos_ids.py` | valida fontes/contagens e deriva a comparação compacta dos dois ambientes |
| `comparacao_ambientes/` | CSVs, JSON e avaliação técnica versionados; não contém saídas brutas |
| `mapeamento_semantico_piloto_v1.json` | correspondência exploratória assinatura → ataque para o piloto limpo |
| `parsear_resultados_semanticos.py` | normaliza alertas, aplica janela/endpoints/semântica e gera desfecho por tarefa |
| `analisar_vazao_replay_ids.py` | mede vazão ponta a ponta a partir dos relatórios do piloto limpo |
| `RESULTADO_PARSER_SEMANTICO.md` | validação e desfechos exploratórios produzidos pelo parser comum |
| `resultados_semanticos/` | resultados compactos e versionáveis produzidos pelo parser comum |

As saídas ficam em `analises/ids/execucoes/` e não são versionadas. Ao fim, um
relatório compacto será derivado delas e então registrado no Git.

A comparação pode ser reproduzida depois que ambos os pilotos terminarem:

```bash
python3 -B analises/ids/comparar_pilotos_ids.py
```

O comparador exige 36 tarefas válidas por perfil, confere identidade dos PCAPs
e confronta as métricas dos relatórios com cada registro efetivamente presente
nos logs. A leitura dos arquivos volumosos leva aproximadamente dois minutos.

## Parser semântico comum

Para reproduzir a classificação exploratória do piloto limpo:

```bash
python3 -B analises/ids/parsear_resultados_semanticos.py
```

O parser confere o ID de cada imagem contra o inventário congelado, lê a janela
do `meta.json` de origem e exige conjuntamente tempo, endpoint e assinatura
mapeada para declarar detecção. Eventos de decoder/diagnóstico são contados,
mas não recebem desfecho de detecção. O mapeamento do piloto foi criado após a
execução e, portanto, não substitui o mapeamento confirmatório que será revisto
com `run01`–`run04` e congelado antes de `run05`.

## Limites técnicos do ambiente vigente

- Os 1.200 PCAPs canônicos usam `DLT_LINUX_SLL2` (linktype 276). O Snort 3.10.0.0
  da imagem limpa não possui codec SLL2.
  O controlador converte, apenas para o Snort, uma cópia temporária para
  Ethernet e apaga a cópia ao terminar cada tarefa. Os MACs dessa cópia são
  sintéticos; por isso resultados de camada 2 não podem ser confirmados por
  esse replay do Snort.
- Suricata lê SLL2 diretamente e carrega o snapshot ET Open congelado sem
  revisões duplicadas.
- Zeek lê SLL2 diretamente e carrega somente a política local upstream; o
  piloto limpo não produziu `Reporter::ERROR`.

As imagens permanecem imutáveis na condição de base.

## Validação rápida antes do tmux

Na raiz `Overleaf`:

```bash
python3 -B analises/ids/executar_piloto_ids_desassistido.py \
  --environment-file analises/ids/containers_limpos/ambiente_ids_limpos_v1.json \
  --dry-run
```

Um smoke test executa apenas o primeiro ataque nos três motores e pode ser
retomado com o mesmo comando:

```bash
python3 -u -B analises/ids/executar_piloto_ids_desassistido.py \
  --environment-file analises/ids/containers_limpos/ambiente_ids_limpos_v1.json \
  --limit 1 \
  --output-dir analises/ids/execucoes/smoke_limpo_l1_run01
```

Para isolar um caso específico da amostra, use `--attack`; não reutilize o
diretório da execução integral:

```bash
python3 -u -B analises/ids/executar_piloto_ids_desassistido.py \
  --environment-file analises/ids/containers_limpos/ambiente_ids_limpos_v1.json \
  --attack iot_xrce_dds_malformed_inject \
  --output-dir analises/ids/execucoes/smoke_limpo_xrce
```

## Execução desassistida no tmux

```bash
tmux new -s piloto-ids-limpos
cd /home/leonardo/Dissertacao/Overleaf
mkdir -p analises/ids/execucoes
set -o pipefail
python3 -u -B analises/ids/executar_piloto_ids_desassistido.py \
  --environment-file analises/ids/containers_limpos/ambiente_ids_limpos_v1.json \
  --output-dir analises/ids/execucoes/comparacao_limpa_l1_run01 \
  2>&1 | tee analises/ids/execucoes/comparacao_limpa_controle.log
```

Para desacoplar, pressione `Ctrl-b` e depois `d`. Para acompanhar:

```bash
tmux attach -t piloto-ids-limpos
```

Também é possível observar apenas o resumo estruturado:

```bash
watch -n 30 'python3 -m json.tool analises/ids/execucoes/comparacao_limpa_l1_run01/summary.json | tail -60'
```

O controlador usa somente um motor por vez para tornar duração e memória mais
interpretáveis. Ele coleta amostras de `docker stats` aproximadamente a cada
segundo, confere os IDs das imagens, calcula SHA-256 e número de
pacotes de cada fonte, mantém tentativas anteriores, ignora tarefas já
concluídas e reexecuta somente falhas. Assim, após reinício da máquina ou queda
da sessão, basta repetir o comando principal.

## Critério de leitura do término

O processo retorna zero quando todas as 36 tarefas terminam como `completed` ou
`completed_with_warnings`. Retorna 2 se alguma falhar e 130 se for interrompido.
O arquivo principal de conferência é:

```text
analises/ids/execucoes/comparacao_limpa_l1_run01/summary.json
```

Uma tarefa só é aceita quando há evidência de processamento: pacotes recebidos
no Snort, contagem final do PCAP no Suricata e logs não diagnósticos no Zeek.
Logo, o código zero enganoso observado no Snort/SLL2 não é aceito.
