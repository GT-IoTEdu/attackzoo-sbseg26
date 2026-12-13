# Campanha benigna independente v1

Este diretório congela e controla os 135 casos benignos definidos no protocolo
v1.1: nove serviços × três perfis × cinco repetições. Não usa imagens, regras,
políticas ou detectores IDS do IoTEdu.

O manifesto `ambiente_benigno_v1.json` fixa os IDs do `client-super`, dos nove
servidores, os perfis e os tempos. Os IPs da rede Docker são resolvidos por nome
antes da execução e registrados por caso, pois não são identificadores
imutáveis.

## Pré-validação

```bash
python3 -B analises/campanha_benigna/executar_campanha_benigna.py --dry-run
```

## Smoke test dos nove serviços

```bash
python3 -u -B analises/campanha_benigna/executar_campanha_benigna.py \
  --profile low --run run01 \
  --output-dir ../attackzoo-sbseg26/experiments/benign_smoke_final_v1
```

## Campanha integral retomável

```bash
tmux new -s campanha-benigna
cd /home/leonardo/Dissertacao/Overleaf
set -o pipefail
python3 -u -B analises/campanha_benigna/executar_campanha_benigna.py \
  2>&1 | tee ../attackzoo-sbseg26/experiments/benign_campaign_v1.log
```

Para desacoplar, use `Ctrl-b`, seguido de `d`. O mesmo comando retoma a
campanha e ignora casos já concluídos. Cada caso preserva PCAP, logs do cliente,
hashes, contagens de tentativas/sucessos e o ID efetivo das imagens.

## Auditoria

```bash
python3 -B analises/campanha_benigna/auditar_campanha_benigna.py \
  --campaign-dir ../attackzoo-sbseg26/experiments/benign_campaign_v1
```

O auditor confere os 135 relatórios, rótulos, IDs das imagens, hashes dos PCAPs,
relatórios imutáveis de tentativa e denominadores por serviço.

## Extração de atributos

O controlador mantém TShark, Scapy e NTLFlowLyzer como trilhas analíticas
independentes. A execução é retomável: um caso só é ignorado quando o hash do
PCAP de origem e os hashes dos CSVs persistidos continuam válidos. Para o
NTLFlowLyzer, a conversão temporária SLL2 para Ethernet é registrada no relatório
de cada caso; o PCAP original não é alterado.

Pré-validação das 405 tarefas:

```bash
../attackzoo-sbseg26/.venv/bin/python -B \
  analises/campanha_benigna/extrair_atributos_benignos.py --dry-run
```

Execução integral:

```bash
tmux new -s extracao-benigna
cd /home/leonardo/Dissertacao/Overleaf
set -o pipefail
../attackzoo-sbseg26/.venv/bin/python -u -B \
  analises/campanha_benigna/extrair_atributos_benignos.py \
  2>&1 | tee ../attackzoo-sbseg26/experiments/benign_features_v1.log
```

Os resultados são gravados em
`../attackzoo-sbseg26/experiments/benign_campaign_v1/features_v1`. Não se deve
combinar falhas ou ausências estruturais de um extrator com as outras trilhas.

Auditoria integral dos atributos:

```bash
python3 -B analises/campanha_benigna/auditar_atributos_benignos.py
```

O auditor relê os 405 relatórios e CSVs, recalcula hashes, esquemas e
cardinalidades, confere os PCAPs de origem e valida separadamente a semântica de
`expected_empty` do NTLFlowLyzer.
