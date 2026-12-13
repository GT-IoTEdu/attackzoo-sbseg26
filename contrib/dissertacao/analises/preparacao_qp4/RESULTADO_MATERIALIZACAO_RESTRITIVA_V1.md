# Resultado da materialização restritiva — piloto v1

## Escopo e passagem

O materializador consumiu a seleção `L1/run01` do primeiro piloto, a matriz de
elegibilidade e os limiares agregados congelados. Foram produzidos 27 relatórios:
21 combinações ataque--extrator e seis controles benignos de intensidade média,
deduplicados por serviço e extrator.

| Destino | Quantidade | Resultado |
|---|---:|---|
| Pares de ataque materializados | 9 | 3 diretos, 5 agregados e 1 NTL TCP parcial |
| Controles benignos materializados | 6 | HTTP e SSH em cada extrator |
| Pares estruturalmente indisponíveis | 12 | Relatório sem Parquet e sem imputação |
| Total de relatórios | 27 | 27 auditados |

A auditoria aprovou o lote sem erros: 15 Parquets, 35.493 linhas preservadas,
19.693 linhas incluídas na análise e 2.055.999 bytes. Timestamps absolutos,
endereços, identificadores de fluxo, portas e protocolos não aparecem entre os
preditores da visão restritiva.

## Linhas de ataque incluídas

| Ataque | TShark | Scapy | NTLFlowLyzer |
|---|---:|---:|---:|
| `recon_port_scanner_aggressive` | 5.604 | 5.604 | 1.084 |
| `bf_ssh` | 872 | 872 | 57 |
| `dos_syn_flood` | 1.661 | 1.661 | 1.237 |

As diferenças decorrem das unidades amostrais e da cobertura dos extratores.
O NTLFlowLyzer representa fluxos bidirecionais, não pacotes, e sua saída para a
varredura agressiva permanece limitada ao subconjunto TCP. Nenhuma equivalência
de contagens entre extratores é presumida.

Nos controles benignos foram incluídas 20 linhas HTTP e 13 linhas SSH no
NTLFlowLyzer, 200 HTTP e 304 SSH no Scapy e as mesmas quantidades no TShark. As
demais linhas ficaram fora da fase ativa congelada; nenhuma recebeu rótulo de
ataque.

Antes da comparação pareada, o intervalo benigno restritivo foi alinhado aos
campos `client_started_at_utc` e `client_finished_at_utc`, já utilizados pelo
piloto permissivo. Isso removeu uma diferença operacional de quatro linhas SSH
por extrator de pacotes que não decorria do esquema de rótulo.

## Semântica aplicada

- varredura e força bruta usam janelas fixas de cinco segundos e os limiares
  normativos de `limiares_agregados_restritivos_v1.json`;
- quadros ou pacotes dirigidos ao alvo em uma janela positiva recebem
  `attacker_generated`, e respostas do alvo recebem `target_response`;
- fluxos NTL seguem o lado iniciador e preservam respostas como medidas internas;
- `dos_syn_flood` usa diretamente porta, direção e flags SYN/SYN-ACK para criar
  os rótulos, removendo depois porta e protocolo dos preditores;
- pares indisponíveis geram somente relatório com a evidência ausente, sem
  arquivo vazio, rótulo temporal ou substituição por outro extrator.

## Reprodução

```bash
../attackzoo-sbseg26/.venv/bin/python -B \
  analises/preparacao_qp4/materializar_rotulagem_restritiva.py --dry-run

../attackzoo-sbseg26/.venv/bin/python -u -B \
  analises/preparacao_qp4/materializar_rotulagem_restritiva.py --fail-fast

../attackzoo-sbseg26/.venv/bin/python -B \
  analises/preparacao_qp4/auditar_materializacao_restritiva.py
```

O controlador possui checkpoints por tarefa e os mesmos guardrails de espaço,
carga, memória e RSS adotados no piloto permissivo. A interface é bloqueada em
`L1/run01`; não existe parâmetro para selecionar validação ou teste protegido.

Os Parquets e relatórios operacionais ficam no diretório ignorado
`analises/preparacao_qp4/execucoes/piloto_restritivo_run01_v1`. A evidência
compacta versionada é `resultado_auditoria_materializacao_restritiva_v1.json`.

## Próxima passagem

O mecanismo do piloto está pronto. A comparação pareada foi aprovada e está
documentada em `RESULTADO_COMPARACAO_ROTULAGENS_PILOTO_V1.md`. A próxima passagem
é ampliar o mesmo contrato para todo o desenvolvimento (`run01`--`run03`) antes
da caracterização A2.
