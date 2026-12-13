# Resultado do primeiro piloto de preparação da QP6

## Resultado executivo

A execução canônica `qp4_preparation_pilot_run01_v1` foi concluída e aprovada
em 08/09/2026. As 20 tarefas previstas foram processadas: sete ataques em
`L1/run01`, um por família, e três controles benignos pareados por serviço nas
trilhas independentes TShark e Scapy. A auditoria encontrou zero erros e um
aviso de indisponibilidade estrutural.

O manifesto registra o commit Overleaf
`f65d25d7f405bfac12415ecad02bb76aa1af33de`, que contém o código executado. O
commit `09790a3` é seu descendente direto e acrescenta somente o resultado
compacto da auditoria. O checkout AttackZoo registrado é
`793f5d888901762831fe6e06696b96786e5211ab`.

## Denominadores

| Trilha | Tarefas | Linhas preservadas | Ataque elegível | Benigno elegível | Indeterminadas | Parquet |
|---|---:|---:|---:|---:|---:|---:|
| TShark | 10 | 48.847 | 14.440 | 716 | 33.691 | 549.475 bytes |
| Scapy | 10 | 48.847 | 14.141 | 716 | 33.990 | 536.582 bytes |
| **Total** | **20** | **97.694** | **28.581** | **1.432** | **67.681** | **1.086.057 bytes** |

As 30.013 linhas elegíveis resultam da aplicação do esquema permissivo. As
demais permanecem no artefato para relatório de qualidade, com
`provenance=indeterminate`, e não entram no ajuste supervisionado primário.

## Guardrails observados

Nenhum limite foi atingido. Entre as verificações registradas, o maior RSS do
processo foi 0,162 GiB, a maior carga de um minuto foi 0,218, a menor memória
disponível foi 53,58 GiB e o menor espaço livre foi 3.300,10 GiB. A saída
canônica completa ocupa aproximadamente 1,7 MiB incluindo manifestos e
relatórios.

## Indisponibilidade estrutural ARP/Scapy

O TShark preservou 282 quadros ARP elegíveis de `net_arp_spoof`. A saída Scapy
existente preservou as 22.951 linhas do caso, mas não representa ARP na coluna
`l4`; por isso, nenhuma linha desse par ataque--extrator foi declarada elegível.
O caso permanece como indisponibilidade estrutural da trilha Scapy, sem
imputação e sem substituição por valores do TShark.

## Condição de passagem

A parcela permissiva TShark/Scapy do primeiro piloto está encerrada. A
elegibilidade restritiva das 21 combinações ataque--extrator foi posteriormente
congelada em `matriz_elegibilidade_rotulagem_restritiva_v1.csv`. A T04 continua
aberta para implementar as regras elegíveis e converter a trilha NTLFlowLyzer
para o mesmo contrato analítico, preservando sua unidade amostral de fluxo. Os
limiares agregados foram posteriormente congelados em
`limiares_agregados_restritivos_v1.json`.
