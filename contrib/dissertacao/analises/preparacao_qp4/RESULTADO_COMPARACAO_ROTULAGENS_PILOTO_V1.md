# Comparação permissiva × restritiva — piloto v1

## Resultado

A comparação pareou os artefatos de `L1/run01` por fonte e número original da
linha. Seis pares de ataque TShark/Scapy possuíam os dois esquemas e foram
aprovados; quatro controles benignos HTTP/SSH também foram idênticos entre os
esquemas. Não houve acesso à validação ou ao teste protegido.

| Ataque | Extrator | Permissivas | Restritivas | Retenção |
|---|---|---:|---:|---:|
| `recon_port_scanner_aggressive` | TShark | 7.593 | 5.604 | 73,80% |
| `recon_port_scanner_aggressive` | Scapy | 7.576 | 5.604 | 73,97% |
| `bf_ssh` | TShark | 872 | 872 | 100,00% |
| `bf_ssh` | Scapy | 872 | 872 | 100,00% |
| `dos_syn_flood` | TShark | 2.308 | 1.661 | 71,97% |
| `dos_syn_flood` | Scapy | 2.308 | 1.661 | 71,97% |

Em todos os seis pares, o conjunto positivo restritivo é subconjunto exato do
permissivo. A retenção integral da força bruta é coerente: as quatro janelas de
cinco segundos do ataque superam o limiar agregado, de modo que a regra confirma
todas as linhas de endpoint já aceitas pelo esquema permissivo. A varredura e o
SYN flood removem, respectivamente, tráfego fora das janelas/endpoint restritos
e pacotes sem a combinação exata de direção e flags.

Os controles benignos TShark/Scapy preservaram exatamente 200 linhas HTTP e 304
linhas SSH em ambos os esquemas, com fases e números de linha idênticos. O
materializador restritivo também removeu dos preditores todas as portas e campos
de protocolo exigidos pelo protocolo analítico.

## Denominadores não comparáveis

| Estado | Pares de ataque | Interpretação |
|---|---:|---|
| Comparáveis e coerentes | 6 | Ambos os Parquets existem e foram pareados linha a linha |
| Restritivo estruturalmente indisponível | 8 | TShark/Scapy sem evidência semântica suficiente; não equivale a zero detecções |
| Trilha permissiva NTL ausente no piloto | 7 | O primeiro materializador permissivo cobria somente TShark/Scapy |

Dois controles NTL também não são comparáveis pela ausência da trilha permissiva
correspondente. Essa ausência é registrada como estado metodológico, não
preenchida com outro extrator.

## Auditoria e reprodução

O auditor reproduziu a comparação e aprovou 10/10 verificações: hashes do plano,
matriz, mecanismo, manifestos e resumos; denominadores; proteção do teste; e os
resultados pareados de ataque e benigno.

```bash
../attackzoo-sbseg26/.venv/bin/python -B \
  analises/preparacao_qp4/comparar_rotulagens_piloto.py --dry-run
../attackzoo-sbseg26/.venv/bin/python -B \
  analises/preparacao_qp4/comparar_rotulagens_piloto.py
../attackzoo-sbseg26/.venv/bin/python -B \
  analises/preparacao_qp4/auditar_comparacao_rotulagens_piloto.py
```

Os resultados normativos estão em `comparacao_rotulagens_piloto_v1.json` e
`resultado_auditoria_comparacao_rotulagens_piloto_v1.json`. A passagem para a
escala de desenvolvimento está autorizada pelos critérios congelados do piloto;
ela deve continuar limitada a `run01`--`run03`.
