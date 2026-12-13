# Resultado do smoke do mecanismo de preparação da QP6

## Escopo

Em 08/09/2026, o mecanismo do primeiro piloto foi validado em diretório
temporário, sem criar a execução canônica. A amostra continha sete ataques em
`L1/run01`, um por família, três controles benignos pareados por serviço e as
trilhas TShark e Scapy, totalizando 20 tarefas e 7,8 MiB de entrada CSV.

## Verificações aprovadas

- pré-validação dos 20 caminhos, cabeçalhos e metadados;
- escrita Parquet particionada e atômica em lotes;
- retomada por hash: duas tarefas completas foram reconhecidas e ignoradas;
- execução técnica das 20 tarefas, com 97.694 linhas preservadas;
- auditoria de hashes, cardinalidade, esquema e domínio dos rótulos: zero erros;
- remoção de timestamps absolutos, IPs, MACs e índices originais;
- acionamento forçado do guardrail de espaço livre, com código de saída 75;
- bloqueio estrutural a qualquer repetição diferente de `run01`.

## Aviso estrutural observado

A saída TShark preservou 282 quadros ARP elegíveis de `net_arp_spoof`. A saída
Scapy existente não representa ARP na coluna `l4` e, por isso, preservou as
22.951 linhas do caso para qualidade, mas marcou zero como elegíveis para a
análise supervisionada. O auditor registra essa situação como aviso de
indisponibilidade estrutural da trilha, sem imputar observações nem recorrer ao
resultado do outro extrator.

## Condição de passagem

O smoke aprovou o mecanismo, mas não substituiu a execução canônica. A condição
de passagem foi posteriormente cumprida em 08/09/2026: o código foi registrado
no Git, as 20 tarefas foram reexecutadas na saída canônica e
`resultado_auditoria_piloto_v1.json` foi persistido. O resultado efetivo está
documentado em `RESULTADO_PILOTO_PREPARACAO.md`; o esquema restritivo continua
pendente.
