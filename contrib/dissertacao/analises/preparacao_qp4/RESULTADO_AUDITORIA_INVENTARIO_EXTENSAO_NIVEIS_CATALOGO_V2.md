# Resultado da auditoria do inventário L2/L3 — catálogo v2

## Decisão

O inventário de fontes da extensão restritiva aos níveis de desenvolvimento
`L2` e `L3` foi aprovado integralmente. A auditoria independente terminou com
666 de 666 fontes físicas aprovadas, zero erros e 68.962.741.678 bytes
verificados.

## Proveniência congelada

- plano de extensão: SHA-256
  `7057d0ea000a099d703147f8be89346c01b850e9d218bf932702de6bb9552e50`;
- inventário: SHA-256
  `b0b460a0f29eef8c2d1a4ca936b2b8e404a1b1d3d7dcb618060933078a274149`;
- resultado da auditoria: SHA-256
  `9ab3d7dc87add521072d9b8432f57d30b6e98cdea883dba508d5584ca6068b5d`.

## Cobertura lógica

- 63 pares ataque--extrator;
- 378 casos ataque--extrator--nível--run;
- 288 fontes de atributos TShark/Scapy prontas;
- 90 casos NTLFlowLyzer que exigem reextração a partir dos PCAPs;
- 360 casos com suporte integral ao transporte declarado;
- 18 casos que devem permanecer interpretados como `tcp_subset_only`.

Somente `L2`, `L3` e `run01`--`run03` foram incluídos. Os indicadores de acesso
a validação e teste permaneceram falsos.

## Próxima etapa autorizada

O gate permite executar as 90 reextrações NTLFlowLyzer IPv4/TCP. O mecanismo
retomável, seu auditor independente e os comandos de terminal persistente estão
documentados em `README_EXTENSAO_NIVEIS_DESENVOLVIMENTO_CATALOGO_V2.md`. A
materialização das 378 tarefas L2/L3 permanece bloqueada até a conclusão e a
aprovação dessa auditoria de reextração.
