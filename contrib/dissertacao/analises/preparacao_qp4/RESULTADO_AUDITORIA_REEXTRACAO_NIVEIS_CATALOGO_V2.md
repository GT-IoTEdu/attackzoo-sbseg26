# Resultado da auditoria das reextrações NTL L2/L3 — catálogo v2

## Decisão

As 90 reextrações NTLFlowLyzer dos níveis de desenvolvimento `L2` e `L3` foram
aprovadas integralmente. A auditoria independente concluiu 97 de 97
verificações, sem rejeições.

## Totais auditados

- 90 casos aprovados;
- 15.185.078 fluxos;
- 20.846.603.666 bytes de CSVs canônicos;
- 72 casos com suporte integral ao transporte declarado;
- 18 casos preservados como `tcp_subset_only`.

Todos os hashes de PCAPs, relatórios e partes CSV foram recalculados. Esquema,
cardinalidade, cobertura IPv4/TCP, conversão SLL2, configuração e código foram
conferidos independentemente.

## Proveniência

- plano de extensão: SHA-256
  `7057d0ea000a099d703147f8be89346c01b850e9d218bf932702de6bb9552e50`;
- inventário L2/L3: SHA-256
  `b0b460a0f29eef8c2d1a4ca936b2b8e404a1b1d3d7dcb618060933078a274149`;
- auditoria do inventário: SHA-256
  `9ab3d7dc87add521072d9b8432f57d30b6e98cdea883dba508d5584ca6068b5d`;
- resultado desta auditoria: SHA-256
  `a0fcc5008df70ebdc117e865d22b22d2ee1cd4aa5e7d8a4e27e1faeb86bb6aad`.

Os indicadores de acesso a validação e teste permaneceram falsos.

## Próxima etapa autorizada

O gate permite materializar as 378 tarefas adversariais `L2/L3` aplicando as 63
regras L1 congeladas sem recalibração. Os 189 controles benignos L1 auditados
serão reutilizados por referência. A seleção A2 permanece bloqueada até a
conclusão e aprovação dessa materialização.
