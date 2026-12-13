# Resultado dos smoke tests do piloto offline dos IDSs

**Data:** 1º de setembro de 2026  
**Estado:** aprovado para execução desassistida do piloto; avisos conhecidos
devem permanecer visíveis no relatório final.

## Objetivo

Validar, antes das 36 tarefas do piloto, que o controlador:

1. encontra apenas PCAPs canônicos de `L1/run01`;
2. confere os IDs imutáveis das três imagens;
3. processa SLL2 diretamente quando o motor oferece suporte;
4. cria e apaga a conversão temporária exigida pelo Snort;
5. não aceita código de saída zero sem evidência de pacotes processados;
6. registra alertas, avisos, duração, hashes e telemetria disponível;
7. retoma uma execução sem repetir tarefas já concluídas.

## Casos executados

| Caso | Motor | Evidência de processamento | Resultado |
|---|---|---:|---|
| `bf_ssh/L1/run01` | Snort 3.9.7.0 | 1.194 pacotes; 199 alertas | Concluído |
| `bf_ssh/L1/run01` | Suricata 8.0.6 | 1.194 pacotes; 24 alertas | Concluído com aviso de 4 revisões duplicadas |
| `bf_ssh/L1/run01` | Zeek 8.2.2 | `conn.log`, `notice.log` e `ssh.log`; 3 Notices | Concluído |
| `iot_xrce_dds_malformed_inject/L1/run01` | Snort 3.9.7.0 | 249 pacotes; 21 alertas | Concluído |
| `iot_xrce_dds_malformed_inject/L1/run01` | Suricata 8.0.6 | 249 pacotes; 3 alertas | Concluído com aviso de 4 revisões duplicadas |
| `iot_xrce_dds_malformed_inject/L1/run01` | Zeek 8.2.2 | logs não diagnósticos; 2 Notices | Concluído com 39 `Reporter::ERROR` |

## Interpretação operacional

- O Snort da imagem congelada não possui codec para linktype 276. Com a cópia
  temporária SLL2 → Ethernet, processou todos os pacotes dos dois testes. A
  conversão usa MACs sintéticos e, portanto, não serve para confirmar semântica
  de camada 2. O PCAP original permanece somente para leitura.
- O Suricata processou SLL2 diretamente. A configuração carrega quatro pares em
  que uma assinatura de revisão mais nova substitui a anterior. O piloto pode
  prosseguir, mas esse aviso deve ser reconciliado antes de congelar os parsers
  e o mapeamento semântico da QP5.
- O Zeek processou SLL2 diretamente. No caso XRCE-DDS, a política
  `data-exfiltration-detector.zeek` tentou acessar `c$conn$orig_bytes` ausente em
  39 eventos. O motor retornou zero, mas o controlador detectou os registros e
  manteve a tarefa como `completed_with_warnings`.
- O replay é sequencial. Os smoke tests muito curtos geralmente terminaram
  antes de uma amostra de `docker stats`; no Zeek/XRCE-DDS foi observada uma
  amostra de aproximadamente 103 MiB e 40,43% de CPU. Esses valores não são
  estimativas de pico. Casos longos terão mais amostras.

## Retomada

A repetição do comando sobre a mesma saída ignorou as três tarefas concluídas e
reutilizou o inventário das fontes. Arquivos `pilot.lock` persistentes não
bloqueiam retomada após o processo terminar ou após reinício: a exclusão é
baseada em `flock`, não na mera existência do arquivo.

## Decisão

O controlador está apto para o piloto técnico de 12 PCAPs × 3 motores. Esse
piloto não acessa `run04` nem `run05`, não altera imagens ou fontes e não deve
ser interpretado como resultado confirmatório da QP5.
