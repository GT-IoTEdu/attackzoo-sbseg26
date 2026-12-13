# Resultado da campanha benigna v1

## Decisão operacional

A campanha `benign_campaign_v1` foi concluída e aprovada pela auditoria. Ela
permanece metodologicamente independente do IoTEdu e não utilizou seus IDS,
regras, políticas ou imagens. Os artefatos podem seguir para a extração de
atributos prevista no protocolo v1.1.

## Evidências de conclusão

- 135 de 135 casos concluídos (nove serviços, três perfis e cinco repetições);
- 135 hashes SHA-256 de PCAP distintos;
- 31.404 pacotes e 5.844.886 bytes em PCAP;
- zero divergências de configuração, identidade, rótulo, imagem, hash ou
  relatório imutável de tentativa;
- escala observada entre perfis: 4.776 pacotes no perfil baixo, 9.548 no médio e
  17.080 no alto.

Os totais de tentativas foram 205, 390 e 700 nos perfis baixo, médio e alto,
respectivamente. A diferença em relação à razão nominal 1:2:4 decorre dos
clientes temporizados (SSH, Telnet, XRCE-DDS e Zenoh), cujo número de operações é
limitado também pela duração de cada operação.

MQTT e SSH registraram, respectivamente, 175 e 105 tentativas e nenhuma
autenticação bem-sucedida. Isso não invalida a captura: a carga benigna foi
executada e seus pacotes foram coletados, enquanto tentativas e sucessos são
mantidos como denominadores distintos. Essa característica deve ser preservada
na interpretação posterior, sem reclassificar falha de autenticação como ataque.

O relatório verificável está em `resultado_auditoria_campanha_v1.json`.

## Extração de atributos concluída

O controlador `extrair_atributos_benignos.py` executou 405 tarefas independentes
(135 PCAPs vezes TShark, Scapy e NTLFlowLyzer), com retomada por hash, escrita
atômica, manifesto do ambiente e relatório por caso. A auditoria integral foi
aprovada sem erros:

| Extrator | Casos concluídos | Vazios estruturais | Linhas | Esquema não vazio |
|---|---:|---:|---:|---:|
| TShark | 135 | 0 | 31.404 | 14 colunas |
| Scapy | 135 | 0 | 31.404 | 12 colunas |
| NTLFlowLyzer | 105 | 30 | 2.072 | 347 colunas |

Os 30 resultados `expected_empty` pertencem exclusivamente aos 15 casos CoAP e
aos 15 casos XRCE-DDS, cujas capturas não contêm TCP. Eles representam a
limitação protocolar esperada do NTLFlowLyzer e não falhas de captura ou
extração. TShark e Scapy preservaram a cardinalidade exata de um registro por
pacote nos 135 casos. Os três extratores apresentaram esquema não vazio uniforme
em toda sua respectiva trilha.

O relatório verificável da extração está em
`resultado_auditoria_atributos_v1.json`. Com isso, a coleta e a extração da
campanha benigna estão encerradas. A medição de vazão dos 36 replays dos IDSs e
a redação inicial do método também foram concluídas em 07/09; portanto, o marco
M1 e a T03 estão encerrados e a continuidade passa à preparação dos dados da
T04.
