# Smoke test dos contêineres IDS limpos

**Data:** 1º de setembro de 2026

**Caso:** `iot_xrce_dds_malformed_inject/L1/run01`

**Entrada:** 249 pacotes, 36.351 bytes, `DLT_LINUX_SLL2`

## Resultado operacional

| Motor | Versão | Pacotes | Saída observada | Tempo | Estado |
|---|---:|---:|---|---:|---|
| Snort | 3.10.0.0 | 249 | 166 alertas internos de decoder | 0,821 s | Concluído |
| Suricata | 8.0.6 | 249 | 249 alertas de checksum UDP inválido | 27,580 s | Concluído |
| Zeek | 8.2.2 | 249 | 1 Notice de pouco tráfego; 0 `Reporter::ERROR` | 0,835 s | Concluído |

O Suricata observou até aproximadamente 856 MiB e 433% de CPU nas 13 amostras
de `docker stats`. A maior parte dos 27,58 segundos foi a inicialização das
52.691 regras habilitadas; esse custo será repetido para cada PCAP no executor
sequencial.

## Leitura semântica

- O Snort produziu 83 eventos `(decode) same src/dst IP` e 83 eventos
  `(decode) loopback IP`. São regras internas de decoder, não evidência
  suficiente de identificação semântica do ataque XRCE-DDS.
- Todos os 249 alertas do Suricata foram SID `2200075`, `SURICATA UDPv4 invalid
  checksum`. O evento descreve uma anomalia real do pacote, mas também não deve
  ser promovido automaticamente a detecção correta do ataque.
- O único Notice do Zeek foi `CaptureLoss::Too_Little_Traffic`. A imagem limpa
  não contém regra específica de XRCE-DDS e, principalmente, não reproduziu a
  falha `c$conn$orig_bytes` da política personalizada.

Logo, o teste aprova o funcionamento técnico dos contêineres, mas reforça a
separação definida no protocolo entre visibilidade/anomalia e detecção com
correspondência semântica.

## Comparação direta com a imagem anterior

No mesmo PCAP, o Zeek anterior registrou 39 `Reporter::ERROR`; o Zeek limpo
registrou zero. O Suricata limpo carregou uma única consolidação do ET Open com
zero aviso de revisão duplicada; o anterior emitia quatro avisos. O Snort limpo
continua necessitando da conversão temporária SLL2 → Ethernet, mas agora falha
explicitamente se a configuração ou o conjunto comunitário não puderem ser
carregados.
