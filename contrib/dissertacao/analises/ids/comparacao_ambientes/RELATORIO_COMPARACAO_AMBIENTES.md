# Avaliação do piloto: ambiente personalizado × upstream limpo

Data da avaliação: 1º de setembro de 2026.

## Conclusão executiva

A execução limpa terminou corretamente e é tecnicamente mais confiável como
base de contêineres: completou 36/36 tarefas sem avisos, não apresentou regras
duplicadas nem erros `Reporter::ERROR` e produziu aproximadamente 88% menos
dados de saída. O conjunto upstream genérico não contém a maior parte das
assinaturas específicas dos ataques do experimento; essa lacuna passa a ser um
resultado de cobertura da QP5, e não uma justificativa para importar regras.

O ambiente anterior apresenta a situação inversa. Ele demonstra sinais
semanticamente relacionados aos ataques em muito mais casos, mas contém
defeitos operacionais e forte redundância. Em 06/09, por decisão metodológica
autorizada pelo orientador, ele foi excluído da avaliação da dissertação por
pertencer ao projeto IoTEdu. O perfil `clean_upstream_v1` foi congelado como o
único ambiente de base da QP5; o perfil híbrido não será construído.

## Integridade e escopo

- Foram comparadas 72 tarefas: 12 ataques de `L1/run01` × 3 motores × 2
  perfis.
- Os dois perfis processaram exatamente os mesmos 12 PCAPs. A comparação
  validou SHA-256, tamanho e contagem de pacotes de cada fonte.
- O conjunto contém 650.830.943 bytes e 5.399.390 pacotes.
- As contagens declaradas em cada `report.json` foram confrontadas com os
  registros efetivamente presentes em `alert_fast.txt`, `fast.log` e
  `notice.log`; não houve divergências.
- Este é um piloto exploratório. A amostra não contém controles negativos e a
  classificação semântica abaixo foi feita após observar os resultados. Ela
  não constitui a matriz confirmatória da QP5.

O script `comparar_pilotos_ids.py` reproduz essas verificações e gera os CSVs e
o JSON deste diretório a partir das saídas brutas, que permanecem fora do Git.

## Resultado operacional

| Indicador | Ambiente personalizado | Upstream limpo |
|---|---:|---:|
| Tarefas aceitas | 36/36, 19 com avisos | 36/36, nenhuma com aviso |
| Tempo de parede | 451 s | 458 s |
| Soma dos tempos das tarefas | 441,763 s | 455,667 s |
| Artefatos contabilizados nos relatórios | 12.417.868.389 bytes | 1.495.819.679 bytes |
| Revisões duplicadas do Suricata | 48 ocorrências | 0 |
| `Reporter::ERROR` do Zeek | 680.752 | 0 |

O tempo total foi semelhante: o perfil limpo levou cerca de 3,1% mais tempo na
soma das tarefas. Essa proximidade esconde comportamentos diferentes por
motor:

| Motor | Personalizado: tempo / pico observado | Limpo: tempo / pico observado |
|---|---:|---:|
| Snort | 176,545 s / 125 MiB | 75,503 s / 193 MiB |
| Suricata | 192,368 s / 762 MiB | 350,835 s / 981 MiB |
| Zeek | 72,850 s / 2,73 GiB | 29,329 s / 1,37 GiB |

Os picos são amostras aproximadamente a cada segundo e podem subestimar o pico
real. O Suricata limpo apresentou mediana de 27,861 s por tarefa, contra 1,290
s no anterior, sobretudo pelo custo de carregar 52.691 regras ET Open a cada
PCAP. Já o Zeek limpo não carregou os detectores personalizados que geravam os
erros e o volume adicional de processamento.

## Alertas não equivalem a cobertura

O perfil limpo registrou 7.023.313 eventos. Destes, 7.022.642 (99,990%) eram
eventos de decoder ou diagnóstico; sobraram somente 671 candidatos a detecção.
Essa separação ainda não afirma que os 671 estão corretos — apenas evita somar
checksums inválidos, endereços de loopback, comprimentos anômalos e avisos de
captura como se fossem detecções do ataque.

| Motor | Registros personalizados | Registros limpos | Candidatos no limpo | Decoder/diagnóstico no limpo |
|---|---:|---:|---:|---:|
| Snort | 12.232.013 | 6.952.468 | 640 | 6.951.828 |
| Suricata | 7.579.887 | 70.842 | 31 | 70.811 |
| Zeek (`Notice`) | 39 | 3 | 0 | 3 |

No ambiente anterior, os 19,8 milhões de candidatos também não devem ser
interpretados como melhor resultado. A maior parte do volume vem de regras que
disparam por pacote e de regras sobrepostas. Apenas `net_ipv6_ra_flood`, por
exemplo, produziu duas assinaturas do Snort e duas do Suricata em milhões de
pacotes; `dos_udp_flood` acionou três regras semelhantes do Snort no mesmo
tráfego. Isso explica boa parte da diferença de 8,3 vezes no tamanho das
saídas.

## Leitura semântica exploratória

Legenda: **E** = assinatura/Notice específica ao fenômeno; **R** = evidência
relacionada, mas não específica; **N** = nenhuma evidência semântica útil;
**I** = inconclusivo pelo limite metodológico de camada 2. A ordem em cada
célula é Snort / Suricata / Zeek.

| Ataque | Personalizado | Upstream limpo | Observação principal |
|---|---|---|---|
| `bf_ssh` | E / E / E | N / N / N | O limpo viu anomalias, não força bruta. |
| `dos_syn_flood` | E / E / E | N / N / N | O limpo gerou decoder/checksum e cabeçalhos HTTP. |
| `dos_udp_flood` | E / E / N | N / N / N | As regras personalizadas disparam repetidamente por pacote. |
| `exf_dns_tunneling` | E / E / E | N / N / N | O limpo não sinalizou túnel DNS. |
| `iot_coap_response_fuzz` | E / E / N | N / N / N | O limpo registrou somente anomalias/diagnóstico. |
| `iot_mqtt_lwt_abuse` | E / E / R | N / N / N | O Zeek anterior sinalizou DoS genérico, não LWT. |
| `iot_xrce_dds_malformed_inject` | E / E / R | N / N / N | O Zeek anterior sinalizou porta fechada. |
| `iot_zenoh_pico_proto_fuzzer` | E / E / N | N / N / N | Nenhuma política upstream específica para Zenoh. |
| `net_arp_spoof` | N / N / R | I / N / N | O Snort recebeu Ethernet com MACs sintéticos. |
| `net_ipv6_ra_flood` | E / E / R | R / N / N | O Snort limpo viu RA anômalo, não caracterizou flood. |
| `recon_port_scanner_aggressive` | E / E / E | E / E / N | Único caso claramente coberto pelos dois rulesets. |
| `web_sql_injection` | R / E / E | R / N / N | Snort indicou scanner/arquivo; não SQLi diretamente. |

Há ainda disparos cruzados no perfil personalizado — por exemplo, regras de
HTTP DoS no tráfego DNS e SQL, e regras de SYN flood em outros ataques. Sem
PCAPs negativos e uma correspondência ataque→assinaturas congelada antes da
execução, não é possível estimar falsos positivos, precisão ou cobertura
quantitativa a partir deste piloto.

## Limitações da comparação

- O Snort limpo é 3.10.0.0 e o anterior é 3.9.7.0; parte da diferença pode ser
  atribuída à versão, não apenas à configuração.
- As regras e políticas têm objetivos diferentes: ET Open/comunidade/upstream
  no perfil limpo e detectores específicos no anterior. Trata-se de uma
  comparação de sensibilidade e sanidade de configuração, não de um ensaio
  controlado de superioridade entre IDSs.
- A conversão SLL2→Ethernet necessária ao Snort usa MACs sintéticos. Alertas de
  ARP ou incompatibilidade Ethernet/ARP nesse replay não sustentam conclusão de
  camada 2.
- `-k none` neutraliza rejeição por checksum durante replay, mas regras
  explícitas do decoder ainda podem registrar esses eventos. Eles foram
  separados dos candidatos a detecção.
- A telemetria de recursos é amostrada e algumas tarefas curtas terminaram sem
  amostra.

## Decisão metodológica vigente

1. usar exclusivamente as três bases upstream e o inventário imutável por
   digest de `clean_upstream_v1`;
2. tratar esta comparação apenas como piloto exploratório de escolha de
   ambiente, sem incorporar os números do perfil IoTEdu à matriz da QP5;
3. congelar previamente a correspondência ataque→assinaturas e separar
   detecção específica, detecção genérica relacionada, alerta não relacionado,
   visibilidade e decoder/diagnóstico;
4. usar a campanha benigna antes de interpretar falsos alertas;
5. criar do zero, no escopo da dissertação e apenas sobre `run01`–`run03`,
   eventuais regras da condição ajustada.
