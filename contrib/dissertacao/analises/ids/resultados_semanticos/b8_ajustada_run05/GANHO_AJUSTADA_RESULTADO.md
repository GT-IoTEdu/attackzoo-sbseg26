# Ganho de cobertura da condição ajustada em `run05` — resultado

Executado em 2026-12-06, conforme o pré-registro `protocolo/criterio_ganho_ajustada_run05.md`, fixado antes
da aplicação. As regras B7 v1.1 estavam congeladas desde 08/11 (hashes conferidos pelo executor antes de
rodar). Nenhuma regra, limiar ou mapeamento foi alterado.

- Execução: `b8_ajustada_executar.py`. Foram 14 ataques × L0–L3 × `run04`/`run05` × três motores, ou seja,
  336 tarefas: 224 concluídas e 112 concluídas com avisos (o aviso habitual do Suricata), sem nenhuma falha.
  O bruto está em `execucoes/b8_ajustada_matriz/`.
- Análise: `b8_ajustada_analisar.py`. As saídas estão nesta pasta: `tarefas.csv`, `resumo.json` e os três
  `parse_*`.

## Resultado primário — `run05`, L1–L3 (126 tarefas)

| Condição | Tarefas detectadas | Cobertura | Ataques com detecção (de 14) | Snort / Suricata / Zeek |
|---|---:|---:|---:|---|
| Institucional (B5 publicado) | 29 | 23,0% | 4 | 6 / 11 / 12 |
| Só crédito B7 | 60 | 47,6% | 9 | 21 / 24 / 15 |
| **Ajustada (institucional ∪ B7)** | **69** | **54,8%** | **9** | 21 / 24 / 24 |

**Ganho:** +40 tarefas, ou +31,7 pontos percentuais sobre as 126, e +5 ataques: `php_lfi_enumeration`,
`web_dir_enumeration`, `dos_http_simple`, `net_arp_spoof` e `recon_port_scanner_tcp`.

**Especificidade:** a condição institucional tinha detecção específica em 3 tarefas e 1 ataque; a ajustada
tem em 60 tarefas e 9 ataques. Em 17 tarefas, uma detecção que era só genérica passou a ser específica.
Isso explica por que `bf_ssh`, `exf_dns_tunneling` e `iot_zenoh_pico_memory_exhaustion`, já detectados de
forma genérica, estavam entre as lacunas. O ganho neles é de especificidade, não de cobertura.

**Sensibilidade** (base institucional sem as assinaturas de presença, Etapa 4 ampliada): 26 → 66 tarefas,
o mesmo ganho de +40.

**Validação descritiva em `run04`:** institucional 27 → ajustada 69 (+42). O crédito B7 é idêntico ao de
`run05` (60 tarefas, 9 ataques).

### Por ataque (`run05`, L1–L3; tarefas detectadas de 9: institucional / B7 / ajustada)

| Ataque | Inst. | B7 | Ajust. | Observação |
|---|---:|---:|---:|---|
| php_lfi_enumeration | 0 | 9 | 9 | |
| web_dir_enumeration | 0 | 9 | 9 | |
| recon_port_scanner_tcp | 0 | 9 | 9 | |
| dos_http_simple | 0 | 6 | 6 | O *notice* Zeek do alvo não disparou; o Zeek disparou `B7_Web::Dir_Enumeration` (fora do alvo). |
| net_arp_spoof | 0 | 3 | 3 | Só o Zeek, por desenho (ARP não é expressável em Snort/Suricata). |
| bf_telnet | 5 | 6 | 9 | |
| bf_ssh | 9 | 6 | 9 | O ganho é de especificidade. |
| exf_dns_tunneling | 9 | 6 | 9 | O ganho é de especificidade. |
| iot_zenoh_pico_memory_exhaustion | 6 | 6 | 6 | |
| dos_http_slowloris | 0 | 0 | 0 | A política Slowloris não disparou; 9902001 (alvo `dos_http_simple`) disparou, mas não é creditada. |
| recon_port_scanner_os | 0 | 0 | 0 | As regras de fingerprint (9905002/3, `Port_Scan_OS`) não dispararam; as de varredura TCP dispararam, sem crédito. |
| net_dhcp_starvation | 0 | 0 | 0 | Nenhuma regra B7 disparou. |
| iot_xrce_dds_discovery_poison | 0 | 0 | 0 | O ataque é reativo e não foi acionado; não há tráfego de ataque (causa 1 do B6). |
| exf_icmp_tunnel | 0 | 0 | 0 | Sem regra por desenho: a perna ICMP fica fora da captura. |

As três regras que não dispararam no alvo (Slowloris, DHCP, fingerprint de SO) também não aparecem na
verificação de disparo do `B8_STATUS.md`, que listava apenas web, LFI, flood HTTP, XRCE, telnet, varredura
TCP e DNS.

## L0 (sem acionamento do ataque), `run05`

O crédito B7 aparece em 4 das 42 tarefas, todas de força bruta: `bf_ssh` e `bf_telnet` no Snort e no
Suricata. As regras de taxa de conexões disparam com o ferramental presente em L0. O institucional tem
3 tarefas creditadas em L0 nesse subconjunto. Como o próprio B8 registrou, L0 não serve de campanha
benigna, porque contém o ferramental do ataque. A especificidade das regras B7 continua medida nas
campanhas benignas (0 FP).

## Checagem de reprodução e variabilidade do Suricata

Os resultados da execução ajustada foram reprocessados com o mapeamento confirmatório v1, para conferir
se o crédito institucional reproduzia o B5. Isso aconteceu em 329 das 336 tarefas. As **7 divergências são
todas do Suricata** e vão nos dois sentidos: 3 deixam de ser detectadas e 4 passam a ser.

Para separar o efeito das regras B7, quatro tarefas foram re-executadas duas vezes **sem** as regras B7
(condição institucional pura). Em `bf_telnet__L3__run05`, a primeira re-execução detectou e a segunda não.
O Suricata, portanto, varia entre execuções idênticas nas tarefas que ficam no limiar (crédito de 0 ou 1
evento genérico), provavelmente por causa do processamento multithread e das regras de limiar.

O ganho acima usa o B5 publicado como base, então não é afetado. Na execução ajustada, a união calculada
dentro da própria execução coincide com a união B5 ∪ B7 em todas as tarefas.

Há uma implicação para o texto: a reprodução exata do B5 citada na dissertação foi uma **releitura**
das saídas, não uma re-execução dos motores. Re-executar o Suricata não é estritamente determinístico nos
casos de limiar.
