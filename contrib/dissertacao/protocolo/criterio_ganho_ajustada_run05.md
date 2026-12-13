# Ganho de cobertura da condição ajustada em `run05` (PRÉ-REGISTRO)

Fixado em 2026-12-06, **antes** de aplicar as regras novas (B7) a `run04`/`run05`.
Cumpre a entrega prometida no Cap. 6 ("avaliação protegida em `run05`", 6_proposta.tex:752–754;
"quanto uma condição ajustada aumenta essa cobertura", 6_proposta.tex:424–426) e no protocolo
analítico v1.1 (§10.3: "congelados e aplicados uma vez à `run05` e à campanha benigna").
A parte benigna (especificidade) já foi feita no B8; este registro trata só da cobertura.

## Objeto congelado
- Regras e políticas B7 v1.1, congeladas em 2026-11-08 (`analises/ids/b7_regras_novas/MANIFESTO_B7.json`,
  hash agregado `d942717a42f3e6de411f8c39f4e9509d1332be1eac2eacc146da143709f82f71`; hashes por
  arquivo conferidos em 2026-12-06, sem divergência).
- Motores e imagens da condição institucional (`ambiente_ids_institucional_clean_v1.json`).
- **Nenhuma regra, política, limiar ou mapeamento será alterado em função do resultado.**
  Como a janela de correção pós-`run04` já não se aplica (congelamento de 06/12), `run04` é
  processada apenas como validação descritiva.

## Condição ajustada
Institucional + B7: as imagens institucionais com as regras B7 acrescentadas (Suricata `-s`,
Snort `-R`, Zeek com as cinco políticas `.zeek` do B7 após `local.zeek`). A cobertura da condição
ajustada é a **união**, por tarefa, do desfecho institucional confirmatório (B5, já medido) com o
crédito das regras B7. Assim, o ganho é atribuível só às regras novas, mesmo que o carregamento
conjunto altere algo nas regras institucionais. Isso também será verificado: o crédito institucional
recalculado nesta execução deve reproduzir o B5 nas mesmas tarefas; qualquer divergência será relatada.

## Atribuição das regras B7 (definida pelo desenho das regras, não pelo resultado)
Cada assinatura ou *notice* B7 é creditada como `specific_detection` **somente** ao ataque-alvo
declarado no `README_B7.md` e nos comentários das regras, com a mesma janela temporal e o mesmo
critério de *endpoint* do parser confirmatório (`parsear_matriz_semantica.py`):

| Ataque-alvo | Snort/Suricata (SID) | Zeek (*notice*) |
|---|---|---|
| php_lfi_enumeration | 9901001, 9901002 | B7_Web::LFI_Attempt |
| web_dir_enumeration | 9901003, 9901004 | B7_Web::Dir_Enumeration |
| dos_http_simple | 9902001 | B7_DoS::HTTP_Conn_Flood |
| dos_http_slowloris | — | B7_DoS::Slowloris |
| net_arp_spoof | — | B7_Net::ARP_Spoof |
| net_dhcp_starvation | 9903001 | B7_Net::DHCP_Starvation |
| iot_xrce_dds_discovery_poison | 9904001 | B7_IoT::XRCE_Discovery_Poison |
| iot_zenoh_pico_memory_exhaustion | 9904002, 9904003 | B7_IoT::Zenoh_Memory_Exhaustion |
| recon_port_scanner_tcp | 9905001 | B7_Recon::Port_Scan_TCP |
| recon_port_scanner_os | 9905002, 9905003 | B7_Recon::Port_Scan_OS |
| exf_dns_tunneling | 9906001 | — |
| exf_icmp_tunnel | — (sem regra: perna ICMP fora da captura) | — |
| bf_ssh | 9907001 | — |
| bf_telnet | 9907002 | — |

## Medidas
Universo primário: os 14 ataques × `run05` × níveis L1–L3 × três motores = **126 tarefas**.

1. **Primária:** tarefas com detecção nas condições institucional e ajustada, e o ganho (diferença
   absoluta em tarefas e em pontos percentuais sobre 126).
2. Ataques com alguma detecção, dos 14, nas duas condições (mesmo critério do Cap. 7: ao menos uma
   tarefa creditada).
3. Por motor e por ataque.
4. L0 (sem acionamento do ataque) relatado à parte: crédito em L0 indica alerta sem ataque.
5. **Sensibilidade:** a mesma comparação com a base institucional sem as assinaturas de presença
   (Etapa 4 ampliada, 40,1%), se o desfecho por tarefa estiver disponível.
6. `run04`: as mesmas medidas, como validação descritiva.

## Saídas
`analises/ids/execucoes/b8_ajustada_matriz/` (bruto, não versionado);
`analises/ids/resultados_semanticos/b8_ajustada_run05/` (compacto) e `GANHO_AJUSTADA_RESULTADO.md`.
