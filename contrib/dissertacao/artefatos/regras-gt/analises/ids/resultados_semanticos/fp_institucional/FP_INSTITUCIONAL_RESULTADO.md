# Falso positivo do conjunto institucional — Etapas 1, 2 e 4 e T-Rex (resultado)

_Escrito para: autor, orientadores e GT-IoTEdu._ Protocolo pré-registrado em 2026-12-02:
`protocolo/criterio_fp_institucional.md`. Medição em 2026-12-02.

## Como foi medido
- **Condição:** a institucional do B5, idêntica: mesmo inventário (`ambiente_ids_institucional_clean_v1.json`),
  mesmas imagens (conferidas por digest), mesma linha de comando (`run_task`/`build_command` do B5), sem
  regras B7. Snort carrega as mesmas 235 regras; `HOME_NET`/`EXTERNAL_NET` = `any`, como no B5.
- **Capturas:** 135 benignas de aplicação (9 serviços × 3 perfis × 5 repetições; as mesmas do B8) e 9 de
  infraestrutura (ARP/DNS/DHCP × 3; as mesmas da FP_INFRA). Todas Ethernet; o Snort recebeu cópia byte a byte.
- **Execução:** 432/432 tarefas concluídas, 0 falhas (`execucoes/fp_institucional/`, fora do git).
- **Alerta pertinente** = evento não diagnóstico (mesmas `diagnostic_rules` do B5). Toda a captura é benigna.
- Scripts: `fp_institucional_coletar.py`, `fp_institucional_analisar.py`. Tabelas: `fp_casos_resumo.csv`,
  `fp_por_caso.csv`, `fp_por_assinatura.csv`, `fp_resumo.json`.

## P1 — Operação: o conjunto institucional dispara em tráfego benigno

**90 das 135 capturas benignas de aplicação (67%) geram ao menos um alerta institucional; 0 das 9 de
infraestrutura.** Em carga leve (baixo + médio), 50 de 90 casos (56%).

| Serviço | Baixo | Médio | Alto |
|---|---|---|---|
| CoAP | 5/5 | 5/5 | 5/5 |
| MQTT | 5/5 | 5/5 | 5/5 |
| SMB | 5/5 | 5/5 | 5/5 |
| SSH | 5/5 | 5/5 | 5/5 |
| Telnet | 0/5 | 5/5 | 5/5 |
| XRCE-DDS | 0/5 | 5/5 | 5/5 |
| HTTP | 0/5 | 0/5 | 5/5 |
| HTTPS | 0/5 | 0/5 | 5/5 |
| Zenoh | 0/5 | 0/5 | 0/5 |

Casos com alerta em qualquer motor. Infraestrutura (ARP, DNS por consulta direta, DHCP): 0/9.

- **47 assinaturas disparam** (Snort 15, Suricata 18, Zeek 14). Pelos limiares pré-registrados (os do B8),
  **todas as 47 são FP sistemático**: 30 disparam já nos perfis baixo ou médio, e as 17 restantes só no alto
  (todas com ≥ 3/5 repetições ou Y > 5/min).
- Intensidade: Y máximo de 3 a 2.161 alertas/min; várias regras disparam **por pacote** (~300 alertas/min em
  CoAP e MQTT com carga leve).
- **Contraste:** sobre as mesmas 144 capturas, as 25 assinaturas e políticas novas (B7) não geraram falso
  positivo (B8 e FP_INFRA).

### Mecanismo (das regras, não do tráfego)
As regras que disparam em carga leve casam a **presença de tráfego legítimo do serviço**, sem limiar ou com
limiar abaixo do uso normal. Exemplos, descritos pelo efeito (o texto das regras do GT é privado e foi omitido
nesta versão publicada):
- `1:1005203` "COAP RESOURCE EXHAUSTION": casa todo GET CoAP acima de nove bytes.
- `1:9220044` "Port Scanner Vuln - SSH banner grab": casa toda conexão SSH, pelo identificador de versão que todo
  cliente envia.
- `1:9220048` "SMB probe": casa todo início de conexão SMB.
- `1:1000201` "Possível SMB Enumeration": dispara numa sessão SMB normal.
- Zeek `BruteForce::SSH_Brute_Force` e `Successful_After_Failures`: disparam com poucos logins legítimos (a
  negociação de métodos de autenticação do SSH é contada como tentativa falha).

## P2 — Cobertura: todas as 47 assinaturas são creditáveis no B5

As 47 constam do mapeamento confirmatório v1 como detecção específica ou genérica de 13 ataques
(`bf_ssh`, `bf_telnet`, `dos_psh_flood`, `dos_syn_flood`, `iot_coap_get_flood`,
`iot_coap_resource_exhaustion`, `iot_mqtt_bruteforce`, `iot_mqtt_lwt_abuse`, `iot_mqtt_publisher`,
`iot_xrce_dds_session_hijack`, `recon_port_scanner_aggressive`, `recon_port_scanner_vuln`, `recon_smb_enum`).
**Gatilho da Etapa 4 acionado** (protocolo §8). Como todas são sistemáticas, as variantes 1 e 2 coincidem.

Antes da releitura, o dimensionamento a partir do CSV do B5 previa a cobertura entre 36,2% e 43,9%.

### Etapa 4 — cobertura recalculada (02/12)
Script `fp_institucional_etapa4.py`; saídas `etapa4_*.csv` e `etapa4_resumo.json`. Foram relidas, com a mesma
`process_task` do B5 (janela + *endpoint* + L2-aware), as 520 tarefas dos 26 pares (ataque, motor) afetados.
**Checagem de integridade:** com o mapeamento original, as 520 reproduzem **exatamente** o
`cobertura_por_tarefa.csv` publicado. As variantes 1 e 2 coincidem (todas as 47 são sistemáticas).

| | B5 publicado | Sem as 47 assinaturas |
|---|---|---|
| Cobertura confirmatória (3.600 tarefas) | **48,9%** (1.760) | **40,6%** (1.463) |
| Específicas / genéricas | 800 / 960 | 781 / 682 |
| Snort / Suricata / Zeek | 44,6 / 52,0 / 50,1% | 37,9 / 43,5 / 40,5% |
| Ataques detectados (de 60) | 43 | 39 |
| Ataques detectados em L0 / L1 / L2 / L3 | 12 / 43 / 43 / 43 | 5 / 38 / 39 / 39 |
| Casos detectados em L0 (qualquer motor, de 300) | 58 | 22 |

- **Deixam de ser detectados** (toda a detecção vinha de assinaturas que disparam em benigno):
  `iot_coap_resource_exhaustion`, `iot_mqtt_bruteforce`, `iot_mqtt_publisher`, `recon_smb_enum`.
- **Perdem parte:** `bf_telnet` 26→6 tarefas (de 60), `iot_xrce_dds_session_hijack` 35→15, `dos_syn_flood`
  50→31, `iot_mqtt_lwt_abuse` 60→45, `recon_port_scanner_aggressive` 48→45. Inalterados: `bf_ssh`,
  `dos_psh_flood`, `iot_coap_get_flood`, `recon_port_scanner_vuln` (têm assinaturas limpas que também disparam).
- **Por família:** IoT 66,7→51,2%; reconhecimento 42,2→30,6%; força bruta 67,5→50,8%; DoS 47,1→43,1%;
  web 40,0%, exfiltração 37,5% e interceptação de rede (camada 2) 20,8% sem mudança.
- **Independência de intensidade:** praticamente preservada (38/39/39 ataques em L1/L2/L3). A única diferença é
  `bf_telnet`, que sem a política Zeek genérica fica com detecções residuais (2 tarefas em L0, L2 e L3; 0 em L1).
- **L0 cai mais que os demais níveis** (58→22 casos; 12→5 ataques): parte do que o B5 detectava em L0 era a
  presença de tráfego do serviço gerada pelo ferramental, não o ataque.

## Etapa 2 — DNS exposto ao sensor (Adendo A do protocolo, 02/12)
Superfície pré-registrada: a campanha de aplicação gerada de novo com resolvedor local na `docker0`, servidores com
o resolvedor de um *pod* (busca `*.cluster.local`, `ndots:5`) e DNS na captura (135 casos), mais DNS de
infraestrutura estendido (6 casos: consultas reversas e expansão de domínio de busca de *pod*). Execução: 405 + 18
tarefas institucionais e 141 capturas com as regras novas, 0 falhas. Saídas `etapa2_*`. Um ambiente Python isolado
(PyYAML 6.0.3, fixado no `requirements.txt`) foi usado para o orquestrador, sem alterar o `.venv` auditado.

- **Quem faz DNS:** só o servidor Telnet, com uma consulta reversa por conexão
  (`4.0.17.172.in-addr.arpa`) — o comportamento observado no *cluster*. Os outros 8 serviços não consultam.
- **Comparação pareada com a Etapa 1:** a única mudança é Telnet/baixo, 0/5 → 5/5. Os demais 26 pares
  serviço/perfil repetem exatamente o padrão da Etapa 1 numa campanha regenerada (reprodutibilidade da Etapa 1).
  Aplicação: 90 → 95 de 135 casos com alerta institucional.
- **Profundidade de subdomínio** (`1:1000039` Snort, `1:1000019` Suricata; não creditáveis): disparam em **todas**
  as consultas reversas — 15/15 casos de Telnet (qualquer perfil), 3/3 `dns_ptr`, 3/3 `dns_search`. Expectativa
  A.6 confirmada. É o FP do *cluster*, reproduzido localmente.
- **Regras de taxa de DNS** (creditáveis): `1:1000033` (alto volume) e `1:1000045` (taxa de NXDOMAIN) no Snort,
  `1:1000015` (taxa de consultas) no Suricata, `DNSTunneling::DNS_Excessive_NXDOMAIN` e a política transversal
  `DDoS::DoS_Attack_Detected` no Zeek (alvo: o resolvedor, porta 53). Disparam **só** em `dns_search` (3/3): com
  `ndots:5`, cada resolução vira ~9 consultas, a maioria NXDOMAIN. **Ressalva:** dependem da cadência de resolução
  pré-registrada (uma resolução a cada ~0,7 s); as de profundidade não dependem.
- **Inteligência de ameaças do Zeek** (`Malicious_Domain_Hit`, não creditável): marca `example.com` — domínio
  reservado para documentação (RFC 2606) — como indicador malicioso.
- **Regras novas (B7):** **0 disparos nas 141 capturas**; a `9906001` não dispara com consultas reversas nem com
  expansão de busca (expectativa A.6 confirmada).

### Etapa 4 reaplicada (Adendo A.8)
Surgiram 5 assinaturas creditáveis novas → Etapa 4 refeita com o conjunto das Etapas 1 e 2
(`etapa4_ampliada_*`): 820 tarefas relidas de 41 pares; **reprodução do B5 exata**.

| | B5 | Sem FP da Etapa 1 (47) | Sem FP das Etapas 1 e 2 |
|---|---|---|---|
| Cobertura (3.600 tarefas) | 48,9% | 40,6% | **40,1%** (1.442) |
| Snort / Suricata / Zeek | 44,6 / 52,0 / 50,1% | 37,9 / 43,5 / 40,5% | 37,9 / 43,5 / 38,8% |
| Ataques detectados | 43 | 39 | 39 |
| Casos detectados em L0 (de 300) | 58 | 22 | 7 |

A diferença da Etapa 2 vem da política transversal de DoS do Zeek: `dos_icmp_flood` 41→30,
`net_ipv6_ns_flood` e `net_ipv6_ra_flood` 50→45 tarefas detectadas. As regras de taxa de DNS não alteram a
cobertura de `exf_dns_tunneling` (exfiltração segue em 37,5%). Por família: DoS 47,1→40,8%; interceptação de rede
20,8→18,8%; as demais como na Etapa 4.

## T-Rex SFR — tráfego corporativo padronizado (Adendo B do protocolo, 04/12)
- **Capturas:** `attackzoo-sbseg26/gerar_benigno_trex.py` (T-Rex v2.41, `bp-sim-64`, perfil `cap2/sfr.yaml`, 15
  modelos; cps ×0,001/0,01/0,1; 60 s): baixo 21 mil pacotes/11 MB/61 s; médio 183 mil/82 MB/76 s; alto 1,8 M/796
  MB/83 s. Coleta institucional `fp_institucional_coletar.py --only trex` (9/9 tarefas); B7 `fp_etapa2_b7.py
  --origem trex`. Tabelas `trex_*`.
- **Institucional: X = 3/3 escalas.** Pertinentes: baixo Zeek 22; médio Snort 36.450 + Zeek 191; alto Snort
  436.803 + Zeek 1.731; Suricata 0 em todas.

| Motor | Assinatura | Escalas | Ymax/min | Mapeada a | Nova vs Etapas 1–2 |
|---|---|---|---|---|---|
| Zeek | `PSHFlood::PSH_ACK_Flood` | 3/3 | 581,9 | `dos_psh_flood` | não |
| Zeek | `PSHFlood::PSH_Flood_High_Rate` | 3/3 | 581,9 | `dos_psh_flood` | não |
| Snort | `1:1000072` UDP Flood (porta alta, pacotes pequenos) | médio, alto | 316.159 | `dos_udp_flood` | **sim** |
| Zeek | `PSHFlood::PSH_Flood_Small_Payload` | médio, alto | 21,7 | `dos_psh_flood` | **sim** |
| Zeek | `BruteForce::Generic_Brute_Force` (:443) | alto | 21,7 | `bf_telnet` | não |
| Zeek | `PSHFlood::PSH_Flood_Web_Server` | alto | 45,6 | `dos_psh_flood` | não |

- Todas creditáveis e **sistemáticas** pelo B.3 (as duas só-alto têm Y > 5/min). Nenhum disparo na porta 53.
- **Mecanismo:** as regras PSH do Zeek contam 200 pacotes com PSH por origem em 5 s; o gerador usa 255 endereços
  de cliente. A `1:1000072` dispara nos fluxos UDP de pacotes pequenos: 237.031 dos 473.253 alertas (50%) em
  UDP:10000, uma chamada de voz RTP (G.729, PT 18) do modelo de voz.
- **Etapa 4 reaplicada (B.4, variante adicional; `etapa4_trex_*`):** 57 assinaturas retiradas (55 + 2), 840
  tarefas relidas de 42 pares (novo par: `dos_udp_flood` × Snort); **reprodução do B5 exata**. Cobertura
  **inalterada: 1.442/3.600 (40,1%)**, 39 ataques, L0 7/300. Nas 15 tarefas de `dos_udp_flood` × Snort detectadas, a
  `1:1000072` responde por ~1/3 dos alertas e as demais assinaturas do Snort mantêm a detecção.
- **Regras novas (B7): 0 disparos nas 3 escalas.**
- **Ressalvas (B.5):** tráfego sintético reproduzido de modelos de 2018, endereços fixos (16/8, 48/8), não pareado,
  sem protocolos IoT do catálogo; uma captura por escala (gerador determinístico).

## Leitura
- O conjunto institucional não é "preciso" no sentido operacional: em 6 dos 9 serviços, carga legítima leve
  dispara alertas. Parte da cobertura confirmatória do B5 — 297 das 1.760 detecções (17%), e 4 ataques
  inteiros — mede **presença de tráfego do serviço**, e não o comportamento do ataque. É o lado da regra do mesmo problema de trivialidade que a frente C encontrou no
  aprendizado de máquina (porta de serviço, tamanho do quadro): as limitações espelhadas do D1 ficam mais
  simétricas do que o texto atual descreve.
- O resultado reforça a contribuição do B7/B8: regras escritas com regressão contra benigno chegaram a zero FP
  sobre as mesmas capturas.
- Nada foi alterado: regras, mapeamento e resultados de B5/B8 permanecem; isto é medição complementar.

## Ressalvas
- Tráfego benigno controlado (cliente `client-super`, 9 serviços, perfis fixos), não tráfego de produção.
- Rede de laboratório: cliente e servidor na mesma sub-rede; com `HOME_NET`/`EXTERNAL_NET` = `any` (configuração
  do GT), regras "externo → interno" valem para qualquer par. Uma configuração com `HOME_NET` restrito mudaria
  parte dos disparos, mas não é a condição avaliada no B5.
- Etapa 1 sem DNS na captura (filtro por porta do serviço); a Etapa 2 cobre esse caso.
- As regras de taxa de DNS da Etapa 2 dependem da cadência de resolução escolhida; a cobertura muda pouco com
  elas (40,6% → 40,1%), então a conclusão não depende dessa escolha.

## Próximos passos
Checklist mantido no topo da Seção 1b de `PLANO_DE_TRABALHO.md` (fonte da verdade): apresentar aos
orientadores antes de reescrever a QP5; Etapa 2 (DNS exposto, com adendo ao protocolo antes da coleta); Etapa 3
opcional (tráfego de fundo do MENTORED); texto (Caps. 7 e 8, resumo/abstract); relatório ao GT-IoTEdu.
