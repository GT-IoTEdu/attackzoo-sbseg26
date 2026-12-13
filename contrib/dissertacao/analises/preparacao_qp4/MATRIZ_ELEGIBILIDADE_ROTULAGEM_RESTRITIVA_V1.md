# Matriz de elegibilidade da rotulagem restritiva — piloto v1

- **Congelada em:** 08/09/2026
- **Escopo:** sete ataques da amostra `qp4_preparation_pilot_run01_v1` ×
  TShark, Scapy e NTLFlowLyzer
- **Unidade de decisão:** combinação ataque–extrator
- **Arquivo tabular normativo:**
  `matriz_elegibilidade_rotulagem_restritiva_v1.csv`
- **Manifesto verificável:**
  `manifesto_matriz_rotulagem_restritiva_v1.json`

## Regra de decisão

A elegibilidade foi decidida a partir da definição do gerador, dos parâmetros
registrados no `meta.json`, dos esquemas efetivamente extraídos e das evidências
de qualidade existentes. Métricas de classificação, rankings ou desempenho no
teste reservado não foram utilizados.

Os estados são:

- **D — elegível diretamente:** a unidade atual contém direção e assinatura
  suficientes para aplicar uma regra determinística;
- **A — elegível após agregação:** os campos atuais são suficientes somente
  após agrupar pacotes ou fluxos; o limiar ainda deverá ser congelado usando
  apenas desenvolvimento;
- **P — parcial por protocolo:** somente uma parte declarada do ataque pode ser
  representada e exige reextração explicitamente parcial;
- **I — indisponível no esquema atual:** falta evidência semântica essencial ou
  o extrator não suporta o protocolo; porta, tempo e protocolo isolados não são
  promovidos artificialmente a assinatura restritiva.

## Evidência comum por extrator

| Extrator | Unidade | Evidência disponível | Limite principal |
|---|---|---|---|
| TShark | Quadro capturado | Timestamp, IPs, protocolo exibido, protocolo IP, portas TCP/UDP e flags TCP | Sem URI/conteúdo HTTP, campos DNS, campos MQTT ou campos ARP específicos |
| Scapy | Pacote interpretado | Timestamp, IPs, L4, portas e flags TCP | Sem decodificação de aplicação; ARP não aparece em `l4` no artefato atual |
| NTLFlowLyzer | Fluxo bidirecional | Endpoints, protocolo TCP, duração, volumes, contagens de pacotes e flags por direção | Somente casos IPv4/TCP elegíveis; sem semântica HTTP, DNS, MQTT ou camada 2 |

## Matriz consolidada

| Ataque | Extrator | Evidência produzida até agora | Evidência ainda necessária | Decisão |
|---|---|---|---|---|
| `recon_port_scanner_aggressive` | TShark | 10.528 quadros; 7.593 permissivos; endpoint, IP, TCP/UDP/ICMP, portas e flags | Padrão multiporta agregado; identificação Nmap não existe por quadro | **A** |
| `recon_port_scanner_aggressive` | Scapy | 10.528 pacotes; 7.576 permissivos; endpoint, L4, portas e flags | Padrão multiporta agregado; identificação Nmap não existe por pacote | **A** |
| `recon_port_scanner_aggressive` | NTLFlowLyzer | Matriz NTL classifica como parcial: somente TCP seria representável | Reextração do subconjunto TCP e agregação; UDP/ICMP permanecem ausentes | **P** |
| `net_arp_spoof` | TShark | 22.951 quadros preservados; 282 ARP permissivos | Opcode e endereços ARP; direção de enlace utilizável | **I** |
| `net_arp_spoof` | Scapy | 22.951 pacotes preservados; zero elegíveis | Representação ARP e seus campos semânticos | **I** |
| `net_arp_spoof` | NTLFlowLyzer | Ataque L2 declarado e registrado na matriz NTL | O extrator não representa ARP | **I** |
| `web_sql_injection` | TShark | 1.643 quadros; 871 permissivos; TCP/8080 e endpoints | Método, URI/query, corpo ou outro marcador de injeção SQL | **I** |
| `web_sql_injection` | Scapy | 1.643 pacotes; 871 permissivos; TCP/8080 e endpoints | Parser HTTP e conteúdo compatível com injeção | **I** |
| `web_sql_injection` | NTLFlowLyzer | 330 fluxos TCP; porta e estatísticas bidirecionais | Semântica HTTP/SQL; TCP/8080 isolado não prova injeção | **I** |
| `bf_ssh` | TShark | 1.194 quadros; 872 permissivos; TCP/2222, endpoints e SYN | Agrupamento de tentativas/conexões e limiar prévio | **A** |
| `bf_ssh` | Scapy | 1.194 pacotes; 872 permissivos; TCP/2222, endpoints e flags | Agrupamento de tentativas/conexões e limiar prévio | **A** |
| `bf_ssh` | NTLFlowLyzer | 190 fluxos; TCP/2222, duração, pacotes e flags | Agrupamento de fluxos iniciados pelo cliente e limiar prévio | **A** |
| `exf_dns_tunneling` | TShark | 5.138 quadros; 284 permissivos; UDP/53 e lista de resolvers | Nome consultado, direção DNS e evidência de subdomínio codificado | **I** |
| `exf_dns_tunneling` | Scapy | 5.138 pacotes; 284 permissivos; UDP/53 e endpoints | Parser DNS, nome consultado e marcador de resposta | **I** |
| `exf_dns_tunneling` | NTLFlowLyzer | UDP declarado; caso classificado como inelegível pela matriz NTL | O extrator não produziu fluxo UDP elegível nem semântica DNS | **I** |
| `dos_syn_flood` | TShark | 3.196 quadros; 2.308 permissivos; TCP/8080 e flags exatas | Nenhuma para a regra proposta: SYN `0x0002`, resposta `0x0012` | **D** |
| `dos_syn_flood` | Scapy | 3.196 pacotes; 2.308 permissivos; TCP/8080 e flags simbólicas | Nenhuma para a regra proposta: `S`, resposta `SA` | **D** |
| `dos_syn_flood` | NTLFlowLyzer | 1.555 fluxos; porta e contagens SYN/ACK por direção | Resposta não é linha separada; fica incorporada ao fluxo bidirecional | **D** |
| `iot_mqtt_lwt_abuse` | TShark | 3.409 quadros; 2.230 permissivos; TCP/1883 e indicação genérica MQTT | CONNECT, Will Flag, QoS/retain, tópico e payload LWT | **I** |
| `iot_mqtt_lwt_abuse` | Scapy | 3.409 pacotes; 2.230 permissivos; TCP/1883 | Decodificação MQTT e campos LWT | **I** |
| `iot_mqtt_lwt_abuse` | NTLFlowLyzer | 408 fluxos TCP/1883 com estatísticas bidirecionais | Semântica CONNECT/LWT; a porta isolada não prova abuso | **I** |

## Síntese das 21 combinações

| Estado | Combinações | Interpretação operacional |
|---|---:|---|
| D — direta | 3 | Implementar no piloto restritivo sem enriquecimento |
| A — após agregação | 5 | Definir unidade, janela e limiar apenas com desenvolvimento |
| P — parcial por protocolo | 1 | Reextrair e relatar explicitamente a cobertura parcial |
| I — indisponível | 12 | Não gerar rótulo restritivo com o esquema atual |

## Evidências congeladas

| Evidência | SHA-256 |
|---|---|
| `analises/dicionarios_atributos/esquemas_atributos.json` | `a97a8b2d374852de18ed5d043479a931ea1753e2d40b082ff95cfa0aff3a8c54` |
| `analises/ntlflowlyzer/matriz_elegibilidade.json` | `835db632206929fcdc19902ddf69eb2abab1cb8967f57e7c89df5cbccbee39f2` |
| `analises/preparacao_qp4/resultado_auditoria_piloto_v1.json` | `73e43ed529382074244aba830d73eea4ec98c1030e0a0091ca762896748525a1` |
| `analises/preparacao_qp4/amostra_piloto_run01_v1.json` | `bc19819852475453f5bd05483a6076eebfd078eb93bdeb2520a600cc0436aa49` |
| `protocolo/taxonomia_ataques.csv` | `d6259297e84a6dcbfecd388599625121fa53e61879afd2c035c8539e2b3d96fe` |

As declarações e implementações dos sete ataques pertencem ao checkout
AttackZoo `793f5d888901762831fe6e06696b96786e5211ab`. O escopo observado continua
limitado a `L1/run01` no piloto permissivo e a `L1/run01`–`run03` na matriz de
elegibilidade NTLFlowLyzer. `run04` e `run05` não foram usados para decidir esta
matriz.

## Consequência metodológica

A matriz congela elegibilidade, não os limiares das regras agregadas. Esse
passo subsequente foi concluído em 09/09/2026 e está versionado em
`limiares_agregados_restritivos_v1.json`, usando somente `run01`–`run03`.
Combinações marcadas como indisponíveis somente poderão mudar de estado após
enriquecimento explícito da extração, nova versão da matriz e justificativa
anterior à reexecução.
