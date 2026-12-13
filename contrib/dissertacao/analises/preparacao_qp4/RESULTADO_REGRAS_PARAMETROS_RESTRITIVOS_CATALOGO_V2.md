# Resultado — regras e parâmetros restritivos do catálogo v2

## Resultado executivo

A caracterização de desenvolvimento foi concluída para os 63 pares
materializáveis de ataque e extrator. Todos satisfizeram os gates congelados e
foram registrados como `frozen`:

- 9 pares importados do piloto sem reseleção: três regras diretas de
  `dos_syn_flood` e seis limiares de `bf_ssh` e
  `recon_port_scanner_aggressive`;
- 9 regras diretas novas formalizadas para `dos_fin_flood`, `dos_psh_flood` e
  `dos_rst_flood` nos três extratores;
- 45 pares agregados novos caracterizados nos dez grupos métricos do plano.

Nenhum par precisou ser marcado como
`not_characterizable_under_frozen_plan`. Nenhuma observação de validação ou
teste foi aberta: somente `L1/run01`–`run03` e os controles benignos
correspondentes foram usados.

## Seleção agregada

Os seis pares herdados preservam a janela de 5 segundos e os limiares do
piloto. Nos 45 pares novos, a primeira janela candidata, de 1 segundo, já
satisfez simultaneamente:

1. zero janelas benignas positivas;
2. ao menos uma janela positiva em cada um dos três runs adversariais;
3. limiar inteiro igual ao máximo benigno observado mais um.

Por isso, janelas maiores não foram escolhidas. Limiares iguais a 1 nos grupos
sem ocorrência correspondente nos controles resultam diretamente de máximo
benigno zero mais um; não representam redução manual.

Cardinalidades por grupo:

| Grupo | Pares |
|---|---:|
| `direct_tcp_flag_signature` | 12 |
| `connection_attempt_burst` | 9 |
| `short_connection_activity` | 6 |
| `slow_connection_pressure` | 3 |
| `volumetric_packet_rate` | 8 |
| `fixed_size_datagram_flood` | 2 |
| `large_datagram_pressure` | 2 |
| `destination_host_diversity` | 2 |
| `destination_port_diversity` | 14 |
| `service_enumeration_burst` | 3 |
| `request_burst` | 2 |

## Gates das regras diretas novas

As nove regras exatas de FIN, PSH sem ACK e RST sem ACK tiveram zero
correspondências nos controles benignos e correspondências positivas em cada
run adversarial. As contagens completas por par e run constam no JSON de
resultado. Nenhum limiar de taxa foi acrescentado depois da observação dos
dados.

## Definições operacionais

- Conexão curta: conexão ou fluxo TCP iniciado na fase ativa e encerrado
  dentro da janela candidata, ou com duração não superior a ela.
- Pressão de conexões lentas: máximo de intervalos de conexão ou fluxo TCP
  simultaneamente sobrepostos à janela.
- Diversidade: máximo de destinos distintos por origem e janela.
- Endpoints SMB/RPC/NetBIOS: `UDP/137`, `UDP/138`, `TCP/139` e `TCP/445`.
- Datagrama IPv4 grande: comprimento capturado SLL2 de pelo menos 1220 bytes,
  equivalente a comprimento IP de pelo menos 1200 bytes nos captures sem tag
  usados nesta campanha.

## Limitações preservadas

As regras NTLFlowLyzer de `recon_port_scanner_aggressive`,
`recon_port_scanner_os` e `recon_smb_enum` têm interpretação obrigatória
`tcp_subset_only`. Elas não imputam UDP, ICMP, NBNS ou qualquer transporte
ausente.

Para ICMP, UDP, SNMP e reconhecimento de rede, o controle HTTP permanece um
proxy de transporte e endpoint, não um substituto de semântica benigna da
aplicação. Os controles MQTT e SSH incluem tentativas legítimas sem sucesso e
continuam classificados como benignos.

## Auditoria e integridade

O auditor independente aprovou 131 de 131 verificações. Foram conferidos:

- os 63 pares e as cardinalidades dos grupos;
- a partição exata em 9 importados, 9 diretos novos e 45 agregados novos;
- a preservação de significado dos nove pares do piloto;
- os gates de desenvolvimento das regras diretas;
- a regra máximo benigno mais um e a escolha da menor janela viável;
- 330 fontes físicas autorizadas e seus hashes;
- as três interpretações `tcp_subset_only`;
- a ausência de acesso a validação e teste protegido.

Artefatos:

- `regras_parametros_restritivos_catalogo_v2.json` — SHA-256
  `1e5cf3f0a19a8dcab50d93deedcc35eeb3e93029602deed931d0c2b8723188df`;
- `resultado_auditoria_regras_parametros_catalogo_v2.json` — SHA-256
  `093655eea00028fde8408ce152cb2c2946b3a72ec3226b615b89936c335a09cf`;
- `caracterizar_regras_parametros_catalogo_v2.py` — SHA-256
  `505e3881dfa5bb59df5fdef91b2af0303c52ea73a4f6f64a3cd14a58166ca6d1`;
- `auditar_regras_parametros_catalogo_v2.py` — SHA-256
  `134145c6f4956a1fb1f3e923d39b5e36dd4bf46976d9db46047397fc2d991085`.

Esta etapa produz somente regras, parâmetros e evidência de auditoria. Nenhum
Parquet ou rótulo restritivo foi materializado.
