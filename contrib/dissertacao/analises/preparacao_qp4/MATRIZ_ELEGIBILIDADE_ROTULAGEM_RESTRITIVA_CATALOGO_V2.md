# Matriz de elegibilidade da rotulagem restritiva — catálogo v2

- **Consolidada em:** 12/09/2026
- **Escopo:** 60 ataques × TShark, Scapy e NTLFlowLyzer
- **Unidade de decisão:** combinação ataque–extrator
- **Evidência observacional:** somente `L1/run01`–`run03`
- **SHA-256 do CSV:** `3fc3e90521cca3d968e1035e055d8795f2e4b66c7994bda8d98821e9414d51e1`

A matriz consolida as sete revisões familiares sem redefinir suas decisões. Nenhum limiar de agregação foi escolhido nesta etapa; `run04` permanece reservado à validação e `run05` ao teste final protegido.

## Síntese global

| Estado | Pares |
|---|---:|
| Direta (`eligible_direct`) | 12 |
| Após agregação (`eligible_after_aggregation`) | 48 |
| Parcial direta (`partial_protocol_direct`) | 0 |
| Parcial após reextração e agregação (`partial_protocol_after_reextraction_and_aggregation`) | 3 |
| Indisponível (`structurally_unavailable_current_schema`) | 117 |

**Total:** 180 pares.

## Decisões por extrator

| Extrator | Direta | Após agregação | Parcial direta | Parcial após reextração e agregação | Indisponível | Total |
|---|---:|---:|---:|---:|---:|---:|
| tshark | 4 | 20 | 0 | 0 | 36 | 60 |
| scapy | 4 | 20 | 0 | 0 | 36 | 60 |
| ntlflowlyzer | 4 | 8 | 0 | 3 | 45 | 60 |

## Decisões por família

| Família | Direta | Após agregação | Parcial direta | Parcial após reextração e agregação | Indisponível | Total |
|---|---:|---:|---:|---:|---:|---:|
| `remote_access_brute_force` | 0 | 6 | 0 | 0 | 0 | 6 |
| `denial_of_service_impact` | 12 | 10 | 0 | 0 | 2 | 24 |
| `exfiltration_tunneling` | 0 | 0 | 0 | 0 | 6 | 6 |
| `iot_protocol_attacks` | 0 | 14 | 0 | 0 | 49 | 63 |
| `network_interception_exploitation` | 0 | 0 | 0 | 0 | 24 | 24 |
| `web_application_attacks` | 0 | 0 | 0 | 0 | 30 | 30 |
| `reconnaissance_discovery` | 0 | 18 | 0 | 3 | 6 | 27 |

## Proveniência das revisões

| Família | Revisão | Auditoria | Pares |
|---|---|---|---:|
| `remote_access_brute_force` | `fc3ff808aed9513f040fd197ab7581a96f76f74dc461d10ff35332b7a5c45e96` | `33fad7496286e7dae659de810ff0b429fa09defe862c7ef6dd237ad4a9be6e64` | 6 |
| `denial_of_service_impact` | `ce9802b0ca6b48c2e3a86f3f91fc2bfe0f9dc52f99114bf4c61ad2de442ce342` | `8f8dae45581d34fc4e099154a78c88d6dadcaa79cc0b31183faaebdcd713d261` | 24 |
| `exfiltration_tunneling` | `bf2ab5b685abde26c3d18b2b76af3ad7f3f8a99ff21cab3fba5ab608cbffd778` | `ac67dada3f6c18d424e46f871b16bdca3eb2686bfce101b232ad8dad314fb58c` | 6 |
| `iot_protocol_attacks` | `824829a26ebea481283606c9cab3f4c2f5381467534dfa17f23fab7d61bfdca6` | `2472bfb2f567e77a94f3467fd0889004ca9b3f2d89b7f93cce3b406e447e002e` | 63 |
| `network_interception_exploitation` | `aa398053242b3d9ec11ad7a22329033c3bf0ec319a44b7c5af58f74cdb9cf2a4` | `cddb2829f0569040210eb2c0e7bc253ea8dc00465fdfd10caa27772098b0f619` | 24 |
| `web_application_attacks` | `7cf56b04f30f5fa569c4c556855719048388fa926a6ac4ed81aad1890c8df9f0` | `eeaf76689485fcd0424a074e9015ddaba1285b1ffa429cc7af84f07abca2f265` | 30 |
| `reconnaissance_discovery` | `96cd187ded2259db1c5c6c870f7a6f3b8f2ad15a8d5cde6af9d71da673625bae` | `45f9e3c6e4cdf40f9f7b7343a72a8770a91e0352db96b08d1a105878389f3673` | 27 |

Cada linha do CSV registra o arquivo decisório, a revisão familiar, sua auditoria e os arquivos de evidência associados. O manifesto preserva os hashes integrais desses artefatos e das entradas congeladas.

## Consequência metodológica

Somente pares elegíveis poderão seguir para a etapa de congelamento das regras e, quando necessário, dos limiares de agregação. Pares parciais devem manter explícita a cobertura de protocolo; pares indisponíveis não podem produzir rótulos restritivos sem nova versão e enriquecimento prévio.
