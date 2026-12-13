# Resultado do smoke test da campanha benigna

**Data:** 6 de setembro de 2026

**Escopo final:** nove serviços × perfil baixo × `run01`.

## Resultado final

O smoke `benign_smoke_final_v1`, executado com o mesmo ID de imagem cliente
congelado para a campanha integral, concluiu 9/9 casos e passou integralmente no
auditor:

- 948 pacotes e 177.032 bytes de PCAP;
- nove hashes de PCAP distintos;
- zero erro de integridade ou execução;
- HTTP, HTTPS, SMB e CoAP: 5/5 sucessos;
- Telnet, XRCE-DDS e Zenoh: 4/4 sucessos;
- SSH: 4 tentativas e zero autenticação bem-sucedida;
- MQTT: 5 tentativas e zero conexões autorizadas.

SSH e MQTT representam tentativas benignas sem sucesso. Elas são preservadas e
reportadas separadamente, conforme o protocolo, e não são apresentadas como
uso legítimo bem-sucedido.

## Falha encontrada e correção

O primeiro smoke revelou que o pacote `libcoap3-bin` não fornece o executável
genérico `coap-client`. Ao usar uma variante moderna, o servidor experimental
encerrava ao receber a opção CoAP `Request-Tag` (292), não suportada por seu
parser. O `client-super` passou a gerar diretamente um GET CoAP mínimo para
`/sensors`, compatível com o alvo. A validação final obteve 5/5 respostas e o
servidor permaneceu ativo.

## Decisão

O ambiente foi considerado apto para a campanha integral. A execução retomável
dos 135 casos foi iniciada após este aceite.
