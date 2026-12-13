# Avaliação do NTLFlowLyzer

Esta avaliação diagnostica por que o NTLFlowLyzer não produziu fluxos para a campanha canônica `all_5runs_4levels`. Ela pertence ao repositório da dissertação e usa os artefatos do AttackZoo somente para leitura.

## Hipótese verificada

Os PCAPs foram capturados na interface Linux `any` com encapsulamento `DLT_LINUX_SLL2` (Linux cooked-mode v2). O NTLFlowLyzer 0.1.0 interpreta cada quadro diretamente como Ethernet por meio de `dpkt.ethernet.Ethernet`, fazendo com que pacotes IPv4 válidos não sejam reconhecidos. Além disso, essa versão do extrator cria fluxos apenas para IPv4/TCP.

O avaliador converte apenas o cabeçalho de enlace para Ethernet em um diretório temporário, preserva timestamps e conteúdo IP, usa endereços MAC sintéticos sem significado analítico e executa o NTLFlowLyzer sobre a cópia. Os PCAPs e CSVs originais não são modificados.

O pacote é invocado por `python -m NTLFlowLyzer`. Isso evita depender do lançador da virtualenv, cujo *shebang* ainda contém o caminho absoluto da localização anterior do repositório. O avaliador também acrescenta explicitamente ao `PYTHONPATH` a cópia local fixada em `../attackzoo-sbseg26/NTLFlowLyzer` e registra o hash do código Python. Assim, a reexecução não depende de o pacote continuar registrado na virtualenv.

## Execução

```bash
python3 analises/ntlflowlyzer/avaliar_ntlflowlyzer.py --overwrite
```

A amostra padrão usa `L1/run01` de seis ataques com tráfego TCP, UDP e ICMP. Ataques específicos podem ser escolhidos repetindo `--attack`:

```bash
python3 analises/ntlflowlyzer/avaliar_ntlflowlyzer.py \
  --attack bf_ssh \
  --attack iot_coap_get_flood \
  --level L1 \
  --run-id run01 \
  --overwrite
```

O relatório resultante é salvo em `analises/ntlflowlyzer/resultado_piloto.json`. Arquivos Ethernet intermediários, configurações e CSVs extraídos são temporários e removidos ao final da execução.

## Resultados de 21/08/2026

A varredura dos cabeçalhos confirmou 1.200 de 1.200 PCAPs legíveis, todos com link-layer `DLT_LINUX_SLL2` (276) e precisão de microssegundos. O piloto utilizou NTLFlowLyzer 0.1.0, dpkt 1.9.8 e os casos `L1/run01` abaixo.

| Ataque | Perfil de pacotes relevante | Fluxos produzidos | Interpretação |
|---|---:|---:|---|
| `bf_ssh` | 1.194 TCP | 190 | Fluxos TCP recuperados após a conversão SLL2 |
| `dos_udp_flood` | 1.595.612 UDP e 1.580 TCP | 316 | Somente o subconjunto TCP foi representado |
| `iot_coap_get_flood` | 12.474 UDP | 0 | Ausência esperada de fluxos por não haver TCP |
| `iot_mqtt_publisher` | 32.416 TCP | 4.312 | Fluxos TCP recuperados após a conversão SLL2 |
| `recon_ping_sweep` | captura mista com TCP, UDP e ICMP | 622 | Somente o subconjunto TCP foi representado |
| `web_https_heartbleed` | 4.030 TCP | 279 | Fluxos TCP recuperados após a conversão SLL2 |

O diagnóstico sustenta três conclusões:

1. os CSVs vazios da campanha original resultam da incompatibilidade do parser com SLL2, não de corrupção generalizada dos PCAPs;
2. a conversão temporária recupera a trilha NTLFlowLyzer para tráfego IPv4/TCP;
3. um CSV não vazio em captura mista não significa que o protocolo adversarial UDP/ICMP foi representado.

Não se recomenda reextrair os 1.200 casos indiscriminadamente. A trilha NTLFlowLyzer deve ser restrita aos casos IPv4/TCP ou apresentada explicitamente como uma representação parcial.

## Matriz de elegibilidade

O catálogo completo foi classificado a partir do protocolo adversarial definido na implementação de cada ataque e validado com os dados da fase de ataque em `L1/run01`, `run02` e `run03`. Os conjuntos `run04` e `run05` não foram acessados nessa etapa.

| Classe | Ataques | Uso recomendado |
|---|---:|---|
| Elegível IPv4/TCP | 23 | Incluir no próximo piloto de reextração |
| Representação parcial | 4 | Exigir filtro e interpretação específicos antes da reextração |
| Não elegível | 33 | Manter somente nas trilhas TShark e Scapy |

A matriz não possui casos pendentes de revisão manual. Três exceções observacionais estão documentadas: o filtro BPF de `exf_icmp_tunnel` não preservou o ICMP externo, e os quadros STP esperados em `net_stp_conf_flood` e `net_stp_tcn_flood` não apareceram nas três execuções de desenvolvimento. Essas exceções não alteram a classificação, que permanece fundamentada no protocolo produzido pelo ataque.

Os resultados legíveis estão em `MATRIZ_ELEGIBILIDADE.md`; `matriz_elegibilidade.csv` e `matriz_elegibilidade.json` preservam os dados estruturados. A classificação é reproduzida por `classificar_elegibilidade.py`, com as decisões auditáveis em `regras_protocolos.json`.

```bash
python3 analises/ntlflowlyzer/classificar_elegibilidade.py \
  --workers 8 \
  --overwrite
```

## Piloto estratificado dos elegíveis

O piloto subsequente avaliou 12 PCAPs de `L1/run01`, selecionados entre os 23 ataques elegíveis para cobrir força bruta, DoS, MQTT, reconhecimento TCP e ataques web. Todos os casos produziram fluxos: 2.586.702 pacotes IPv4/TCP resultaram em 90.916 fluxos com um esquema comum de 347 atributos.

Dez capturas eram exclusivamente IPv4/TCP. As capturas `recon_port_scanner_tcp` e `recon_port_scanner_vuln` continham tráfego auxiliar IPv6, UDP e ICMP; somente seu subconjunto IPv4/TCP foi representado, sem alterar a elegibilidade baseada no protocolo adversarial principal.

O relatório legível está em `RESULTADO_PILOTO_ELEGIVEIS.md`, os dados completos em `resultado_piloto_elegiveis.json` e a seleção auditável em `amostra_piloto_elegiveis.json`.

```bash
python3 analises/ntlflowlyzer/avaliar_ntlflowlyzer.py \
  --selection-file analises/ntlflowlyzer/amostra_piloto_elegiveis.json \
  --threads 8 \
  --output analises/ntlflowlyzer/resultado_piloto_elegiveis.json \
  --overwrite
```

O flood FIN confirmou a recuperação funcional, mas concentrou praticamente todo o tempo do piloto. Antes da reextração em escala, o executor deve registrar duração e memória por PCAP e separar os floods densos dos demais casos.

## Execução desassistida de desenvolvimento

O controlador `executar_reextracao_desassistida.py` amplia a avaliação para os 23 ataques elegíveis em `L1/run01-run03`, totalizando 69 casos. Ele executa um PCAP por vez, preserva os CSVs fora do AttackZoo, registra duração e pico de memória, mantém checkpoints atômicos e retoma somente casos pendentes. `run04` e `run05` não são aceitos pela interface.

O planejamento e as instruções completas para `tmux`, `nohup`, monitoramento, interrupção e retomada estão em `EXECUCAO_DESASSISTIDA.md`. As saídas volumosas ficam sob `analises/ntlflowlyzer/execucoes/`, que é ignorado pelo Git; após a conclusão, o resumo compacto deve ser auditado e versionado separadamente.

A auditoria de 26/08 identificou que o NTLFlowLyzer divide saídas acima de 900.000 linhas. A execução inicial preservou integralmente 66 casos, mas reteve somente o primeiro arquivo de cada `dos_rst_flood`. O avaliador e o controlador foram corrigidos para persistir todos os shards e exigir que sua soma coincida com os fluxos reportados.

A recuperação dos três RST terminou em 30/08/2026. A auditoria final confirmou 69/69 casos válidos, 7.721.746 fluxos, 24.764.678 pacotes analisados e 10.644.377.112 bytes de CSV. Os nove shards dos RST tiveram tamanho, número de linhas, esquema de 347 colunas e SHA-256 verificados contra os relatórios; os PCAPs de origem também conservaram seus hashes. Esta execução é a qualificação da trilha `L1/run01-run03`; seu uso analítico segue o `protocolo/PROTOCOLO_ANALITICO_V1.md`.

## Limite interpretativo

A conversão não transforma tráfego UDP ou ICMP em tráfego compatível com o modelo do NTLFlowLyzer. Ausência de fluxos nesses casos é uma limitação esperada do extrator, não falha da captura. Em capturas mistas, fluxos TCP do serviço ou das sondas podem ser produzidos mesmo quando o tráfego adversarial UDP/ICMP é completamente ignorado; por isso, a existência de linhas no CSV não demonstra cobertura do ataque. A reextração em escala somente deve ser considerada depois de instrumentar o custo por PCAP e definir explicitamente o escopo protocolar dessa trilha na QP6.

## Reextração parcial autorizada para a rotulagem restritiva

O controlador admite casos classificados como `partial` somente com a opção
explícita `--include-partial` e recusa, nesse modo, o diretório da campanha
plenamente elegível. Essa exceção foi usada apenas para o subconjunto TCP de
`recon_port_scanner_aggressive` em `L1/run01`–`run03`, necessário à
caracterização dos limiares agregados da QP6. UDP e ICMP continuam fora da
trilha NTLFlowLyzer e essa ausência não é imputada.
