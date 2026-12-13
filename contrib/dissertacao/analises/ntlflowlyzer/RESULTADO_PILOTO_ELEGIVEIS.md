# Piloto estratificado dos casos elegíveis do NTLFlowLyzer

**Data:** 21/08/2026  
**Amostra:** `ntlflowlyzer_eligible_stratified_v1`  
**Corpus:** `all_5runs_4levels`  
**Recorte:** `L1/run01`  
**Extrator:** NTLFlowLyzer 0.1.0 com dpkt 1.9.8  
**Paralelismo interno:** 8 threads

## Objetivo

Verificar se a conversão temporária de `DLT_LINUX_SLL2` para Ethernet permite ao NTLFlowLyzer produzir fluxos de forma consistente em uma amostra estratificada dos 23 ataques classificados como IPv4/TCP elegíveis.

A amostra contém 12 ataques e cobre força bruta, DoS de transporte e aplicação, MQTT, reconhecimento TCP e ataques web. O caso `dos_fin_flood` foi incluído deliberadamente como teste de estresse por possuir um PCAP muito mais denso que os demais.

## Resultado

| Ataque | Pacotes no PCAP | IPv4/TCP lidos pelo NTLFlowLyzer | Fluxos | Interpretação |
|---|---:|---:|---:|---|
| `bf_ssh` | 1.194 | 1.194 | 190 | Fluxos TCP recuperados |
| `dos_fin_flood` | 2.436.834 | 2.436.834 | 66.036 | Fluxos TCP recuperados; caso de estresse |
| `dos_http_slowloris` | 3.303 | 3.303 | 325 | Fluxos TCP recuperados |
| `dos_syn_flood` | 3.196 | 3.196 | 1.555 | Fluxos TCP recuperados |
| `iot_mqtt_bruteforce` | 9.954 | 9.954 | 1.319 | Fluxos TCP recuperados |
| `iot_mqtt_qos_amplification` | 42.858 | 42.858 | 3.989 | Fluxos TCP recuperados |
| `recon_port_scanner_tcp` | 9.598 | 9.393 | 2.627 | Subconjunto IPv4/TCP recuperado; tráfego auxiliar ignorado |
| `recon_port_scanner_vuln` | 14.594 | 14.355 | 2.935 | Subconjunto IPv4/TCP recuperado; tráfego auxiliar ignorado |
| `php_lfi_enumeration` | 57.770 | 57.770 | 10.960 | Fluxos TCP recuperados |
| `web_https_heartbleed` | 4.030 | 4.030 | 279 | Fluxos TCP recuperados |
| `web_sql_injection` | 1.643 | 1.643 | 330 | Fluxos TCP recuperados |
| `web_xss_scanner` | 2.172 | 2.172 | 371 | Fluxos TCP recuperados |
| **Total** | **2.587.146** | **2.586.702** | **90.916** | **12/12 casos produziram fluxos** |

Dez capturas continham somente IPv4/TCP. As duas capturas de reconhecimento também continham quadros IPv6 e tráfego auxiliar UDP/ICMP; o NTLFlowLyzer preservou apenas seu subconjunto IPv4/TCP, conforme a limitação já diagnosticada. Isso não muda a elegibilidade desses ataques, porque sua atividade adversarial principal é TCP.

## Validações

- As 12 execuções terminaram com código de retorno zero e sem conteúdo em `stderr`.
- O número de pacotes de entrada e analisados reportado pelo NTLFlowLyzer coincide com a contagem obtida durante a conversão.
- A contagem de fluxos reportada coincide com o número de linhas de dados em cada CSV.
- Todos os CSVs possuíam 347 atributos e o mesmo hash de esquema: `02eb12ce553825f2f6cd6727abf997424dc317a9fabd2751d0d70ee8e7244a0c`.
- Tamanhos e SHA-256 dos 12 PCAPs coincidem com o manifesto integral da campanha e com os arquivos atuais.
- Os 1.200 PCAPs permaneceram legíveis como `DLT_LINUX_SLL2`; nenhum artefato-fonte foi modificado.

Os PCAPs Ethernet, configurações e CSVs produzidos pelo piloto foram mantidos apenas em diretório temporário e removidos ao final. O relatório estruturado preserva os hashes das fontes, contagens, esquema dos CSVs, versões e parâmetros utilizados.

## Observação operacional

O `dos_fin_flood` concentrou praticamente todo o tempo observado do piloto, levando aproximadamente 30 minutos no NTLFlowLyzer mesmo com oito threads, enquanto os PCAPs menores concluíram muito mais rapidamente. Essa duração foi observada durante a execução, mas o executor usado neste piloto não persistia cronômetros por caso; portanto, ela deve ser tratada como sinal operacional, não como benchmark formal.

A elegibilidade protocolar dos 23 ataques está confirmada, mas uma reextração em escala deve medir duração e memória por PCAP e tratar os floods densos separadamente. O próximo passo recomendado é instrumentar o executor e repetir os casos de estresse antes de expandir para níveis e execuções adicionais.

## Reprodução

```bash
python3 analises/ntlflowlyzer/avaliar_ntlflowlyzer.py \
  --selection-file analises/ntlflowlyzer/amostra_piloto_elegiveis.json \
  --threads 8 \
  --output analises/ntlflowlyzer/resultado_piloto_elegiveis.json \
  --overwrite
```

O manifesto `amostra_piloto_elegiveis.json` registra os estratos e a justificativa de cada seleção. O resultado completo está em `resultado_piloto_elegiveis.json`.
