# Limiares agregados da rotulagem restritiva — v1

## Resultado

O mecanismo congelado em 09/09/2026 caracterizou as seis combinações que
dependiam de agregação na matriz de elegibilidade: varredura agressiva e força
bruta SSH nas trilhas TShark, Scapy e NTLFlowLyzer. Foram usados exclusivamente
`L1/run01`–`run03` e controles benignos pareados dos perfis `low`, `medium` e
`high`, também em `run01`–`run03`.

| Ataque | Extrator | Unidade | Janela | Limiar congelado | Máximo benigno | Cobertura adversarial |
|---|---|---|---:|---|---|---|
| `recon_port_scanner_aggressive` | TShark | quadro capturado | 5 s | ≥2 portas **ou** ≥2 protocolos | 1 porta; 1 protocolo | 3/3 runs; 2 janelas positivas/run |
| `recon_port_scanner_aggressive` | Scapy | pacote analisado | 5 s | ≥2 portas **ou** ≥2 protocolos | 1 porta; 1 protocolo | 3/3 runs; 2 janelas positivas/run |
| `recon_port_scanner_aggressive` | NTLFlowLyzer | fluxo TCP | 5 s | ≥2 portas | 1 porta | 3/3 runs; 2 janelas positivas/run |
| `bf_ssh` | TShark | conexão TCP distinta | 5 s | ≥4 conexões | 3 conexões | 3/3 runs; 4 janelas positivas/run |
| `bf_ssh` | Scapy | conexão TCP distinta | 5 s | ≥4 conexões | 3 conexões | 3/3 runs; 4 janelas positivas/run |
| `bf_ssh` | NTLFlowLyzer | fluxo iniciado pelo cliente | 5 s | ≥4 conexões | 3 conexões | 3/3 runs; 4 janelas positivas/run |

Em cada componente, o limiar é exatamente o máximo observado nos controles
benignos de desenvolvimento acrescido de uma unidade. A janela escolhida é a
menor candidata, entre 5, 10 e 20 segundos, que produz zero janelas benignas
positivas e ao menos uma janela positiva em cada uma das três repetições
adversariais. A regra elimina escolha manual posterior aos resultados.

## Adaptação parcial do NTLFlowLyzer

A varredura agressiva combina TCP, UDP e ICMP, mas o NTLFlowLyzer 0.1.0
representa somente fluxos IPv4/TCP. A reextração diagnóstica foi, portanto,
executada separadamente da campanha de ataques plenamente elegíveis. Os três
PCAPs produziram 8.162 fluxos em 14.647.758 bytes de CSV. O limiar de duas
portas aplica-se apenas ao subconjunto TCP; diversidade de protocolos, UDP e
ICMP não foram imputados e permanecem fora dessa trilha.

A primeira tentativa registrou falha porque a virtualenv corrente não continha
o pacote instalado. O avaliador passou a carregar explicitamente a cópia local
fixada do NTLFlowLyzer e a registrar o hash de seu código Python, sem instalar
ou modificar dependências. A retomada completou os três casos. O histórico de
tentativas permanece no diretório ignorado `analises/ntlflowlyzer/execucoes/`.

## Artefatos e auditoria

- `plano_limiares_agregados_v1.json`: escopo, janelas candidatas, funções de
  agregação, regra de seleção e guardrails congelados antes da caracterização;
- `caracterizar_limiares_agregados.py`: mecanismo reexecutável;
- `limiares_agregados_restritivos_v1.json`: resultado normativo com unidades,
  campos, janelas, limiares, justificativas, hashes e evidências por candidato;
- `auditar_limiares_agregados.py`: verificação independente e reprodução;
- `resultado_auditoria_limiares_agregados_v1.json`: auditoria aprovada em 11/11
  verificações, incluindo 144 hashes de fontes e metadados.

```bash
python3 -B analises/preparacao_qp4/caracterizar_limiares_agregados.py --dry-run
python3 -B analises/preparacao_qp4/caracterizar_limiares_agregados.py
python3 -B analises/preparacao_qp4/auditar_limiares_agregados.py
```

O resultado não acessa a repetição de validação nem a repetição de teste
protegida. O passo subsequente de consumir estas regras no piloto restritivo foi
concluído e está documentado em `RESULTADO_MATERIALIZACAO_RESTRITIVA_V1.md`;
as combinações estruturalmente indisponíveis continuam sem rótulo restritivo.
