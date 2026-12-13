# Verificação em modo online (evidência secundária da Frente B)

**Fonte dos dados:** `~/claude-projects/avaliacao-ids-ataques/` (projeto já
executado, fora da pasta `Dissertacao/`) — não gerado nesta revisão, apenas
analisado e reenquadrado aqui.
**Data desta análise:** 2026-09-18.

## Onde isso se encaixa no texto

[textuais/6_proposta.tex](../../textuais/6_proposta.tex), Seção "Frente B:
configuração, validação de regras e avaliação de Snort, Suricata e Zeek",
já prevê exatamente este tipo de evidência:

> "Uma verificação complementar em modo *online* somente será realizada se
> houver disponibilidade após as análises confirmatórias e será tratada
> como evidência secundária, sem integrar o critério de conclusão da QP5."

O que existe em `avaliacao-ids-ataques/report/` **é**, na prática, essa
verificação — só que já foi executada, antes das análises confirmatórias
(porque é um projeto próprio, feito antes deste plano de continuidade ser
formalizado). Isso não invalida seu uso; só significa que ela deve entrar
como o texto já a trata: secundária, não como a matriz de base (B2).

## Achado metodológico importante: a atribuição do piloto é mais frouxa que a do protocolo formal

Este é o ponto mais importante desta análise, e é uma ressalva real, não
apenas formal.

O piloto conta como "detecção" **qualquer alerta novo que cite o IP do alvo
durante a janela do ataque**, sem verificar se o alerta é semanticamente
relacionado ao ataque. O protocolo do Capítulo 6 (Seção "Configuração dos
motores") exige explicitamente três condições simultâneas — janela
temporal, compatibilidade de endpoint/fluxo **e compatibilidade semântica**
— e classifica o desfecho em cinco categorias, das quais só duas contam como
detecção real.

Reexaminando `report/RELATORIO.md` sob esse critério mais estrito, pelo
menos estes casos no piloto são **"Sim" (detectado) mas semanticamente não
relacionados** — ou seja, seriam reclassificados como "alerta não
relacionado", não como detecção, no protocolo formal:

| Ataque | Alerta contado como "detecção" | Por que não é semanticamente relacionado |
|---|---|---|
| `web_sql_injection` | suricata/snort/zeek: regras de **scanner SNMP** (porta 161) | SQL injection não tem relação com varredura SNMP |
| `web_post_bruteforce` | snort: Port Scanner Aggressive; suricata: SYN Flood; zeek: UDP Flood Genérico | Nenhuma menciona POST/bruteforce/autenticação |
| `web_dir_enumeration` | zeek/snort/suricata: **UDP Flood Genérico** | Enumeração de diretório é HTTP, não UDP flood |
| `net_ipv6_mld_flood` | zeek: SYN Flood; snort: IDOR URL Parameter; suricata: IDOR URL Parameter | Nenhuma é sobre MLD/IPv6 |
| `dos_icmp_flood` | snort: FIN Flood; zeek: **Data Exfiltration (upload de 138.92 MB)** | ICMP flood não é FIN flood nem exfiltração |

**Consequência prática:** a taxa de "detectado por ao menos 1 IDS: 94,9%"
do resumo executivo do piloto está inflada em relação ao que o critério do
Capítulo 6 mediria. Isso não é uma crítica ao piloto em si (ele foi feito
com outro objetivo, mais exploratório) — é uma ressalva necessária **antes**
de citar esse número em qualquer lugar da dissertação. Se este material for
incorporado ao texto, a tabela de achados precisa ser reclassificada
manualmente pelo parser semântico comum (o mesmo que B1/B2 vão validar), não
reaproveitada como está.

## O que continua sendo aproveitável, mesmo com essa ressalva

Os **pontos cegos totais** (nenhum alerta de nenhum motor, em nenhum nível,
mesmo sob o critério frouxo) não sofrem do problema acima — ausência de
qualquer alerta é ausência sob qualquer critério, frouxo ou estrito. Os três
já identificados:

- `iot_xrce_dds_discovery_poison`
- `net_dhcp_starvation`
- `net_stp_tcn_flood`

### Cruzamento com o inventário B3 (achado novo desta análise)

Cruzando esses três com o inventário de regras feito agora
(`../b3_inventario_regras/`):

- **`net_stp_tcn_flood`**: não existe **nenhuma** regra Snort ou Suricata
  para STP no repositório (só há `zeek/site/stp-flood-detector.zeek`, que
  também não disparou no piloto). Isso é lacuna estrutural confirmada por
  dois métodos independentes (inventário estático + execução ao vivo) —
  candidato forte para os 14 ataques do orçamento de autoria de regras (B7).
- **`net_dhcp_starvation`**: aqui a causa é diferente e mais interessante.
  **A regra existe** (Snort sids 9230003–9230005, Suricata equivalente),
  com limiar de 150–300 pacotes em 10s. Mas os parâmetros de intensidade do
  próprio container de ataque (`COUNT=1` a `3`, `DELAY_MS` de 2000 a 250ms)
  nunca geram mais que 2–3 pacotes por nível — o tráfego nunca se aproxima
  do limiar da regra. Isso é exatamente a categoria 2 do diagnóstico do
  Bloco B6 ("presença de regra que não é acionada, situação em que o
  tráfego não satisfaz as condições da assinatura"), não a categoria 1
  (ausência de regra). Achado real, pronto para alimentar B6 sem precisar
  reexecutar nada — só precisa ser confirmado no protocolo formal (replay
  das capturas canônicas, não deste piloto).
- **`net_cdp_table_flood`**: também não tem regra Snort/Suricata dedicada
  (mesma lacuna estrutural do STP). No piloto, apareceu como "detectado" no
  nível 1 por `zeek:ARP_SCAN::Ataque_ARP_Scan` — que é uma detecção **não
  relacionada** (CDP não é ARP scan); ou seja, esse caso em particular já
  está na lista de possíveis falsos positivos de atribuição acima, e deveria
  ser tratado como ponto cego também, não como detectado.

## O que isso não resolve (limitações que continuam de pé)

- Não substitui B2 (matriz de cobertura de base sobre as 1200 capturas
  canônicas, com nível e repetição preservados).
- Não separa as três condições declaradas (`clean_upstream_v1` vs.
  `iotedu_rules_v1` vs. condição ajustada) — o piloto roda com um conjunto
  de regras já combinado.
- Não tem campanha benigna de controle — não dá para medir falso positivo
  em tráfego legítimo a partir dele.
- Usa escalada de duração/intensidade em 6 níveis próprios, não os 4 níveis
  e 5 repetições da campanha canônica — os números não são diretamente
  comparáveis aos das demais frentes.

## Recomendação de uso

1. **Não citar a taxa "94,9%" isoladamente** em nenhum texto novo sem a
   ressalva de atribuição frouxa acima.
2. **Usar os 3 (ou 4, incluindo `net_cdp_table_flood` reclassificado) pontos
   cegos** para orientar, desde já, a priorização dos 14 ataques do
   orçamento de B7 — não é preciso esperar B1–B6 para saber que STP e CDP
   têm lacuna estrutural em Snort/Suricata.
3. Se for citada no texto final como "verificação complementar em modo
   online" (Seção 6.3), referenciar este documento e deixar claro que os
   números brutos do piloto foram reclassificados antes de qualquer citação
   quantitativa.
