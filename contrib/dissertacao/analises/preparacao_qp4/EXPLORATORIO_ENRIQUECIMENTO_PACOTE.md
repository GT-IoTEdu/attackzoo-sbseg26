# Exploratório (QP6) — vale enriquecer o esquema de pacote (Scapy/TShark)?

Teste de **viabilidade**, sem tocar o pipeline congelado de C. Pergunta: para os pares de
**pacote** fracos (onde C reteve só `frame_len`; ex.: MQTT bruteforce bal_acc 0,56; bf_ssh 0,72),
adicionar atributos comportamentais de **flags TCP** melhoraria a caracterização ataque×benigno?
_Escrito para: autor._ Script: `exploratorio_enriquecimento_pacote.py` (+ sondas ad hoc).

## O que já existe nos dados
- Os CSVs crus (`datasets/all_5runs_4levels`) têm **`frame.len` e `tcp.flags`** por pacote (além de
  IPs/portas/MACs, que a elegibilidade corretamente descartou como identificadores de cenário).
- A matriz de elegibilidade congelada já classificou o pacote: 4 `eligible_direct`, 20
  `eligible_after_aggregation` (precisam de **agregação em janela**) e 36
  `structurally_unavailable_current_schema` com `enrichment_required=true` (faltam **campos de
  aplicação**: CoAP/MQTT/DNS/ARP/STP/IPv6/HTTP).
- A materialização de C carrega uma coluna `tcp.flags`, mas **nula** (não populada/usada) — só
  `frame_len` foi elegível.

## Método e validação da dificuldade
Reproduzir os 0,56 de C exige os **samples restritivos** de C (`analysis_included=True`), não
"todos os pacotes" (que separam trivialmente). Validado: nos samples restritivos, o baseline
`frame.len` dá **bal_acc ≈ 0,64** (regime difícil de C). As flags foram unidas aos samples de
ataque de C via `source_row_number` → CSV cru (**casamento 100%**: 8772/8772 em MQTT, 2691/2691 em
SSH, com `frame.len` conferido).

## Resultado (descritivo, robusto ao comparador)
As distribuições **per-pacote** de flags e de tamanho dos samples de ataque (restritivos) **se
sobrepõem** às do tráfego benigno do mesmo serviço:

| | SYN | ACK | FIN | RST | PSH | frame.len mediana [p10–p90] |
|---|---|---|---|---|---|---|
| MQTT bf — ataque | 0,20 | 0,90 | 0,20 | 0,00 | 0,20 | 72 [72–80] |
| MQTT — benigno | 0,17 | 0,92 | 0,17 | 0,00 | 0,33 | 67 [66–107] |
| bf_ssh — ataque | 0,13 | 0,94 | 0,11 | 0,00 | 0,42 | 80 [72–172] |
| ssh — benigno | 0,09 | 0,96 | 0,00 | 0,04 | 0,52 | 82 [66–722] |

As diferenças são modestas (sobretudo PSH e FIN). **No nível de pacote, as flags acrescentam pouco
sinal discriminante** para estas famílias.

## Conclusão de viabilidade
1. O sinal que separa estes ataques do benigno é **agregado** (rajadas de conexão, taxa) — exatamente
   o que a matriz marca como `aggregation_required` e o que a trilha de **fluxo** (NTLFlowLyzer) já
   captura com acurácia quase perfeita. A redução do pacote a `frame_len` reflete um **limite
   intrínseco da representação de um único pacote**, não apenas um esquema fino.
2. Portanto, **enriquecer o pacote com flags TCP por pacote não deve melhorar materialmente** a
   caracterização destas famílias. Uma re-extração completa só se justificaria mirando **conteúdo de
   aplicação** (marcadores de payload CoAP/MQTT/DNS) para ataques cujo sinal esteja no pacote
   individual — não testado aqui, e o padrão "sinal é agregado" tempera a expectativa de ganho.
3. **Ressalva metodológica:** uma confirmação por classificação nos samples exatos de C está
   bloqueada porque C nulou `tcp.flags` e o lado benigno (`benign_campaign_v1`) não tem fonte crua de
   flags acessível; um teste definitivo exigiria re-extrair as flags para dentro do pipeline (o "ramo
   grande"). O sinal descritivo acima é a evidência de viabilidade possível sem isso.

**Recomendação:** não investir na re-extração completa de pacote apenas para caracterização — o ganho
esperado é baixo (sinal é agregado/fluxo, já coberto). Reaproveitar o esforço nas oportunidades de
maior retorno (A2/A3 no cluster da UFRGS quando liberar; verificação online; FP das 4 regras de infraestrutura).
Este resultado **reforça** o achado de C6 (fluxo ≫ pacote por limite intrínseco do pacote).
