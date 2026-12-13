# B8 — Status (regressão das regras novas)

B8 = regressão das regras/políticas B7 contra a **campanha benigna (135 casos)** e a
**condição L0**, medindo falso positivo; congelar após ≤1 correção em run04; aplicar 1× em run05.
Critério: rejeitar regra que eleve o alerta benigno acima do limiar declarado.

## Harness validado
One-shot por PCAP na condição ajustada (GT + B7): Suricata `-S /b7.rules`, Snort `-R`,
Zeek append do `.zeek`. Conta alertas por SID B7 (99xxxxx) / Notice B7_*. Regras agregadas
em `b7_todas.rules`. Testado nas imagens `dissertacao/ids-iotedu-clean-*`.

## Rodada de ENDURECIMENTO (anti-FP) — FEITA (2026-11-04)
Princípio: conteúdo > taxa; taxa só acima do pico benigno plausível; sinais de
estado/contagem-distinta ficam no Zeek (limitação de Snort/Suricata).
- **DoS**: removidas as regras de taxa de GET estabelecido (9902002/03) que disparavam em
  navegação normal (~2/s). Mantida só 9902001 (flood de CONEXÕES NOVAS, benigno-seguro por
  keep-alive). Slowloris → Zeek (estado de conexão).
- **DNS (9906001)**: corrigido 2 bugs — (1) rótulo DNS no fio não tem ponto (pcre sem `\.`);
  (2) flags da query são 0x0120 (dig seta AD), âncora passou a `qdcount=1`. Agora dispara (211×).
- Conteúdo-específicas (UA gobuster, uxrce_probe_, 0x20 Zenoh, LFI, telnet 2323): benigno-seguras, mantidas.

## Verificação de disparo no alvo (Suricata, condição ajustada) — OK
web_dir 9901003/04 · php_lfi 9901001/02 · dos_http 9902001 · xrce 9904001 · bf_telnet 9907002 ·
port_scan 9905001 · dns_tunneling 9906001. Todas disparam no ataque-alvo.

## PENDENTE (bloqueia o fechamento do B8)
1. **Campanha benigna de 135 casos NÃO existe** (descartada à época; a construir — banca
   sugeriu ferramentas, possivelmente **T-REX**; Leonardo vai revisar as notas). Sem ela não
   há como medir o FP benigno real nem aplicar o critério de rejeição.
2. **Calibração de limiar das regras por TAXA** (9902001 flood de conexões; 9905001 scan;
   9901004 GET burst) depende da taxa benigna real — essas disparam em tráfego HTTP de fundo
   das capturas de ataque (ex.: 9902001 em dns_tunneling). Só dá para calibrar contra a
   campanha benigna. L0 NÃO serve de benigno (contém o ferramental do ataque — vazamento de contexto).
3. Depois: regressão completa + run04 (1 correção) + run05 (protegido), com alertas/min e
   FP por serviço/perfil/motor.

## Correcao de assinatura XRCE discovery-poison (2026-11-05)
Investigacao do binario do ataque (attack_discovery_poison.c): o ataque e REATIVO — responde
requests de discovery com RTPS header + guid_prefix=0x42x12 ("RTPS"+|42 42 42 42|). Na captura
do testbed: RTPS=0 pacotes (nada aciona o ataque); os ~117 pkts "uxrce_probe_" eram o PROBE
BENIGNO (client-super do_xrce_dds). 
- Minha 9904001 (content "uxrce_probe_") estava ERRADA: FP no benigno + nao detectava o ataque.
  Substituida (rev2) por content "RTPS" + |42 42 42 42| (marcador real do ataque; sem FP no
  probe benigno). Validado: 9904001 agora = 0 no xrce (benigno nao casa; ataque ausente). b7-iot.sig idem.
- B6 CORRIGIDO: iot_xrce_dds_discovery_poison = CAUSA 1 (sem trafego efetivo; ataque reativo nao
  acionado), nao causa 3. b6_diagnostico_b5.csv regenerado (causa-1 agora 15 celulas).
- LICAO: as capturas de ataque contem trafego BENIGNO (probe/cliente) junto; grounding de regra
  deve distinguir ataque de probe. Reverificar fragment_abuse/session_hijack (podem ser benigno tbm).
- Reforca a necessidade do B8/campanha benigna: so uma superficie benigna limpa pega FP sistematicamente.
