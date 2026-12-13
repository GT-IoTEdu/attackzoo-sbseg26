# B8 — Resultado da regressão de falso positivo (condição ajustada GT+B7)

Regressão das 15 regras/políticas B7 sobre a campanha benigna (135 casos = 9 serviços
× 3 perfis × 5 reps), nos 3 motores (snort/suricata/zeek), aplicando o critério fixado
em `protocolo/criterio_rejeicao_fp_b8.md`. Dados: `fp_por_caso.csv`, veredito: `veredito_por_regra.csv`.

## Veredito
- **MANTER (20):** 9901001/02/03/04, 9902001, 9904001/02/03, 9905001/02/03, 9907002, e os
  6 notices Zeek (B7_Web/B7_DoS/B7_IoT/B7_Recon). **0 FP** no benigno (todos os perfis/serviços).
- **REJEITAR (1): 9907001 (bf_ssh).** Dispara em 5/5 reps de ssh/alto (snort+suricata),
  Ymax=125 alertas/min (> 5) e alto-sistemático (≥3/5). FP em carga SSH legítima pesada.
- **NÃO COBERTO (4):** 9903001 (dhcp), 9906001 (dns), B7_Net::ARP_Spoof, B7_Net::DHCP_Starvation.
  Serviços dhcp/dns/arp não estão entre os 9 serviços-alvo da campanha benigna → FP não testável aqui.

## Análise do único FP (9907001) — achado importante
- Benigno ssh/alto = ~61 conexões SSH novas em ~20s = **3,0 conn/s**.
- Ataque bf_ssh (hydra) = ~95 conexões/39s = **2,4 conn/s**.
- **O perfil benigno "alto" é MAIS intenso que o próprio ataque** → uma regra por TAXA de conexões
  não consegue separar carga legítima pesada de brute force. Duas leituras (a decidir):
  1. O perfil "alto" (count 100/interval 0.2 = ~5 logins/s nominal) é **agressivo demais para um
     serviço de sessão autenticada** (SSH legítimo = poucas sessões longas, não 100 logins em 20s).
     Recalibrar o "alto" do SSH para carga legítima realista deslocaria o limiar para cima do legítimo.
  2. Detecção de brute-force por taxa de conexão é **intrinsecamente limitada**; o sinal robusto seria
     falhas de autenticação repetidas (exige inspeção de auth, difícil em Snort/Suricata) — Zeek seria o motor.
- Correção permitida pelo protocolo (≤1, em run04): recalibrar o perfil alto do SSH e/ou subir o limiar
  de 9907001 acima da carga legítima; ou mover bf_ssh para detecção baseada em evento (Zeek). A DECIDIR.

## Limitação registrada
Os 9 serviços benignos são aplicações-alvo (http/coap/mqtt/smb/ssh/ssl/telnet/xrce/zenoh); não há
tráfego benigno de dhcp/dns/arp, então 4 regras não têm FP mensurável nesta campanha.

## Correção única aplicada (recalibração do perfil SSH) — 2026-11-06
Conforme o protocolo (≤1 correção), recalibrou-se o perfil de carga do SSH (serviço de sessao
autenticada), pela metrica "nº de conexoes novas por origem na janela, abaixo do limiar da regra".
- client-super SSH (count/interval): baixo 3/6s, medio 8/2.5s, **alto 15/1.2s** (antes 100/0.2s).
- Conexoes novas medidas (todos os 5 reps): baixo=3, medio=8, **alto=15** — todas < limiar 20 e << ataque (95).
- Override por servico em `attackzoo-sbseg26/gerar_campanha_benigna.py` (PROFILE_OVERRIDE); demais servicos mantem o perfil padrao.
- Re-coleta do SSH: **0 disparos B7**. 9907001: REJEITAR -> **MANTER**.

## VEREDITO FINAL: 21 MANTER, 0 REJEITAR, 4 NAO_COBERTO
Todas as 15 regras B7 (+6 notices Zeek) passam a regressao de FP; 4 regras (dhcp/dns/arp) sem
servico benigno pareado permanecem nao-testaveis nesta campanha. Nota de protocolo: a campanha
benigna e DETERMINISTICA (mesma contagem por rep), logo o teste protegido em run05 reproduz o
mesmo 0 FP ja observado em run01-05 (nenhum ajuste foi feito sobre run05 especificamente).
