# FP das 4 regras de infraestrutura (fecha os "4 NÃO COBERTO" do B8)

Mede o falso positivo das 4 regras que o B8 deixou como não cobertas (pareavam com
dhcp/dns/arp, ausentes da campanha benigna de aplicação). Gerou-se tráfego **benigno**
de infraestrutura isolado em bridges Docker dedicadas (local, sem consultas externas) e
rodaram-se os 3 motores GT+B7. _Escrito para: autor + GT-IoTEdu._
Artefatos: `attackzoo-sbseg26/gerar_benigno_infra.py`, `coletar_fp_infra.py`,
`resultados_semanticos/fp_infra/fp_infra_por_caso.csv`.

## Campanha benigna de infraestrutura
9 capturas = 3 serviços × 3 repetições: **ARP** (resolução normal entre 2 contêineres),
**DNS** (dnsmasq local + `dig` de 24 nomes normais por run), **DHCP** (dnsmasq DHCP +
`udhcpc`, leases legítimos).

## Resultado por regra
| Regra | Motor | FP em benigno | Veredito |
|---|---|---|---|
| `9906001` DNS tunneling (rótulo hex longo) | snort/suricata | **0** | **MANTER** — nomes normais não têm rótulo hex ≥12; regra estreita. |
| `9903001` DHCP starvation (volume de Discover) | snort/suricata | **0** | **MANTER** — leases normais ficam abaixo do limiar 12/20s. |
| `B7_Net::ARP_Spoof` | zeek | antes: todo ARP benigno; **após correção: 0** | **CORRIGIDA** (ver abaixo) |
| `B7_Net::DHCP_Starvation` | zeek | — | **INERTE** — o evento `dhcp_message` está comentado (incompatível com Zeek 8.2.2); não detecta nem gera FP. Requer o port da API DHCP do Zeek 8.2.2 para ser funcional. |

(O FP de ARP_Spoof aparece tanto nos runs ARP quanto nos DNS, porque qualquer captura
não filtrada contém a resolução ARP de fundo entre contêineres.)

## Diagnóstico do FP de `B7_Net::ARP_Spoof` (e correção verificada)
A regra tem dois gatilhos: **(a)** `arp_reply` com MAC **localmente-administrado** (bit
0x02); **(b)** um alvo receber ARP replies para **≥3 IPs distintos** (envenenamento).
- **Causa do FP:** o Docker (e a maioria das VMs/nuvem) atribui **MACs localmente-administrados**
  (ex.: `c2:…`, `ce:…`, `06:49:…`). O gatilho (a) então dispara em **toda resposta ARP
  benigna**. Medido: 2 notices por captura benigna (~6/min, acima do limiar Y=5/min do
  critério do B8). É um FP **estrutural e dependente de ambiente**.
- **Mas o gatilho (a) também não distingue ataque de benigno** nesses ambientes: o próprio
  `net_arp_spoof` usa MACs aleatórios (LA), então ataque e benigno compartilham a assinatura
  (a). Conecta-se à dificuldade intrínseca de detecção L2 (ver `REFERENCIAS_DETECCAO_L2.md`).
- **O gatilho (b) é sólido:** no ataque `net_arp_spoof` (L3), além dos 10 disparos por (a),
  o gatilho (b) disparou — "Alvo 172.17.0.7 recebeu ARP replies para 3 IPs distintos". No
  benigno, (b) **nunca** dispara (cada host anuncia só o próprio IP). 
- **Correção APLICADA e validada (2026-11-08):** removido o gatilho (a) do `b7-network.zeek`,
  mantido (b). Re-execução confirma: **benigno → 0 FP** nas 9 capturas de infraestrutura; e o
  **net_arp_spoof continua detectado em 15/15 capturas** (L1–L3 × run01–05) pelo gatilho (b).
  Ou seja, o FP estrutural foi eliminado **sem nenhuma perda de detecção**. Contribuição direta ao
  GT-IoTEdu. (Observação: a mudança no `b7-network.zeek` é posterior ao congelamento do B8; não afeta
  os resultados de FP das regras de aplicação do B8 — a regra ARP não dispara naquelas capturas.)

## Conclusão (fecha a lacuna do B8)
Das 4 regras antes "não mensuráveis": **2 confirmadas sem FP** (9906001 DNS, 9903001 DHCP),
**1 a revisar** (ARP_Spoof — FP estrutural por LA-MAC; correção verificada acima), **1 inerte**
(zeek DHCP_Starvation — evento comentado). O FP benigno das regras de infraestrutura passa a
ser **medido**, não apenas declarado. Mantém-se o resultado do B8 para as regras de aplicação
(0 FP); acrescenta-se esta medição e a correção da regra ARP.
