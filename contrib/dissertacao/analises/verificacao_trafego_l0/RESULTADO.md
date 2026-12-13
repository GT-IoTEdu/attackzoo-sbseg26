# Conteúdo das capturas de L0 da campanha canônica (item A24) — resultado

Executado em 2026-12-08 com `analises/verificacao_trafego_l0.py` (somente leitura), sobre as 300 capturas
de L0 (60 ataques × 5 repetições). Tabela por captura: `capturas_l0.csv`.

- Todas as capturas usaram `iface=any`. O filtro BPF registrado no `meta.json` varia:
  - **44 ataques (220 capturas), filtro na porta do serviço:** nenhum pacote fora dessa porta. O número de
    conversas acompanha o de sondas registradas (uma conversa por sonda no SSH e no Telnet; duas no HTTP e
    em serviços acessados pelo proxy do Docker), com diferença de uma ou duas nas bordas da janela. O
    tráfego de L0 se resume às sondas e às respostas do alvo.
  - **15 ataques (75 capturas), sem filtro** (inundação ICMP, tunelamento DNS, ataques de camada 2 e as
    varreduras): as sondas continuam sendo a maior parte, e somam-se tráfego de fundo do hospedeiro e da
    sua rede: ARP, DHCP, OSPF, NTP, ICMPv6/DHCPv6 e sessões SSH de administração.
  - **1 ataque (inundação MLD, 5 capturas), filtro `icmp6`:** só ICMPv6 de fundo, sem sondas.
- A telemetria (`modules/attackzoo/telemetry.py`) lê `/proc` e `docker stats` pela interface de
  gerenciamento do Docker e não gera pacotes em nenhuma captura.

Consequência para o texto: a lista do artigo (serviços, sondas, telemetria e atividades do hospedeiro e dos
contêineres) foi mantida no Cap. 5, com nota de rodapé que a precisa; no Cap. 7, "ferramental" virou
"sondas de serviço do próprio experimento" nos dois trechos sobre L0.
