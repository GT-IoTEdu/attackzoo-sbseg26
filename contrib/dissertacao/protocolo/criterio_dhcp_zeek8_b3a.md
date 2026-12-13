# Política DHCP do Zeek e regra DHCP das regras novas sobre a exaustão DHCP corrigida (TF-B3a) — pré-registro

Fixado em 2026-12-10, antes de escrever o porte e de qualquer execução deste teste. O hash SHA-256 deste arquivo é
gravado pelo script no início e no resultado.

Origem: item TF-B3a do plano de ação de 09/12/2026 (`PLANO_DE_TRABALHO.md`, Seção 1b), decidido pelo autor em
10/12 como **verificação após o congelamento**, fora dos números do protocolo. Duas causas explicam a ausência de
detecção da exaustão DHCP no teste protegido:

1. a imagem do ataque usada na campanha canônica tinha o defeito de envio que a F2 corrigiu (imagens yersinia v0.2):
   ela emitia poucos Discovers;
2. a política `B7_Net::DHCP_Starvation` das regras novas ficou inerte, porque o evento DHCP do Zeek mudou de
   protótipo e o corpo dela foi comentado.

Na F2 (`artefatos/cluster_ufrgs/CLUSTER_UFRGS_RESULTADO.md`), com a imagem corrigida, as regras institucionais detectaram o
ataque nos três motores. As regras novas não foram avaliadas nessas capturas.

## O que não muda

- Nenhum número da QP5 é recalculado: cobertura de 48,9% e 40,1%; ganho de 23,0% para 54,8%; cinco ataques sem
  detecção; zero falso positivo nas campanhas benignas. Os arquivos congelados das regras novas
  (`analises/ids/b7_regras_novas/`) não são alterados.
- O porte fica num arquivo separado, `analises/ids/b3a_pos_congelamento/b7-network-dhcp-zeek8.zeek`, carregado
  **além** das políticas congeladas. Ele reescreve só o tratador de evento da política, para o protótipo do Zeek 8
  (`dhcp_message(c, is_orig, msg, options)`), mantendo a intenção, o tipo de notificação e os parâmetros já
  congelados: `chaddr` distintos em DHCPDISCOVER (tipo 1) por destino, limiar `dhcp_distinct_chaddr = 6`, janela
  `dhcp_window = 20 s`.
- **O porte não é aplicado às capturas da campanha canônica.** O tráfego de ataque delas é o da imagem defeituosa,
  e aplicá-lo ali produziria um segundo número de cobertura fora do protocolo.

## Dados

- **Ataque (10 capturas):** as capturas do alvo da exaustão DHCP na F2, com a imagem corrigida: 5 no Docker
  (`braco_docker_l2/ufrgs-l2-go-go-dhcp/r1–r5`) e 5 no cluster (`braco_ufrgs_l2/ufrgs-l2-go-go-dhcp/mesmo-no/r1–r5`).
  São usadas as capturas inteiras do par, que contêm só esse ataque e o tráfego de fundo do par.
- **Benigno (288 capturas):** campanha de infraestrutura (9, com DHCP legítimo) e sua variante com DNS (6); campanha
  de aplicação (135) e sua variante com DNS exposto (135); T-Rex (3).

## Partes

- **A — regras novas congeladas, sem alteração:** condição GT + regras novas (o mesmo executor da medição do falso
  positivo de infraestrutura, `coletar_fp_infra.run_engine`) nas 10 capturas de ataque. Registra a regra 9903001
  (Snort e Suricata) e a notificação `B7_Net::DHCP_Starvation` (Zeek).
- **B — porte:** Zeek com as políticas congeladas mais o porte, nas 10 capturas de ataque e nas 288 benignas.
  Registra `B7_Net::DHCP_Starvation`.

## Previsões

- **P1 (A):** a 9903001 dispara nas 10 capturas de ataque, no Snort e no Suricata, porque o volume de Discovers do
  ataque corrigido supera muito 12 em 20 s.
- **P2 (A):** a política congelada do Zeek não dispara em nenhuma das 10, o que confirma que está inerte.
- **P3 (B):** com o porte, `B7_Net::DHCP_Starvation` dispara nas 10 capturas de ataque.
- **P4 (B):** com o porte, nenhuma das 288 capturas benignas dispara `B7_Net::DHCP_Starvation`. O DHCP legítimo usa
  um `chaddr` por cliente, abaixo do limiar de 6.

## Leitura e texto

- P1–P4 confirmadas: a regra de volume das regras novas detecta a exaustão DHCP quando o ataque de fato inunda, e a
  política do Zeek, portada sem mudar os parâmetros, também detecta, sem falso positivo nas campanhas benignas. A
  ausência de detecção no teste protegido passa a ter as duas causas identificadas. No texto, isso entra como
  verificação após o congelamento, num parágrafo da QP5, sem alterar números. O item correspondente sai da Seção
  8.4, que fica com o Slowloris e a identificação de sistema operacional.
- Qualquer previsão refutada é relatada com os valores. Um falso positivo do porte impede recomendá-lo ao GT sem
  ajuste.
