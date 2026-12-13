# TF-B3a — política DHCP do Zeek 8 e regra 9903001 sobre a exaustão DHCP corrigida (resultado)

> Gerado por `b3a_dhcp_zeek8.py`. Pré-registro: `protocolo/criterio_dhcp_zeek8_b3a.md` (SHA-256 `6ae6ec2407cedb69…`). Verificação após o congelamento: nenhum número da QP5 muda.

- Arquivos congelados conferidos por hash (b7-network.zeek `74f1dba00633…`); porte `ef77729b8333…`.
- **P1** (9903001 dispara nas 10 capturas, Snort e Suricata): confirmada
- **P2** (política congelada do Zeek inerte nas 10): confirmada
- **P3** (porte dispara nas 10): confirmada
- **P4** (porte sem falso positivo nas 288 benignas): confirmada

| Captura de ataque | Snort 9903001 | Suricata 9903001 | Zeek congelada | Zeek com porte |
|---|---|---|---|---|
| f2-docker-r1 | 250862 | 250862 | 0 | 1 |
| f2-docker-r2 | 242550 | 242550 | 0 | 1 |
| f2-docker-r3 | 246994 | 246994 | 0 | 1 |
| f2-docker-r4 | 253681 | 253681 | 0 | 1 |
| f2-docker-r5 | 236496 | 236496 | 0 | 1 |
| f2-cluster-r1 | 134166 | 134166 | 0 | 1 |
| f2-cluster-r2 | 132559 | 132559 | 0 | 1 |
| f2-cluster-r3 | 131462 | 131462 | 0 | 1 |
| f2-cluster-r4 | 134016 | 134016 | 0 | 1 |
| f2-cluster-r5 | 132302 | 132302 | 0 | 1 |

| Campanha benigna | Capturas | Com `B7_Net::DHCP_Starvation` (porte) |
|---|---|---|
| benign_infra | 9 | 0 |
| benign_infra_dns | 6 | 0 |
| benign_135 | 135 | 0 |
| benign_135_dns | 135 | 0 |
| benign_trex | 3 | 0 |

Contagens: alertas da regra (Snort/Suricata) e notificações (Zeek) por captura.

## Interpretação

> Redigida à mão em 2026-12-10, depois da execução (`b3a.log`; início 20:54, sem falhas). Rodar o script de novo
> sobrescreve este arquivo; preserve esta seção.

**O que foi verificado.** Verificação após o congelamento, decidida pelo autor em 10/12, com os quatro critérios
fixados antes. Nenhum arquivo congelado foi alterado (hashes registrados no início), e o porte não foi aplicado à
campanha canônica.

**Resultado.**
- A regra de volume das regras novas (9903001), **sem alteração**, dispara nas 10 capturas da exaustão DHCP com a
  imagem corrigida, no Snort e no Suricata.
- A política congelada do Zeek não dispara em nenhuma, o que confirma que está inerte.
- O porte para o Zeek 8, com os mesmos parâmetros congelados (6 `chaddr` distintos em 20 s), dispara nas 10 e em
  nenhuma das 288 capturas benignas (infraestrutura com DHCP legítimo, aplicação com e sem DNS exposto, T-Rex).

**Leitura.** A ausência de detecção da exaustão DHCP no teste protegido não era falha da regra de volume. Ela tinha
duas causas:
1. a imagem defeituosa da campanha canônica, que emitia poucas mensagens de descoberta;
2. a política do Zeek inerte, só nesse motor.

Com o ataque de fato inundando, as regras novas detectam nos três motores: a regra de volume sem nenhuma alteração,
e a política do Zeek depois do porte, sem falso positivo. Os números da QP5 ficam como estão. A exaustão DHCP
continua entre os cinco ataques sem detecção do protocolo, agora com a causa identificada. O porte pode substituir
a política congelada na versão repassada ao GT.
