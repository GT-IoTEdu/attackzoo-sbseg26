# Referências — dificuldade intrínseca de detecção de ataques de camada 2

**Para quê serve este arquivo:** fundamentar, na escrita (sobretudo QP5/B6), por que
certos ataques **estritamente de camada 2** (ARP, STP, CDP) permanecem como lacunas
de detecção mesmo com o conjunto GT-IoTEdu — e por que isso é esperado, não um defeito
do experimento. Ataques L2 vivem no domínio de broadcast, em geral **não têm fluxo IP
(sem destino definido)**, confundem-se com tráfego legítimo de protocolo (ARP/STP/CDP/NDP
são **não-autenticados por design**) e só são visíveis a um sensor **no mesmo segmento, em
modo promíscuo**. A defesa canônica para eles mora **no switch** (Dynamic ARP Inspection,
DHCP snooping, BPDU guard, RA-Guard), não no NIDS — o que, por si, é evidência de que a
detecção por NIDS é reconhecidamente insuficiente para essa classe.

> Mapeamento com nossos resultados (B5, confirmatório): lacunas L2 **genuínas** (detector
> GT não disparou) = `net_arp_spoof`, `net_cdp_table_flood`, `net_stp_conf_flood`,
> `net_stp_tcn_flood`. Já `recon_arp_scan` **é detectado** pelo Zeek (`ARP_SCAN::Ataque_ARP_Scan`)
> após a correção L2-aware do parser — ou seja, sabemos distinguir lacuna real de artefato de medição.

---

## 1. Princípio geral: ferramentas L3+ não "veem" o domínio de broadcast

- **IEEE — "Understanding and preventing attacks at layer 2 of the OSI reference model"**
  IEEE Xplore, doc. 1628088. https://ieeexplore.ieee.org/document/1628088/
  Cobre ARP spoofing, MAC flooding, VLAN hopping, ataques DHCP e STP; posiciona **DHCP
  snooping** e **Dynamic ARP Inspection (DAI)** como as mitigações (no switch).
  *Uso:* âncora para "a mitigação de L2 é feita no equipamento de comutação, não por IDS".
  ⚠️ Confirmar autores/ano/venue exatos no Xplore antes de citar (BibTeX abaixo incompleto).

- Observação de reforço (vendor, não-acadêmico, mas ilustra o consenso prático): firewalls/IPS
  operam em L3+ e **não conseguem conter ARP spoofing dentro do mesmo domínio de broadcast**;
  tráfego ARP é broadcast frequente e um pacote forjado "parece" atualização de rotina; o
  monitoramento precisa observar o segmento inteiro (tabelas ARP por host não bastam).
  SentinelOne — Address Resolution Protocol: https://www.sentinelone.com/cybersecurity-101/cybersecurity/address-resolution-protocol/

## 2. ARP (nossos `net_arp_spoof`, `recon_arp_scan`)

- **arXiv — "A solution for ARP spoofing: Layer-2 MAC and protocol filtering and arpserver"**
  https://arxiv.org/pdf/1708.01302 (arXiv:1708.01302)
  Enuncia que ARP é não-autenticado e por que a detecção/prevenção é difícil em L2.
  ⚠️ Confirmar autores/ano para citação.

- **Frontiers in Computer Science (2026) — revisão sistemática (ML para segurança de rede)**
  https://www.frontiersin.org/journals/computer-science/articles/10.3389/fcomp.2026.1900515/full
  Relata que **a detecção de ARP spoofing é menos desenvolvida que a de DDoS** e que o sinal
  útil (MAC↔IP duplicado, ARP replies não-solicitados) exige observar o segmento inteiro.
  *Uso:* sustenta a imaturidade relativa da detecção de ARP.

- **ScienceDirect — "ARProof: a cross-protocol approach to detect and mitigate ARP-spoofing
  attacks in smart home networks"** (2025)
  https://www.sciencedirect.com/science/article/pii/S1084804525002930
  Abordagem recente (cross-protocol/SDN); útil para mostrar que o problema segue aberto e
  que soluções tendem a sair do NIDS puro (SDN/controlador, verificação cruzada).

## 3. IPv6 / NDP (nosso `net_ipv6_mld_flood`; e RA/NS por extensão) — RFCs autoritativas

- **RFC 6104 — "Rogue IPv6 Router Advertisement Problem Statement"** (Chown, Venaas; fev/2011, Informational)
  https://datatracker.ietf.org/doc/rfc6104/
  Descreve por que RAs forjados quebram conectividade (o endereço do roteador default vem do
  *source address* do RA) e por que são difíceis de conter.

- **RFC 6105 — "IPv6 Router Advertisement Guard"** (Levy-Abegnoli, Van de Velde, Popoviciu, Mohacsi; fev/2011, Informational)
  https://www.rfc-editor.org/rfc/rfc6105
  A defesa (RA-Guard) é **topologicamente dependente**: exige que todo tráfego passe por um
  dispositivo L2 capaz; **não se aplica a mídia compartilhada**. Não substitui SEND.

- **RFC 7113 — "Implementation Advice for IPv6 Router Advertisement Guard (RA-Guard)"** (Gont; fev/2014)
  https://datatracker.ietf.org/doc/html/rfc7113
  Mostra que o próprio RA-Guard **pode ser evadido** com extension headers / fragmentação.
  *Uso:* "mesmo a defesa dedicada de L2 falha" — argumento forte para dificuldade intrínseca.

## 4. STP / CDP (nossos `net_stp_conf_flood`, `net_stp_tcn_flood`, `net_cdp_table_flood`)
- Cobertos pela ref. IEEE da seção 1 (STP) e pelo princípio geral. Ferramenta clássica de
  ataque L2 (ARP/STP/CDP/DTP/DHCP): **Yersinia**. Mitigação: **BPDU Guard / Root Guard** (STP)
  e desabilitar CDP em portas não-confiáveis — novamente, controles **no switch**, não no IDS.
  (Buscar citação acadêmica específica de Yersinia/STP se necessário.)

---

## BibTeX (parciais — RFCs confiáveis; demais a confirmar)

```bibtex
@misc{rfc6104,
  author = {Chown, T. and Venaas, S.},
  title  = {{Rogue IPv6 Router Advertisement Problem Statement}},
  howpublished = {RFC 6104, IETF}, year = {2011}, month = feb,
  note = {Informational}, url = {https://datatracker.ietf.org/doc/rfc6104/}
}
@misc{rfc6105,
  author = {Levy-Abegnoli, E. and Van de Velde, G. and Popoviciu, C. and Mohacsi, J.},
  title  = {{IPv6 Router Advertisement Guard}},
  howpublished = {RFC 6105, IETF}, year = {2011}, month = feb,
  note = {Informational}, url = {https://www.rfc-editor.org/rfc/rfc6105}
}
@misc{rfc7113,
  author = {Gont, F.},
  title  = {{Implementation Advice for IPv6 Router Advertisement Guard (RA-Guard)}},
  howpublished = {RFC 7113, IETF}, year = {2014}, month = feb,
  url = {https://datatracker.ietf.org/doc/html/rfc7113}
}
% --- CONFIRMAR metadados antes de usar ---
% @inproceedings{l2attacks_osi, title={Understanding and preventing attacks at layer 2
%   of the OSI reference model}, booktitle={IEEE}, note={doc 1628088 — confirmar autores/ano}}
% @misc{arpserver1708, title={A solution for ARP spoofing: Layer-2 MAC and protocol
%   filtering and arpserver}, howpublished={arXiv:1708.01302}, note={confirmar autores/ano}}
```

**Nota de rigor:** as buscas trouxeram sobretudo blogs/vendors; as fontes de maior autoridade
aqui são as **RFCs 6104/6105/7113** e o artigo IEEE. Para a versão final, abrir o Xplore e o
arXiv para fixar autores/ano/DOI, e considerar um survey acadêmico de "Layer 2 security" se a
banca pedir profundidade. Buscas feitas em 2026-11-03.
