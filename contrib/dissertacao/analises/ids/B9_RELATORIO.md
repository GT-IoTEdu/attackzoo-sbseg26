# B9 — Relatório de qualidade, pacote reexecutável e contribuição ao GT-IoTEdu

Fecha o Bloco B (detecção). Consolida a auditoria das três matrizes, descreve o pacote
reexecutável por terceiros e a contribuição a ser devolvida ao Grupo de Trabalho IoTEdu.
_Escrito para: autor + GT-IoTEdu._

## 1. Auditoria das três matrizes (denominadores preservados)
| Matriz | Casos | Motores | Tasks | Puladas | Erros | Grade |
|---|---|---|---|---|---|---|
| B2 `clean_upstream_v1` | 1200 | 3 | 3600 | 0 | 0 | 60×4×5×3 ✓ |
| B5 `iotedu_on_clean_v1` | 1200 | 3 | 3600 | 0 | 0 | 60×4×5×3 ✓ |
| B8 benigno (FP) | 135 | 3 | 405 | 0 | 0 | 9×3×5×3 ✓ |

- **Mapeamento confirmatório único** (`semantic_mapping_confirmatory_v1`) aplicado a B2 e B5.
- **Denominadores**: B2/B5 = 1200 casos (ataque×nível×repetição); B8 = 135 casos benignos. Preservados.
- Resultados: B2 = 0 detecção confirmada (baseline, regras default sem assinatura GT); B5 = 800 specific
  + 960 generic + 1840 no_confirmed (de 3600); B8 = 0 FP após a correção única.

## 2. Resultados do bloco B (síntese)
- **QP5 / cobertura (B5):** 1760/3600 tarefas detectadas (48,9%); por motor suricata 52,0% · zeek 50,1% · snort 44,6% (contagens exatas: 624/601/535 de 1200; zeek inclui recon_arp_scan via Zeek após a correção L2-aware);
  detecção independe da intensidade acima do L0 (L1=L2=L3 = 43 ataques). Ver `resultados_semanticos/`.
- **B6 (diagnóstico de não-detecção):** 4 causas por ataque×motor; correção PCAP (causa 1 vs 3) e reclassificação
  do `iot_xrce_dds_discovery_poison` (ataque reativo, sem tráfego → causa 1). Ver `b6_diagnostico_b5.csv`.
- **B7 (14 regras novas):** Snort3 (`b7_snort.rules`), Suricata (`b7_todas.rules`), Zeek (`b7-*.zeek`/`.sig`),
  fundadas no tráfego real e no arquivo de intenção das regras GT. Correção do marcador XRCE (RTPS+0x42).
- **B8 (regressão de FP):** 21 MANTER (0 FP em 135 casos × 3 motores), 1 correção única (recalibração do perfil
  SSH), 4 NÃO COBERTO. Critério: `protocolo/criterio_rejeicao_fp_b8.md`; resultado: `resultados_semanticos/b8_fp/`.

## 3. As 4 regras de infraestrutura — agora MEDIDAS (atualização 2026-11-08)
As regras `9903001` (dhcp), `9906001` (dns), `B7_Net::ARP_Spoof` e
`B7_Net::DHCP_Starvation` pareiam com serviços **dhcp/dns/arp**, ausentes da campanha benigna de
aplicação. No B8 (2026-11-06) ficaram como **não mensuráveis**; foram **medidas depois** com uma
campanha benigna de infraestrutura dedicada (9 capturas, 3 serviços × 3 reps, local). Resultado
completo em `FP_INFRA_RESULTADO.md`; dados em `resultados_semanticos/fp_infra/`.
- `9906001` (DNS tunneling) e `9903001` (DHCP starvation): **0 FP** em tráfego benigno — regras
  estreitas (nome sem rótulo hex ≥12; Discover abaixo do limiar 12/20s). **MANTER**.
- `B7_Net::ARP_Spoof` (zeek): tinha **FP estrutural** (disparava em toda ARP benigna, pois Docker/VMs
  usam **MAC localmente-administrado** = gatilho (a)). **Correção aplicada e validada:** removido o
  gatilho (a) do `b7-network.zeek`, mantido o (b) (alvo recebe ≥3 IPs distintos = envenenamento).
  Re-execução: benigno **0 FP**; `net_arp_spoof` detectado em **15/15** capturas (L1–L3 × run01–05).
  FP eliminado sem perda de detecção — contribuição ao GT.
- `B7_Net::DHCP_Starvation` (zeek): **inerte** — o evento `dhcp_message` está comentado
  (incompatível com Zeek 8.2.2); não detecta nem gera FP. Requer o port da API DHCP do Zeek 8.2.2.

## 4. Pacote reexecutável por terceiros
Reproduz a avaliação de detecção a partir das capturas já publicadas (figshare / repositório de capturas).
- **Imagens de motor (versão casada):** `dissertacao/ids-iotedu-clean-{snort:3.10.0.0,suricata:8.0.6,zeek:8.2.2}-v1`
  e as `ids-clean-*` (baseline). Contextos de build em `analises/ids/condicao_institucional_clean/`.
- **Matriz confirmatória:** `analises/ids/executar_matriz_ids_b2.py` (sequencial, resumível, guardrail de load)
  + `parsear_matriz_semantica.py` (casamento GID:SID / Module::Type, janela+endpoint, L2-aware) +
  `mapeamento_confirmatorio_v1.json`.
- **Campanha benigna + FP:** `attackzoo-sbseg26/gerar_campanha_benigna.py` (client-super por serviço/perfil) +
  `analises/ids/b8_coletar_fp.py` + `b8_veredito_fp.py` + `protocolo/criterio_rejeicao_fp_b8.md`.
- **Como reproduzir:** (a) `kubectl`/docker build das imagens; (b) rodar os parsers sobre as capturas publicadas;
  (c) conferir os denominadores da Seção 1. Entradas e saídas versionadas em `resultados_semanticos/`.

## 5. Contribuição a devolver ao GT-IoTEdu
Independe do acesso ao repositório privado do GT. Pacote de contribuição:
1. **14 regras/políticas novas** (`analises/ids/b7_regras_novas/`): Snort3, Suricata e Zeek, cada uma associada
   ao ataque que a motiva (mapa em `README_B7.md`).
2. **Correções no inventário de regras GT**:
   - XRCE discovery-poison: marcador correto é `RTPS`+GUID `0x42` (não `uxrce_probe_`, que é o probe benigno);
     o ataque é reativo e não emite RTPS na captura (comportamento/limitação de captura).
   - Zenoh memory-exhaustion: `dsize:>60000` não casa datagrama jumbo fragmentado; usar marcador `0x20`+taxa
     e garantir desfragmentação de IP.
   - `net_dhcp_starvation`: a regra conta por IP de origem (limiar 150/10s) e nunca acumula (o ataque usa muitos
     chaddr falsos); contar chaddr distintos.
   - `bf_telnet`: alvo é porta **2323** (telnet IoT), não 23.
3. **Artefato novo**: `protocolo/descricao_por inferencia_regras_ids.csv` (intenção das 627 regras GT) e
   `REFERENCIAS_DETECCAO_L2.md` (dificuldade intrínseca de detecção L2, RFC 6104/6105/7113).

## 6. Pendências de fechamento do bloco / downstream
- Congelar (tag) o conjunto B7 + perfis benignos recalibrados.
- **D1 (convergência A6+B8+C5) está BLOQUEADO**: A6 (sensibilidade latência×vazão, frente A) e C5 (validação +
  run05, frente C) não iniciados. B8 está pronto para a convergência; falta A6 e C5.
