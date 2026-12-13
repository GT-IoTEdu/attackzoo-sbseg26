# Protocolo — Falso positivo do conjunto institucional de regras (PRÉ-REGISTRO)

Fixado em **2026-12-02**, **antes** de qualquer medição do conjunto institucional (GT-IoTEdu) sobre
tráfego benigno. Complementa o critério do B8 (`criterio_rejeicao_fp_b8.md`), que mediu apenas as
regras novas (B7).

## 1. Motivação e o que já se sabe antes da medição
- O B8 rodou os motores na condição ajustada (GT + B7) sobre a campanha benigna, mas **contabilizou só
  as regras B7** (SID 99xxxxx; notices `B7_*`). As saídas brutas eram temporárias e foram descartadas:
  **ninguém inspecionou os alertas institucionais nessas capturas**.
- Único caso conhecido no momento do registro: no *cluster* do MENTORED (piloto A7, estratificado), as
  regras institucionais de tunelamento DNS por profundidade (Snort `1:1000039`, Suricata `1:1000019`)
  dispararam em 5/5 execuções com consultas DNS reversas (PTR) benignas do servidor Telnet
  (`artefatos/a7_mentored/A7_RESULTADO.md` §10). Essas duas assinaturas **não** estão no mapeamento
  confirmatório v1 (não creditam detecção no B5).
- O texto da dissertação (revisão de 2026-12-02) declara que o falso positivo institucional não foi
  medido. Esta medição substitui essa ressalva por números.

## 2. Perguntas
- **P1 (operação):** quais assinaturas institucionais disparam sobre tráfego benigno, em que serviços e
  perfis, e com que frequência e intensidade?
- **P2 (cobertura):** alguma assinatura que **credita detecção** na cobertura confirmatória do B5
  (48,9% = 1.760/3.600) dispara sobre tráfego benigno? Se sim, quanto a cobertura muda sem ela?

## 3. Condição medida
- **Exatamente a condição institucional do B5:** inventário
  `analises/ids/ambiente_ids_institucional_clean_v1.json` (perfil `iotedu_on_clean_v1`), imagens
  `dissertacao/ids-iotedu-clean-{snort:3.10.0.0,suricata:8.0.6,zeek:8.2.2}-v1` conferidas por ID, e
  linha de comando gerada pela **mesma** função `build_command`/`run_task` de
  `executar_piloto_ids_desassistido.py` usada no B5. **Sem** regras B7.
- **Única diferença operacional, declarada:** as capturas benignas já são Ethernet (DLT 1). O B5
  convertia SLL2→Ethernet para o Snort (com MACs sintéticos); aqui o Snort recebe uma cópia byte a byte
  da captura, sem conversão. Suricata e Zeek recebem a captura original, como no B5.

## 4. Superfície de medição
- **Etapa 1 (capturas já existentes):**
  - campanha benigna de aplicação: 135 casos = 9 serviços × 3 perfis (baixo/médio/alto) × 5 repetições
    (`attackzoo-sbseg26/experiments/benign_135/`), a mesma do B8;
  - campanha benigna de infraestrutura: 9 casos = ARP/DNS/DHCP × 3 repetições
    (`attackzoo-sbseg26/experiments/benign_infra/`), a mesma da medição FP_INFRA.
  - Cada captura é identificada por SHA-256 no `sources.json` da coleta.
- **Etapa 2 (DNS exposto, consultas reversas, domínio de busca):** será registrada como **adendo a este
  protocolo, antes da coleta**, com as mesmas definições e grandezas.
- **L0 não é usado** como benigno (contém o ferramental do ataque; vazamento de contexto, já documentado).

## 5. Definições
- **Evento:** linha de alerta (Snort `alert_fast.txt`, Suricata `fast.log`) ou notice (Zeek `notice.log`),
  lida pelos mesmos parsers do B5 (`parsear_resultados_semanticos.py`).
- **Diagnóstico (excluído):** as mesmas `diagnostic_rules` do mapeamento confirmatório v1 — Snort GID
  `116:`; Suricata mensagens `SURICATA `; Zeek `CaptureLoss::` e `Intel_Framework_Ready`.
- **Alerta pertinente (= falso positivo):** evento não diagnóstico. Toda a captura benigna é tratada como
  benigna (não há janela de ataque nem filtro de *endpoint*).
- **Assinatura:** GID:SID sem revisão (Snort/Suricata) ou `Module::Type` (Zeek), por motor — a mesma
  normalização (`norm_sig`) do B5.
- **Papel da assinatura:**
  - **creditável:** aparece no mapeamento confirmatório v1 (`mappings`, desfecho específico ou genérico,
    para algum ataque) ou em `family_generic`;
  - **não creditável:** demais (inclui as marcadas como *unrelated* na revisão e as não mapeadas).

## 6. Grandezas (as mesmas do B8, para comparabilidade)
- **X(s, serviço, perfil)** = proporção dos casos benignos daquele serviço/perfil com ≥ 1 alerta
  pertinente da assinatura *s*.
- **Y(s)** = alertas por minuto de *s* num caso benigno (duração = primeiro ao último pacote); relata-se
  o máximo e a mediana entre os casos em que dispara.
- Também: total de casos benignos com qualquer alerta pertinente, por motor e agregado.

## 7. Classificação (descritiva; nenhuma regra é rejeitada ou alterada)
As regras pertencem ao GT-IoTEdu. Cada assinatura que dispara é classificada com os limiares do B8:
- **FP sistemático:** X > 10% nos perfis baixo+médio de algum serviço; **ou** disparo em ≥ 3/5
  repetições do perfil alto de algum serviço; **ou** Y > 5 alertas/min em qualquer caso.
- **FP esporádico:** dispara, mas abaixo de todos esses limiares.
- **Silenciosa:** nenhum disparo (não listada individualmente; só contada).
- Disparos **apenas no perfil alto** são relatados à parte (carga legítima intensa).
- Na infraestrutura (sem perfis), vale o critério de proporção (X > 10%) e o de intensidade (Y > 5/min).

## 8. Impacto na cobertura (Etapa 4, condicional e pré-definida)
- **Gatilho:** existir ao menos uma assinatura **creditável** com FP (sistemático ou esporádico).
- **Procedimento:** reler as saídas brutas preservadas do B5 (`execucoes/b5_iotedu_matriz/`) **apenas** das
  tarefas dos ataques mapeados a essas assinaturas, com o mesmo filtro de janela e *endpoint* do B5, e
  recalcular a cobertura confirmatória sem creditá-las. Duas variantes:
  1. sem as creditáveis com **FP sistemático** (variante principal);
  2. sem as creditáveis com **qualquer FP** (limite inferior).
- Relata-se 48,9% → valores recalculados, por motor e por família. É **análise de sensibilidade**: o
  resultado do B5 publicado não é substituído.

## 9. O que não muda
- O mapeamento confirmatório v1 **não** é revisado à luz destes resultados.
- Nenhuma regra (institucional ou B7) é alterada; o congelamento de 06/12 não é afetado.
- Os resultados de B5 e B8 permanecem como estão; esta medição os complementa.

## 10. Saídas
- Brutos (fora do git): `analises/ids/execucoes/fp_institucional/` (layout do B5: `tasks/<caso>/<motor>/`).
- Resultados: `analises/ids/resultados_semanticos/fp_institucional/` — `fp_por_caso.csv`,
  `fp_por_assinatura.csv`, `FP_INSTITUCIONAL_RESULTADO.md`.
- Scripts: `analises/ids/fp_institucional_coletar.py` (execução) e `fp_institucional_analisar.py`
  (agregação e classificação; separado para reanálise sem reexecutar os motores).

---

## Adendo A — Etapa 2: DNS exposto ao sensor (PRÉ-REGISTRO)

Fixado em **2026-12-02**, depois das Etapas 1 e 4 e **antes** de gerar ou medir qualquer captura desta etapa.

### A.1 Objetivo
Medir o falso positivo institucional (e o das regras novas) quando o DNS benigno é visível ao sensor,
reproduzindo localmente a condição em que o FP de DNS foi observado no *cluster*: serviços com o resolvedor
configurado como num *pod* Kubernetes.

### A.2 Premissa corrigida
Na campanha benigna do B8, a captura em `docker0` usava o filtro `<porta do serviço> and host <servidor>`, que
excluía qualquer DNS mesmo que o serviço consultasse; e os contêineres usavam o resolvedor do hospedeiro. A
ausência de DNS nas capturas era, portanto, efeito do **filtro de captura**, não da interface.

### A.3 Superfície de medição
**(a) Aplicação com DNS exposto** — `attackzoo-sbseg26/experiments/benign_135_dns/`. Mesmo desenho da campanha
do B8: 9 serviços × 3 perfis × 5 repetições = 135 casos, com cliente, perfis (inclusive o SSH recalibrado),
credenciais e janelas 10/20/10 s idênticos. Três mudanças, e só elas:
1. **resolvedor local** `dnsmasq` em `docker0`, sem servidor externo (`--no-resolv`), sintetizando nomes diretos e
   reversos para 172.17.0.0/16 (`--synth-domain`), respondendo em `cluster.local` apenas os nomes configurados
   (NXDOMAIN nos demais, como o CoreDNS) e um endereço fixo para os demais domínios;
2. **servidores com o resolvedor de um *pod***: `--dns <resolvedor>`, busca `default.svc.cluster.local`,
   `svc.cluster.local`, `cluster.local` e `ndots:5`;
3. **filtro de captura** `(<filtro do serviço> or port 53) and host <servidor>`.
O cliente continua conectando por endereço IP, como no B8 (o DNS de cliente está em (b)).

**(b) DNS de infraestrutura estendido** — `attackzoo-sbseg26/experiments/benign_infra_dns/`. Mesmo arranjo e
cadência da medição FP_INFRA (bridge dedicada, `dnsmasq` local, captura no servidor), 3 repetições de cada:
- `dns_ptr`: consultas reversas (`dig -x`) para 24 endereços da sub-rede do laboratório, em 3 rodadas;
- `dns_search`: cliente com o resolvedor de *pod* (busca + `ndots:5`) resolvendo, pela libc (`getent hosts`), os
  9 nomes curtos de serviço da campanha e os 8 domínios da FP_INFRA, em 3 rodadas. O resolvedor percorre a lista
  de busca como num *pod*.

### A.4 Validação de mecanismo (sem IDS)
Antes da coleta, um teste de 1 serviço e 1 perfil confirma que há DNS nas capturas (inspeção por `tshark`, sem
rodar motores). As capturas desse teste são descartadas e a campanha é gerada do zero.

### A.5 Definições, grandezas e classificação
Idênticas às seções 5 a 7, relatadas **separadamente** da Etapa 1. Comparação pareada por serviço e perfil com a
Etapa 1 (mesma campanha sem DNS): o FP **atribuível ao DNS** é o das assinaturas que disparam sobre pacotes da
porta 53 ou que só aparecem com o DNS exposto.

### A.6 Expectativas registradas antes da coleta
- As regras de profundidade de subdomínio (`1:1000039` Snort, `1:1000019` Suricata; não creditáveis) disparam
  com consultas reversas IPv4 (6 rótulos) e com expansões de busca que somem 6 ou mais rótulos.
- A regra nova `9906001` (rótulo hexadecimal longo) não dispara.
- Se os servidores fizerem consultas reversas a cada conexão, o FP de DNS cresce com o perfil de carga.

### A.7 Regras novas
Na mesma superfície, mede-se também a condição ajustada (GT + B7), contando só as assinaturas novas (SID
99xxxxx; notices `B7_*`), com o mesmo coletor do B8.

### A.8 Impacto na cobertura
Se surgir assinatura **creditável** com FP que não esteja entre as 47 da Etapa 1, a Etapa 4 (§8) é reaplicada com
o conjunto ampliado.

### A.9 Saídas
`analises/ids/execucoes/fp_institucional/` (mesmos brutos; casos `appdns__*` e `infradns__*`) e
`resultados_semanticos/fp_institucional/etapa2_*`.

---

## Adendo B — Tráfego corporativo padronizado (T-Rex SFR) (PRÉ-REGISTRO)

Fixado em **2026-12-04**, **antes** de gerar ou medir qualquer captura desta etapa. Responde à sugestão da banca
(M. C. Luizelli) de avaliar o tráfego benigno com um gerador *stateful* reconhecido e à crítica de baixa diversidade
dos controles benignos.

### B.1 Superfície
- **Gerador:** Cisco T-Rex v2.41 (imagem `trexcisco/trex:latest`), simulador *stateful* `bp-sim-64`, executado
  **sem placa de rede** (gera o arquivo diretamente), com o perfil padrão **SFR** (`cap2/sfr.yaml`): 15 modelos de
  tráfego de aplicações reais (Oracle, Citrix, Exchange, SMTP, POP, HTTP *browsing*/GET/POST, HTTPS, DNS, RTP, voz e
  vídeo), com taxa nominal de ~1,06 Gbit/s.
- **Três escalas**, obtidas multiplicando a taxa de conexões (`cps`) de todos os modelos por **0,001, 0,01 e 0,1**
  (~1, ~10 e ~100 Mbit/s nominais), análogas aos perfis baixo, médio e alto da campanha benigna; **60 s** por escala.
  O gerador é determinístico; uma captura por escala.
- Saída ERF convertida para pcap Ethernet com `editcap -F pcap -T ether`, sem alterar o conteúdo
  (`attackzoo-sbseg26/experiments/benign_trex/<escala>/sfr.pcap`).
- **Validação de mecanismo (sem IDS):** contagem de fluxos por modelo em cada captura, antes da coleta.

### B.2 Medição
- **Conjunto institucional:** condição do B5, coletor da Etapa 1 (`fp_institucional_coletar.py`, origem `trex`).
- **Regras novas (B7):** condição ajustada do B8, coletor do B8, como no Adendo A.7.
- Definições e grandezas: seções 5 e 6. Como não há pareamento por serviço, X e Y são relatados por escala e por
  modelo de aplicação (porta e protocolo do alerta).

### B.3 Classificação
- **FP sistemático:** dispara nas escalas ~1 e ~10 Mbit/s, ou Y > 5 alertas/min em qualquer escala.
- **FP de carga alta:** dispara apenas na escala ~100 Mbit/s (relatado à parte).
- **FP esporádico:** demais disparos.

### B.4 Impacto na cobertura
Se surgir assinatura **creditável** com FP que não esteja entre as 52 das Etapas 1 e 2, a Etapa 4 é reaplicada com o
conjunto ampliado e relatada como **variante adicional**; o valor de referência da análise de sensibilidade (40,1%)
não é substituído, porque este tráfego não é pareado aos serviços do catálogo.

### B.5 Ressalvas declaradas antes da medição
Tráfego sintético reproduzido de modelos de aplicações reais (versão de 2018 do T-Rex), com endereços fixos
(16.0.0.0/8 e 48.0.0.0/8) e portas padrão; não exercita os serviços de IoT do catálogo. `HOME_NET` e `EXTERNAL_NET`
são `any` na condição institucional, de modo que os endereços não alteram o casamento das regras.
