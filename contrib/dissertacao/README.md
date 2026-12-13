# Artefatos da dissertação

Artefatos analíticos da dissertação de mestrado *AttackZoo: um testbed reprodutível e extensível para experimentação
com ataques de rede* (Leonardo de Jesus Bitzki; orientação de Diego Kreutz e coorientação de Leandro Márcio Bertholdo;
Programa de Pós-Graduação em Engenharia de Software, Universidade Federal do Pampa, 2026).

Aqui estão o protocolo analítico, os critérios pré-registrados, os scripts, os arquivos de definição e os resultados
das três frentes que respondem às questões QP4 a QP6, além das regras novas e dos modelos congelados.

*English summary.* Analysis artifacts of the AttackZoo master's dissertation: the analytic protocol and pre-registered
criteria; scripts, experiment definitions and results of the three analysis fronts (A: transfer to clusters,
emulated and real networks; B: Snort, Suricata and Zeek coverage, with new rules; C: feature characterization, with
the frozen models); and pointers to the published datasets. Raw captures, engine outputs and the private
institutional ruleset are not included; see "O que não está aqui".

## O que há aqui

| Pasta | Conteúdo | Frente |
|---|---|---|
| `protocolo/` | Protocolo analítico v1.1, configuração, taxonomia dos ataques e os critérios pré-registrados das verificações (ablação E1, teste de cenário em L0 E2, rotulagem das sondas E3, perda, *jitter* e MTU, DHCP no Zeek 8, regressão das regras novas, ganho em run05) | todas |
| `artefatos/a1_portabilidade_k8s/` | Manifestos Kubernetes e verificação funcional dos 60 ataques | A |
| `artefatos/a4_perfil_rede/` | Matriz de latências da Rede Ipê transcrita e o recorte usado na emulação | A |
| `artefatos/a6_sensibilidade/` | Envelope de transferência por emulação (latência × vazão) e a extensão de perda, *jitter* e MTU | A |
| `artefatos/a7_mentored/` | Arquivos de definição (YAML) das execuções no MENTORED, simulador local do orquestrador e análises da verificação em rede real, da comparação entre ambientes e da camada 2 entre sítios | A |
| `artefatos/cluster_ufrgs/` | Executor e análises no *cluster* Kubernetes da UFRGS: comparação entre ambientes, camada 2, latência emulada e origem do excesso de ACKs (`tf_a4/`) | A |
| `analises/perdas_filas/` | Perdas e filas no ambiente local | A |
| `analises/ids/` | Ambientes dos motores, execução e leitura das matrizes, cobertura confirmatória por tarefa e por família (`resultados_semanticos/`), diagnóstico das não detecções, regras novas (`b7_regras_novas/`), verificação da exaustão DHCP no Zeek 8 (`b3a_pos_congelamento/`) e falso positivo institucional em forma agregada | B |
| `artefatos/b_modo_online_evidencia_secundaria/` | Evidência secundária do modo *online* | B |
| `artefatos/regras-gt/` | Identificadores do conjunto institucional (mapeamento confirmatório entre assinaturas e ataques, falso positivo por assinatura), sem o texto das regras; ver o README da pasta | B |
| `analises/preparacao_qp4/` | Rotulagem restritiva, seleção de atributos, *pipelines* congelados com os modelos (`execucoes/confirmacao_validacao_a2_run04_catalogo_v2/development_fit/`), resultados no teste protegido (run05), interpretação por SHAP e os testes E1, E2 e E3 | C |
| `analises/campanha_benigna/` | Executor e auditoria da campanha benigna usada como controle | C |
| `analises/ntlflowlyzer/` | Reextração e avaliação da trilha de fluxo | C |
| `analises/manifesto_canonico/`, `dicionarios_atributos/`, `verificacao_trafego_l0/`, `resultado_diagnostico_l0/` | Auditoria da campanha canônica, dicionários de atributos e verificações do nível L0 | C |

Os documentos `RESULTADO_*`, `*_RESULTADO.md` e `PROPOSTA_*` de cada pasta descrevem o que foi executado, as previsões
e os resultados.

## Dados que acompanham

| Material | Onde |
|---|---|
| Código do *testbed* (catálogo de 60 ataques, orquestração, captura e extração) | raiz deste repositório |
| Conjuntos de dados derivados da campanha de 1.200 execuções | DOI [10.6084/m9.figshare.33023765](https://doi.org/10.6084/m9.figshare.33023765) |
| Capturas das campanhas benignas: 423 capturas em seis conjuntos (controle da frente C, regressão das regras novas, variantes de DNS, infraestrutura e T-Rex), CC BY 4.0 | DOI [10.6084/m9.figshare.35308183](https://doi.org/10.6084/m9.figshare.35308183) |

## O que não está aqui, e por quê

- **As 1.200 capturas brutas da campanha** (cerca de 460 GiB). O volume inviabiliza a publicação; as capturas são
  preservadas pelo autor, e a campanha pode ser regenerada com este *testbed*, cuja variação mediana entre repetições é
  de 0,59%.
- **As saídas dos motores e as extrações intermediárias** (cerca de 1,4 TB). São regeneráveis a partir das capturas e
  das imagens dos motores, fixadas por *digest* nos arquivos de ambiente de `analises/ids/`.
- **Os dados das execuções** no MENTORED, no *cluster* da UFRGS e na emulação. São regeneráveis a partir dos arquivos
  de definição e dos scripts publicados.
- **O conjunto institucional de regras do GT-IoTEdu**, e qualquer arquivo que o reproduza ou descreva sua lógica. O
  repositório é privado, por decisão do GT; por isso, a condição institucional não pode ser reexecutada por terceiros.
  Os resultados registram só os identificadores das assinaturas (SID, mensagem, nome da notificação) e os alertas
  observados. Os arquivos com esses identificadores estão reunidos em `artefatos/regras-gt/`; alguns scripts de
  `analises/ids/` só rodam depois de devolvê-los aos caminhos originais, como explica o README daquela pasta.
- **PDFs, capturas avulsas e registros de execução.** Os PDFs são versões de documentos `.md` publicados ao lado; as
  capturas e os registros seguem a política deste repositório, que não os versiona.

## Ajustes feitos para a publicação

- O nome interno do *cluster* da UFRGS foi generalizado em pastas, arquivos, rótulos e textos (`cluster_ufrgs/`,
  `ufrgs_*`, `CLUSTER_UFRGS_*`, `ufrgs-mesmo-no`, `ufrgs-nos-distintos`), e os nomes dos nós viraram
  `*.cluster-ufrgs.example`.
- Em `analises/verificacao_trafego_l0/capturas_l0.csv`, os IPs públicos foram substituídos por `externo-NN`. Eles
  vinham do tráfego de fundo do hospedeiro nas capturas feitas sem filtro.
- Dois arquivos foram publicados primeiro no commit `dd7094f` e generalizados depois:
  `protocolo/criterio_dhcp_zeek8_b3a.md` (SHA-256 da versão original:
  `6ae6ec2407cedb6914cd622bdab14dceaee8bbc36365cb946482a67ac4cf03d1`) e
  `analises/ids/b3a_pos_congelamento/b3a_dhcp_zeek8.py`.
- Em `analises/ids/b7_regras_novas/README_B7.md`, a referência à descrição interna das regras do GT virou uma nota.
- Em `artefatos/regras-gt/.../FP_INSTITUCIONAL_RESULTADO.md`, os exemplos que citavam trechos das regras do GT foram
  reescritos pelo efeito, sem o texto das regras.
- Os scripts preservam o layout original: o repositório da dissertação ao lado de `attackzoo-sbseg26`, com caminhos
  absolutos da máquina do autor em parte deles. Para reexecutar, ajuste os caminhos.

## Licença

Código sob a licença BSD 3-Clause, como o restante deste repositório. Os dados das campanhas benignas estão sob CC BY
4.0, no registro indicado acima.

## Como citar

BITZKI, L. J. *AttackZoo: um testbed reprodutível e extensível para experimentação com ataques de rede*. Dissertação
(Mestrado) — Programa de Pós-Graduação em Engenharia de Software, Universidade Federal do Pampa, 2026.

BITZKI, L.; KREUTZ, D.; BERTHOLDO, L.; KAPELINSKI, C. AttackZoo: A Reproducible Testbed for Attack Execution and
Network Traffic Dataset Generation. In: *Anais Estendidos do XXVI Simpósio Brasileiro de Cibersegurança (SBSeg
2026)*, Salão de Ferramentas, p. 109–118. DOI: [10.5753/sbseg_estendido.2026.33492](https://doi.org/10.5753/sbseg_estendido.2026.33492).
