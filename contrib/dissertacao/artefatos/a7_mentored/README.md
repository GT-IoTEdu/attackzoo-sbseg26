# A7 — MENTORED Testbed (Frente A / QP4)

Execução de ataques do AttackZoo no testbed distribuído MENTORED
(<https://mentored-testbed.cafeexpresso.rnp.br/>), operado só pela interface web.
Este diretório substitui a antiga pasta `~/claude-projects/portabilidade-mentored/`.

## Estado (24/11/2026)

- **Pipeline do portal validado com 4 execuções reais (451–454)**, todas com coleta completa.
  Rodaram um ataque do AttackZoo (`dos_http_simple`), SYN em baixa taxa e um cenário DVWA com
  cliente benigno, em três regiões (ids-go, ids-rs, ids-mg).
- **RTTs reais medidos:** ids-rs↔ids-go 30,7–30,9 ms; ids-mg↔ids-go 14,9 ms.
- **Layout de rede real:** não existe `net1`. Os nomes resolvem para a `eth0` (Calico). Cada
  link da topologia vira um enlace VXLAN L2 ponto a ponto (`vx1-*`, UDP 9999).
- **Piloto A7 concluído (25/11):** 15 execuções (5 rodadas × GO-GO/MG-GO/RS-GO), 90 ataques, todos
  nas janelas. **O envelope A6 se confirma no WAN real**: detecção 75/75 por motor; retenção
  request-response a ~1 ponto do previsto a 30 ms; a varredura web a 30,7 ms gera os mesmos 71 fluxos
  do netem a 30 ms, com IAT a 4%. A emulação não modela o anti-spoofing da infraestrutura (SYN
  forjado: 0 pacotes), e o "aumento do SSH sob latência" do A6 não se reproduz. Ver `A7_RESULTADO.md`.

## Conteúdo

| Caminho | O que é |
|---|---|
| `PROPOSTA_PILOTO_A7.md` | Proposta do piloto (aprovada em 24/11): subconjunto (6 ataques do A6), desenho, previsões, plano até 06/12, salvaguardas |
| `a7_gerar_yamls.py` → `experimentos-piloto/` | Gerador dos 3 ExperimentDefinitions do piloto (GO-GO, MG-GO, RS-GO), com wrapper, limites de RAM e encerramento garantido |
| `A7_RESULTADO.md` | **Resultado do piloto** (concluído, 15 execuções): retenção × previsão, detecção, RTT, IAT/fluxos, leitura para a QP4, notas metodológicas |
| `a7_fluxo_web_ntl.py` → `a7_fluxo_web.csv` | IAT e nº de fluxos da varredura web com o NTLFlowLyzer da trilha C, mesma agregação do D1 §2.3 |
| `gerar_figura_a7.py` → `figuras/a7_retencao_rtt.pdf` | Figura do Cap. 7 (fig:a7-retencao-rtt): retenção × RTT, netem (A6) vs. WAN real (A7), com os modelos. Requer matplotlib (venv do attackzoo) |
| `a7_resumo.csv` | Resumo por ataque × posicionamento (mediana [mín–máx] das 5 rodadas) |
| `a7_analise.py` → `a7_resultados.csv` | Análise: janela do ataque, pacotes, 3 motores GT v1 (mesmas imagens do A6), RTT, IAT por fluxo, retenção vs GO-GO e previsões do A6 |
| `GUIA_PORTAL_MENTORED.md` (+ `.pdf`) | Como usar o portal: passo a passo na UI, contrato do `entry.sh`, armadilhas, API, resultados das execuções de validação (§9). O PDF pode estar defasado em relação ao `.md` |
| `experimentos-portal/` | ExperimentDefinitions enviados ao portal (00 conectividade, 01 dos_http_simple, 01b SYN, 02 DVWA) |
| `simular_mentored.py` | Simula localmente (Docker) a orquestração do MENTORED para validar um YAML antes de enviá-lo |
| `imagens_portadas/` | Fontes das imagens `docker.io/leftredshift/{attacker-web-dos,client-web-benign,server-web-dvwa,server-web-simple}:v0.1` (porte sobre `mentored-base`, out/2026), com o README do porte e os YAMLs de exemplo da época |
| `execucoes/` | **Fora do git** (`artefatos/*/execucoes/`): pacotes baixados do portal e saídas do simulador. Mantenha uma cópia fora da máquina |

## Execuções no testbed (manifesto)

Pacotes em `execucoes/validacao_portal/` (451–454) e `execucoes/piloto/` (455 em diante). O SHA-256 permite conferir a integridade da cópia guardada fora do git.

| Exec. | YAML | Regiões | Resultado-chave | Tamanho | SHA-256 |
|---|---|---|---|---|---|
| 451 | `00-conectividade` | ids-go ← ids-rs | ping 20/20, RTT 30,7 ms; layout eth0 + VXLAN | 14.158 B | `a069184d2c67e0e84e70bdbe2121ea2b2987bed68880999ee8f74537638b091b` |
| 452 | `01-web-dos-attackzoo` | ids-go ← ids-rs | 267 req. em t0+32…61 s; RTT 30,7 ms | 204.073 B | `779c5380e430a2148f859231ddfe0adaeb34e1024b6e3fc1df5cc97908aa3792` |
| 453 | `01b-syn-baixa-taxa-generic-botnet` | ids-go ← ids-rs | 2.916 SYN enviados / 2.915 recebidos, ~97 pps; pcap Ethernet | 419.155 B | `4a6a1a165a1d9f57d3d86bab93b7b5599a2da1fc40049f83e550fcdcdcb5f5d1` |
| 454 | `02-cenario-web-dvwa` | ids-go ← ids-rs, ids-mg | ataque 266 req. em t0+91…120 s; cliente 37 req.; RTT mg 14,9 ms | 233.355 B | `69ddc5d77b219279fc01f132b075493a7243285045aaf1e416c2363d469cf97a` |
| 455 | `a7-go-go` (1ª versão) | ids-go ← ids-go | **smoke do piloto**: 6 ataques nas janelas, encerramento ok, `/MENTORED_*` injetados em todos os containers, 2 containers/pod e `resources` aceitos; **capturas não coletadas** (`persistent_volume_path` com 1 entrada; corrigido) | 736.123 B | `56e1a87302130fbafd8b187e876642ce9945c358f46748160130d433d6ca0fc8` |
| 456 | `a7-go-go` | ids-go ← ids-go | **piloto r1**: 6 ataques ok; linha de base (RTT 0,04 ms) | 3.586.647 B | `3ab26454b1944db7d2c0690fb7a9888b50cbfe401edfd1ced16c1e3cd1930b42` |
| 457 | `a7-rs-go` | ids-go ← ids-rs | **piloto r1**: RTT 30,7 ms; coap 24%, web 5%, icmp/pscan 100%, ssh 95%, syn 0 | 1.614.721 B | `873fe5f5ab755fc8b256e326d4c245cf9d1cfe0f157acd4c6b8e2f76b279acf3` |
| 458 | `a7-mg-go` | ids-go ← ids-mg | **piloto r1**: RTT 13,4 ms; coap 51%, web 11%, icmp/pscan ~100%, ssh 98%, syn 0 | 1.782.976 B | `98df870a58d11a157969dd26e2c21573fc1b8cceadc533bf60ce8b9e0df01509` |
| 460 | `a7-go-go` | ids-go ← ids-go | **piloto r2** | 3.591.382 B | `4b751fe5f087a9df1174922d8d3a8ee393b11721f68808703e6a401c7f64f3e2` |
| 461 | `a7-rs-go` | ids-go ← ids-rs | **piloto r2** | 1.630.647 B | `09251ee94accc8b1550e76c2c126b2df8f01d953c1c78113fe1ed3bee3c54551` |
| 462 | `a7-mg-go` | ids-go ← ids-mg | **piloto r2** | 1.759.061 B | `9e4e8959bc65a2b4bba459ca4af08bdf33c7b0ee10335b469f5eca7a9d359f4d` |
| 463 | `a7-go-go` | ids-go ← ids-go | **piloto r3** | 3.599.805 B | `3a32ce9a08d4781735aea0177072e3a3eb5b79c1038d444da2ad68ca73cbf73b` |
| 464 | `a7-rs-go` | ids-go ← ids-rs | **piloto r3** | 1.635.661 B | `41d9fa428ec5ad5b1b7ea943081bca600e4f5f69ed8aafc0f76690f347fd0092` |
| 465 | `a7-mg-go` | ids-go ← ids-mg | **piloto r3** | 1.775.823 B | `2c2285c84e8caf2b50fdf76ecd4e677fae5f7f16e2371bbc9788130d492cac89` |
| 466 | `a7-go-go` | ids-go ← ids-go | **piloto r4** | 3.586.781 B | `40e7a1d4e57a8701c9e4a7fa209a57f4f119773bdae187b0976a2dc3c2b7897b` |
| 467 | `a7-rs-go` | ids-go ← ids-rs | **piloto r4** | 1.641.140 B | `8f46392d1a8073498198a0f46adf194a637708c948ddc3e6853706a1335b042d` |
| 468 | `a7-mg-go` | ids-go ← ids-mg | **piloto r4** | 1.771.670 B | `5f7e7d6c78a79726d005bb3af2f85cf7a458afdec83dc639ba484975f994d237` |
| 469 | `a7-go-go` | ids-go ← ids-go | **piloto r5** | 3.586.907 B | `67b5bcfcdd6d44bacc0c0d8d260c561c3c0175ee24a890b895ae78e11b409240` |
| 470 | `a7-rs-go` | ids-go ← ids-rs | **piloto r5** | 1.616.076 B | `a65a7bb7ffc37b8931b19e4919c49c28c8fd4b303ee8e67613c8596fd8c71259` |
| 471 | `a7-mg-go` | ids-go ← ids-mg | **piloto r5** | 1.761.754 B | `e524d0029acad60ac58db33150a8ac1893ac1e66b5db8e24f716a68bacb44569` |
| 473 | `a7-pe-pe` | ids-pe ← ids-pe | **4º ponto**, linha de base PE r1 | 3.575.985 B | `273154101d7b9cc03be12f48599c23ba3a63b4abdee136243f7f17cc4d9cf3be` |
| 474 | `a7-rs-pe` | ids-pe ← ids-rs | **4º ponto**, RTT medido ~53 ms r1 | 1.578.830 B | `53be959413414fd353b175f6b1015e4ef4740165a61f3fe6fe2a26a5460ae077` |
| 475 | `a7-pe-pe` | ids-pe ← ids-pe | **4º ponto**, linha de base PE r2 | 3.568.775 B | `14900bba57f6c9891d046eb8a6ba578f742dc620b3083f194938e44eb83a8b8f` |
| 476 | `a7-rs-pe` | ids-pe ← ids-rs | **4º ponto**, RTT medido ~53 ms r2 | 1.605.059 B | `8aa853d883c60920a62be8785d904572ea20b010090ae56bfaa41ec8f5b3b7b0` |
| 480 | `a7-rs-pe` | ids-pe ← ids-rs | **4º ponto**, RTT medido ~53 ms r3 | 1.575.402 B | `3d3cf5f60cc2a51c537f699a383abba1a12e41fc752ce18e029cdca6af14e522` |
| 481 | `a7-pe-pe` | ids-pe ← ids-pe | **4º ponto**, linha de base PE r3 | 3.575.684 B | `48d7b67252757583575565310100162d838e7bc24140cbedf6d1cb54f895d387` |
| 494 | `a7-pe-pe` | ids-pe ← ids-pe | **4º ponto**, linha de base PE r4 | 3.574.904 B | `406faa41203dc25a53bbeba4e81a93fab144e996fc0324ebfd002ccca28f2344` |
| 495 | `a7-pe-pe` | ids-pe ← ids-pe | **4º ponto**, linha de base PE r5 | 3.574.105 B | `aeb12b1b7daff5e7272e8bac574a5bbbb6e488698ba781478170fc5abf688b85` |
| 496 | `a7-rs-pe` | ids-pe ← ids-rs | **4º ponto**, RTT medido ~53 ms r4 | 1.552.188 B | `1392b70503cff18b5fde9dc55595409ad3af0debb7159d2d04596689d5238d8f` |
| 497 | `a7-rs-pe` | ids-pe ← ids-rs | **4º ponto**, RTT medido ~53 ms r5 | 1.559.456 B | `09626817cbfb23cd557a17c38163cd15a23854086f676605466a92984c9b8087` |
| 498 | `a7-estrat-a-go-go` | ids-go ← ids-go | **estratificado A** r1 | 3.332.105 B | `81f6c9f751cb8541a0ea9ce359d5b6a313a19288e810eb3469c5965cb9f21c31` |
| 499 | `a7-estrat-b-go-go` | ids-go ← ids-go | **estratificado B** r1 | 617.922 B | `2b47dc626f6ec5af58791bd28086f8665988a5e49a0fa82f9a6c9de6b08ec48a` |
| 501 | `a7-estrat-a-go-go` | ids-go ← ids-go | **estratificado A** r2 | 3.472.821 B | `f8e49fe879413a25ca18ba40f72d58f110efa2b8e717245f2a208abe035926e3` |
| 502 | `a7-estrat-b-go-go` | ids-go ← ids-go | **estratificado B** r2 | 617.906 B | `801380656090ba942487c3575748e08e223de0519a9acf8aeb9726aaba9b6201` |
| 503 | `a7-estrat-a-go-go` | ids-go ← ids-go | **estratificado A** r3 | 3.556.728 B | `ce1159fc99f317e7ed915cc92acbe34d62feb24548b2b30a48dfba758b7bfe7e` |
| 504 | `a7-estrat-b-go-go` | ids-go ← ids-go | **estratificado B** r3 | 618.098 B | `31b405cadc32ba4114e643c426fd8a096a865f580c56177de15b66b157c70b32` |
| 505 | `a7-estrat-a-go-go` | ids-go ← ids-go | **estratificado A** r4 | 3.398.211 B | `cd5ea4e794339bab653120964cc9eb4bc1fc3f6625f713e6966e9a0671fb0b5c` |
| 506 | `a7-estrat-b-go-go` | ids-go ← ids-go | **estratificado B** r4 | 619.311 B | `9899b8a53d84e884887ef593db5dbfa7e30cb3f22d35538c14f251023b170633` |
| 507 | `a7-estrat-a-go-go` | ids-go ← ids-go | **estratificado A** r5 | 3.425.060 B | `a9ef308e64a71e2a25129c31287ed17f399bf3eebcb377e30300bb2a76331429` |
| 508 | `a7-estrat-b-go-go` | ids-go ← ids-go | **estratificado B** r5 | 616.642 B | `6052170c5788a1c464af79da5f3798c2b0e6798d8d18fbcf382f1d05089a1abe` |

A execução 455 fica em `execucoes/piloto/` e não entra na análise do piloto (não há captura).
As execuções 451 e 452 usaram a versão anterior dos YAMLs, com captura em `any` (SLL v1). Os YAMLs
atuais capturam em `eth0` (Ethernet), mudança validada na 453/454.

### TF-A2b — camada 2 entre sítios (`execucoes/l2/`)

Fora do git desde 11/12/2026 (pacotes com captura de ~6,8 MB), inclusive os pilotos 582–584, retirados do índice
com `git rm --cached`. Guarde uma cópia fora da máquina. Pré-registro, registro de execução e resultado em `PROPOSTA_A7_L2.md`.

| Exec. | YAML | Regiões | Papel | Tamanho | SHA-256 |
|---|---|---|---|---|---|
| 582 | `a7l2-00-enlace` | ids-go ← ids-rs | piloto, falhou (troca antes da plataforma) | 5.632 B | `70906fa31b18c530b7c764c1a777cef3102b499c269d6204090fff2dcf37b665` |
| 583 | `a7l2-00-enlace` | ids-go ← ids-rs | piloto, falhou (só a ponta de destino configurada) | 6.474 B | `339aee026394cf21be18facc01dd6fbb275a228b302bf7a8cc2c4a66698a7353` |
| 584 | `a7l2-00-enlace` | ids-go ← ids-rs | piloto aprovado (ARP, enlace nos dois *pods*) | 7.168 B | `4b665b202f6e4057249f9b0d227aa6f6bcf3e6640f1e14a11bffeee3ae25834c` |
| 588 | `a7l2-go-go` | ids-go ← ids-go | **descartada** (auxiliar só reconhecia `vx1-*`) | 20.572 B | `a38558b0effb4e376a9eb4546d23bd17094e10dfb17acb2eb01806033d3cd2a9` |
| 589 | `a7l2-rs-go` | ids-go ← ids-rs | **descartada** (auxiliar só reconhecia `vx1-*`) | 20.265 B | `af50fbf4125cfac58f1baf19ccec1967e78806d5d8a9d8138b925b95a3a28d5e` |
| 590 | `a7l2-go-go` | ids-go ← ids-go | **descartada** (auxiliar só reconhecia `vx1-*`) | 20.771 B | `c7d72043eb997f44bebec5b1b83bddce65cdad60104ab448dd86aa91fd57def1` |
| 591 | `a7l2-rs-go` | ids-go ← ids-rs | **descartada** (auxiliar só reconhecia `vx1-*`) | 20.566 B | `56904f57760d82ae2d119cd9b8ec81d2682c7b57555914595536210eccbda9d6` |
| 592 | `a7l2-go-go` | ids-go ← ids-go | **descartada** (auxiliar só reconhecia `vx1-*`) | 20.642 B | `f07ff08ce0d5af98f3b64854fd7162c032af516fa16ef169df21210ceefb6727` |
| 593 | `a7l2-rs-go` | ids-go ← ids-rs | **descartada** (auxiliar só reconhecia `vx1-*`) | 20.638 B | `ed6f702102d992eb518f8992be245a9f9be5f3f1c7be695b6998397d3a658f93` |
| 594 | `a7l2-go-go` | ids-go ← ids-go | **descartada** (auxiliar só reconhecia `vx1-*`) | 20.662 B | `fb5c2e964204fc6d388a1331707f682e2e181a7a9c8e349aa3596527e6b3f91a` |
| 595 | `a7l2-rs-go` | ids-go ← ids-rs | **descartada** (auxiliar só reconhecia `vx1-*`) | 20.635 B | `4d8f2d5f8840db15624a8a3bb5b1c1567f4a6fb2e1bba013aa305874baef7645` |
| 596 | `a7l2-go-go` | ids-go ← ids-go | **descartada** (auxiliar só reconhecia `vx1-*`) | 20.464 B | `60b74909f27723dc1f2f59b49dbda69f807d619228c5f5b51ce2d20dedcb187b` |
| 597 | `a7l2-rs-go` | ids-go ← ids-rs | **descartada** (auxiliar só reconhecia `vx1-*`) | 20.575 B | `79af733ff33489da8163cb28236d3e4b6ef7f9c08a6842fb5ed25b1441f5d7b8` |
| 598 | `a7l2-rs-go` | ids-go ← ids-rs | `rs-go` r1 (conferência) | 6.731.564 B | `514ea8cb1e344408c30c0b7b74d1445284a82c5c3aeb52082f8c5780a110b162` |
| 603 | `a7l2-go-go` | ids-go ← ids-go | `go-go` r1 | 6.857.188 B | `11405e84a2f1e326c3f9ed8d9229667d1f9ee9dc1cf2b365347b81cc1b94b259` |
| 604 | `a7l2-rs-go` | ids-go ← ids-rs | `rs-go` r2 | 6.795.130 B | `e798d1cd471c31fc70b02b5c11d0bd1c2c57cd4fdd4bab5357c5e0e204e87308` |
| 606 | `a7l2-rs-go` | ids-go ← ids-rs | `rs-go` r3 | 6.775.288 B | `224749d537fe07049c75beae66959b8f33f220263ba49e61d91e6bfb74267361` |
| 607 | `a7l2-go-go` | ids-go ← ids-go | `go-go` r2 | 6.924.207 B | `da467b6be8a7aa9d5a25da99fadf9df71e52515273dc30bb2699d47fc46c787c` |
| 609 | `a7l2-rs-go` | ids-go ← ids-rs | `rs-go` r4 | 6.668.291 B | `2bc8f6638cc22ceb7e71f6214c61cd5c2c8ffd31f9ff4d887774312ef9b9e15e` |
| 610 | `a7l2-go-go` | ids-go ← ids-go | `go-go` r3 | 6.788.749 B | `f9bb672270dcff0b21def6f4220caaee97031361b436404600b79571f982b13f` |
| 611 | `a7l2-rs-go` | ids-go ← ids-rs | `rs-go` r5 | 6.685.935 B | `d62c403c1536bd4cdd145620eb6630941db0bd20232a449597af852f3e0b60a9` |
| 612 | `a7l2-go-go` | ids-go ← ids-go | `go-go` r4 | 6.841.129 B | `9da7c046d9b248840a14798dbe0fb62a1817b689e441f182161d552d8a50b3e7` |
| 613 | `a7l2-go-go` | ids-go ← ids-go | `go-go` r5 | 6.880.524 B | `1c9e3e3e000713a561bf0c3e25ec14ed8c16d73ef08ff2d03cf1b9e78868e86b` |

## Reproduzir

```bash
# validar um YAML localmente (saída em execucoes/simulacao/, fora do git)
/usr/bin/python3 simular_mentored.py experimentos-portal/01-web-dos-attackzoo.yaml --duracao 75
# no portal: Projeto → Nova Definição (upload do YAML) → Nova Execução (duração + cluster) → download
```

## Roteiro de execução do piloto A7

Definições geradas por `a7_gerar_yamls.py` em `experimentos-piloto/` (não editar à mão;
regenerar). Uma execução = uma repetição dos 6 ataques.

1. **Criar as 3 definições** no portal (upload uma vez cada): `a7-go-go.yaml`, `a7-rs-go.yaml`,
   `a7-mg-go.yaml`.
2. **Executar em ordem intercalada**, sempre com **Duração = 280 s** e sem pós-processamento:
   rodada 1 → GO-GO, RS-GO, MG-GO; rodada 2 → idem; rodada 3 → idem. Rodadas 4–5 se o prazo permitir.
3. **Teste de fumaça: feito na execução 455** (versão anterior dos YAMLs). Os 6 ataques rodaram nas
   janelas e encerraram sozinhos, mas as capturas não foram coletadas (`persistent_volume_path`
   posicional; corrigido). **Suba de novo as 3 definições** (versão atual) e recomece a rodada 1 pelo
   GO-GO. Verificação opcional durante a execução: por volta de t0+90 s, pod `alvo-pscan` → container
   `capture` → `ls -la /app/results` deve mostrar `alvo-pscan.pcap`. Pods Alpine (`atk-syn`,
   `atk-coap`, `alvo-coap`) não abrem terminal (o terminal exige bash); isso é esperado.
4. **Baixar cada execução** para `execucoes/piloto/`, mantendo o nome `experiment_<id>.tar.gz`.
   A análise identifica o posicionamento pela definição embutida no pacote. Cerca de 90 MB por
   execução (ICMP ~68 MB, varredura web ~20 MB).
5. **Analisar:** `/usr/bin/python3 a7_analise.py execucoes/piloto/` → `a7_resultados.csv` + resumo.

**Extensão: 4º ponto RS→PE** (previsões registradas em `PROPOSTA_PILOTO_A7.md` §9). Suba
`experimentos-piloto/a7-pe-pe.yaml` e `a7-rs-pe.yaml` e execute 5 rodadas intercaladas (PE-PE → RS-PE), sempre com
**280 s**, baixando para `execucoes/piloto/` como antes. A análise identifica os posicionamentos novos e usa PE-PE
como linha de base do RS-PE.

**Extensão: estratificado (A2/A3)** (desenho e expectativas em `PROPOSTA_PILOTO_A7.md` §10). Suba
`experimentos-piloto/a7-estrat-a-go-go.yaml` e `a7-estrat-b-go-go.yaml` e execute 5 rodadas intercaladas (A → B),
**240 s** cada, baixando para `execucoes/piloto/`. O braço Docker roda localmente (o mesmo YAML no
`simular_mentored.py`, em `execucoes/braco_docker/<nome>/rN/`). Para analisar os dois braços:
`/usr/bin/python3 a7_estrat_analise.py`.
