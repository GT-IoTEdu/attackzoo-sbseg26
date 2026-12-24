# Teste causal da resolução de nomes: resultado

Avaliação de 23/12/2026.

- **Pré-registro:** `PREREG_C2ST_NAMES.md`, aprovado em 23/12 às 11:22 com as três decisões da Seção 9. O SHA-256
  foi conferido pelo executor no início e de novo nesta avaliação (OK).
- **Execução:** `experiments/name_resolution/run_names.sh`, sem erros, de 23/12 11:24 a 13:13, no *kernel*
  6.8.0-147. Coleta 11:24–12:12 (10 execuções), recorte 12:14 (60 janelas, 0 erros), verificação do `Host` 12:14,
  extração 12:16 (0 falhas), classificador 12:16–13:13 (rc=0). Nenhum contêiner ou rede `ms*` restou.
- **Tabelas completas:** `SUMMARY_C2ST_NAMES.md`, gerado por `summarize_names.py` (escrito antes dos resultados).
  Dados em `results_c2st_phase2_names.csv`, `group_importance_phase2_names.csv` e
  `experiments/name_resolution/windows/host_check.csv`.

## 1. Síntese

1. **O mecanismo está confirmado causalmente.** Na mesma sessão, a única mudança (`-nolookup`) faz a varredura web
   passar de "distinguível" (N1: 0,861) a "indistinguível" do MENTORED (N2: **0,525** [0,515; 0,534]), sem mexer na
   varredura de portas, que é o controle (0,500 e 0,501). A separação de N1 vem só do grupo de tamanho (0,859; os
   demais grupos 0,499–0,501).
2. **As 10 previsões se cumpriram**, inclusive as firmes de que o tamanho das janelas sem resolução reversa
   coincidiria com o do MENTORED (−0,004%) e de que o par com o controle (E2r) replicaria o E2 da fase 2 (0,859 contra
   0,857).
3. **O controle de sessão C3 passou** (0,497–0,500). Pela regra da Seção 7, é permitido combinar, declarando, o E2
   da sessão 2 (varreduras de portas e de SO, força bruta MQTT) com o N2 da sessão 3 (varredura web).
4. **Consequência para o artigo:** com MTU, endereços e resolução de nomes igualados, **4 dos 7** ataques elegíveis
   ficam indistinguíveis do MENTORED (varreduras de portas, de SO e web, força bruta MQTT). O Slowloris fica
   inconclusivo (0,553, por uma dobra com alvo de 9 caracteres), e a enumeração de diretórios e a publicação MQTT
   seguem distinguíveis.

## 2. Validade e verificação da manipulação

| Verificação | Resultado |
|---|---|
| **`Host` por janela** (`check_host.py`) | 10 de 10 janelas passaram, com fração 1,0000. Braço `s3`: `ms<pid>-alvo-web-0-server.ms<pid>-net`, 39 caracteres em todas as rodadas (pids 500069 a 590054). Braço `nolookup`: `10.50.7.136`, 11 caracteres. Em ambos, 22.014 requisições com `Host` variável, 4 sem `Host` e 2 com `Host: Nikto` fixo. |
| **Requisições por janela** (previsão 2) | 22.020 em todas as 10 janelas; diferença 0,00%. **Confirmada.** |
| **Tamanho das janelas web** (previsão 3) | `nolookup` 19.790.933 bytes em média (19.790.920–19.790.960), −0,004% do MENTORED (19.791.774; 19.791.292–19.792.356). `s3` 21.011.888, +6,165%, como na fase 2 (21.011.919). **Confirmada.** |
| **Rede** | MTU 1.450 e IPs 10.50.7.130–141 conferidos nas 10 execuções. |
| **Imagens e *kernel*** | Iguais às da fase 2; 6.8.0-147. |
| **C3** (previsão 1) | Varredura de portas 0,500, web 0,497 [0,479; 0,514], agregado 0,498; nenhum "invertido". **Passou.** |

O `Host` dos cinco MENTORED da varredura web também foi conferido: é sempre um IP 10.50.7.x de 11 caracteres (172,
140, 190, 158, 140), o mesmo comprimento do braço `nolookup`.

## 3. Previsões contra os resultados (conjunto sem temporais)

| # | Previsão | Resultado |
|---|---|---|
| 1 | [F] C3 indistinguível em portas e web, sem invertido | **Confirmada** (Seção 2). |
| 2 | [F] mesmo número de requisições (≤ 1%) | **Confirmada** (0,00%). |
| 3 | [F] janelas `nolookup` a < 0,1% do MENTORED; `s3` ~6% acima | **Confirmada** (−0,004% e +6,165%). |
| 4 | [F] N1 web distinguível; tamanho separa; contagem, *flags* e pilha não | **Confirmada:** 0,861 [0,859; 0,862], p = 0,0099; tamanho 0,859; contagem 0,501, *flags* 0,500, pilha 0,499. Queda por permutação do tamanho: 0,361. |
| 5 | [F] N1 portas indistinguível | **Confirmada** (0,500). |
| 6 | [F] E2r web distinguível; tamanho separa | **Confirmada:** 0,859 [0,850; 0,868]; tamanho 0,859. Replica o E2 (0,857 [0,842; 0,872]). |
| 7 | [F] E2r portas indistinguível | **Confirmada** (0,501). |
| 8 | [F] N2 web indistinguível; tamanho não separa | **Confirmada:** 0,525 [0,515; 0,534]; tamanho 0,525 ("não separa"), contagem e *flags* 0,517, pilha 0,508. |
| 9 | [F] N2 portas indistinguível | **Confirmada** (0,501). |
| 10 | [E] N2 agregado indistinguível (portas, web, força bruta SSH) | **Confirmada:** 0,526 [0,514; 0,538]. |

Regras da Seção 7: mecanismo confirmado (4 e 8, com 2); mitigação completa da varredura web; C3 passou; E2r replicou
o E2. Nenhuma regra de contingência foi acionada.

## 4. Observações não previstas

### 4.1 O resíduo da varredura web em N2

O N2 web fica dentro da margem, mas acima do controle de sessão da fase 2 (C2s web: 0,499), e o p por permutação é
0,020. Isso não muda a decisão: a regra decide pela margem de equivalência, e p pequenos com AUC dentro da margem já
ocorreram nos controles (C2s agregado: 0,532, p = 0,0099).

Exploração *post hoc*, só descritiva:
- o resíduo **não** vem do `Host`, que tem 11 caracteres nos dois lados (Seção 2);
- o conteúdo quase sempre coincide: 99,5% dos fluxos de cada lado têm um total de *payload* que também ocorre no
  outro; por sentido, 1,3% dos fluxos do MENTORED têm totais ausentes no Docker;
- cerca de **2%** dos fluxos do MENTORED têm contagens de pacotes que não ocorrem no Docker (por exemplo, 4 para 6,
  0 para 2, 1 para 1, 104 para 106 pacotes por sentido), e 0,2% dos do Docker, o inverso. São fluxos com pacotes a
  mais ou a menos, compatíveis com retransmissões, ACKs adicionais ou fluxos cortados na borda da janela.

Uma fração de ~2% de fluxos separáveis limita a AUC a cerca de 0,51–0,52, da ordem do observado. A leitura é
compatível com diferenças de pilha ou de rede entre os nós, e não com conteúdo de aplicação. Não foi testada.

### 4.2 Temporais dentro da mesma sessão

No N1 (os dois braços intercalados na mesma sessão), os atributos temporais sozinhos dão 0,822 (portas) e 0,831
(web), com três das cinco dobras ≥ 0,97. Na fase 2, os pares intercalados M3 e E1 ficaram em 0,46–0,61 na média,
com uma dobra em cada chegando a 0,88–1,00. A varredura de portas é idêntica nos dois braços (o `-nolookup` não a
afeta), de modo que a separação vem do momento da coleta, e não da manipulação. Reforça a decisão de excluir os
temporais. No artigo, a frase "entre braços intercalados, ficam entre 0,46 e 0,61" passa a citar também este caso.

## 5. Desvio declarado

A primeira tentativa foi interrompida à mão em 23/12 às 11:24, cerca de 1 minuto depois de iniciada a r1 do braço
`s3`, antes de qualquer análise. Depois do reinício do servidor, os PIDs tinham 4 dígitos, e o prefixo `ms9361`
daria um nome de 35 caracteres, e não 39 como na fase 2. Isso confundiria o C3 e a replicação do E2. Contêineres
e rede foram removidos, a r1 parcial foi apagada, o contador de PIDs foi avançado para 500000
(`/proc/sys/kernel/ns_last_pid`, não persistente) e o executor ganhou uma trava que aborta se o contador estiver fora
da faixa de 6 dígitos. A execução foi relançada às 11:24:12 (registrado em `nomes.log` e no
registro de alterações do servidor, não publicado). O pré-registro não foi alterado.

## 6. Limitações

1. **Combinação de sessões.** A contagem "4 dos 7" junta o E2 (sessão 2) com o N2 (sessão 3). O C3 autoriza a
   combinação, mas não há uma única coleta com as três mitigações e todos os ataques.
2. **Agregado.** O agregado do N2 cobre só os três ataques do cenário recoletado (portas, web, força bruta SSH). Não
   há agregado de 7 ataques com as três mitigações; o do E2 (0,692, inconclusivo) ainda inclui a varredura web com o
   nome.
3. **Mitigação por ferramenta.** O `-nolookup` resolve o caso do `nikto`. Outras ferramentas que resolvam nomes
   precisam de verificação própria ou de um DNS local que se comporte como o de destino.
