# Item 3, fase 2: tabelas de resultados

Gerado por `resumir_c2st_fase2.py` a partir de `resultados_c2st_fase2.csv`. Avaliação em `RESULTADO_C2ST_FASE2.md`.

Conjunto principal: **sem os temporais**. AUC média das 5 dobras, IC 95% *t* das dobras, *p* por 100 permutações de rodada inteira (mínimo 0,0099). Regra: invertido se AUC ≤ 0,30; indistinguível se o IC está em [0,40; 0,60]; distinguível se AUC ≥ 0,70 e *p* < 0,05; inconclusivo nos demais casos. As colunas de grupo são a AUC de cada grupo sozinho. "Maior queda" é o grupo cuja permutação mais derruba a AUC do conjunto sem temporais.

## C2s: `docker` × `docker-s2`

| Ataque | Sem temporais: AUC [IC] | *p* | Decisão | Todos: AUC (decisão) | pilha | tamanho | contagem | *flags* | temporal | Maior queda |
|---|---|---|---|---|---|---|---|---|---|---|
| inundação FIN | 0,500 [0,500; 0,500] | 1,0000 | indistinguivel | 1,000 (distinguivel) | 0,500 | 0,500 | 0,500 | 0,500 | 1,000 | flags 0,000 |
| Slowloris | 0,484 [0,460; 0,508] | 0,7129 | indistinguivel | 0,653 (inconclusivo) | 0,500 | 0,484 | 0,500 | 0,500 | 0,645 | flags 0,000 |
| força bruta MQTT | 0,499 [0,496; 0,503] | 0,9307 | indistinguivel | 0,895 (distinguivel) | 0,498 | 0,499 | 0,497 | 0,498 | 0,896 | contagem 0,009 |
| publicação MQTT | 0,535 [0,481; 0,590] | 0,1188 | indistinguivel | 0,892 (distinguivel) | 0,518 | 0,535 | 0,536 | 0,535 | 0,893 | tamanho 0,033 |
| varredura de SO | 0,501 [0,498; 0,504] | 0,8911 | indistinguivel | 1,000 (distinguivel) | 0,500 | 0,501 | 0,499 | 0,499 | 1,000 | tamanho 0,003 |
| varredura de portas TCP | 0,500 [0,500; 0,500] | 1,0000 | indistinguivel | 1,000 (distinguivel) | 0,500 | 0,500 | 0,500 | 0,500 | 1,000 | flags 0,000 |
| varredura web | 0,499 [0,477; 0,520] | 0,3762 | indistinguivel | 0,960 (distinguivel) | 0,507 | 0,498 | 0,507 | 0,507 | 0,961 | flags 0,005 |
| enumeração de diretórios | 0,633 [0,610; 0,656] | 0,0099 | inconclusivo | 0,952 (distinguivel) | 0,513 | 0,629 | 0,626 | 0,630 | 0,956 | tamanho 0,127 |
| **agregado** | 0,532 [0,519; 0,544] | 0,0099 | indistinguivel | 0,972 (distinguivel) | 0,507 | 0,530 | 0,532 | 0,532 | 0,971 | tamanho 0,029 |

## M3: `docker-s2` × `docker-mtu1450`

| Ataque | Sem temporais: AUC [IC] | *p* | Decisão | Todos: AUC (decisão) | pilha | tamanho | contagem | *flags* | temporal | Maior queda |
|---|---|---|---|---|---|---|---|---|---|---|
| inundação FIN | 0,500 [0,500; 0,500] | 1,0000 | indistinguivel | 0,600 (inconclusivo) | 0,500 | 0,500 | 0,500 | 0,500 | 0,600 | flags 0,000 |
| Slowloris | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 0,667 (inconclusivo) | 1,000 | 0,480 | 0,500 | 0,500 | 0,463 | pilha 0,511 |
| força bruta MQTT | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 0,941 (distinguivel) | 1,000 | 0,497 | 0,499 | 0,498 | 0,525 | pilha 0,496 |
| publicação MQTT | 0,998 [0,993; 1,002] | 0,0099 | distinguivel | 0,972 (distinguivel) | 0,998 | 0,486 | 0,486 | 0,486 | 0,532 | pilha 0,499 |
| varredura de SO | 0,587 [0,584; 0,590] | 0,0099 | indistinguivel | 0,609 (inconclusivo) | 0,584 | 0,521 | 0,514 | 0,519 | 0,598 | pilha 0,074 |
| varredura de portas TCP | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 0,999 (distinguivel) | 1,000 | 0,500 | 0,500 | 0,500 | 0,604 | pilha 0,498 |
| varredura web | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 0,814 (distinguivel) | 1,000 | 0,512 | 0,499 | 0,498 | 0,579 | pilha 0,501 |
| enumeração de diretórios | 0,999 [0,996; 1,001] | 0,0099 | distinguivel | 0,918 (distinguivel) | 0,999 | 0,491 | 0,495 | 0,498 | 0,580 | pilha 0,494 |
| **agregado** | 0,958 [0,957; 0,959] | 0,0099 | distinguivel | 0,820 (distinguivel) | 0,958 | 0,501 | 0,500 | 0,501 | 0,584 | pilha 0,461 |

## M1: `docker-mtu1450` × `k8s`

| Ataque | Sem temporais: AUC [IC] | *p* | Decisão | Todos: AUC (decisão) | pilha | tamanho | contagem | *flags* | temporal | Maior queda |
|---|---|---|---|---|---|---|---|---|---|---|
| Slowloris | 0,900 [0,622; 1,178] | 0,0495 | distinguivel | 1,000 (distinguivel) | 0,500 | 0,900 | 0,500 | 0,500 | 1,000 | tamanho 0,404 |
| força bruta MQTT | 0,498 [0,494; 0,503] | 0,1089 | indistinguivel | 0,996 (distinguivel) | 0,500 | 0,498 | 0,500 | 0,500 | 0,996 | flags 0,007 |
| publicação MQTT | 0,796 [0,774; 0,819] | 0,0099 | distinguivel | 0,997 (distinguivel) | 0,782 | 0,796 | 0,797 | 0,796 | 0,997 | tamanho 0,121 |
| varredura de SO | 0,536 [0,534; 0,538] | 0,0099 | indistinguivel | 1,000 (distinguivel) | 0,507 | 0,530 | 0,499 | 0,503 | 1,000 | tamanho 0,031 |
| varredura de portas TCP | 0,501 [0,501; 0,501] | 0,5446 | indistinguivel | 1,000 (distinguivel) | 0,501 | 0,501 | 0,500 | 0,500 | 1,000 | contagem 0,000 |
| varredura web | 0,880 [0,871; 0,889] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,509 | 0,879 | 0,517 | 0,517 | 1,000 | tamanho 0,379 |
| enumeração de diretórios | 0,758 [0,605; 0,911] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,536 | 0,753 | 0,698 | 0,700 | 1,000 | tamanho 0,239 |
| **agregado** | 0,723 [0,697; 0,748] | 0,0099 | distinguivel | 0,999 (distinguivel) | 0,574 | 0,718 | 0,612 | 0,613 | 0,999 | tamanho 0,191 |

## R1: `docker-s2` × `k8s`

| Ataque | Sem temporais: AUC [IC] | *p* | Decisão | Todos: AUC (decisão) | pilha | tamanho | contagem | *flags* | temporal | Maior queda |
|---|---|---|---|---|---|---|---|---|---|---|
| Slowloris | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 (distinguivel) | 1,000 | 0,900 | 0,500 | 0,500 | 0,999 | tamanho 0,205 |
| força bruta MQTT | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 (distinguivel) | 1,000 | 0,501 | 0,503 | 0,503 | 0,997 | pilha 0,493 |
| publicação MQTT | 0,998 [0,994; 1,003] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,998 | 0,796 | 0,797 | 0,796 | 0,995 | pilha 0,473 |
| varredura de SO | 0,589 [0,587; 0,592] | 0,0099 | indistinguivel | 1,000 (distinguivel) | 0,587 | 0,545 | 0,514 | 0,518 | 1,000 | tamanho 0,060 |
| varredura de portas TCP | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 (distinguivel) | 1,000 | 0,501 | 0,500 | 0,500 | 1,000 | pilha 0,498 |
| varredura web | 0,997 [0,989; 1,005] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,997 | 0,872 | 0,493 | 0,493 | 1,000 | pilha 0,319 |
| enumeração de diretórios | 0,999 [0,997; 1,000] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,999 | 0,762 | 0,695 | 0,700 | 1,000 | pilha 0,451 |
| **agregado** | 0,985 [0,980; 0,990] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,986 | 0,718 | 0,610 | 0,612 | 0,999 | pilha 0,428 |

## M2a: `docker-mtu1450` × `ufrgs-nos-distintos`

| Ataque | Sem temporais: AUC [IC] | *p* | Decisão | Todos: AUC (decisão) | pilha | tamanho | contagem | *flags* | temporal | Maior queda |
|---|---|---|---|---|---|---|---|---|---|---|
| Slowloris | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,833 | 1,000 | 1,000 | 1,000 | 1,000 | tamanho 0,199 |
| força bruta MQTT | 0,500 [0,494; 0,506] | 0,1980 | indistinguivel | 1,000 (distinguivel) | 0,502 | 0,499 | 0,501 | 0,500 | 1,000 | pilha 0,007 |
| publicação MQTT | 0,574 [0,528; 0,620] | 0,0099 | inconclusivo | 0,999 (distinguivel) | 0,514 | 0,574 | 0,576 | 0,577 | 0,999 | tamanho 0,071 |
| varredura de SO | 0,545 [0,542; 0,548] | 0,0099 | indistinguivel | 1,000 (distinguivel) | 0,517 | 0,531 | 0,502 | 0,505 | 1,000 | tamanho 0,038 |
| varredura de portas TCP | 0,501 [0,501; 0,501] | 0,5446 | indistinguivel | 1,000 (distinguivel) | 0,501 | 0,501 | 0,500 | 0,500 | 1,000 | contagem 0,000 |
| varredura web | 0,995 [0,995; 0,995] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,861 | 0,875 | 0,715 | 0,721 | 1,000 | tamanho 0,238 |
| enumeração de diretórios | 0,890 [0,888; 0,893] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,532 | 0,880 | 0,877 | 0,880 | 1,000 | tamanho 0,223 |
| **agregado** | 0,785 [0,779; 0,792] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,614 | 0,722 | 0,684 | 0,688 | 1,000 | tamanho 0,193 |

## M2b: `docker-mtu1450` × `ufrgs-mesmo-no`

| Ataque | Sem temporais: AUC [IC] | *p* | Decisão | Todos: AUC (decisão) | pilha | tamanho | contagem | *flags* | temporal | Maior queda |
|---|---|---|---|---|---|---|---|---|---|---|
| Slowloris | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,500 | 1,000 | 0,500 | 0,500 | 1,000 | tamanho 0,506 |
| força bruta MQTT | 0,494 [0,490; 0,497] | 0,8911 | indistinguivel | 0,996 (distinguivel) | 0,495 | 0,494 | 0,497 | 0,496 | 0,997 | pilha 0,003 |
| publicação MQTT | 0,543 [0,530; 0,557] | 0,0495 | indistinguivel | 0,986 (distinguivel) | 0,497 | 0,543 | 0,542 | 0,543 | 0,987 | tamanho 0,056 |
| varredura de SO | 0,544 [0,541; 0,546] | 0,0099 | indistinguivel | 1,000 (distinguivel) | 0,515 | 0,530 | 0,499 | 0,502 | 1,000 | tamanho 0,032 |
| varredura de portas TCP | 0,501 [0,501; 0,501] | 0,0099 | indistinguivel | 1,000 (distinguivel) | 0,501 | 0,501 | 0,500 | 0,500 | 1,000 | tamanho 0,000 |
| varredura web | 0,995 [0,995; 0,996] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,861 | 0,875 | 0,716 | 0,723 | 1,000 | tamanho 0,222 |
| enumeração de diretórios | 0,881 [0,878; 0,884] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,518 | 0,866 | 0,863 | 0,866 | 1,000 | tamanho 0,248 |
| **agregado** | 0,764 [0,761; 0,766] | 0,0099 | distinguivel | 0,999 (distinguivel) | 0,586 | 0,696 | 0,633 | 0,637 | 0,999 | tamanho 0,167 |

## E1: `docker-mtu1450` × `docker-mtu1450-end`

| Ataque | Sem temporais: AUC [IC] | *p* | Decisão | Todos: AUC (decisão) | pilha | tamanho | contagem | *flags* | temporal | Maior queda |
|---|---|---|---|---|---|---|---|---|---|---|
| inundação FIN | 0,500 [0,500; 0,500] | 1,0000 | indistinguivel | 0,600 (inconclusivo) | 0,500 | 0,500 | 0,500 | 0,500 | 0,600 | flags 0,000 |
| Slowloris | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,500 | 1,000 | 0,500 | 0,500 | 0,578 | tamanho 0,507 |
| força bruta MQTT | 0,498 [0,494; 0,503] | 0,3168 | indistinguivel | 0,575 (inconclusivo) | 0,497 | 0,498 | 0,497 | 0,497 | 0,573 | tamanho 0,008 |
| publicação MQTT | 0,464 [0,433; 0,494] | 0,8614 | indistinguivel | 0,541 (inconclusivo) | 0,493 | 0,464 | 0,463 | 0,464 | 0,541 | contagem 0,001 |
| varredura de SO | 0,500 [0,498; 0,502] | 0,3168 | indistinguivel | 0,603 (inconclusivo) | 0,500 | 0,499 | 0,500 | 0,500 | 0,605 | contagem 0,001 |
| varredura de portas TCP | 0,500 [0,500; 0,500] | 0,9901 | indistinguivel | 0,604 (inconclusivo) | 0,500 | 0,500 | 0,500 | 0,500 | 0,604 | contagem 0,000 |
| varredura web | 0,685 [0,670; 0,700] | 0,0099 | inconclusivo | 0,678 (inconclusivo) | 0,510 | 0,685 | 0,512 | 0,512 | 0,571 | tamanho 0,186 |
| enumeração de diretórios | 0,792 [0,772; 0,813] | 0,0099 | distinguivel | 0,689 (inconclusivo) | 0,495 | 0,797 | 0,496 | 0,496 | 0,613 | tamanho 0,293 |
| **agregado** | 0,597 [0,593; 0,602] | 0,0099 | inconclusivo | 0,627 (inconclusivo) | 0,500 | 0,598 | 0,495 | 0,496 | 0,594 | tamanho 0,099 |

## E2: `docker-mtu1450-end` × `k8s`

| Ataque | Sem temporais: AUC [IC] | *p* | Decisão | Todos: AUC (decisão) | pilha | tamanho | contagem | *flags* | temporal | Maior queda |
|---|---|---|---|---|---|---|---|---|---|---|
| Slowloris | 0,553 [0,403; 0,702] | 0,1980 | inconclusivo | 1,000 (distinguivel) | 0,500 | 0,521 | 0,500 | 0,500 | 1,000 | tamanho 0,066 |
| força bruta MQTT | 0,500 [0,496; 0,504] | 0,3861 | indistinguivel | 0,995 (distinguivel) | 0,501 | 0,500 | 0,502 | 0,502 | 0,996 | tamanho 0,004 |
| publicação MQTT | 0,802 [0,783; 0,821] | 0,0099 | distinguivel | 0,996 (distinguivel) | 0,787 | 0,802 | 0,802 | 0,802 | 0,996 | tamanho 0,170 |
| varredura de SO | 0,536 [0,534; 0,537] | 0,0099 | indistinguivel | 1,000 (distinguivel) | 0,507 | 0,530 | 0,499 | 0,503 | 1,000 | tamanho 0,034 |
| varredura de portas TCP | 0,501 [0,501; 0,501] | 1,0000 | indistinguivel | 1,000 (distinguivel) | 0,501 | 0,501 | 0,500 | 0,500 | 1,000 | tamanho 0,000 |
| varredura web | 0,857 [0,842; 0,872] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,483 | 0,856 | 0,488 | 0,488 | 1,000 | tamanho 0,360 |
| enumeração de diretórios | 0,724 [0,690; 0,759] | 0,0099 | distinguivel | 1,000 (distinguivel) | 0,538 | 0,714 | 0,699 | 0,702 | 1,000 | tamanho 0,213 |
| **agregado** | 0,691 [0,682; 0,700] | 0,0099 | inconclusivo | 0,999 (distinguivel) | 0,569 | 0,684 | 0,607 | 0,608 | 0,999 | tamanho 0,156 |

## Reanálise da fase 1 pela regra nova (descritiva: dados já vistos)

Sem temporais: AUC recalculada (em 46 de 49 casos igual à da fase 1; as 3 diferenças, todas em análises agregadas, vêm da ordem de iteração de um `set` no código da fase 1, que depende da semente de *hash* do Python). Todos os atributos: números da fase 1, com a decisão refeita pela regra nova.

| Par | Ataque | Sem temporais: AUC [IC] | *p* | Decisão | Todos: AUC | Decisão (regra nova) |
|---|---|---|---|---|---|---|
| P1 | Slowloris | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P1 | força bruta MQTT | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 0,988 | distinguivel |
| P1 | publicação MQTT | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 0,999 | distinguivel |
| P1 | varredura de SO | 0,589 [0,585; 0,593] | 0,0099 | indistinguivel | 0,903 | distinguivel |
| P1 | varredura de portas TCP | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P1 | varredura web | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P1 | enumeração de diretórios | 0,998 [0,994; 1,002] | 0,0099 | distinguivel | 0,989 | distinguivel |
| P1 | **agregado** | 0,987 [0,986; 0,987] | 0,0099 | distinguivel | 0,969 | distinguivel |
| P2a | Slowloris | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P2a | força bruta MQTT | 1,000 [0,999; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P2a | publicação MQTT | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P2a | varredura de SO | 0,588 [0,584; 0,592] | 0,0099 | indistinguivel | 1,000 | distinguivel |
| P2a | varredura de portas TCP | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P2a | varredura web | 0,945 [0,940; 0,949] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P2a | enumeração de diretórios | 0,999 [0,996; 1,002] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P2a | **agregado** | 0,980 [0,980; 0,981] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P2b | Slowloris | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P2b | força bruta MQTT | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P2b | publicação MQTT | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P2b | varredura de SO | 0,589 [0,585; 0,593] | 0,0099 | indistinguivel | 1,000 | distinguivel |
| P2b | varredura de portas TCP | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P2b | varredura web | 0,940 [0,935; 0,946] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P2b | enumeração de diretórios | 0,999 [0,995; 1,002] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P2b | **agregado** | 0,979 [0,977; 0,980] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P3a | Slowloris | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P3a | força bruta MQTT | 0,500 [0,495; 0,504] | 0,0099 | indistinguivel | 1,000 | distinguivel |
| P3a | publicação MQTT | 0,842 [0,835; 0,849] | 0,0099 | distinguivel | 0,998 | distinguivel |
| P3a | varredura de SO | 0,534 [0,531; 0,537] | 0,0099 | indistinguivel | 1,000 | distinguivel |
| P3a | varredura de portas TCP | 0,500 [0,500; 0,500] | 0,6337 | indistinguivel | 1,000 | distinguivel |
| P3a | varredura web | 0,995 [0,995; 0,995] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P3a | enumeração de diretórios | 0,880 [0,872; 0,889] | 0,0099 | distinguivel | 0,998 | distinguivel |
| P3a | **agregado** | 0,819 [0,815; 0,823] | 0,0099 | distinguivel | 0,999 | distinguivel |
| P3b | Slowloris | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P3b | força bruta MQTT | 0,504 [0,501; 0,506] | 0,2475 | indistinguivel | 0,999 | distinguivel |
| P3b | publicação MQTT | 0,815 [0,805; 0,824] | 0,0099 | distinguivel | 0,996 | distinguivel |
| P3b | varredura de SO | 0,535 [0,531; 0,539] | 0,0099 | indistinguivel | 1,000 | distinguivel |
| P3b | varredura de portas TCP | 0,500 [0,500; 0,500] | 0,2673 | indistinguivel | 1,000 | distinguivel |
| P3b | varredura web | 0,995 [0,994; 0,996] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P3b | enumeração de diretórios | 0,889 [0,880; 0,897] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P3b | **agregado** | 0,805 [0,801; 0,810] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P4a | varredura de portas TCP | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P4a | **agregado** | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P4b | varredura de portas TCP | 0,500 [0,500; 0,500] | 0,8218 | indistinguivel | 1,000 | distinguivel |
| P4b | **agregado** | 0,580 [0,573; 0,587] | 0,0099 | indistinguivel | 1,000 | distinguivel |
| P4c | varredura de portas TCP | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| P4c | **agregado** | 1,000 [1,000; 1,000] | 0,0099 | distinguivel | 1,000 | distinguivel |
| C1 | varredura de portas TCP | 0,500 [0,500; 0,500] | 0,3069 | indistinguivel | 0,299 | invertido |
| C1 | varredura web | 0,500 [0,488; 0,511] | 0,8416 | indistinguivel | 0,409 | inconclusivo |
| C1 | **agregado** | 0,497 [0,492; 0,502] | 0,9010 | indistinguivel | 0,335 | inconclusivo |

## TTL do atacante visto no alvo (braços novos)

| Braço | Janelas | Distribuição do TTL |
|---|---|---|
| `docker-mtu1450` | 30 | 64: 441281 |
| `docker-mtu1450-end` | 30 | 64: 441991 |
| `docker-s2` | 30 | 64: 438774 |
