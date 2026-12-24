# Teste causal da resolução de nomes: resumo

Gerado por `summarize_names.py` (escrito antes dos resultados). Regra e previsões em `PREREG_C2ST_NAMES.md`.

## 1. Sem temporais (AUC [IC 95%], p, decisão) e grupos isolados

| Par | Ataque | AUC [IC] | p | Decisão | dobras | tamanho | contagem | flags | pilha | temporal | todos (decisão) | maior queda (grupo) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C3 | varredura de portas TCP | 0,500 [0,500; 0,500] | 0,465 | indistinguivel | 0.500|0.500|0.500|0.500|0.500 | 0,500 | 0,500 | 0,500 | 0,500 | 1,000 | 1,000 (distinguivel) | tamanho 0,001 |
| C3 | varredura web | 0,497 [0,479; 0,514] | 0,723 | indistinguivel | 0.496|0.501|0.512|0.499|0.474 | 0,496 | 0,494 | 0,497 | 0,493 | 0,919 | 0,914 (distinguivel) | tamanho 0,007 |
| C3 | agregado | 0,498 [0,494; 0,503] | 0,762 | indistinguivel | 0.495|0.502|0.502|0.498|0.494 | 0,499 | 0,499 | 0,500 | 0,499 | 0,979 | 0,978 (distinguivel) | contagem 0,005 |
| N1 | varredura de portas TCP | 0,500 [0,500; 0,500] | 0,010 | indistinguivel | 0.500|0.500|0.500|0.500|0.500 | 0,500 | 0,500 | 0,500 | 0,500 | 0,822 | 0,822 (inconclusivo) | tamanho 0,000 |
| N1 | varredura web | 0,861 [0,859; 0,862] | 0,010 | distinguivel | 0.861|0.861|0.858|0.861|0.861 | 0,859 | 0,501 | 0,500 | 0,499 | 0,831 | 0,877 (distinguivel) | tamanho 0,361 |
| N1 | agregado | 0,704 [0,701; 0,706] | 0,010 | distinguivel | 0.700|0.705|0.703|0.705|0.705 | 0,703 | 0,504 | 0,503 | 0,501 | 0,807 | 0,838 (distinguivel) | tamanho 0,207 |
| E2r | varredura de portas TCP | 0,501 [0,501; 0,501] | 1,000 | indistinguivel | 0.501|0.501|0.501|0.501|0.501 | 0,501 | 0,500 | 0,500 | 0,501 | 1,000 | 1,000 (distinguivel) | tamanho 0,000 |
| E2r | varredura web | 0,859 [0,850; 0,868] | 0,010 | distinguivel | 0.864|0.864|0.847|0.857|0.863 | 0,859 | 0,501 | 0,502 | 0,491 | 1,000 | 1,000 (distinguivel) | tamanho 0,360 |
| E2r | agregado | 0,709 [0,701; 0,718] | 0,010 | distinguivel | 0.716|0.714|0.703|0.701|0.713 | 0,703 | 0,502 | 0,502 | 0,501 | 1,000 | 1,000 (distinguivel) | tamanho 0,204 |
| N2 | varredura de portas TCP | 0,501 [0,501; 0,501] | 0,673 | indistinguivel | 0.501|0.501|0.501|0.501|0.501 | 0,501 | 0,500 | 0,500 | 0,501 | 1,000 | 1,000 (distinguivel) | flags 0,001 |
| N2 | varredura web | 0,525 [0,515; 0,534] | 0,020 | indistinguivel | 0.533|0.517|0.526|0.531|0.516 | 0,525 | 0,517 | 0,517 | 0,508 | 1,000 | 1,000 (distinguivel) | tamanho 0,011 |
| N2 | agregado | 0,526 [0,514; 0,538] | 0,010 | indistinguivel | 0.532|0.518|0.525|0.539|0.515 | 0,518 | 0,512 | 0,512 | 0,509 | 1,000 | 1,000 (distinguivel) | tamanho 0,022 |

## 2. Manipulação: Host e requisições por janela (previsão 2)

| Rodada | Host (s3) | req. (s3) | Host (nolookup) | req. (nolookup) | diferença |
|---|---|---|---|---|---|
| r1 | ms500069-alvo-web-0-server.ms500069-net (39) | 22020 | 10.50.7.136 (11) | 22020 | 0.00% |
| r2 | ms534590-alvo-web-0-server.ms534590-net (39) | 22020 | 10.50.7.136 (11) | 22020 | 0.00% |
| r3 | ms545711-alvo-web-0-server.ms545711-net (39) | 22020 | 10.50.7.136 (11) | 22020 | 0.00% |
| r4 | ms578932-alvo-web-0-server.ms578932-net (39) | 22020 | 10.50.7.136 (11) | 22020 | 0.00% |
| r5 | ms590054-alvo-web-0-server.ms590054-net (39) | 22020 | 10.50.7.136 (11) | 22020 | 0.00% |

## 3. Tamanho das janelas da varredura web (previsão 3)

- MENTORED (fase 2, 5 janelas): 19.791.774 bytes
- docker-end-nolookup (5 janelas): 19.790.933 bytes, -0.004% do MENTORED
- docker-end-s3 (5 janelas): 21.011.888 bytes, +6.165% do MENTORED

## 4. Previsões (conferência automática; a avaliação escrita fica em RESULTS_C2ST_NAMES.md)

| # | Previsão | Cumprida? |
|---|---|---|
| 1 | [F] C3: indistinguível em portas e web, sem invertido | sim |
| 2 | [F] mesmo número de requisições (≤ 1%) entre os braços | sim |
| 3 | [F] janelas do nolookup a < 0,1% do MENTORED | sim |
| 4 | [F] N1 web distinguível; tamanho separa; contagem, flags e pilha não separam | sim |
| 5 | [F] N1 portas indistinguível | sim |
| 6 | [F] E2r web distinguível; tamanho separa | sim |
| 7 | [F] E2r portas indistinguível | sim |
| 8 | [F] N2 web indistinguível; tamanho não separa | sim |
| 9 | [F] N2 portas indistinguível | sim |
| 10 | [E] N2 agregado indistinguível | sim |

## 5. Regras de interpretação (Seção 7 do pré-registro)

- Mecanismo confirmado causalmente (4 e 8, com 2): **sim**
- Mitigação completa da varredura web (8): **sim**
- C3 passou (combinação das sessões 2 e 3 permitida): **sim**
- E2r replicou o E2 (6): **sim**

