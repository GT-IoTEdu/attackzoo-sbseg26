# Item 3, teste causal da resolução de nomes (varredura web). Pré-registro

> **APROVADO pelo autor em 23/12/2026 11:22, com as três decisões da Seção 9 aceitas como propostas, para
> execução.** Este texto fica congelado a partir daqui; o SHA-256 está em `PREVISAO_C2ST_NOMES.sha256`, e o
> `experimentos/resolucao_nomes/rodar_nomes.sh` não começa sem conferir esse hash.
>
> **O que já foi visto antes deste texto:**
> - todos os resultados das fases 1 e 2 (`RESULTADO_C2ST.md`, `RESULTADO_C2ST_FASE2.md`, `CORRECAO_AGREGADOS.md`);
> - nos dados da fase 2, nas janelas da varredura web do braço `docker-mtu1450-end` e do MENTORED:
>   - o cabeçalho `Host` e o número de requisições;
>   - as 2 requisições TRACE com `Host: Nikto`;
>   - a diferença de bytes entre os ambientes (Seção 1);
> - o número de fluxos por ataque das janelas do YAML `a7-go-go`;
> - o código do `nikto` 2.1.5 da imagem (função `resolve` e opção `-nolookup`);
> - um piloto de ~6 s, numa rede Docker temporária (10.99.77.0/24), já removida, com a saída descartada. Ele mostrou
>   que, sem a opção, o `nikto` usa o nome do contêiner e, com `-nolookup`, usa o IP;
> - o teste da verificação automática do `Host` (Seção 3.3) com janelas da fase 2 renomeadas, inclusive um caso
>   negativo;
> - o teste de fumaça do classificador com a opção nova, que deu saída idêntica à anterior.
>
> **Nenhum dado da sessão 3 existe ainda.**

## 1. Por que este teste

A fase 2 deixou a varredura web (`nikto`) "distinguível" entre o Docker local e o MENTORED (E2: AUC 0,857), mesmo
com o MTU e o comprimento dos IPs igualados. A separação vem só do grupo de tamanho: tamanho 0,856; contagem,
*flags* e pilha entre 0,48 e 0,49. A causa identificada *post hoc* (`RESULTADO_C2ST_FASE2.md`, Seção 5.1) é a
resolução de nomes:

- O `nikto` 2.1.5 faz a resolução reversa do IP do alvo. Se a resolução direta do nome devolve o mesmo IP, ele usa
  o nome no cabeçalho `Host`.
- **Docker:** o DNS embutido devolve `ms<pid>-alvo-web-0-server.ms<pid>-net` (39 caracteres), e o `Host` traz esse
  nome.
- **MENTORED:** o `Host` é o IP (`10.50.7.x`, 11 caracteres) em 100% das requisições.

**A diferença de bytes fecha com o nome.** Nas janelas da fase 2, os dois ambientes têm 22.020 requisições e cerca
de 48.000 pacotes. A diferença média de tamanho das janelas é de 1.220.146 bytes. Os 28 bytes a mais do nome dão
1.220.520 bytes:

| Origem | Cálculo | Bytes |
|---|---|---|
| Requisições | 22.014 × 28 | 616.392 |
| Páginas de erro que repetem o nome | 21.576 × 28 | 604.128 |
| **Total previsto** | | **1.220.520** |

A diferença restante, de 374 bytes (0,03%), é compatível com os poucos pacotes a mais ou a menos por janela.

**O que falta é um teste causal:** mudar só a resolução de nomes, dentro de uma mesma sessão, e ver a separação
aparecer e sumir.

## 2. Manipulação

A manipulação é a opção `-nolookup` do `nikto`: ele deixa de resolver o IP e usa o próprio IP como nome. É a mesma
condição que o MENTORED produz naturalmente, porque lá a resolução reversa não devolve um nome que confira.

A alteração está num único ponto, a linha de comando do atacante da varredura web no YAML. A imagem não muda:

```
original (a7-go-go.yaml, linha 287):
  timeout -k 5 40 /entrypoint.sh $T 80; RC=$?
braço novo (experimentos/resolucao_nomes/a7-go-go-nolookup.yaml):
  timeout -k 5 40 /usr/bin/nikto -Cgidirs=all -nolookup -h "http://$T:80" >/dev/null 2>&1; RC=$?
```

O `/entrypoint.sh` da imagem executa exatamente `/usr/bin/nikto -Cgidirs=all -h "http://${TARGET}:${PORT}"
>/dev/null 2>&1`. Lidos os dois YAMLs, só o campo `nodeactors[7].containers[0].args[0]` (o atacante `atk-web`)
difere.

**Alternativa descartada:** uma rede sem DNS embutido também eliminaria o nome, mas mudaria a rede junto.

## 3. Dados novos: sessão 3 do braço Docker

### 3.1 Braços

| Braço | MTU | Sub-rede | YAML | O que representa |
|---|---|---|---|---|
| `docker-end-s3` | 1.450 | 10.50.7.128/25 | `a7-go-go.yaml` original | Repetição do `docker-mtu1450-end` da fase 2 |
| `docker-end-nolookup` | 1.450 | 10.50.7.128/25 | `a7-go-go-nolookup.yaml` | Só o `nikto` muda (`-nolookup`) |

**Execução:**
- 5 rodadas por braço, só com o YAML `a7-go-go`, que é o que contém a varredura web, com a duração da sessão 1
  (265 s). Os outros dois YAMLs não têm ataque que use nome.
- Ordem contrabalançada:

  | Rodadas | Ordem |
  |---|---|
  | r1, r3 e r5 | `s3`, `nolookup` |
  | r2 e r4 | `nolookup`, `s3` |

- O controle `docker-end-s3` é recoletado na mesma sessão para que o par causal (N1) fique dentro de uma sessão,
  como o M3 e o E1 da fase 2.

### 3.2 Elegibilidade (mesmas regras das fases 1 e 2)

**Neste YAML:**
- **Analisadas uma a uma:** a varredura de portas TCP e a varredura web (~1.000 fluxos por janela).
- **Só no agregado:** a força bruta SSH, com 31–40 fluxos por janela.
- **Fora:** a inundação SYN, porque a origem aleatória deixa o par de IPs dominante com um único fluxo; o CoAP e o
  ICMP também não entram.

A varredura de portas TCP funciona como **controle negativo** dentro da mesma execução, porque não depende do
`nikto`.

### 3.3 Verificações da manipulação (automáticas; a análise aborta se falharem)

- **Sistema:**
  - *kernel* 6.8.0-147;
  - IDs das imagens iguais aos da fase 2.
- **Rede (por execução):** o `eth0` de todos os *pods* tem MTU 1.450, e todos os IPs estão em 10.50.7.x.
- **Cabeçalho `Host`** (por janela da varredura web, antes da extração):
  - em `docker-end-nolookup`, 100% das requisições têm `Host` igual ao IP de destino;
  - em `docker-end-s3`, 100% têm o nome do DNS embutido;
  - ficam de fora as requisições sem `Host` (HTTP/1.0) e as 2 TRACE com o valor fixo `Host: Nikto`;
  - o resultado vai para `janelas/verificacao_host.csv`.

## 4. Comparações

| Par | Braços | Papel | O que isola |
|---|---|---|---|
| **C3** | `docker-mtu1450-end` (sessão 2) × `docker-end-s3` (sessão 3) | controle negativo (validade) | só a sessão |
| **N1** | `docker-end-s3` × `docker-end-nolookup` | manipulação de um fator | só a resolução de nomes (mesma sessão) |
| **E2r** | `docker-end-s3` × `k8s` (MENTORED) | replicação | o E2 na sessão 3 |
| **N2** | `docker-end-nolookup` × `k8s` | mitigação | o E2 com o nome igualado |

**Protocolo:** o mesmo da fase 2, sem mudança.
- **Classificador:** Random Forest com 300 árvores, semente 2027 e até 1.000 fluxos por célula.
- **Validação:** deixando uma rodada de fora, com 5 dobras.
- **Atributos:** conjunto principal sem os temporais; "todos" fica como secundário. Os conjuntos de um só grupo são
  lidos descritivamente.
- **Teste:** *p* por permutação de rodadas inteiras, com 100 permutações, nos conjuntos "sem temporais" e "todos".
- **Execução:** a do código corrigido em 22/12, por `c2st_fase2.py --estudo nomes`.

## 5. Regra de decisão

A mesma da fase 2 (`PREVISAO_C2ST_FASE2.md`, Seção 5):

| Decisão | Condição |
|---|---|
| **invertido** | AUC ≤ 0,30 |
| **indistinguível** | IC 95% inteiro dentro de [0,40; 0,60] |
| **distinguível** | AUC ≥ 0,70 e *p* < 0,05 |
| **inconclusivo** | os demais casos |

Nos grupos isolados, as leituras são "não separa", "separa", "invertido" e "intermediário", com as mesmas faixas.

## 6. Previsões

Todas usam o conjunto sem temporais, salvo quando indicado.

- **[F]** é firme: o mecanismo está verificado nos dados da fase 2.
- **[E]** é exploratória.

### 6.1 Validade

1. **[F] C3:** "indistinguível" na varredura de portas TCP e na varredura web, sem nenhum "invertido". Na fase 2,
   o C2s deu 0,500 e 0,499 nesses ataques.

### 6.2 Manipulação (resultado, além das verificações da Seção 3.3)

2. **[F] O `-nolookup` não muda os testes do `nikto`:** o número de requisições HTTP por janela da varredura web é
   igual entre os dois braços, com diferença ≤ 1%. Na fase 2, o MENTORED, que já usa o IP, tinha as mesmas 22.020
   requisições do Docker.
3. **[F] Bytes:** o tamanho médio das janelas da varredura web de `docker-end-nolookup` fica a menos de 0,1% do
   tamanho médio das do MENTORED (19.791.774 bytes). O de `docker-end-s3` fica cerca de 6% acima, como o `docker-mtu1450-end` da fase 2 (21.011.919 bytes).

### 6.3 Mecanismo (N1, mesma sessão)

4. **[F] N1, varredura web:**
   - "distinguível";
   - o grupo de tamanho "separa";
   - contagem, *flags* e pilha "não separam".
5. **[F] N1, varredura de portas TCP:** "indistinguível".

### 6.4 Replicação (E2r)

6. **[F] E2r, varredura web:** "distinguível", com o grupo de tamanho "separa". No E2, deu 0,857, com tamanho
   0,856.
7. **[F] E2r, varredura de portas TCP:** "indistinguível". No E2, deu 0,501.

### 6.5 Mitigação (N2)

8. **[F] N2, varredura web:** "indistinguível", e o grupo de tamanho "não separa".
9. **[F] N2, varredura de portas TCP:** "indistinguível".
10. **[E] N2, agregado** (varreduras de portas e web e força bruta SSH): "indistinguível".

### 6.6 Sem previsão (descritivo)

- Agregados de C3, N1 e E2r.
- Conjunto com todos os atributos, em todos os pares. Os temporais medem a sessão, como a fase 2 mostrou.

## 7. Regras de interpretação (fixadas agora)

**Resultado do teste:**
- **Mecanismo da resolução de nomes confirmado causalmente:** as previsões 4 e 8 se cumprem, com as verificações da
  Seção 3.3 e a previsão 2.
- **Mitigação completa da varredura web:** a previsão 8 se cumpre. Com MTU 1.450, IPs de 11 caracteres e o `nikto`
  sem resolução reversa, a varredura web local fica indistinguível do MENTORED.
- **Se a 4 se cumprir e a 8 falhar:** o nome explica parte da separação, e o resíduo fica registrado como aberto.
  Não haverá coleta nova antes do prazo do artigo.

**Se um controle falhar:**
- **Se a 6 falhar** (E2r não replica o E2): há efeito de sessão na varredura web. O N2 só pode ser lido contra o
  E2r, que é da mesma sessão, e não contra o E2.
- **Se o C3 falhar** (previsão 1):
  - o N1 continua causal, porque é da mesma sessão;
  - o E2r e o N2 continuam comparáveis entre si;
  - o artigo **não** combina resultados das sessões 2 e 3.

**Combinação de sessões:** se o C3 passar, o artigo pode contar os ataques indistinguíveis com a configuração local
mais próxima juntando duas fontes, e declara que elas vêm de sessões diferentes:
- E2, sessão 2: varreduras de portas e de SO e força bruta MQTT;
- N2, sessão 3: varredura web.

**Número de testes:** a mesma regra da fase 2. Não se aplica correção de multiplicidade, e as conclusões são sobre
o padrão das previsões.

## 8. Execução, custo e alterações no servidor

Tudo roda desacoplado e retomável por `experimentos/resolucao_nomes/rodar_nomes.sh`, nesta ordem: hash, *kernel*,
preparação, coleta, recorte, verificação do `Host`, extração e classificador.

| Etapa | Duração estimada |
|---|---|
| Coleta (10 execuções × ~5 min) | ~50 min |
| Recorte, verificação e extração | ~15 min |
| Classificador (4 pares × 3 análises) | ~1 h |
| **Total** | **~2 h** |

**Carga e tráfego:** os mesmos de um YAML da fase 2. Tudo fica em pontes Docker locais, sem tráfego externo. São
~1,8 GB em disco, e o *script* aborta com menos de 50 GB livres.

**Alterações:**
- **Servidor:** redes Docker temporárias `ms<pid>-net` (10.50.7.128/25, como na fase 2), removidas ao fim de cada
  execução.
- **Código, aditivas:**
  - `extrair_fluxos.py` ganhou a fonte E. Sem janelas da fonte E, o manifesto gerado é idêntico, byte a byte, ao
    anterior.
  - `c2st_fase2.py` ganhou a opção `--estudo nomes`. O padrão não muda: o teste de fumaça dá saída idêntica.

## 9. Decisões pedidas ao autor

1. **Desenho com o controle recoletado na mesma sessão** (`docker-end-s3`), em vez de comparar o braço novo com o
   `docker-mtu1450-end` da fase 2. Custa 25 min a mais. Recomendo, porque deixa o par causal dentro da sessão.
2. **Manipulação pela opção `-nolookup` da ferramenta** (Seção 2), e não por mudança da rede.
3. **Previsão 8 como firme [F]**, apoiada na contabilidade de bytes da Seção 1.
