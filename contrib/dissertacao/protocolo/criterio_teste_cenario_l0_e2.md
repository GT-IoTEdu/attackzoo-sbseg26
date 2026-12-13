# Teste de cenário em L0 com os pipelines congelados da frente C (E2) — pré-registro

Fixado em 2026-12-08, antes de qualquer execução deste teste. O hash SHA-256 deste arquivo é
gravado pelos scripts no início da execução e em cada resultado; uma alteração posterior ao início
fica visível.

Origem: o teste foi pedido pela banca na qualificação. Um diagnóstico preliminar, fora dos
pipelines congelados, foi feito em 2026-11-02 (`analises/RESULTADO_DIAGNOSTICO_L0.md`: trilha TShark,
sete ataques, rótulo atribuído à captura inteira). A dissertação registra o teste com os pipelines
congelados como questão em aberto (Seções 7.3.2, 8.2 e 8.4).

## Pergunta

Os pipelines congelados classificam como ataque o tráfego legítimo do próprio cenário de ataque
quando o ataque não é acionado (nível L0)? Se sim, os preditores, em particular o tamanho do quadro
nas trilhas de pacote, codificam o cenário de coleta, e não só a atividade de ataque.

## Objeto e o que não muda

- Os 59 pares congelados (15 NTLFlowLyzer, 22 Scapy, 22 TShark), com os **modelos congelados
  carregados dos arquivos `joblib` registrados**, sem reajuste nem reseleção. Nas trilhas de pacote,
  o único preditor é o tamanho do quadro (`frame.len` no TShark, `frame_len` no Scapy).
- Mesma transformação (`transform_block` do motor congelado
  `aplicar_pipelines_confirmacao_validacao_a2_run04_catalogo_v2.py`, com as estatísticas congeladas
  de cada par), mesma inferência serial (`n_jobs = 1`) e mesmo limiar: a linha é classificada como
  ataque quando a probabilidade é de pelo menos 0,5.
- Os resultados são descritivos e não alteram os números publicados.

## Dados de L0

- As capturas L0 dos 22 ataques da frente C, nas cinco repetições (`run01`–`run05`) da campanha
  `all_5runs_4levels`. L0 não entrou na seleção, no ajuste, na validação nem no teste dos pipelines;
  isso é verificado por asserção sobre as identidades de desenvolvimento e de teste de cada par.
- Trilhas de pacote: os CSV da própria campanha (`<extrator>-<serviço>-<ataque>-L0-<run>.csv`),
  lidos como na materialização (todas as colunas como texto, sem valores ausentes implícitos) e
  normalizados pela mesma função (`normalize` de `materializar_rotulagem_restritiva_catalogo_v2.py`).
- Trilha de fluxo: a trilha NTLFlowLyzer da campanha está vazia (encapsulamento SLL2). As 75 capturas
  L0 dos 15 ataques TCP (5 repetições) são reextraídas com o **mesmo avaliador**
  (`avaliar_ntlflowlyzer.py`, SHA-256 `5ddc7a6a…`), a **mesma fonte do NTLFlowLyzer** (hash de árvore
  `61c2d6c4…`) e as mesmas opções da reextração de `run05` (conversão SLL2 → Ethernet, só IPv4/TCP,
  8 threads, sem varredura de tipos de enlace). A execução é interrompida se os hashes divergirem; a
  configuração efetiva do NTLFlowLyzer gravada pelo avaliador é comparada com a de `run05`.

## Linhas avaliadas

- **Fase ativa:** o intervalo que começa no início da captura acrescido de `warmup_s` e dura
  `attack_s`, lidos do `meta.json` de cada captura L0. É o mesmo intervalo de onde a materialização
  tira as linhas de ataque em L1–L3, e na classe benigna todas as linhas da fase ativa são incluídas.
  O carimbo de tempo de cada linha é obtido pela mesma função da materialização (`epoch_series`).
- **População A (principal), "serviço do cenário":** linhas da fase ativa cuja porta de origem ou de
  destino é a porta de um serviço sondado no cenário (`probe_endpoints` do `meta.json`). São as
  sondas do próprio experimento e as respostas do serviço-alvo.
- **População B (secundária), "toda a captura":** todas as linhas da fase ativa. Nos 9 ataques
  capturados sem filtro BPF, inclui o tráfego de fundo do hospedeiro.

## Medidas

Por par:

1. **r0** — fração das linhas da população A, em L0 de `run05`, classificadas como ataque.
2. **fb** — taxa de falso positivo do modelo congelado no teste: fração das linhas benignas de `run05`
   (`analysis_included`) classificadas como ataque, média dos três perfis com peso igual.
3. **ta** — sensibilidade no teste: fração das linhas de ataque de `run05` classificadas como ataque,
   média de L1–L3 (contexto).
4. **r0 (5 repetições)** — r0 calculado em cada repetição de L0 e promediado com peso igual por
   repetição (robustez).
5. As mesmas medidas na população B.

Por extrator: contagem de pares em cada categoria abaixo, médias de r0 e fb, e a lista de pares.

## Critério de leitura (por par; população A; `run05`)

| Categoria | Regra |
|---|---|
| Codifica o cenário | r0 ≥ 0,50 **e** r0 − fb ≥ 0,25 |
| Sem indício | r0 − fb < 0,10 |
| Intermediário | demais casos |
| Insuficiente | menos de 30 quadros (pacote) ou de 5 fluxos (fluxo) na população A de `run05` |

A mesma regra é aplicada, como robustez, a r0 de cinco repetições e à população B; a concordância
entre as leituras é relatada. A frase de síntese segue a contagem da leitura principal, por trilha:
"o tamanho do quadro codifica o cenário em X dos N ataques avaliáveis" (pacote) e o equivalente para
a trilha de fluxo.

## Descritivos (não entram no critério)

- Nas trilhas de pacote, o mapa de decisão de cada modelo: as faixas de tamanho de quadro classificadas
  como ataque, e os tamanhos mais frequentes na população A de L0 com a fração de cada um classificada
  como ataque.
- O sentido dos quadros da população A: para o serviço (porta de destino do serviço) ou do serviço
  (porta de origem), com r0 em cada sentido.
- Se TShark e Scapy dão o mesmo r0 por ataque, como se espera pela equivalência de `frame.len` e
  `frame_len`. Divergências são relatadas, não corrigidas.

## Conferências antes da leitura

- **Reprodução:** os modelos carregados, aplicados aos seis casos de `run05` pelo motor congelado,
  devem reproduzir as métricas publicadas (diferença absoluta menor que 1e-9). Par que não reproduz
  é excluído da leitura e relatado.
- **Fidelidade do leitor:** o leitor de L0 (CSV → normalização → transformação → probabilidade),
  aplicado ao caso de ataque `L1/run05` do mesmo par, deve reproduzir exatamente, nas linhas incluídas
  da materialização, os valores dos preditores e as probabilidades obtidas pela parquet materializada.
  A primeira parte do CSV é lida em blocos de 300.000 linhas, na ordem, até somar ao menos 5.000
  linhas incluídas conferidas ou 3 milhões de linhas lidas. Par sem linha conferida, ou com qualquer
  diferença, é excluído da leitura e relatado.
- **L0 fora do treino:** asserção de que nenhuma identidade de desenvolvimento ou de teste do par é
  de L0.
- **Ferramentas NTLFlowLyzer:** hashes do avaliador e da fonte iguais aos de `run05`.

## Limites de interpretação

- O tráfego de L0 na população A é composto pelas sondas do AttackZoo e pelas respostas do serviço.
  Uma fração alta mostra que o modelo chama de ataque o tráfego legítimo do cenário; não diz quanto o
  modelo também responde ao ataque. Uma fração baixa não prova que o modelo descreve o comportamento
  do ataque, apenas que o tráfego do cenário, sozinho, não basta para acioná-lo.
- A comparação de esquemas de rotulagem (permissivo × restritivo) continua fora deste teste e
  registrada como limitação.

## Execução

- Reextração NTLFlowLyzer de L0: `analises/ntlflowlyzer/reextrair_ntlflowlyzer_l0_e2.py`
  (saída em `analises/ntlflowlyzer/execucoes/ntlflowlyzer_l0_e2/`).
- Cálculo e síntese: `analises/preparacao_qp4/teste_cenario_l0_e2.py`
  (saída em `analises/preparacao_qp4/execucoes/teste_cenario_l0_e2/`, com `resumo.json` e
  `RESULTADO_TESTE_CENARIO_L0_E2.md` gerado automaticamente).
- Condução desassistida: `analises/preparacao_qp4/executar_teste_cenario_l0_e2.sh`, com retomada por
  caso e por par, registro em `execucoes/teste_cenario_l0_e2.log` e estado em
  `execucoes/teste_cenario_l0_e2/ESTADO`.
