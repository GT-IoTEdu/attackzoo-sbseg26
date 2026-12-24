# Item 6, Passo 0: `tcp_backlog_ack_defer=0` reproduz o excesso de ACKs? Previsão registrada antes da coleta

Registrado em 2026-12-20 20:41 -03, antes de qualquer execução deste passo.

## Pergunta

Desligar `net.ipv4.tcp_backlog_ack_defer` (presente no *kernel* 6.8 do hospedeiro e ausente no 5.4 dos nós da
UFRGS) faz o cliente da varredura web emitir o excesso de ACKs puros observado no *cluster* local (15.416–19.282
para 22.026 segmentos de dados)?

## Desenho

Usa o mesmo aparato do teste local do TF-A4 (`dissertacao/artefatos/cluster_ufrgs/tf_a4/tf_a4_local_quickack.py`):

- **Contêineres:** `attack-web-simple-scanner` contra `server-http-server`, na rede `a6-net` do hospedeiro
  (*kernel* 6.8.0-147). A captura é feita no *namespace* do atacante, com janela de 30 s.
- **Condições:**
  - `padrao`: parâmetro em 1;
  - `defer0`: `--sysctl net.ipv4.tcp_backlog_ack_defer=0` no *namespace* do atacante e no do servidor.
- **Repetições:** 3 de cada, intercaladas.
- **Medidas:**
  - **principal:** ACKs puros do cliente, isto é, sem dados e sem SYN, FIN ou RST;
  - **controle:** os segmentos de dados de cada lado, que devem ser 22.026 nas duas condições.

## Previsão

A hipótese é improvável porque os nós do MENTORED (*kernel* 5.15.0-203, sem o parâmetro) mediram ~1.000 ACKs puros.

- **Previsto:** `defer0` fica a ±5% de `padrao`, que deve dar ~1.000, como no TF-A4 (998–1.002).
  **Hipótese refutada.**
- **Leitura alternativa:** se `defer0` passar de 10.000 nas 3 repetições, a hipótese é sustentada, contra a
  previsão.
- **Entre os dois:** efeito parcial, registrado como tal.
