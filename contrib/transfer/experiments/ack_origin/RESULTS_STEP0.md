# Item 6, Passo 0: resultado

Pré-registro: `PREREG_STEP0.md` (20/12/2026, 20:41). Coleta em 20/12/2026, das 20:42 às 20:45, com
`measure_acks.py --condicoes padrao,defer0 --reps 3`, no hospedeiro local (*kernel* 6.8.0-147), em rede Docker
interna. Dados em `runs/step0/` (`result.csv`, pcaps, `execucao.log`).

| Condição | Rep. | Dados cli / srv | ACKs puros do cliente | ACKs puros do servidor |
|---|---|---|---|---|
| padrao | 1, 2, 3 | 22.026 / 22.026 | 998; 997; 998 | 984; 982; 982 |
| defer0 | 1, 2, 3 | 22.026 / 22.026 | 998; 997; 997 | 982; 982; 982 |

O registro de estado de cada execução confirma o valor efetivo: `tcp_backlog_ack_defer=0` no *namespace* do
atacante nas execuções `defer0` e 1 nas `padrao`. O `tcp_pingpong_thresh` ficou em 1 em todas.

## Veredito

**A hipótese foi refutada, como previsto.** A diferença entre as condições é de no máximo 1 ACK, bem dentro dos ±5%
fixados, e a contagem continua a ~1.000, longe dos 15–19 mil do *cluster* local. Desligar o
`tcp_backlog_ack_defer` não reproduz o excesso de ACKs. O teste reproduz ainda os números do TF-A4 local
(998–1.002), o que confirma que o aparato está estável.

Com isso, o Passo 1 (VMs com *kernels* 5.4, 5.15 e 6.8 no mesmo hardware) continua sendo o teste decisivo entre
H-kernel e H-config.
