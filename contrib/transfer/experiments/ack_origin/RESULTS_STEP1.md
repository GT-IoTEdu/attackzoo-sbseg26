# Item 6, Passo 1: resultado

Pré-registro: `PREREG_STEP1.md` (20/12/2026, 20:47). Coleta em 20/12/2026, em duas medições:

- **measurement1:** 21:12–21:27, pelo `vm/step1_pipeline.sh`;
- **measurement2:** 21:27–21:40, confirmatória, pelo `vm/step1_measurement2.sh`, com ordem invertida e hospedeiro sem
  outras cargas.

Dados em `runs/step1/measurement{1,2}/<vm>/`.

## Ambiente

Três VMs LXD no hospedeiro local, que é o mesmo hardware virtual:

- **Configuração comum:** 4 vCPUs e 4 GiB cada; Docker da distribuição; as mesmas três imagens, carregadas por
  `docker save`/`docker load` (*digests* conferidos em `runs/step1/<vm>.images.txt`); o mesmo
  `measure_acks.py`, em rede Docker interna.
- **Kernel de cada VM,** conferido pelo `uname -r` antes de medir:

  | VM | Ubuntu | *Kernel* | Corresponde a |
  |---|---|---|---|
  | `vm-k54` | 20.04 | 5.4.0-216-generic | a mesma versão dos nós do *cluster* da UFRGS |
  | `vm-k515` | 22.04 | 5.15.0-203-generic | a mesma versão dos nós do MENTORED |
  | `vm-k68` | 24.04 | 6.8.0-147-generic | a mesma versão do hospedeiro |

## ACKs puros do cliente na varredura web (22.026 segmentos de dados de cada lado em todas as 54 execuções)

| VM (*kernel*) | Condição | measurement1 | measurement2 |
|---|---|---|---|
| 6.8.0-147 | padrao | 1.002; 1.000; 999 | 999; 1.001; 999 |
| 6.8.0-147 | quickack | 23.008 (3×) | 23.008 (3×) |
| 6.8.0-147 | mtu1450 | 1.000; 1.000; 1.003 | 1.001; 1.001; 1.002 |
| **5.4.0-216** | **padrao** | **14.538; 15.698; 14.698** | **14.986; 13.418; 13.488** |
| 5.4.0-216 | quickack | 23.008 (3×) | 23.008 (3×) |
| 5.4.0-216 | mtu1450 | 15.610; 14.372; 13.760 | 14.173; 14.847; 15.033 |
| 5.15.0-203 | padrao | 998; 999; 997 | 999; 999; 999 |
| 5.15.0-203 | quickack | 23.008 (3×) | 23.008 (3×) |
| 5.15.0-203 | mtu1450 | 1.000; 1.002; 1.000 | 999; 1.000; 1.000 |
| *Referência:* *cluster* da UFRGS (5.4.0-216) | padrão | 14.877–16.360 (TF-A4) | 15.416–19.282 (F1) |

**ACKs puros do servidor.** Ficam em ~4.700–4.900 na VM 5.4 e em 980–982 nas VMs 5.15 e 6.8. O *cluster* da UFRGS
tinha ~5.000, contra ~1.000 no hospedeiro local, de modo que a VM 5.4 reproduz também esse efeito do lado do
servidor.

## Posição dos ACKs (descritivo, `ack_position.py`, condição padrão da measurement2)

| VM | Resposta k = 1 | k = 2 | k = 3 | k = 1–8 | k > 8 |
|---|---|---|---|---|---|
| 5.4.0-216 (r1, r2, r3) | 491/491 | 249/249 | 246/246 | 2.191/2.191 (100%) | 63%; 55%; 55% |
| 5.15.0-203 (r1–r3) | 491/491 | 5/249 | 2/246 | 504/2.194 | 1% |
| 6.8.0-147 (r1–r3) | 491/491 | 6/249 | 2/245 | 505/2.188 | 1% |
| *Cluster* da UFRGS (TF-A4) | 491/491 | 249/249 | 246/246 | 100% | 65%; 70%; 63% |
| Hospedeiro local (TF-A4) | 491/491 | 5/248 | 2/245 | — | 1% |

## Veredito contra as previsões

1. **Sanidade da VM 6.8: confirmada.** No padrão, os valores ficaram de 999 a 1.002 (faixa prevista: 900–1.100).
   O `quickack` deu 23.008 em todas as execuções.
2. **H-kernel: confirmada nas duas medições.**
   - A VM 5.4 ficou ≥ 10.000 nas 6 execuções do padrão, entre 13.418 e 15.698.
   - A VM 5.15 ficou ≤ 2.000, entre 997 e 999.
   - A VM 5.4 reproduz não só a contagem, mas o **padrão por posição** do *cluster*: confirma de imediato as 8
     primeiras respostas (100%) e cerca de 55–63% das demais.
3. **H-config: refutada.** O excesso aparece com a configuração padrão da distribuição, no hardware local e numa
   rede Docker, sem Calico, sem os *sysctls* dos nós e sem GRO.
4. **MTU de 1.450: sem efeito, como previsto.** Fica a ±10% do padrão da mesma VM em todas as VMs; o maior desvio
   é de −8,1%, na VM 5.4.

**Conclusão.** O excesso de ACKs do *cluster* da UFRGS é **comportamento do *kernel* 5.4 dos nós**. Hardware,
plugue de rede, MTU e configuração dos nós ficam excluídos. O comportamento já não existe no 5.15 (MENTORED) nem
no 6.8 (hospedeiro). Para o artigo, há duas consequências:

- a camada "pilha do nó" da taxonomia **é reproduzível localmente**: basta executar o atacante sobre o mesmo
  *kernel*, numa VM;
- o que o *cluster* mostrava como diferença de ambiente é, na verdade, uma diferença de versão de *kernel*, que um
  ambiente local pode reproduzir ou evitar deliberadamente.

**O que fica em aberto (Passo 2, opcional):** a linha exata do código entre o 5.4 e o 5.15. Pode ser
estreitada com *kernels* intermediários na VM.

## Desvios e registro de execução

- **Carga concorrente na measurement1.** Testes do classificador do item 3 (16 *threads*) rodaram durante as medições
  das VMs 6.8 e 5.4, entre 21:15 e 21:21, contra o previsto. Por isso foi feita a measurement2, com o hospedeiro em
  carga de 0,9 a 1,4 e ordem invertida. Os vereditos são os mesmos nas duas medições.
- **`vm-k515`, primeira tentativa.**
  - O *Secure Boot* da VM rejeitou o 5.15.0-203-generic com a mensagem `bad shim signature`.
  - Ao remover o *kernel* `-kvm` da imagem, o `apt` instalou a variante `-unsigned`, e o GRUB continuou dando
    *boot* nela, em modo de emergência.
  - A VM foi recriada com `security.secureboot=false` e com remoção, numa só transação, de todos os pacotes de
    *kernel* que não fossem o alvo (`vm/step1_vm.sh`).
  - As VMs 5.4 e 6.8 rodaram com *Secure Boot* ligado. Isso não altera a pilha TCP.
  - O registro da primeira tentativa está em `runs/step1/vm-k515.preparo.tentativa1.log`.
- **Script encerrado.** O `vm/step1_vm.sh` foi encerrado depois de preparar a `vm-k515`, para não repetir a medição
  já feita pelo *pipeline* principal.
