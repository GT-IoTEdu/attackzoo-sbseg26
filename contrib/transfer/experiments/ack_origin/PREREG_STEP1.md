# Item 6, Passo 1: o excesso de ACKs vem do *kernel* 5.4 ou da configuração dos nós? Previsão registrada antes da coleta

Registrado em 2026-12-20 20:47 -03, antes da criação das VMs e de qualquer medição deste passo.

## Pergunta

O excesso de ACKs puros do cliente no *cluster* local (15.416–19.282 na F1; 14.877–16.360 no TF-A4, para 22.026
segmentos de dados) se reproduz quando **só o *kernel*** muda, no mesmo hardware e com a mesma pilha de contêineres?

## Desenho

- **VMs:** três VMs LXD no hospedeiro local (o mesmo hardware virtual), cada uma com 4 vCPUs e 4 GiB, todas com o
  sabor `-generic`, que é o dos nós:
  - Ubuntu 20.04 com *kernel* **5.4**, a mesma versão dos nós da UFRGS (5.4.0-216) se estiver disponível no
    arquivo;
  - Ubuntu 22.04 com *kernel* **5.15**, a família do MENTORED (5.15.0-203);
  - Ubuntu 24.04 com *kernel* **6.8**, a mesma versão do hospedeiro (6.8.0-147). Serve de controle da própria VM.
- **Pilha de contêineres:** em cada VM, Docker com as mesmas imagens, carregadas por `docker save`/`docker load`,
  e o mesmo `medir_acks.py` do Passo 0, em rede interna.
- **Condições, intercaladas, 3 repetições cada:**
  - `padrao`;
  - `quickack` (controle positivo do ACK imediato);
  - `mtu1450` (rede com o MTU dos *pods* do *cluster*).
- **Medidas:**
  - **principal:** ACKs puros do cliente;
  - **controle:** 22.026 segmentos de dados de cada lado.
- **Momento das medições:** só depois do fim da extração de fluxos do item 3, para que a carga do hospedeiro não
  interfira.

## Previsões

1. **Sanidade, VM 6.8.**
   - `padrao`: ~1.000 (de 900 a 1.100), como no hospedeiro.
   - `quickack`: 23.008 ± 5%.
   - Se o `padrao` da VM 6.8 sair dessa faixa, a própria VM altera o regime e o passo fica inconclusivo.
2. **H-kernel, a hipótese que considero mais provável.**
   - VM 5.4 em `padrao`: ≥ 10.000 ACKs puros do cliente nas 3 repetições. Esse é o regime parcialmente imediato
     do *cluster*, cuja faixa observada vai de 14.877 a 19.282.
   - VM 5.15 em `padrao`: ~1.000 (≤ 2.000), como no MENTORED.

   Se as duas se confirmarem, a causa é a pilha do *kernel* 5.4, com o hardware e a configuração dos nós excluídos.
3. **H-config.** Se a VM 5.4 em `padrao` der ≤ 2.000, o *kernel* fica excluído e a causa passa a ser a
   configuração dos nós. O passo seguinte é replicar na VM 5.4 os *sysctls* do `observa.txt` do TF-A4 e o GRO
   ligado.
4. **MTU de 1.450.** Não muda o regime de nenhuma VM: fica a ±10% do `padrao` da mesma VM. A previsão é
   secundária, porque o MENTORED também usa Calico e não mostrou o excesso.

**Entre 2.000 e 10.000** na VM 5.4, o efeito é parcial: é registrado como tal e não decide entre H-kernel e
H-config.
