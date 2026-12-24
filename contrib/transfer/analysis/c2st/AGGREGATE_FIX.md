# Correção da ordem de treino nas análises agregadas (22/12/2026)

**Defeito:** em `c2st_analysis.cv`, o treino era montado percorrendo um `set` de nomes de ataque. A ordem de iteração de um `set` de *strings* depende da semente de *hash* do Python, que muda a cada processo. Nas análises AGREGADO (vários ataques), isso mudava a ordem das linhas de treino e, com ela, o Random Forest. As análises de um só ataque não eram afetadas: o `set` tem um elemento.

**Correção:** `sorted()` sobre o `set`. Depois dela, o agregado do C1 dá o mesmo resultado com `PYTHONHASHSEED` 1, 2 e 3, e uma análise de um só ataque (P1, varredura de SO) continua idêntica à de antes.

**Recálculo:** só as linhas AGREGADO das duas fases, mesmos dados, parâmetros e sementes. Os originais estão em `before_aggregate_fix/` (SHA-256 em `SHA256SUMS`).

## Fase 1: 70 linhas agregadas; maior |diferença| de AUC = 0.0111

| Par | Conjunto | AUC antes | AUC depois | Diferença | IC depois | *p* antes → depois | Decisão antes → depois |
|---|---|---|---|---|---|---|---|
| C1 | sem_temporal | 0.5030 | 0.4929 | -0.0101 | [0.4730; 0.5129] |  |  |
| C1 | so_contagem | 0.5029 | 0.5018 | -0.0011 | [0.4974; 0.5061] |  |  |
| C1 | so_flags | 0.5050 | 0.5043 | -0.0007 | [0.4976; 0.5110] |  |  |
| C1 | so_pilha | 0.4970 | 0.4973 | +0.0003 | [0.4913; 0.5033] |  |  |
| C1 | so_tamanho | 0.5045 | 0.4934 | -0.0111 | [0.4755; 0.5112] |  |  |
| C1 | so_temporal | 0.3530 | 0.3523 | -0.0007 | [0.0729; 0.6317] |  |  |
| C1 | todos | 0.3351 | 0.3346 | -0.0005 | [0.0324; 0.6367] | 0.9208 → 0.9208 | inconclusivo → inconclusivo (regra nova: inconclusivo → inconclusivo) |
| C2 | sem_temporal | 0.5091 | 0.5093 | +0.0002 | [0.4620; 0.5566] |  |  |
| C2 | so_contagem | 0.5098 | 0.5097 | -0.0001 | [0.4996; 0.5197] |  |  |
| C2 | so_flags | 0.5071 | 0.5072 | +0.0001 | [0.5066; 0.5077] |  |  |
| C2 | so_pilha | 0.4988 | 0.4986 | -0.0002 | [0.4974; 0.4998] |  |  |
| C2 | so_tamanho | 0.5094 | 0.5078 | -0.0016 | [0.4773; 0.5383] |  |  |
| C2 | so_temporal | 0.7138 | 0.7148 | +0.0010 | [-2.1222; 3.5518] |  |  |
| C2 | todos | 0.7139 | 0.7132 | -0.0007 | [-2.1016; 3.5281] | 0.099 → 0.099 | inconclusivo → inconclusivo (regra nova: inconclusivo → inconclusivo) |
| P1 | sem_temporal | 0.9865 | 0.9856 | -0.0009 | [0.9825; 0.9888] |  |  |
| P1 | so_contagem | 0.6185 | 0.6184 | -0.0001 | [0.6071; 0.6297] |  |  |
| P1 | so_flags | 0.6201 | 0.6204 | +0.0003 | [0.6106; 0.6303] |  |  |
| P1 | so_pilha | 0.9868 | 0.9868 | +0.0000 | [0.9865; 0.9871] |  |  |
| P1 | so_tamanho | 0.7153 | 0.7154 | +0.0001 | [0.6928; 0.7380] |  |  |
| P1 | so_temporal | 0.9239 | 0.9235 | -0.0004 | [0.7143; 1.1327] |  |  |
| P1 | todos | 0.9694 | 0.9694 | +0.0000 | [0.8843; 1.0544] | 0.0099 → 0.0099 | distinguivel → distinguivel (regra nova: distinguivel → distinguivel) |
| P2a | sem_temporal | 0.9804 | 0.9804 | +0.0000 | [0.9797; 0.9811] |  |  |
| P2a | so_contagem | 0.6939 | 0.6937 | -0.0002 | [0.6899; 0.6975] |  |  |
| P2a | so_flags | 0.6979 | 0.6976 | -0.0003 | [0.6936; 0.7015] |  |  |
| P2a | so_pilha | 0.9803 | 0.9803 | +0.0000 | [0.9795; 0.9811] |  |  |
| P2a | so_tamanho | 0.7324 | 0.7323 | -0.0001 | [0.7293; 0.7353] |  |  |
| P2a | so_temporal | 0.9998 | 0.9999 | +0.0001 | [0.9998; 0.9999] |  |  |
| P2a | todos | 1.0000 | 1.0000 | +0.0000 | [1.0000; 1.0000] | 0.0099 → 0.0099 | distinguivel → distinguivel (regra nova: distinguivel → distinguivel) |
| P2b | sem_temporal | 0.9787 | 0.9787 | +0.0000 | [0.9773; 0.9801] |  |  |
| P2b | so_contagem | 0.6433 | 0.6432 | -0.0001 | [0.6398; 0.6466] |  |  |
| P2b | so_flags | 0.6479 | 0.6485 | +0.0006 | [0.6457; 0.6513] |  |  |
| P2b | so_pilha | 0.9787 | 0.9788 | +0.0001 | [0.9773; 0.9803] |  |  |
| P2b | so_tamanho | 0.7067 | 0.7070 | +0.0003 | [0.7047; 0.7094] |  |  |
| P2b | so_temporal | 0.9985 | 0.9986 | +0.0001 | [0.9981; 0.9990] |  |  |
| P2b | todos | 1.0000 | 1.0000 | +0.0000 | [1.0000; 1.0000] | 0.0099 → 0.0099 | distinguivel → distinguivel (regra nova: distinguivel → distinguivel) |
| P3a | sem_temporal | 0.8187 | 0.8189 | +0.0002 | [0.8148; 0.8230] |  |  |
| P3a | so_contagem | 0.7339 | 0.7343 | +0.0004 | [0.7295; 0.7391] |  |  |
| P3a | so_flags | 0.7366 | 0.7368 | +0.0002 | [0.7323; 0.7412] |  |  |
| P3a | so_pilha | 0.6605 | 0.6606 | +0.0001 | [0.6536; 0.6675] |  |  |
| P3a | so_tamanho | 0.7681 | 0.7683 | +0.0002 | [0.7643; 0.7722] |  |  |
| P3a | so_temporal | 0.9993 | 0.9993 | +0.0000 | [0.9989; 0.9997] |  |  |
| P3a | todos | 0.9993 | 0.9994 | +0.0001 | [0.9990; 0.9997] | 0.0099 → 0.0099 | distinguivel → distinguivel (regra nova: distinguivel → distinguivel) |
| P3b | sem_temporal | 0.8054 | 0.8054 | +0.0000 | [0.8009; 0.8098] |  |  |
| P3b | so_contagem | 0.6936 | 0.6940 | +0.0004 | [0.6880; 0.7000] |  |  |
| P3b | so_flags | 0.6966 | 0.6970 | +0.0004 | [0.6912; 0.7029] |  |  |
| P3b | so_pilha | 0.6382 | 0.6387 | +0.0005 | [0.6303; 0.6472] |  |  |
| P3b | so_tamanho | 0.7509 | 0.7511 | +0.0002 | [0.7455; 0.7567] |  |  |
| P3b | so_temporal | 0.9994 | 0.9994 | +0.0000 | [0.9989; 0.9999] |  |  |
| P3b | todos | 0.9995 | 0.9995 | +0.0000 | [0.9993; 0.9998] | 0.0099 → 0.0099 | distinguivel → distinguivel (regra nova: distinguivel → distinguivel) |
| P4a | sem_temporal | 0.9999 | 0.9999 | +0.0000 | [0.9999; 0.9999] |  |  |
| P4a | so_contagem | 0.5174 | 0.5172 | -0.0002 | [0.5138; 0.5207] |  |  |
| P4a | so_flags | 0.5177 | 0.5176 | -0.0001 | [0.5131; 0.5221] |  |  |
| P4a | so_pilha | 0.9999 | 0.9999 | +0.0000 | [0.9999; 0.9999] |  |  |
| P4a | so_tamanho | 0.5456 | 0.5460 | +0.0004 | [0.5427; 0.5493] |  |  |
| P4a | so_temporal | 0.9996 | 0.9996 | +0.0000 | [0.9990; 1.0001] |  |  |
| P4a | todos | 0.9996 | 0.9996 | +0.0000 | [0.9990; 1.0001] | 0.0099 → 0.0099 | distinguivel → distinguivel (regra nova: distinguivel → distinguivel) |
| P4b | sem_temporal | 0.5803 | 0.5799 | -0.0004 | [0.5731; 0.5868] |  |  |
| P4b | so_contagem | 0.5387 | 0.5387 | +0.0000 | [0.5308; 0.5466] |  |  |
| P4b | so_flags | 0.5406 | 0.5404 | -0.0002 | [0.5335; 0.5473] |  |  |
| P4b | so_pilha | 0.5357 | 0.5357 | +0.0000 | [0.5293; 0.5421] |  |  |
| P4b | so_tamanho | 0.5623 | 0.5623 | +0.0000 | [0.5578; 0.5668] |  |  |
| P4b | so_temporal | 1.0000 | 1.0000 | +0.0000 | [1.0000; 1.0000] |  |  |
| P4b | todos | 1.0000 | 1.0000 | +0.0000 | [1.0000; 1.0000] | 0.0099 → 0.0099 | distinguivel → distinguivel (regra nova: distinguivel → distinguivel) |
| P4c | sem_temporal | 0.9998 | 0.9998 | +0.0000 | [0.9998; 0.9999] |  |  |
| P4c | so_contagem | 0.5384 | 0.5381 | -0.0003 | [0.5311; 0.5451] |  |  |
| P4c | so_flags | 0.5408 | 0.5408 | +0.0000 | [0.5338; 0.5478] |  |  |
| P4c | so_pilha | 0.9998 | 0.9998 | +0.0000 | [0.9998; 0.9999] |  |  |
| P4c | so_tamanho | 0.5641 | 0.5643 | +0.0002 | [0.5579; 0.5707] |  |  |
| P4c | so_temporal | 1.0000 | 1.0000 | +0.0000 | [1.0000; 1.0000] |  |  |
| P4c | todos | 1.0000 | 1.0000 | +0.0000 | [1.0000; 1.0000] | 0.0099 → 0.0099 | distinguivel → distinguivel (regra nova: distinguivel → distinguivel) |

Decisões que mudaram: 0.

## Fase 2: 65 linhas agregadas; maior |diferença| de AUC = 0.0044

| Par | Conjunto | AUC antes | AUC depois | Diferença | IC depois | *p* antes → depois | Decisão antes → depois |
|---|---|---|---|---|---|---|---|
| C1 | sem_temporal | 0.4973 | 0.4929 | -0.0044 | [0.4730; 0.5129] | 0.901 → 0.8416 | indistinguivel → indistinguivel |
| C2s | sem_temporal | 0.5317 | 0.5318 | +0.0001 | [0.5192; 0.5443] | 0.0099 → 0.0099 | indistinguivel → indistinguivel |
| C2s | so_contagem | 0.5321 | 0.5321 | +0.0000 | [0.5226; 0.5416] |  | nao_separa → nao_separa |
| C2s | so_flags | 0.5318 | 0.5316 | -0.0002 | [0.5219; 0.5413] |  | nao_separa → nao_separa |
| C2s | so_pilha | 0.5071 | 0.5071 | +0.0000 | [0.5025; 0.5118] |  | nao_separa → nao_separa |
| C2s | so_tamanho | 0.5302 | 0.5307 | +0.0005 | [0.5186; 0.5427] |  | nao_separa → nao_separa |
| C2s | so_temporal | 0.9714 | 0.9716 | +0.0002 | [0.9621; 0.9810] |  | separa → separa |
| C2s | todos | 0.9717 | 0.9717 | +0.0000 | [0.9622; 0.9812] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| E1 | sem_temporal | 0.5973 | 0.5966 | -0.0007 | [0.5909; 0.6022] | 0.0099 → 0.0099 | inconclusivo → inconclusivo |
| E1 | so_contagem | 0.4953 | 0.4951 | -0.0002 | [0.4896; 0.5005] |  | nao_separa → nao_separa |
| E1 | so_flags | 0.4960 | 0.4955 | -0.0005 | [0.4909; 0.5002] |  | nao_separa → nao_separa |
| E1 | so_pilha | 0.5001 | 0.4998 | -0.0003 | [0.4921; 0.5076] |  | nao_separa → nao_separa |
| E1 | so_tamanho | 0.5982 | 0.5977 | -0.0005 | [0.5929; 0.6025] |  | intermediario → intermediario |
| E1 | so_temporal | 0.5936 | 0.5934 | -0.0002 | [0.3449; 0.8420] |  | intermediario → intermediario |
| E1 | todos | 0.6271 | 0.6271 | +0.0000 | [0.3855; 0.8687] | 0.198 → 0.198 | inconclusivo → inconclusivo |
| E2 | sem_temporal | 0.6910 | 0.6917 | +0.0007 | [0.6827; 0.7007] | 0.0099 → 0.0099 | inconclusivo → inconclusivo |
| E2 | so_contagem | 0.6065 | 0.6066 | +0.0001 | [0.5939; 0.6193] |  | intermediario → intermediario |
| E2 | so_flags | 0.6083 | 0.6082 | -0.0001 | [0.5953; 0.6210] |  | intermediario → intermediario |
| E2 | so_pilha | 0.5689 | 0.5684 | -0.0005 | [0.5572; 0.5795] |  | nao_separa → nao_separa |
| E2 | so_tamanho | 0.6842 | 0.6843 | +0.0001 | [0.6738; 0.6947] |  | intermediario → intermediario |
| E2 | so_temporal | 0.9991 | 0.9991 | +0.0000 | [0.9986; 0.9996] |  | separa → separa |
| E2 | todos | 0.9991 | 0.9991 | +0.0000 | [0.9986; 0.9997] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| M1 | sem_temporal | 0.7227 | 0.7235 | +0.0008 | [0.6977; 0.7493] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| M1 | so_contagem | 0.6120 | 0.6122 | +0.0002 | [0.6065; 0.6179] |  | intermediario → intermediario |
| M1 | so_flags | 0.6130 | 0.6132 | +0.0002 | [0.6076; 0.6188] |  | intermediario → intermediario |
| M1 | so_pilha | 0.5743 | 0.5747 | +0.0004 | [0.5693; 0.5800] |  | nao_separa → nao_separa |
| M1 | so_tamanho | 0.7175 | 0.7174 | -0.0001 | [0.6920; 0.7428] |  | separa → separa |
| M1 | so_temporal | 0.9994 | 0.9994 | +0.0000 | [0.9990; 0.9998] |  | separa → separa |
| M1 | todos | 0.9994 | 0.9994 | +0.0000 | [0.9990; 0.9998] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| M2a | sem_temporal | 0.7855 | 0.7854 | -0.0001 | [0.7791; 0.7917] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| M2a | so_contagem | 0.6840 | 0.6838 | -0.0002 | [0.6759; 0.6918] |  | intermediario → intermediario |
| M2a | so_flags | 0.6877 | 0.6878 | +0.0001 | [0.6789; 0.6968] |  | intermediario → intermediario |
| M2a | so_pilha | 0.6135 | 0.6133 | -0.0002 | [0.6102; 0.6165] |  | intermediario → intermediario |
| M2a | so_tamanho | 0.7223 | 0.7224 | +0.0001 | [0.7150; 0.7299] |  | separa → separa |
| M2a | so_temporal | 0.9999 | 0.9999 | +0.0000 | [0.9998; 1.0000] |  | separa → separa |
| M2a | todos | 0.9999 | 0.9999 | +0.0000 | [0.9998; 1.0000] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| M2b | sem_temporal | 0.7636 | 0.7634 | -0.0002 | [0.7609; 0.7659] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| M2b | so_contagem | 0.6329 | 0.6327 | -0.0002 | [0.6284; 0.6370] |  | intermediario → intermediario |
| M2b | so_flags | 0.6368 | 0.6367 | -0.0001 | [0.6319; 0.6415] |  | intermediario → intermediario |
| M2b | so_pilha | 0.5856 | 0.5858 | +0.0002 | [0.5833; 0.5882] |  | nao_separa → nao_separa |
| M2b | so_tamanho | 0.6957 | 0.6955 | -0.0002 | [0.6918; 0.6991] |  | intermediario → intermediario |
| M2b | so_temporal | 0.9990 | 0.9990 | +0.0000 | [0.9987; 0.9993] |  | separa → separa |
| M2b | todos | 0.9991 | 0.9991 | +0.0000 | [0.9988; 0.9994] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| M3 | sem_temporal | 0.9582 | 0.9582 | +0.0000 | [0.9570; 0.9594] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| M3 | so_contagem | 0.4996 | 0.5002 | +0.0006 | [0.4950; 0.5055] |  | nao_separa → nao_separa |
| M3 | so_flags | 0.5008 | 0.5014 | +0.0006 | [0.4952; 0.5077] |  | nao_separa → nao_separa |
| M3 | so_pilha | 0.9580 | 0.9580 | +0.0000 | [0.9562; 0.9599] |  | separa → separa |
| M3 | so_tamanho | 0.5008 | 0.5013 | +0.0005 | [0.4925; 0.5102] |  | nao_separa → nao_separa |
| M3 | so_temporal | 0.5840 | 0.5840 | +0.0000 | [0.3414; 0.8267] |  | intermediario → intermediario |
| M3 | todos | 0.8199 | 0.8203 | +0.0004 | [0.6927; 0.9479] | 0.0297 → 0.0297 | distinguivel → distinguivel |
| P1 | sem_temporal | 0.9865 | 0.9856 | -0.0009 | [0.9825; 0.9888] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| P2a | sem_temporal | 0.9804 | 0.9804 | +0.0000 | [0.9797; 0.9811] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| P2b | sem_temporal | 0.9787 | 0.9787 | +0.0000 | [0.9773; 0.9801] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| P3a | sem_temporal | 0.8187 | 0.8189 | +0.0002 | [0.8148; 0.8230] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| P3b | sem_temporal | 0.8055 | 0.8054 | -0.0001 | [0.8009; 0.8098] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| P4a | sem_temporal | 0.9999 | 0.9999 | +0.0000 | [0.9999; 0.9999] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| P4b | sem_temporal | 0.5801 | 0.5799 | -0.0002 | [0.5731; 0.5868] | 0.0099 → 0.0099 | indistinguivel → indistinguivel |
| P4c | sem_temporal | 0.9998 | 0.9998 | +0.0000 | [0.9998; 0.9999] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| R1 | sem_temporal | 0.9850 | 0.9859 | +0.0009 | [0.9830; 0.9887] | 0.0099 → 0.0099 | distinguivel → distinguivel |
| R1 | so_contagem | 0.6097 | 0.6097 | +0.0000 | [0.5953; 0.6241] |  | intermediario → intermediario |
| R1 | so_flags | 0.6118 | 0.6118 | +0.0000 | [0.5966; 0.6270] |  | intermediario → intermediario |
| R1 | so_pilha | 0.9861 | 0.9860 | -0.0001 | [0.9835; 0.9886] |  | separa → separa |
| R1 | so_tamanho | 0.7183 | 0.7184 | +0.0001 | [0.6923; 0.7445] |  | separa → separa |
| R1 | so_temporal | 0.9990 | 0.9990 | +0.0000 | [0.9984; 0.9996] |  | separa → separa |
| R1 | todos | 1.0000 | 1.0000 | +0.0000 | [0.9999; 1.0000] | 0.0099 → 0.0099 | distinguivel → distinguivel |

Decisões que mudaram: 0.

