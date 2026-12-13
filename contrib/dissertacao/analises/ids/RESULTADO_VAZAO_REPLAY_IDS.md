# Vazão de replay dos IDSs limpos

A medição reutiliza as 36 tarefas concluídas do piloto limpo: 12 PCAPs
processados separadamente por Snort, Suricata e Zeek. A duração é ponta a ponta
e inclui inicialização do contêiner, replay, escrita e validação das saídas.

| Motor | Tempo acumulado | Pacotes | Vazão agregada | MiB/s |
|---|---:|---:|---:|---:|
| Snort | 75,503 s | 5.399.390 | 71.512,258 pacotes/s | 8,221 |
| Suricata | 350,835 s | 5.399.390 | 15.390,112 pacotes/s | 1,769 |
| Zeek | 29,329 s | 5.399.390 | 184.097,310 pacotes/s | 21,163 |

A vazão serve para planejar a matriz de replays, não para declarar superioridade
de desempenho entre os motores. O agregado é dominado pelos PCAPs maiores,
enquanto a mediana por caso sofre forte influência do custo fixo de
inicialização. Além disso, a amostragem de recursos em aproximadamente um
segundo cobriu todos os casos do Suricata, mas apenas dois casos de Snort e dois
de Zeek; portanto, picos curtos podem não ter sido observados.

O resultado reexecutável está em `resultado_vazao_replay_ids_v1.json` e foi
produzido por `analisar_vazao_replay_ids.py`. A medição validou os 36 relatórios
e os hashes dos 12 PCAPs de origem sem encontrar erros.
