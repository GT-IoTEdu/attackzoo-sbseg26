# Resumo dos resultados do C2ST (gerado por summarize_c2st.py)

## 1. Decisão (todos os atributos)

| Par | Ataque | AUC média | IC 95% | p | Decisão | fluxos A / B |
|---|---|---|---|---|---|---|
| C1 | recon_port_scanner_tcp | 0.299 | [-0.040; 0.638] | 0.9109 | inconclusivo | 5010 / 5010 |
| C1 | recon_web_simple_scanner | 0.409 | [0.181; 0.637] | 0.8218 | inconclusivo | 4891 / 4893 |
| C1 | AGREGADO | 0.335 | [0.032; 0.637] | 0.9208 | inconclusivo | 10088 / 10104 |
| C2 | dos_fin_flood | 0.750 | [-2.427; 3.927] | 0.2475 | inconclusivo | 36854 / 36914 |
| C2 | dos_http_slowloris | 0.000 | [0.000; 0.000] | 1.0 | indistinguivel | 300 / 300 |
| C2 | iot_mqtt_bruteforce | 0.645 | [-1.524; 2.813] | 0.2475 | inconclusivo | 1002 / 1007 |
| C2 | iot_mqtt_publisher | 0.693 | [-0.942; 2.328] | 0.099 | inconclusivo | 4000 / 4000 |
| C2 | recon_port_scanner_os | 0.749 | [-2.437; 3.934] | 0.2475 | inconclusivo | 2162 / 2166 |
| C2 | recon_port_scanner_tcp | 0.752 | [-2.396; 3.900] | 0.2475 | inconclusivo | 2000 / 2000 |
| C2 | recon_web_simple_scanner | 0.664 | [-1.705; 3.034] | 0.099 | inconclusivo | 1958 / 1958 |
| C2 | web_dir_enumeration | 0.711 | [-1.577; 3.000] | 0.2475 | inconclusivo | 2836 / 2747 |
| C2 | AGREGADO | 0.713 | [-2.102; 3.528] | 0.099 | inconclusivo | 51404 / 51376 |
| P1 | dos_http_slowloris | 1.000 | [1.000; 1.000] | 0.0198 | distinguivel | 750 / 750 |
| P1 | iot_mqtt_bruteforce | 0.988 | [0.955; 1.021] | 0.0099 | distinguivel | 2512 / 2503 |
| P1 | iot_mqtt_publisher | 0.999 | [0.998; 1.001] | 0.0099 | distinguivel | 10000 / 10000 |
| P1 | recon_port_scanner_os | 0.903 | [0.634; 1.172] | 0.0198 | distinguivel | 5407 / 5655 |
| P1 | recon_port_scanner_tcp | 1.000 | [1.000; 1.000] | 0.0198 | distinguivel | 5000 / 5010 |
| P1 | recon_web_simple_scanner | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 4858 / 4870 |
| P1 | web_dir_enumeration | 0.989 | [0.957; 1.020] | 0.0099 | distinguivel | 7009 / 4893 |
| P1 | AGREGADO | 0.969 | [0.884; 1.054] | 0.0099 | distinguivel | 36256 / 34422 |
| P2a | dos_http_slowloris | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 750 / 2250 |
| P2a | iot_mqtt_bruteforce | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 2512 / 2510 |
| P2a | iot_mqtt_publisher | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 10000 / 10000 |
| P2a | recon_port_scanner_os | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 5407 / 5646 |
| P2a | recon_port_scanner_tcp | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 5000 / 5010 |
| P2a | recon_web_simple_scanner | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 4858 / 4910 |
| P2a | web_dir_enumeration | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 7009 / 7268 |
| P2a | AGREGADO | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 36256 / 38350 |
| P2b | dos_http_slowloris | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 750 / 750 |
| P2b | iot_mqtt_bruteforce | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 2512 / 2507 |
| P2b | iot_mqtt_publisher | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 10000 / 10000 |
| P2b | recon_port_scanner_os | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 5407 / 5655 |
| P2b | recon_port_scanner_tcp | 1.000 | [1.000; 1.000] | 0.0297 | distinguivel | 5000 / 5010 |
| P2b | recon_web_simple_scanner | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 4858 / 4893 |
| P2b | web_dir_enumeration | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 7009 / 5462 |
| P2b | AGREGADO | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 36256 / 35035 |
| P3a | dos_http_slowloris | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 750 / 2250 |
| P3a | iot_mqtt_bruteforce | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 2503 / 2510 |
| P3a | iot_mqtt_publisher | 0.998 | [0.997; 0.999] | 0.0099 | distinguivel | 10000 / 10000 |
| P3a | recon_port_scanner_os | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 5655 / 5646 |
| P3a | recon_port_scanner_tcp | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 5010 / 5010 |
| P3a | recon_web_simple_scanner | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 4870 / 4910 |
| P3a | web_dir_enumeration | 0.998 | [0.997; 0.999] | 0.0099 | distinguivel | 4893 / 7268 |
| P3a | AGREGADO | 0.999 | [0.999; 1.000] | 0.0099 | distinguivel | 34422 / 38350 |
| P3b | dos_http_slowloris | 1.000 | [1.000; 1.000] | 0.0297 | distinguivel | 750 / 750 |
| P3b | iot_mqtt_bruteforce | 0.999 | [0.997; 1.001] | 0.0099 | distinguivel | 2503 / 2507 |
| P3b | iot_mqtt_publisher | 0.996 | [0.992; 1.000] | 0.0099 | distinguivel | 10000 / 10000 |
| P3b | recon_port_scanner_os | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 5655 / 5655 |
| P3b | recon_port_scanner_tcp | 1.000 | [1.000; 1.000] | 0.0297 | distinguivel | 5010 / 5010 |
| P3b | recon_web_simple_scanner | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 4870 / 4893 |
| P3b | web_dir_enumeration | 1.000 | [0.999; 1.000] | 0.0099 | distinguivel | 4893 / 5462 |
| P3b | AGREGADO | 1.000 | [0.999; 1.000] | 0.0099 | distinguivel | 34422 / 35035 |
| P4a | recon_port_scanner_tcp | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 5000 / 5010 |
| P4a | AGREGADO | 1.000 | [0.999; 1.000] | 0.0099 | distinguivel | 5604 / 5533 |
| P4b | recon_port_scanner_tcp | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 5010 / 5010 |
| P4b | AGREGADO | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 5563 / 5533 |
| P4c | recon_port_scanner_tcp | 1.000 | [1.000; 1.000] | 0.0198 | distinguivel | 5000 / 5010 |
| P4c | AGREGADO | 1.000 | [1.000; 1.000] | 0.0099 | distinguivel | 5604 / 5563 |

## 2. Ablação: AUC média por conjunto de atributos

| Par | Ataque | todos | sem_temporal | so_temporal | so_flags | so_tamanho | so_contagem | so_pilha |
|---|---|---|---|---|---|---|---|---|
| C1 | recon_port_scanner_tcp | 0.299 | 0.500 | 0.299 | 0.500 | 0.500 | 0.500 | 0.500 |
| C1 | recon_web_simple_scanner | 0.409 | 0.500 | 0.414 | 0.510 | 0.492 | 0.505 | 0.496 |
| C1 | AGREGADO | 0.335 | 0.493 | 0.352 | 0.504 | 0.493 | 0.502 | 0.497 |
| C2 | dos_fin_flood | 0.750 | 0.500 | 0.750 | 0.500 | 0.500 | 0.500 | 0.500 |
| C2 | dos_http_slowloris | 0.000 | 0.456 | 0.000 | 0.500 | 0.456 | 0.500 | 0.500 |
| C2 | iot_mqtt_bruteforce | 0.645 | 0.506 | 0.642 | 0.506 | 0.506 | 0.506 | 0.506 |
| C2 | iot_mqtt_publisher | 0.693 | 0.509 | 0.692 | 0.509 | 0.509 | 0.509 | 0.488 |
| C2 | recon_port_scanner_os | 0.749 | 0.501 | 0.749 | 0.500 | 0.501 | 0.500 | 0.500 |
| C2 | recon_port_scanner_tcp | 0.752 | 0.500 | 0.752 | 0.500 | 0.500 | 0.500 | 0.500 |
| C2 | recon_web_simple_scanner | 0.664 | 0.506 | 0.676 | 0.499 | 0.504 | 0.499 | 0.500 |
| C2 | web_dir_enumeration | 0.711 | 0.534 | 0.707 | 0.535 | 0.536 | 0.530 | 0.500 |
| C2 | AGREGADO | 0.713 | 0.509 | 0.715 | 0.507 | 0.508 | 0.510 | 0.499 |
| P1 | dos_http_slowloris | 1.000 | 1.000 | 1.000 | 0.500 | 0.899 | 0.500 | 1.000 |
| P1 | iot_mqtt_bruteforce | 0.988 | 1.000 | 0.926 | 0.505 | 0.503 | 0.505 | 1.000 |
| P1 | iot_mqtt_publisher | 0.999 | 1.000 | 0.952 | 0.777 | 0.777 | 0.777 | 1.000 |
| P1 | recon_port_scanner_os | 0.903 | 0.589 | 0.901 | 0.518 | 0.545 | 0.513 | 0.587 |
| P1 | recon_port_scanner_tcp | 1.000 | 1.000 | 1.000 | 0.500 | 0.501 | 0.500 | 1.000 |
| P1 | recon_web_simple_scanner | 1.000 | 1.000 | 1.000 | 0.486 | 0.871 | 0.486 | 1.000 |
| P1 | web_dir_enumeration | 0.989 | 0.998 | 0.941 | 0.766 | 0.774 | 0.763 | 0.999 |
| P1 | AGREGADO | 0.969 | 0.986 | 0.923 | 0.620 | 0.715 | 0.618 | 0.987 |
| P2a | dos_http_slowloris | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| P2a | iot_mqtt_bruteforce | 1.000 | 1.000 | 1.000 | 0.499 | 0.500 | 0.499 | 1.000 |
| P2a | iot_mqtt_publisher | 1.000 | 1.000 | 0.999 | 0.624 | 0.625 | 0.624 | 1.000 |
| P2a | recon_port_scanner_os | 1.000 | 0.588 | 1.000 | 0.518 | 0.545 | 0.512 | 0.586 |
| P2a | recon_port_scanner_tcp | 1.000 | 1.000 | 1.000 | 0.500 | 0.501 | 0.500 | 1.000 |
| P2a | recon_web_simple_scanner | 1.000 | 0.945 | 1.000 | 0.730 | 0.879 | 0.724 | 0.945 |
| P2a | web_dir_enumeration | 1.000 | 0.999 | 0.999 | 0.872 | 0.871 | 0.867 | 0.999 |
| P2a | AGREGADO | 1.000 | 0.980 | 1.000 | 0.698 | 0.732 | 0.694 | 0.980 |
| P2b | dos_http_slowloris | 1.000 | 1.000 | 1.000 | 0.500 | 1.000 | 0.500 | 1.000 |
| P2b | iot_mqtt_bruteforce | 1.000 | 1.000 | 0.997 | 0.502 | 0.501 | 0.501 | 1.000 |
| P2b | iot_mqtt_publisher | 1.000 | 1.000 | 0.985 | 0.593 | 0.593 | 0.593 | 1.000 |
| P2b | recon_port_scanner_os | 1.000 | 0.589 | 1.000 | 0.518 | 0.545 | 0.513 | 0.587 |
| P2b | recon_port_scanner_tcp | 1.000 | 1.000 | 1.000 | 0.500 | 0.501 | 0.500 | 1.000 |
| P2b | recon_web_simple_scanner | 1.000 | 0.940 | 1.000 | 0.718 | 0.871 | 0.713 | 0.942 |
| P2b | web_dir_enumeration | 1.000 | 0.999 | 0.999 | 0.860 | 0.860 | 0.854 | 0.999 |
| P2b | AGREGADO | 1.000 | 0.979 | 0.999 | 0.648 | 0.707 | 0.643 | 0.979 |
| P3a | dos_http_slowloris | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.833 |
| P3a | iot_mqtt_bruteforce | 1.000 | 0.500 | 1.000 | 0.502 | 0.499 | 0.503 | 0.502 |
| P3a | iot_mqtt_publisher | 0.998 | 0.842 | 0.998 | 0.842 | 0.842 | 0.842 | 0.798 |
| P3a | recon_port_scanner_os | 1.000 | 0.534 | 1.000 | 0.502 | 0.525 | 0.502 | 0.510 |
| P3a | recon_port_scanner_tcp | 1.000 | 0.500 | 1.000 | 0.500 | 0.500 | 0.500 | 0.500 |
| P3a | recon_web_simple_scanner | 1.000 | 0.995 | 1.000 | 0.731 | 0.879 | 0.725 | 0.861 |
| P3a | web_dir_enumeration | 0.998 | 0.880 | 0.998 | 0.881 | 0.880 | 0.876 | 0.502 |
| P3a | AGREGADO | 0.999 | 0.819 | 0.999 | 0.737 | 0.768 | 0.734 | 0.661 |
| P3b | dos_http_slowloris | 1.000 | 1.000 | 1.000 | 0.500 | 1.000 | 0.500 | 0.500 |
| P3b | iot_mqtt_bruteforce | 0.999 | 0.504 | 0.999 | 0.503 | 0.504 | 0.503 | 0.502 |
| P3b | iot_mqtt_publisher | 0.996 | 0.815 | 0.996 | 0.815 | 0.815 | 0.815 | 0.785 |
| P3b | recon_port_scanner_os | 1.000 | 0.535 | 1.000 | 0.499 | 0.525 | 0.500 | 0.511 |
| P3b | recon_port_scanner_tcp | 1.000 | 0.500 | 1.000 | 0.500 | 0.500 | 0.500 | 0.500 |
| P3b | recon_web_simple_scanner | 1.000 | 0.995 | 1.000 | 0.720 | 0.872 | 0.714 | 0.854 |
| P3b | web_dir_enumeration | 1.000 | 0.889 | 1.000 | 0.889 | 0.889 | 0.884 | 0.509 |
| P3b | AGREGADO | 1.000 | 0.805 | 0.999 | 0.697 | 0.751 | 0.694 | 0.639 |
| P4a | recon_port_scanner_tcp | 1.000 | 1.000 | 1.000 | 0.500 | 0.501 | 0.500 | 1.000 |
| P4a | AGREGADO | 1.000 | 1.000 | 1.000 | 0.518 | 0.546 | 0.517 | 1.000 |
| P4b | recon_port_scanner_tcp | 1.000 | 0.500 | 1.000 | 0.500 | 0.500 | 0.500 | 0.500 |
| P4b | AGREGADO | 1.000 | 0.580 | 1.000 | 0.540 | 0.562 | 0.539 | 0.536 |
| P4c | recon_port_scanner_tcp | 1.000 | 1.000 | 1.000 | 0.500 | 0.501 | 0.500 | 1.000 |
| P4c | AGREGADO | 1.000 | 1.000 | 1.000 | 0.541 | 0.564 | 0.538 | 1.000 |

## 3. Importância por grupo (queda da AUC, conjunto todos)

| Par | Ataque | grupos, em ordem de importância |
|---|---|---|
| C1 | AGREGADO | contagem +0.004; pilha +0.004; flags +0.003; tamanho -0.001; temporal -0.163 |
| C1 | recon_port_scanner_tcp | pilha +0.000; flags -0.000; contagem +0.000; tamanho -0.001; temporal -0.201 |
| C1 | recon_web_simple_scanner | tamanho +0.005; contagem +0.002; flags +0.001; pilha -0.002; temporal -0.083 |
| C2 | AGREGADO | temporal +0.213; pilha -0.004; contagem -0.004; flags -0.006; tamanho -0.008 |
| C2 | dos_fin_flood | temporal +0.254; tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| C2 | dos_http_slowloris | tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000; temporal -0.483 |
| C2 | iot_mqtt_bruteforce | temporal +0.139; tamanho +0.002; pilha -0.000; contagem +0.000; flags -0.001 |
| C2 | iot_mqtt_publisher | temporal +0.190; tamanho +0.003; pilha +0.001; flags -0.001; contagem -0.001 |
| C2 | recon_port_scanner_os | temporal +0.257; flags +0.003; tamanho +0.000; pilha +0.000; contagem +0.000 |
| C2 | recon_port_scanner_tcp | temporal +0.257; contagem +0.001; flags +0.000; tamanho -0.001; pilha -0.001 |
| C2 | recon_web_simple_scanner | temporal +0.168; pilha +0.000; contagem +0.000; flags -0.001; tamanho -0.014 |
| C2 | web_dir_enumeration | temporal +0.214; tamanho +0.011; contagem +0.001; pilha +0.001; flags -0.003 |
| P1 | AGREGADO | temporal +0.275; pilha +0.096; tamanho +0.033; flags +0.029; contagem +0.006 |
| P1 | dos_http_slowloris | tamanho +0.120; pilha +0.051; temporal +0.044; flags +0.000; contagem +0.000 |
| P1 | iot_mqtt_bruteforce | temporal +0.314; pilha +0.070; tamanho +0.008; flags +0.000; contagem -0.000 |
| P1 | iot_mqtt_publisher | temporal +0.177; pilha +0.111; tamanho +0.002; flags -0.000; contagem -0.000 |
| P1 | recon_port_scanner_os | temporal +0.404; flags +0.006; tamanho +0.004; pilha +0.004; contagem +0.000 |
| P1 | recon_port_scanner_tcp | temporal +0.252; tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| P1 | recon_web_simple_scanner | temporal +0.312; tamanho +0.024; pilha +0.001; flags -0.000; contagem -0.000 |
| P1 | web_dir_enumeration | temporal +0.268; pilha +0.066; tamanho +0.016; flags +0.008; contagem -0.001 |
| P2a | AGREGADO | temporal +0.364; pilha +0.008; tamanho +0.000; flags +0.000; contagem -0.000 |
| P2a | dos_http_slowloris | tamanho +0.002; temporal +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| P2a | iot_mqtt_bruteforce | temporal +0.340; pilha +0.001; tamanho +0.000; flags +0.000; contagem +0.000 |
| P2a | iot_mqtt_publisher | temporal +0.305; pilha +0.024; tamanho +0.000; flags -0.000; contagem -0.000 |
| P2a | recon_port_scanner_os | temporal +0.497; tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| P2a | recon_port_scanner_tcp | temporal +0.252; tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| P2a | recon_web_simple_scanner | temporal +0.292; tamanho +0.061; pilha +0.000; flags +0.000; contagem +0.000 |
| P2a | web_dir_enumeration | temporal +0.164; tamanho +0.013; pilha +0.001; flags +0.000; contagem -0.000 |
| P2b | AGREGADO | temporal +0.336; pilha +0.025; tamanho +0.008; flags +0.000; contagem -0.000 |
| P2b | dos_http_slowloris | tamanho +0.266; temporal +0.000; pilha -0.000; flags +0.000; contagem +0.000 |
| P2b | iot_mqtt_bruteforce | temporal +0.306; pilha +0.025; tamanho +0.000; flags +0.000; contagem +0.000 |
| P2b | iot_mqtt_publisher | temporal +0.205; pilha +0.141; tamanho +0.000; flags -0.000; contagem -0.000 |
| P2b | recon_port_scanner_os | temporal +0.497; tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| P2b | recon_port_scanner_tcp | temporal +0.252; tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| P2b | recon_web_simple_scanner | temporal +0.267; tamanho +0.079; pilha +0.001; flags +0.000; contagem +0.000 |
| P2b | web_dir_enumeration | temporal +0.208; tamanho +0.086; pilha +0.003; flags +0.000; contagem -0.000 |
| P3a | AGREGADO | temporal +0.449; tamanho +0.011; flags +0.000; contagem +0.000; pilha -0.000 |
| P3a | dos_http_slowloris | temporal +0.000; tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| P3a | iot_mqtt_bruteforce | temporal +0.499; tamanho +0.000; pilha -0.000; flags -0.000; contagem +0.000 |
| P3a | iot_mqtt_publisher | temporal +0.436; tamanho -0.000; flags -0.000; contagem -0.000; pilha -0.000 |
| P3a | recon_port_scanner_os | temporal +0.505; tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| P3a | recon_port_scanner_tcp | temporal +0.501; tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| P3a | recon_web_simple_scanner | temporal +0.212; tamanho +0.142; pilha +0.000; flags +0.000; contagem +0.000 |
| P3a | web_dir_enumeration | temporal +0.261; tamanho +0.084; flags +0.002; contagem +0.001; pilha -0.000 |
| P3b | AGREGADO | temporal +0.453; tamanho +0.039; flags +0.000; contagem +0.000; pilha -0.000 |
| P3b | dos_http_slowloris | tamanho +0.266; temporal +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| P3b | iot_mqtt_bruteforce | temporal +0.498; tamanho +0.005; pilha -0.000; flags +0.000; contagem -0.000 |
| P3b | iot_mqtt_publisher | temporal +0.459; tamanho +0.006; flags +0.000; pilha -0.000; contagem -0.000 |
| P3b | recon_port_scanner_os | temporal +0.504; tamanho +0.000; pilha +0.000; flags +0.000; contagem -0.000 |
| P3b | recon_port_scanner_tcp | temporal +0.501; tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| P3b | recon_web_simple_scanner | temporal +0.268; tamanho +0.110; flags +0.000; pilha +0.000; contagem +0.000 |
| P3b | web_dir_enumeration | temporal +0.276; tamanho +0.100; flags +0.000; pilha -0.000; contagem -0.000 |
| P4a | AGREGADO | temporal +0.287; pilha +0.000; tamanho -0.000; contagem -0.000; flags -0.000 |
| P4a | recon_port_scanner_tcp | temporal +0.252; tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| P4b | AGREGADO | temporal +0.498; tamanho +0.000; pilha +0.000; flags -0.000; contagem +0.000 |
| P4b | recon_port_scanner_tcp | temporal +0.502; tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| P4c | AGREGADO | temporal +0.306; tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000 |
| P4c | recon_port_scanner_tcp | temporal +0.252; tamanho +0.000; pilha +0.000; flags +0.000; contagem +0.000 |

## 4. TTL do atacante visto no alvo

| Braço | Ataque | TTL (valor:pacotes), por rodada |
|---|---|---|
| ufrgs-mesmo-no | bf_ssh | r1 63:514; r2 63:465; r3 63:350; r4 63:423; r5 63:312 |
| ufrgs-mesmo-no | dos_http_slowloris | r1 63:1200; r2 63:1200; r3 63:1200; r4 63:1200; r5 63:1200 |
| ufrgs-mesmo-no | iot_mqtt_bruteforce | r1 63:1260; r2 63:1260; r3 63:1260; r4 63:1260; r5 63:1260 |
| ufrgs-mesmo-no | recon_port_scanner_tcp | r1 44:1|45:1|53:2|63:1002; r2 41:1|42:2|45:1|63:1002; r3 38:1|52:1|54:1|56:1|63:1002; r4 43:2|53:1|56:1|63:1002; r5 36:1|37:1|49:1|55:1|63:1002 |
| ufrgs-mesmo-no | recon_web_simple_scanner | r1 63:42290; r2 63:42215; r3 63:42597; r4 63:42494; r5 63:41318 |
| ufrgs-mesmo-no | web_dir_enumeration | r1 63:96992; r2 63:97573; r3 63:96882; r4 63:106377; r5 63:92162 |
| ufrgs-nos-distintos | bf_ssh | r1 62:308; r2 62:327; r3 62:309; r4 62:401; r5 62:457 |
| ufrgs-nos-distintos | dos_http_slowloris | r1 62:1200; r2 62:1200; r3 62:1200; r4 62:1200; r5 62:1200 |
| ufrgs-nos-distintos | iot_mqtt_bruteforce | r1 62:1260; r2 62:1260; r3 62:1262; r4 62:1260; r5 62:1261 |
| ufrgs-nos-distintos | recon_port_scanner_tcp | r1 43:2|45:1|54:1|62:1002; r2 35:1|39:1|40:1|42:1|62:1002; r3 39:1|40:1|45:1|54:1|62:1002; r4 47:1|54:1|55:1|57:1|62:1002; r5 36:1|39:1|42:1|56:1|62:1002 |
| ufrgs-nos-distintos | recon_web_simple_scanner | r1 62:38676; r2 62:37766; r3 62:37717; r4 62:39409; r5 62:38424 |
| ufrgs-nos-distintos | web_dir_enumeration | r1 62:120876; r2 62:118974; r3 62:115933; r4 62:115385; r5 62:129254 |
| docker | bf_ssh | r1 64:245; r2 64:298; r3 64:307; r4 64:245; r5 64:296 |
| docker | dos_http_slowloris | r1 64:1200; r2 64:1200; r3 64:1200; r4 64:1200; r5 64:1200 |
| docker | iot_mqtt_bruteforce | r1 64:1260; r2 64:1260; r3 64:1260; r4 64:1260; r5 64:1260 |
| docker | recon_port_scanner_tcp | r1 64:1002; r2 64:1002; r3 64:1002; r4 64:1002; r5 64:1002 |
| docker | recon_web_simple_scanner | r1 64:24007; r2 64:24007; r3 64:24008; r4 64:24009; r5 64:24006 |
| docker | web_dir_enumeration | r1 64:74714; r2 64:72597; r3 64:72143; r4 64:68832; r5 64:70529 |
| k8s | bf_ssh | r1 63:273; r2 63:257; r3 63:331; r4 63:282; r5 63:285 |
| k8s | dos_http_slowloris | r1 63:1200; r2 63:1200; r3 63:1200; r4 63:1200; r5 63:1200 |
| k8s | iot_mqtt_bruteforce | r1 63:1260; r2 63:1261; r3 63:1260; r4 63:1262; r5 63:1260 |
| k8s | recon_port_scanner_tcp | r1 38:1|50:1|51:1|58:1|63:1002; r2 36:1|40:1|47:1|53:1|63:1002; r3 36:1|56:2|57:1|63:1002; r4 37:1|42:1|54:1|56:1|63:1002; r5 43:1|47:1|51:1|54:1|63:1002 |
| k8s | recon_web_simple_scanner | r1 63:24015; r2 63:24007; r3 63:24008; r4 63:24020; r5 63:24009 |
| k8s | web_dir_enumeration | r1 63:48732; r2 63:50912; r3 63:52175; r4 63:49770; r5 63:50262 |
