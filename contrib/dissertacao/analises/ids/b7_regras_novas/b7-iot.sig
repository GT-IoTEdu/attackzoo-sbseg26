# B7 — assinaturas de payload Zeek para iot_protocol (carregadas por b7-iot.zeek)

# CORRIGIDO (B8): marcador real do ataque = RTPS + GUID forjado 0x42 (attack_discovery_poison.c).
# O "uxrce_probe_" anterior era o PROBE BENIGNO (FP). Nota: na captura o ataque e reativo e
# nao emite RTPS (causa 1); esta assinatura esta correta e sem FP, mas nao dispara nesta campanha.
signature b7_xrce_discovery_poison {
    ip-proto == udp
    dst-port == 7400, 8888
    payload /RTPS[\x00-\xff]*\x42\x42\x42\x42/
    event "XRCE-DDS Discovery Poison (RTPS + GUID 0x42)"
}

# Zenoh: 1o byte do payload == 0x20 (frame marker de exaustao de memoria).
# Sem exigencia de tamanho (datagrama jumbo chega fragmentado).
signature b7_zenoh_mem_exhaustion {
    ip-proto == udp
    dst-port == 7447
    payload /^\x20/
    event "Zenoh Memory Exhaustion (frame 0x20)"
}
