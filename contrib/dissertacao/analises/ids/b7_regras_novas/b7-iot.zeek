##! B7 — Família iot_protocol (Zeek, rascunho)
##! Deteccao por CONTEUDO de payload UDP e mais natural em Snort/Suricata (ver b7-iot.rules);
##! no Zeek, usa-se o framework de assinaturas (payload) que aciona NOTICE. Os detectores
##! GT ja existem; o B7 corrige o PREDICADO deles:
##!   - zenoh-memory-exhaustion-detector.zeek: remover a exigencia de >60000 bytes (o
##!     datagrama jumbo chega fragmentado; manter marcador 0x20 + taxa).
##!   - xrce-detector.zeek: casar "uxrce_probe_" (Micro-XRCE) em vez de "RTPS".

@load base/frameworks/notice
@load-sigs ./b7-iot.sig

module B7_IoT;

export {
    redef enum Notice::Type += {
        XRCE_Discovery_Poison,
        Zenoh_Memory_Exhaustion,
    };
}

# As assinaturas em b7-iot.sig disparam estes eventos via signature framework.
event signature_match(state: signature_state, msg: string, data: string) {
    if ( state$sig_id == "b7_xrce_discovery_poison" )
        NOTICE([$note=XRCE_Discovery_Poison, $conn=state$conn,
                $msg="XRCE-DDS discovery poison (uxrce_probe_ forjado)",
                $identifier=cat(state$conn$id$orig_h), $suppress_for=10sec]);
    else if ( state$sig_id == "b7_zenoh_mem_exhaustion" )
        NOTICE([$note=Zenoh_Memory_Exhaustion, $conn=state$conn,
                $msg="Zenoh memory exhaustion (flood de frames 0x20)",
                $identifier=cat(state$conn$id$orig_h), $suppress_for=5sec]);
}
