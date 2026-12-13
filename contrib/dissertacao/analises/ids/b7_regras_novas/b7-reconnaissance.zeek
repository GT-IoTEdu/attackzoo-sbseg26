##! B7 — Família reconnaissance (Zeek, rascunho)
##! Varredura horizontal = muitas PORTAS distintas por origem contra um alvo — sinal
##! que o Zeek conta naturalmente (e o Snort/Suricata nao, via detection_filter).

@load base/frameworks/notice

module B7_Recon;

export {
    redef enum Notice::Type += {
        ## Scan TCP horizontal: muitas portas distintas sondadas por uma origem
        Port_Scan_TCP,
        ## OS fingerprint: scan horizontal acompanhado de sondas ICMP (nmap -O)
        Port_Scan_OS,
    };
    const distinct_ports_threshold = 100 &redef;   # observado: 1000 portas/run
    const scan_window = 10sec &redef;
}

# portas distintas (orig -> resp) e flag de ICMP de fingerprint por origem
global ports_seen: table[addr] of set[port] &create_expire=10sec;
global icmp_probe: set[addr] &create_expire=60sec;

event new_connection(c: connection) {
    if ( c$id$resp_p < 1024/tcp || T ) {  # conta qualquer porta de destino
        local s = c$id$orig_h;
        if ( s !in ports_seen ) ports_seen[s] = set();
        add ports_seen[s][c$id$resp_p];
        if ( |ports_seen[s]| == distinct_ports_threshold ) {
            local note = (s in icmp_probe) ? Port_Scan_OS : Port_Scan_TCP;
            NOTICE([$note=note, $conn=c,
                    $msg=fmt("Port scan de %s: %d portas distintas%s", s, |ports_seen[s]|,
                             (s in icmp_probe)?" + sondas ICMP (OS fingerprint)":""),
                    $identifier=cat(s), $suppress_for=scan_window]);
        }
    }
}

# ICMP timestamp request (type 13) = sonda tipica de nmap -O
event icmp_timestamp_request(c: connection, info: icmp_info, id: count, seq: count) {
    add icmp_probe[c$id$orig_h];
}
