##! B7 — Família denial_of_service (política Zeek, rascunho)
##! Desenvolvido em run01-03. Notices B7_DoS::*.
##! Slowloris e melhor caracterizado por estado de conexao (conexoes abertas que
##! nao completam requisicao) do que por taxa — por isso a politica Zeek complementa
##! as regras Snort/Suricata.

@load base/protocols/conn
@load base/protocols/http
@load base/frameworks/notice

module B7_DoS;

export {
    redef enum Notice::Type += {
        ## Flood de conexoes novas HTTP por origem
        HTTP_Conn_Flood,
        ## Slowloris: muitas conexoes abertas com poucas requisicoes completas
        Slowloris,
    };
    const http_ports: set[port] = { 80/tcp, 443/tcp, 8080/tcp } &redef;
    ## conexoes novas por origem na janela p/ flood
    const conn_flood_threshold = 100 &redef;
    const conn_window = 15sec &redef;
    ## razao conexoes/requisicoes e minimo de conexoes p/ slowloris
    const slowloris_min_conns = 60 &redef;
    const slowloris_req_ratio = 0.5 &redef;   # req_completas/conexoes < 0.5
}

# conta conexoes novas e requisicoes HTTP por origem numa janela
type Cnt: record { conns: count &default=0; reqs: count &default=0; };
global per_src: table[addr] of Cnt &default=Cnt() &create_expire=30sec;

event connection_established(c: connection) {
    if ( c$id$resp_p !in http_ports ) return;
    local s = c$id$orig_h;
    per_src[s]$conns += 1;
    if ( per_src[s]$conns == conn_flood_threshold )
        NOTICE([$note=HTTP_Conn_Flood, $conn=c,
                $msg=fmt("Flood de conexoes HTTP novas: %d de %s", per_src[s]$conns, s),
                $identifier=cat(s), $suppress_for=conn_window]);
}

event http_request(c: connection, method: string, oi: string, ui: string, v: string) {
    if ( c$id$resp_p in http_ports )
        per_src[c$id$orig_h]$reqs += 1;
}

# avaliacao periodica do padrao slowloris (muitas conexoes, poucas requisicoes)
global check_slowloris: event();   # forward declaration (necessario p/ schedule)
event zeek_init() {
    schedule 10sec { check_slowloris() };
}
event check_slowloris() {
    for ( s in per_src ) {
        local v = per_src[s];
        if ( v$conns >= slowloris_min_conns &&
             (v$reqs + 0.0) / v$conns < slowloris_req_ratio )
            NOTICE([$note=Slowloris,
                    $msg=fmt("Slowloris suspeito de %s: %d conexoes / %d requisicoes completas", s, v$conns, v$reqs),
                    $identifier=cat(s), $suppress_for=30sec]);
    }
    schedule 10sec { check_slowloris() };
}
