##! B7 — Família web_application (política Zeek, rascunho)
##! Desenvolvido em run01-03. Notices nomeados B7_Web::*.
##! Alvos: php_lfi_enumeration (LFI via parametro page=), web_dir_enumeration (dir brute-force).

@load base/protocols/http
@load base/frameworks/notice

module B7_Web;

export {
    redef enum Notice::Type += {
        ## LFI: parametro aponta arquivo sensivel ou usa path traversal
        LFI_Attempt,
        ## Enumeracao de diretorio: UA de dir-buster ou excesso de 404 por origem
        Dir_Enumeration,
    };

    ## 404s por origem em 'dir_enum_window' para sinalizar brute-force de caminho
    const dir_enum_404_threshold = 50 &redef;
    const dir_enum_window = 30sec &redef;
}

# --- LFI: inspeciona a URI de cada requisicao HTTP ---
# Sinal: page= com /etc/passwd|shadow|group, httpd.conf, access.log, ou "../" repetido.
event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string) {
    if ( /page=/ in unescaped_URI &&
         ( /etc\/(passwd|shadow|group)/ in unescaped_URI ||
           /\.htpasswd|httpd\.conf|access\.log|error\.log/ in unescaped_URI ||
           /(\.\.\/){2,}/ in unescaped_URI ) ) {
        NOTICE([$note=LFI_Attempt, $conn=c,
                $msg=fmt("Possivel LFI via page=: %s", original_URI),
                $identifier=cat(c$id$orig_h), $suppress_for=10sec]);
    }
}

# --- Dir enumeration: conta respostas 404 por origem ---
global dir404: table[addr] of count &default=0 &read_expire=1min;

event http_reply(c: connection, version: string, code: count, reason: string) {
    local ua = c$http?$user_agent ? c$http$user_agent : "";
    if ( /gobuster|dirb|dirbuster|ffuf|feroxbuster|wfuzz/ in ua ) {
        NOTICE([$note=Dir_Enumeration, $conn=c,
                $msg=fmt("Dir brute-force (UA=%s)", ua),
                $identifier=cat(c$id$orig_h), $suppress_for=30sec]);
        return;
    }
    if ( code == 404 ) {
        local src = c$id$orig_h;
        dir404[src] += 1;
        if ( dir404[src] == dir_enum_404_threshold )
            NOTICE([$note=Dir_Enumeration, $conn=c,
                    $msg=fmt("Dir brute-force: %d respostas 404 de %s", dir404[src], src),
                    $identifier=cat(src), $suppress_for=30sec]);
    }
}
