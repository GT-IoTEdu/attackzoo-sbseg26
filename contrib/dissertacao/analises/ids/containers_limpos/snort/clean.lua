-- Perfil upstream usado somente na comparação controlada da dissertação.
-- O arquivo principal e as regras comunitárias pertencem à imagem oficial.
include '/home/snorty/snort3/etc/snort/snort.lua'

-- Habilita regras internas; o snapshot comunitário é passado por -R no replay.
ips = {
    enable_builtin_rules = true,
    variables = default_variables
}

-- Mantém uma saída textual persistente e simples de auditar.
alert_fast = {
    file = true,
    packet = false
}
