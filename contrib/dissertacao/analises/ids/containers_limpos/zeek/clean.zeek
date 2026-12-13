## Perfil upstream usado somente na comparação controlada da dissertação.
## Carrega a política local distribuída pelo projeto Zeek, sem qualquer um dos
## detectores personalizados presentes na imagem original do experimento.

@load /usr/local/zeek/share/zeek/site/local.zeek

# Formato determinístico e diretamente processável pelos parsers analíticos.
redef LogAscii::use_json = T;
