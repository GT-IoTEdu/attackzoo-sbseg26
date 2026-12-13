##! TF-B3a — porte da política B7_Net::DHCP_Starvation para o Zeek 8 (verificação após o congelamento).
##! Pré-registro: protocolo/criterio_dhcp_zeek8_b3a.md. Carregar ALÉM de b7_regras_novas/b7-network.zeek
##! (congelado, não alterado): este arquivo só acrescenta o tratador de evento que lá ficou comentado, com o
##! protótipo do Zeek 8 e os mesmos tipo de notificação e parâmetros congelados
##! (B7_Net::dhcp_distinct_chaddr = 6; B7_Net::dhcp_window = 20 s).
##! Sinal: muitos endereços de cliente (chaddr) distintos em DHCPDISCOVER rumo ao mesmo destino na janela.

@load base/frameworks/notice
@load base/protocols/dhcp

module B7_Net;

# por destino (servidor ou broadcast): chaddr distintos vistos em DHCPDISCOVER desde o início da janela
global dhcp_chaddrs: table[addr] of set[string] &create_expire=20sec;

event dhcp_message(c: connection, is_orig: bool, msg: DHCP::Msg, options: DHCP::Options)
    {
    if ( ! is_orig || msg$m_type != 1 )   # 1 = DHCPDISCOVER, do cliente
        return;
    local k = c$id$resp_h;
    if ( k !in dhcp_chaddrs )
        dhcp_chaddrs[k] = set();
    add dhcp_chaddrs[k][msg$chaddr];
    if ( |dhcp_chaddrs[k]| == dhcp_distinct_chaddr )
        NOTICE([$note=DHCP_Starvation,
                $msg=fmt("%d chaddr distintos em DHCPDISCOVER para %s em ate %s (exaustao de pool)",
                         |dhcp_chaddrs[k]|, k, dhcp_window),
                $conn=c, $identifier=cat(k), $suppress_for=dhcp_window]);
    }
