##! B7 — Família network_interception (política Zeek, rascunho)
##! Desenvolvido em run01-03. Notices B7_Net::*.
##! net_arp_spoof: um alvo receber ARP replies para varios IPs distintos (envenenamento).
##!   net_dhcp_starvation: muitos chaddr distintos em Discover.

@load base/frameworks/notice

module B7_Net;

export {
    redef enum Notice::Type += {
        ## ARP spoofing: reply com MAC localmente-administrado ou multiplos IPs->alvo
        ARP_Spoof,
        ## DHCP starvation: muitos enderecos de cliente (chaddr) distintos em Discover
        DHCP_Starvation,
    };
    ## IPs distintos anunciados ao mesmo alvo p/ sinalizar envenenamento
    const arp_poison_distinct_ips = 3 &redef;
    ## chaddr distintos em Discover na janela
    const dhcp_distinct_chaddr = 6 &redef;
    const dhcp_window = 20sec &redef;
}

# --- ARP spoof ---
# CORRECAO 2026-11-08 (ver FP_INFRA_RESULTADO.md): removido o gatilho por MAC
# localmente-administrado (bit 0x02). Docker/VMs/nuvem atribuem MACs LA a conteineres
# legitimos, o que fazia a regra gerar FALSO POSITIVO em toda resposta ARP benigna; e o
# proprio ataque usa MACs aleatorios (LA), de modo que o bit LA nao distingue ataque de
# benigno nesses ambientes. Mantido o gatilho robusto: um alvo receber ARP replies para
# >=arp_poison_distinct_ips IPs distintos (padrao de envenenamento), que pega o
# net_arp_spoof e nao dispara em trafego benigno (cada host anuncia so o proprio IP).
# por alvo (TPA): conjunto de IPs anunciados a ele
global poison: table[addr] of set[addr] &create_expire=30sec;

event arp_reply(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string) {
    # SPA = IP anunciado pelo remetente; TPA = alvo que recebe o reply
    if ( TPA !in poison ) poison[TPA] = set();
    add poison[TPA][SPA];
    if ( |poison[TPA]| == arp_poison_distinct_ips )
        NOTICE([$note=ARP_Spoof,
                $msg=fmt("Alvo %s recebeu ARP replies para %d IPs distintos (envenenamento)", TPA, |poison[TPA]|),
                $identifier=cat(TPA), $suppress_for=30sec]);
}

# --- DHCP starvation: chaddr distintos em Discover ---
# PENDENTE (refino B7): a assinatura do evento DHCP do Zeek varia por versao; no
# Zeek 8.2.2 os tipos dhcp_msg/dhcp_options nao existem com este prototipo. Alem disso,
# o DHCP nem esta entre os 9 servicos da campanha benigna (sem risco de FP). Desativado
# ate ajustar a API DHCP correta da versao em uso.
# global chaddrs: set[string] &create_expire=20sec;
# event dhcp_message(...) { ... DHCP_Starvation ... }   # ver attack_discovery / docker/servers
