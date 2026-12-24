#!/usr/bin/env python3
"""Item 6 — posição dos ACKs puros do cliente na conexão (descritivo; adapta tf_a4/tfa4_ack_position.py).

Para cada conexão TCP da varredura web, verifica se a k-ésima resposta do servidor (segmento com dados) é seguida,
como próximo pacote do cliente, de um ACK puro (sem dados, sem SYN/FIN/RST). O servidor é quem envia da porta 80.
Referências (TF_A4_RESULTADO.md): cluster da UFRGS confirma de imediato k = 1–8 (100%) e ~2/3 de k > 8;
hospedeiro local (6.8) só k = 1.

Uso: python3 ack_position.py <pcap> [<pcap> ...]     (imprime uma linha por pcap; --csv para saída tabular)
"""
import collections
import subprocess
import sys


def posicao(pcap):
    out = subprocess.run(["tshark", "-r", pcap, "-T", "fields", "-e", "tcp.stream", "-e", "tcp.srcport",
                          "-e", "tcp.len", "-e", "tcp.flags.syn", "-e", "tcp.flags.fin", "-e", "tcp.flags.reset"],
                         capture_output=True, text=True).stdout
    st = collections.defaultdict(list)
    for ln in out.splitlines():
        s, sport, l, syn, fin, rst = (ln.split("\t") + [""] * 6)[:6]
        if not s:
            continue
        st[s].append((sport == "80", int(l or 0), syn == "1", fin == "1", rst == "1"))
    pos, tot = collections.Counter(), collections.Counter()
    for pk in st.values():
        k = 0
        for i, (do_srv, l, *_f) in enumerate(pk):
            if do_srv and l > 0:
                k += 1
                tot[k] += 1
                nxt = next((q for q in pk[i + 1:] if not q[0]), None)
                if nxt and nxt[1] == 0 and not (nxt[2] or nxt[3] or nxt[4]):
                    pos[k] += 1
    k18 = (sum(pos[k] for k in range(1, 9)), sum(tot[k] for k in range(1, 9)))
    kmais = (sum(pos[k] for k in tot if k > 8), sum(tot[k] for k in tot if k > 8))
    return len(st), {k: (pos[k], tot[k]) for k in range(1, 4)}, k18, kmais


def main():
    csv = "--csv" in sys.argv
    args = [a for a in sys.argv[1:] if a != "--csv"]
    if csv:
        print("pcap,conexoes,k1,k2,k3,k1_8,k_maior_8,frac_k_maior_8")
    for p in args:
        n, k13, k18, km = posicao(p)
        frac = km[0] / km[1] if km[1] else float("nan")
        if csv:
            print(f"{p},{n},{k13[1][0]}/{k13[1][1]},{k13[2][0]}/{k13[2][1]},{k13[3][0]}/{k13[3][1]},"
                  f"{k18[0]}/{k18[1]},{km[0]}/{km[1]},{frac:.3f}")
        else:
            print(f"{p}: conexões={n} | k=1..3: " + ", ".join(f"{a}/{b}" for a, b in k13.values())
                  + f" | k=1–8: {k18[0]}/{k18[1]} | k>8: {km[0]}/{km[1]} ({frac:.0%})")


if __name__ == "__main__":
    main()
