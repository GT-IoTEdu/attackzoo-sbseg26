#!/usr/bin/env python3
"""TF-A4 — posição dos ACKs puros do cliente na conexão (descritivo, pós-hoc, 12/12).
Para cada conexão, verifica se a k-ésima resposta do servidor (segmento de dados) é seguida de ACK puro do cliente.
Uso: /usr/bin/python3 tfa4_posicao_acks.py ../execucoes/tfa4/padrao/r1 [outras execuções...]
"""
import subprocess, sys, json, collections
import glob


def posicao(p):
    import glob
    f = glob.glob(p + "/**/atk-lado-pod.pcap", recursive=True)[0]
    srv = json.load(open(p + "/MENTORED_IP_LIST.json"))["alvo-web"][0][0][0]
    out = subprocess.run(["tshark", "-r", f, "-T", "fields", "-e", "tcp.stream", "-e", "ip.src", "-e", "tcp.len",
                          "-e", "tcp.flags.syn", "-e", "tcp.flags.fin", "-e", "tcp.flags.reset"], capture_output=True, text=True).stdout
    st = collections.defaultdict(list)
    for ln in out.splitlines():
        s, src, l, syn, fin, rst = (ln.split("\t") + [""] * 6)[:6]
        if not s: continue
        st[s].append((src == srv, int(l or 0), syn == "1", fin == "1", rst == "1"))
    # por conexão: índice da resposta do servidor (k-ésimo segmento de dados do servidor) seguida de ACK puro do cliente
    pos = collections.Counter(); tot = collections.Counter(); nseg = collections.Counter()
    for s, pk in st.items():
        k = 0; ns = sum(1 for x in pk if x[0] and x[1] > 0); nseg[ns] += 1
        for i, (is_srv, l, syn, fin, rst) in enumerate(pk):
            if is_srv and l > 0:
                k += 1; tot[k] += 1
                nxt = next((q for q in pk[i+1:] if not q[0]), None)
                if nxt and nxt[1] == 0 and not (nxt[2] or nxt[3] or nxt[4]):
                    pos[k] += 1
    print(p, "conexões:", len(st), "| segmentos de dados do servidor por conexão (top):", nseg.most_common(4))
    print("  resposta k: ACK puro do cliente logo depois / total:",
          ", ".join(f"k={k}: {pos[k]}/{tot[k]}" for k in sorted(tot)[:8]), "...", f"k>8: {sum(pos[k] for k in tot if k>8)}/{sum(tot[k] for k in tot if k>8)}")


if __name__ == "__main__":
    for a in sys.argv[1:]:
        posicao(a)
