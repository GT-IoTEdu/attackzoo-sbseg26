#!/usr/bin/env python3
"""EXPLORATORIO (QP6) — enriquecer o esquema de pacote ajuda? (nao toca o pipeline congelado)

Testa se, para os pares de PACOTE fracos (onde C reteve so frame_len), adicionar
atributos COMPORTAMENTAIS de flags TCP (decompostas; nao identificadores de cenario)
melhora a discriminacao ataque x benigno, versus so o tamanho do quadro.

- Ataque: linhas `tshark_packets` dos CSVs crus (frame.len, tcp.flags, tempo) — L1-L3.
- Benigno: PCAPs do servico pareado em benign_135 (tshark -> frame.len, tcp.flags, tempo).
- Amostra = janela de tempo (1 s) por captura. Features de janela:
    baseline  = so tamanho {flen_mean, flen_std, flen_min, flen_max}
    enriquecido = baseline + flags {syn,ack,fin,rst,psh fracao} + {pkts, bytes_s}
- RandomForest + GroupKFold(5) por captura (sem vazamento entre janelas da mesma captura).
- Compara balanced-accuracy / macro-F1 baseline x enriquecido.

NAO e o pipeline de C: e um teste de VIABILIDADE do enriquecimento. Resultado -> decidir
se vale a re-extracao completa (com parsing de aplicacao) e um catalogo v3.
"""
from __future__ import annotations
import csv, glob, subprocess, sys
from collections import defaultdict
from pathlib import Path
import numpy as np

ROOT = Path("/home/leonardo/claude-projects/attackzoo-sbseg26")
DATASETS = ROOT / "datasets/all_5runs_4levels"
BENIGN = ROOT / "experiments/benign_135"
MAX_PKTS_PER_CAP = 3000   # subamostra por captura (tratabilidade)
SEED = 20260901
_RNG = np.random.default_rng(SEED)

PAIRS = {           # ataque -> servico benigno pareado
    "bf_ssh": "ssh",
    "iot_mqtt_bruteforce": "mqtt",
}
# bits de tcp.flags
FLAGS = {"syn": 0x02, "ack": 0x10, "fin": 0x01, "rst": 0x04, "psh": 0x08}


def flags_bits(hexstr: str) -> int:
    try:
        return int(hexstr, 16)
    except (ValueError, TypeError):
        return -1


def packet_rows(pkts: list[tuple[float, int, int]], cap_id: str) -> list[dict]:
    """1 amostra por PACOTE (a dificuldade de C): frame_len + flags decompostas."""
    if not pkts:
        return []
    if len(pkts) > MAX_PKTS_PER_CAP:
        idx = _RNG.choice(len(pkts), MAX_PKTS_PER_CAP, replace=False)
        pkts = [pkts[i] for i in idx]
    out = []
    for _, flen, fl in pkts:
        row = {"cap": cap_id, "flen": float(flen)}
        for name, bit in FLAGS.items():
            row[name] = 1.0 if (fl >= 0 and fl & bit) else 0.0
        out.append(row)
    return out


def attack_windows(attack: str) -> list[dict]:
    rows = []
    for f in sorted(glob.glob(str(DATASETS / attack / "datasets" / f"*-{attack}-L[123]-run0*.csv"))):
        pkts = []
        for r in csv.DictReader(open(f)):
            if r.get("source_tool") != "tshark_packets":
                continue
            try:
                t = float(r.get("frame.time_epoch") or r.get("time_epoch"))
                flen = int(float(r.get("frame.len") or r.get("frame_len")))
            except (ValueError, TypeError):
                continue
            pkts.append((t, flen, flags_bits(r.get("tcp.flags", ""))))
        rows += packet_rows(pkts, cap_id="A:" + Path(f).name)
    return rows


def benign_windows(service: str) -> list[dict]:
    rows = []
    for p in sorted(glob.glob(str(BENIGN / service / "**" / "*.pcap"), recursive=True)):
        r = subprocess.run(["tshark", "-r", p, "-T", "fields",
                            "-e", "frame.time_epoch", "-e", "frame.len", "-e", "tcp.flags"],
                           capture_output=True, text=True, timeout=120)
        pkts = []
        for line in r.stdout.splitlines():
            c = line.split("\t")
            try:
                pkts.append((float(c[0]), int(c[1]), flags_bits(c[2] if len(c) > 2 else "")))
            except (ValueError, IndexError):
                continue
        rows += packet_rows(pkts, cap_id="B:" + Path(p).name)
    return rows


def evaluate(rows_a: list[dict], rows_b: list[dict], feats: list[str]) -> tuple[float, float]:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import GroupKFold, cross_val_score
    rows = rows_a + rows_b
    X = np.array([[r[f] for f in feats] for r in rows], dtype=float)
    y = np.array([1] * len(rows_a) + [0] * len(rows_b))
    groups = np.array([r["cap"] for r in rows])
    clf = RandomForestClassifier(n_estimators=200, random_state=SEED, n_jobs=1)
    gkf = GroupKFold(n_splits=5)
    ba = cross_val_score(clf, X, y, groups=groups, cv=gkf, scoring="balanced_accuracy")
    f1 = cross_val_score(clf, X, y, groups=groups, cv=gkf, scoring="f1_macro")
    return ba.mean(), f1.mean()


def main():
    base = ["flen"]
    enr = base + list(FLAGS)
    print(f"PER-PACOTE (dificuldade de C). baseline (so tamanho): {base}")
    print(f"enriquecido (+flags TCP decompostas): {enr}\n")
    for attack, service in PAIRS.items():
        ra = attack_windows(attack)
        rb = benign_windows(service)
        print(f"== {attack}  vs benigno[{service}] ==  janelas: ataque={len(ra)} benigno={len(rb)}")
        if len(ra) < 10 or len(rb) < 10:
            print("   (amostras insuficientes)"); continue
        ba0, f10 = evaluate(ra, rb, base)
        ba1, f11 = evaluate(ra, rb, enr)
        print(f"   baseline   : bal_acc={ba0:.3f}  macroF1={f10:.3f}")
        print(f"   enriquecido: bal_acc={ba1:.3f}  macroF1={f11:.3f}")
        print(f"   ganho      : bal_acc {ba1-ba0:+.3f}  macroF1 {f11-f10:+.3f}\n")


if __name__ == "__main__":
    main()
