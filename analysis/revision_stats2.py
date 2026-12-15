#!/usr/bin/env python3
"""
revision_stats2.py - analises complementares (parte 2) (2026-09-27), so com dados existentes.

Uso:  python revision_stats2.py > ../../dados/revision_stats2.md

H. Cauda sob Fuzzy: handshakes > 3.5 ms por combinacao e se ocorrem no 1o trial do lote
   (reinicio do processo); bootstrap POR LOTE (blocos de 50) do p99; latencia dos
   handshakes corrompidos.  Fonte: results/hybrid_fuzzy_fulltrace_crypto_trials.csv
I. Estimativa CAN XL para as 32 combinacoes a partir da matriz FD fixada em nucleo
   (processamento XL ~ max_FD - (frames_FD - frames_XL) * delta), + tempo de fio XL.
   Compara com o subconjunto 3x3 medido em XL (nao fixado).
J. Handshakes autenticados (4x8) em CAN FD fisico: quantos cabem em 5/10/20/100 ms
   por taxa (csv/wire_time_model.csv, pior caso de stuffing).
K. Ocupacao de barramento (tempo de fio da rajada do handshake) em CAN FD e XL.
"""
import collections
import csv
import math
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import wire_time_model as wtm  # noqa: E402

RES = HERE.parent / "results"
CSV = HERE / "csv"
rng = np.random.default_rng(1)


def zone(ms):
    return "safe" if ms <= 3.5 else ("risky" if ms <= 5.0 else "fail")


# ---------------------------------------------------------------- H
rows = list(csv.DictReader(open(RES / "hybrid_fuzzy_fulltrace_crypto_trials.csv")))
ok = collections.defaultdict(list)       # (kem,sig) -> list of (batch_id, hs, trial)
bad = collections.defaultdict(list)
batch = -1
prev = None
for r in rows:
    key = (r["kem"], r["sig"])
    t = int(r["trial"])
    if key != prev or t == 0:
        batch += 1
    prev = key
    intact = r["completed"] == "1" and r["ss_match"] == "1" and r["sig_verify"] == "1"
    (ok if intact else bad)[key].append((batch, int(r["hs_us"]), t))

print("# Analises complementares, parte 2 (analysis/revision_stats2.py)\n")
print("## H. Cauda sob Fuzzy (handshakes integros)\n")
print("| KEM | SIG | n | >3.5 ms | dos quais no 1o trial do lote | p99 | IC95 bootstrap por lote (1000) | max |")
print("|---|---|---|---|---|---|---|---|")
tot_gt = tot_first = 0
n_gt_combos = 0
for k in sorted(ok):
    v = ok[k]
    hs = np.array([x[1] for x in v])
    gt = [x for x in v if x[1] > 3500]
    first = sum(1 for x in gt if x[2] == 0)
    tot_gt += len(gt)
    tot_first += first
    n_gt_combos += bool(gt)
    by_b = collections.defaultdict(list)
    for b, h, _ in v:
        by_b[b].append(h)
    blocks = [np.array(x) for x in by_b.values()]
    nb = len(blocks)
    est = []
    for _ in range(1000):
        idx = rng.integers(0, nb, nb)
        est.append(np.percentile(np.concatenate([blocks[i] for i in idx]), 99))
    lo, hi = np.percentile(est, [2.5, 97.5])
    print(f"| {k[0]} | {k[1]} | {len(v)} | {len(gt)} | {first} | {np.percentile(hs,99):.0f} | {lo:.0f}–{hi:.0f} | {hs.max()} |")
print(f"\nCombinacoes com algum handshake > 3.5 ms: {n_gt_combos} de {len(ok)}; total {tot_gt}, "
      f"dos quais {tot_first} no 1o trial do lote.\n")
allbad = np.array([h for v in bad.values() for _, h, _ in v])
print(f"Handshakes corrompidos: n={len(allbad)}, p50={np.median(allbad):.0f} us, "
      f"p99={np.percentile(allbad,99):.0f} us, max={allbad.max()} us.\n")

# ---------------------------------------------------------------- I
meas = wtm.load_measured()
delta, delta_by = wtm.vcan_per_frame_delta(meas)
hm = meas[meas.group == "Hybrid 4x8 (FD)"]
xl3 = meas[meas.group == "Hybrid 3x3 (XL)"].set_index("config")
print(f"## I. Estimativa CAN XL a partir da matriz FD fixada (delta = {delta:.1f} us/frame)\n")
rates = wtm.XL_RATES
cnt = {rn: collections.Counter() for rn, _, _ in rates}
rows_i = []
for r in hm.itertuples():
    msgs = wtm.msgs_of(r)
    _, _, nf_fd = wtm.handshake_bits(msgs, "CAN FD", False)
    _, _, nf_xl = wtm.handshake_bits(msgs, "CAN XL", False)
    proc_xl = r.max_us - (nf_fd - nf_xl) * delta
    res = {}
    for rn, a, b in rates:
        nb_, db_, _ = wtm.handshake_bits(msgs, "CAN XL", True)
        tot = (proc_xl + wtm.wire_us(nb_, db_, a, b)) / 1000
        res[rn] = tot
        cnt[rn][zone(tot)] += 1
    # taxa de dados minima (1 Mbit/s nominal) para 5 e 3.5 ms
    def need(th):
        for d in np.arange(2.0, 60.01, 0.1):
            nb_, db_, _ = wtm.handshake_bits(msgs, "CAN XL", True)
            if (proc_xl + wtm.wire_us(nb_, db_, 1.0, d)) / 1000 <= th:
                return round(float(d), 1)
        return None
    rows_i.append((r.config, nf_fd, nf_xl, proc_xl / 1000, res, need(5.0), need(3.5),
                   xl3.max_us.get(r.config, float("nan")) / 1000 if r.config in xl3.index else None))
for rn, _, _ in rates:
    c = cnt[rn]
    print(f"- {rn}: safe/risky/fail = {c['safe']}/{c['risky']}/{c['fail']}")
print("\n| Combinacao | frames FD/XL | proc XL est. (ms) | XL 1M/10M | XL 1M/20M | taxa p/ 5 ms | taxa p/ 3,5 ms | max XL medido 3x3 |")
print("|---|---|---|---|---|---|---|---|")
for c, a, b, p, res, n5, n35, m in rows_i:
    ms = f"{m:.2f}" if m else "-"
    print(f"| {c} | {a}/{b} | {p:.2f} | {res['XL 1M/10M']:.2f} | {res['XL 1M/20M']:.2f} | {n5} | {n35} | {ms} |")

# ---------------------------------------------------------------- J
print("\n## J. 4x8 autenticado em CAN FD fisico (max medido + fio, pior caso de stuffing)\n")
w = pd.read_csv(CSV / "wire_time_model.csv")
w = w[(w.group == "Hybrid 4x8 (FD)") & (w.stuffing == "worst_stuff")]
print("| taxa | cabem 5 ms | 10 ms | 20 ms | 100 ms | (das 32) | ML-KEM que cabem 20 ms (de 24) |")
print("|---|---|---|---|---|---|---|")
for bus, g in w.groupby("bus", sort=False):
    mk = g[g.kem.str.startswith("ML-KEM")]
    print(f"| {bus} | {int(g.pass_5ms.sum())} | {int(g.pass_10ms.sum())} | {int(g.pass_20ms.sum())} | "
          f"{int(g.pass_100ms.sum())} | 32 | {int(mk.pass_20ms.sum())} |")

# ---------------------------------------------------------------- K
print("\n## K. Ocupacao do barramento pela rajada do handshake (tempo de fio, pior caso)\n")
cfgs = ["ML-KEM-768 + Falcon-512", "ML-KEM-768 + ML-DSA-44", "ECDH-P256 + ECDSA-P256"]
ww = pd.read_csv(CSV / "wire_time_model.csv")
ww = ww[(ww.group.isin(["Hybrid 4x8 (FD)", "Hybrid 3x3 (XL)"])) & (ww.stuffing == "worst_stuff")]
for c in cfgs:
    g = ww[ww.config == c]
    print(f"- {c}: " + "; ".join(f"{b} {x/1000:.1f} ms" for b, x in zip(g.bus, g.wire_us)))
