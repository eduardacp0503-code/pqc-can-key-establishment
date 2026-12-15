#!/usr/bin/env python3
"""
revision_stats3.py - analises complementares (parte 3) (2026-09-27), so com dados existentes.
Uso:  python revision_stats3.py > ../../dados/revision_stats3.md

L. Subconjunto 3x3 FD/XL (idle, nao fixado): media, max e min por celula (csv/hybrid.csv).
M. Quantas combinacoes ML-KEM (24) cabem em 5 ms / 3.5 ms no CAN XL pela estimativa fixada
   (mesma construcao de revision_stats2.py, secao I) e quantas cabem em 10 ms no CAN FD.
N. Prioridade: IDs do trafego normal HCRL com valor numerico > 0x102 (perdem a arbitragem
   para os fragmentos do handshake) e fracao de frames.
O. Faixas: CV% e sd de verify (PQC) na matriz FD idle (csv/hybrid_matrix.csv, isolated).
"""
import collections
import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import wire_time_model as wtm  # noqa: E402

CSV = HERE / "csv"
DS = HERE.parent / "datasets" / "hcrl"

print("# Analises complementares, parte 3 (analysis/revision_stats3.py)\n")

# ---------------------------------------------------------------- L
hy = pd.read_csv(CSV / "hybrid.csv")
hy = hy[(hy.metric == "Handshake total") & (hy.condition == "idle")]
print("## L. Subconjunto 3x3, idle, nao fixado (us)\n")
print("| KEM | SIG | FD mean | FD max | XL mean | XL max | XL min |")
print("|---|---|---|---|---|---|---|")
for (kem, sig), g in hy.groupby(["kem", "sig"]):
    fd = g[g.transport == "CAN FD"].iloc[0]
    xl = g[g.transport == "CAN XL"].iloc[0]
    print(f"| {kem} | {sig} | {fd.avg_us} | {fd.max_us} | {xl.avg_us} | {xl.max_us} | {xl.min_us} |")

# ---------------------------------------------------------------- M
meas = wtm.load_measured()
delta, _ = wtm.vcan_per_frame_delta(meas)
hm = meas[meas.group == "Hybrid 4x8 (FD)"]
print(f"\n## M. Estimativa CAN XL fixada (delta={delta:.1f} us), so ML-KEM (24 combinacoes)\n")
for rn, a, b in wtm.XL_RATES:
    c5 = c35 = 0
    for r in hm.itertuples():
        if not r.kem.startswith("ML-KEM"):
            continue
        msgs = wtm.msgs_of(r)
        _, _, nf_fd = wtm.handshake_bits(msgs, "CAN FD", False)
        nb, db, nf_xl = wtm.handshake_bits(msgs, "CAN XL", True)
        tot = (r.max_us - (nf_fd - nf_xl) * delta + wtm.wire_us(nb, db, a, b)) / 1000
        c5 += tot <= 5.0
        c35 += tot <= 3.5
    print(f"- {rn}: cabem 5 ms = {c5}/24; cabem 3,5 ms = {c35}/24")
w = pd.read_csv(CSV / "wire_time_model.csv")
w = w[(w.group == "Hybrid 4x8 (FD)") & (w.stuffing == "worst_stuff")]
print("\nCAN FD fisico, pior caso de stuffing, combinacoes ML-KEM (24) que cabem em 10 ms / 20 ms:")
for bus, g in w.groupby("bus", sort=False):
    mk = g[g.kem.str.startswith("ML-KEM")]
    print(f"- {bus}: 10 ms = {int(mk.pass_10ms.sum())}/24; 20 ms = {int(mk.pass_20ms.sum())}/24; "
          f"todas as 32 em 10 ms = {int(g.pass_10ms.sum())}")

# ---------------------------------------------------------------- N
ids = collections.Counter()
for line in open(DS / "normal_run_data.txt", errors="ignore"):
    m = re.search(r"ID:\s*([0-9a-fA-F]+)", line)
    if m:
        ids[int(m.group(1), 16)] += 1
tot = sum(ids.values())
low = {i: n for i, n in ids.items() if i > 0x102}
print("\n## N. Trafego normal HCRL vs identificadores do handshake (0x100-0x102)\n")
print(f"- IDs distintos: {len(ids)}; com valor > 0x102 (prioridade menor): {len(low)}; "
      f"fracao dos frames: {100*sum(low.values())/tot:.1f}%")
print(f"- IDs < 0x100 (prioridade maior): {sorted(hex(i) for i in ids if i < 0x100)}")

# ---------------------------------------------------------------- O
m = pd.read_csv(CSV / "hybrid_matrix.csv")
iso = m[m.load == "isolated"]
hs = iso[iso.metric == "Handshake total"]
cv = 100 * hs.sd_us / hs.avg_us
print("\n## O. Faixas na matriz FD idle (csv/hybrid_matrix.csv)\n")
print(f"- CV% handshake total: {cv.min():.1f}-{cv.max():.1f}")
v = iso[(iso.metric.str.startswith("Verify")) & (~iso.sig.str.startswith("ECDSA"))]
print(f"- sd de verify (PQC): {v.sd_us.min()}-{v.sd_us.max()} us "
      f"(Falcon {v[v.sig.str.startswith('Falcon')].sd_us.min()}-{v[v.sig.str.startswith('Falcon')].sd_us.max()}, "
      f"ML-DSA {v[v.sig.str.startswith('ML-DSA')].sd_us.min()}-{v[v.sig.str.startswith('ML-DSA')].sd_us.max()})")
tr = pd.read_csv(HERE.parent / "results" / "hybrid_matrix_trials.csv")
g = tr.groupby(["kem", "sig"]).hs_us
cvr = 100 * g.std() / g.mean()
print(f"- CV% no rerun por trial (results/hybrid_matrix_trials.csv): {cvr.min():.1f}-{cvr.max():.1f}; "
      f"ECDSA-P384/P521: {cvr[[k for k in cvr.index if k[1] in ('ECDSA-P384','ECDSA-P521')]].min():.1f}-"
      f"{cvr[[k for k in cvr.index if k[1] in ('ECDSA-P384','ECDSA-P521')]].max():.1f}")
