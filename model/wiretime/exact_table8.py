"""Table 8 (CAN FD rows) recomputed with bit-exact dynamic stuffing of real
artifacts instead of the worst-case bound (max over 200 artifact samples)."""
import csv, json, os, sys
sys.path.insert(0, os.path.dirname(__file__))
from canmodel import *          # noqa
from table6 import TABLE6
from bitexact import message_exact
OUT = os.path.join(os.path.dirname(__file__), "..", "results")
arts = json.load(open(os.path.join(OUT, "artifacts.json")))
ML = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
def exact_wire_ms(kem, sig, rd):
    worst = 0.0
    for i in range(len(arts["kem"][kem])):
        pk = bytes.fromhex(arts["kem"][kem][i]["pk"]); ct = bytes.fromhex(arts["kem"][kem][i]["ct"])
        sg = bytes.fromhex(arts["sig"][sig][i])
        sm = len(sg).to_bytes(2, "big") + sg + bytes(SIG_MAX[sig] - len(sg))
        t = sum(message_exact(c, m, 1, rd)[0] for c, m in ((0x100, pk), (0x101, ct), (0x102, sm)))
        worst = max(worst, t)
    return worst / 1000
rows = []; W = {}
for rd in (5, 8):
    for k in ML:
        for s in SIGS:
            W[(k, s, rd)] = exact_wire_ms(k, s, rd)
out = []
for rd in (5, 8):
    cells = []
    for D in (100, 20, 10, 5):
        res = []
        for cfg in ("steady", "ondemand"):
            up = sum(TABLE6[f"{cfg}_FD"][(k, s)] + W[(k, s, rd)] <= D for k in ML for s in SIGS)
            lo = sum(TABLE6[f"{cfg}_FD"][(k, s)] - handshake_frames(k, s, "FD") * SW_PER_FRAME_US / 1000
                     + W[(k, s, rd)] <= D for k in ML for s in SIGS)
            res.append(f"{up}" if up == lo else f"{up}-{lo}")
        cells.append("/".join(res))
    print(f"FD 1/{rd} exact stuffing: " + "  ".join(f"{D}ms {c}" for D, c in zip((100, 20, 10, 5), cells)))
    out.append([f"FD 1/{rd}"] + cells)
    for k in ML:
        for s in ("Falcon-512", "ECDSA-P256", "Falcon-1024", "ML-DSA-44"):
            p = TABLE6["steady_FD"][(k, s)]
            up = p + W[(k, s, rd)]; lo = up - handshake_frames(k, s, "FD") * SW_PER_FRAME_US / 1000
            if lo < 5.6: print(f"   {k}+{s}: {lo:.2f}-{up:.2f} ms")
with open(os.path.join(OUT, "table8_exact_stuffing.csv"), "w", newline="") as f:
    w = csv.writer(f); w.writerow(["scenario", "100ms", "20ms", "10ms", "5ms"]); w.writerows(out)
