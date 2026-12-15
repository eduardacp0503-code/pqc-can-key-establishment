"""Validate the wire-time model and reproduce the manuscript's derived numbers.

Outputs (results/):
  validation.txt           checks against length.h, an independent reconstruction and the paper
  frame_counts.csv         frames per handshake, 32 combinations x {FD, XL}
  table8_reproduced.csv    deadline counts (upper/lower) vs. manuscript Table 8
  margins.csv              per-combination estimate and slack to each budget
  crossover.csv            minimum CAN XL / CAN FD data rate to meet 5 / 3.5 ms
"""
import csv, math, os, sys
sys.path.insert(0, os.path.dirname(__file__))
from canmodel import *          # noqa
from table6 import TABLE6

OUT = os.path.join(os.path.dirname(__file__), "..", "results")
os.makedirs(OUT, exist_ok=True)
log = open(os.path.join(OUT, "validation.txt"), "w")


def say(*a):
    s = " ".join(str(x) for x in a)
    print(s)
    log.write(s + "\n")


ML = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]

# ---------------------------------------------------------------- 1 -------
say("== 1. Per-frame bit counts vs. Linux include/linux/can/length.h ==")
for n in (8, 16, 64):
    say(f"  CAN FD {n:2d} B: no stuffing {fd_frame_total_bits(n, False)} bits,"
        f" worst {fd_frame_total_bits(n, True)} bits")
fb = fd_frame_bits(64, "worst"); fb0 = fd_frame_bits(64, "none")
assert fd_frame_total_bits(64, False) == 579 and fd_frame_total_bits(64, True) == 712
assert abs(fb.total - 712) < 1e-9 and abs(fb0.total - 579) < 1e-9
say("  manuscript: '579-712 bits per 64-B frame'  -> reproduced exactly")
for r in (5, 8):
    say(f"  64-B frame, 1/{r} Mbit/s, worst stuffing: {fb.time_us(1, r):.2f} us "
        f"(no stuffing {fb0.time_us(1, r):.2f} us)")
say("  Independent reconstruction: ~118 us (1/8) and 169 us (1/5); manuscript "
    "cites 170 us at 1/5 vs 164 us in Lee et al.")

# ---------------------------------------------------------------- 2 -------
say("\n== 2. Frame counts (64-B CAN FD fragments; 2048-B CAN XL frames) ==")
rows = []
for k in KEMS:
    for s in [None] + SIGS:
        rows.append([k, s or "(KEM only)",
                     *[len(fragments(m, "FD")) for m in handshake_messages(k, s)],
                     handshake_frames(k, s, "FD"), handshake_frames(k, s, "XL"),
                     sum(handshake_messages(k, s))])
with open(os.path.join(OUT, "frame_counts.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["KEM", "SIG", "FD_PK", "FD_CT", "FD_SIG", "FD_total",
                "XL_total", "bytes"])
    for r in rows:
        r = r if len(r) == 8 else r[:4] + ["-"] + r[4:]
        w.writerow(r)
chk = {("ML-KEM-768", None): (36, 2), ("ECDH-P256", None): (4, 2),
       ("ML-KEM-768", "Falcon-512"): (48, 3), ("ML-KEM-768", "ML-DSA-44"): (74, 4),
       ("ECDH-P256", "Falcon-512"): (16, 3), ("ECDH-P256", "ECDSA-P256"): (6, 3)}
for (k, s), (fd, xl) in chk.items():
    got = (handshake_frames(k, s, "FD"), handshake_frames(k, s, "XL"))
    say(f"  {k} + {s}: FD/XL frames {got}  (Fig. 4 legend: {fd}/{xl})",
        "OK" if got == (fd, xl) else "MISMATCH")
# crossover-byte check against an independent reconstruction
for k, s, b in [("ML-KEM-768", "Falcon-512", 3026), ("ML-KEM-768", "ML-DSA-44", 4694),
                ("ML-KEM-512", "Falcon-512", 2322)]:
    say(f"  bytes {k}+{s}: {sum(handshake_messages(k, s))} (reference: {b})")

# ---------------------------------------------------------------- 3 -------
say("\n== 3. Table 8 reproduced from Table 6 maxima ==")
DEAD = [100, 20, 10, 5]
paper8 = {  # manuscript Table 8, precomputed / on-demand (ranges as strings)
    "FD 1/5": ["24/24", "19-20/13", "5/3", "0/0"],
    "FD 1/8": ["24/24", "22/16-19", "8-10/6-7", "0-2/0"],
    "XL 10": ["24/24", "24/21", "20/13", "9/3-4"],
    "XL 20": ["24/24", "24/21", "21/16", "17-18/7"],
}
scen = {"FD 1/5": ("FD", 5), "FD 1/8": ("FD", 8), "XL 10": ("XL", 10), "XL 20": ("XL", 20)}


def count(cfg, tr, rd, D, bound):
    n = 0
    for k in ML:
        for s in SIGS:
            if estimate_ms(TABLE6[f"{cfg}_{tr}"][(k, s)], k, s, tr, 1, rd, bound) <= D:
                n += 1
    return n


def rng(a, b):
    return f"{a}" if a == b else f"{a}-{b}"


t8 = []
for name, (tr, rd) in scen.items():
    cells = []
    for D in DEAD:
        pre = rng(count("steady", tr, rd, D, "upper"), count("steady", tr, rd, D, "lower"))
        ond = rng(count("ondemand", tr, rd, D, "upper"), count("ondemand", tr, rd, D, "lower"))
        cells.append(f"{pre}/{ond}")
    ok = ["OK" if c == p else f"differs (paper {p})" for c, p in zip(cells, paper8[name])]
    say(f"  {name:7s}: " + "  ".join(f"{D}ms {c} [{o}]" for D, c, o in zip(DEAD, cells, ok)))
    t8.append([name] + cells + paper8[name])
for tr in ("FD", "XL"):
    cells = []
    for D in DEAD:
        a = sum(TABLE6[f"steady_{tr}"][(k, s)] <= D for k in ML for s in SIGS)
        b = sum(TABLE6[f"ondemand_{tr}"][(k, s)] <= D for k in ML for s in SIGS)
        cells.append(f"{a}/{b}")
    say(f"  proc {tr}: " + "  ".join(cells))
with open(os.path.join(OUT, "table8_reproduced.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["scenario"] + [f"model_{d}ms" for d in DEAD] + [f"paper_{d}ms" for d in DEAD])
    w.writerows(t8)

# ---------------------------------------------------------------- 4 -------
say("\n== 4. Spot checks of quoted estimates ==")
def est(cfg, k, s, tr, rd, b):
    return estimate_ms(TABLE6[f"{cfg}_{tr}"][(k, s)], k, s, tr, 1, rd, b)
say(f"  ML-KEM-512+Falcon-512 FD 1/8: {est('steady','ML-KEM-512','Falcon-512','FD',8,'lower'):.2f}"
    f"-{est('steady','ML-KEM-512','Falcon-512','FD',8,'upper'):.2f} ms (paper 4.9-5.4)")
say(f"  ML-KEM-512+ECDSA-P256 FD 1/8: {est('steady','ML-KEM-512','ECDSA-P256','FD',8,'lower'):.2f}"
    f"-{est('steady','ML-KEM-512','ECDSA-P256','FD',8,'upper'):.2f} ms (paper 4.9-5.3)")
say(f"  ML-KEM-768+Falcon-512 FD 1/8 upper: {est('steady','ML-KEM-768','Falcon-512','FD',8,'upper'):.2f} ms (paper 7.0)")
say(f"  ECDH-P256+Falcon-512 FD 1/8 upper: {est('steady','ECDH-P256','Falcon-512','FD',8,'upper'):.2f} ms (paper 3.8)")
w17 = 17 * fd_frame_bits(64).time_us(1, 8) / 1000
say(f"  pre-sent key path, ML-KEM-768 CT, FD 1/8: wire {w17:.2f} ms + 17x12 us SW "
    f"= {w17 + 0.204:.2f} ms + Encaps/Decaps (paper total 2.6 ms)")
say(f"  ... 1/5: wire {17 * fd_frame_bits(64).time_us(1, 5) / 1000:.2f} ms (paper total 3.4 ms)")

# ---------------------------------------------------------------- 5 -------
say("\n== 5. Minimum data-phase rate to meet 5 / 3.5 ms (upper estimate, 1 Mbit/s arb.) ==")
cr = []
for cfg in ("steady", "ondemand"):
    for k, s in [("ML-KEM-768", "Falcon-512"), ("ML-KEM-768", "ML-DSA-44"),
                 ("ML-KEM-512", "Falcon-512"), ("ML-KEM-768", "ECDSA-P256")]:
        for tr in ("XL", "FD"):
            p = TABLE6[f"{cfg}_{tr}"][(k, s)]
            r5 = required_data_rate(p, k, s, tr, 5.0)
            r35 = required_data_rate(p, k, s, tr, 3.5)
            say(f"  {cfg:8s} {tr} {k}+{s} [{handshake_frames(k, s, tr)} fr., "
                f"{sum(handshake_messages(k, s))} B]: 5 ms -> {r5:.1f}, 3.5 ms -> {r35:.1f} Mbit/s")
            cr.append([cfg, tr, k, s, handshake_frames(k, s, tr), round(r5, 2), round(r35, 2)])
with open(os.path.join(OUT, "crossover.csv"), "w", newline="") as f:
    w = csv.writer(f); w.writerow(["config", "transport", "KEM", "SIG", "frames",
                                   "rate_5ms_Mbps", "rate_3p5ms_Mbps"]); w.writerows(cr)

# ---------------------------------------------------------------- 6 -------
say("\n== 6. Verdict robustness: slack to each budget vs. 0.53 ms inter-campaign spread ==")
SPREAD = 0.53
mrows = []
fragile = {D: 0 for D in DEAD}
for cfg in ("steady", "ondemand"):
    for tr, rd in (("FD", 5), ("FD", 8), ("XL", 10), ("XL", 20)):
        for k in ML:
            for s in SIGS:
                up = est(cfg, k, s, tr, rd, "upper")
                lo = est(cfg, k, s, tr, rd, "lower")
                row = [cfg, tr, rd, k, s, handshake_frames(k, s, tr), round(lo, 3), round(up, 3)]
                for D in DEAD:
                    # verdict is 'indeterminate' if the deadline lies within
                    # [lower - spread, upper + spread]
                    if lo - SPREAD <= D <= up + SPREAD:
                        v = "indeterminate"
                        fragile[D] += 1
                    elif up + SPREAD < D:
                        v = "meets"
                    else:
                        v = "misses"
                    row.append(v)
                mrows.append(row)
with open(os.path.join(OUT, "margins.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["config", "transport", "data_rate", "KEM", "SIG", "frames",
                "lower_ms", "upper_ms"] + [f"verdict_{d}ms" for d in DEAD])
    w.writerows(mrows)
tot = len(mrows)
say(f"  {tot} (config x transport x rate x combination) cells; indeterminate within "
    f"+-{SPREAD} ms: " + ", ".join(f"{D} ms: {fragile[D]}" for D in DEAD))
for cfg in ("steady", "ondemand"):
    for tr, rd in (("FD", 8), ("XL", 10), ("XL", 20)):
        sub = [r for r in mrows if r[0] == cfg and r[1] == tr and r[2] == rd]
        c = {v: sum(r[-1] == v for r in sub) for v in ("meets", "indeterminate", "misses")}
        say(f"  5 ms, {cfg:8s} {tr} {rd:>2} Mbit/s: meets {c['meets']}, "
            f"indeterminate {c['indeterminate']}, misses {c['misses']}")
log.close()
