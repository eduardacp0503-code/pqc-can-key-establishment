"""Sensitivity analyses of the wire-time model.

1. Realistic vs. worst-case stuffing on the actual handshake payloads
   (requires real artifacts: artifacts.json from gen_artifacts.py).
2. ISO-TP (ISO 15765-2) segmentation and STmin.
3. Bus load: level-i busy-period bound (Tindell/Davis-style response-time
   analysis) of the handshake burst under a background message set at a
   given utilisation, with the handshake at the lowest or highest priority.
4. Envelope: best case (no stuffing) -> model (worst stuffing) -> pessimistic
   (worst stuffing + ISO-TP + STmin + controller/driver latency + 50 % load).
"""
import csv, json, math, os, sys, statistics as st
sys.path.insert(0, os.path.dirname(__file__))
from canmodel import *            # noqa
from table6 import TABLE6
from bitexact import message_exact

HERE = os.path.dirname(__file__)
OUT = os.path.join(HERE, "..", "results")
os.makedirs(OUT, exist_ok=True)
log = open(os.path.join(OUT, "sensitivity.txt"), "w")


def say(*a):
    s = " ".join(str(x) for x in a)
    print(s)
    log.write(s + "\n")


ML = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
C64 = lambda rd: fd_frame_bits(64, "worst").time_us(1, rd)   # noqa

# ------------------------------------------------------------------ 1 ----
art_path = os.path.join(OUT, "artifacts.json")
if os.path.exists(art_path):
    say("== 1. Bit-exact stuffing on real artifacts (CAN FD, 1/8 Mbit/s, ID 0x100-0x102) ==")
    arts = json.load(open(art_path))
    rows = []
    for kem in KEMS:
        for sig in SIGS:
            samples = []
            for i in range(len(arts["kem"][kem])):
                pk = bytes.fromhex(arts["kem"][kem][i]["pk"])
                ct = bytes.fromhex(arts["kem"][kem][i]["ct"])
                sg = bytes.fromhex(arts["sig"][sig][i % len(arts["sig"][sig])])
                maxlen = SIG_MAX[sig]
                sigmsg = len(sg).to_bytes(2, "big") + sg + bytes(maxlen - len(sg))
                t = 0.0
                for cid, m in ((0x100, pk), (0x101, ct), (0x102, sigmsg)):
                    us, _ = message_exact(cid, m, 1, 8)
                    t += us
                samples.append(t / 1000)
            wc = handshake_wire_us(kem, sig, "FD", 1, 8, "worst") / 1000
            nb = handshake_wire_us(kem, sig, "FD", 1, 8, "none") / 1000
            rows.append([kem, sig, round(nb, 3), round(st.mean(samples), 3),
                         round(max(samples), 3), round(wc, 3),
                         round(100 * (wc - st.mean(samples)) / wc, 1)])
    with open(os.path.join(OUT, "stuffing_exact.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["KEM", "SIG", "wire_no_stuff_ms", "wire_exact_mean_ms",
                    "wire_exact_max_ms", "wire_worst_bound_ms", "bound_overestimate_pct"])
        w.writerows(rows)
    for r in rows:
        if r[1] in ("Falcon-512", "ML-DSA-44", "ECDSA-P256") and r[0] != "ECDH-P256":
            say(f"  {r[0]}+{r[1]}: no-stuff {r[2]} | exact mean {r[3]} (max {r[4]}) | "
                f"worst-case bound {r[5]} ms  -> bound exceeds exact by {r[6]} %")
    # per artifact type stuff density
    say("  mean dynamic stuff bits per 64-B frame (bound 133):")
    for kem in ("ML-KEM-768",):
        pk = bytes.fromhex(arts["kem"][kem][0]["pk"]); ct = bytes.fromhex(arts["kem"][kem][0]["ct"])
        for lab, m in (("PK", pk), ("CT", ct)):
            say(f"    {kem} {lab}: {st.mean(message_exact(0x100, m)[1]):.1f}")
    for sig in ("Falcon-512", "ML-DSA-44", "ECDSA-P256"):
        ss = []
        for h in arts["sig"][sig]:
            sg = bytes.fromhex(h)
            m = len(sg).to_bytes(2, "big") + sg + bytes(SIG_MAX[sig] - len(sg))
            ss += message_exact(0x102, m)[1]
        say(f"    {sig} padded signature: {st.mean(ss):.1f} (max {max(ss)}); "
            f"actual length {min(len(bytes.fromhex(h)) for h in arts['sig'][sig])}-"
            f"{max(len(bytes.fromhex(h)) for h in arts['sig'][sig])} B of {SIG_MAX[sig]}")

# ------------------------------------------------------------------ 2 ----
say("\n== 2. ISO-TP (ISO 15765-2) over CAN FD, TX_DL = 64, BS = 0 ==")
# FF with 12-bit FF_DL: 2-B PCI -> 62 B; CF: 1-B PCI -> 63 B; one FC frame
# (3-B PCI, padded to 8 B) from the receiver after the FF; STmin between CFs.


def isotp_frames(n):
    if n <= 62:
        return 1, 0
    cf = math.ceil((n - 62) / 63)
    return 1 + cf, cf          # data frames, number of CF gaps


def isotp_wire_us(n, rd, stmin_us=0.0, fc_react_us=0.0):
    k, gaps = isotp_frames(n)
    if k == 1:
        return fd_frame_bits(64).time_us(1, rd)
    t = k * fd_frame_bits(64).time_us(1, rd) + fd_frame_bits(8).time_us(1, rd)
    return t + gaps * stmin_us + fc_react_us


isorows = []
for kem in ML:
    for sig in (None, "Falcon-512", "ML-DSA-44"):
        msgs = handshake_messages(kem, sig)
        for rd in (5, 8):
            base = handshake_wire_us(kem, sig, "FD", 1, rd) / 1000
            for stmin in (0, 100, 1000):
                t = sum(isotp_wire_us(m, rd, stmin) for m in msgs) / 1000
                fr = sum(isotp_frames(m)[0] for m in msgs) + len(msgs)
                isorows.append([kem, sig or "-", rd, stmin, fr, round(base, 3),
                                round(t, 3), round(100 * (t - base) / base, 1)])
with open(os.path.join(OUT, "isotp.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["KEM", "SIG", "data_Mbps", "STmin_us", "frames_incl_FC",
                "manual_ms", "isotp_ms", "increase_pct"])
    w.writerows(isorows)
for r in isorows:
    if r[0] == "ML-KEM-768" and r[2] == 8:
        say(f"  {r[0]}+{r[1]} 1/8: manual {r[5]} ms -> ISO-TP STmin={r[3]} us {r[6]} ms (+{r[7]} %)")
inc0 = [r[7] for r in isorows if r[3] == 0]
say(f"  STmin=0: increase {min(inc0)}-{max(inc0)} % over manual 64-B fragmentation")

# ------------------------------------------------------------------ 3 ----
say("\n== 3. Bus load: busy-period bound of the handshake burst ==")


def background_set(U, rd, periods_ms=(10, 20, 50, 100), payload=64):
    """Synthetic background: 64-B CAN FD frames, utilisation U split equally
    over the period classes. Returns list of (C_us, T_us)."""
    C = fd_frame_bits(payload, "worst").time_us(1, rd)
    msgs = []
    for T in periods_ms:
        n = round((U / len(periods_ms)) * T * 1000 / C)
        msgs += [(C, T * 1000.0)] * n
    return msgs


def burst_bound_us(n_frames, rd, bg, lowest=True):
    C = fd_frame_bits(64, "worst").time_us(1, rd)
    Bmax = max([c for c, _ in bg] + [C])
    if lowest:
        w = Bmax + n_frames * C
        for _ in range(10000):
            w2 = Bmax + n_frames * C + sum(math.ceil(w / T) * c for c, T in bg)
            if abs(w2 - w) < 1e-6:
                return w2
            w = w2
            if w > 1e6:
                return math.inf
        return math.inf
    # highest priority, user-space fragmentation with a gap between
    # fragments: each fragment can be blocked once by a frame in progress
    return n_frames * (C + Bmax)


bl = []
for U in (0.0, 0.3, 0.5, 0.7):
    for rd in (5, 8):
        bg = background_set(U, rd) if U > 0 else []
        for kem, sig in (("ML-KEM-768", None), ("ML-KEM-768", "Falcon-512"),
                         ("ML-KEM-512", "Falcon-512"), ("ML-KEM-768", "ML-DSA-44")):
            msgs = handshake_messages(kem, sig)
            idle = handshake_wire_us(kem, sig, "FD", 1, rd) / 1000
            lo = sum(burst_bound_us(len(fragments(m, "FD")), rd, bg, True) for m in msgs) / 1000
            hi = sum(burst_bound_us(len(fragments(m, "FD")), rd, bg, False) for m in msgs) / 1000 if bg else idle
            bl.append([U, rd, kem, sig or "-", round(idle, 2), round(lo, 2), round(hi, 2)])
with open(os.path.join(OUT, "busload.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["utilisation", "data_Mbps", "KEM", "SIG", "idle_wire_ms",
                "bound_lowest_prio_ms", "bound_highest_prio_ms"])
    w.writerows(bl)
for r in bl:
    if r[1] == 8 and r[3] in ("Falcon-512", "-") and r[2] == "ML-KEM-768":
        say(f"  U={r[0]:.0%} 1/8 {r[2]}+{r[3]}: idle {r[4]} ms | lowest-prio bound {r[5]} ms | "
            f"highest-prio bound {r[6]} ms")

# ------------------------------------------------------------------ 4 ----
say("\n== 4. Envelope for ML-KEM-768 + Falcon-512 (steady max 1.26 ms), CAN FD 1/8 ==")
p = TABLE6["steady_FD"][("ML-KEM-768", "Falcon-512")]
nf = handshake_frames("ML-KEM-768", "Falcon-512", "FD")
best = p - nf * SW_PER_FRAME_US / 1000 + handshake_wire_us("ML-KEM-768", "Falcon-512", "FD", 1, 8, "none") / 1000
model_up = estimate_ms(p, "ML-KEM-768", "Falcon-512", "FD", 1, 8, "upper")
say(f"  best case (no dynamic stuffing, SW cost removed): {best:.2f} ms")
say(f"  manuscript upper estimate (worst stuffing): {model_up:.2f} ms")
for ctrl_us in (25, 50, 100):
    msgs = handshake_messages("ML-KEM-768", "Falcon-512")
    iso = sum(isotp_wire_us(m, 8, 100) for m in msgs) / 1000
    load = sum(burst_bound_us(len(fragments(m, "FD")), 8, background_set(0.5, 8), True) for m in msgs) / 1000
    idle = handshake_wire_us("ML-KEM-768", "Falcon-512", "FD", 1, 8) / 1000
    pess = p + (iso - idle) + (load - idle) + idle + nf * ctrl_us / 1000
    say(f"  pessimistic (ISO-TP STmin 100 us + 50 % load, lowest prio + {ctrl_us} us/frame "
        f"controller/driver): {pess:.2f} ms")
# ------------------------------------------------------------------ 5 ----
# Monte Carlo with random offsets (non-preemptive fixed-priority CAN bus):
# complements the synchronous-release bound of section 3, which is a worst
# case only under the critical-instant assumption.
import random


def simulate(n_frames_per_msg, rd, U, lowest, trials=2000, seed=7, gap_us=0.0):
    rnd = random.Random(seed)
    C = fd_frame_bits(64, "worst").time_us(1, rd)
    bg = background_set(U, rd) if U > 0 else []
    res = []
    for _ in range(trials):
        offs = [rnd.uniform(0, T) for _, T in bg]
        t0 = rnd.uniform(0, 100000.0)
        # next release of each background stream at/after time x
        def next_rel(j, x):
            c, T = bg[j]
            k = math.ceil((x - offs[j]) / T)
            return offs[j] + max(k, 0) * T
        pend = []                      # pending background release times
        nxt = [next_rel(j, t0 - 200000.0) for j in range(len(bg))]
        t = t0 - 200000.0              # warm-up so the queue is in steady state
        # advance to t0 serving background only
        busy_until = t
        queue = 0
        events = []
        # simple discrete simulation from warm-up
        t = t0 - 200000.0
        q = []                          # list of release times (bg frames waiting)
        hs_left = list(n_frames_per_msg)
        hs_msg = 0
        hs_ready = False
        done = None
        while True:
            # add releases up to time t
            for j in range(len(bg)):
                while nxt[j] <= t:
                    q.append(nxt[j]); nxt[j] += bg[j][1]
            if not hs_ready and t >= t0 and hs_msg == 0 and hs_left[0] == n_frames_per_msg[0]:
                hs_ready = True
            hs_pending = hs_ready and hs_msg < len(hs_left)
            if hs_pending and (not lowest or not q):
                t += C + gap_us
                hs_left[hs_msg] -= 1
                if hs_left[hs_msg] == 0:
                    hs_msg += 1
                    if hs_msg == len(hs_left):
                        done = t - t0
                        break
                continue
            if q:
                q.pop(0); t += C
                continue
            # bus idle: jump to next event
            nexts = [min(nxt)] if nxt else []
            if not hs_ready:
                nexts.append(t0)
            t = max(t, min(nexts))
        res.append(done / 1000)
    res.sort()
    return res[len(res) // 2], res[int(0.99 * len(res)) - 1], res[-1]


say("\n== 5. Monte Carlo, random offsets (2000 trials), CAN FD 1/8, ML-KEM-768 + Falcon-512 ==")
mc = []
for U in (0.3, 0.5, 0.7):
    for lowest in (True, False):
        nfr = [len(fragments(m, "FD")) for m in handshake_messages("ML-KEM-768", "Falcon-512")]
        p50, p99, mx = simulate(nfr, 8, U, lowest)
        mc.append([U, "lowest" if lowest else "highest", round(p50, 2), round(p99, 2), round(mx, 2)])
        say(f"  U={U:.0%} {'lowest ' if lowest else 'highest'} priority: wire p50 {p50:.2f}, "
            f"p99 {p99:.2f}, max {mx:.2f} ms (idle 5.70 ms)")
with open(os.path.join(OUT, "busload_montecarlo.csv"), "w", newline="") as f:
    w = csv.writer(f); w.writerow(["utilisation", "priority", "p50_ms", "p99_ms", "max_ms"]); w.writerows(mc)

log.close()
