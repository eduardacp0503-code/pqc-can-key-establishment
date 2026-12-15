"""Projection of the authenticated handshake to a Cortex-M4 microcontroller.

Processing: cycle counts published by pqm4 (mupq/pqm4, benchmarks.md, commit
recorded in results/mcu_projection.txt), measured on real Cortex-M4 boards at
24 MHz to avoid flash wait states.  Converting cycles to time at a higher
clock therefore gives a LOWER bound on the time (wait states add cycles).
Implementations: ml-kem 'm4fspeed', ml-dsa 'm4f', fndsa_provisional 'm4f'
(the fastest listed for each scheme).  ECDSA is not in pqm4 and is omitted.

Wire: the same CAN FD / CAN XL model as for the A53 (canmodel.py).

Timed window as in the manuscript: precomputed = ECU1 Verify + Encaps and ECU2
Decaps; on demand adds ECU2 KeyGen (ML-KEM) and Sign.  The two ECUs run in
series on the critical path.
"""
import csv, os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(__file__))
from canmodel import handshake_wire_us, handshake_frames

if len(sys.argv) < 2:
    sys.exit("usage: python3 wiretime/mcu_projection.py <pqm4 benchmarks.md>")
BENCH = sys.argv[1]
OUT = os.path.join(os.path.dirname(__file__), "..", "results")
txt = open(BENCH).read()


def row(scheme, impl):
    for line in txt.splitlines():
        if line.startswith(f"| {scheme} (") and f"| {impl} |" in line:
            cells = [c.strip() for c in line.split("|")[3:6]]
            out = []
            for c in cells:
                avg = int(re.search(r"AVG: ([\d,]+)", c).group(1).replace(",", ""))
                mx = int(re.search(r"MAX: ([\d,]+)", c).group(1).replace(",", ""))
                out.append((avg, mx))
            return out          # [(keygen), (enc|sign), (dec|verify)]
    raise KeyError(scheme, impl)


KEMS = {"ML-KEM-512": row("ml-kem-512", "m4fspeed"),
        "ML-KEM-768": row("ml-kem-768", "m4fspeed"),
        "ML-KEM-1024": row("ml-kem-1024", "m4fspeed")}
SIGS = {"Falcon-512": row("fndsa_provisional-512", "m4f"),
        "Falcon-1024": row("fndsa_provisional-1024", "m4f"),
        "ML-DSA-44": row("ml-dsa-44", "m4f"),
        "ML-DSA-65": row("ml-dsa-65", "m4f"),
        "ML-DSA-87": row("ml-dsa-87", "m4f")}

lines = []
def say(s=""):
    print(s); lines.append(s)

say("pqm4 cycle counts used (AVG / MAX):")
for n, r in {**KEMS, **SIGS}.items():
    say(f"  {n:12s} keygen {r[0][0]:>11,}/{r[0][1]:>11,}  op1 {r[1][0]:>11,}/{r[1][1]:>11,}"
        f"  op2 {r[2][0]:>9,}/{r[2][1]:>9,}")

rows = []
for f_mhz in (120, 168):  # NUCLEO-L4R5ZI max clock; STM32F407 max clock
    for kem, kc in KEMS.items():
        for sig, sc in SIGS.items():
            for stat, idx in (("avg", 0), ("max", 1)):
                pre = (sc[2][idx] + kc[1][idx] + kc[2][idx]) / f_mhz / 1000      # ms
                ond = pre + (kc[0][idx] + sc[1][idx]) / f_mhz / 1000
                w8 = handshake_wire_us(kem, sig, "FD", 1, 8) / 1000
                w5 = handshake_wire_us(kem, sig, "FD", 1, 5) / 1000
                rows.append([f_mhz, kem, sig, stat, round(pre, 2), round(ond, 2),
                             round(pre + w8, 2), round(ond + w8, 2), round(pre + w5, 2),
                             round(ond + w5, 2)])
with open(os.path.join(OUT, "mcu_projection.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["clock_MHz", "KEM", "SIG", "stat", "proc_precomp_ms", "proc_ondemand_ms",
                "total_precomp_FD8_ms", "total_ondemand_FD8_ms", "total_precomp_FD5_ms",
                "total_ondemand_FD5_ms"])
    w.writerows(rows)

say("\nProjected Cortex-M4 handshake (lower bound on processing; CAN FD 1/8, worst stuffing):")
for r in rows:
    if r[0] in (120, 168) and r[1] == "ML-KEM-768":
        say(f"  {r[0]} MHz {r[1]}+{r[2]:11s} {r[3]}: proc precomp {r[4]:7.2f} | on-demand {r[5]:7.2f} | "
            f"+wire: {r[6]:7.2f} / {r[7]:7.2f} ms")
for D in (100, 20, 10, 5):
    for f_mhz in (120, 168):
        sub = [r for r in rows if r[0] == f_mhz and r[3] == "max"]
        a = sum(r[6] <= D for r in sub); b = sum(r[7] <= D for r in sub)
        say(f"  {D:>3} ms @ {f_mhz} MHz (max cycles, FD 1/8): precomputed {a}/15, on demand {b}/15")
try:
    commit = subprocess.check_output(["git", "-C", "/tmp/pqm4", "log", "-1", "--format=%H %cd"]).decode().strip()
except Exception:
    commit = "unknown"
say(f"\npqm4 commit: {commit}")
open(os.path.join(OUT, "mcu_projection.txt"), "w").write("\n".join(lines) + "\n")
