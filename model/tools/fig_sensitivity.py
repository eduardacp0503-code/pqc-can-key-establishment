import csv, os, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
HERE = os.path.dirname(os.path.abspath(__file__))
R = os.path.join(HERE, "..", "results", "")
FIG = os.path.join(HERE, "..", "figures")
ex = {(r["KEM"], r["SIG"]): r for r in csv.DictReader(open(R + "stuffing_exact.csv"))}[("ML-KEM-768", "Falcon-512")]
iso = {(r["KEM"], r["SIG"], r["data_Mbps"], r["STmin_us"]): float(r["isotp_ms"]) for r in csv.DictReader(open(R + "isotp.csv"))}
mc = {(r["utilisation"], r["priority"]): r for r in csv.DictReader(open(R + "busload_montecarlo.csv"))}
bl = {(r["utilisation"], r["data_Mbps"], r["KEM"], r["SIG"]): r for r in csv.DictReader(open(R + "busload.csv"))}
items = [
 ("No dynamic stuffing (best case)", float(ex["wire_no_stuff_ms"])),
 ("Bit-exact stuffing, real artifacts (max)", float(ex["wire_exact_max_ms"])),
 ("Worst-case stuffing (manuscript model)", float(ex["wire_worst_bound_ms"])),
 ("+ ISO-TP, STmin = 0", iso[("ML-KEM-768", "Falcon-512", "8", "0")]),
 ("+ ISO-TP, STmin = 100 µs", iso[("ML-KEM-768", "Falcon-512", "8", "100")]),
 ("50% load, lowest priority, random offsets (p99)", float(mc[("0.5", "lowest")]["p99_ms"])),
 ("50% load, lowest priority, synchronous bound", float(bl[("0.5", "8", "ML-KEM-768", "Falcon-512")]["bound_lowest_prio_ms"])),
]
plt.rcParams.update({"font.family": "serif", "font.size": 8})
fig, ax = plt.subplots(figsize=(7.0, 2.3))
y = range(len(items))[::-1]
ax.barh(list(y), [v for _, v in items], height=0.55, color="#2a78d6")
for yi, (lab, v) in zip(y, items):
    ax.text(v * 1.06, yi, f"{v:.1f} ms", va="center", fontsize=7.5, color="#0b0b0b", bbox=dict(fc="white", ec="none", pad=0.5))
ax.set_yticks(list(y)); ax.set_yticklabels([l for l, _ in items], fontsize=7.5)
ax.set_xscale("log"); ax.set_xlim(3, 200)
ax.set_xlabel("Wire time of the handshake (ms, log scale)")
for d, ls in ((5, "--"), (20, ":"), (100, "-.")):
    ax.axvline(d, color="#52514e", lw=0.8, ls=ls)
    ax.text(d, len(items) - 0.35, f"{d} ms", fontsize=6.5, ha="center", color="#52514e")
for s in ("top", "right"): ax.spines[s].set_visible(False)
ax.grid(axis="x", color="#e6e5e1", lw=0.5); ax.set_axisbelow(True)
fig.tight_layout()
fig.savefig(os.path.join(FIG, "fig_wire_sensitivity.pdf")); fig.savefig(os.path.join(FIG, "fig_wire_sensitivity.png"), dpi=200)
print(items)
