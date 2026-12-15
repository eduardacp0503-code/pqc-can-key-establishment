"""plot_session30.py — Fig. amort (fig3.pdf) com as 30 repetições por N (results/session30/session30_trials.csv).
Marcador: mediana; barras: mín–máx das 30 execuções. Mesmo estilo de plot_results_paper_fonts.py. 14/12/2026."""
import sys
from pathlib import Path
import pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.argv = sys.argv[:1] + [str(Path(__file__).resolve().parent / "_tmp_plot")]
import plot_results_paper_fonts as P
plt = P.plt
HERE = Path(__file__).resolve().parent
d = pd.read_csv(HERE.parent / "results" / "session30" / "session30_trials.csv")
fig, ax = plt.subplots(figsize=(P.W, 2.3))
colors = {"aes-only / CAN FD": "#3b6ea5", "mlkem-aes / CAN FD": "#d4504c", "aes-only / CAN XL": "#2d8659", "mlkem-aes / CAN XL": "#e8a23d"}
markers = {"aes-only / CAN FD": "o", "mlkem-aes / CAN FD": "s", "aes-only / CAN XL": "^", "mlkem-aes / CAN XL": "D"}
off = {"aes-only / CAN FD": 0.93, "mlkem-aes / CAN FD": 0.97, "aes-only / CAN XL": 1.03, "mlkem-aes / CAN XL": 1.07}
for (mode, tr), g in d.groupby(["mode", "tr"]):
    key = f"{mode} / CAN {tr}"
    s = g.groupby("n").pf.agg(["median", "min", "max"]).sort_index()
    x = s.index.values * off[key]
    ax.errorbar(x, s["median"], yerr=[s["median"] - s["min"], s["max"] - s["median"]], marker=markers[key], color=colors[key],
                label=key, linewidth=1.1, markersize=3.5, capsize=2, elinewidth=0.7)
ax.set_xscale("log")
ax.set_xlabel("Frames per session (log)", labelpad=1)
ax.set_ylabel("Per-frame data cost (µs)", labelpad=1)
ax.legend(loc="upper right", framealpha=0.9, borderpad=0.3, labelspacing=0.25, handlelength=1.6)
fig.subplots_adjust(left=0.17, right=0.97, top=0.98, bottom=0.19)
out = HERE.parent / "results" / "session30" / "fig3.pdf"
fig.savefig(out); fig.savefig(HERE.parent / "results" / "session30" / "fig3_session30.png", dpi=200)
print("ok", out)
