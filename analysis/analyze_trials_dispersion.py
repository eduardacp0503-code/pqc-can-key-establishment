"""
Analyze per-trial handshake latencies from results/hybrid_matrix_trials.csv.

Deliverables:
    csv/hybrid_matrix_dispersion.csv       — dispersion stats per combo
    csv/hybrid_matrix_trials_wide.csv      — 32 rows x (trial_0..trial_19) columns
    plots/hybrid_matrix_strip.png          — one dot per trial, safe/risky/fail colored
    plots/hybrid_matrix_box.png            — box + whisker per combo with outliers
"""
import csv
from pathlib import Path
from collections import defaultdict
import numpy as np
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

RESEARCH = Path(__file__).resolve().parent.parent
IN_CSV   = RESEARCH / "results"  / "hybrid_matrix_trials.csv"
OUT_DIR  = RESEARCH / "analysis" / "csv"
PLOT_DIR = RESEARCH / "analysis" / "plots"

ABS_MS = 5.0
SAFE_MAX_MS = 3.5

KEM_ORDER = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ECDH-P256"]
SIG_ORDER = ["Falcon-512", "Falcon-1024",
             "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
             "ECDSA-P256", "ECDSA-P384", "ECDSA-P521"]

COLOR_SAFE  = "#3da35a"
COLOR_RISKY = "#e8a23d"
COLOR_FAIL  = "#c33a3a"


def load_trials():
    """Return {(kem, sig): [hs_us for trial 0..N-1]}."""
    trials = defaultdict(list)
    with IN_CSV.open(encoding="utf-8") as f:
        rd = csv.DictReader(f)
        for row in rd:
            key = (row["kem"], row["sig"])
            trials[key].append(int(row["hs_us"]))
    return trials


def classify(max_ms):
    if max_ms > ABS_MS:      return "fail"
    if max_ms > SAFE_MAX_MS: return "risky"
    return "safe"


def color_of(verdict):
    return {"safe": COLOR_SAFE, "risky": COLOR_RISKY, "fail": COLOR_FAIL}[verdict]


def write_dispersion_csv(trials):
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    path = OUT_DIR / "hybrid_matrix_dispersion.csv"
    fields = ["kem", "sig", "n",
              "min_ms", "p25_ms", "p50_ms", "p75_ms", "p95_ms", "max_ms",
              "mean_ms", "sd_ms", "iqr_ms", "cv_pct", "range_ms", "verdict"]

    rows = []
    for kem in KEM_ORDER:
        for sig in SIG_ORDER:
            vals = np.array(trials[(kem, sig)]) / 1000.0  # µs → ms
            mn, p25, p50, p75, p95, mx = np.percentile(vals, [0, 25, 50, 75, 95, 100])
            mean = vals.mean()
            sd = vals.std(ddof=1)
            iqr = p75 - p25
            cv = (sd / mean) * 100 if mean > 0 else 0.0
            rng = mx - mn
            rows.append({
                "kem": kem, "sig": sig, "n": len(vals),
                "min_ms": round(mn, 3),  "p25_ms": round(p25, 3),
                "p50_ms": round(p50, 3), "p75_ms": round(p75, 3),
                "p95_ms": round(p95, 3), "max_ms": round(mx, 3),
                "mean_ms": round(mean, 3), "sd_ms": round(sd, 3),
                "iqr_ms": round(iqr, 3), "cv_pct": round(cv, 1),
                "range_ms": round(rng, 3), "verdict": classify(mx),
            })
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {path}  ({len(rows)} combos)")
    return rows


def write_trials_wide_csv(trials):
    path = OUT_DIR / "hybrid_matrix_trials_wide.csv"
    n_trials = max(len(v) for v in trials.values())
    fields = ["kem", "sig"] + [f"t{i}_ms" for i in range(n_trials)]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(fields)
        for kem in KEM_ORDER:
            for sig in SIG_ORDER:
                row = [kem, sig]
                row += [round(v / 1000.0, 3) for v in trials[(kem, sig)]]
                w.writerow(row)
    print(f"wrote {path}")


def plot_strip(trials, disp_rows):
    """One column per combo; 20 dots per column, colored by verdict."""
    PLOT_DIR.mkdir(parents=True, exist_ok=True)

    combos = [(r["kem"], r["sig"]) for r in disp_rows]
    labels = [f"{k}\n+ {s}" for (k, s) in combos]
    verdicts = [r["verdict"] for r in disp_rows]

    fig, ax = plt.subplots(figsize=(20, 7))

    rng = np.random.default_rng(seed=42)
    for i, (kem, sig) in enumerate(combos):
        vals_ms = np.array(trials[(kem, sig)]) / 1000.0
        jitter = rng.uniform(-0.18, 0.18, size=len(vals_ms))
        ax.scatter(np.full_like(vals_ms, i) + jitter, vals_ms,
                   s=22, alpha=0.75, color=color_of(verdicts[i]),
                   edgecolor="black", linewidth=0.4)

        med = np.median(vals_ms)
        ax.plot([i - 0.28, i + 0.28], [med, med],
                color="black", linewidth=1.5, zorder=5)

    ax.axhline(ABS_MS, color="#c33a3a", linestyle="--", linewidth=1.2,
               label=f"ABS deadline ({ABS_MS} ms)")
    ax.axhline(SAFE_MAX_MS, color="#3da35a", linestyle="--", linewidth=1.2,
               label=f"Safe threshold ({SAFE_MAX_MS} ms — 30 % slack)")

    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=45, ha="right", fontsize=8)
    ax.set_ylabel("Handshake total (ms)")
    ax.set_title("Per-trial handshake latency — 20 trials per combo\n"
                 "Each dot is one handshake; median marked with black bar",
                 pad=12)

    ax.set_ylim(0, max(20, ax.get_ylim()[1]))
    ax.grid(True, axis="y", alpha=0.25)

    legend_elems = [
        Patch(facecolor=COLOR_SAFE,  edgecolor="black", label="Safe (max ≤ 3.5 ms)"),
        Patch(facecolor=COLOR_RISKY, edgecolor="black", label="Risky (3.5–5.0 ms)"),
        Patch(facecolor=COLOR_FAIL,  edgecolor="black", label="Fail (> 5.0 ms)"),
    ]
    ax.legend(handles=legend_elems + ax.get_legend_handles_labels()[0],
              loc="upper left", fontsize=9, framealpha=0.95)

    fig.tight_layout()
    out = PLOT_DIR / "hybrid_matrix_strip.png"
    fig.savefig(out, dpi=150, bbox_inches="tight", pad_inches=0.3)
    plt.close(fig)
    print(f"wrote {out}")


def plot_box(trials, disp_rows):
    """Traditional box + whisker, outliers as dots."""
    PLOT_DIR.mkdir(parents=True, exist_ok=True)

    combos = [(r["kem"], r["sig"]) for r in disp_rows]
    labels = [f"{k}\n+ {s}" for (k, s) in combos]
    verdicts = [r["verdict"] for r in disp_rows]
    data = [np.array(trials[c]) / 1000.0 for c in combos]

    fig, ax = plt.subplots(figsize=(20, 7))

    bp = ax.boxplot(data, positions=range(len(combos)),
                    widths=0.6, patch_artist=True,
                    showfliers=True,
                    medianprops=dict(color="black", linewidth=1.6),
                    flierprops=dict(marker="o", markersize=4,
                                    markerfacecolor="#333333",
                                    markeredgecolor="black", alpha=0.7))

    for patch, v in zip(bp["boxes"], verdicts):
        patch.set_facecolor(color_of(v))
        patch.set_alpha(0.75)
        patch.set_edgecolor("black")

    ax.axhline(ABS_MS, color="#c33a3a", linestyle="--", linewidth=1.2,
               label=f"ABS deadline ({ABS_MS} ms)")
    ax.axhline(SAFE_MAX_MS, color="#3da35a", linestyle="--", linewidth=1.2,
               label=f"Safe threshold ({SAFE_MAX_MS} ms — 30 % slack)")

    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=45, ha="right", fontsize=8)
    ax.set_ylabel("Handshake total (ms)")
    ax.set_title("Handshake latency distribution — box + whisker over 20 trials\n"
                 "Box = Q1–Q3, whiskers = 1.5·IQR, dots = outliers",
                 pad=12)
    ax.grid(True, axis="y", alpha=0.25)

    legend_elems = [
        Patch(facecolor=COLOR_SAFE,  edgecolor="black", label="Safe (max ≤ 3.5 ms)"),
        Patch(facecolor=COLOR_RISKY, edgecolor="black", label="Risky (3.5–5.0 ms)"),
        Patch(facecolor=COLOR_FAIL,  edgecolor="black", label="Fail (> 5.0 ms)"),
    ]
    ax.legend(handles=legend_elems + ax.get_legend_handles_labels()[0],
              loc="upper left", fontsize=9, framealpha=0.95)

    fig.tight_layout()
    out = PLOT_DIR / "hybrid_matrix_box.png"
    fig.savefig(out, dpi=150, bbox_inches="tight", pad_inches=0.3)
    plt.close(fig)
    print(f"wrote {out}")


def print_summary(disp_rows):
    print("\n=== Dispersion summary ===")
    print(f"{'KEM':<12} {'SIG':<12} {'n':>3} "
          f"{'min':>6} {'p25':>6} {'p50':>6} {'p75':>6} {'max':>6} "
          f"{'sd':>6} {'iqr':>6} {'CV%':>5} {'verdict':>8}")
    for r in disp_rows:
        print(f"{r['kem']:<12} {r['sig']:<12} {r['n']:>3} "
              f"{r['min_ms']:>6.2f} {r['p25_ms']:>6.2f} {r['p50_ms']:>6.2f} "
              f"{r['p75_ms']:>6.2f} {r['max_ms']:>6.2f} "
              f"{r['sd_ms']:>6.2f} {r['iqr_ms']:>6.2f} {r['cv_pct']:>5.1f} "
              f"{r['verdict']:>8}")

    # Highlight noteworthy variance
    print("\n=== Highest CV%% combos (most jittery) ===")
    for r in sorted(disp_rows, key=lambda x: -x["cv_pct"])[:5]:
        print(f"  {r['kem']:<12} + {r['sig']:<12} "
              f"CV={r['cv_pct']:.1f}%%  range={r['range_ms']:.2f} ms  "
              f"(p50={r['p50_ms']:.2f}, max={r['max_ms']:.2f})")

    print("\n=== Lowest CV%% combos (most deterministic) ===")
    for r in sorted(disp_rows, key=lambda x: x["cv_pct"])[:5]:
        print(f"  {r['kem']:<12} + {r['sig']:<12} "
              f"CV={r['cv_pct']:.1f}%%  range={r['range_ms']:.2f} ms  "
              f"(p50={r['p50_ms']:.2f}, max={r['max_ms']:.2f})")


def main():
    trials = load_trials()
    disp_rows = write_dispersion_csv(trials)
    write_trials_wide_csv(trials)
    plot_strip(trials, disp_rows)
    plot_box(trials, disp_rows)
    print_summary(disp_rows)


if __name__ == "__main__":
    main()