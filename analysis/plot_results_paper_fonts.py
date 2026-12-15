#!/usr/bin/env python3
"""
plot_results_paper_fonts.py

Copia adaptada de plot_results.py (NAO altera o original) que regenera as Figuras 1-3 do
artigo experimental (IEEE Access) em tamanho fisico final, com fontes legiveis:
  pqc_fd_vs_xl.png, sig_size_vs_verify.png, session_per_frame.png (+ .pdf vetorial).

Dados: csv/handshake.csv (Fig.1), csv/signatures.csv (Fig.2), csv/session.csv (Fig.3),
mesmos filtros/calculos de plot_results.py. Apenas estilo (fonte, figsize, legenda) muda.

Largura = 2.6 in (= 0.74 * coluna de 3.5 in): o artigo inclui com width=0.74 x columnwidth,
logo as fontes abaixo sao as do tamanho IMPRESSO (escala 1:1).

Uso:  python plot_results_paper_fonts.py [diretorio_de_saida]
Padrao de saida: ../../Post_Quantum_Key_Establishment_over_CAN_FD_and_CAN_XL/access/figures
"""
import csv
import sys
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
CSV_DIR = HERE / "csv"
OUT = (Path(sys.argv[1]) if len(sys.argv) > 1 else
       HERE.parents[1] / "Post_Quantum_Key_Establishment_over_CAN_FD_and_CAN_XL" / "access" / "figures")
OUT.mkdir(parents=True, exist_ok=True)

W = 2.6  # in, largura impressa
FS_TICK, FS_LABEL, FS_LEG, FS_ANN = 8, 9, 7, 6.5

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": FS_TICK,
    "axes.labelsize": FS_LABEL,
    "xtick.labelsize": FS_TICK,
    "ytick.labelsize": FS_TICK,
    "legend.fontsize": FS_LEG,
    "axes.grid": True,
    "grid.alpha": 0.3,
    "grid.linewidth": 0.5,
    "axes.linewidth": 0.7,
    "xtick.major.width": 0.7, "ytick.major.width": 0.7,
    "pdf.fonttype": 42,
    "savefig.dpi": 300,
})


def load_csv(name):
    with (CSV_DIR / name).open(encoding="utf-8") as f:
        return list(csv.DictReader(f))


def to_int(s, default=None):
    try:
        return int(s)
    except (ValueError, TypeError):
        return default


def to_float(s, default=None):
    try:
        return float(s)
    except (ValueError, TypeError):
        return default


def pretty_sig(alg):
    m = {
        "SLH_DSA_PURE_SHA2_128S": "SLH-DSA-128s", "SLH_DSA_PURE_SHA2_128F": "SLH-DSA-128f",
        "SLH_DSA_PURE_SHA2_192S": "SLH-DSA-192s", "cross-rsdpg-128-fast": "CROSS-RSDPG-128f",
        "ECDSA-P256 (classical)": "ECDSA-P256",
    }
    return m.get(alg, alg)


def save(fig, name):
    # sem bbox_inches="tight": tamanho fisico exato (2.6 in de largura)
    fig.savefig(OUT / f"{name}.png")
    fig.savefig(OUT / f"{name}.pdf")
    plt.close(fig)
    print("  " + name)


def plot_pqc_fd_vs_xl():
    rows = load_csv("handshake.csv")
    fd = {r["alg"]: to_int(r["avg_us"]) for r in rows
          if r["source"] == "sweep_fd.txt" and r["metric"] == "Handshake total"}
    xl = {r["alg"]: to_int(r["avg_us"]) for r in rows
          if r["source"] == "sweep_xl.txt" and r["metric"] == "Handshake total"
          and r["noise_fps"] == "0"}
    algs = [a for a in fd.keys() if a in xl]
    fd_v = [fd[a] for a in algs]
    xl_v = [xl[a] for a in algs]

    fig, ax = plt.subplots(figsize=(W, 2.5))
    x = range(len(algs))
    w = 0.4
    ax.bar([i - w / 2 for i in x], fd_v, w, label="CAN FD (64 B)", color="#3b6ea5")
    ax.bar([i + w / 2 for i in x], xl_v, w, label="CAN XL (2048 B)", color="#2d8659")
    ax.set_xticks(list(x))
    ax.set_xticklabels(algs, rotation=40, ha="right", rotation_mode="anchor")
    ax.set_yscale("log")
    ax.set_ylim(top=2e7)  # folga p/ rotulos de razao e legenda (so limite de eixo)
    ax.set_ylabel("Handshake total (µs, log)")
    ax.legend(loc="upper left", framealpha=0.9, borderpad=0.3, handlelength=1.2)
    for i, (a, b) in enumerate(zip(fd_v, xl_v)):
        ratio = a / b if b else 0
        ax.text(i, max(a, b) * 1.3, f"{ratio:.1f}x", ha="center", fontsize=FS_ANN, color="#444")
    fig.subplots_adjust(left=0.20, right=0.98, top=0.98, bottom=0.27)
    save(fig, "pqc_fd_vs_xl")


def plot_sig_size_vs_verify():
    rows = [r for r in load_csv("signatures.csv") if r["metric"] == "Verify"]
    families = {"ML-DSA": "#3b6ea5", "Falcon": "#2d8659", "SLH_DSA": "#d4504c",
                "MAYO": "#e8a23d", "cross": "#9c6cbf", "ECDSA": "#666666"}
    # deslocamentos (pt) e alinhamento por rotulo, apenas para evitar sobreposicao
    place = {
        "SLH-DSA-128f": ((-4, 0), "right", "center"),
        "SLH-DSA-192s": ((-4, 3), "right", "bottom"),
        "SLH-DSA-128s": ((1, 4), "right", "bottom"),
        "CROSS-RSDPG-128f": ((4, -4), "right", "top"),
        "MAYO-3": ((-4, 0), "right", "center"),
        "MAYO-1": ((4, 2), "left", "bottom"),
        "ECDSA-P256": ((4, 2), "left", "bottom"),
        "ML-DSA-87": ((4, 2), "left", "bottom"),
        "ML-DSA-65": ((4, 2), "left", "bottom"),
        "ML-DSA-44": ((4, 1), "left", "bottom"),
        "Falcon-1024": ((-4, 2), "right", "bottom"),
        "Falcon-512": ((-4, 0), "right", "center"),
    }
    fig, ax = plt.subplots(figsize=(W, 2.6))
    for r in rows:
        alg = r["alg"]
        sig_avg = (to_int(r["sig_bytes_lo"]) + to_int(r["sig_bytes_hi"])) / 2
        verify_us = to_int(r["avg_us"])
        if sig_avg is None or verify_us is None:
            continue
        color = next((c for k, c in families.items() if alg.startswith(k)), "#888")
        ax.scatter(sig_avg, verify_us, color=color, s=22, edgecolor="black", linewidth=0.4, zorder=3)
        name = pretty_sig(alg)
        off, ha, va = place.get(name, ((4, 2), "left", "bottom"))
        ax.annotate(name, (sig_avg, verify_us), fontsize=FS_ANN, xytext=off,
                    textcoords="offset points", ha=ha, va=va)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlim(45, 3.5e4)
    lo, hi = ax.get_ylim()
    ax.set_ylim(lo / 1.15, hi * 1.15)
    ax.set_xlabel("Signature size (bytes, log)", labelpad=1)
    ax.set_ylabel("Verify latency (µs, log)", labelpad=1)
    fig.subplots_adjust(left=0.19, right=0.97, top=0.98, bottom=0.17)
    save(fig, "sig_size_vs_verify")


def plot_session_per_frame():
    rows = load_csv("session.csv")
    fig, ax = plt.subplots(figsize=(W, 2.3))
    series = {}
    for r in rows:
        key = f"{r['mode']} / {r['transport']}"
        series.setdefault(key, []).append((to_int(r["n_frames"]), to_float(r["per_frame_us"])))
    colors = {"aes-only / CAN FD": "#3b6ea5", "mlkem-aes / CAN FD": "#d4504c",
              "aes-only / CAN XL": "#2d8659", "mlkem-aes / CAN XL": "#e8a23d"}
    markers = {"aes-only / CAN FD": "o", "mlkem-aes / CAN FD": "s",
               "aes-only / CAN XL": "^", "mlkem-aes / CAN XL": "D"}
    for key, points in series.items():
        points.sort()
        ax.plot([p[0] for p in points], [p[1] for p in points], marker=markers.get(key, "o"),
                color=colors.get(key, "#888"), label=key, linewidth=1.1, markersize=3.5)
    ax.set_xscale("log")
    ax.set_xlabel("Frames per session (log)", labelpad=1)
    ax.set_ylabel("Per-frame data cost (µs)", labelpad=1)
    ax.legend(loc="upper right", framealpha=0.9, borderpad=0.3, labelspacing=0.25, handlelength=1.6)
    fig.subplots_adjust(left=0.17, right=0.97, top=0.98, bottom=0.19)
    save(fig, "session_per_frame")


if __name__ == "__main__":
    print(f"saida: {OUT}")
    plot_pqc_fd_vs_xl()
    plot_sig_size_vs_verify()
    plot_session_per_frame()
