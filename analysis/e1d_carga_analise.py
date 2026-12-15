"""e1d_carga_analise.py — E1, combinações decisivas sob carga de fundo crescente (14/12/2026).

Entradas (results/e1_fisico/):
  e1d/e1d_ctl_trials.csv     controle de 06/12 (V1 no barramento, parado)
  e1d/e1d_bg_trials.csv      fundo HCRL 100% (~1 952 frames/s), 06/12
  e1d_carga/e1d_ctl2_trials.csv   controle de 13/12 (escala 0)
  e1d_carga/e1d_bg200_trials.csv  fundo, escala 200%
  e1d_carga/e1d_bg250_trials.csv  fundo, escala 250% (ver nota sobre o can0)
Critério: IC 95% do p99 (estatística de ordem, sem supor distribuição) abaixo de 14 ms.
Também: faixa do p99 entre os 10 blocos de 1 000 e IC por bootstrap em blocos (2 000 reamostragens).

Nota 250%: o adaptador USB do ECU1 (can0) parou de transmitir no 1º bloco; o bloco foi
interrompido (kill) às 15:43 e o seguinte reiniciado com reset do can0. Resultado: 69 blocos;
um bloco com 21 comm_fail. Os veredictos de 250% são dados com e sem esse bloco.

Saída: results/e1_fisico/e1d_carga/e1d_carga_resumo.csv e .txt
"""
import math
from pathlib import Path
import numpy as np
import pandas as pd

R = Path(__file__).resolve().parent.parent / "results" / "e1_fisico"
LIM = 14000
RUNS = [("idle_30/11", R / "e1d" / "e1d_trials.csv"), ("ctl_06/12", R / "e1d" / "e1d_ctl_trials.csv"), ("bg100_06/12", R / "e1d" / "e1d_bg_trials.csv"),
        ("ctl_13/12", R / "e1d_carga" / "e1d_ctl2_trials.csv"), ("bg200_13/12", R / "e1d_carga" / "e1d_bg200_trials.csv"),
        ("bg250_13/12", R / "e1d_carga" / "e1d_bg250_trials.csv")]
CTRL = {"bg100_06/12": "ctl_06/12", "bg200_13/12": "ctl_13/12", "bg250_13/12": "ctl_13/12"}
rng = np.random.default_rng(20261214)


def p99_ci(x):
    x = np.sort(x); n = len(x); p = 0.99
    lo = max(1, math.floor(n * p - 1.96 * math.sqrt(n * p * (1 - p))))
    hi = min(n, math.ceil(n * p + 1.96 * math.sqrt(n * p * (1 - p))) + 1)
    return x[math.ceil(n * p) - 1], x[lo - 1], x[hi - 1]


def boot_blocks(blocks, B=2000):
    k = len(blocks); v = np.empty(B)
    for b in range(B):
        v[b] = np.quantile(np.concatenate([blocks[i] for i in rng.integers(0, k, k)]), 0.99, method="inverted_cdf")
    return np.quantile(v, [0.025, 0.975])


rows = []
for run, f in RUNS:
    t = pd.read_csv(f)
    t["bloco"] = t.tag.str.extract(r"_b(\d+)$")[0].astype(int)
    for (kem, sig), g in t.groupby(["kem", "sig"], sort=False):
        ok = g[g.status == "ok"]
        bad_blocks = sorted(g[g.status != "ok"].bloco.unique().tolist())
        for variant, gg in (("todos", ok), ("sem_bloco_afetado", ok[~ok.bloco.isin(bad_blocks)])):
            if variant == "sem_bloco_afetado" and not bad_blocks:
                continue
            x = gg.hs_us.to_numpy()
            p99, lo, hi = p99_ci(x)
            blocks = [b.hs_us.to_numpy() for _, b in gg.groupby("bloco")]
            blo, bhi = boot_blocks(blocks)
            bp = gg.groupby("bloco").hs_us.quantile(0.99)
            rows.append(dict(run=run, variante=variant, kem=kem, sig=sig, n_total=len(g), n_ok=len(x),
                             nao_ok=int((g.status != "ok").sum()), blocos=gg.bloco.nunique(),
                             p50_us=float(np.median(x)), p99_us=float(p99), ic_lo_us=float(lo), ic_hi_us=float(hi),
                             boot_lo_us=float(blo), boot_hi_us=float(bhi),
                             p99_bloco_min_us=float(bp.min()), p99_bloco_max_us=float(bp.max()), max_us=float(x.max())))
d = pd.DataFrame(rows)


def verdict(lo, hi):
    return "cumpre" if hi < LIM else ("nao cumpre" if lo > LIM else "indefinido")


d["veredito_ic"] = [verdict(a, b) for a, b in zip(d.ic_lo_us, d.ic_hi_us)]
d["veredito_boot"] = [verdict(a, b) for a, b in zip(d.boot_lo_us, d.boot_hi_us)]
base = d[d.variante == "todos"].set_index(["run", "kem", "sig"])
d["dp99_vs_ctrl_us"] = [r.p99_us - base.loc[(CTRL[r.run], r.kem, r.sig)].p99_us if r.run in CTRL else np.nan for r in d.itertuples()]
d["dp50_vs_ctrl_us"] = [r.p50_us - base.loc[(CTRL[r.run], r.kem, r.sig)].p50_us if r.run in CTRL else np.nan for r in d.itertuples()]
out_dir = R / "e1d_carga"
d.to_csv(out_dir / "e1d_carga_resumo.csv", index=False)
L = []
for (kem, sig), g in d.groupby(["kem", "sig"], sort=False):
    L.append(f"\n{kem} + {sig}")
    for r in g.itertuples():
        dd = "" if math.isnan(r.dp99_vs_ctrl_us) else f"  Δp50 {r.dp50_vs_ctrl_us:+.0f} µs, Δp99 {r.dp99_vs_ctrl_us:+.0f} µs"
        L.append(f"  {r.run:12s} {r.variante:18s} n={r.n_ok}/{r.n_total} p50 {r.p50_us/1e3:6.2f}  p99 {r.p99_us/1e3:6.2f} "
                 f"[IC {r.ic_lo_us/1e3:.2f}–{r.ic_hi_us/1e3:.2f}; boot {r.boot_lo_us/1e3:.2f}–{r.boot_hi_us/1e3:.2f}] "
                 f"blocos {r.p99_bloco_min_us/1e3:.2f}–{r.p99_bloco_max_us/1e3:.2f}  → {r.veredito_ic} / boot {r.veredito_boot}{dd}")
L.append("\nCumprem 14 ms (IC todo abaixo), por execução:")
for run, g in d[d.variante == "todos"].groupby("run", sort=False):
    L.append(f"  {run}: IC {int((g.veredito_ic == 'cumpre').sum())}/7, bootstrap {int((g.veredito_boot == 'cumpre').sum())}/7")
(out_dir / "e1d_carga_resumo.txt").write_text("\n".join(L) + "\n", encoding="utf-8")
print("\n".join(L))
