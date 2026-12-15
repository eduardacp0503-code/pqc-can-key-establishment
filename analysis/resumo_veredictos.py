"""Resumo dos veredictos das bancadas físicas no mesmo critério (p99 contra 14, 20 e 100 ms).
Entradas: results/e1_fisico/e1_trials.csv (tag e1_fd_1_5), results/e1_fisico/e1v2/e1v2.csv,
results/e3_mcu_mcu/Os/e3_*.csv e results/e3_mcu_mcu/e3_ML-KEM-*_Falcon-*.csv (E3 v1),
results/e3_mcu_mcu/e3v2/e3v2_{mldsa,ecc,falcon}.csv. E2: p99 da Tabela tab:mcu (micro-ecc),
transcrito abaixo de results/e2_mcu (ver fisico_resultados.tex).
Saída: results/resumo_veredictos.txt
"""
import glob
from pathlib import Path
import numpy as np, pandas as pd
R = Path(__file__).resolve().parent.parent / "results"
def p99(x): return np.percentile(np.asarray(x, float), 99) / 1e3
def counts(vals): v = np.array(vals); return [len(v), int((v < 14).sum()), int((v < 20).sum()), int((v < 100).sum()), v.min(), v.max()]
rows = []
t = pd.read_csv(R / "e1_fisico" / "e1_trials.csv"); t = t[(t.tag == "e1_fd_1_5") & (t.status == "ok")]
rows.append(("E1 v1 (A53/A53), handshake", counts([p99(g.hs_us) for _, g in t.groupby(["kem", "sig"])])))
t = pd.read_csv(R / "e1_fisico" / "e1v2" / "e1v2.csv"); t = t[t.status == "ok"]
rows.append(("E1 v2, full", counts([p99(g.t_full_us) for _, g in t.groupby(["kem", "sig"])])))
rows.append(("E1 v2, critical path", counts([p99(g.t_crit_us) for _, g in t.groupby(["kem", "sig"])])))
e2 = [18.83, 26.43, 45.69, 69.93, 111.27, 26.34, 88.19, 24.22, 31.86, 51.07, 75.41, 116.64, 31.55, 93.35,
      31.49, 39.09, 58.47, 82.74, 124.07, 38.81, 100.62, 27.39, 35.01, 54.29, 78.57, 119.86, 35.52, 97.04]
rows.append(("E2 (M4/A53), handshake [tab:mcu]", counts(e2)))
fs = [f for f in sorted(glob.glob(str(R / "e3_mcu_mcu" / "Os" / "e3_*.csv"))) if "resumo" not in f] + sorted(glob.glob(str(R / "e3_mcu_mcu" / "e3_ML-KEM-*_Falcon-*.csv")))
v = []
for f in fs:
    t = pd.read_csv(f); v.append(p99(t[t.status == "ok"].hs_us))
rows.append(("E3 v1 (M4/M0+), handshake", counts(v)))
t = pd.concat([pd.read_csv(R / "e3_mcu_mcu" / "e3v2" / f"e3v2_{k}.csv") for k in ("mldsa", "ecc", "falcon")]); t = t[t.status == "ok"]
rows.append(("E3 v2, full", counts([p99(g.t_full_us) for _, g in t.groupby(["kem", "sig"])])))
rows.append(("E3 v2, critical path", counts([p99(g.t_crit_us) for _, g in t.groupby(["kem", "sig"])])))
L = ["bancada | n | p99<14 | p99<20 | p99<100 | p99 min | p99 max"]
L += [f"{a} | {n} | {c14} | {c20} | {c100} | {mn:.2f} | {mx:.2f}" for a, (n, c14, c20, c100, mn, mx) in rows]
(R / "resumo_veredictos.txt").write_text("\n".join(L) + "\n", encoding="utf-8"); print("\n".join(L))
