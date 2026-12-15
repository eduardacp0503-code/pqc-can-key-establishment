"""e1d_analise.py — E1, combinações decisivas com 10^4 handshakes (sweep_e1_decisivas.sh), 30/11/2026.

Critério da proposta (notas/decisoes.md, 03/11): IC do p99 de >= 10^4 handshakes abaixo de 14 ms
(a 1/5 Mbit/s; a versão com tráfego de fundo é outra tag).
IC 95% do p99 sem supor distribuição (estatística de ordem): postos n*p -/+ 1,96*sqrt(n*p*(1-p)),
arredondados para fora. Também: blocos de 1 000 (10 por combinação) para ver a variação entre execuções.

Entrada: results/e1_fisico/e1d/e1d_trials.csv (tags <tag>_bNN)
Saída:   results/e1_fisico/e1d/e1d_resumo.csv e e1d_resumo.txt
"""
import math
import sys
from pathlib import Path
import numpy as np
import pandas as pd

R = Path(__file__).resolve().parent.parent / "results" / "e1_fisico" / "e1d"
LIM_US = 14000

t = pd.read_csv(R / "e1d_trials.csv")
# 06/12: e1d_bg = COM tráfego de fundo HCRL do V1 (bg_fw); e1d_ctl = controle, V1 no barramento mas parado
for extra in ("e1d_ctl_trials.csv", "e1d_bg_trials.csv"):
    if (R / extra).exists():
        t = pd.concat([t, pd.read_csv(R / extra)], ignore_index=True)
t["run"] = t.tag.str.replace(r"_b\d+$", "", regex=True)
t["bloco"] = t.tag.str.extract(r"_b(\d+)$")[0].astype(int)
rows, out = [], []
for (run, kem, sig), g in t.groupby(["run", "kem", "sig"], sort=False):
    ok = np.sort(g[g.status == "ok"].hs_us.to_numpy())
    n = len(ok)
    p = 0.99
    lo_r = max(1, math.floor(n * p - 1.96 * math.sqrt(n * p * (1 - p))))
    hi_r = min(n, math.ceil(n * p + 1.96 * math.sqrt(n * p * (1 - p))) + 1)
    p99 = ok[math.ceil(n * p) - 1]
    bl = g[g.status == "ok"].groupby("bloco").hs_us.quantile(0.99)
    rows.append(dict(run=run, kem=kem, sig=sig, n_total=len(g), n_ok=n,
                     status_nao_ok=int((g.status != "ok").sum()),
                     p50_us=float(np.median(ok)), p99_us=float(p99),
                     p99_ic95_lo_us=float(ok[lo_r - 1]), p99_ic95_hi_us=float(ok[hi_r - 1]),
                     max_us=float(ok[-1]), p99_blocos_min_us=float(bl.min()), p99_blocos_max_us=float(bl.max()),
                     cumpre_14ms=bool(ok[hi_r - 1] < LIM_US), acima_14ms=bool(ok[lo_r - 1] > LIM_US)))
d = pd.DataFrame(rows)
d.to_csv(R / "e1d_resumo.csv", index=False)
for r in d.itertuples():
    veredito = "CUMPRE (IC todo < 14 ms)" if r.cumpre_14ms else ("NÃO CUMPRE (IC todo > 14 ms)" if r.acima_14ms else "INDEFINIDO (IC cruza 14 ms)")
    out.append(f"{r.run} {r.kem} + {r.sig}: n={r.n_ok}/{r.n_total}, p50 {r.p50_us/1000:.2f} ms, "
               f"p99 {r.p99_us/1000:.2f} ms [IC95 {r.p99_ic95_lo_us/1000:.2f}–{r.p99_ic95_hi_us/1000:.2f}], "
               f"max {r.max_us/1000:.2f} ms, p99 por bloco {r.p99_blocos_min_us/1000:.2f}–{r.p99_blocos_max_us/1000:.2f} → {veredito}")
(R / "e1d_resumo.txt").write_text("\n".join(out) + "\n", encoding="utf-8")
print("\n".join(out))
