"""m1_p99_por_execucao.py — 22/12/2026.
p99 por execução (bloco de 1 000 handshakes), posto mais próximo (nearest rank = ceil(0,99 n)-ésimo valor),
faixa min–max por combinação, e bootstrap sobre as execuções (2 000 reamostragens, IC percentil 95%).
Entradas: results/e1_fisico/e1d/*.csv e results/e1_fisico/e1d_carga/*.csv (tags <tag>_bNN).
Saídas: analysis/csv/m1_p99_por_execucao.csv (uma linha por sessão x combinação)
        analysis/csv/m1_variacao_entre_dias.csv
"""
import math
from pathlib import Path
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
R = ROOT / "results" / "e1_fisico"
OUT = ROOT / "analysis" / "csv"
LIM = 14000
RUNS = [("idle_30/11", R/"e1d"/"e1d_trials.csv"), ("ctl_06/12", R/"e1d"/"e1d_ctl_trials.csv"),
        ("bg1x_06/12", R/"e1d"/"e1d_bg_trials.csv"), ("ctl_13/12", R/"e1d_carga"/"e1d_ctl2_trials.csv"),
        ("bg2x_13/12", R/"e1d_carga"/"e1d_bg200_trials.csv"), ("bg2.5x_13/12", R/"e1d_carga"/"e1d_bg250_trials.csv")]
rng = np.random.default_rng(20261222)


def nr(x, p=0.99):
    x = np.sort(np.asarray(x)); return x[math.ceil(len(x) * p) - 1]


def ci_os(x, plus1=True):
    # plus1=True: convenção de e1d_analise.py (n = 10^4; tab:decisive). plus1=False: convenção dos RESUMO.md de 21/12/2026 (n = 4 000; postos 3947 e 3973)
    x = np.sort(x); n = len(x); p = 0.99
    lo = max(1, math.floor(n*p - 1.96*math.sqrt(n*p*(1-p))))
    hi = min(n, math.ceil(n*p + 1.96*math.sqrt(n*p*(1-p))) + (1 if plus1 else 0))
    return x[lo-1], x[hi-1]


rows = []
for run, f in RUNS:
    t = pd.read_csv(f)
    t["bloco"] = t.tag.str.extract(r"_b(\d+)$")[0].astype(int)
    for (kem, sig), g in t.groupby(["kem", "sig"], sort=False):
        ok = g[g.status == "ok"]
        blocks = [b.hs_us.to_numpy() for _, b in ok.groupby("bloco")]
        per = np.array([nr(b) for b in blocks])
        x = ok.hs_us.to_numpy()
        lo, hi = ci_os(x)
        k = len(blocks)
        bs = np.array([nr(np.concatenate([blocks[i] for i in rng.integers(0, k, k)])) for _ in range(2000)])
        blo, bhi = np.quantile(bs, [0.025, 0.975])
        v = lambda a, b: "cumpre" if b < LIM else ("nao cumpre" if a > LIM else "indefinido")
        rows.append(dict(sessao=run, kem=kem, sig=sig, n_ok=len(x), n_runs=k, p99_us=nr(x),
                         ic_os_lo_us=lo, ic_os_hi_us=hi, run_p99_min_us=per.min(), run_p99_max_us=per.max(),
                         run_p99_amplitude_us=per.max()-per.min(), boot_lo_us=blo, boot_hi_us=bhi,
                         veredito_ic=v(lo, hi), veredito_boot=v(blo, bhi)))
d = pd.DataFrame(rows)
d.to_csv(OUT / "m1_p99_por_execucao.csv", index=False)
print(d.groupby("sessao", sort=False).apply(lambda g: pd.Series(dict(
    n=len(g), concordam=int((g.veredito_ic == g.veredito_boot).sum()),
    run_amp_max_ms=g.run_p99_amplitude_us.max()/1e3, run_amp_med_ms=g.run_p99_amplitude_us.median()/1e3,
    ic_larg_max_ms=((g.ic_os_hi_us-g.ic_os_lo_us).max())/1e3, boot_larg_max_ms=((g.boot_hi_us-g.boot_lo_us).max())/1e3))).to_string())
# variação entre dias
P = d.pivot(index=["kem", "sig"], columns="sessao", values="p99_us")
var = pd.DataFrame({"idle_vs_ctl06_us": P["ctl_06/12"]-P["idle_30/11"], "ctl13_vs_ctl06_us": P["ctl_13/12"]-P["ctl_06/12"]})
var["ic_larg_idle_us"] = (d[d.sessao=="idle_30/11"].set_index(["kem","sig"]).eval("ic_os_hi_us-ic_os_lo_us"))
var["ic_larg_ctl06_us"] = (d[d.sessao=="ctl_06/12"].set_index(["kem","sig"]).eval("ic_os_hi_us-ic_os_lo_us"))
var["ic_larg_ctl13_us"] = (d[d.sessao=="ctl_13/12"].set_index(["kem","sig"]).eval("ic_os_hi_us-ic_os_lo_us"))
var.to_csv(OUT / "m1_variacao_entre_dias.csv")
print(var.round(0).to_string())
print(d.round(0).to_string())

# ---- reteste de 21/12 (e1lr2_*) e condição "alta" do lowprio (e1lp_hi) contra a tab:decisive ----
rows2 = []
ref = d.set_index(["sessao", "kem", "sig"])
def cells(path, tagpat, label, refsess):
    t = pd.read_csv(path); t = t[t.status == "ok"]
    for tag_prefix, sess_ref in refsess:
        g0 = t[t.tag.str.startswith(tag_prefix)]
        for (k, s), g in g0.groupby(["kem", "sig"], sort=False):
            x = g.hs_us.to_numpy(); lo, hi = ci_os(x, plus1=False); p = nr(x)
            rr = ref.loc[(sess_ref, k, s)] if sess_ref else None
            rows2.append(dict(sessao=label, cond=tag_prefix, kem=k, sig=s, n=len(x), p99_us=p, ic_lo_us=lo, ic_hi_us=hi,
                              ref_sessao=sess_ref, ref_p99_us=None if rr is None else rr.p99_us,
                              dif_us=None if rr is None else p - rr.p99_us))
cells(R/"load_recheck_2026-12-21"/"e1lr_trials.csv", None, "recheck_21/12", [("e1lr2_1x_", "bg1x_06/12"), ("e1lr2_2x_", "bg2x_13/12")])
cells(R/"lowprio_2026-12-21"/"e1lp_trials.csv", None, "lowprio_21/12", [("e1lp_hi_", "bg1x_06/12"), ("e1lp_lo_", None)])
d2 = pd.DataFrame(rows2); d2.to_csv(OUT / "m1_reteste_21_12.csv", index=False)
print(d2.round(0).to_string())
