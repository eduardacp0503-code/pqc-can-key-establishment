"""e2p_analise.py — E2 com fundo HCRL (100%), desenho pareado e intercalado (14/12/2026).
Entrada: results/e2_mcu/e2p/e2p_trials.csv (tags e2p_{ctl|bg}_b{1..4}, 250 por bloco; ECU1 = ecu1_multi_d5M_uecc)
         results/e2_mcu/e2p/e2p_7f1.log (respostas do gerador: 01 64 = ligou; 00 64 <n lo> <n hi> = desligou, n frames na sessão)
Por combinação: p50/p99 sem e com fundo (n=500 cada), Δp50, Δp99 e Δmédia com IC 95% por bootstrap
(2 000 reamostragens dentro de cada condição); também Δ por par de blocos (b2-b1, b4-b3).
Saída: results/e2_mcu/e2p/e2p_resumo.{csv,txt}
"""
import math, re
from pathlib import Path
import numpy as np, pandas as pd
R = Path(__file__).resolve().parent.parent / "results" / "e2_mcu" / "e2p"
rng = np.random.default_rng(20261214)
t = pd.read_csv(R / "e2p_trials.csv")
t["cond"] = t.tag.str.extract(r"e2p_(ctl|bg)_b")[0]; t["bloco"] = t.tag.str.extract(r"_b(\d)$")[0].astype(int)
p99 = lambda x: np.sort(x)[math.ceil(.99 * len(x)) - 1]
rows = []
for (k, s), g in t.groupby(["kem", "sig"], sort=False):
    c = g[(g.cond == "ctl") & (g.status == "ok")].hs_us.to_numpy(); b = g[(g.cond == "bg") & (g.status == "ok")].hs_us.to_numpy()
    bs = np.array([[np.median(bb) - np.median(cc), p99(bb) - p99(cc), bb.mean() - cc.mean()]
                   for cc, bb in ((rng.choice(c, len(c)), rng.choice(b, len(b))) for _ in range(2000))])
    lo, hi = np.percentile(bs, [2.5, 97.5], axis=0)
    blk = {i: g[(g.bloco == i) & (g.status == "ok")].hs_us for i in (1, 2, 3, 4)}
    rows.append(dict(kem=k, sig=s, n_ctl=len(c), n_bg=len(b), nao_ok=int((g.status != "ok").sum()),
                     p50_ctl=np.median(c) / 1e3, p50_bg=np.median(b) / 1e3, p99_ctl=p99(c) / 1e3, p99_bg=p99(b) / 1e3,
                     d_p50_us=np.median(b) - np.median(c), d_p50_lo=lo[0], d_p50_hi=hi[0],
                     d_p99_us=p99(b) - p99(c), d_p99_lo=lo[1], d_p99_hi=hi[1],
                     d_mean_us=b.mean() - c.mean(), d_mean_lo=lo[2], d_mean_hi=hi[2],
                     d_med_par1_us=blk[2].median() - blk[1].median(), d_med_par2_us=blk[4].median() - blk[3].median(),
                     verify_ctl=g[g.cond == "ctl"].verify_us.median() / 1e3, verify_bg=g[g.cond == "bg"].verify_us.median() / 1e3))
d = pd.DataFrame(rows); d.to_csv(R / "e2p_resumo.csv", index=False)
# taxa do gerador por sessão
ev = []
for l in (R / "e2p_7f1.log").read_text().splitlines():
    m = re.search(r"\((\d+\.\d+)\).*7F1\s+\[8\]\s+(\w\w) 64 (\w\w) (\w\w)", l)
    if m: ev.append((float(m[1]), m[2], int(m[4] + m[3], 16)))
rates, on = [], None
for ts, st, n in ev:
    if st == "01": on = ts
    elif on is not None: rates.append(n / (ts - on)); on = None
L = [f"{'KEM':12s} {'SIG':12s} {'p50 ctl':>8s} {'p50 bg':>8s} {'Δp50 µs [IC95]':>22s} {'p99 ctl':>8s} {'p99 bg':>8s} {'Δp99 µs [IC95]':>22s} {'Δmédia µs [IC95]':>22s} {'Δp50 pares':>14s}"]
for r in d.itertuples():
    L.append(f"{r.kem:12s} {r.sig:12s} {r.p50_ctl:8.2f} {r.p50_bg:8.2f} {r.d_p50_us:+7.0f} [{r.d_p50_lo:+5.0f},{r.d_p50_hi:+5.0f}] "
             f"{r.p99_ctl:8.2f} {r.p99_bg:8.2f} {r.d_p99_us:+7.0f} [{r.d_p99_lo:+5.0f},{r.d_p99_hi:+5.0f}] "
             f"{r.d_mean_us:+7.0f} [{r.d_mean_lo:+5.0f},{r.d_mean_hi:+5.0f}] {r.d_med_par1_us:+6.0f}/{r.d_med_par2_us:+6.0f}")
L.append(f"\nfalhas: {int(d.nao_ok.sum())} de {len(t)}")
L.append(f"Δp50: {d.d_p50_us.min():+.0f} a {d.d_p50_us.max():+.0f} µs; IC exclui 0 em {int(((d.d_p50_lo > 0) | (d.d_p50_hi < 0)).sum())}/23")
L.append(f"Δp99: {d.d_p99_us.min():+.0f} a {d.d_p99_us.max():+.0f} µs; IC exclui 0 em {int(((d.d_p99_lo > 0) | (d.d_p99_hi < 0)).sum())}/23")
L.append(f"Δmédia: {d.d_mean_us.min():+.0f} a {d.d_mean_us.max():+.0f} µs; IC exclui 0 em {int(((d.d_mean_lo > 0) | (d.d_mean_hi < 0)).sum())}/23")
L.append(f"Δp99 relativo ao p99 sem fundo: {(d.d_p99_us / (d.p99_ctl * 1e3) * 100).min():+.2f} a {(d.d_p99_us / (d.p99_ctl * 1e3) * 100).max():+.2f} %")
L.append(f"verify no MCU: Δ mediana {((d.verify_bg - d.verify_ctl) * 1e3).min():+.0f} a {((d.verify_bg - d.verify_ctl) * 1e3).max():+.0f} µs")
L.append(f"gerador: {len(rates)} sessões, {np.min(rates):.0f}–{np.max(rates):.0f} frames/s (mediana {np.median(rates):.0f})")
(R / "e2p_resumo.txt").write_text("\n".join(L) + "\n", encoding="utf-8")
