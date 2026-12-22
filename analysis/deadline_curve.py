"""deadline_curve.py -- viabilidade por deadline no barramento CAN FD fisico (E1, E2, E3), 21/12/2026.

Substitui os vereditos fixos de 14 ms por: para cada combinacao medida, o menor deadline que ela cumpre =
limite superior U do IC 95% (sem supor distribuicao, por estatistica de ordem) do percentil 99 -- a regra do
artigo (fisico_setup.tex, "Decision threshold and statistics"). Depois, a curva "no de combinacoes com U <= D"
em funcao do deadline D (0..130 ms), por par de nos.

IC exato (binomial), p = 0.99, n = no de handshakes:
  U = X_(u), u = menor posto com P(Bin(n, p) <= u-1) >= 0.975; se u > n, U nao e identificavel (reporta-se o max).
  L = X_(l), l = maior posto com P(Bin(n, p) <= l-1) <= 0.025; se nao existe, L nao e identificavel.
  Cobertura: P(X_(l) <= xi_0.99 <= X_(u)) >= 0.975 - 0.025 = 0.95.
  (Os scripts e1d_analise.py / e1d_carga_analise.py usaram a aproximacao normal dos postos; aqui os dois sao
  impressos para comparacao.)
Falhas (status != ok): contadas a parte; U e calculado (a) so com os ok e (b) com as falhas como +infinito
(n = total).
Percentis: nearest-rank (posto ceil(p n)), como em analise_f1.py, e2fast_analise.py e e3_os_resumo.py; para a
validacao tambem o percentil interpolado do numpy (np.median / np.percentile), usado por e2_analise.py,
e2ec_analise.py e e2fn_analise.py.

VALIDACAO PRIMEIRO: le as tabelas do artigo (analysis/paper_tables.tex; so leitura) e confere
p50/p99/max impressos contra os CSVs brutos. Uma tabela com divergencia NAO entra nas curvas (o script para
aquela tabela e avisa).

Entradas (Research - uOttawa/results/, so leitura):
  E1: e1_fisico/e1_trials.csv (tags e1_fd_1_5, e1_fd_1_2; n=500)
      e1_fisico/e1d/e1d_trials.csv, e1d_ctl_trials.csv, e1d_bg_trials.csv (n=10^4, 30/11 e 06/12)
      e1_fisico/e1d_carga/e1d_ctl2_trials.csv, e1d_bg200_trials.csv, e1d_bg250_trials.csv (13/12)
  E2: e2_mcu/e2bg_trials.csv (tag e2_ctl_fd_1_5: ML-DSA, m4fstack), e2fn_trials.csv (e2fn_ctl_fd_1_5: Falcon),
      e2uc_trials.csv (e2uc_ctl/e2uc2_ctl: micro-ecc), e2ec_trials.csv (e2ec_ctl/e2ec2_ctl: Mbed TLS),
      e2fast_trials.csv (I1 = fast, I2 = fast + CCM, I3 = sem cache, I1ecc, controles),
      e2fnm4_trials.csv (e2fnm4_F1_fd_1_5 = fast + CCM + Falcon-512 asm; e2fnm4_I2ctl_fd_1_5 = controle)
  E3: e3_mcu_mcu/Os/e3_*.csv (n=300) e e3_mcu_mcu/e3_ML-KEM-*_Falcon-*.csv (n=100)
Saidas:
  analysis/csv/deadline_bounds.csv  (uma linha por par/imagem/condicao/combinacao)
  analysis/csv/deadline_curve.csv   (pontos de degrau de cada curva, D = 0..130 ms)
  analysis/csv/deadline_validacao.csv (cada numero das tabelas do artigo x recalculado)
  results/deadline_curve/fig_deadline_curve.tex (tikzpicture pgfplots; coordenadas embutidas)
Uso:  python analysis/deadline_curve.py   (pandas + numpy + math; sem scipy)
"""
import glob
import math
import re
from decimal import Decimal, ROUND_HALF_EVEN, ROUND_HALF_UP
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
UO = HERE.parent
RES = UO / "results"
OUT = HERE / "csv"
TEX = HERE / "paper_tables.tex"
FIG = RES / "deadline_curve" / "fig_deadline_curve.tex"; FIG.parent.mkdir(parents=True, exist_ok=True)
P = 0.99
DMAX = 130.0
INF = float("inf")


# --------------------------------------------------------------------------------------------- estatistica
def binom_cdf(n, p=P):
    """cdf[k] = P(Bin(n,p) <= k), k = 0..n (log-pmf via lgamma; soma em ordem crescente de k)."""
    k = np.arange(n + 1)
    lg = np.array([math.lgamma(i + 1) for i in range(n + 1)])
    logpmf = lg[n] - lg - lg[::-1] + k * math.log(p) + (n - k) * math.log1p(-p)
    return np.cumsum(np.exp(logpmf))


_RANKS = {}


def ranks(n):
    """(l, u) postos 1-based exatos; None quando nao identificavel."""
    if n not in _RANKS:
        c = binom_cdf(n)                       # c[j] = P(Bin <= j); P(Bin <= r-1) = c[r-1]
        u = next((r for r in range(1, n + 1) if c[r - 1] >= 0.975), None)
        ls = [r for r in range(1, n + 1) if c[r - 1] <= 0.025]
        _RANKS[n] = (ls[-1] if ls else None, u)
    return _RANKS[n]


def ranks_normal(n):
    """Postos da aproximacao normal usada em e1d_analise.py / e1d_carga_analise.py (para comparar)."""
    lo = max(1, math.floor(n * P - 1.96 * math.sqrt(n * P * (1 - P))))
    hi = min(n, math.ceil(n * P + 1.96 * math.sqrt(n * P * (1 - P))) + 1)
    return lo, hi


def nr(x, p):
    """nearest-rank: X_(ceil(p n)); x ja ordenado."""
    return float(x[max(math.ceil(p * len(x)) - 1, 0)])


def stats(ok_us, n_fail):
    x = np.sort(np.asarray(ok_us, dtype=float))
    n = len(x)
    l, u = ranks(n)
    r = dict(n_ok=n, p50_ms=nr(x, .5) / 1e3, p50_numpy_ms=float(np.median(x)) / 1e3, p99_ms=nr(x, P) / 1e3,
             p99_numpy_ms=float(np.percentile(x, 99)) / 1e3, max_ms=x[-1] / 1e3,
             l_rank=l, u_rank=u, L_ms=x[l - 1] / 1e3 if l else np.nan, U_ms=x[u - 1] / 1e3 if u else np.nan,
             U_identifiable=u is not None, L_identifiable=l is not None)
    lo, hi = ranks_normal(n)
    r.update(l_rank_normal=lo, u_rank_normal=hi, L_normal_ms=x[lo - 1] / 1e3, U_normal_ms=x[hi - 1] / 1e3)
    r["U_or_max_ms"] = r["U_ms"] if u else r["max_ms"]
    # falhas como +infinito (n = total)
    xi = np.concatenate([x, np.full(n_fail, INF)])
    ni = len(xi)
    li, ui = ranks(ni)
    r.update(n_total=ni, u_rank_inf=ui, l_rank_inf=li, p99_inf_ms=nr(xi, P) / 1e3, max_inf_ms=xi[-1] / 1e3,
             U_inf_ms=xi[ui - 1] / 1e3 if ui else np.nan, L_inf_ms=xi[li - 1] / 1e3 if li else np.nan)
    r["U_or_max_inf_ms"] = r["U_inf_ms"] if ui else r["max_inf_ms"]
    return r


# --------------------------------------------------------------------------------------------- dados
def rd(rel):
    return pd.read_csv(RES / rel)


groups = []   # dicts: pair, image, condition, rate, source, tag, kem, sig, ok_us, n_fail, fail_kinds


def add(pair, image, condition, rate, source, df, tagname=None):
    for (k, s), g in df.groupby(["kem", "sig"], sort=False):
        bad = g[g.status != "ok"]
        groups.append(dict(pair=pair, image=image, condition=condition, rate=rate, source=source,
                           tag=tagname or ";".join(sorted(g.tag.str.replace(r"_b\d+$", "", regex=True).unique())),
                           kem=k, sig=s, ok_us=g[g.status == "ok"].hs_us.to_numpy(), n_fail=len(bad),
                           fail_kinds=";".join(f"{a}={b}" for a, b in bad.status.value_counts().items())))


# E1, matriz de 32 combinacoes, n = 500
e1 = rd("e1_fisico/e1_trials.csv")
for rate in ("1/5", "1/2"):
    tag = f"e1_fd_{rate.replace('/', '_')}"
    add("E1", "A53 Linux (liboqs + OpenSSL)", "idle, n=500", rate, "e1_fisico/e1_trials.csv", e1[e1.tag == tag])
# E1, 7 decisivas, n = 10^4
E1D = [("idle (30/11), n=1e4", "e1_fisico/e1d/e1d_trials.csv"),
       ("control (06/12)", "e1_fisico/e1d/e1d_ctl_trials.csv"),
       ("bg 1x (06/12)", "e1_fisico/e1d/e1d_bg_trials.csv"),
       ("control (13/12)", "e1_fisico/e1d_carga/e1d_ctl2_trials.csv"),
       ("bg 2x (13/12)", "e1_fisico/e1d_carga/e1d_bg200_trials.csv"),
       ("bg 2.5x (13/12)", "e1_fisico/e1d_carga/e1d_bg250_trials.csv")]
for cond, f in E1D:
    add("E1", "A53 Linux (liboqs + OpenSSL)", cond, "1/5", f, rd(f))

# E2 (ECU1 = STM32G431), 1/5 Mbit/s, barramento ocioso
LOW = "lowest memory (m4fstack, PQClean Falcon, micro-ecc)"
b = rd("e2_mcu/e2bg_trials.csv"); add("E2", LOW, "idle, n=500", "1/5", "e2_mcu/e2bg_trials.csv", b[b.tag == "e2_ctl_fd_1_5"])
f = rd("e2_mcu/e2fn_trials.csv"); add("E2", LOW, "idle, n=500", "1/5", "e2_mcu/e2fn_trials.csv", f[f.tag == "e2fn_ctl_fd_1_5"])
u = rd("e2_mcu/e2uc_trials.csv"); add("E2", LOW, "idle, n=500", "1/5", "e2_mcu/e2uc_trials.csv",
                                     u[u.tag.isin(["e2uc_ctl_fd_1_5", "e2uc2_ctl_fd_1_5"])])
m = rd("e2_mcu/e2ec_trials.csv"); add("E2", "lowest memory, Mbed TLS", "idle, n=500", "1/5", "e2_mcu/e2ec_trials.csv",
                                     m[m.tag.isin(["e2ec_ctl_fd_1_5", "e2ec2_ctl_fd_1_5"])])
fa = rd("e2_mcu/e2fast_trials.csv")
FAST = {"e2fast_I1_fd_1_5": "fast", "e2fast_I2_fd_1_5": "fast + CCM",
        "e2fast_I3_fd_1_5": "fast, no prefetch/caches (not in a table)",
        "e2fast_I1ecc_fd_1_5": "fast, ECC (not in a table)",
        "e2fast_CTRL_fd_1_5": "lowest memory, control 16/12", "e2fast_CTRLecc_fd_1_5": "lowest memory, control 16/12"}
for tag, img in FAST.items():
    g = fa[fa.tag == tag]
    add("E2", img, f"idle, n={g.groupby(['kem', 'sig']).size().iloc[0]}", "1/5", "e2_mcu/e2fast_trials.csv", g)
fm = rd("e2_mcu/e2fnm4_trials.csv")
add("E2", "fast + CCM + asm Falcon-512", "idle, n=500", "1/5", "e2_mcu/e2fnm4_trials.csv", fm[fm.tag == "e2fnm4_F1_fd_1_5"])
add("E2", "fast + CCM, control 21/12", "idle, n=500", "1/5", "e2_mcu/e2fnm4_trials.csv", fm[fm.tag == "e2fnm4_I2ctl_fd_1_5"])

# E3 (ECU1 = G431, ECU2 = G0B1), -Os
e3f = sorted(glob.glob(str(RES / "e3_mcu_mcu" / "Os" / "e3_*.csv"))) + \
    sorted(glob.glob(str(RES / "e3_mcu_mcu" / "e3_ML-KEM-*_Falcon-*.csv")))
for fpath in [x for x in e3f if "resumo" not in Path(x).name]:
    t = pd.read_csv(fpath)
    add("E3", "ECU2 -Os (PQClean, micro-ecc)", f"idle, n={len(t)}", "1/5",
        Path(fpath).relative_to(RES).as_posix(), t)

rows = []
for gdef in groups:
    r = {k: v for k, v in gdef.items() if k != "ok_us"}
    r.update(stats(gdef["ok_us"], gdef["n_fail"]))
    rows.append(r)
B = pd.DataFrame(rows)


def sel(pair, image=None, condition=None, rate="1/5"):
    q = (B.pair == pair) & (B.rate == rate)
    if image is not None:
        q &= B.image == image
    if condition is not None:
        q &= B.condition == condition
    return B[q]


# --------------------------------------------------------------------------------------------- validacao
tex = TEX.read_text(encoding="utf-8")


def table_rows(label):
    i = tex.index(f"\\label{{{label}}}")
    body = tex[i:tex.index("\\end{tabular}", i)]
    lines = [ln.strip() for ln in body.splitlines() if "&" in ln and ln.strip().endswith("\\\\")]
    out, kem = [], None
    for ln in lines[1:]:                                   # 1a linha = cabecalho
        cells = [c.strip() for c in ln[:-2].split("&")]
        if cells[0]:
            kem = cells[0]
        out.append([kem] + cells[1:])
    return out


NUM = re.compile(r"-?\d+(?:\\,\d+)*(?:\.\d+)?")


def nums(cell):
    return [Decimal(s.replace("\\,", "")) for s in NUM.findall(cell)]


def rounded(ms, mode):
    return (Decimal(str(round(float(ms) * 1000, 1))) / 1000).quantize(Decimal("0.01"), rounding=mode)


V = []


def check(table, kem, sig, cond, what, printed, cands):
    """cands: {definicao: valor_ms}. Bate se o impresso = arredondamento de alguma definicao a 2 casas: half-up,
    half-even ou o f"{x:.2f}" do Python sobre o float (valores x.xx5 em us/1e3 caem para baixo no binario, e.g.
    14.155 -> '14.15'; e assim que os scripts de resumo imprimiram)."""
    hit = [d for d, v in cands.items() if v == v and printed in
           (rounded(v, ROUND_HALF_UP), rounded(v, ROUND_HALF_EVEN), Decimal(f"{float(v):.2f}"))]
    V.append(dict(table=table, kem=kem, sig=sig, condition=cond, stat=what, printed=float(printed),
                  **{f"calc_{d}": round(v, 4) for d, v in cands.items()}, match=bool(hit), matched_by=";".join(hit)))


def row_of(df, kem, sig):
    r = df[(df.kem == kem) & (df.sig == sig)]
    assert len(r) == 1, (kem, sig, len(r))
    return r.iloc[0]


# tab:phys_matrix (E1, 1/5, n=500)
for kem, sig, fr, p50, p99, mx, pred in table_rows("tab:phys_matrix"):
    r = row_of(sel("E1", condition="idle, n=500"), kem, sig)
    check("tab:phys_matrix", kem, sig, "idle n=500", "p50", nums(p50)[0], {"nearest": r.p50_ms, "numpy": r.p50_numpy_ms})
    check("tab:phys_matrix", kem, sig, "idle n=500", "p99", nums(p99)[0], {"nearest": r.p99_ms, "numpy": r.p99_numpy_ms})
    check("tab:phys_matrix", kem, sig, "idle n=500", "max", nums(mx)[0], {"max": r.max_ms})
# tab:decisive
DEC_COLS = ["idle (30/11), n=1e4", "control (06/12)", "bg 1x (06/12)", "bg 2x (13/12)", "bg 2.5x (13/12)"]
for kem, *cells in table_rows("tab:decisive"):
    kk, ss = [x.strip() for x in kem.split(" + ")]
    for cond, cell in zip(DEC_COLS, cells):
        r = row_of(sel("E1", condition=cond), kk, ss)
        v = nums(cell)
        check("tab:decisive", kk, ss, cond, "p99", v[0], {"nearest": r.p99_ms, "numpy": r.p99_numpy_ms})
        if len(v) == 3:
            check("tab:decisive", kk, ss, cond, "CI lo", v[1], {"normal_rank": r.L_normal_ms, "exact": r.L_ms})
            check("tab:decisive", kk, ss, cond, "CI hi", v[2], {"normal_rank": r.U_normal_ms, "exact": r.U_ms})
# tab:mcu (E2, menor memoria; parenteses = Mbed TLS, mediana)
for kem, sig, p50, p99, ver, enc in table_rows("tab:mcu"):
    r = row_of(sel("E2", image=LOW), kem, sig)
    v = nums(p50)
    check("tab:mcu", kem, sig, "micro-ecc/pqm4", "p50", v[0], {"nearest": r.p50_ms, "numpy": r.p50_numpy_ms})
    check("tab:mcu", kem, sig, "micro-ecc/pqm4", "p99", nums(p99)[0], {"nearest": r.p99_ms, "numpy": r.p99_numpy_ms})
    if len(v) == 2:
        rm = row_of(sel("E2", image="lowest memory, Mbed TLS"), kem, sig)
        check("tab:mcu", kem, sig, "Mbed TLS", "p50", v[1], {"nearest": rm.p50_ms, "numpy": rm.p50_numpy_ms})
# tab:mcufast
FCOLS = [LOW, "fast", "fast + CCM", "fast + CCM + asm Falcon-512"]
for kem, sig, *cells in table_rows("tab:mcufast"):
    for img, cell in zip(FCOLS, cells):
        v = nums(cell)
        if not v:
            continue
        r = row_of(sel("E2", image=img), kem, sig)
        check("tab:mcufast", kem, sig, img, "p50", v[0], {"nearest": r.p50_ms, "numpy": r.p50_numpy_ms})
        check("tab:mcufast", kem, sig, img, "p99", v[1], {"nearest": r.p99_ms, "numpy": r.p99_numpy_ms})
# tab:e3
for kem, sig, p50, p99, *_ in table_rows("tab:e3"):
    r = row_of(sel("E3"), kem, sig)
    check("tab:e3", kem, sig, "-Os", "p50", nums(p50)[0], {"nearest": r.p50_ms, "numpy": r.p50_numpy_ms})
    check("tab:e3", kem, sig, "-Os", "p99", nums(p99)[0], {"nearest": r.p99_ms, "numpy": r.p99_numpy_ms})

VD = pd.DataFrame(V)
VD.to_csv(OUT / "deadline_validacao.csv", index=False)
print("=== VALIDACAO (fonte: analysis/paper_tables.tex x CSVs brutos)")
tab_ok = {}
for t, g in VD.groupby("table", sort=False):
    bad = g[~g.match]
    tab_ok[t] = bad.empty
    defs = g.matched_by.str.split(";").explode().value_counts().to_dict()
    print(f"{t}: {g.match.sum()}/{len(g)} numeros reproduzidos; definicoes que batem: {defs}")
    for x in bad.itertuples():
        print(f"   DIVERGE {x.kem} + {x.sig} [{x.condition}] {x.stat}: impresso {x.printed} | "
              + ", ".join(f"{c[5:]}={getattr(x, c):.3f}" for c in VD.columns if c.startswith("calc_") and getattr(x, c) == getattr(x, c)))
    only_np = g[(g.matched_by == "numpy")]
    for x in only_np.itertuples():
        print(f"   so numpy (nao nearest-rank): {x.kem} + {x.sig} [{x.condition}] {x.stat} impresso {x.printed}")
# contagens do texto (p99 pontual, n=500)
for rate, c14, c20 in (("1/5", 19, 28), ("1/2", 5, 11)):
    d = sel("E1", condition="idle, n=500", rate=rate)
    a, b2 = int((d.p99_ms < 14).sum()), int((d.p99_ms < 20).sum())
    print(f"E1 {rate}, p99 pontual (n=500): <14 ms {a}/32 (artigo {c14}), <20 ms {b2}/32 (artigo {c20})"
          + ("" if (a, b2) == (c14, c20) else "  <-- DIVERGE"))

# --------------------------------------------------------------------------------------------- curvas
TABLE_OF = {"E1 idle": ["tab:phys_matrix", "tab:decisive"], "E1 bg": ["tab:decisive"], "E2 best": ["tab:mcu", "tab:mcufast"],
            "E2 low": ["tab:mcu"], "E3": ["tab:e3"]}


def curve_set(name):
    """DataFrame com (kem, sig, U usado, U com falhas = inf, origem)."""
    if name == "E1 idle 1/5":
        base = sel("E1", condition="idle, n=500")             # n=500; substitui as 7 decisivas pelo n=10^4
        dec = sel("E1", condition="idle (30/11), n=1e4")
        keep = ~(base.kem + "|" + base.sig).isin(dec.kem + "|" + dec.sig)
        out = pd.concat([base[keep], dec])
        assert len(out) == 32
        return out
    if name == "E1 idle 1/2":
        return sel("E1", condition="idle, n=500", rate="1/2")
    if name.startswith("E1 bg"):
        return sel("E1", condition={"E1 bg 1x (decisive 7)": "bg 1x (06/12)", "E1 bg 2x (decisive 7)": "bg 2x (13/12)",
                                    "E1 bg 2.5x (decisive 7)": "bg 2.5x (13/12)"}[name])
    if name == "E1 idle (decisive 7)":
        return sel("E1", condition="idle (30/11), n=1e4")
    if name == "E2 lowest memory":
        return sel("E2", image=LOW)
    if name == "E2 best image":
        c = B[(B.pair == "E2") & B.image.isin(FCOLS)]
        return c.loc[c.groupby(["kem", "sig"]).U_or_max_ms.idxmin()]
    if name == "E3":
        return sel("E3")
    raise KeyError(name)


CURVES = ["E1 idle 1/5", "E1 idle (decisive 7)", "E1 bg 1x (decisive 7)", "E1 bg 2x (decisive 7)", "E1 bg 2.5x (decisive 7)",
          "E1 idle 1/2", "E2 best image", "E2 lowest memory", "E3"]
NEEDS = {"E1 idle 1/5": ["tab:phys_matrix", "tab:decisive"], "E1 idle (decisive 7)": ["tab:decisive"],
         "E1 bg 1x (decisive 7)": ["tab:decisive"], "E1 bg 2x (decisive 7)": ["tab:decisive"],
         "E1 bg 2.5x (decisive 7)": ["tab:decisive"], "E1 idle 1/2": [],
         "E2 best image": ["tab:mcu", "tab:mcufast"], "E2 lowest memory": ["tab:mcu"], "E3": ["tab:e3"]}
B["in_curves"] = ""
crow, summary = [], []
for name in CURVES:
    if not all(tab_ok.get(t, False) for t in NEEDS[name]):
        print(f"!! curva '{name}' NAO calculada: tabela de origem nao reproduzida ({NEEDS[name]})")
        continue
    c = curve_set(name).copy()
    for idx in c.index:
        if idx in B.index and name not in B.at[idx, "in_curves"]:
            B.at[idx, "in_curves"] = (B.at[idx, "in_curves"] + "|" + name).strip("|")
    for fmode, col in (("excluded", "U_or_max_ms"), ("as_inf", "U_or_max_inf_ms")):
        vals = c[col].to_numpy()
        labels = (c.kem + " + " + c.sig).to_numpy()
        pts = [(0.0, 0, "")]
        for d in sorted(set(v for v in vals if v <= DMAX)):
            pts.append((d, int((vals <= d).sum()), ";".join(sorted(labels[vals == d]))))
        pts.append((DMAX, int((vals <= DMAX).sum()), ""))
        nid = int((~c.U_identifiable).sum())
        for d, k, who in pts:
            crow.append(dict(curve=name, failures=fmode, D_ms=round(d, 3), count=k, n_combos=len(c), entering=who,
                             n_U_not_identifiable=nid))
        finite = vals[np.isfinite(vals)]
        summary.append(dict(curve=name, failures=fmode, n=len(c), at14=int((vals <= 14).sum()), at20=int((vals <= 20).sum()),
                            at130=int((vals <= DMAX).sum()), D_all=float(vals.max()) if np.isfinite(vals).all() else INF,
                            D_first=float(finite.min()) if len(finite) else np.nan, n_not_ident=nid))
C = pd.DataFrame(crow)
S = pd.DataFrame(summary)

cols = ["pair", "image", "condition", "rate", "kem", "sig", "source", "tag", "n_total", "n_ok", "n_fail", "fail_kinds",
        "p50_ms", "p50_numpy_ms", "p99_ms", "p99_numpy_ms", "max_ms", "l_rank", "u_rank", "L_ms", "U_ms",
        "L_identifiable", "U_identifiable", "U_or_max_ms", "l_rank_normal", "u_rank_normal", "L_normal_ms", "U_normal_ms",
        "u_rank_inf", "l_rank_inf", "p99_inf_ms", "max_inf_ms", "L_inf_ms", "U_inf_ms", "U_or_max_inf_ms", "in_curves"]
B[cols].round(4).to_csv(OUT / "deadline_bounds.csv", index=False)
C.to_csv(OUT / "deadline_curve.csv", index=False)

print("\n=== POSTOS exatos (1-based) de L e U para p = 0.99, 95%")
for n in sorted(B.n_ok.unique()):
    l, u_ = ranks(n)
    print(f"  n={n}: l={l}, u={u_}" + ("  -> U nao identificavel (reporta-se o max)" if u_ is None else "")
          + f" | aproximacao normal: {ranks_normal(n)}")
print("\n=== CURVAS (U <= D; 'excluded' = so ok, 'as_inf' = falhas como +inf)")
print(S.to_string(index=False))
print("\n=== Degraus (D em ms: contagem) -- falhas excluidas")
for name, g in C[C.failures == "excluded"].groupby("curve", sort=False):
    print(f"{name}: " + ", ".join(f"{r.D_ms:.2f}:{r.count}" for r in g.iloc[1:-1].itertuples()))
nid = B[~B.U_identifiable]
print(f"\nU nao identificavel: {len(nid)} linhas; por par/imagem: "
      + str(nid.groupby(['pair', 'image', 'condition']).size().to_dict()))
fails = B[B.n_fail > 0]
for r in fails.itertuples():
    print(f"Falhas: {r.pair} {r.condition} {r.kem} + {r.sig}: {r.fail_kinds} | U so ok {r.U_ms:.3f} ms (u={r.u_rank}/{r.n_ok}) "
          f"| U com falhas=inf {r.U_inf_ms:.3f} ms (u={r.u_rank_inf}/{r.n_total}) | p99 {r.p99_ms:.3f} vs {r.p99_inf_ms:.3f}")

# --------------------------------------------------------------------------------------------- figura
FIG_CURVES = [("E1 idle 1/5", "black, thick", "E1 (32)"),
              ("E2 best image", "blue, thick", "E2, fastest image (28)"),
              ("E2 lowest memory", "blue, dashed, thick", "E2, lowest memory (28)"),
              ("E3", "red, dashdotted, thick", "E3, sample maximum (23)")]
XMIN = 3.0
L = ["\\begin{tikzpicture}",
     "\\begin{axis}[",
     "  width=\\columnwidth, height=5.2cm,",
     "  xmode=log, log basis x=10, xmin=3, xmax=130, ymin=0, ymax=33,",
     "  xtick={3,5,10,14,20,50,100}, xticklabels={3,5,10,14,20,50,100},",
     "  ytick={0,5,10,15,20,23,28,32},",
     "  xlabel={Deadline $D$ (ms)}, ylabel={Combinations meeting $D$},",
     "  label style={font=\\footnotesize}, tick label style={font=\\scriptsize},",
     "  legend style={font=\\scriptsize, at={(0.5,1.02)}, anchor=south, legend columns=2, draw=none},",
     "  legend cell align=left, ymajorgrids, grid style={black!12},",
     "]"]
for name, style, leg in FIG_CURVES:
    g = C[(C.curve == name) & (C.failures == "excluded")]
    pts = [(XMIN, int((curve_set(name).U_or_max_ms <= XMIN).sum()))] + \
          [(r.D_ms, r.count) for r in g.itertuples() if XMIN < r.D_ms <= DMAX]
    coords = " ".join(f"({x:.3f},{y})" for x, y in pts)
    L.append(f"\\addplot[const plot, {style}] coordinates {{{coords}}};")
    L.append(f"\\addlegendentry{{{leg}}}")
for x in (14, 20):
    L.append(f"\\addplot[black!60, dotted, thick, forget plot] coordinates {{({x},0) ({x},33)}};")
L += ["\\end{axis}", "\\end{tikzpicture}", ""]
FIG.write_text("\n".join(L), encoding="utf-8")
print(f"\nescritos: {OUT / 'deadline_bounds.csv'}\n          {OUT / 'deadline_curve.csv'}\n          "
      f"{OUT / 'deadline_validacao.csv'}\n          {FIG}")
