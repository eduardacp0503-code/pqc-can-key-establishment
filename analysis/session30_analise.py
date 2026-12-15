"""session30_analise.py — fase de dados AES-GCM (Fig. amort), 30 repetições por N (14/12/2026).
Entrada: results/session30/session30.txt (run_session30.sh: 30 × {FD, XL} × {aes-only, mlkem-aes} × N = 100/1000/10000, vcan0).
Por célula: mediana [mín–máx] e IQR do custo por frame; para mlkem-aes, tempo do handshake e sua fração da sessão
(handshake / sessão total), como no texto (execução única original: results/session_output.txt).
Saída: results/session30/session30_resumo.{csv,txt}
"""
import re
from pathlib import Path
import numpy as np, pandas as pd
R = Path(__file__).resolve().parent.parent / "results" / "session30"
rows, cur = [], None
for l in (R / "session30.txt").read_text(encoding="utf-8").splitlines():
    m = re.match(r"### rep=(\d+) bin=(\S+) mode=(\S+) n=(\d+)", l)
    if m:
        cur = dict(rep=int(m[1]), tr="XL" if m[2].endswith("_xl") else "FD", mode=m[3], n=int(m[4])); continue
    if cur is None: continue
    for key, pat in (("hs", r"Handshake time:\s+(\d+)"), ("data", r"Data phase total:\s+(\d+)"),
                     ("pf", r"Per-frame data:\s+([\d.]+)"), ("tot", r"Session total:\s+(\d+)"), ("fail", r"Tag failures:\s+(\d+)")):
        m = re.search(pat, l)
        if m: cur[key] = float(m[1])
    if "tot" in cur and "fail" in cur and cur not in rows:
        rows.append(cur); cur = None
d = pd.DataFrame(rows); d["share"] = d.hs / d.tot * 100
d.to_csv(R / "session30_trials.csv", index=False)
q = lambda x, p: np.percentile(x, p)
out, L = [], [f"execuções: {len(d)} (esperado 360); falhas de tag: {int(d.fail.sum())}"]
for (tr, mode, n), g in d.groupby(["tr", "mode", "n"]):
    r = dict(tr=tr, mode=mode, n=n, reps=len(g), pf_med=g.pf.median(), pf_min=g.pf.min(), pf_max=g.pf.max(),
             pf_iqr=q(g.pf, 75) - q(g.pf, 25), hs_med=g.hs.median(), hs_min=g.hs.min(), hs_max=g.hs.max(),
             share_med=g.share.median(), share_min=g.share.min(), share_max=g.share.max())
    out.append(r)
    L.append(f"{tr} {mode:9s} N={n:5d}: por frame {r['pf_med']:.2f} µs [{r['pf_min']:.2f}–{r['pf_max']:.2f}], IQR {r['pf_iqr']:.2f}"
             + (f"; handshake {r['hs_med']:.0f} µs [{r['hs_min']:.0f}–{r['hs_max']:.0f}], fração {r['share_med']:.2f}% [{r['share_min']:.2f}–{r['share_max']:.2f}]" if mode == "mlkem-aes" else ""))
o = pd.DataFrame(out); o.to_csv(R / "session30_resumo.csv", index=False)
# diferença entre modos por N (mediana mlkem-aes − aes-only, por frame)
for (tr, n), g in o.groupby(["tr", "n"]):
    a = g.set_index("mode").pf_med
    L.append(f"{tr} N={n}: Δ por frame (mlkem-aes − aes-only) = {a['mlkem-aes'] - a['aes-only']:+.2f} µs")
(R / "session30_resumo.txt").write_text("\n".join(L) + "\n", encoding="utf-8")
print("\n".join(L))
