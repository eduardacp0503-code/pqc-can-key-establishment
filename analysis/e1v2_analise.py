"""e1v2_analise.py — E1 com o protocolo v2 (par Linux na Variscite, can0 <-> can1, 1/5 Mbit/s, ocioso, núcleos 2/3 isolados), 14/12/2026.
Entrada: results/e1_fisico/e1v2/e1v2.csv (1 000 por combinação) e e1v2_tamper.csv;
         v1: results/e1_fisico/e1_trials.csv, tag e1_fd_1_5 (chave e assinatura pré-calculadas; hs = PK..decaps).
v2 t_full = ECU1 do início do ANN à verificação do RSP; t_crit = ECU1 do início do REQ à verificação do RSP (ANN pré-anunciado).
Saída: results/e1_fisico/e1v2/e1v2_resumo.{csv,txt}
"""
from pathlib import Path
import pandas as pd, numpy as np
R = Path(__file__).resolve().parent.parent / "results" / "e1_fisico"
v2 = pd.read_csv(R / "e1v2" / "e1v2.csv"); v1 = pd.read_csv(R / "e1_trials.csv")
v1 = v1[(v1.tag == "e1_fd_1_5") & (v1.status == "ok")]
rows, L = [], []
for (k, s), g in v2.groupby(["kem", "sig"], sort=False):
    g = g[g.status == "ok"]; b = v1[(v1.kem == k) & (v1.sig == s)]
    ms = lambda x: x.median() / 1e3; p99 = lambda x: np.percentile(x, 99) / 1e3
    r = dict(kem=k, sig=s, n_v2=len(g), n_v1=len(b), v1_hs=ms(b.hs_us), v1_p99=p99(b.hs_us), v1_max=b.hs_us.max() / 1e3,
             v2_full=ms(g.t_full_us), v2_full_p99=p99(g.t_full_us), v2_full_max=g.t_full_us.max() / 1e3,
             v2_crit=ms(g.t_crit_us), v2_crit_p99=p99(g.t_crit_us), v2_crit_max=g.t_crit_us.max() / 1e3,
             kdf1=ms(g.kdf1_us), kdf2=ms(g.kdf2_us), ann_frames=int(g.ann_frames.iloc[0]), req_frames=int(g.req_frames.iloc[0]))
    r["delta_full"] = r["v2_full"] - r["v1_hs"]; rows.append(r)
    L.append(f"{k} + {s}: v1 hs {r['v1_hs']:.2f} (p99 {r['v1_p99']:.2f}) | v2 t_full {r['v2_full']:.2f} (p99 {r['v2_full_p99']:.2f}, máx {r['v2_full_max']:.2f}) "
             f"Δ {r['delta_full']:+.2f} | t_crit {r['v2_crit']:.2f} (p99 {r['v2_crit_p99']:.2f}, máx {r['v2_crit_max']:.2f}) | KDF+MAC {r['kdf1']:.3f}/{r['kdf2']:.3f} | ANN {r['ann_frames']} REQ {r['req_frames']}")
o = pd.DataFrame(rows); o.to_csv(R / "e1v2" / "e1v2_resumo.csv", index=False)
t = pd.read_csv(R / "e1v2" / "e1v2_tamper.csv")
L.append(f"tamper (ML-KEM-768 + ML-DSA-44, 100; assinatura a cada 10, tag1 a cada 7): {t.status.value_counts().to_dict()}")
L.append(f"todas: {int(o.n_v2.sum())} ok de {len(v2)}; t_crit p99 máx {o.v2_crit_p99.max():.2f} ms; t_full p99 < 14 ms em {int((o.v2_full_p99 < 14).sum())}/{len(o)}, t_crit p99 < 14 ms em {int((o.v2_crit_p99 < 14).sum())}/{len(o)}; v1 p99 < 14 em {int((o.v1_p99 < 14).sum())}/{len(o)}")
(R / "e1v2" / "e1v2_resumo.txt").write_text("\n".join(L) + "\n", encoding="utf-8"); print("\n".join(L))
