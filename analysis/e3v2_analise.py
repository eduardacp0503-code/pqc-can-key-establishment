"""e3v2_analise.py — E3 com o protocolo v2 (ECU1 = G431 -O2, ECU2 = G0B1 -Os), 14/12/2026, comparado à E3 v1 -Os.
Entrada: results/e3_mcu_mcu/e3v2/e3v2_{mldsa,ecc,falcon}.csv (100 por combinação) e e3v2_tamper.csv;
         v1: results/e3_mcu_mcu/Os/e3_<KEM>_<SIG>.csv (n = 300).
v1 hs  = janela da ECU2, do envio da PK ao fim do decaps (keygen e assinatura fora).
v2 hs  = janela da ECU2, do início do ANN ao envio do RSP (= t_full medido na ECU1 a menos da latência de um frame).
v2 t_crit = caminho crítico com ANN pré-anunciado: ECU1 do início do REQ (encaps) à verificação do RSP.
Saída: results/e3_mcu_mcu/e3v2/e3v2_resumo.{csv,txt}
"""
from pathlib import Path
import pandas as pd, numpy as np
R = Path(__file__).resolve().parent.parent / "results" / "e3_mcu_mcu"
v2 = pd.concat([pd.read_csv(p) for p in sorted((R / "e3v2").glob("e3v2_*.csv")) if p.stem not in ("e3v2_tamper", "e3v2_resumo")])
rows, L = [], []
for (k, s), g in v2.groupby(["kem", "sig"], sort=False):
    g = g[g.status == "ok"]
    p1 = R / "Os" / f"e3_{k}_{s}.csv"
    if not p1.exists(): p1 = R / f"e3_{k}_{s}.csv"   # Falcon: a imagem v1 já era -Os (n = 100), na pasta principal
    v1 = pd.read_csv(p1); v1 = v1[v1.status == "ok"]
    ms = lambda x: x.median() / 1e3
    r = dict(kem=k, sig=s, n_v2=len(g), n_v1=len(v1), v1_hs=ms(v1.hs_us), v1_hs_max=v1.hs_us.max() / 1e3,
             v2_hs=ms(g.hs_us), v2_hs_max=g.hs_us.max() / 1e3, v2_tfull=ms(g.t_full_us), v2_tfull_max=g.t_full_us.max() / 1e3,
             v2_tcrit=ms(g.t_crit_us), v2_tcrit_max=g.t_crit_us.max() / 1e3,
             kdf1=ms(g.kdf1_us), kdf2=ms(g.kdf2_us), verify=ms(g.verify_us), encaps=ms(g.encaps_us), decaps=ms(g.decaps_us),
             v1_verify=ms(v1.verify_us), v1_encaps=ms(v1.encaps_us), v1_decaps=ms(v1.decaps_us),
             ann_frames=int(g.ann_frames.iloc[0]), req_frames=int(g.req_frames.iloc[0]), ann_tx=ms(g.ann_tx_us))
    r["delta_full"] = r["v2_tfull"] - r["v1_hs"]
    rows.append(r)
    L.append(f"{k} + {s}: v1 hs {r['v1_hs']:.2f} (máx {r['v1_hs_max']:.2f}) | v2 t_full {r['v2_tfull']:.2f} (máx {r['v2_tfull_max']:.2f}), "
             f"Δ {r['delta_full']:+.2f} | v2 t_crit {r['v2_tcrit']:.2f} (máx {r['v2_tcrit_max']:.2f}) | KDF+MAC ECU1 {r['kdf1']:.2f} ECU2 {r['kdf2']:.2f} | "
             f"verify {r['v1_verify']:.2f}->{r['verify']:.2f} encaps {r['v1_encaps']:.2f}->{r['encaps']:.2f} decaps {r['v1_decaps']:.2f}->{r['decaps']:.2f} | "
             f"ANN {r['ann_frames']} fr ({r['ann_tx']:.2f} ms) REQ {r['req_frames']} fr")
o = pd.DataFrame(rows); o.to_csv(R / "e3v2" / "e3v2_resumo.csv", index=False)
t = pd.read_csv(R / "e3v2" / "e3v2_tamper.csv")
L.append(f"tamper (ML-KEM-768 + ML-DSA-44, 30; assinatura a cada 10, tag1 a cada 7): {t.status.value_counts().to_dict()}")
L.append(f"todas as combinações: {int(o.n_v2.sum())} handshakes ok de {len(v2)}")
(R / "e3v2" / "e3v2_resumo.txt").write_text("\n".join(L) + "\n", encoding="utf-8"); print("\n".join(L))
