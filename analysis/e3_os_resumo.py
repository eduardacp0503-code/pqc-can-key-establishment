"""e3_os_resumo.py — E3 com as três imagens do G0B1 em -Os (14/12/2026).
Entradas: results/e3_mcu_mcu/Os/*.csv (ML-DSA e ECC micro-ecc em -Os, n=300)
          results/e3_mcu_mcu/e3_ML-KEM-*_Falcon-*.csv (imagem Falcon, já -Os, n=100)
          results/e3_mcu_mcu/e3_resumo.csv e uecc/e3_resumo.csv (-O2, para comparar)
Saída: results/e3_mcu_mcu/Os/e3_os_resumo.{csv,txt}
p99 = posto ceil(0.99 n) (nearest-rank); com n=300 é a 3ª maior observação.
"""
import math, glob
from pathlib import Path
import numpy as np, pandas as pd
R = Path(__file__).resolve().parent.parent / "results" / "e3_mcu_mcu"
files = sorted(glob.glob(str(R / "Os" / "e3_*.csv"))) + sorted(glob.glob(str(R / "e3_ML-KEM-*_Falcon-*.csv")))
files = [f for f in files if "resumo" not in Path(f).name]  # não reler a própria saída (Os/e3_os_resumo.csv)
rows = []
for f in files:
    t = pd.read_csv(f); ok = t[t.status == "ok"]; x = np.sort(ok.hs_us.to_numpy()); n = len(x)
    img = "falcon(-Os,n100)" if "Falcon" in f else "Os(n300)"
    rows.append(dict(kem=t.kem[0], sig=t.sig[0], imagem=img, n=n, nao_ok=int((t.status != "ok").sum()),
                     p50=np.median(x) / 1e3, p99=x[math.ceil(.99 * n) - 1] / 1e3, minimo=x[0] / 1e3, maximo=x[-1] / 1e3,
                     verify=ok.verify_us.median() / 1e3, encaps=ok.encaps_us.median() / 1e3,
                     decaps=ok.decaps_us.median() / 1e3, sign=ok.sign_us.iloc[1:].median() / 1e3))
d = pd.DataFrame(rows)
order = {k: i for i, k in enumerate(["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ECDH-P256"])}
sorder = {k: i for i, k in enumerate(["Falcon-512", "Falcon-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ECDSA-P256", "ECDSA-P384"])}
d = d.sort_values(by=["kem", "sig"], key=lambda s: s.map(order) if s.name == "kem" else s.map(sorder)).reset_index(drop=True)
old = pd.concat([pd.read_csv(R / "e3_resumo.csv"), pd.read_csv(R / "uecc" / "e3_resumo.csv")])
d.to_csv(R / "Os" / "e3_os_resumo.csv", index=False)
classic = d[(d.kem == "ECDH-P256") & (d.sig == "ECDSA-P256")].p50.iloc[0]
L = [f"{'KEM':12s} {'SIG':12s} {'img':16s} {'n':>4s} {'p50':>8s} {'p99':>8s} {'min':>8s} {'verify':>7s} {'decaps':>7s} {'sign':>8s}"]
for r in d.itertuples():
    L.append(f"{r.kem:12s} {r.sig:12s} {r.imagem:16s} {r.n:4d} {r.p50:8.2f} {r.p99:8.2f} {r.minimo:8.2f} {r.verify:7.2f} {r.decaps:7.2f} {r.sign:8.1f}")
m = d[d.kem != "ECDH-P256"]
L.append(f"\nclássico ECDH-P256+ECDSA-P256 p50 = {classic:.2f} ms")
L.append(f"ML-KEM mais rápidas que o clássico (p50): {int((m.p50 < classic).sum())}/{len(m)}; mais lentas: " +
         ", ".join(f"{r.kem}+{r.sig} ({r.p50:.2f})" for r in m[m.p50 >= classic].itertuples()))
L.append(f"p99 < 100 ms: {int((m.p99 < 100).sum())}/21 -> " + ", ".join(f"{r.kem}+{r.sig}" for r in m[m.p99 < 100].itertuples()))
L.append(f"p99 < 70 ms: {int((m.p99 < 70).sum())}/21 -> " + ", ".join(f"{r.kem}+{r.sig}" for r in m[m.p99 < 70].itertuples()))
L.append(f"p99 - p50: {(m.p99 - m.p50).min():.2f}–{(m.p99 - m.p50).max():.2f} ms; decaps/HS: {(m.decaps / m.p50).min()*100:.0f}–{(m.decaps / m.p50).max()*100:.0f}%")
L.append(f"decaps maior que verify em {int((m.decaps > m.verify).sum())}/21")
L.append(f"decaps ML-KEM (mediana por KEM): " + ", ".join(f"{k} {g.decaps.median():.2f}" for k, g in m.groupby("kem", sort=False)))
L.append(f"decaps ECDH: {d[d.kem=='ECDH-P256'].decaps.median():.2f} ms")
(R / "Os" / "e3_os_resumo.txt").write_text("\n".join(L) + "\n", encoding="utf-8")
print("\n".join(L).encode('ascii','replace').decode())
