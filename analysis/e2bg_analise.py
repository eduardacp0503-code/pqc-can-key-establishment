"""e2bg_analise.py — E2 (ECU1 no STM32G431) com e sem tráfego de fundo HCRL do V1, 06/12/2026.

Entrada: results/e2_mcu/e2bg_trials.csv (tags e2_ctl_fd_1_5 = sem fundo, e2_bg_fd_1_5 = com fundo; 500 por combinação)
         — mesmo dia, mesmo firmware (timeout por frame do handshake), barramento V2(MCU) + V2(gs_usb) + V1.
Comparação com a E1 (la3c): lá o aumento era 65–90% host/USB; aqui a ECU1 é o MCU (filtro por ID em software,
sem pilha USB/Linux) e só a ECU2 continua na Variscite.
Saída: results/e2_mcu/e2bg_resumo.{csv,txt}
"""
from pathlib import Path
import numpy as np
import pandas as pd

R = Path(__file__).resolve().parent.parent / "results" / "e2_mcu"
t = pd.read_csv(R / "e2bg_trials.csv")
rows, out = [], []
q = lambda s, p: float(np.percentile(s, p))
for (kem, sig), g in t.groupby(["kem", "sig"], sort=False):
    a = g[(g.tag == "e2_ctl_fd_1_5")]; b = g[(g.tag == "e2_bg_fd_1_5")]
    ao, bo = a[a.status == "ok"], b[b.status == "ok"]
    r = dict(kem=kem, sig=sig, n_sem=len(a), ok_sem=len(ao), n_com=len(b), ok_com=len(bo))
    for col in ("hs_us", "verify_us", "encaps_us"):
        r[f"{col}_p50_sem"] = q(ao[col], 50); r[f"{col}_p50_com"] = q(bo[col], 50)
        r[f"{col}_p99_sem"] = q(ao[col], 99); r[f"{col}_p99_com"] = q(bo[col], 99)
    r["dhs_media_us"] = bo.hs_us.mean() - ao.hs_us.mean()
    rows.append(r)
    out.append(f"{kem} + {sig}: ok {len(ao)}/{len(a)} sem, {len(bo)}/{len(b)} com | hs p50 {r['hs_us_p50_sem']/1e3:.2f} → "
               f"{r['hs_us_p50_com']/1e3:.2f} ms, p99 {r['hs_us_p99_sem']/1e3:.2f} → {r['hs_us_p99_com']/1e3:.2f} ms, "
               f"Δmédia {r['dhs_media_us']:+.0f} µs ({100 * r['dhs_media_us'] / ao.hs_us.mean():+.1f}%) | "
               f"verify MCU p50 {r['verify_us_p50_sem']/1e3:.2f} → {r['verify_us_p50_com']/1e3:.2f} ms")
d = pd.DataFrame(rows)
d.to_csv(R / "e2bg_resumo.csv", index=False)
(R / "e2bg_resumo.txt").write_text("\n".join(out) + "\n", encoding="utf-8")
print("\n".join(out))
