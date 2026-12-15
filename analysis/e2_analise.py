"""e2_analise.py — E2: ECU1 no STM32G431 (WeAct V2, 160 MHz) × E1 (ECU1 na Variscite), 30/11/2026.

Entradas: results/e2_mcu/e2_trials_d*.csv  (handshake_matrix_v4 --remote-ecu1; tags e2_mcu_fd_1_2/5)
          results/e1_fisico/e1_trials.csv  (E1, tags e1_fd_1_2/5; mesmas combinações ML-KEM × ML-DSA)
          analysis/csv/wire_time_model_c2.csv (n_frames, fio sem stuffing)
          results/e1_fisico/analisador_logico/la2/la2_por_combo.csv (fio medido no analisador, p50)
Decomposição (p50 por combinação): hs = fio + verify(MCU) + encaps(MCU) + decaps(Variscite) + resto
  (resto = latência USB do lado da ECU2, tempo de software da ECU2 e da ECU1 fora das operações).
Saídas: results/e2_mcu/e2_resumo.csv, e2_resumo.txt
"""
from pathlib import Path
import glob
import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
R2 = HERE.parent / "results" / "e2_mcu"
E1 = HERE.parent / "results" / "e1_fisico"

e2 = pd.concat([pd.read_csv(f) for f in sorted(glob.glob(str(R2 / "e2_trials_d*.csv")))])
e2 = e2.drop_duplicates()
e1 = pd.read_csv(E1 / "e1_trials.csv")
mo = pd.read_csv(HERE / "csv" / "wire_time_model_c2.csv")
mo = mo[mo.tag == "steady_fd"][["kem", "sig", "bus", "n_frames", "wire_nostuff_us"]]
la = pd.read_csv(E1 / "analisador_logico" / "la2" / "la2_por_combo.csv")[["tag", "kem", "sig", "fio_p50"]]

def q(x, p): return float(np.percentile(x, p))

rows = []
for (tag, kem, sig), g in e2.groupby(["tag", "kem", "sig"]):
    rate = tag.rsplit("_", 1)[1]                      # "2" ou "5"
    ok = g[g.status == "ok"]
    e1g = e1[(e1.tag == f"e1_fd_1_{rate}") & (e1.kem == kem) & (e1.sig == sig) & (e1.status == "ok")]
    m = mo[(mo.kem == kem) & (mo.sig == sig) & (mo.bus == f"FD 1M/{rate}M")].iloc[0]
    l = la[(la.tag == f"la2_fd_1_{rate}") & (la.kem == kem) & (la.sig == sig)]
    fio = float(l.fio_p50.iloc[0]) if len(l) else float(m.wire_nostuff_us)
    hs50 = float(ok.hs_us.median())
    v50, e50, d50 = float(ok.verify_us.median()), float(ok.encaps_us.median()), float(ok.decaps_us.median())
    rows.append(dict(rate=f"1/{rate}", kem=kem, sig=sig, n=len(g), n_ok=len(ok), n_frames=int(m.n_frames),
                     hs_p50_ms=hs50 / 1e3, hs_p99_ms=q(ok.hs_us, 99) / 1e3, hs_max_ms=ok.hs_us.max() / 1e3,
                     verify_mcu_ms=v50 / 1e3, encaps_mcu_ms=e50 / 1e3, decaps_var_ms=d50 / 1e3, fio_ms=fio / 1e3,
                     resto_ms=(hs50 - fio - v50 - e50 - d50) / 1e3,
                     verify_sd_us=float(ok.verify_us.std()), encaps_sd_us=float(ok.encaps_us.std()),
                     e1_hs_p50_ms=float(e1g.hs_us.median()) / 1e3 if len(e1g) else np.nan,
                     e1_verify_ms=float(e1g.verify_us.median()) / 1e3 if len(e1g) else np.nan,
                     e1_encaps_ms=float(e1g.encaps_us.median()) / 1e3 if len(e1g) else np.nan))
d = pd.DataFrame(rows).sort_values(["rate", "kem", "sig"])
d["fator_hs_e2_e1"] = d.hs_p50_ms / d.e1_hs_p50_ms
d["fator_verify"] = d.verify_mcu_ms / d.e1_verify_ms
d["fator_encaps"] = d.encaps_mcu_ms / d.e1_encaps_ms
d["frac_mcu"] = (d.verify_mcu_ms + d.encaps_mcu_ms) / d.hs_p50_ms
d.round(3).to_csv(R2 / "e2_resumo.csv", index=False)

out = ["E2 — ECU1 no STM32G431 a 160 MHz (pqm4 m4fstack) × E1 (ECU1 na Variscite). Fonte: results/e2_mcu/e2_trials_d*.csv",
       f"handshakes: {int(d.n.sum())}, ok: {int(d.n_ok.sum())}", ""]
for r in d.itertuples():
    out.append(f"{r.rate} {r.kem} + {r.sig}: hs p50 {r.hs_p50_ms:.1f} ms (p99 {r.hs_p99_ms:.1f}, máx {r.hs_max_ms:.1f}) | "
               f"E1 {r.e1_hs_p50_ms:.1f} ms → ×{r.fator_hs_e2_e1:.1f} | verify {r.verify_mcu_ms:.1f} ms (×{r.fator_verify:.0f}) "
               f"encaps {r.encaps_mcu_ms:.2f} ms (×{r.fator_encaps:.0f}) | fio {r.fio_ms:.1f} | resto {r.resto_ms:.2f} ms | "
               f"MCU = {100*r.frac_mcu:.0f}% do hs")
out += ["", f"verify: desvio padrão máx. {d.verify_sd_us.max():.0f} us; encaps: {d.encaps_sd_us.max():.0f} us (execução determinística no MCU)",
        f"p99 < 20 ms: {(d.hs_p99_ms < 20).sum()}/{len(d)}; < 14 ms: {(d.hs_p99_ms < 14).sum()}/{len(d)}"]
(R2 / "e2_resumo.txt").write_text("\n".join(out) + "\n", encoding="utf-8")
print("\n".join(out))
