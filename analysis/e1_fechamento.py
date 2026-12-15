"""e1_fechamento.py — fechamento da análise de E1 (barramento CAN FD físico), 30/11/2026.

1. Validação do modelo (critério da proposta, notas/decisoes.md 03/11): calibrar a 1/2 Mbit/s e
   PREVER 1/5 Mbit/s fora da amostra; aceitar se o medido cair na faixa do modelo alargada em 15%.
   hs_us (janela do v3) = envio PK + SIG, verify + encaps (ECU1), envio CT, decaps (ECU2)
   Modelo: hs = proc + fio + L
     proc = mediana(verify) + mediana(encaps) + mediana(decaps), medidos a 1/2 (independem da taxa)
     fio  = tempo de barramento das n_frames (wire_time_model_c2.csv: sem stuffing .. pior caso)
     L    = latência fixa fora do fio (USB/gs_usb), calibrada a 1/2 como mediana das combinações de
            hs_p50 - proc - fio_medido(la2, 1/2)
   Previsão pontual a 1/5: fio = sem stuffing(1/5) + bits extras de stuffing por frame estimados a 1/2
   (analisador, la2) tratados como bits da fase de dados.
2. Combinações decisivas para >= 10^4 handshakes: p99 de E1 a 1/5 perto do limiar de 14 ms.

Entradas: results/e1_fisico/e1_trials.csv, analysis/csv/wire_time_model_c2.csv,
          results/e1_fisico/analisador_logico/la2/la2_por_combo.csv
Saídas:   results/e1_fisico/e1_fechamento_validacao.csv, e1_fechamento_decisivas.csv, e1_fechamento.txt
"""
from pathlib import Path
import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
R = HERE.parent / "results" / "e1_fisico"
LIMIAR_MS = 14.0

t = pd.read_csv(R / "e1_trials.csv")
t = t[t.status == "ok"]
mo = pd.read_csv(HERE / "csv" / "wire_time_model_c2.csv")
mo = mo[mo.tag == "steady_fd"][["kem", "sig", "bus", "n_frames", "wire_nostuff_us", "wire_worst_us"]]
la = pd.read_csv(R / "analisador_logico" / "la2" / "la2_por_combo.csv")

def p(q):
    return lambda x: np.percentile(x, q)

g = (t.groupby(["tag", "kem", "sig"])
       .agg(n=("hs_us", "size"), hs_p50=("hs_us", "median"), hs_p99=("hs_us", p(99)), hs_max=("hs_us", "max"),
            verify=("verify_us", "median"), encaps=("encaps_us", "median"), decaps=("decaps_us", "median"))
       .reset_index())
g["proc"] = g.verify + g.encaps + g.decaps
g["bus"] = g.tag.map({"e1_fd_1_2": "FD 1M/2M", "e1_fd_1_5": "FD 1M/5M"})
g = g.merge(mo, on=["kem", "sig", "bus"])

# ---- calibração a 1/2 ----
c2 = g[g.tag == "e1_fd_1_2"].merge(
    la[la.tag == "la2_fd_1_2"][["kem", "sig", "fio_p50"]], on=["kem", "sig"])
c2["L"] = c2.hs_p50 - c2.proc - c2.fio_p50
L = c2.L.median()
# bits extras por frame (stuffing real), como bits da fase de dados a 2 Mbit/s
c2["extra_bits_frame"] = (c2.fio_p50 - c2.wire_nostuff_us) / c2.n_frames * 2.0
cal = c2.set_index(["kem", "sig"])[["proc", "extra_bits_frame"]]

# ---- previsão a 1/5 (fora da amostra: nada de hs nem do analisador a 1/5) ----
v = g[g.tag == "e1_fd_1_5"].set_index(["kem", "sig"]).join(cal, rsuffix="_cal").reset_index()
v["fio_pred"] = v.wire_nostuff_us + v.n_frames * v.extra_bits_frame / 5.0
v["hs_pred"] = v.proc_cal + v.fio_pred + L
v["erro_pct"] = 100 * (v.hs_p50 / v.hs_pred - 1)
v["faixa_lo"] = (v.proc_cal + v.wire_nostuff_us + L) * 0.85
v["faixa_hi"] = (v.proc_cal + v.wire_worst_us + L) * 1.15
v["na_faixa15"] = (v.hs_p50 >= v.faixa_lo) & (v.hs_p50 <= v.faixa_hi)
cols = ["kem", "sig", "n_frames", "hs_p50", "hs_pred", "erro_pct", "faixa_lo", "faixa_hi", "na_faixa15",
        "proc_cal", "fio_pred", "wire_nostuff_us", "wire_worst_us"]
v[cols].round(1).to_csv(R / "e1_fechamento_validacao.csv", index=False)

# ---- combinações decisivas ----
d = g[["tag", "kem", "sig", "n", "n_frames", "hs_p50", "hs_p99", "hs_max"]].copy()
d["p99_ms"] = d.hs_p99 / 1000
d15 = d[d.tag == "e1_fd_1_5"].sort_values("p99_ms")
dec = d15[(d15.p99_ms > LIMIAR_MS * 0.8) & (d15.p99_ms < LIMIAR_MS * 1.2)]
d15.round(1).to_csv(R / "e1_fechamento_decisivas.csv", index=False)

out = [f"E1 — fechamento (30/11/2026). Fonte: results/e1_fisico/e1_trials.csv ({len(t)} handshakes ok)",
       "",
       f"Calibração a 1/2: L (latência fora do fio) = mediana {L:.0f} us "
       f"(min {c2.L.min():.0f}, max {c2.L.max():.0f}, n={len(c2)}); "
       f"bits extras de stuffing por frame: mediana {c2.extra_bits_frame.median():.1f} "
       f"(min {c2.extra_bits_frame.min():.1f}, max {c2.extra_bits_frame.max():.1f})",
       f"Previsão a 1/5 (fora da amostra), p50 medido / previsto - 1: mediana {v.erro_pct.median():+.1f}%, "
       f"min {v.erro_pct.min():+.1f}%, max {v.erro_pct.max():+.1f}%, |erro| <= 5%: {(v.erro_pct.abs() <= 5).sum()}/{len(v)}, "
       f"<= 15%: {(v.erro_pct.abs() <= 15).sum()}/{len(v)}",
       f"Critério 'faixa do modelo + 15%': {int(v.na_faixa15.sum())}/{len(v)} combinações dentro",
       "",
       f"Combinações a 1/5 com p99 entre {LIMIAR_MS*0.8:.1f} e {LIMIAR_MS*1.2:.1f} ms (limiar {LIMIAR_MS} ms):"]
out += [f"  {r.kem} + {r.sig}: p50 {r.hs_p50/1000:.2f} ms, p99 {r.p99_ms:.2f} ms, max {r.hs_max/1000:.2f} ms, {r.n_frames} frames"
        for r in dec.itertuples()]
out += ["", f"A 1/5: p99 < {LIMIAR_MS} ms em {(d15.p99_ms < LIMIAR_MS).sum()}/{len(d15)} combinações (n=500 cada; sem tráfego de fundo)."]
(R / "e1_fechamento.txt").write_text("\n".join(out) + "\n", encoding="utf-8")
print("\n".join(out))
print()
print(v[["kem", "sig", "hs_p50", "hs_pred", "erro_pct", "na_faixa15"]].round(1).to_string(index=False))
