"""la2_analise.py — junta as capturas do analisador lógico (la_campanha.ps1) com os tempos do
handshake_matrix_v3 (la2.csv da placa) e decompõe cada handshake no fio.

Entradas (pasta results/e1_fisico/analisador_logico/la2/):
  <tag>__<kem>__<sig>.frames.csv   (la_frames.py: sof_us, frame_to_eof_us, ...)
  la2_trials.csv                   (dump do handshake_matrix_v3, tags la2_fd_1_2 / la2_fd_1_5)
Modelo: analysis/csv/wire_time_model_c2.csv (n_frames, wire_nostuff_us, wire_worst_us; tag steady_fd)
vcan:   results/e1_fisico/e1_fisico_vs_vcan_modelo.csv (vcan_p50, pass C da campanha 2)

Por tentativa (n_frames frames consecutivos na captura, na ordem das tentativas):
  burst1 = PK + SIG (ECU2 -> ECU1), burst2 = CT (ECU1 -> ECU2), separados pela maior pausa;
  span = SOF do 1º frame -> fim do EOF do último;  gap = pausa entre as rajadas;
  fio = span - gap (tempo de barramento ocupado pelas rajadas, inclui IFS entre frames);
  virada = gap - (verify + encaps);  resto = hs_us - span - decaps (latência fora do fio nas pontas).
Saídas: la2_por_tentativa.csv, la2_por_combo.csv, la2_ajustes.txt
"""
from pathlib import Path
import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
D = HERE.parent / "results" / "e1_fisico" / "analisador_logico" / "la2"
MODEL = HERE / "csv" / "wire_time_model_c2.csv"
VCAN = HERE.parent / "results" / "e1_fisico" / "e1_fisico_vs_vcan_modelo.csv"
BUS = {"la2_fd_1_2": ("FD 1M/2M", "e1_fd_1_2"), "la2_fd_1_5": ("FD 1M/5M", "e1_fd_1_5")}

tr = pd.read_csv(D / "la2_trials.csv")
mo = pd.read_csv(MODEL)
mo = mo[mo.tag == "steady_fd"]
vc = pd.read_csv(VCAN)

rows, flags = [], []
for (tag, kem, sig), g in tr.groupby(["tag", "kem", "sig"], sort=False):
    bus, e1tag = BUS[tag]
    m = mo[(mo.bus == bus) & (mo.kem == kem) & (mo.sig == sig)].iloc[0]
    n = int(m.n_frames)
    fp = D / f"{tag}__{kem}__{sig}.frames.csv"
    if not fp.exists():
        flags.append(f"{tag} {kem} {sig}: sem captura"); continue
    fr = pd.read_csv(fp)
    g = g.sort_values("trial")
    if len(fr) != n * len(g):
        flags.append(f"{tag} {kem} {sig}: {len(fr)} frames capturados, esperado {n}x{len(g)}={n*len(g)} — combo descartada")
        continue
    sof = fr.sof_us.to_numpy(); eof = (fr.sof_us + fr.frame_to_eof_us).to_numpy()
    for j, t in enumerate(g.itertuples()):
        s, e = sof[j*n:(j+1)*n], eof[j*n:(j+1)*n]
        idle = s[1:] - e[:-1]
        k = int(np.argmax(idle))          # última frame da rajada 1
        gap = idle[k]; span = e[-1] - s[0]
        rows.append(dict(tag=tag, kem=kem, sig=sig, trial=t.trial, n_frames=n, n_burst1=k+1, n_burst2=n-k-1,
                         span_us=span, gap_us=gap, fio_us=span-gap, fio_por_frame_us=(span-gap)/n,
                         hs_us=t.hs_us, verify_us=t.verify_us, encaps_us=t.encaps_us, decaps_us=t.decaps_us,
                         virada_us=gap - t.verify_us - t.encaps_us, resto_us=t.hs_us - span - t.decaps_us,
                         wire_nostuff_us=m.wire_nostuff_us, wire_worst_us=m.wire_worst_us, status=t.status))

pt = pd.DataFrame(rows)
pt.to_csv(D / "la2_por_tentativa.csv", index=False)
agg = (pt.groupby(["tag", "kem", "sig"], sort=False)
         .agg(n=("trial", "size"), n_frames=("n_frames", "first"), n_burst1=("n_burst1", "first"),
              fio_p50=("fio_us", "median"), fio_por_frame_p50=("fio_por_frame_us", "median"),
              gap_p50=("gap_us", "median"), virada_p50=("virada_us", "median"), virada_max=("virada_us", "max"),
              resto_p50=("resto_us", "median"), resto_max=("resto_us", "max"), hs_p50=("hs_us", "median"),
              wire_nostuff_us=("wire_nostuff_us", "first"), wire_worst_us=("wire_worst_us", "first"))
         .reset_index())
agg["fio_vs_nostuff_pct"] = 100 * (agg.fio_p50 / agg.wire_nostuff_us - 1)
agg.to_csv(D / "la2_por_combo.csv", index=False)

out = []
for tag, a in agg.groupby("tag"):
    e1tag = BUS[tag][1]
    v = vc[vc.tag == e1tag][["kem", "sig", "p50", "vcan_p50"]]
    a = a.merge(v, on=["kem", "sig"], how="left")
    def fit(y, lab):
        b = np.polyfit(a.n_frames, y, 1); r = np.corrcoef(a.n_frames, y)[0, 1]
        out.append(f"{tag} {lab:42s}: {b[0]:7.1f} us/frame + {b[1]:7.0f} us  (r={r:.4f}, n={len(a)})")
    fit(a.fio_p50, "fio medido (rajadas, sem a pausa)")
    fit(a.wire_nostuff_us, "modelo sem stuffing")
    fit(a.hs_p50, "hs_us desta captura")
    fit(a.p50 - a.vcan_p50, "E1 (físico - vcan), p50 [ajuste antigo]")
    out.append(f"{tag} virada p50 (mediana das combos) = {a.virada_p50.median():.0f} us; "
               f"resto p50 = {a.resto_p50.median():.0f} us; fio/modelo sem stuffing: "
               f"{a.fio_vs_nostuff_pct.min():+.1f}% a {a.fio_vs_nostuff_pct.max():+.1f}%")
out += ["", "Avisos:"] + (flags or ["nenhum"])
(D / "la2_ajustes.txt").write_text("\n".join(out) + "\n", encoding="utf-8")
print("\n".join(out))
