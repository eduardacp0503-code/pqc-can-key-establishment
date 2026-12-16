"""e1_semL_hibrido.py — (A) veredictos de E1 sem a latência de host L; (B) estimativa de um handshake
híbrido ECDH-P256 + ML-KEM em E1 (1/5 Mbit/s) e E3. 15/12/2026. Só lê arquivos existentes; não altera nenhum.

(A) Sem L
  Modelo do artigo (e1_fechamento.py): t_hs = t_proc + t_fio + L.
  Por handshake i da combinação c na taxa r (e1_trials.csv, status ok, 500 por célula):
      L_i = hs_i - (verify_i + encaps_i + decaps_i) - fio_c,r
  fio_c,r = mediana do tempo de fio medido pelo analisador (la2_por_combo.csv, fio_p50; 20 handshakes).
  L_c,r  = mediana(hs) - [mediana(verify)+mediana(encaps)+mediana(decaps)] - fio_c,r  (= resíduo de e1_fechamento.py;
           a 1/2 a mediana das 32 é o L global de 1521 us).
  Três versões de "p99 sem L" (p99 nearest-rank, posto ceil(0.99 n)):
      (i)   p99(hs) - L_global (1521 us, calibrado a 1/2)
      (ii)  p99(hs) - L_c,r     (resíduo da própria combinação, mesma taxa)
      (iii) p99(hs_i - L_i) = p99(verify_i + encaps_i + decaps_i + fio_c,r)  (remove L handshake a handshake;
            não supõe L de distribuição estreita)
  Espalhamento de L: (a) quantis de L_i em e1_trials (500/célula); (b) analisador (la2_por_tentativa.csv,
      20/célula): L_LA = virada + resto = hs - verify - encaps - decaps - fio, medido handshake a handshake.
  v2 (e1v2.csv, 1000/combinação, 1/5): caminho crítico t_crit = encaps + kdf1 + REQ + decaps + kdf2 + RSP + host.
      L_v2,i = t_crit_i - encaps_i - kdf1_i - decaps_i - kdf2_i - fio_v2,
      fio_v2 = 143.6 us x (req_frames + 1) + 43 us (ajuste linear do analisador a 1/5, la2_ajustes.txt;
      RSP de 1 frame tratado como frame cheio -> fio superestimado, L_v2 subestimado em poucas dezenas de us).

(B) Híbrido ECDH-P256 + ML-KEM (não implementado; ESTIMATIVA a partir de componentes medidos)
  t_hib = t_hs(ML-KEM, SIG) medido + [ECU1: keygen ECDH + derivação] + [ECU2: derivação] + dF x t_frame
  Na janela cronometrada (main.tex, "Timed window"; fisico_setup.tex): começa na transmissão da ECU2 e termina
  após o decaps da ECU2; keygen efêmero e assinatura da ECU2 ficam fora (pré-calculados) -> o par ECDH
  efêmero da ECU2 também é pré-calculado. Para ECDH, encaps_us = keygen efêmero + derivação (ECU1) e
  decaps_us = derivação (ECU2) (handshake_matrix_v3.c, kem_encaps/kem_decaps; firmware: ecc_mcu.c/ecc_uecc.c).
  Componentes ECDH por tentativa:
      E1: e1_trials.csv, tag e1_fd_1_5, kem = ECDH-P256 (8 assinaturas x 500 = 4000 tentativas), encaps_us/decaps_us.
      E3: Os/e3_ECDH-P256_ECDSA-P256.csv e Os/e3_ECDH-P256_ECDSA-P384.csv (micro-ecc, imagem ecc -Os, 300 cada).
  Frames extras: chave ECDH de 65 B anexada à PK e ao CT, fragmentação ceil(n/64) por mensagem (PK, SIG e CT
      separados, como no v1): ML-KEM-512 +1 (PK) +2 (CT) = 3; ML-KEM-768 +1 +2 = 3; ML-KEM-1024 +1 +1 = 2.
  t_frame = 143.6 us a 1/5 (ajuste do analisador, la2_ajustes.txt).
  p50_hib = p50(hs) + p50(enc_ECDH) + p50(dec_ECDH) + dF t_frame
  p99_hib = p99 nearest-rank da convolução Monte Carlo (hs, enc, dec independentes, 200 000 sorteios);
      faixa: [p99(hs) + p50(enc) + p50(dec) + dF t_frame ; p99(hs) + p99(enc) + p99(dec) + dF t_frame]
      e IC 95% bootstrap (reamostra hs, enc, dec; 400 réplicas x 40 000 sorteios).

Entradas (Research - uOttawa/results/):
  e1_fisico/e1_trials.csv, e1_fisico/analisador_logico/la2/la2_por_combo.csv, la2_por_tentativa.csv,
  e1_fisico/e1v2/e1v2.csv, e3_mcu_mcu/Os/e3_*.csv, e3_mcu_mcu/e3_ML-KEM-*_Falcon-*.csv
Saídas (dados/): e1_semL.csv, e1_L_espalhamento.csv, e1v2_semL.csv, hibrido_estimativa.csv, semL_hibrido_resumo.txt
Reproduzir:  python "Research - uOttawa/analysis/e1_semL_hibrido.py"   (numpy, pandas; semente fixa)
"""
import glob
import math
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
RES = HERE.parent / "results"
E1 = RES / "e1_fisico"
LA2 = E1 / "analisador_logico" / "la2"
E3 = RES / "e3_mcu_mcu"
OUT = HERE.parent / "results" / "semL_hibrido"
OUT.mkdir(exist_ok=True)

L_GLOBAL = 1521.0           # us, e1_fechamento.txt (mediana dos resíduos a 1/2)
T_FRAME = {"e1_fd_1_2": 313.6, "e1_fd_1_5": 143.6}   # us/frame, la2_ajustes.txt
B_FIT_15 = 43.0             # us, intercepto do ajuste a 1/5 (la2_ajustes.txt)
TH = (5.0, 14.0, 20.0)      # ms
RATE = {"e1_fd_1_2": "1/2", "e1_fd_1_5": "1/5"}
LATAG = {"e1_fd_1_2": "la2_fd_1_2", "e1_fd_1_5": "la2_fd_1_5"}
KEMS = ["ECDH-P256", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
SIGS = ["ECDSA-P256", "ECDSA-P384", "ECDSA-P521", "Falcon-512", "Falcon-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
rng = np.random.default_rng(20261215)


def p99nr(x):
    x = np.sort(np.asarray(x, dtype=float))
    return x[math.ceil(0.99 * len(x)) - 1]


def q(x, p):
    return float(np.percentile(np.asarray(x, dtype=float), p))


def order(df):
    return df.sort_values(["kem", "sig"], key=lambda s: s.map({k: i for i, k in enumerate(KEMS)}) if s.name == "kem"
                          else s.map({k: i for i, k in enumerate(SIGS)})).reset_index(drop=True)


lines = []
P = lines.append

# =====================================================================================================
# (A) v1 sem L
# =====================================================================================================
t = pd.read_csv(E1 / "e1_trials.csv")
t = t[t.status == "ok"].copy()
la = pd.read_csv(LA2 / "la2_por_combo.csv")
lat = pd.read_csv(LA2 / "la2_por_tentativa.csv")
lat = lat[lat.status == "ok"].copy()
lat["L_la"] = lat.virada_us + lat.resto_us

rows, Lrows = [], []
for (tag, k, s), g in t.groupby(["tag", "kem", "sig"]):
    a = la[(la.tag == LATAG[tag]) & (la.kem == k) & (la.sig == s)].iloc[0]
    fio = a.fio_p50
    proc_i = g.verify_us + g.encaps_us + g.decaps_us
    Li = g.hs_us - proc_i - fio
    Lc = g.hs_us.median() - (g.verify_us.median() + g.encaps_us.median() + g.decaps_us.median()) - fio
    p99 = p99nr(g.hs_us)
    r = dict(taxa=RATE[tag], kem=k, sig=s, n=len(g), n_frames=int(a.n_frames), fio_la_us=round(fio, 1),
             hs_p50_ms=g.hs_us.median() / 1e3, hs_p99_ms=p99 / 1e3, L_c_us=Lc,
             p99_menos_Lglobal_ms=(p99 - L_GLOBAL) / 1e3, p99_menos_Lc_ms=(p99 - Lc) / 1e3,
             p99_por_handshake_ms=p99nr(proc_i + fio) / 1e3,
             Li_p1_us=q(Li, 1), Li_p25_us=q(Li, 25), Li_p50_us=q(Li, 50), Li_p75_us=q(Li, 75),
             Li_p99_us=p99nr(Li), Li_sd_us=float(np.std(Li, ddof=1)))
    rows.append(r)
    la_g = lat[(lat.tag == LATAG[tag]) & (lat.kem == k) & (lat.sig == s)]
    Lrows.append(dict(taxa=RATE[tag], kem=k, sig=s, n_e1=len(g), Li_p50_us=q(Li, 50), Li_iqr_us=q(Li, 75) - q(Li, 25),
                      Li_p1_us=q(Li, 1), Li_p99_us=p99nr(Li), n_la=len(la_g),
                      Lla_p50_us=q(la_g.L_la, 50), Lla_min_us=la_g.L_la.min(), Lla_max_us=la_g.L_la.max(),
                      virada_p50_us=q(la_g.virada_us, 50), resto_p50_us=q(la_g.resto_us, 50),
                      fio_la_sd_us=float(np.std(la_g.fio_us, ddof=1))))
A = order(pd.DataFrame(rows)).sort_values("taxa", kind="stable").reset_index(drop=True)
A.round(3).to_csv(OUT / "e1_semL.csv", index=False)
Ls = order(pd.DataFrame(Lrows)).sort_values("taxa", kind="stable").reset_index(drop=True)
Ls.round(1).to_csv(OUT / "e1_L_espalhamento.csv", index=False)

P("SEM L E HÍBRIDO — gerado por Research - uOttawa/analysis/e1_semL_hibrido.py (15/12/2026)")
P("Reproduzir: python \"Research - uOttawa/analysis/e1_semL_hibrido.py\"")
P("p99 = nearest-rank (posto ceil(0.99 n)); todos os tempos medidos vêm dos arquivos citados; 'estimativa' = soma de componentes medidos.")
P("")
P("=" * 100)
P("(A) E1 v1, 32 combinações, n = 500 por célula, barramento ocioso")
P("    Fontes: results/e1_fisico/e1_trials.csv (hs, verify, encaps, decaps por tentativa);")
P("            results/e1_fisico/analisador_logico/la2/la2_por_combo.csv (fio_p50) e la2_por_tentativa.csv (virada, resto)")
P("=" * 100)
for taxa in ["1/2", "1/5"]:
    d = A[A.taxa == taxa]
    P(f"\n-- {taxa} Mbit/s --")
    P(f"  L_c (resíduo por combinação = p50(hs) - p50(proc) - fio_LA): mediana {d.L_c_us.median():.0f} us, "
      f"faixa {d.L_c_us.min():.0f}–{d.L_c_us.max():.0f} us (n = {len(d)})")
    for col, lab in [("hs_p99_ms", "medido (p99, com L)        "), ("p99_menos_Lglobal_ms", "(i)   p99 - L_global 1521 us "),
                     ("p99_menos_Lc_ms", "(ii)  p99 - L_c             "), ("p99_por_handshake_ms", "(iii) p99(hs_i - L_i)       ")]:
        P(f"  {lab}: " + ", ".join(f"< {th:g} ms: {int((d[col] < th).sum())}/32" for th in TH))
d2, d5 = A[A.taxa == "1/2"].set_index(["kem", "sig"]), A[A.taxa == "1/5"].set_index(["kem", "sig"])
dL = (d2.L_c_us - d5.L_c_us)
P("\nL cai com a taxa? (resíduo L_c a 1/2 menos L_c a 1/5, mesma combinação)")
P(f"  diferença: mediana {dL.median():.0f} us, faixa {dL.min():.0f}–{dL.max():.0f} us; L_c(1/2) > L_c(1/5) em {int((dL > 0).sum())}/32")
P(f"  mediana global: {d2.L_c_us.median():.0f} us (1/2) vs {d5.L_c_us.median():.0f} us (1/5)")
P("\nEspalhamento de L por handshake (L_i = hs_i - proc_i - fio_c; results/e1_fisico/e1_trials.csv):")
for taxa in ["1/2", "1/5"]:
    s_ = Ls[Ls.taxa == taxa]
    P(f"  {taxa}: IQR de L_i por combinação {s_.Li_iqr_us.min():.0f}–{s_.Li_iqr_us.max():.0f} us (mediana {s_.Li_iqr_us.median():.0f}); "
      f"p99(L_i) - p50(L_i) {(s_.Li_p99_us - s_.Li_p50_us).min():.0f}–{(s_.Li_p99_us - s_.Li_p50_us).max():.0f} us "
      f"(mediana {(s_.Li_p99_us - s_.Li_p50_us).median():.0f}); p1(L_i)–p99(L_i) da combinação mais larga: "
      f"{s_.loc[(s_.Li_p99_us - s_.Li_p1_us).idxmax(), 'Li_p1_us']:.0f}–{s_.loc[(s_.Li_p99_us - s_.Li_p1_us).idxmax(), 'Li_p99_us']:.0f} us "
      f"({s_.loc[(s_.Li_p99_us - s_.Li_p1_us).idxmax(), 'kem']} + {s_.loc[(s_.Li_p99_us - s_.Li_p1_us).idxmax(), 'sig']})")
    P(f"       analisador (20/combinação): L_LA = virada + resto, mediana das combinações {s_.Lla_p50_us.median():.0f} us; "
      f"mín–máx sobre todos os handshakes {lat[lat.tag == LATAG['e1_fd_1_2' if taxa == '1/2' else 'e1_fd_1_5']].L_la.min():.0f}–"
      f"{lat[lat.tag == LATAG['e1_fd_1_2' if taxa == '1/2' else 'e1_fd_1_5']].L_la.max():.0f} us; "
      f"virada p50 {s_.virada_p50_us.median():.0f} us, resto p50 {s_.resto_p50_us.median():.0f} us; "
      f"desvio-padrão do fio por combinação <= {s_.fio_la_sd_us.max():.1f} us")
diff_ii_iii = (A.p99_menos_Lc_ms - A.p99_por_handshake_ms) * 1e3
P(f"  (ii) - (iii) [us]: mediana {diff_ii_iii.median():.0f}, faixa {diff_ii_iii.min():.0f}–{diff_ii_iii.max():.0f}  "
  "(>0: subtrair a mediana de L do p99 deixa parte da cauda de L no resultado)")
P("\nCombinações a 1/5 que mudam de lado de 14 ms ou 5 ms ao remover L:")
for r in A[A.taxa == "1/5"].itertuples():
    tags = []
    for th in TH:
        if r.hs_p99_ms >= th and min(r.p99_menos_Lglobal_ms, r.p99_menos_Lc_ms, r.p99_por_handshake_ms) < th:
            tags.append(f"{th:g} ms")
    if tags:
        P(f"  {r.kem} + {r.sig}: p99 {r.hs_p99_ms:.2f} -> (i) {r.p99_menos_Lglobal_ms:.2f} | (ii) {r.p99_menos_Lc_ms:.2f} | "
          f"(iii) {r.p99_por_handshake_ms:.2f} ms  [cruza {', '.join(tags)}]")

# ---- v2 crítico ----
v2 = pd.read_csv(E1 / "e1v2" / "e1v2.csv")
v2 = v2[v2.status == "ok"].copy()
v2rows = []
for (k, s), g in v2.groupby(["kem", "sig"]):
    fio = T_FRAME["e1_fd_1_5"] * (int(g.req_frames.iloc[0]) + 1) + B_FIT_15
    comp = g.encaps_us + g.kdf1_us + g.decaps_us + g.kdf2_us
    Li = g.t_crit_us - comp - fio
    p99 = p99nr(g.t_crit_us)
    Lc_v1 = d5.loc[(k, s), "L_c_us"]
    v2rows.append(dict(kem=k, sig=s, n=len(g), req_frames=int(g.req_frames.iloc[0]), fio_v2_us=fio,
                       tcrit_p50_ms=g.t_crit_us.median() / 1e3, tcrit_p99_ms=p99 / 1e3,
                       Lv2_p50_us=q(Li, 50), Lv2_iqr_us=q(Li, 75) - q(Li, 25), Lv2_p99_us=p99nr(Li),
                       Lc_v1_15_us=Lc_v1,
                       p99_menos_Lglobal_ms=(p99 - L_GLOBAL) / 1e3,
                       p99_menos_Lv1c_ms=(p99 - Lc_v1) / 1e3,
                       p99_menos_Lv2c_ms=(p99 - q(Li, 50)) / 1e3,
                       p99_por_handshake_ms=p99nr(comp + fio) / 1e3))
V2 = order(pd.DataFrame(v2rows))
V2.round(3).to_csv(OUT / "e1v2_semL.csv", index=False)
P("\n" + "=" * 100)
P("(A') E1 v2, caminho crítico (t_crit: do encaps à conferência de t2), 21 combinações ML-KEM, n = 1000, 1/5 Mbit/s")
P("     Fonte: results/e1_fisico/e1v2/e1v2.csv (t_crit, encaps, kdf1, decaps, kdf2 por tentativa); fio = 143.6 us x (REQ+1) + 43 us")
P("=" * 100)
P(f"  medido: p99 {V2.tcrit_p99_ms.min():.2f}–{V2.tcrit_p99_ms.max():.2f} ms; < 5 ms: {int((V2.tcrit_p99_ms < 5).sum())}/21")
P(f"  L_v2 (resíduo por handshake, mediana por combinação): {V2.Lv2_p50_us.min():.0f}–{V2.Lv2_p50_us.max():.0f} us "
  f"(mediana {V2.Lv2_p50_us.median():.0f}); IQR {V2.Lv2_iqr_us.min():.0f}–{V2.Lv2_iqr_us.max():.0f} us; "
  f"p99(L_v2) - p50(L_v2) {(V2.Lv2_p99_us - V2.Lv2_p50_us).min():.0f}–{(V2.Lv2_p99_us - V2.Lv2_p50_us).max():.0f} us")
for col, lab in [("p99_menos_Lglobal_ms", "(i)   p99 - 1521 us          "), ("p99_menos_Lv1c_ms", "(ii)  p99 - L_c(v1, 1/5)     "),
                 ("p99_menos_Lv2c_ms", "(ii') p99 - p50(L_v2) próprio "), ("p99_por_handshake_ms", "(iii) p99(t_crit_i - L_v2,i)  ")]:
    P(f"  {lab}: < 5 ms em {int((V2[col] < 5).sum())}/21; faixa {V2[col].min():.2f}–{V2[col].max():.2f} ms; por KEM (mín–máx): " +
      "; ".join(f"{kk} {V2[V2.kem == kk][col].min():.2f}–{V2[V2.kem == kk][col].max():.2f}" for kk in KEMS[1:]))
P("  Ressalva: o RSP (16 B de tag + 2 B de cabeçalho) é contado como frame de 64 B, superestimando o fio em algumas")
P("  dezenas de us e subestimando L_v2 na mesma medida.")

# =====================================================================================================
# (B) híbrido
# =====================================================================================================
P("\n" + "=" * 100)
P("(B) ESTIMATIVA de handshake híbrido ECDH-P256 + ML-KEM (não implementado)")
P("=" * 100)
PK = {"ML-KEM-512": 800, "ML-KEM-768": 1184, "ML-KEM-1024": 1568}
CT = {"ML-KEM-512": 768, "ML-KEM-768": 1088, "ML-KEM-1024": 1568}
nf = lambda b: -(-b // 64)
DF = {k: (nf(PK[k] + 65) - nf(PK[k])) + (nf(CT[k] + 65) - nf(CT[k])) for k in PK}
P("Frames extras (65 B anexados à PK e ao CT, ceil(n/64)): " + ", ".join(f"{k} +{v}" for k, v in DF.items()))

t15 = t[t.tag == "e1_fd_1_5"]
ec1 = t15[t15.kem == "ECDH-P256"]
enc1, dec1, kg1 = ec1.encaps_us.to_numpy(float), ec1.decaps_us.to_numpy(float), ec1.keygen_us.to_numpy(float)
P(f"\nE1 (Cortex-A53, OpenSSL), componentes ECDH a 1/5 (results/e1_fisico/e1_trials.csv, ECDH-P256, 8 assinaturas, n = {len(ec1)}):")
P(f"  ECU1 keygen+derivação (encaps_us): p50 {np.median(enc1):.0f} us, p99 {p99nr(enc1):.0f} us; "
  f"ECU2 derivação (decaps_us): p50 {np.median(dec1):.0f} us, p99 {p99nr(dec1):.0f} us; "
  f"keygen ECDH (ECU2, fora da janela): p50 {np.median(kg1):.0f} us")
P("  medianas por assinatura (encaps/decaps, us): " +
  "; ".join(f"{s_} {g.encaps_us.median():.0f}/{g.decaps_us.median():.0f}" for s_, g in ec1.groupby("sig")))


def hybrid(hs, enc, dec, dF, tf, nmc=200_000, nboot=400, nb_mc=40_000):
    hs, enc, dec = map(lambda a: np.asarray(a, float), (hs, enc, dec))
    w = dF * tf
    mc = hs[rng.integers(0, len(hs), nmc)] + enc[rng.integers(0, len(enc), nmc)] + dec[rng.integers(0, len(dec), nmc)] + w
    boots = []
    for _ in range(nboot):
        h_b, e_b, d_b = (x[rng.integers(0, len(x), len(x))] for x in (hs, enc, dec))
        s_ = h_b[rng.integers(0, len(h_b), nb_mc)] + e_b[rng.integers(0, len(e_b), nb_mc)] + d_b[rng.integers(0, len(d_b), nb_mc)] + w
        boots.append(p99nr(s_))
    return dict(p50=np.median(hs) + np.median(enc) + np.median(dec) + w, p99_mc=p99nr(mc),
                p99_ci_lo=q(boots, 2.5), p99_ci_hi=q(boots, 97.5),
                p99_lo=p99nr(hs) + np.median(enc) + np.median(dec) + w,
                p99_hi=p99nr(hs) + p99nr(enc) + p99nr(dec) + w, extra_p50=np.median(enc) + np.median(dec) + w)


hrows = []
for (k, s), g in t15[t15.kem != "ECDH-P256"].groupby(["kem", "sig"]):
    h = hybrid(g.hs_us, enc1, dec1, DF[k], T_FRAME["e1_fd_1_5"])
    hrows.append(dict(bancada="E1", taxa="1/5", kem=k, sig=s, n_hs=len(g), n_ecdh=len(ec1), dF=DF[k],
                      base_p50_ms=g.hs_us.median() / 1e3, base_p99_ms=p99nr(g.hs_us) / 1e3,
                      hib_p50_ms=h["p50"] / 1e3, hib_p99_ms=h["p99_mc"] / 1e3,
                      hib_p99_ic_lo_ms=h["p99_ci_lo"] / 1e3, hib_p99_ic_hi_ms=h["p99_ci_hi"] / 1e3,
                      hib_p99_faixa_lo_ms=h["p99_lo"] / 1e3, hib_p99_faixa_hi_ms=h["p99_hi"] / 1e3,
                      extra_p50_ms=h["extra_p50"] / 1e3, fio_extra_ms=DF[k] * T_FRAME["e1_fd_1_5"] / 1e3))

# ---- E3 ----
e3f = [f for f in sorted(glob.glob(str(E3 / "Os" / "e3_*.csv"))) if "resumo" not in Path(f).name]
e3f += sorted(glob.glob(str(E3 / "e3_ML-KEM-*_Falcon-*.csv")))
e3 = pd.concat([pd.read_csv(f).assign(arquivo=Path(f).relative_to(RES).as_posix()) for f in e3f])
e3 = e3[e3.status == "ok"]
ec3 = e3[e3.kem == "ECDH-P256"]
enc3, dec3, kg3 = ec3.encaps_us.to_numpy(float), ec3.decaps_us.to_numpy(float), ec3.keygen_us.to_numpy(float)
P(f"\nE3 (ECU1 STM32G431 micro-ecc, ECU2 STM32G0B1 micro-ecc -Os), componentes ECDH "
  f"(results/e3_mcu_mcu/Os/e3_ECDH-P256_ECDSA-P256.csv e _ECDSA-P384.csv, n = {len(ec3)}):")
P(f"  ECU1 keygen+derivação: p50 {np.median(enc3)/1e3:.2f} ms, p99 {p99nr(enc3)/1e3:.2f} ms; "
  f"ECU2 derivação: p50 {np.median(dec3)/1e3:.2f} ms, p99 {p99nr(dec3)/1e3:.2f} ms; "
  f"keygen ECDH na ECU2 (fora da janela): p50 {np.median(kg3)/1e3:.2f} ms")
for (k, s), g in e3[e3.kem != "ECDH-P256"].groupby(["kem", "sig"]):
    h = hybrid(g.hs_us, enc3, dec3, DF[k], T_FRAME["e1_fd_1_5"])
    hrows.append(dict(bancada="E3", taxa="1/5", kem=k, sig=s, n_hs=len(g), n_ecdh=len(ec3), dF=DF[k],
                      base_p50_ms=g.hs_us.median() / 1e3, base_p99_ms=p99nr(g.hs_us) / 1e3,
                      hib_p50_ms=h["p50"] / 1e3, hib_p99_ms=h["p99_mc"] / 1e3,
                      hib_p99_ic_lo_ms=h["p99_ci_lo"] / 1e3, hib_p99_ic_hi_ms=h["p99_ci_hi"] / 1e3,
                      hib_p99_faixa_lo_ms=h["p99_lo"] / 1e3, hib_p99_faixa_hi_ms=h["p99_hi"] / 1e3,
                      extra_p50_ms=h["extra_p50"] / 1e3, fio_extra_ms=DF[k] * T_FRAME["e1_fd_1_5"] / 1e3,
                      fonte_hs=g.arquivo.iloc[0]))
H = pd.DataFrame(hrows)
H["fonte_hs"] = H.get("fonte_hs").fillna("e1_fisico/e1_trials.csv (e1_fd_1_5)")
H["overhead_p50_ms"] = H.hib_p50_ms - H.base_p50_ms
H["overhead_p50_pct"] = 100 * H.overhead_p50_ms / H.base_p50_ms
H["overhead_p99_ms"] = H.hib_p99_ms - H.base_p99_ms
H["overhead_p99_pct"] = 100 * H.overhead_p99_ms / H.base_p99_ms
H["natureza"] = "estimativa (base medida + componentes ECDH medidos + fio extra)"
H = pd.concat([order(H[H.bancada == b]) for b in ["E1", "E3"]]).reset_index(drop=True)
H.round(3).to_csv(OUT / "hibrido_estimativa.csv", index=False)

for b, ths in [("E1", (14.0, 20.0)), ("E3", (70.0, 100.0))]:
    d = H[H.bancada == b]
    P(f"\n-- {b}, 1/5 Mbit/s, {len(d)} combinações híbridas --")
    P(f"  sobrecarga sobre ML-KEM puro (p50): {d.overhead_p50_ms.min():.2f}–{d.overhead_p50_ms.max():.2f} ms "
      f"({d.overhead_p50_pct.min():.0f}–{d.overhead_p50_pct.max():.0f}%); (p99, MC): {d.overhead_p99_ms.min():.2f}–{d.overhead_p99_ms.max():.2f} ms "
      f"({d.overhead_p99_pct.min():.0f}–{d.overhead_p99_pct.max():.0f}%)")
    P("  por KEM (p50, ms): " + "; ".join(f"{kk} +{d[d.kem == kk].overhead_p50_ms.median():.2f} (fio +{d[d.kem == kk].fio_extra_ms.iloc[0]:.2f})"
                                          for kk in KEMS[1:]))
    for th in ths:
        P(f"  p99 < {th:g} ms: puro (medido) {int((d.base_p99_ms < th).sum())}/{len(d)} -> híbrido MC {int((d.hib_p99_ms < th).sum())}/{len(d)} "
          f"[IC sup. < limiar: {int((d.hib_p99_ic_hi_ms < th).sum())}; faixa sup. < limiar: {int((d.hib_p99_faixa_hi_ms < th).sum())}; "
          f"faixa inf. < limiar: {int((d.hib_p99_faixa_lo_ms < th).sum())}]")
        lost = d[(d.base_p99_ms < th) & (d.hib_p99_ms >= th)]
        if len(lost):
            P("     perdem o limiar: " + ", ".join(f"{r.kem}+{r.sig} ({r.base_p99_ms:.2f}->{r.hib_p99_ms:.2f})" for r in lost.itertuples()))
        near = d[(d.hib_p99_ms - th).abs() < 0.5]
        if len(near):
            P("     a menos de 0,5 ms do limiar: " + ", ".join(f"{r.kem}+{r.sig} ({r.hib_p99_ms:.2f})" for r in near.itertuples()))
    P("  tabela (p50 puro -> híbrido | p99 puro -> híbrido MC [IC95 bootstrap] {faixa}):")
    for r in d.itertuples():
        P(f"    {r.kem:11s} + {r.sig:11s}: {r.base_p50_ms:7.2f} -> {r.hib_p50_ms:7.2f} | {r.base_p99_ms:7.2f} -> {r.hib_p99_ms:7.2f} "
          f"[{r.hib_p99_ic_lo_ms:.2f}, {r.hib_p99_ic_hi_ms:.2f}] {{{r.hib_p99_faixa_lo_ms:.2f}–{r.hib_p99_faixa_hi_ms:.2f}}}")

P("\nSensibilidade E1: se a ECU1 pré-calcular também o seu par ECDH efêmero (keygen fora da janela), a parte de processamento")
P(f"  cai de p50(enc)+p50(dec) = {(np.median(enc1) + np.median(dec1)):.0f} us para aproximadamente "
  f"{(np.median(enc1) - np.median(kg1) + np.median(dec1)):.0f} us (keygen ECDH medido na ECU2 = {np.median(kg1):.0f} us usado como proxy).")
P("\nNão modelado: custo de combinar os dois segredos no KDF (fora da janela v1); verificação da assinatura sobre PK||ECDH-pub")
P("  (65 B a mais na mensagem assinada); efeitos de cache por executar ML-KEM e ECDH em sequência no mesmo processo;")
P("  na E3, a imagem Falcon da ECU2 já ocupa 127 kB de 128 kB (fisico_setup.tex), então ECDH + Falcon não cabe nessa imagem.")
(OUT / "semL_hibrido_resumo.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
