"""e2fn_analise.py — E2 com Falcon no MCU (06/12/2026).
Entradas: results/e2_mcu/e2fn_trials.csv (tags e2fn_ctl_fd_1_5, e2fn_bg_fd_1_5, e2_regr_falconfw_fd_1_5)
          results/e2_mcu/e2bg_trials.csv (tag e2_ctl_fd_1_5 = ML-DSA com o firmware anterior, para a regressão)
Saída: results/e2_mcu/e2fn_resumo.{csv,txt}"""
import pandas as pd, numpy as np, pathlib
R = pathlib.Path(__file__).resolve().parent.parent / "results" / "e2_mcu"
d = pd.read_csv(R / "e2fn_trials.csv"); old = pd.read_csv(R / "e2bg_trials.csv")
ok = lambda x: x[x.status == "ok"] if "status" in x else x
q = lambda s, p: float(np.percentile(s, p))
rows, out = [], ["E2 com Falcon (PQClean clean) no MCU, 1/5 Mbit/s; tempos em ms (p50 / p99); fonte e2fn_trials.csv", ""]
for (k, s), g in d[d.tag.str.startswith("e2fn_")].groupby(["kem", "sig"]):
    a = g[g.tag == "e2fn_ctl_fd_1_5"]; b = g[g.tag == "e2fn_bg_fd_1_5"]; ao, bo = ok(a), ok(b)
    r = dict(kem=k, sig=s, n_sem=len(a), ok_sem=len(ao), n_com=len(b), ok_com=len(bo),
             hs_p50_sem=q(ao.hs_us, 50) / 1e3, hs_p99_sem=q(ao.hs_us, 99) / 1e3,
             hs_p50_com=q(bo.hs_us, 50) / 1e3, hs_p99_com=q(bo.hs_us, 99) / 1e3,
             dhs_media_us=bo.hs_us.mean() - ao.hs_us.mean(),
             verify_p50=q(ao.verify_us, 50) / 1e3, verify_cyc_p50=q(ao.verify_us, 50) * 160,
             encaps_p50=q(ao.encaps_us, 50) / 1e3, sign_ecu2_p50=q(ao.sign_us, 50) / 1e3)
    rows.append(r)
    out.append(f"{k} + {s}: ok {len(ao)}/{len(a)} sem, {len(bo)}/{len(b)} com | hs {r['hs_p50_sem']:.2f}/{r['hs_p99_sem']:.2f}"
               f" → com fundo {r['hs_p50_com']:.2f}/{r['hs_p99_com']:.2f} (Δmédia {r['dhs_media_us']:+.0f} µs) | "
               f"verify MCU {r['verify_p50']:.2f} ms ({r['verify_cyc_p50']/1e6:.2f} M ciclos), encaps {r['encaps_p50']:.2f} ms,"
               f" sign ECU2 (Variscite) {r['sign_ecu2_p50']:.2f} ms")
out += ["", "Regressão ML-DSA (firmware com Falcon, 100/comb.) × firmware anterior (e2_ctl_fd_1_5, 500/comb.): p50 hs e verify (ms)"]
n = d[d.tag == "e2_regr_falconfw_fd_1_5"]; o = old[old.tag == "e2_ctl_fd_1_5"]
for (k, s), g in ok(n).groupby(["kem", "sig"]):
    h = ok(o[(o.kem == k) & (o.sig == s)])
    out.append(f"  {k} + {s}: ok {len(g)}/{len(n[(n.kem == k) & (n.sig == s)])} | hs {q(g.hs_us,50)/1e3:.2f} vs {q(h.hs_us,50)/1e3:.2f}"
               f" | verify {q(g.verify_us,50)/1e3:.2f} vs {q(h.verify_us,50)/1e3:.2f}")
pd.DataFrame(rows).to_csv(R / "e2fn_resumo.csv", index=False)
(R / "e2fn_resumo.txt").write_text("\n".join(out) + "\n", encoding="utf-8"); print("\n".join(out))
