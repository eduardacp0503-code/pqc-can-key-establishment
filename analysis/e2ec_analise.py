"""e2ec_analise.py — E2 com curvas elípticas no MCU (06/12/2026).
Uso: python e2ec_analise.py [mbed|uecc]
  mbed: results/e2_mcu/e2ec_trials.csv (tags e2ec_/e2ec2_ ctl e bg; mbedTLS 3.6.8)
  uecc: results/e2_mcu/e2uc_trials.csv (tags e2uc_/e2uc2_ ctl; micro-ecc v2.1), comparado ao mbed sem fundo
Saída: results/e2_mcu/e2ec_resumo_<lib>.{csv,txt}"""
import sys, pandas as pd, numpy as np, pathlib
R = pathlib.Path(__file__).resolve().parent.parent / "results" / "e2_mcu"
lib = sys.argv[1] if len(sys.argv) > 1 else "mbed"
q = lambda s, p: float(np.percentile(s, p)) if len(s) else float("nan")
ok = lambda x: x[x.status == "ok"]
mb = pd.read_csv(R / "e2ec_trials.csv")
mb_ctl = mb[mb.tag.str.contains("_ctl_")]
rows, out = [], []
if lib == "mbed":
    out.append("E2, ECC no MCU com mbedTLS 3.6.8 (1/5 Mbit/s). ms: p50/p99. Sem fundo 500, com fundo 200 por combinação. Fonte e2ec_trials.csv")
    for (k, s), g in mb.groupby(["kem", "sig"], sort=False):
        a = g[g.tag.str.contains("_ctl_")]; b = g[g.tag.str.contains("_bg_")]; ao, bo = ok(a), ok(b)
        r = dict(kem=k, sig=s, ok_sem=f"{len(ao)}/{len(a)}", ok_com=f"{len(bo)}/{len(b)}",
                 hs_p50=q(ao.hs_us, 50)/1e3, hs_p99=q(ao.hs_us, 99)/1e3, hs_p50_bg=q(bo.hs_us, 50)/1e3,
                 hs_p99_bg=q(bo.hs_us, 99)/1e3, dhs_media_us=bo.hs_us.mean() - ao.hs_us.mean(),
                 verify_p50=q(ao.verify_us, 50)/1e3, encaps_p50=q(ao.encaps_us, 50)/1e3, decaps_p50=q(ao.decaps_us, 50)/1e3)
        rows.append(r)
        out.append(f"{k} + {s}: ok {r['ok_sem']} / {r['ok_com']} | hs {r['hs_p50']:.2f}/{r['hs_p99']:.2f} → fundo "
                   f"{r['hs_p50_bg']:.2f}/{r['hs_p99_bg']:.2f} (Δmédia {r['dhs_media_us']:+.0f} µs) | MCU verify "
                   f"{r['verify_p50']:.2f}, encaps {r['encaps_p50']:.2f} | decaps ECU2 {r['decaps_p50']:.2f}")
else:
    uc = pd.read_csv(R / "e2uc_trials.csv")
    out.append("E2, ECC no MCU: micro-ecc v2.1 × mbedTLS 3.6.8, sem fundo, 500/comb. ms p50. Fontes e2uc_trials.csv, e2ec_trials.csv")
    for (k, s), g in uc.groupby(["kem", "sig"], sort=False):
        u = ok(g); m = ok(mb_ctl[(mb_ctl.kem == k) & (mb_ctl.sig == s)])
        r = dict(kem=k, sig=s, ok_uecc=f"{len(u)}/{len(g)}", hs_uecc=q(u.hs_us, 50)/1e3, hs_p99_uecc=q(u.hs_us, 99)/1e3,
                 hs_mbed=q(m.hs_us, 50)/1e3, verify_uecc=q(u.verify_us, 50)/1e3, verify_mbed=q(m.verify_us, 50)/1e3,
                 encaps_uecc=q(u.encaps_us, 50)/1e3, encaps_mbed=q(m.encaps_us, 50)/1e3)
        rows.append(r)
        out.append(f"{k} + {s}: ok {r['ok_uecc']} | hs {r['hs_uecc']:.2f} (p99 {r['hs_p99_uecc']:.2f}) vs mbed {r['hs_mbed']:.2f} | "
                   f"verify {r['verify_uecc']:.2f} vs {r['verify_mbed']:.2f} | encaps {r['encaps_uecc']:.2f} vs {r['encaps_mbed']:.2f}")
t = R / "console_e2_tamper.log" if lib == "mbed" else R / "console_e2uc_tamper.log"
if t.exists(): out += ["", "Adulteração (1 em cada 2 tentativas):", *[l.rstrip() for l in t.read_text().splitlines()]]
pd.DataFrame(rows).to_csv(R / f"e2ec_resumo_{lib}.csv", index=False)
(R / f"e2ec_resumo_{lib}.txt").write_text("\n".join(out) + "\n", encoding="utf-8"); print("\n".join(out))
