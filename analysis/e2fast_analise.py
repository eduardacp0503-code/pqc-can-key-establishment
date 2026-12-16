"""e2fast_analise.py -- E2 re-medido com implementacoes mais rapidas (ecu1_fw_fast), 15/12/2026.

Entrada nova : results/e2_mcu/e2fast_trials.csv   (tags e2fast_<imagem>_fd_1_5, copiado de /root/fase1/e2_trials.csv)
Referencia   : os CSVs ja existentes do E2 medido (so leitura, nada e alterado):
               e2fn_trials.csv   tag e2fn_ctl_fd_1_5   (Falcon, PQClean clean, ML-KEM m4fstack)
               e2bg_trials.csv   tag e2_ctl_fd_1_5     (ML-DSA m4fstack)
               e2uc_trials.csv   tag e2uc_ctl_fd_1_5 / e2uc2_ctl_fd_1_5 (micro-ecc: ECDSA, ECDH-P256)
Saida        : results/e2_mcu/e2fast_resumo.{csv,txt}
Por combinacao: n_ok/n, hs p50/p99 (ms, nearest-rank como no artigo), verify e encaps medianos no MCU (ms), ciclos
(= us x 160, pois o REPORT usa CPU_HZ = 160 MHz) e a variacao contra a referencia. O veredito de 14 ms aqui e so
pontual (p99 < 14 ms); o veredito do artigo usa o IC de ordem do p99 com n grande (ver e2_analise do artigo).
Uso:  python analysis/e2fast_analise.py            (precisa de e2fast_trials.csv)
      python analysis/e2fast_analise.py --ref-only (so imprime a referencia, para conferir os caminhos)
"""
import sys, pathlib
import numpy as np
import pandas as pd

R = pathlib.Path(__file__).resolve().parent.parent / "results" / "e2_mcu"
THR_MS = 14.0


def nr(s, p):  # nearest-rank
    v = np.sort(np.asarray(s, dtype=float)); k = int(np.ceil(p / 100 * len(v))) - 1
    return float(v[max(k, 0)])


def load(name, tags):
    d = pd.read_csv(R / name)
    return d[d.tag.isin(tags)]


def summ(d):
    rows = []
    for (tag, k, s), g in d.groupby(["tag", "kem", "sig"]):
        o = g[g.status == "ok"]
        if len(o) == 0:
            rows.append(dict(tag=tag, kem=k, sig=s, n=len(g), n_ok=0)); continue
        rows.append(dict(tag=tag, kem=k, sig=s, n=len(g), n_ok=len(o),
                         hs_p50=nr(o.hs_us, 50) / 1e3, hs_p99=nr(o.hs_us, 99) / 1e3,
                         verify_ms=float(np.median(o.verify_us)) / 1e3, encaps_ms=float(np.median(o.encaps_us)) / 1e3,
                         verify_Mcyc=float(np.median(o.verify_us)) * 160 / 1e6, encaps_Mcyc=float(np.median(o.encaps_us)) * 160 / 1e6,
                         ss_ok=int((o.ss_ok != 0).all()), sig_ok=int((o.sig_ok == 1).all())))
    return pd.DataFrame(rows)


ref = pd.concat([
    load("e2fn_trials.csv", ["e2fn_ctl_fd_1_5"]),
    load("e2bg_trials.csv", ["e2_ctl_fd_1_5"]),
    load("e2uc_trials.csv", ["e2uc_ctl_fd_1_5", "e2uc2_ctl_fd_1_5"]),
])
rs = summ(ref); rs["tag"] = "REF(E2 medido)"
rs = rs.groupby(["kem", "sig"], as_index=False).first()
out = ["REFERENCIA (E2 medido, sem fundo, n=500; fonte: e2fn/e2bg/e2uc_trials.csv); tempos em ms", ""]
for _, r in rs.iterrows():
    if r.n_ok:
        out.append(f"  {r.kem} + {r.sig}: hs {r.hs_p50:.2f}/{r.hs_p99:.2f}  verify {r.verify_ms:.2f}  encaps {r.encaps_ms:.2f}")
if "--ref-only" not in sys.argv:
    new = pd.read_csv(R / "e2fast_trials.csv")
    ns = summ(new)
    m = ns.merge(rs[["kem", "sig", "hs_p50", "hs_p99", "verify_ms", "encaps_ms"]], on=["kem", "sig"], how="left", suffixes=("", "_ref"))
    m["d_hs_p50_pct"] = 100 * (m.hs_p50 / m.hs_p50_ref - 1)
    m["verify_speedup"] = m.verify_ms_ref / m.verify_ms
    m["encaps_speedup"] = m.encaps_ms_ref / m.encaps_ms
    m["p99_lt_14ms"] = m.hs_p99 < THR_MS
    m.to_csv(R / "e2fast_resumo.csv", index=False)
    out += ["", f"NOVO (e2fast_trials.csv); limiar {THR_MS} ms so pontual no p99", ""]
    for _, r in m.sort_values(["tag", "hs_p50"]).iterrows():
        if not r.n_ok:
            out.append(f"  [{r.tag}] {r.kem} + {r.sig}: 0/{r.n} ok"); continue
        out.append(f"  [{r.tag}] {r.kem} + {r.sig}: ok {r.n_ok}/{r.n} | hs {r.hs_p50:.2f}/{r.hs_p99:.2f} "
                   f"(ref {r.hs_p50_ref:.2f}, {r.d_hs_p50_pct:+.1f}%) | verify {r.verify_ms:.2f} ms ({r.verify_Mcyc:.2f} Mciclos; x{r.verify_speedup:.2f}) "
                   f"| encaps {r.encaps_ms:.2f} ms ({r.encaps_Mcyc:.2f} Mciclos; x{r.encaps_speedup:.2f}) "
                   f"| ss_ok={r.ss_ok} sig_ok={r.sig_ok} | p99<14ms: {'SIM' if r.p99_lt_14ms else 'nao'}")
(R / "e2fast_resumo.txt").write_text("\n".join(out) + "\n", encoding="utf-8")
print("\n".join(out))
