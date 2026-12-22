"""analise_f1.py -- resumo do handshake medido com a imagem F1 (Falcon-512 do pqm4/FN-DSA no MCU) e do controle I2 do mesmo dia.
Uso:  python -I analise_f1.py <e2_trials.csv trazido da Variscite> [tag1 tag2 ...]
      (sem tags: todas as que comecam com 'e2fnm4_')
Para cada (tag, KEM, assinatura): n_ok/n, hs p50/p99 (nearest-rank, ms), verify e encaps medianos no MCU (ms e Mciclos, ciclos =
us x 160 porque o REPORT usa CPU_HZ = 160 MHz), ss_ok/sig_ok, e se o p99 pontual fica < 14 ms.
O veredito formal do artigo (IC de ordem do p99, n = 10^4) NAO e feito aqui: se algum p99 ficar a menos de ~0,3 ms de 14 ms, repetir
com n maior (README, secao 'se ficar perto de 14 ms'). Nao altera nenhum arquivo."""
import sys
import numpy as np
import pandas as pd

THR = 14.0


def nr(s, p):
    v = np.sort(np.asarray(s, dtype=float)); k = int(np.ceil(p / 100 * len(v))) - 1
    return float(v[max(k, 0)])


d = pd.read_csv(sys.argv[1])
tags = sys.argv[2:] or sorted(t for t in d.tag.unique() if str(t).startswith("e2fnm4_"))
for tag in tags:
    for (k, s), g in d[d.tag == tag].groupby(["kem", "sig"]):
        o = g[g.status == "ok"]
        if len(o) == 0:
            print(f"[{tag}] {k} + {s}: n={len(g)} ok=0  (status: {dict(g.status.value_counts())})"); continue
        p50, p99 = nr(o.hs_us, 50) / 1e3, nr(o.hs_us, 99) / 1e3
        v, e = float(o.verify_us.median()), float(o.encaps_us.median())
        print(f"[{tag}] {k} + {s}: ok {len(o)}/{len(g)} | hs {p50:.2f}/{p99:.2f} ms | verify {v/1e3:.2f} ms ({v*160/1e6:.3f} Mciclos) | "
              f"encaps {e/1e3:.2f} ms ({e*160/1e6:.3f} Mciclos) | ss_ok={int((o.ss_ok != 0).all())} sig_ok={int((o.sig_ok == 1).all())} | "
              f"p99 < {THR:g} ms: {'SIM' if p99 < THR else 'nao'}")
