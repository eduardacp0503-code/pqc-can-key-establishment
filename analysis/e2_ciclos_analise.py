"""e2_ciclos_analise.py — ciclos de verify/encaps no STM32G431: 160 MHz (4 WS) × 20 MHz (0 WS) × pqm4 publicado, 06/12/2026.

Resolve o [VERIFICAR] de 30/11 ("ciclos ~1,5–2× acima do pqm4 publicado, medido a clock baixo").
Entradas:
  results/e2_mcu/e2bg_trials.csv     tag e2_ctl_fd_1_5     — firmware normal: 160 MHz, 4 wait states
  results/e2_mcu/e2slow_trials.csv   tag e2_slow20_fd_1_5  — firmware -DSLOW_CRYPTO_20MHZ: verify/encaps com HCLK
                                     = 20 MHz e 0 WS (PLL e FDCAN iguais). O REPORT continua dizendo 160 MHz, então
                                     verify_us/encaps_us gravados = ciclos / 160 em ambos -> ciclos = us × 160.
  pqm4 publicado (third_party/pqm4/benchmarks.md, commit 0dd10ee5; m4fstack; NUCLEO-L4R5ZI a 20 MHz segundo
  results/speed/ml-dsa.md; médias): encaps ML-KEM-512/768/1024 = 392 864 / 664 654 / 1 037 953;
  verify ML-DSA-44/65/87 = 3 242 333 / 5 732 397 / 9 911 514 (mensagem de 59 B).
Ressalva: aqui o verify assina/verifica a chave pública do KEM (800/1 184/1 568 B), não 59 B — mais SHAKE no μ.
Saída: results/e2_mcu/e2_ciclos_resumo.{csv,txt}
"""
from pathlib import Path
import pandas as pd

R = Path(__file__).resolve().parent.parent / "results" / "e2_mcu"
PQM4_ENC = {"ML-KEM-512": 392864, "ML-KEM-768": 664654, "ML-KEM-1024": 1037953}
PQM4_VRF = {"ML-DSA-44": 3242333, "ML-DSA-65": 5732397, "ML-DSA-87": 9911514}

a = pd.read_csv(R / "e2bg_trials.csv"); a = a[(a.tag == "e2_ctl_fd_1_5") & (a.status == "ok")]
b = pd.read_csv(R / "e2slow_trials.csv"); b = b[(b.tag == "e2_slow20_fd_1_5") & (b.status == "ok")]
rows, out = [], []
for name, col, ref, key in (("verify", "verify_us", PQM4_VRF, "sig"), ("encaps", "encaps_us", PQM4_ENC, "kem")):
    for alg, pq in ref.items():
        fa = a[a[key] == alg][col] * 160; fb = b[b[key] == alg][col] * 160
        r = dict(op=name, alg=alg, n160=len(fa), n20=len(fb), ciclos_160MHz_4WS=fa.median(), ciclos_20MHz_0WS=fb.median(),
                 pqm4=pq, razao_160_sobre_20=fa.median() / fb.median(), razao_20_sobre_pqm4=fb.median() / pq,
                 razao_160_sobre_pqm4=fa.median() / pq)
        rows.append(r)
        out.append(f"{name:6s} {alg:11s}: 160 MHz/4 WS {r['ciclos_160MHz_4WS']:>10,.0f} | 20 MHz/0 WS {r['ciclos_20MHz_0WS']:>10,.0f}"
                   f" | pqm4 {pq:>10,} | 160/20 = {r['razao_160_sobre_20']:.2f}x | 20 MHz/pqm4 = {r['razao_20_sobre_pqm4']:.2f}x"
                   f" (n = {len(fa)}/{len(fb)}, medianas, por combinação agregada)")
out.append("")
out.append("verify por combinação (a mensagem é a PK do KEM: 800 / 1 184 / 1 568 B), ciclos a 20 MHz/0 WS, mediana:")
for (kem, sig), g in b.groupby(["kem", "sig"], sort=False):
    c = g.verify_us.median() * 160
    out.append(f"  {kem:11s} + {sig}: {c:>10,.0f}  ({c / PQM4_VRF[sig]:.3f}x pqm4)")
d = pd.DataFrame(rows)
d.to_csv(R / "e2_ciclos_resumo.csv", index=False)
(R / "e2_ciclos_resumo.txt").write_text("\n".join(out) + "\n", encoding="utf-8")
print("\n".join(out))
