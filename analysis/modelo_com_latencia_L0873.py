"""Variante de modelo_com_latencia.py (22/12/2026): mesma conta, com L = 0,873 ms (mediana medida a 1/5 Mbit/s, e1_fechamento.txt / fisico_resultados.tex) e 1,521 para comparar. Saída: results/modelo_latencia/contagens_L_0873.txt"""
"""modelo_com_latencia.py — veredictos do modelo de tempo de fio (Tab. counts) com a latência de host L (14/12/2026).
O modelo soma processamento (vcan) + fio e ignora a latência fora do fio que a E1 mediu com
adaptadores USB (gs_usb): L = 1 521 µs (mediana; mín 1 113, máx 1 872; n = 32 combinações, calibração a 1/2 Mbit/s;
fonte: results/e1_fisico/e1_fechamento.txt). Reusa o modelo e as entradas do diretório model/ sem modificá-los
(model/wiretime/{canmodel.py, table6.py}).
L entra como constante somada à estimativa (superior e inferior). Para CAN XL não há medida; aplicar o mesmo L é
uma suposição (nó com controlador USB), registrada como tal.
Saída: results/modelo_latencia/contagens_L_0873.txt e .csv
"""
import os, sys, csv, math
BASE = os.path.dirname(os.path.abspath(__file__))
WT = os.path.join(BASE, '..', 'model', 'wiretime')
sys.path.insert(0, WT)
from canmodel import estimate_ms, required_data_rate, handshake_frames  # noqa
from table6 import TABLE6, SIGS
OUT = os.path.join(BASE, '..', 'results', 'modelo_latencia'); os.makedirs(OUT, exist_ok=True)
ML = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
DEAD = [100, 20, 10, 5]
SCEN = {"FD 1/5": ("FD", 5), "FD 1/8": ("FD", 8), "XL 10": ("XL", 10), "XL 20": ("XL", 20)}
LS = {"L=0.873": 0.873, "L=1.52": 1.521}


def count(cfg, tr, rd, D, bound, L):
    return sum(estimate_ms(TABLE6[f"{cfg}_{tr}"][(k, s)], k, s, tr, 1, rd, bound) + L <= D for k in ML for s in SIGS)


def rg(a, b):
    return f"{a}" if a == b else f"{a}-{b}"


lines, rows = [], []
for ln, L in LS.items():
    lines.append(f"== {ln} ms ==")
    for name, (tr, rd) in SCEN.items():
        cells = []
        for D in DEAD:
            pre = rg(count("steady", tr, rd, D, "upper", L), count("steady", tr, rd, D, "lower", L))
            ond = rg(count("ondemand", tr, rd, D, "upper", L), count("ondemand", tr, rd, D, "lower", L))
            cells.append(f"{pre}/{ond}")
        lines.append(f"  {name:7s} " + "  ".join(f"{D}ms {c}" for D, c in zip(DEAD, cells)))
        rows.append([ln, name] + cells)
# casos citados no texto
lines.append("\n== Casos citados (steady, superior/inferior) ==")
for k, s, tr, rd in [("ML-KEM-512", "Falcon-512", "FD", 8), ("ML-KEM-512", "ECDSA-P256", "FD", 8),
                     ("ECDH-P256", "Falcon-512", "FD", 5), ("ECDH-P256", "Falcon-512", "FD", 8),
                     ("ECDH-P256", "ECDSA-P256", "FD", 8), ("ML-KEM-768", "Falcon-512", "XL", 10)]:
    p = TABLE6[f"steady_{tr}"][(k, s)]
    lo = estimate_ms(p, k, s, tr, 1, rd, "lower"); hi = estimate_ms(p, k, s, tr, 1, rd, "upper")
    lines.append(f"  {k}+{s} {tr} 1/{rd}: L=0 {lo:.2f}-{hi:.2f}; L=1.52 {lo + 1.521:.2f}-{hi + 1.521:.2f} ms")
lines.append("\n== Taxa mínima de dados para 5 ms (estimativa superior, steady) com L = 1.52 ms ==")
for k, s in [("ECDH-P256", "Falcon-512"), ("ECDH-P256", "ECDSA-P256"), ("ML-KEM-512", "Falcon-512"),
             ("ML-KEM-768", "Falcon-512"), ("ML-KEM-768", "ML-DSA-44")]:
    for tr in ("FD", "XL"):
        p = TABLE6[f"steady_{tr}"][(k, s)]
        r0 = required_data_rate(p, k, s, tr, 5.0); rL = required_data_rate(p + 1.521, k, s, tr, 5.0)
        lines.append(f"  {tr} {k}+{s}: L=0 {r0:.1f}  L=1.52 {rL:.1f} Mbit/s")
open(os.path.join(OUT, 'contagens_L_0873.txt'), 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
with open(os.path.join(OUT, 'contagens_L_0873.csv'), 'w', newline='') as f:
    w = csv.writer(f); w.writerow(["L", "scenario"] + [f"{d}ms" for d in DEAD]); w.writerows(rows)
print('\n'.join(lines))
