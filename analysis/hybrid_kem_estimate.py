"""Estimativa (não medição) de um handshake híbrido ECDH-P256 + ML-KEM-768.

Premissas, declaradas no relatório:
- mensagens: PK = PK_ECDH (65 B) || PK_ML-KEM; CT = PK_ECDH efêmera (65 B) || CT_ML-KEM;
- processamento = máximo medido do handshake ML-KEM-768 + autenticador
  (campanha 2, steady, mesmo transporte) + média de encaps+decaps do ECDH-P256
  medida no mesmo harness (kemonly_*), isto é, as operações ECDH somadas em série;
- tempo de fio pelo modelo de wire_time_model.py (stuffing de pior caso).
Saída: dados/hybrid_kem_estimate.md
"""
import csv
import statistics as st
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import wire_time_model as w  # noqa: E402

SRC = HERE.parent / "results" / "campaign2cd" / "trials.csv"   # cpuidle profundo desligado, sem throttling
OUT = HERE.parent / "results" / "hybrid_kem_estimate.md"

R = defaultdict(list)
for r in csv.DictReader(open(SRC, encoding="utf-8")):
    R[(r["tag"], r["kem"], r["sig"])].append(r)


def mx(t, k, s):
    return max(int(x["hs_us"]) for x in R[(t, k, s)])


def m(t, k, s, c):
    return st.mean(int(x[c]) for x in R[(t, k, s)])


SIGW = {"Falcon-512": 754, "ML-DSA-44": 2422}
PK, CT = 1184, 1088
lines = ["# Estimativa: handshake híbrido ECDH-P256 + ML-KEM-768", "",
         f"Fonte do processamento: `{SRC.relative_to(HERE.parent.parent).as_posix()}`; modelo de fio: "
         "`analysis/wire_time_model.py` (stuffing de pior caso). Script: `analysis/hybrid_kem_estimate.py`.", "",
         "**É estimativa, não medição.** O processamento é a soma do máximo do ML-KEM-768 + autenticador "
         "(steady) com a média de encaps+decaps do ECDH-P256 no mesmo harness (kemonly).", ""]
for tr, tag, kemtag, rates in (("CAN FD", "noidle_steady_fd", "noidle_kemonly_fd", w.FD_RATES),
                               ("CAN XL", "noidle_steady_xl", "noidle_kemonly_xl", w.XL_RATES)):
    ecdh = m(kemtag, "ECDH-P256", "NONE", "encaps_us") + m(kemtag, "ECDH-P256", "NONE", "decaps_us")
    lines += [f"## {tr} (ECDH encaps+decaps médio = {ecdh:.0f} µs)", "",
              "| SIG | taxa | ML-KEM-768 só: total (ms) | híbrido: total (ms) | Δ (ms) | frames só / híbrido |",
              "|---|---|---|---|---|---|"]
    for sig, sw in SIGW.items():
        base_proc = mx(tag, "ML-KEM-768", sig)
        for name, rn, rd in rates:
            out = []
            for msgs, proc in (([PK, sw, CT], base_proc), ([PK + 65, sw, CT + 65], base_proc + ecdh)):
                nb, db, nf = w.handshake_bits(msgs, tr, True)
                out.append((proc + w.wire_us(nb, db, rn, rd), nf))
            lines.append(f"| {sig} | {name} | {out[0][0]/1000:.2f} | {out[1][0]/1000:.2f} | "
                         f"{(out[1][0]-out[0][0])/1000:.2f} | {out[0][1]} / {out[1][1]} |")
    lines.append("")
    if tr == "CAN XL":
        lines += ["Taxa de dados mínima (arbitração 1 Mbit/s) para caber em 5 ms e 3,5 ms:", ""]
        for sig, sw in SIGW.items():
            for lab, msgs, proc in (("só ML-KEM-768", [PK, sw, CT], mx(tag, "ML-KEM-768", sig)),
                                    ("híbrido", [PK + 65, sw, CT + 65], mx(tag, "ML-KEM-768", sig) + ecdh)):
                nb, db, _ = w.handshake_bits(msgs, tr, True)
                req = []
                for D in (5000, 3500):
                    r = next((x / 100 for x in range(100, 10001) if proc + w.wire_us(nb, db, 1.0, x / 100) <= D), None)
                    req.append("inatingível" if r is None else f"{r:.1f}")
                lines.append(f"- {sig}, {lab}: 5 ms a partir de {req[0]} Mbit/s; 3,5 ms a partir de {req[1]} Mbit/s")
        lines.append("")
OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print("wrote", OUT)
