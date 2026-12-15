"""Resumo dos testes de acompanhamento da campanha 2 (sweep_campaign2b.sh).

Uso: python parse_campaign2b.py [results/campaign2b/trials.csv]
Saída: dados/campaign2b_summary.md
"""
import csv
import statistics as st
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "results" / "campaign2b" / "trials.csv"
OUT = HERE.parent / "results" / "campaign2b_summary.md"
COLS = ["hs_us", "keygen_us", "sign_us", "verify_us", "encaps_us", "decaps_us"]

rows = defaultdict(list)
for r in csv.DictReader(open(SRC, encoding="utf-8")):
    rows[(r["tag"], r["kem"], r["sig"])].append(r)


def mean(rs, c):
    return st.mean(float(x[c]) for x in rs)


def pct(rs, c, p):
    v = sorted(int(x[c]) for x in rs)
    return v[min(len(v) - 1, max(0, (p * len(v) + 99) // 100 - 1))]


combos = sorted({(k, s) for (_, k, s) in rows})
lines = ["# Campanha 2b — testes de acompanhamento", "",
         f"Fonte: `{SRC.as_posix()}`. Valores em µs. Gerado por `analysis/parse_campaign2b.py`.", ""]

lines += ["## T2 — primeiro handshake: sem × com `--preinit-rng`", "",
          "| KEM | SIG | tag | n | hs média | keygen | sign | verify | encaps | decaps |",
          "|---|---|---|---|---|---|---|---|---|---|"]
for k, s in combos:
    for t in ("startup_base", "startup_rng"):
        rs = rows.get((t, k, s))
        if rs:
            lines.append(f"| {k} | {s} | {t} | {len(rs)} | " + " | ".join(f"{mean(rs, c):.0f}" for c in COLS) + " |")
lines.append("")

lines += ["## T3 — regime estável: idle states ligados × desligados", "",
          "| KEM | SIG | tag | n | média | p50 | p99 | max | verify | encaps | decaps | resto (hs − verify − encaps − decaps) |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|"]
for k, s in combos:
    for t in ("idle_on", "idle_off", "idle_on_xl", "idle_off_xl"):
        rs = rows.get((t, k, s))
        if rs:
            m = {c: mean(rs, c) for c in COLS}
            resto = m["hs_us"] - m["verify_us"] - m["encaps_us"] - m["decaps_us"]
            lines.append(f"| {k} | {s} | {t} | {len(rs)} | {m['hs_us']:.0f} | {pct(rs, 'hs_us', 50)} | {pct(rs, 'hs_us', 99)} | "
                         f"{max(int(x['hs_us']) for x in rs)} | {m['verify_us']:.0f} | {m['encaps_us']:.0f} | "
                         f"{m['decaps_us']:.0f} | {resto:.0f} |")
lines.append("")
ok = sum(1 for rs in rows.values() for x in rs if x["ss_ok"] == "1" and x["sig_ok"] == "1")
tot = sum(len(rs) for rs in rows.values())
lines.append(f"Linhas com ss_ok=1 e sig_ok=1: {ok}/{tot}.")
OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print("wrote", OUT)
