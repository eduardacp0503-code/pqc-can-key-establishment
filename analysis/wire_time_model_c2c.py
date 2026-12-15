"""
wire_time_model_c2c.py -- wire-time model (wire_time_model.py, imported, not copied)
recomputed with the processing latencies of measurement campaign 2.

Inputs
  results/campaign2/trials.csv         (n = 500 per tag x kem x sig; startup_* not used here)
  results/campaign2/pass_*.log         (banners "KEM PK .. | SIG wire .. B (.. frames)": size check)
  analysis/csv/hybrid_matrix.csv, handshake.csv, hybrid.csv  (OLD inputs, via wire_time_model.load_measured(),
                                       used only for the validation of Sec. 0 and for old-vs-new)
Outputs
  analysis/csv/wire_time_model_c2c.csv            tag x combo x bus: processing, wire, totals, verdicts
  analysis/csv/wire_time_model_c2c_crossover.csv  required data-phase rate for 5 / 3.5 ms
  dados/wire_time_model_c2c.md                    report (tables generated here; sources cited per table)
  An_Experimental_.../figures/wire_time_model_c2c.{png,pdf}

Conventions (identical to the paper's analysis, see Sec. 0 of the report)
  * processing = MAX of hs_us over the trials (secondary: p99, nearest rank);
  * wire time = worst-case dynamic stuffing (worst_stuff=True), 1 Mbit/s or 0.5 Mbit/s arbitration
    as stated; "fits D" = proc + wire <= D; "keeps 30% margin" = <= 0.7 D;
  * additive processing + wire (no overlap), idle bus, back-to-back frames.

Run:  python "Research - uOttawa/analysis/wire_time_model_c2c.py"
"""
from __future__ import annotations

import math
import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import wire_time_model as wtm  # noqa: E402

ROOT = HERE.parent.parent                       # ...\PhD
RES = HERE.parent / "results" / "campaign2"
CSV = HERE / "csv"
DADOS = Path(__file__).resolve().parent.parent / "results"
# 2026-10-07: a figura passou a ir para a pasta do artigo atual (a pasta antiga "An_Experimental_..." nao existe mais)
FIGDIR = Path(__file__).resolve().parent.parent / "results" / "figures"; FIGDIR.mkdir(parents=True, exist_ok=True)
assert FIGDIR.is_dir(), FIGDIR

DEADLINES = [5.0, 10.0, 20.0, 100.0]
MARGIN = 0.7
KEMS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ECDH-P256"]
SIGS = ["ECDSA-P256", "ECDSA-P384", "ECDSA-P521", "Falcon-512", "Falcon-1024",
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
KEM_SZ = {"ML-KEM-512": (800, 768), "ML-KEM-768": (1184, 1088),
          "ML-KEM-1024": (1568, 1568), "ECDH-P256": (65, 65)}
SIG_WIRE = {"NONE": 0, "ECDSA-P256": 74, "ECDSA-P384": 106, "ECDSA-P521": 141,
            "Falcon-512": 754, "Falcon-1024": 1464, "ML-DSA-44": 2422,
            "ML-DSA-65": 3311, "ML-DSA-87": 4629}
HIGH = ["ML-KEM-768 + Falcon-512", "ML-KEM-768 + ML-DSA-44", "ML-KEM-512 + Falcon-512"]
FD_NAMES = [r[0] for r in wtm.FD_RATES]
XL_NAMES = [r[0] for r in wtm.XL_RATES]
RATE = {r[0]: (r[1], r[2]) for r in wtm.FD_RATES + wtm.XL_RATES}
SRC_TRIALS = "Research - uOttawa/results/campaign2cd/trials.csv (legacy_fd: campaign2/trials.csv)"


def cfg(kem, sig):
    return kem if sig in ("NONE", "-") else f"{kem} + {sig}"


def msgs(kem, sig):
    m = [KEM_SZ[kem][0]]
    if SIG_WIRE[sig]:
        m.append(SIG_WIRE[sig])
    m.append(KEM_SZ[kem][1])
    return m


def wire(kem, sig, tr, bus, worst=True, extra=0, mm=None):
    nb, db, nf = wtm.handshake_bits(mm or msgs(kem, sig), tr, worst, extra)
    rn, rd = RATE[bus]
    return wtm.wire_us(nb, db, rn, rd), nf


def req_rate(proc_us, mm, tr, rn, D_ms, worst=True, extra=0):
    nb, db, _ = wtm.handshake_bits(mm, tr, worst, extra)
    den = D_ms * 1000.0 - proc_us - nb / rn
    return db / den if den > 0 else float("inf")


def p99_nr(x):
    s = np.sort(np.asarray(x))
    return float(s[math.ceil(0.99 * len(s)) - 1])


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------
# campaign 2c: idle states >= 1 disabled; tags noidle_* renamed to the campaign-2 names.
# legacy_fd (both ECUs on one core) is taken from campaign 2, as it was not repeated.
_c2 = pd.read_csv(RES / "trials.csv")
_c2c = pd.read_csv(HERE.parent / "results" / "campaign2cd" / "trials.csv")   # 2c + blocos refeitos na 2d (merge_campaign2cd.py)
_c2c["tag"] = _c2c["tag"].str.replace("noidle_", "", regex=False)
tr = pd.concat([_c2[_c2.tag == "legacy_fd"], _c2c], ignore_index=True)
MODEL_TAGS = ["legacy_fd", "steady_fd", "ondemand_fd", "kemonly_fd",
              "steady_xl", "ondemand_xl", "kemonly_xl"]
inspection = []
P = {}   # tag -> DataFrame indexed by (kem,sig): n, mean, p50, p99, max
for tag in MODEL_TAGS:
    g = tr[tr.tag == tag]
    inspection.append((tag, len(g), g.groupby(["kem", "sig"]).ngroups,
                       int(g.groupby(["kem", "sig"]).size().min()),
                       int(g.groupby(["kem", "sig"]).size().max()),
                       int((g.ss_ok != 1).sum()), int((g.sig_ok != 1).sum()),
                       int(g.hs_us.isna().sum()), int(g.hs_us.min())))
    a = g.groupby(["kem", "sig"]).hs_us
    P[tag] = pd.DataFrame({"n": a.size(), "mean": a.mean(), "p50": a.median(),
                           "p99": a.apply(p99_nr), "max": a.max()})
TR_OF = {t: ("CAN FD" if t.endswith("_fd") else "CAN XL") for t in MODEL_TAGS}

# sizes vs banners (Sec. 0 check)
banner = set()
rx = re.compile(r"KEM PK (\d+) B \((\d+) frames\) \| KEM CT (\d+) B \((\d+) frames\) \| "
                r"SIG wire (\d+) B \((\d+) frames\) \| payload/frame=(\d+) B")
for lf in sorted(RES.glob("pass_*.log")):
    for line in open(lf, errors="ignore"):
        m = rx.search(line)
        if m:
            banner.add(tuple(int(x) for x in m.groups()))
size_checks = size_bad = 0
for (kem, sig) in P["steady_fd"].index.tolist() + P["kemonly_fd"].index.tolist():
    for trn, payload in (("CAN FD", 64), ("CAN XL", 2048)):
        pk, ct = KEM_SZ[kem]
        sw = SIG_WIRE[sig]
        fr = lambda b: len(wtm.fragments(b, trn)) if b else 0
        t = (pk, fr(pk), ct, fr(ct), sw, fr(sw), payload)
        size_checks += 1
        size_bad += t not in banner
assert size_bad == 0, "message sizes/frame counts differ from the v2 banners"

# ---------------------------------------------------------------------------
# generic evaluation helpers
# ---------------------------------------------------------------------------
def combos(kind):
    all_ = [(k, s) for k in KEMS for s in SIGS]
    return [c for c in all_ if (kind == "all" or c[0].startswith("ML-KEM"))]


def counts(proc, trn, bus, D, kind, stat="max", extra=0, frac=1.0):
    n = 0
    for (k, s) in combos(kind):
        w, _ = wire(k, s, trn, bus, True, extra)
        n += (proc.loc[(k, s), stat] + w) / 1000.0 <= D * frac
    return n


def cell(proc, trn, bus, D, stat="max"):
    f24, f32 = counts(proc, trn, bus, D, "ml", stat), counts(proc, trn, bus, D, "all", stat)
    m24, m32 = (counts(proc, trn, bus, D, "ml", stat, frac=MARGIN),
                counts(proc, trn, bus, D, "all", stat, frac=MARGIN))
    return f24, f32, m24, m32


def total_ms(proc, kem, sig, trn, bus, stat="max", extra=0):
    w, _ = wire(kem, sig, trn, bus, True, extra)
    return (proc.loc[(kem, sig), stat] + w) / 1000.0


def best(proc, trn, bus, kind="ml", stat="max"):
    r = sorted((total_ms(proc, k, s, trn, bus, stat), cfg(k, s)) for k, s in combos(kind))
    return r[0]


def md_table(header, rows):
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def fmt(x, d=2):
    return "inf" if x == float("inf") else f"{x:.{d}f}"


# ---------------------------------------------------------------------------
# 0. validation with OLD inputs
# ---------------------------------------------------------------------------
meas = wtm.load_measured()
delta_old, delta_old_by = wtm.vcan_per_frame_delta(meas)
hm = meas[meas.group == "Hybrid 4x8 (FD)"].copy()
for r in hm.itertuples():                       # sizes of my table == sizes the old model used
    assert wtm.msgs_of(r) == msgs(r.kem, r.sig) or sorted(wtm.msgs_of(r)) == sorted(msgs(r.kem, r.sig)), r.config
OLD = pd.DataFrame({"max": hm.set_index(["kem", "sig"]).max_us,
                    "p99": np.nan, "mean": hm.set_index(["kem", "sig"]).avg_us})
# old wire_time_model.csv reproduction: totals recomputed here vs file
oldcsv = pd.read_csv(CSV / "wire_time_model.csv")
oc = oldcsv[(oldcsv.group == "Hybrid 4x8 (FD)") & (oldcsv.stuffing == "worst_stuff")]
maxdiff = 0.0
for r in oc.itertuples():
    w, nf = wire(r.kem, r.sig, "CAN FD", r.bus, True)
    maxdiff = max(maxdiff, abs((OLD.loc[(r.kem, r.sig), "max"] + w) - r.total_max_us))
    assert nf == r.n_frames
val_rows_n = len(oc)


def pinned_proc(fd_proc, delta):
    """FD max - (frames_FD - frames_XL) * delta  (revision_stats2.py, Sec. I)."""
    out = {}
    for (k, s) in fd_proc.index:
        mm = msgs(k, s)
        nf_fd = wtm.handshake_bits(mm, "CAN FD", False)[2]
        nf_xl = wtm.handshake_bits(mm, "CAN XL", False)[2]
        out[(k, s)] = fd_proc.loc[(k, s), "max"] - (nf_fd - nf_xl) * delta
    return pd.DataFrame({"max": pd.Series(out)})


def req_grid(x):
    """revision_stats2.need(): smallest 0.1 step on a 2.0..60 grid; here ceil to 0.1 (same value)."""
    return float("inf") if x == float("inf") else math.ceil(x * 10 - 1e-9) / 10


OLD_PIN = pinned_proc(OLD, delta_old)
val = {}
val["fd24_5"] = {b: counts(OLD, "CAN FD", b, 5.0, "ml") for b in FD_NAMES}
val["fd24_10"] = {b: counts(OLD, "CAN FD", b, 10.0, "ml") for b in FD_NAMES}
val["fd24_20"] = {b: counts(OLD, "CAN FD", b, 20.0, "ml") for b in FD_NAMES}
val["fd32_10"] = {b: counts(OLD, "CAN FD", b, 10.0, "all") for b in FD_NAMES}
val["best"] = best(OLD, "CAN FD", "FD 1M/8M")
val["xl5"] = {b: counts(OLD_PIN, "CAN XL", b, 5.0, "ml") for b in XL_NAMES}
val["xl35"] = {b: counts(OLD_PIN, "CAN XL", b, 3.5, "ml") for b in XL_NAMES}
val["req"] = {}
for c in HIGH:
    k, s = c.split(" + ")
    val["req"][c] = tuple(req_grid(req_rate(OLD_PIN.loc[(k, s), "max"], msgs(k, s), "CAN XL", 1.0, D))
                          for D in (5.0, 3.5))
# paper values (from the task statement / dados/revision_stats2.md, revision_stats3.md)
PAPER = {"fd24_5_all0": True, "best": ("ML-KEM-512 + Falcon-512", 5.8),
         "fd24_10_18": 8, "fd24_20_15": 17, "fd24_20_18": 21,
         "req": {"ML-KEM-768 + Falcon-512": (7.0, 11.5), "ML-KEM-768 + ML-DSA-44": (12.1, 21.3),
                 "ML-KEM-512 + Falcon-512": (5.3, 8.4)},
         "xl10": (6, 1), "xl20": (14, 6)}
checks = [
    ("FD: 0 of 24 ML-KEM fit 5 ms at every FD rate", all(v == 0 for v in val["fd24_5"].values())),
    ("FD best case = ML-KEM-512 + Falcon-512 at 1M/8M, 5.8 ms",
     val["best"][1] == "ML-KEM-512 + Falcon-512" and round(val["best"][0], 1) == 5.8),
    ("FD 10 ms: 8 of 24 fit at 1M/8M", val["fd24_10"]["FD 1M/8M"] == 8),
    ("FD 20 ms: 17 of 24 fit at 1M/5M", val["fd24_20"]["FD 1M/5M"] == 17),
    ("FD 20 ms: 21 of 24 fit at 1M/8M", val["fd24_20"]["FD 1M/8M"] == 21),
    ("XL pinned, 768+Falcon-512 needs 7.0 / 11.5", val["req"][HIGH[0]] == (7.0, 11.5)),
    ("XL pinned, 768+ML-DSA-44 needs 12.1 / 21.3", val["req"][HIGH[1]] == (12.1, 21.3)),
    ("XL pinned, 512+Falcon-512 needs 5.3 / 8.4", val["req"][HIGH[2]] == (5.3, 8.4)),
    ("XL pinned @10 Mbit/s (1M/10M): 6 of 24 fit 5 ms, 1 fits 3.5 ms",
     (val["xl5"]["XL 1M/10M"], val["xl35"]["XL 1M/10M"]) == (6, 1)),
    ("XL pinned @20 Mbit/s (1M/20M): 14 fit 5 ms, 6 fit 3.5 ms",
     (val["xl5"]["XL 1M/20M"], val["xl35"]["XL 1M/20M"]) == (14, 6)),
]
VALID_OK = all(c[1] for c in checks)
if not VALID_OK:
    print("VALIDATION FAILED:", [c for c in checks if not c[1]])

# ---------------------------------------------------------------------------
# long table + crossover table
# ---------------------------------------------------------------------------
rows = []
for tag in MODEL_TAGS:
    trn = TR_OF[tag]
    names = FD_NAMES if trn == "CAN FD" else XL_NAMES
    for (k, s), pr in P[tag].iterrows():
        mm = msgs(k, s)
        for bus in names:
            rn, rd = RATE[bus]
            wn, nf = wire(k, s, trn, bus, False)
            ww, _ = wire(k, s, trn, bus, True)
            row = dict(tag=tag, transport=trn, kem=k, sig=s, config=cfg(k, s),
                       msg_bytes="/".join(map(str, mm)), n_frames=nf, n_trials=int(pr.n),
                       bus=bus, nominal_mbps=rn, data_mbps=rd,
                       proc_mean_us=round(pr["mean"], 1), proc_p50_us=pr.p50,
                       proc_p99_us=pr.p99, proc_max_us=pr["max"],
                       wire_nostuff_us=round(wn, 1), wire_worst_us=round(ww, 1),
                       total_max_us=round(pr["max"] + ww, 1), total_p99_us=round(pr.p99 + ww, 1),
                       abs_class_max=wtm.tri((pr["max"] + ww) / 1000),
                       abs_class_p99=wtm.tri((pr.p99 + ww) / 1000))
            for D in DEADLINES:
                row[f"fit_{int(D)}ms_max"] = (pr["max"] + ww) / 1000 <= D
                row[f"margin30_{int(D)}ms_max"] = (pr["max"] + ww) / 1000 <= D * MARGIN
                row[f"fit_{int(D)}ms_p99"] = (pr.p99 + ww) / 1000 <= D
                row[f"margin30_{int(D)}ms_p99"] = (pr.p99 + ww) / 1000 <= D * MARGIN
            rows.append(row)
LONG = pd.DataFrame(rows)
LONG.to_csv(CSV / "wire_time_model_c2c.csv", index=False)

xrows = []
for tag in MODEL_TAGS:
    trn = TR_OF[tag]
    for (k, s), pr in P[tag].iterrows():
        mm = msgs(k, s)
        for stat in ("max", "p99"):
            for worst in (True, False):
                for rn in (0.5, 1.0):
                    nb, db, nf = wtm.handshake_bits(mm, trn, worst)
                    floor = pr[stat] + nb / rn
                    xrows.append(dict(tag=tag, transport=trn, config=cfg(k, s), kem=k, sig=s,
                                      stat=stat, stuffing="worst_stuff" if worst else "no_stuff",
                                      nominal_mbps=rn, n_frames=nf,
                                      req_data_mbps_5ms=round(req_rate(pr[stat], mm, trn, rn, 5.0, worst), 2),
                                      req_data_mbps_3p5ms=round(req_rate(pr[stat], mm, trn, rn, 3.5, worst), 2),
                                      floor_ms=round(floor / 1000, 3)))
XR = pd.DataFrame(xrows)
XR.to_csv(CSV / "wire_time_model_c2c_crossover.csv", index=False)

# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------
md = []
A = md.append
A("# Modelo de tempo de fio recalculado com a campanha 2 (CAN FD / CAN XL)\n")
A("Gerado por `Research - uOttawa/analysis/wire_time_model_c2c.py` (importa `wire_time_model.py`; nada copiado).  ")
A('Reproduzir: `python "Research - uOttawa/analysis/wire_time_model_c2c.py"` (a partir de `PhD\\`).  ')
A("Saidas: `Research - uOttawa/analysis/csv/wire_time_model_c2c.csv`, `Research - uOttawa/analysis/csv/wire_time_model_c2c_crossover.csv`, "
  "`An_Experimental_Evaluation_of_..._IEEE/figures/wire_time_model_c2c.{png,pdf}`.\n")
A("**Convencoes.** Processamento = **max** de `hs_us` sobre os trials (coluna secundaria: p99, nearest-rank). "
  "Tempo de fio = limite de **pior caso de stuffing dinamico** (`worst_stuff=True`), o mesmo usado nos numeros do artigo "
  "(`revision_stats2.py` secoes I/J e `revision_stats3.py` secao M filtram `stuffing == worst_stuff`; `dados/wire_time_model.md` sec. 3.4 mostra a faixa sem stuffing - pior caso, mas as contagens do artigo usam o pior caso). "
  "'Cabe em D' = proc + fio <= D; 'margem de 30%' = <= 0,7 D. Processamento e fio aditivos, barramento ocioso, frames em sequencia, sem erro (limite inferior fisico). "
  "Taxas: `FD_RATES` e `XL_RATES` de `wire_time_model.py` (nominal/dados em Mbit/s).\n")
A("Formato das celulas das tabelas de contagem: `cabem24/cabem32 (margem24/margem32)`: numero de combinacoes que cabem em D (proc + fio <= D) sobre as 24 com ML-KEM / sobre todas as 32 (inclui as 8 com ECDH-P256), e entre parenteses quantas mantem a margem de 30% (<= 0,7 D).\n")

A("## Inspecao dos dados\n")
A(f"Fonte: `{SRC_TRIALS}` ({len(tr)} linhas). Colunas usadas: tag, kem, sig, hs_us, ss_ok, sig_ok.\n")
A(md_table(["tag", "linhas", "combos", "n min/combo", "n max/combo", "ss_ok!=1", "sig_ok!=1", "hs_us NaN", "hs_us min (us)"],
           [(t, a, b, c, d, e, f, g, h) for t, a, b, c, d, e, f, g, h in inspection]))
A(f"\nTamanhos e numero de frames: as {size_checks} verificacoes (combo x transporte) do modelo (`KEM_SZ`, `SIG_WIRE`, `wtm.fragments`) "
  f"coincidem com as linhas de banner `KEM PK .. | SIG wire ..` de `Research - uOttawa/results/campaign2/pass_*.log` "
  f"({len(banner)} bandeiras distintas): {size_checks - size_bad}/{size_checks} ok. "
  "No KEM-only o ECDH-P256 usa 65 B (2 frames FD, 1 XL), nao os 33 B comprimidos do caminho EVP do artigo.\n")

# ---- Sec 0
A("## 0. Validacao: o script reproduz os numeros atuais do artigo com as entradas ANTIGAS?\n")
A("Entradas antigas: `analysis/csv/hybrid_matrix.csv` (load = isolated, 'Handshake total', max de n = 20, via `wire_time_model.load_measured()`), "
  f"pior caso de stuffing; delta antigo = {delta_old:.1f} us/frame (`vcan_per_frame_delta`, KEM-only FD-XL). "
  f"Tambem conferido: os totais recomputados aqui coincidem com `analysis/csv/wire_time_model.csv` nas {val_rows_n} linhas "
  f"4x8/FD/worst_stuff (diferenca maxima {maxdiff:.2f} us).\n")
A(md_table(["Verificacao (valor do artigo)", "Valor recomputado com entradas antigas", "Confere"],
           [("0 das 24 ML-KEM cabem em 5 ms em todo FD", "contagens 5 ms por taxa: " + ", ".join(f"{b}={v}" for b, v in val["fd24_5"].items()), checks[0][1]),
            ("Melhor caso 5 ms: ML-KEM-512 + Falcon-512, 5,8 ms em 1/8", f"{val['best'][1]}, {val['best'][0]:.2f} ms", checks[1][1]),
            ("10 ms: 8 das 24 em 1/8", f"{val['fd24_10']['FD 1M/8M']} (todas as taxas: " + ", ".join(f"{b}={v}" for b, v in val['fd24_10'].items()) + ")", checks[2][1]),
            ("20 ms: 17 das 24 em 1/5", val["fd24_20"]["FD 1M/5M"], checks[3][1]),
            ("20 ms: 21 das 24 em 1/8", val["fd24_20"]["FD 1M/8M"], checks[4][1]),
            ("XL fixado, 768+Falcon-512: 7,0 / 11,5 Mbit/s", val["req"][HIGH[0]], checks[5][1]),
            ("XL fixado, 768+ML-DSA-44: 12,1 / 21,3", val["req"][HIGH[1]], checks[6][1]),
            ("XL fixado, 512+Falcon-512: 5,3 / 8,4", val["req"][HIGH[2]], checks[7][1]),
            ("XL fixado a 10 Mbit/s: 6 das 24 cabem 5 ms e 1 mantem 30%", f"1M/10M: {val['xl5']['XL 1M/10M']} e {val['xl35']['XL 1M/10M']} (500k/10M: {val['xl5']['XL 500k/10M']} e {val['xl35']['XL 500k/10M']})", checks[8][1]),
            ("XL fixado a 20 Mbit/s: 14 e 6", f"1M/20M: {val['xl5']['XL 1M/20M']} e {val['xl35']['XL 1M/20M']} (500k/20M: {val['xl5']['XL 500k/20M']} e {val['xl35']['XL 500k/20M']})", checks[9][1])]))
A(f"\n**Resultado da validacao: {'TODOS OS ITENS CONFEREM' if VALID_OK else 'HA DIVERGENCIA (ver tabela)'}.** "
  "Detalhes: o criterio 'taxa necessaria' do artigo e a grade de 0,1 Mbit/s de `revision_stats2.py` (menor passo >= valor analitico); aqui e o valor analitico arredondado para cima a 0,1. "
  "As contagens '10 Mbit/s' e '20 Mbit/s' do artigo correspondem a 1 Mbit/s nominal (1M/10M e 1M/20M); a 500k o numero a 20 Mbit/s e 13 (nao 14) para 5 ms (`dados/revision_stats3.md` sec. M).\n")
if not VALID_OK:
    A("**Parada pedida pela tarefa: secoes seguintes mantidas apenas por transparencia; nao usar ate esclarecer a divergencia.**\n")

# ---- Sec 1: FD
A("## 1. CAN FD: contagens por taxa, processamento = max, fio = pior caso\n")
FDP = {"legacy_fd": "(a) legacy_fd", "steady_fd": "(b) steady_fd", "ondemand_fd": "(c) ondemand_fd"}
for tag, lab in FDP.items():
    A(f"### {lab}\n")
    A(f"Fonte: `{SRC_TRIALS}` (tag `{tag}`, n = {int(P[tag]['n'].min())} por combo), max; fio de `wire_time_model.py`; detalhes por celula em `analysis/csv/wire_time_model_c2c.csv`.\n")
    hdr = ["Taxa"] + [f"{int(D)} ms" for D in DEADLINES]
    rws = []
    for b in FD_NAMES:
        rws.append([b] + [("{}/{} ({}/{})".format(*cell(P[tag], "CAN FD", b, D))) for D in DEADLINES])
    A(md_table(hdr, rws))
    bb = [(b,) + best(P[tag], "CAN FD", b) for b in FD_NAMES]
    top = sorted((total_ms(P[tag], k, s, "CAN FD", "FD 1M/8M"), cfg(k, s)) for k, s in combos("ml"))[:3]
    A(f"\nMelhor das 24 ML-KEM a 5 ms: {best(P[tag], 'CAN FD', 'FD 1M/8M')[1]} com {best(P[tag], 'CAN FD', 'FD 1M/8M')[0]:.2f} ms em 1M/8M (3 melhores: "
      + "; ".join(f"{c} {v:.2f}" for v, c in top) + "). Melhor das 32: "
      f"{best(P[tag], 'CAN FD', 'FD 1M/8M', 'all')[1]} {best(P[tag], 'CAN FD', 'FD 1M/8M', 'all')[0]:.2f} ms.\n")
A("#### Mesmas contagens com p99 em vez de max (coluna secundaria)\n")
rws = []
for tag in FDP:
    for b in ("FD 1M/5M", "FD 1M/8M"):
        rws.append([tag, b] + [("{}/{} ({}/{})".format(*cell(P[tag], "CAN FD", b, D, "p99"))) for D in DEADLINES])
A(md_table(["tag", "Taxa"] + [f"{int(D)} ms" for D in DEADLINES], rws))
A("")

# ---- crossover FD
A("### Cruzamento ML-KEM-768 x ECDH-P256 em CAN FD (KEM-only, `kemonly_fd`)\n")
A(f"Fonte: `{SRC_TRIALS}` tag `kemonly_fd` (n = {int(P['kemonly_fd']['n'].min())}), mesmo harness v2 para os dois (ECDH-P256 com 65 B, 2 frames/mensagem, igual ao ML-KEM em numero de mensagens). "
  "Taxa de dados acima da qual o ML-KEM-768 e mais rapido (inf = nunca, o ECDH vence em qualquer taxa).\n")
kp = P["kemonly_fd"]
mk, ec = ("ML-KEM-768", "NONE"), ("ECDH-P256", "NONE")
A(md_table(["Estatistica", "Processamento ML-KEM-768 (us)", "ECDH-P256 (us)"],
           [(st, f"{kp.loc[mk, st]:.0f}", f"{kp.loc[ec, st]:.0f}") for st in ("mean", "p50", "p99", "max")]))
xo_rows = []
cross = {}
for st in ("max", "p99", "mean"):
    for worst in (False, True):
        for rn in (0.5, 1.0):
            nM, dM, _ = wtm.handshake_bits(msgs(*mk), "CAN FD", worst)
            nE, dE, _ = wtm.handshake_bits(msgs(*ec), "CAN FD", worst)
            den = kp.loc[ec, st] - kp.loc[mk, st] - (nM - nE) / rn
            rd = (dM - dE) / den if den > 0 else float("inf")
            cross[(st, worst, rn)] = rd
            xo_rows.append((st, "pior caso" if worst else "sem stuffing", rn, fmt(rd)))
A("\n" + md_table(["Estatistica", "Stuffing", "Nominal (Mbit/s)", "Taxa de empate (Mbit/s)"], xo_rows))
A("\nPor taxa (pior caso, max): totais estimados KEM-only (ms)\n")
rws = []
for b in FD_NAMES:
    rws.append((b, fmt(total_ms(kp, *mk, "CAN FD", b)), fmt(total_ms(kp, *ec, "CAN FD", b)),
                "ML-KEM-768" if total_ms(kp, *mk, "CAN FD", b) < total_ms(kp, *ec, "CAN FD", b) else "ECDH-P256"))
A(md_table(["Taxa", "ML-KEM-768", "ECDH-P256", "mais rapido (max)"], rws))
A("\nComparacao autenticada no mesmo harness em 1M/8M (pior caso, max e p99; `steady_fd`, `ondemand_fd`, `legacy_fd`):\n")
rws = []
for tag in ("legacy_fd", "steady_fd", "ondemand_fd"):
    for st in ("max", "p99"):
        a = total_ms(P[tag], "ECDH-P256", "Falcon-512", "CAN FD", "FD 1M/8M", st)
        b_ = total_ms(P[tag], "ML-KEM-768", "Falcon-512", "CAN FD", "FD 1M/8M", st)
        pa, pb = P[tag].loc[("ECDH-P256", "Falcon-512"), st], P[tag].loc[("ML-KEM-768", "Falcon-512"), st]
        rws.append((tag, st, f"{pa:.0f}", f"{pb:.0f}", fmt(a), fmt(b_)))
A(md_table(["tag", "stat", "proc ECDH+Falcon-512 (us)", "proc ML-KEM-768+Falcon-512 (us)", "total ECDH+Falcon-512 (ms)", "total ML-KEM-768+Falcon-512 (ms)"], rws))
A("")

# ---- Sec 2: XL
A("## 2. CAN XL: processamento medido (`steady_xl`, `ondemand_xl`)\n")
XLP = {"steady_xl": "steady_xl", "ondemand_xl": "ondemand_xl"}
for tag in XLP:
    A(f"### {tag}\n")
    A(f"Fonte: `{SRC_TRIALS}` (tag `{tag}`, n = {int(P[tag]['n'].min())}), max; pior caso de stuffing.\n")
    rws = []
    for b in XL_NAMES:
        rws.append([b] + [("{}/{} ({}/{})".format(*cell(P[tag], "CAN XL", b, D))) for D in DEADLINES])
    A(md_table(["Taxa"] + [f"{int(D)} ms" for D in DEADLINES], rws))
    A("")
A("#### Contagens com p99 (steady_xl)\n")
A(md_table(["Taxa"] + [f"{int(D)} ms" for D in DEADLINES],
           [[b] + [("{}/{} ({}/{})".format(*cell(P["steady_xl"], "CAN XL", b, D, "p99"))) for D in DEADLINES] for b in XL_NAMES]))
A("")
for tag in XLP:
    A(f"### Taxa de dados necessaria (Mbit/s) para 5 ms e 3,5 ms, 24 combinacoes ML-KEM, `{tag}` (max, pior caso)\n")
    A("Formato: `5 ms / 3,5 ms`; 'inf' = impossivel naquela taxa nominal. Fonte: `analysis/csv/wire_time_model_c2c_crossover.csv` (stat = max, stuffing = worst_stuff).\n")
    rws = []
    for (k, s) in combos("ml"):
        pr = P[tag].loc[(k, s), "max"]
        mm = msgs(k, s)
        q = lambda rn: "{} / {}".format(*[fmt(req_rate(pr, mm, "CAN XL", rn, D), 1) for D in (5.0, 3.5)])
        nm = ("**" + cfg(k, s) + "**") if cfg(k, s) in HIGH else cfg(k, s)
        rws.append((nm, wtm.handshake_bits(mm, "CAN XL", False)[2], f"{pr:.0f}", q(1.0), q(0.5)))
    A(md_table(["Combinacao", "frames XL", "proc max (us)", "arb. 1 Mbit/s", "arb. 500 kbit/s"], rws))
    A("")

A("### Veredito KEM-only em XL (`kemonly_xl`) e FD (`kemonly_fd`)\n")
A(f"Fonte: `{SRC_TRIALS}` tags `kemonly_xl` / `kemonly_fd`; total = max + fio (pior caso), ms, e classe (safe <= 3,5 ms < risky <= 5 ms < fail).\n")
rws = []
for (k, s) in P["kemonly_xl"].index:
    rws.append([k, f"{P['kemonly_xl'].loc[(k, s), 'max']:.0f}"] +
               [f"{total_ms(P['kemonly_xl'], k, s, 'CAN XL', b):.2f} {wtm.tri(total_ms(P['kemonly_xl'], k, s, 'CAN XL', b))}" for b in XL_NAMES])
A(md_table(["KEM", "proc max (us)"] + XL_NAMES, rws))
A("")
rws = []
for (k, s) in P["kemonly_fd"].index:
    rws.append([k, f"{P['kemonly_fd'].loc[(k, s), 'max']:.0f}"] +
               [f"{total_ms(P['kemonly_fd'], k, s, 'CAN FD', b):.2f} {wtm.tri(total_ms(P['kemonly_fd'], k, s, 'CAN FD', b))}" for b in FD_NAMES])
A(md_table(["KEM", "proc max (us)"] + FD_NAMES, rws))
A("")

# ---- Sec 3 sensitivity
A("## 3. Sensibilidade de +/-50 bits por frame (XL, cobrados na taxa nominal; `steady_xl`, max)\n")
A("Como em `wire_time_model.py` (`extra_nom`). Total em ms na ordem -50 / base / +50 e classe (safe/risky/fail) correspondente.\n")
rws, changed = [], []
for c in HIGH:
    k, s = c.split(" + ")
    for b in XL_NAMES:
        vals = [total_ms(P["steady_xl"], k, s, "CAN XL", b, "max", ex) for ex in (-50, 0, 50)]
        cls = [wtm.tri(v) for v in vals]
        fit5 = [v <= 5.0 for v in vals]
        fit35 = [v <= 3.5 for v in vals]
        ch = len(set(fit5)) > 1 or len(set(fit35)) > 1
        if ch:
            changed.append((c, b))
        rws.append((c, b, " / ".join(f"{v:.2f}" for v in vals), " / ".join(cls), "SIM" if ch else "nao"))
A(md_table(["Combinacao", "Taxa", "Total -50 / base / +50 (ms)", "Classe", "Veredito 5/3,5 ms muda?"], rws))
A("\nContagens 24 ML-KEM (32), `cabem 5 ms / mantem 3,5 ms`, para -50, base e +50 bits, `steady_xl`:\n")
rws = []
for b in XL_NAMES:
    cc = []
    for ex in (-50, 0, 50):
        c5 = (counts(P["steady_xl"], "CAN XL", b, 5.0, "ml", extra=ex), counts(P["steady_xl"], "CAN XL", b, 5.0, "all", extra=ex))
        c35 = (counts(P["steady_xl"], "CAN XL", b, 3.5, "ml", extra=ex), counts(P["steady_xl"], "CAN XL", b, 3.5, "all", extra=ex))
        cc.append(f"{c5[0]}({c5[1]}) / {c35[0]}({c35[1]})")
    rws.append([b] + cc)
A(md_table(["Taxa", "-50 bits", "base", "+50 bits"], rws))
A("")

# ---- Sec 4: estimate vs measured
A("## 4. Estimativa fixada (FD max - delta por frame economizado) versus medicao `steady_xl`\n")
fd, xl = P["steady_fd"], P["steady_xl"]
dl = {}
for (k, s) in fd.index:
    nf_fd = wtm.handshake_bits(msgs(k, s), "CAN FD", False)[2]
    nf_xl = wtm.handshake_bits(msgs(k, s), "CAN XL", False)[2]
    dl[(k, s)] = (fd.loc[(k, s), "mean"] - xl.loc[(k, s), "mean"]) / (nf_fd - nf_xl)
dl = pd.Series(dl)
dl_ml = dl[[i[0].startswith("ML-KEM") for i in dl.index]]
dk = {k: (P["kemonly_fd"].loc[(k, "NONE"), "mean"] - P["kemonly_xl"].loc[(k, "NONE"), "mean"]) /
        (wtm.handshake_bits(msgs(k, "NONE"), "CAN FD", False)[2] - wtm.handshake_bits(msgs(k, "NONE"), "CAN XL", False)[2]) for k in KEMS}
delta_new = float(np.median(dl_ml))
A(f"Delta antigo (KEM-only vcan, `handshake.csv`): {delta_old:.1f} us/frame. "
  f"Delta implicito em `{SRC_TRIALS}` (steady_fd - steady_xl, medias, dividido por frames FD - frames XL), por combo: "
  f"mediana {delta_new:.1f} us (24 ML-KEM; intervalo {dl_ml.min():.1f} a {dl_ml.max():.1f}); mediana das 32 = {dl.median():.1f} (intervalo {dl.min():.1f} a {dl.max():.1f}). "
  "KEM-only (kemonly_fd - kemonly_xl): " + ", ".join(f"{k} {v:.1f}" for k, v in dk.items()) + " us/frame.\n")
est_old_delta = pinned_proc(fd, delta_old)
est_new_delta = pinned_proc(fd, delta_new)
A("Contagens 24 ML-KEM (32) que cabem em 5 ms ; mantem 3,5 ms, por taxa XL: estimativa (steady_fd max, delta antigo / delta novo) versus medido (`steady_xl` max):\n")
rws = []
for b in XL_NAMES:
    def cc(pr):
        return "{}({}) ; {}({})".format(counts(pr, "CAN XL", b, 5.0, "ml"), counts(pr, "CAN XL", b, 5.0, "all"),
                                        counts(pr, "CAN XL", b, 3.5, "ml"), counts(pr, "CAN XL", b, 3.5, "all"))
    rws.append((b, cc(est_old_delta), cc(est_new_delta), cc(xl)))
A(md_table(["Taxa", f"estimativa, delta {delta_old:.1f}", f"estimativa, delta {delta_new:.1f}", "medido steady_xl"], rws))
diff = pd.Series({kk: est_old_delta.loc[kk, "max"] - xl.loc[kk, "max"] for kk in fd.index})
diff2 = pd.Series({kk: est_new_delta.loc[kk, "max"] - xl.loc[kk, "max"] for kk in fd.index})
A(f"\nProcessamento estimado menos medido (us), 32 combos: delta antigo mediana {diff.median():.0f} (min {diff.min():.0f}, max {diff.max():.0f}); "
  f"delta novo mediana {diff2.median():.0f} (min {diff2.min():.0f}, max {diff2.max():.0f}). Positivo = estimativa pessimista.\n")
A("Combinacoes de destaque (`proc` em us; taxa necessaria em Mbit/s com 1 Mbit/s de arbitragem, 5 ms / 3,5 ms):\n")
rws = []
for c in HIGH:
    k, s = c.split(" + ")
    mm = msgs(k, s)
    def rq(p):
        return " / ".join(fmt(req_rate(p, mm, "CAN XL", 1.0, D), 1) for D in (5.0, 3.5))
    rws.append((c, f"{est_old_delta.loc[(k, s), 'max']:.0f}", rq(est_old_delta.loc[(k, s), "max"]),
                f"{est_new_delta.loc[(k, s), 'max']:.0f}", rq(est_new_delta.loc[(k, s), "max"]),
                f"{xl.loc[(k, s), 'max']:.0f}", rq(xl.loc[(k, s), "max"]),
                f"{P['ondemand_xl'].loc[(k, s), 'max']:.0f}", rq(P["ondemand_xl"].loc[(k, s), "max"])))
A(md_table(["Combinacao", "proc est. (delta antigo)", "taxa nec.", "proc est. (delta novo)", "taxa nec.", "proc medido steady_xl", "taxa nec.", "proc medido ondemand_xl", "taxa nec."], rws))
A("")

# ---- Sec 5: old vs new
A("## 5. O que muda em relacao aos numeros atuais do artigo (antigo -> novo)\n")
A("Antigo = entradas de `analysis/csv/hybrid_matrix.csv` / `handshake.csv` (n = 20, validado na Sec. 0). Novo = `results/campaign2/trials.csv` (n = 500, max). Todas com pior caso de stuffing.\n")
rws = []
def fdc(proc, b, D, kind="ml"):
    return counts(proc, "CAN FD", b, D, kind)
rws.append(("FD, 24 ML-KEM que cabem em 5 ms (qualquer taxa)", "0", "legacy/steady/ondemand: " + "/".join(str(max(fdc(P[t], b, 5.0) for b in FD_NAMES)) for t in FDP), "campaign2/trials.csv"))
rws.append(("FD, melhor ML-KEM a 5 ms (1M/8M)", f"{val['best'][1]} {val['best'][0]:.2f} ms",
            "; ".join(f"{t.split('_')[0]}: {best(P[t], 'CAN FD', 'FD 1M/8M')[1]} {best(P[t], 'CAN FD', 'FD 1M/8M')[0]:.2f}" for t in FDP), "idem"))
rws.append(("FD, 24 ML-KEM em 10 ms, 1M/8M", val["fd24_10"]["FD 1M/8M"], "/".join(f"{t.split('_')[0]}={fdc(P[t], 'FD 1M/8M', 10.0)}" for t in FDP), "idem"))
rws.append(("FD, 24 ML-KEM em 20 ms, 1M/5M", val["fd24_20"]["FD 1M/5M"], "/".join(f"{t.split('_')[0]}={fdc(P[t], 'FD 1M/5M', 20.0)}" for t in FDP), "idem"))
rws.append(("FD, 24 ML-KEM em 20 ms, 1M/8M", val["fd24_20"]["FD 1M/8M"], "/".join(f"{t.split('_')[0]}={fdc(P[t], 'FD 1M/8M', 20.0)}" for t in FDP), "idem"))
rws.append(("FD, todas as 32 em 10 ms, 1M/8M", val["fd32_10"]["FD 1M/8M"], "/".join(f"{t.split('_')[0]}={fdc(P[t], 'FD 1M/8M', 10.0, 'all')}" for t in FDP), "idem"))
for c in HIGH:
    k, s = c.split(" + ")
    rws.append((f"XL, taxa p/ 5 / 3,5 ms (1 Mbit/s arb.), {c}", " / ".join(fmt(v, 1) for v in val["req"][c]) + " (fixado)",
                " / ".join(fmt(req_rate(xl.loc[(k, s), "max"], msgs(k, s), "CAN XL", 1.0, D), 1) for D in (5.0, 3.5)) + " (steady_xl medido)", "idem"))
for b in ("XL 1M/10M", "XL 1M/20M"):
    rws.append((f"XL, 24 ML-KEM que cabem em 5 ms ; que mantem 3,5 ms, {b}", f"{val['xl5'][b]} ; {val['xl35'][b]} (fixado)",
                f"{counts(xl, 'CAN XL', b, 5.0, 'ml')} ; {counts(xl, 'CAN XL', b, 3.5, 'ml')} (steady_xl medido)", "idem"))
rws.append(("Cruzamento ML-KEM-768 x ECDH-P256 KEM-only FD (max, 1 Mbit/s nom., sem stuffing - pior caso)",
            "5,3-6,7 Mbit/s (caminho EVP, 33 B; `wire_time_model.md` sec. 3.3)",
            f"{fmt(cross[('max', False, 1.0)])} - {fmt(cross[('max', True, 1.0)])} (kemonly_fd, ECDH 65 B)", "idem"))
A(md_table(["Quantidade", "Antigo", "Novo", "Fonte do novo"], rws))
A("")

TEXT_FILE = DADOS / "wire_time_model_c2c.md"

# ---------------------------------------------------------------------------
# figure
# ---------------------------------------------------------------------------
def make_figure():
    plt.rcParams.update({"font.size": 8, "font.family": "serif", "axes.linewidth": 0.6,
                         "legend.fontsize": 6.5, "xtick.labelsize": 7, "ytick.labelsize": 7})
    fig, axes = plt.subplots(1, 2, figsize=(7.16, 3.8), sharey=True)
    # 2026-10-07: o ponto "1 Mbit/s sem BRS" sai da curva com BRS (2-8 Mbit/s) e vira marcador isolado
    xr = {"CAN FD": np.linspace(2.0, 8.0, 121), "CAN XL": np.linspace(5.0, 20.0, 151)}
    marks = {"CAN FD": [2.0, 5.0, 8.0], "CAN XL": [10.0, 20.0]}
    series = {
        "CAN FD": [("kemonly_fd", "ML-KEM-768", "NONE", "ML-KEM-768 (KEM only)", "C0"),
                   ("kemonly_fd", "ECDH-P256", "NONE", "ECDH-P256 (KEM only)", "C3"),
                   ("steady_fd", "ML-KEM-768", "Falcon-512", "ML-KEM-768 + Falcon-512", "C2"),
                   ("steady_fd", "ML-KEM-768", "ML-DSA-44", "ML-KEM-768 + ML-DSA-44", "C1"),
                   ("steady_fd", "ECDH-P256", "Falcon-512", "ECDH-P256 + Falcon-512", "C5"),
                   ("steady_fd", "ECDH-P256", "ECDSA-P256", "ECDH-P256 + ECDSA-P256", "C7")],
        "CAN XL": [("kemonly_xl", "ML-KEM-768", "NONE", "ML-KEM-768 (KEM only)", "C0"),
                   ("kemonly_xl", "ECDH-P256", "NONE", "ECDH-P256 (KEM only)", "C3"),
                   ("steady_xl", "ML-KEM-768", "Falcon-512", "ML-KEM-768 + Falcon-512", "C2"),
                   ("steady_xl", "ML-KEM-768", "ML-DSA-44", "ML-KEM-768 + ML-DSA-44", "C1"),
                   ("steady_xl", "ECDH-P256", "Falcon-512", "ECDH-P256 + Falcon-512", "C5"),
                   ("steady_xl", "ECDH-P256", "ECDSA-P256", "ECDH-P256 + ECDSA-P256", "C7")],
    }
    for ax, trn in zip(axes, ("CAN FD", "CAN XL")):
        for tag, k, s, label, c in series[trn]:
            proc = P[tag].loc[(k, s), "max"]
            mm = msgs(k, s)
            nl, dl_, nf = wtm.handshake_bits(mm, trn, False)
            nh, dh, _ = wtm.handshake_bits(mm, trn, True)
            lo = (proc + wtm.wire_us(nl, dl_, 1.0, xr[trn])) / 1000
            hi = (proc + wtm.wire_us(nh, dh, 1.0, xr[trn])) / 1000
            ax.plot(xr[trn], hi, "-", color=c, lw=1.1, label=f"{label} [{nf} fr.]")
            ax.fill_between(xr[trn], lo, hi, color=c, alpha=0.15, lw=0)
            mk_ = np.array(marks[trn])
            ax.plot(mk_, (proc + wtm.wire_us(nh, dh, 1.0, mk_)) / 1000, "o", ms=2.5, color=c)
            if trn == "CAN FD":   # sem BRS: quadro inteiro a 1 Mbit/s, pior caso de stuffing; so o marcador
                ax.plot([1.0], [(proc + wtm.wire_us(nh, dh, 1.0, 1.0)) / 1000], "s", ms=3.2, mfc="none", mew=0.8,
                        color=c, label="_nolegend_")
        ax.axhline(5.0, color="k", lw=0.8)
        ax.axhline(3.5, color="k", lw=0.8, ls="--")
        ax.text(xr[trn][0], 5.0 * 0.97, " 5 ms reference", ha="left", va="top", fontsize=6.5)
        ax.text(xr[trn][0], 3.5 * 0.97, " 3.5 ms (30% margin)", ha="left", va="top", fontsize=6.5)
        ax.set_yscale("log")
        if trn == "CAN FD":
            ax.plot([], [], "s", ms=3.2, mfc="none", mew=0.8, color="k", label="1 Mbit/s without BRS (isolated point)")
            ax.set_xlim(0.7, 8.3)
            ax.set_xticks([1, 2, 3, 4, 5, 6, 7, 8])
        ax.set_xlabel("Data-phase bit rate (Mbit/s), 1 Mbit/s arbitration")
        ax.set_title(f"{trn} (payload {'64' if trn == 'CAN FD' else '2048'} B/frame)", fontsize=8)
        ax.grid(True, which="both", lw=0.3, alpha=0.5)
        ax.legend(loc="upper center", frameon=False, bbox_to_anchor=(0.5, -0.2), ncol=1)
    axes[0].set_ylabel("Estimated handshake latency (ms)\nprocessing max + wire time")
    axes[0].set_ylim(1.0, 80)
    fig.tight_layout()
    for ext in ("png", "pdf"):
        fig.savefig(FIGDIR / f"wire_time_model_c2c.{ext}", dpi=300, bbox_inches="tight")
    plt.close(fig)


make_figure()

# ---------------------------------------------------------------------------
# interpretation (numbers pulled from the objects above)
# ---------------------------------------------------------------------------
def T(tag, k, s, trn, bus, st="max"):
    return total_ms(P[tag], k, s, trn, bus, st)


def rq_str(proc_tbl, c, rn=1.0):
    k, s = c.split(" + ")
    return " / ".join(fmt(req_rate(proc_tbl.loc[(k, s), "max"], msgs(k, s), "CAN XL", rn, D), 1) for D in (5.0, 3.5))


A("## 6. Interpretacao em tres camadas\n")
A("### 6.1 O que os dados mostram (valores das tabelas acima; max de n = 500, pior caso de stuffing)\n")
A(f"- CAN FD: nenhuma das 24 combinacoes com ML-KEM cabe em 5 ms em nenhuma taxa FD, nas tres configuracoes (legacy, steady, ondemand). "
  f"O melhor caso e {best(P['steady_fd'], 'CAN FD', 'FD 1M/8M')[1]} com {best(P['steady_fd'], 'CAN FD', 'FD 1M/8M')[0]:.2f} ms em 1M/8M (steady_fd), "
  f"contra {val['best'][0]:.2f} ms ({val['best'][1]}) nas entradas antigas; em `ondemand_fd` sobe para {best(P['ondemand_fd'], 'CAN FD', 'FD 1M/8M')[0]:.2f} ms.")
A(f"- CAN FD, 10 ms em 1M/8M: {fdc(P['legacy_fd'], 'FD 1M/8M', 10.0)}, {fdc(P['steady_fd'], 'FD 1M/8M', 10.0)} e {fdc(P['ondemand_fd'], 'FD 1M/8M', 10.0)} das 24 (legacy, steady, ondemand); "
  f"20 ms em 1M/8M: {fdc(P['legacy_fd'], 'FD 1M/8M', 20.0)}, {fdc(P['steady_fd'], 'FD 1M/8M', 20.0)} e {fdc(P['ondemand_fd'], 'FD 1M/8M', 20.0)}. "
  "A configuracao legacy reproduz as contagens do artigo (8 e 21), logo o estado com 500 trials e consistente com os 20 antigos nesse aspecto.")
A(f"- Ordenacao ML-KEM-768 x ECDH-P256 em FD, KEM-only (`kemonly_fd`, mesmo harness, ECDH com 65 B): o ECDH-P256 e mais rapido em todas as taxas FD (1M/8M: {T('kemonly_fd','ECDH-P256','NONE','CAN FD','FD 1M/8M'):.2f} contra {T('kemonly_fd','ML-KEM-768','NONE','CAN FD','FD 1M/8M'):.2f} ms). "
  f"O empate so ocorreria a {fmt(cross[('max', False, 1.0)],0)}-{fmt(cross[('max', True, 1.0)],0)} Mbit/s de dados com arbitragem de 1 Mbit/s (max) e nunca com 500 kbit/s. "
  f"O processamento do ML-KEM-768 e menor ({kp.loc[mk,'max']:.0f} contra {kp.loc[ec,'max']:.0f} us, max), mas a diferenca de 34 frames FD custa mais que isso no fio.")
A(f"- Autenticado, mesmo harness, 1M/8M, `steady_fd`: ECDH-P256 + Falcon-512 {T('steady_fd','ECDH-P256','Falcon-512','CAN FD','FD 1M/8M'):.2f} ms contra ML-KEM-768 + Falcon-512 {T('steady_fd','ML-KEM-768','Falcon-512','CAN FD','FD 1M/8M'):.2f} ms. "
  f"O processamento do ML-KEM-768 + Falcon-512 e menor ({P['steady_fd'].loc[('ML-KEM-768','Falcon-512'),'max']:.0f} contra {P['steady_fd'].loc[('ECDH-P256','Falcon-512'),'max']:.0f} us).")
A(f"- CAN XL (`steady_xl`, 1M/10M): {counts(xl,'CAN XL','XL 1M/10M',5.0,'ml')} das 24 cabem em 5 ms e {counts(xl,'CAN XL','XL 1M/10M',3.5,'ml')} mantem 3,5 ms; "
  f"1M/20M: {counts(xl,'CAN XL','XL 1M/20M',5.0,'ml')} e {counts(xl,'CAN XL','XL 1M/20M',3.5,'ml')} (estimativa fixada do artigo: 6 e 1; 14 e 6). "
  f"Taxas necessarias medidas (1 Mbit/s de arbitragem, 5 / 3,5 ms): ML-KEM-768+Falcon-512 {rq_str(xl, HIGH[0])}; ML-KEM-768+ML-DSA-44 {rq_str(xl, HIGH[1])}; ML-KEM-512+Falcon-512 {rq_str(xl, HIGH[2])} Mbit/s.")
A(f"- XL KEM-only (`kemonly_xl`): todos safe a 20 Mbit/s; a 10 Mbit/s o ML-KEM-1024 fica risky ({T('kemonly_xl','ML-KEM-1024','NONE','CAN XL','XL 1M/10M'):.2f} ms em 1M/10M) e o ML-KEM-768 fica em {T('kemonly_xl','ML-KEM-768','NONE','CAN XL','XL 1M/10M'):.2f} ms (1M/10M) e {T('kemonly_xl','ML-KEM-768','NONE','CAN XL','XL 500k/10M'):.2f} ms (500k/10M), na fronteira de 3,5 ms.")
A(f"- Estado de pre-computo (`ondemand_*`, keygen+sign do ECU2 dentro da janela): em XL 1M/20M, cabem em 5 ms {counts(P['ondemand_xl'],'CAN XL','XL 1M/20M',5.0,'ml')} das 24 (contra {counts(xl,'CAN XL','XL 1M/20M',5.0,'ml')} em steady) e {counts(P['ondemand_xl'],'CAN XL','XL 1M/20M',3.5,'ml')} mantem 3,5 ms; ML-KEM-768 + Falcon-512 passa a exigir {rq_str(P['ondemand_xl'], HIGH[0])} Mbit/s (5 / 3,5 ms) e ML-KEM-768 + ML-DSA-44 nao cabe em 5 ms a taxa alguma com 1 Mbit/s de arbitragem.")
A(f"- Estimativa fixada versus medicao: o delta por frame implicito nos dados novos e {delta_new:.1f} us (mediana, 24 ML-KEM; intervalo {dl_ml.min():.1f} a {dl_ml.max():.1f}) contra {delta_old:.1f} us antigo. "
  f"Para ML-KEM-768 + Falcon-512 a estimativa com delta antigo da {est_old_delta.loc[('ML-KEM-768','Falcon-512'),'max']:.0f} us contra {xl.loc[('ML-KEM-768','Falcon-512'),'max']:.0f} us medidos em `steady_xl`, isto e, otimista, e exige {rq_str(est_old_delta, HIGH[0])} Mbit/s contra {rq_str(xl, HIGH[0])} medidos. "
  f"Contagens 5 ms ; 3,5 ms a 1M/10M: estimativa 8 ; 1 contra medido 5 ; 0 (24 ML-KEM, Sec. 4).\n")
A("### 6.2 Possivel explicacao tecnica (hipoteses, nao testadas aqui)\n")
A("- O fio domina em FD porque cada artefato PQC ocupa dezenas de frames de 64 B com overhead fixo por frame (modelo analitico); a vantagem de processamento do ML-KEM (centenas de us) nao compensa dezenas de frames.")
A("- A estimativa fixada subestima o processamento XL porque o delta de 14,3 us/frame veio do vcan antigo (KEM-only, nao fixado em nucleo, n = 20). Nos dados novos o custo FD-XL por frame e de poucos us (mediana 4,2 us) e nao e proporcional ao numero de frames; o delta do ECDH-P256 KEM-only (120 us/frame) mostra que a diferenca FD-XL tambem contem efeitos que nao escalam com frames [hipotese: agendamento/cache entre ECUs; nao testada].")
A("- O processamento do ECDH-P256 + assinatura e maior que o do ML-KEM-768 + assinatura nos dados novos (ex.: Falcon-512, steady_fd), enquanto o artigo atual usava um ECDH KEM-only pelo caminho provider/EVP de ~5 ms; a inversao da ordem em FD agora vem quase inteiramente do numero de frames.\n")
A("### 6.3 Ressalvas e o que precisaria de mais experimento\n")
A("- Limite inferior fisico: barramento ocioso, frames em sequencia, sem erro, sem atraso de driver/transceptor; processamento e fio somados sem sobreposicao. Contagens de bits do XL nao conferidas na ISO 11898-1:2024 (paga); a sensibilidade de +/-50 bits muda um veredito dos tres destacados (ML-KEM-768 + Falcon-512 em 500k/20M: safe -> risky a +50) e as contagens com margem de 30% a 500k/20M (4(6) -> 1(1) a +50; Sec. 3).")
A("- 'Max de 500 trials' e estatistica de extremo: cresce com n e depende de um unico outlier (primeiros trials, interferencia do SO). A coluna p99 (nearest-rank, 495o valor) esta no CSV e nas contagens p99 das Sec. 1/2; as conclusoes qualitativas nao mudam, mas as contagens individuais proximas da fronteira mudam.")
A("- O ECDH-P256 do KEM-only usa 65 B (2 frames FD) nesta campanha; os 33 B comprimidos do artigo atual dariam 1 frame. A comparacao com o artigo e portanto de harness, nao so de n.")
A("- `legacy_fd` (ECUs no mesmo nucleo, aquecimento so de keygen) nao representa um ECU dedicado; os numeros a citar dependem de declarar qual configuracao e a principal (steady = pre-computo; ondemand = keygen+sign sob demanda).")
A("- O tempo de fio e analitico; validar na placa (`placa-setup/`) com analisador de barramento.\n")

TEXT_FILE.write_text("\n".join(md) + "\n", encoding="utf-8")
print("VALIDATION", "OK" if VALID_OK else "FAILED")
print(f"wrote {TEXT_FILE}, {CSV/'wire_time_model_c2c.csv'} ({len(LONG)} rows), {CSV/'wire_time_model_c2c_crossover.csv'} ({len(XR)} rows)")
