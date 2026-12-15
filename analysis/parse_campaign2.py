"""
Parse campaign 2 (handshake_matrix_v2) per-trial data.

Input : results/campaign2/trials.csv   (optional argv[1] overrides the path)
        columns: tag,kem,sig,transport,cold,warmup,cpu_ecu1,cpu_ecu2,trial,
                 hs_us,keygen_us,sign_us,verify_us,encaps_us,decaps_us,ss_ok,sig_ok
        optional: results/hybrid_matrix_trials.csv (old n=20 run; compared with legacy_fd)

Output: <PhD>/dados/campaign2_summary.md       — tables + comparisons (pt-BR)
        analysis/csv/campaign2_summary.csv      — one row per (tag, kem, sig)

For each (tag, kem, sig): n, ss_ok / sig_ok rates, mean, sd, min, p50, p95, p99,
max of hs_us (us), means of keygen/sign/verify/encaps/decaps, bootstrap 95% CI
(2000 resamples, seed 42) of the mean and of the p99, and deadline
classification for 5/10/20/100 ms with a 30% margin
(safe: x <= 0.7*D, risky: 0.7*D < x <= D, fail: x > D) using BOTH max and p99.
Percentiles are nearest-rank: sorted[ceil(p*n/100)-1] (p50 = median).

Run:  python parse_campaign2.py [path/to/trials.csv]
"""
import csv
import math
import sys
from collections import OrderedDict
from datetime import datetime
from pathlib import Path

import numpy as np

SCRIPT   = Path(__file__).resolve()
RESEARCH = SCRIPT.parent.parent                    # .../Research - uOttawa
ROOT     = RESEARCH.parent                         # .../PhD
DEFAULT_IN = RESEARCH / "results" / "campaign2" / "trials.csv"
OLD_CSV  = RESEARCH / "results" / "hybrid_matrix_trials.csv"
OUT_MD   = Path(__file__).resolve().parent.parent / "results" / "campaign2_summary.md"
OUT_CSV  = RESEARCH / "analysis" / "csv" / "campaign2_summary.csv"

KEM_ORDER = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ECDH-P256"]
SIG_ORDER = ["ECDSA-P256", "ECDSA-P384", "ECDSA-P521", "Falcon-512", "Falcon-1024",
             "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "NONE"]
TAG_ORDER = ["legacy_fd", "steady_fd", "steady_xl", "kemonly_fd", "kemonly_xl",
             "ondemand_fd", "ondemand_xl", "startup_fd", "startup_xl", "old_n20"]
DEADLINES_MS = [5, 10, 20, 100]
MARGIN = 0.70            # safe if x <= 0.7*D
N_BOOT = 2000
SEED = 42
NUM_COLS = ["hs_us", "keygen_us", "sign_us", "verify_us", "encaps_us", "decaps_us"]


# ------------------------------------------------------------------ helpers
def rel(p):
    try:
        return str(Path(p).resolve().relative_to(ROOT)).replace("\\", "/")
    except ValueError:
        return str(p)


def idx_of(order, x):
    return order.index(x) if x in order else len(order)


def nr_pct(sorted_arr, p):
    """nearest-rank percentile on a 1-D sorted array."""
    n = len(sorted_arr)
    i = min(max(-(-p * n // 100) - 1, 0), n - 1)       # ceil(p*n/100)-1
    return sorted_arr[int(i)]


def nr_pct_rows(sorted_2d, p):
    n = sorted_2d.shape[1]
    i = min(max(-(-p * n // 100) - 1, 0), n - 1)
    return sorted_2d[:, int(i)]


def fmt(x, d=1):
    if x is None or (isinstance(x, float) and math.isnan(x)):
        return "—"
    return f"{x:.{d}f}"


def classify(x_us, d_ms):
    if x_us is None or (isinstance(x_us, float) and math.isnan(x_us)):
        return "—"
    D = d_ms * 1000.0
    if x_us <= MARGIN * D:
        return "safe"
    if x_us <= D:
        return "risky"
    return "fail"


def bootstrap(x):
    """95% bootstrap CI of the mean and of the nearest-rank p99 (fixed seed)."""
    n = len(x)
    if n < 2:
        return (float("nan"),) * 4
    rng = np.random.default_rng(SEED)
    idx = rng.integers(0, n, size=(N_BOOT, n))
    res = x[idx]
    means = res.mean(axis=1)
    p99s = nr_pct_rows(np.sort(res, axis=1), 99)
    return (np.percentile(means, 2.5), np.percentile(means, 97.5),
            np.percentile(p99s, 2.5), np.percentile(p99s, 97.5))


# ------------------------------------------------------------------ loading
def load_csv(path, default_tag=None):
    """Return OrderedDict[(tag,kem,sig)] -> dict of numpy arrays."""
    groups = {}
    bad = 0
    with open(path, newline="") as f:
        rd = csv.DictReader(f)
        fields = rd.fieldnames or []
        need = ["kem", "sig", "hs_us"] if default_tag else ["tag", "kem", "sig", "hs_us"]
        missing = [c for c in need if c not in fields]
        if missing:
            raise SystemExit(f"{path}: missing columns {missing}")
        for row in rd:
            try:
                tag = default_tag or row["tag"]
                key = (tag, row["kem"], row["sig"])
                g = groups.setdefault(key, {c: [] for c in NUM_COLS + ["ss_ok", "sig_ok"]})
                for c in NUM_COLS:
                    g[c].append(float(row[c]) if c in row else float("nan"))   # old CSV lacks keygen_us
                # old CSV has no ss_ok / sig_ok columns -> NaN
                g["ss_ok"].append(float(row["ss_ok"]) if "ss_ok" in row else float("nan"))
                g["sig_ok"].append(float(row["sig_ok"]) if "sig_ok" in row else float("nan"))
            except (ValueError, TypeError, KeyError):
                bad += 1
    if bad:
        print(f"warning: {bad} malformed rows skipped in {path}", file=sys.stderr)
    out = {k: {c: np.array(v) for c, v in g.items()} for k, g in groups.items()}
    keys = sorted(out, key=lambda k: (idx_of(TAG_ORDER, k[0]), k[0],
                                      idx_of(KEM_ORDER, k[1]), idx_of(SIG_ORDER, k[2])))
    return OrderedDict((k, out[k]) for k in keys)


# ------------------------------------------------------------------ stats
def summarize(g):
    hs = g["hs_us"]
    n = len(hs)
    s = np.sort(hs)
    ci = bootstrap(hs)
    r = {
        "n": n,
        "ss_ok_rate": float(np.nanmean(g["ss_ok"])) if n and not np.all(np.isnan(g["ss_ok"])) else float("nan"),
        "sig_ok_rate": float(np.nanmean(g["sig_ok"])) if n and not np.all(np.isnan(g["sig_ok"])) else float("nan"),
        "hs_mean": float(hs.mean()),
        "hs_sd": float(hs.std(ddof=1)) if n > 1 else float("nan"),
        "hs_min": float(s[0]),
        "hs_p50": float(np.median(hs)),
        "hs_p95": float(nr_pct(s, 95)),
        "hs_p99": float(nr_pct(s, 99)),
        "hs_max": float(s[-1]),
        "hs_mean_ci_lo": float(ci[0]), "hs_mean_ci_hi": float(ci[1]),
        "hs_p99_ci_lo": float(ci[2]), "hs_p99_ci_hi": float(ci[3]),
    }
    for c in NUM_COLS[1:]:
        r[c.replace("_us", "_mean")] = float(g[c].mean())
    for d in DEADLINES_MS:
        r[f"dl{d}ms_by_max"] = classify(r["hs_max"], d)
        r[f"dl{d}ms_by_p99"] = classify(r["hs_p99"], d)
    return r


# ------------------------------------------------------------------ markdown
def md_table(header, rows):
    out = ["| " + " | ".join(header) + " |",
           "|" + "|".join(["---"] * len(header)) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(c) for c in r) + " |")
    return "\n".join(out)


def pct(x):
    return "—" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{100 * x:.1f}%"


def section_tag(tag, S, src):
    keys = [k for k in S if k[0] == tag]
    rows1, rows2 = [], []
    for k in keys:
        r = S[k]
        rows1.append([k[1], k[2], r["n"], pct(r["ss_ok_rate"]), pct(r["sig_ok_rate"]),
                      f"{fmt(r['hs_mean'])} [{fmt(r['hs_mean_ci_lo'])}, {fmt(r['hs_mean_ci_hi'])}]",
                      fmt(r["hs_sd"]), fmt(r["hs_min"], 0), fmt(r["hs_p50"], 0),
                      fmt(r["hs_p95"], 0),
                      f"{fmt(r['hs_p99'], 0)} [{fmt(r['hs_p99_ci_lo'], 0)}, {fmt(r['hs_p99_ci_hi'], 0)}]",
                      fmt(r["hs_max"], 0)])
        dl_max = " / ".join(f"{d}:{r[f'dl{d}ms_by_max']}" for d in DEADLINES_MS)
        dl_p99 = " / ".join(f"{d}:{r[f'dl{d}ms_by_p99']}" for d in DEADLINES_MS)
        rows2.append([k[1], k[2], fmt(r["keygen_mean"]), fmt(r["sign_mean"]),
                      fmt(r["verify_mean"]), fmt(r["encaps_mean"]), fmt(r["decaps_mean"]),
                      dl_max, dl_p99])
    t = [f"### Tag `{tag}`", "",
         f"Fonte: `{src}` (linhas com tag = `{tag}`). Valores em µs; IC = bootstrap 95% "
         f"({N_BOOT} reamostragens, seed {SEED}).", "",
         md_table(["KEM", "SIG", "n", "ss_ok", "sig_ok", "hs média [IC95]", "sd", "min", "p50",
                   "p95", "p99 [IC95]", "max"], rows1), "",
         f"Componentes (médias, µs) e classificação de deadline (safe ≤ {MARGIN:.1f}·D; "
         f"risky ≤ D; fail > D), por **max** e por **p99** do hs:", "",
         md_table(["KEM", "SIG", "keygen", "sign", "verify", "encaps", "decaps",
                   "deadline por MAX (ms:classe)", "deadline por P99 (ms:classe)"], rows2), ""]
    return "\n".join(t)


def combos(S, *tags):
    ks = set()
    for t in tags:
        ks |= {(k[1], k[2]) for k in S if k[0] == t}
    return sorted(ks, key=lambda c: (idx_of(KEM_ORDER, c[0]), idx_of(SIG_ORDER, c[1])))


def have(S, tag):
    return any(k[0] == tag for k in S)


def compare(S, tA, tB, title, desc, src, extra=None):
    """Delta table B - A on hs mean / p99 / max for every combo present in both."""
    if not (have(S, tA) and have(S, tB)):
        miss = [t for t in (tA, tB) if not have(S, t)]
        return f"### {title}\n\n_Dados ausentes: tag(s) {', '.join(miss)} não encontrada(s) em `{src}`._\n"
    rows = []
    for kem, sig in combos(S, tA, tB):
        a, b = S.get((tA, kem, sig)), S.get((tB, kem, sig))
        if not a or not b:
            continue
        row = [kem, sig, fmt(a["hs_mean"]), fmt(b["hs_mean"]), fmt(b["hs_mean"] - a["hs_mean"]),
               fmt(a["hs_p99"], 0), fmt(b["hs_p99"], 0), fmt(b["hs_p99"] - a["hs_p99"], 0),
               fmt(a["hs_max"], 0), fmt(b["hs_max"], 0), fmt(b["hs_max"] - a["hs_max"], 0)]
        if extra:
            row.append(fmt(extra(b)))
        rows.append(row)
    hdr = ["KEM", "SIG", f"média {tA}", f"média {tB}", "Δ média",
           f"p99 {tA}", f"p99 {tB}", "Δ p99", f"max {tA}", f"max {tB}", "Δ max"]
    if extra:
        hdr.append("keygen+sign médios (" + tB + ")")
    return "\n".join([f"### {title}", "", desc, "",
                      f"Fonte: `{src}` (tags `{tA}` e `{tB}`). Δ = {tB} − {tA}, em µs.", "",
                      md_table(hdr, rows), ""])


def section_startup(S, src):
    out = ["### (d) Startup (primeiro handshake) × regime estável", "",
           "Cada linha `startup_*` é um processo novo (`--cold --warmup none`, trial 0); "
           "n = número de repetições R. Referências: `steady_*` (aquecido, keygen/sign fora "
           "da janela) e `ondemand_*` (aquecido, keygen/sign na janela — baseline mais justo, "
           "pois startup também mede keygen+sign).", "",
           f"Fonte: `{src}` (tags `startup_*`, `steady_*`, `ondemand_*`). Valores em µs.", ""]
    any_t = False
    for tr in ("fd", "xl"):
        ts, tst, tod = f"startup_{tr}", f"steady_{tr}", f"ondemand_{tr}"
        if not have(S, ts):
            out += [f"_Tag `{ts}` ausente._", ""]
            continue
        any_t = True
        rows = []
        for kem, sig in combos(S, ts):
            a = S.get((ts, kem, sig))
            b = S.get((tst, kem, sig))
            c = S.get((tod, kem, sig))
            rows.append([kem, sig, a["n"], fmt(a["hs_mean"]), fmt(a["hs_p50"], 0),
                         fmt(a["hs_max"], 0),
                         fmt(b["hs_mean"]) if b else "—",
                         fmt(c["hs_mean"]) if c else "—",
                         fmt(a["hs_mean"] / b["hs_mean"], 2) if b and b["hs_mean"] else "—",
                         fmt(a["hs_mean"] / c["hs_mean"], 2) if c and c["hs_mean"] else "—"])
        out += [f"**Transporte {tr.upper()}**", "",
                md_table(["KEM", "SIG", "R", "startup média", "startup p50", "startup max",
                          "steady média", "ondemand média", "startup/steady", "startup/ondemand"],
                         rows), ""]
    if not any_t:
        out.append("_Nenhum dado de startup disponível._\n")
    return "\n".join(out)


def section_kemonly(S, src):
    out = ["### (e) KEM-only: ECDH-P256 × ML-KEM no mesmo harness", "",
           "SIG = NONE (sem assinatura). Razão = (ML-KEM) / (ECDH-P256). "
           "encaps+decaps = soma das médias de encaps (ECU1) e decaps (ECU2).", "",
           f"Fonte: `{src}` (tags `kemonly_fd`, `kemonly_xl`, sig = NONE). Valores em µs.", ""]
    any_t = False
    for tag in ("kemonly_fd", "kemonly_xl"):
        if not have(S, tag):
            out += [f"_Tag `{tag}` ausente._", ""]
            continue
        any_t = True
        base = S.get((tag, "ECDH-P256", "NONE"))
        rows = []
        for kem, sig in combos(S, tag):
            r = S[(tag, kem, sig)]
            ed = r["encaps_mean"] + r["decaps_mean"]
            if base:
                bed = base["encaps_mean"] + base["decaps_mean"]
                rat_ed = fmt(ed / bed, 2) if bed else "—"
                rat_hs = fmt(r["hs_mean"] / base["hs_mean"], 2) if base["hs_mean"] else "—"
            else:
                rat_ed = rat_hs = "—"
            rows.append([kem, r["n"], fmt(r["keygen_mean"]), fmt(r["encaps_mean"]),
                         fmt(r["decaps_mean"]), fmt(ed), fmt(r["hs_mean"]),
                         fmt(r["hs_p99"], 0), rat_ed, rat_hs])
        out += [f"**Tag `{tag}`**", "",
                md_table(["KEM", "n", "keygen", "encaps", "decaps", "encaps+decaps",
                          "hs média", "hs p99", "razão enc+dec", "razão hs"], rows), ""]
    if not any_t:
        out.append("_Nenhum dado kemonly disponível._\n")
    return "\n".join(out)


def section_old(S, old_present, src_new, src_old):
    title = "### (f) Rodada antiga (n=20, `hybrid_matrix_trials.csv`) × `legacy_fd`"
    if not old_present:
        return f"{title}\n\n_Arquivo `{src_old}` não encontrado._\n"
    if not have(S, "legacy_fd"):
        return f"{title}\n\n_Tag `legacy_fd` ausente em `{src_new}`._\n"
    rows = []
    for kem, sig in combos(S, "legacy_fd"):
        a = S.get(("old_n20", kem, sig))
        b = S.get(("legacy_fd", kem, sig))
        if not a:
            continue
        rows.append([kem, sig, a["n"], b["n"], fmt(a["hs_mean"]), fmt(b["hs_mean"]),
                     fmt(b["hs_mean"] - a["hs_mean"]), fmt(a["hs_max"], 0), fmt(b["hs_max"], 0),
                     fmt(b["hs_max"] - a["hs_max"], 0), fmt(a["hs_p99"], 0), fmt(b["hs_p99"], 0)])
    return "\n".join([title, "",
                      "Mesma configuração (FD, taskset -c 0, warm-up keygen). Mostra se as médias "
                      "se mantêm com n maior e quanto o máximo cresce com n (p99 do n=20 é o próprio "
                      "máximo ou quase).", "",
                      f"Fontes: `{src_old}` (antigo) e `{src_new}` (tag `legacy_fd`). Valores em µs; Δ = novo − antigo.", "",
                      md_table(["KEM", "SIG", "n antigo", "n novo", "média antiga", "média nova",
                                "Δ média", "max antigo", "max novo", "Δ max", "p99 antigo", "p99 novo"],
                               rows), ""])


# ------------------------------------------------------------------ main
def main():
    in_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_IN
    if not in_path.exists():
        raise SystemExit(f"input not found: {in_path}")
    data = load_csv(in_path)
    if not data:
        raise SystemExit(f"no valid rows in {in_path}")
    src = rel(in_path)

    S = OrderedDict((k, summarize(g)) for k, g in data.items())

    old_data, S_old = None, {}
    if OLD_CSV.exists():
        old_data = load_csv(OLD_CSV, default_tag="old_n20")
        S_old = OrderedDict((k, summarize(g)) for k, g in old_data.items())
    src_old = rel(OLD_CSV)

    # ---- summary CSV
    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    cols = ["tag", "kem", "sig", "n", "ss_ok_rate", "sig_ok_rate", "hs_mean", "hs_sd", "hs_min",
            "hs_p50", "hs_p95", "hs_p99", "hs_max", "hs_mean_ci_lo", "hs_mean_ci_hi",
            "hs_p99_ci_lo", "hs_p99_ci_hi", "keygen_mean", "sign_mean", "verify_mean",
            "encaps_mean", "decaps_mean"]
    cols += [f"dl{d}ms_by_{w}" for d in DEADLINES_MS for w in ("max", "p99")]
    with open(OUT_CSV, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for (tag, kem, sig), r in S.items():
            w.writerow([tag, kem, sig] + [r[c] for c in cols[3:]])

    # ---- markdown
    md = []
    md.append("# Campanha 2 — resumo dos handshakes (handshake_matrix_v2)")
    md.append("")
    md.append(f"Gerado por `Research - uOttawa/analysis/parse_campaign2.py` em "
              f"{datetime.now().strftime('%Y-%m-%d %H:%M')}. "
              f"Fonte dos dados por-trial: `{src}`. Tabela-resumo em CSV: `{rel(OUT_CSV)}`.")
    md.append("")
    env = in_path.parent / "env.txt"
    md.append(f"Ambiente de medição (SO, kernel, liboqs, OpenSSL, governor, frequências, hashes dos "
              f"binários): ver `{rel(env)}`" + ("." if env.exists() else " (arquivo não encontrado)."))
    md.append("")
    md.append("Todos os números abaixo são calculados a partir do CSV de origem; percentis por "
              "nearest-rank. Deadlines: safe ≤ 0,7·D, risky ≤ D, fail > D (margem de 30%), "
              "avaliados por **max** e por **p99** (duas colunas distintas).")
    md.append("")
    md.append("## Tags presentes")
    md.append("")
    tags = []
    for k in S:
        if k[0] not in tags:
            tags.append(k[0])
    rows = [[t, sum(1 for k in S if k[0] == t), sum(S[k]["n"] for k in S if k[0] == t)] for t in tags]
    md.append(f"Fonte: `{src}`.")
    md.append("")
    md.append(md_table(["tag", "combos (KEM×SIG)", "linhas (trials)"], rows))
    md.append("")

    md.append("## Tabelas por tag")
    md.append("")
    for t in tags:
        md.append(section_tag(t, S, src))

    md.append("## Comparações")
    md.append("")
    md.append(compare(S, "legacy_fd", "steady_fd", "(a) legacy_fd × steady_fd",
                      "Efeito de warm-up completo (KEM+SIG: keygen, encaps/decaps, sign/verify) "
                      "e ECU1/ECU2 em núcleos separados (0 e 1) vs. um único núcleo fixo (taskset -c 0).", src))
    md.append(compare(S, "steady_fd", "steady_xl", "(b) steady_fd × steady_xl",
                      "Efeito do transporte (CAN FD 64 B × CAN XL 2048 B), mesma configuração.", src))
    for tr in ("fd", "xl"):
        md.append(compare(S, f"steady_{tr}", f"ondemand_{tr}",
                          f"(c) steady_{tr} × ondemand_{tr}",
                          "Custo adicionado ao handshake ao incluir keygen KEM + sign da ECU2 na janela "
                          "(a última coluna é a média de keygen+sign, para conferir Δ média ≈ keygen+sign).",
                          src, extra=lambda r: r["keygen_mean"] + r["sign_mean"]))
    md.append(section_startup(S, src))
    md.append(section_kemonly(S, src))
    md.append(section_old({**S, **S_old}, old_data is not None, src, src_old))

    OUT_MD.parent.mkdir(parents=True, exist_ok=True)
    OUT_MD.write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"wrote {OUT_MD}")
    print(f"wrote {OUT_CSV}")
    print(f"{len(S)} (tag,kem,sig) groups, {sum(r['n'] for r in S.values())} rows")


if __name__ == "__main__":
    main()
