"""
Parse results/hybrid_matrix.txt into analysis/csv/hybrid_matrix.csv.

Input: repeated blocks of the form
    ----- [N/32]  <KEM>  +  <SIG> -----
    === Matrix hybrid: KEM=... + SIG=... ...
    KEM PK X B (F frames) | KEM CT X B (F frames) | SIG wire X B (F frames)
    Total handshake frames: N  (PK + SIG + CT)
    SS match: X/Y trials  |  Signature verify: X/Y trials
    Handshake total    n= ...  min= ...  ...
    Sign (ECU2)        n= ...
    Verify (ECU1)      n= ...
    Encaps (ECU1)      n= ...
    Decaps (ECU2)      n= ...

One CSV row per (kem, sig, metric).
"""
import csv
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parent / "results"

# (source_txt, load_tag)
SOURCES = [
    (RESULTS / "hybrid_matrix.txt",        "isolated"),
    (RESULTS / "hybrid_matrix_syncan.txt", "syncan"),
    (RESULTS / "hybrid_matrix_hcrl.txt",   "hcrl"),
]
OUT = HERE / "csv" / "hybrid_matrix.csv"

RE_COMBO = re.compile(
    r"^-----\s+\[\d+/\d+\]\s+(?P<kem>[\w\-]+)\s+\+\s+(?P<sig>[\w\-]+)(?:\s+\([^)]*\))?\s+-----"
)
RE_SIZES = re.compile(
    r"KEM PK\s+(?P<pk>\d+)\s+B.*KEM CT\s+(?P<ct>\d+)\s+B.*SIG wire\s+(?P<sig>\d+)\s+B"
)
RE_FRAMES = re.compile(r"Total handshake frames:\s+(?P<n>\d+)")
RE_CHECK = re.compile(
    r"SS match:\s+(?P<ss>\d+)/(?P<n>\d+)\s+trials\s+\|\s+Signature verify:\s+(?P<sv>\d+)/\d+"
)
RE_METRIC = re.compile(
    r"^(?P<metric>Handshake total|Sign \(ECU2\)|Verify \(ECU1\)|Encaps \(ECU1\)|Decaps \(ECU2\))"
    r"\s+n=\s*(?P<n>\d+)"
    r"\s+min=\s*(?P<min>-?\d+)"
    r"\s+p50=\s*(?P<p50>-?\d+)"
    r"\s+avg=\s*(?P<avg>-?\d+)"
    r"\s+p95=\s*(?P<p95>-?\d+)"
    r"\s+max=\s*(?P<max>-?\d+)"
    r"\s+sd=\s*(?P<sd>-?\d+)\s+\(us\)"
)


def kem_family(name):
    return "PQC" if name.startswith("ML-KEM") else "Classical"


def sig_family(name):
    return "Classical" if name.startswith("ECDSA") else "PQC"


def parse_file(path, load_tag):
    rows = []
    kem = sig = None
    pk = ct = sig_bytes = frames = None
    ss_pass = sv_pass = n_trials = None

    if not path.exists():
        print(f"  skip {path.name} (missing)")
        return rows

    with path.open(encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")

            m = RE_COMBO.match(line)
            if m:
                kem, sig = m.group("kem"), m.group("sig")
                pk = ct = sig_bytes = frames = None
                ss_pass = sv_pass = n_trials = None
                continue

            m = RE_SIZES.search(line)
            if m:
                pk, ct, sig_bytes = int(m.group("pk")), int(m.group("ct")), int(m.group("sig"))
                continue

            m = RE_FRAMES.search(line)
            if m:
                frames = int(m.group("n"))
                continue

            m = RE_CHECK.search(line)
            if m:
                ss_pass = int(m.group("ss"))
                sv_pass = int(m.group("sv"))
                n_trials = int(m.group("n"))
                continue

            m = RE_METRIC.match(line)
            if m and kem and sig:
                rows.append({
                    "load": load_tag,
                    "kem": kem,
                    "sig": sig,
                    "kem_family": kem_family(kem),
                    "sig_family": sig_family(sig),
                    "hybrid_family": (
                        "Full PQC" if kem_family(kem) == "PQC" and sig_family(sig) == "PQC"
                        else "Full Classical" if kem_family(kem) == "Classical" and sig_family(sig) == "Classical"
                        else "Cross"
                    ),
                    "metric": m.group("metric").strip(),
                    "n": int(m.group("n")),
                    "min_us": int(m.group("min")),
                    "p50_us": int(m.group("p50")),
                    "avg_us": int(m.group("avg")),
                    "p95_us": int(m.group("p95")),
                    "max_us": int(m.group("max")),
                    "sd_us": int(m.group("sd")),
                    "pk_bytes": pk,
                    "ct_bytes": ct,
                    "sig_bytes": sig_bytes,
                    "total_frames": frames,
                    "ss_pass": ss_pass,
                    "sv_pass": sv_pass,
                    "n_trials": n_trials,
                })
    return rows


def parse():
    all_rows = []
    for src, tag in SOURCES:
        rows = parse_file(src, tag)
        all_rows.extend(rows)
        print(f"  parsed {src.name}: {len(rows)} rows  (load={tag})")
    return all_rows


def main():
    rows = parse()

    OUT.parent.mkdir(parents=True, exist_ok=True)
    fields = ["load", "kem", "sig", "kem_family", "sig_family", "hybrid_family",
              "metric", "n", "min_us", "p50_us", "avg_us", "p95_us", "max_us", "sd_us",
              "pk_bytes", "ct_bytes", "sig_bytes", "total_frames",
              "ss_pass", "sv_pass", "n_trials"]
    with OUT.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    print(f"wrote {OUT} ({len(rows)} rows)")

    ABS_US = 5000
    ENGINE_US = 100_000

    SAFE_MAX = 3.5   # 30% slack automotive rule
    ABS_MS = 5.0

    def categorize(mx):
        if mx <= SAFE_MAX: return "safe"
        if mx <= ABS_MS:   return "risky"
        return "fail"

    for load_tag in ("isolated", "syncan", "hcrl"):
        ht = [r for r in rows if r["metric"] == "Handshake total" and r["load"] == load_tag]
        if not ht:
            continue
        counts = {"safe": 0, "risky": 0, "fail": 0}
        for r in ht:
            counts[categorize(r["max_us"] / 1000.0)] += 1
        print(f"\n=== {load_tag.upper()} — {len(ht)} combos  |  "
              f"safe={counts['safe']}  risky={counts['risky']}  fail={counts['fail']} ===")

    # Delta view: worst regressions from isolated → hcrl
    by_key = {}
    for r in rows:
        if r["metric"] != "Handshake total": continue
        by_key.setdefault((r["kem"], r["sig"]), {})[r["load"]] = r["max_us"] / 1000.0

    deltas = []
    for (kem, sig), d in by_key.items():
        if "isolated" not in d: continue
        for load in ("syncan", "hcrl"):
            if load in d:
                deltas.append((kem, sig, load, d["isolated"], d[load], d[load] - d["isolated"]))

    print("\n=== Top-10 regressions (max delta from isolated, ms) ===")
    for kem, sig, load, iso, ld, delta in sorted(deltas, key=lambda x: -x[5])[:10]:
        print(f"  {kem:<12} + {sig:<12}  {load:<7}  {iso:>6.2f} -> {ld:>6.2f}  "
              f"({delta:+.2f} ms)  "
              f"iso={categorize(iso)}  load={categorize(ld)}")


if __name__ == "__main__":
    main()
