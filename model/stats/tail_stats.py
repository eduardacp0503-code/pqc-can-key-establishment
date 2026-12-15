"""Tail statistics for per-trial latency logs (to be run by the authors on
their raw CSVs; NOT run on the manuscript data in this package).

Usage: python3 tail_stats.py trials.csv --col latency_us --group kem,sig \
           --batch batch_id --deadlines 3500,5000
Per group: n, max, p99, p99.9 with batch-bootstrap 95% CIs (resampling whole
batches), and a peaks-over-threshold (generalised Pareto) estimate of the
per-handshake exceedance probability of each deadline, in the spirit of
measurement-based probabilistic timing analysis (Cucu-Grosjean et al. 2012).
The EVT estimate is only meaningful if the samples are i.i.d. and all
sources of variability were exercised; report it as indicative, not as WCET.
"""
import argparse, csv, math, random
from collections import defaultdict
import numpy as np
from scipy.stats import genpareto

ap = argparse.ArgumentParser()
ap.add_argument("csv"); ap.add_argument("--col", required=True)
ap.add_argument("--group", default=""); ap.add_argument("--batch", default="")
ap.add_argument("--deadlines", default="5000"); ap.add_argument("--B", type=int, default=1000)
ap.add_argument("--u", type=float, default=0.95, help="POT threshold quantile")
a = ap.parse_args()
G = [g for g in a.group.split(",") if g]
data = defaultdict(lambda: defaultdict(list))
for r in csv.DictReader(open(a.csv)):
    key = tuple(r[g] for g in G)
    data[key][r[a.batch] if a.batch else len(data[key])].append(float(r[a.col]))
dl = [float(x) for x in a.deadlines.split(",")]
rng = random.Random(1)
print("group,n,max,p99,p99_lo,p99_hi,p999,p999_lo,p999_hi," + ",".join(f"P(>{d:g})_evt" for d in dl))
for key, batches in data.items():
    allv = np.concatenate([np.array(v) for v in batches.values()])
    bl = list(batches.values())
    def q(x, p): return float(np.quantile(x, p, method="inverted_cdf"))
    boots = [np.concatenate([np.array(bl[rng.randrange(len(bl))]) for _ in bl]) for _ in range(a.B)]
    ci = lambda p: (np.percentile([q(b, p) for b in boots], 2.5), np.percentile([q(b, p) for b in boots], 97.5))
    u = q(allv, a.u); exc = allv[allv > u] - u
    probs = []
    if len(exc) >= 30:
        c, loc, sc = genpareto.fit(exc, floc=0)
        for d in dl:
            probs.append((1 - a.u) * genpareto.sf(d - u, c, 0, sc) if d > u else float("nan"))
    else:
        probs = [float("nan")] * len(dl)
    (l99, h99), (l999, h999) = ci(0.99), ci(0.999)
    print(f"{'/'.join(key)},{len(allv)},{allv.max():.1f},{q(allv,.99):.1f},{l99:.1f},{h99:.1f},"
          f"{q(allv,.999):.1f},{l999:.1f},{h999:.1f}," + ",".join(f"{p:.2e}" for p in probs))
