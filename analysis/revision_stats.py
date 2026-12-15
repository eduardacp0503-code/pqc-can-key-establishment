#!/usr/bin/env python3
"""
revision_stats.py - numeros complementares do artigo experimental (2026-09-27).

Le apenas dados brutos ja existentes em ../results e ./csv e imprime um
relatorio em Markdown (stdout). Uso:
    python revision_stats.py > ../../dados/revision_stats.md

Secoes:
  A. Cauda com n grande: 15 combinacoes safe sob replay do trace Fuzzy completo
     (results/hybrid_fuzzy_fulltrace_crypto_trials.csv), so handshakes integros.
  B. Matriz 4x8 (results/hybrid_matrix_trials.csv): p95 correto (interpolacao
     linear), sd absoluto e correlacao de Spearman media x sd / media x CV.
  C. Custo criptografico do KEM pelo MESMO codigo (handshake_matrix.c):
     encaps (ECU1) + decaps (ECU2).
  D. Assinatura sob demanda: zonas com max(hs + sign) por combinacao.
  E. Sessao (csv/session.csv): fracao do handshake no total da sessao.
  F. KEM-only (csv/handshake.csv): mediana e min do ECDH-P256.
  G. Episodios de corrupcao sob Fuzzy (mesmo CSV de A).

Observacao: o "p95" impresso pelos binarios C (print_stats) e sorted[(int)(n*0.95)],
que para n=20 e o maximo. Aqui todos os percentis sao recalculados dos trials brutos.
"""
import csv
import collections
import random
import statistics as st
from pathlib import Path

HERE = Path(__file__).resolve().parent
RES = HERE.parent / "results"
CSV = HERE / "csv"
random.seed(1)


def q(v, p):
    v = sorted(v)
    i = p * (len(v) - 1)
    lo = int(i)
    hi = min(lo + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (i - lo)


def boot_ci(v, p, B=200):
    n = len(v)
    est = sorted(q([v[random.randrange(n)] for _ in range(n)], p) for _ in range(B))
    return est[int(0.025 * B)], est[int(0.975 * B) - 1]


def rank(xs):
    order = sorted(range(len(xs)), key=lambda i: xs[i])
    r = [0.0] * len(xs)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and xs[order[j + 1]] == xs[order[i]]:
            j += 1
        for k in range(i, j + 1):
            r[order[k]] = (i + j) / 2 + 1
        i = j + 1
    return r


def spearman(a, b):
    ra, rb = rank(a), rank(b)
    ma, mb = st.mean(ra), st.mean(rb)
    num = sum((x - ma) * (y - mb) for x, y in zip(ra, rb))
    den = (sum((x - ma) ** 2 for x in ra) * sum((y - mb) ** 2 for y in rb)) ** 0.5
    return num / den


zone = lambda m: "safe" if m <= 3500 else ("risky" if m <= 5000 else "fail")

# ---------------- A + G
full = RES / "hybrid_fuzzy_fulltrace_crypto_trials.csv"
ok = collections.defaultdict(list)
rows_full = []
with open(full) as f:
    for r in csv.DictReader(f):
        rows_full.append(r)
        if r["completed"] == "1" and r["ss_match"] == "1" and r["sig_verify"] == "1":
            ok[(r["kem"], r["sig"])].append(int(r["hs_us"]))

print("# Numeros complementares (gerado por analysis/revision_stats.py)\n")
print("## A. Cauda com n grande (Fuzzy full trace, handshakes integros)\n")
print(f"Fonte: `{full.relative_to(HERE.parent)}`. Latencias em us; IC 95% por bootstrap (200 reamostragens).\n")
print("| KEM | SIG | n | p50 | p95 [IC] | p99 [IC] | p99.9 | max | >3.5 ms | >5 ms |")
print("|---|---|---|---|---|---|---|---|---|---|")
tot_n = tot_gt5 = 0
for k in sorted(ok):
    v = ok[k]
    a, b = boot_ci(v, 0.95)
    c, d = boot_ci(v, 0.99)
    g35 = sum(x > 3500 for x in v)
    g5 = sum(x > 5000 for x in v)
    tot_n += len(v)
    tot_gt5 += g5
    print(f"| {k[0]} | {k[1]} | {len(v)} | {q(v,.5):.0f} | {q(v,.95):.0f} [{a:.0f}–{b:.0f}] | "
          f"{q(v,.99):.0f} [{c:.0f}–{d:.0f}] | {q(v,.999):.0f} | {max(v)} | {g35} | {g5} |")
allmax = max(max(v) for v in ok.values())
print(f"\nTotal integros: {tot_n}; acima de 5 ms: {tot_gt5}; max global: {allmax} us.\n")

# G
fail = lambda r: (r["ss_match"] != "1") or (r["sig_verify"] != "1")
eps = []
cur = 0
prev = None
ends_at_batch_end = 0
for r in rows_full:
    key = (r["kem"], r["sig"], int(r["trial"]) // 50)
    if key != prev and cur:
        eps.append(cur)
        cur = 0
    if fail(r):
        cur += 1
    elif cur:
        eps.append(cur)
        cur = 0
    prev = key
if cur:
    eps.append(cur)
for i, r in enumerate(rows_full):
    if fail(r):
        nxt = rows_full[i + 1] if i + 1 < len(rows_full) else None
        same = nxt is not None and (nxt["kem"], nxt["sig"], int(nxt["trial"]) // 50) == (r["kem"], r["sig"], int(r["trial"]) // 50)
        if not same or not fail(nxt):
            if int(r["trial"]) % 50 == 49:
                ends_at_batch_end += 1
n_ss = sum(r["ss_match"] != "1" for r in rows_full)
n_sv = sum(r["sig_verify"] != "1" for r in rows_full)
n_both = sum(r["ss_match"] != "1" and r["sig_verify"] != "1" for r in rows_full)
print("## G. Episodios de corrupcao (mesmo CSV)\n")
print(f"- handshakes: {len(rows_full)}; com falha: {sum(eps)} ({100*sum(eps)/len(rows_full):.2f}%)")
print(f"- SS mismatch: {n_ss}; verify fail: {n_sv}; ambos: {n_both}; so SS: {n_ss - n_both}")
print(f"- episodios: {len(eps)}; terminam no fim do lote de 50: {ends_at_batch_end}; lotes: {len(rows_full)//50}")
print(f"- limite por exposicao (regra de 3, 0 hangs em {len(eps)} episodios): {100*3/len(eps):.2f}%\n")

# ---------------- B, C, D
mt = list(csv.DictReader(open(RES / "hybrid_matrix_trials.csv")))
g = collections.defaultdict(list)
for r in mt:
    g[(r["kem"], r["sig"])].append(r)
print("## B. Matriz 4x8 (campanha de dispersao, n=20)\n")
print("Fonte: `results/hybrid_matrix_trials.csv`.\n")
means, sds, cvs = [], [], []
print("| KEM | SIG | p50 | avg | p95 | max | sd | CV% |")
print("|---|---|---|---|---|---|---|---|")
for k in sorted(g):
    v = [int(r["hs_us"]) for r in g[k]]
    m, s = st.mean(v), st.stdev(v)
    means.append(m); sds.append(s); cvs.append(100 * s / m)
    print(f"| {k[0]} | {k[1]} | {q(v,.5):.0f} | {m:.0f} | {q(v,.95):.0f} | {max(v)} | {s:.0f} | {100*s/m:.1f} |")
print(f"\n- sd absoluto: {min(sds):.0f}–{max(sds):.0f} us (mediana {st.median(sds):.0f})")
print(f"- Spearman(media, sd) = {spearman(means, sds):.2f}; Spearman(media, CV) = {spearman(means, cvs):.2f} (32 combinacoes)\n")

print("## C. Custo criptografico do KEM no mesmo codigo (encaps ECU1 + decaps ECU2)\n")
kk = collections.defaultdict(list)
for r in mt:
    kk[r["kem"]].append(int(r["encaps_us"]) + int(r["decaps_us"]))
for kem in sorted(kk):
    v = kk[kem]
    print(f"- {kem}: n={len(v)}, media {st.mean(v):.0f} us, p50 {q(v,.5):.0f}, max {max(v)}")
print()

print("## D. Assinatura sob demanda (max de hs + sign por combinacao, n=20)\n")
pre = collections.Counter()
od = collections.Counter()
safe_od = []
for k, rs in sorted(g.items()):
    mp = max(int(r["hs_us"]) for r in rs)
    mo = max(int(r["hs_us"]) + int(r["sign_us"]) for r in rs)
    pre[zone(mp)] += 1
    od[zone(mo)] += 1
    if zone(mo) == "safe":
        safe_od.append(f"{k[0]}+{k[1]} ({mo/1000:.2f} ms)")
print(f"- pre-computada: {dict(pre)}")
print(f"- sob demanda:   {dict(od)}")
print(f"- safe sob demanda: {', '.join(safe_od)}")
sg = collections.defaultdict(list)
for r in mt:
    sg[r["sig"]].append(int(r["sign_us"]))
print("- sign medio por algoritmo (us): " + ", ".join(f"{s} {st.mean(v):.0f}" for s, v in sorted(sg.items())))
print()

# ---------------- E
print("## E. Sessao (csv/session.csv, uma execucao por N)\n")
se = list(csv.DictReader(open(CSV / "session.csv")))
for r in se:
    if r["mode"] == "mlkem-aes":
        hs, tot = int(r["handshake_us"]), int(r["session_total_us"])
        print(f"- {r['transport']} N={r['n_frames']}: handshake {hs} us = {100*hs/tot:.2f}% da sessao ({tot} us)")
print()

# ---------------- F
print("## F. KEM-only ECDH-P256 (csv/handshake.csv; percentis do binario = max)\n")
hc = list(csv.DictReader(open(CSV / "handshake.csv")))
for r in hc:
    if r["alg"] == "ECDH-P256" and r["metric"] == "Handshake total" and r.get("noise_fps") in (None, "", "0"):
        print(f"- {r['transport']} ({r['source']}): min {r['min_us']}, p50 {r['p50_us']}, avg {r['avg_us']}, max {r['max_us']}")
