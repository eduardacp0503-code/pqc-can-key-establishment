"""la3_analise.py — separa, no fio, atraso de barramento x atraso de host no handshake com tráfego de fundo, 06/12/2026.

Entrada: results/e1_fisico/analisador_logico/la3/la3_bg{off,on}_fd_1_5__<KEM>__<SIG>.vcd (la3_campanha.ps1)
         e la3.csv (dump do handshake_matrix_v3, hs_us medido no host), se presente.
Ligação: D1 = CANH − CANL (dominante = 1).

Classificação dos frames: FD com BRS (handshake) tem pulsos de dados de 0,2 µs (5 Mbit/s); os frames do fundo
são CAN clássico (menor pulso = 1 bit nominal = 1 µs). Limiar: menor pulso < 0,6 µs -> FD.
Cada handshake = N frames FD consecutivos (N = total FD / trials; conferido).

Por handshake:
  span_us     SOF do 1º frame FD -> fim (EOF) do último frame FD
  hs_bus_us   soma da duração no fio dos frames do handshake (SOF -> EOF)
  bg_in_us    soma da duração dos frames do fundo dentro do span
  bg_block_us soma da duração dos frames do fundo seguidos IMEDIATAMENTE (fim -> SOF <= 5 µs) por um frame do
              handshake: o frame do handshake estava pronto e esperou o barramento — limite superior do atraso de
              barramento sofrido (exato dentro das rajadas; ver ressalva no texto)
  ocioso_us   span − hs_bus − bg_in (tempo de host/USB/cripto com o fio livre)
Saída: la3/la3_por_handshake.csv, la3/la3_resumo.txt
"""
import math
import re
import sys
from pathlib import Path
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import la_frames as L  # noqa: E402

D = Path(__file__).resolve().parent.parent / "results" / "e1_fisico" / "analisador_logico" / "la3"
if len(sys.argv) > 1:          # ex.: la3/12m (capturas a 12 MHz, 06/12)
    D = D.parent / sys.argv[1]
BIT_NOM_NS = 1000.0
TAIL_NS = 8 * BIT_NOM_NS          # ACK delim + EOF (como em la_frames.py)
GAP_NS = 7.0 * BIT_NOM_NS
FD_PULSE_NS = 600.0
ADJ_NS = 5000.0
TRIALS = 200


def segment(edges):
    """frames: lista de dict(sof, end, fd)."""
    out, cur = [], None
    for i, (t, lv) in enumerate(edges):
        if lv == 1:
            prev = edges[i - 1][0] if i > 0 else None
            if cur is None or (prev is not None and t - prev > GAP_NS):
                if cur and cur["last_rec"]:
                    out.append(cur)
                cur = {"sof": t, "last_rec": None, "minp": math.inf, "t_prev": t}
                continue
        if cur is not None:
            w = t - cur["t_prev"]
            if w < cur["minp"]:
                cur["minp"] = w
            cur["t_prev"] = t
            if lv == 0:
                cur["last_rec"] = t
    if cur and cur["last_rec"]:
        out.append(cur)
    return [dict(sof=f["sof"], end=f["last_rec"] + TAIL_NS, fd=f["minp"] < FD_PULSE_NS) for f in out]


rows, txt, nchk = [], [], {}
for vcd in sorted(D.glob("la3_bg*_fd_1_5__*.vcd")):
    m = re.match(r"la3_bg(on|off)_fd_1_5__([^_]+(?:_[^_]+)*?)__([^_]+?)(?:__c(\d+))?\.vcd", vcd.name)
    bg, kem, sig, chunk = m.groups()
    TRIALS = 20 if chunk else 200          # la3c: blocos de 20 handshakes (analisador para após ~1,36 s)
    base = (int(chunk) - 1) * TRIALS if chunk else 0
    fr = segment(L.read_vcd(vcd, "D1"))
    fd = [f for f in fr if f["fd"]]
    cl = [f for f in fr if not f["fd"]]
    n_fd = len(fd)
    N = round(n_fd / TRIALS) if n_fd else 0
    ok = N > 0 and n_fd == N * TRIALS
    if chunk:
        nchk.setdefault((bg, kem, sig), []).append((n_fd, N, ok))
        if ok:
            pass
    else:
        txt.append(f"{vcd.name}: {len(fr)} frames ({n_fd} FD, {len(cl)} clássicos), N/handshake = {N}"
                   + ("" if ok else f"  ** FD não é múltiplo de {TRIALS}: handshakes não segmentados com segurança **"))
    if not ok:
        continue
    cl_sof = np.array([f["sof"] for f in cl]); cl_end = np.array([f["end"] for f in cl])
    for k in range(TRIALS):
        h = fd[k * N:(k + 1) * N]
        a, b = h[0]["sof"], h[-1]["end"]
        inside = (cl_sof >= a) & (cl_end <= b)
        hs_bus = sum(f["end"] - f["sof"] for f in h)
        bg_in = float((cl_end[inside] - cl_sof[inside]).sum())
        block = 0.0
        for f in h[1:]:
            j = np.searchsorted(cl_end, f["sof"], side="right") - 1      # último frame do fundo que terminou antes
            if j >= 0 and f["sof"] - cl_end[j] <= ADJ_NS and cl_sof[j] >= a:
                block += cl_end[j] - cl_sof[j]
        rows.append(dict(bg=bg, kem=kem, sig=sig, trial=base + k, n_fd=N, span_us=(b - a) / 1e3, hs_bus_us=hs_bus / 1e3,
                         bg_in_us=bg_in / 1e3, bg_block_us=block / 1e3, ocioso_us=(b - a - hs_bus - bg_in) / 1e3))

for (bg, kem, sig), v in nchk.items():
    bad = [i + 1 for i, x in enumerate(v) if not x[2]]
    txt.append(f"la3c {bg} {kem}+{sig}: {len(v)} blocos, frames FD/handshake = {sorted(set(x[1] for x in v))}"
               + (f"  ** blocos descartados (FD não múltiplo de 20): {bad} **" if bad else ""))
t = pd.DataFrame(rows)
t.to_csv(D / "la3_por_handshake.csv", index=False)
host = None
hf = [D / f for f in ("la3.csv", "la3r.csv", "la3b.csv", "la3c.csv") if (D / f).exists()]   # la3r = refeitas (capturas truncadas)
if hf:
    host = pd.concat([pd.read_csv(f) for f in hf], ignore_index=True)
    host["bg"] = host.tag.str.extract(r"la3_bg(on|off)_")[0]
txt.append("")
q = lambda s, p: float(np.percentile(s, p))
for (kem, sig), g in t.groupby(["kem", "sig"], sort=False):
    off, on = g[g.bg == "off"], g[g.bg == "on"]
    if off.empty or on.empty:
        continue
    txt.append(f"== {kem} + {sig} (n = {len(off)} sem / {len(on)} com fundo), médias em µs [p99]")
    for col in ("span_us", "hs_bus_us", "bg_in_us", "bg_block_us", "ocioso_us"):
        txt.append(f"  {col:12s} sem {off[col].mean():8.1f} [{q(off[col], 99):8.1f}]   com {on[col].mean():8.1f} "
                   f"[{q(on[col], 99):8.1f}]   Δmédia {on[col].mean() - off[col].mean():+8.1f}")
    if host is not None:
        hh = host[(host.kem == kem) & (host.sig == sig) & (host.status == "ok")]
        ho, hn = hh[hh.bg == "off"].hs_us, hh[hh.bg == "on"].hs_us
        if len(ho) and len(hn):
            d_tot = hn.mean() - ho.mean()
            d_bus = on.bg_block_us.mean() - off.bg_block_us.mean()
            txt.append(f"  hs_us (host) sem {ho.mean():8.1f} [{q(ho, 99):8.1f}]   com {hn.mean():8.1f} [{q(hn, 99):8.1f}]"
                       f"   Δmédia {d_tot:+8.1f}")
            txt.append(f"  -> Δ total {d_tot:+.0f} µs = barramento (bg_block) {d_bus:+.0f} µs ({100 * d_bus / d_tot:.0f}%)"
                       f" + resto (host/USB) {d_tot - d_bus:+.0f} µs")
(D / "la3_resumo.txt").write_text("\n".join(txt) + "\n", encoding="utf-8")
print("\n".join(txt))
