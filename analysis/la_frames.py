"""la_frames.py — mede frames CAN FD numa captura do analisador lógico (VCD do sigrok-cli).

Ligação (30/11/2026, sem solda): CH do analisador no CANH, GND do analisador no CANL.
Recessivo = 0 V diferencial -> nível 0; dominante -> nível 1 (invertido em relação ao RXD).

Uso:
  python la_frames.py captura.vcd [--ch D1] [--nom 1.0] [--data 2.0] [--bytes 64] [--csv saida.csv]

Delimita frames por silêncio recessivo > GAP_BITS bits nominais (dentro de um frame o maior
trecho recessivo é de 5 bits por causa do stuffing; entre frames há ACK delim + EOF + IFS = 11).
Para cada frame mede: SOF -> fim do ACK (última borda dominante->recessiva), duração estimada
até o fim do EOF (+ 8 bits nominais), e o intervalo ocioso até o próximo SOF.
Compara com analysis/wire_time_model.py (fd_frame_bits, sem stuffing e pior caso).
"""
import argparse
import csv
import statistics as st
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wire_time_model as w  # noqa: E402

GAP_BITS = 7.0


def read_vcd(path, ch, invert=False):
    sym, scale_ns = None, None
    edges = []  # (t_ns, level)
    t = 0.0
    with open(path, encoding="utf-8", errors="replace") as f:
        header = True
        for line in f:
            s = line.strip()
            if header:
                if s.startswith("$timescale"):
                    tok = s.split()[1]
                    num = "".join(c for c in tok if c.isdigit()) or "1"
                    unit = tok[len(num):] or s.split()[2]
                    scale_ns = int(num) * {"ps": 1e-3, "ns": 1.0, "us": 1e3}[unit]
                elif s.startswith("$var") and s.split()[4] == ch:
                    sym = s.split()[3]
                elif s.startswith("$enddefinitions"):
                    header = False
                    if sym is None:
                        raise SystemExit(f"canal {ch} não encontrado no VCD")
                continue
            for tok in s.split():
                if tok.startswith("#"):
                    t = int(tok[1:]) * scale_ns
                elif tok[1:] == sym and tok[0] in "01":
                    lv = int(tok[0]) ^ (1 if invert else 0)
                    if not edges or edges[-1][1] != lv:
                        edges.append((t, lv))
    return edges


def frames(edges, nom_mbps):
    bit_nom = 1000.0 / nom_mbps
    out, cur = [], None
    for i, (t, lv) in enumerate(edges):
        if lv == 1:  # borda para dominante
            prev_rec_start = edges[i - 1][0] if i > 0 else None
            if cur is None or (prev_rec_start is not None and t - prev_rec_start > GAP_BITS * bit_nom):
                if cur:
                    out.append(cur)
                cur = {"sof": t, "last_rec": None, "n_edges": 0}
        elif cur is not None:
            cur["last_rec"] = t
        if cur is not None:
            cur["n_edges"] += 1
    if cur and cur["last_rec"]:
        out.append(cur)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("vcd")
    ap.add_argument("--ch", default="D1")
    ap.add_argument("--nom", type=float, default=1.0)
    ap.add_argument("--data", type=float, default=2.0)
    ap.add_argument("--bytes", type=int, default=64)
    ap.add_argument("--csv")
    ap.add_argument("--invert", action="store_true",
                    help="nível 0 = dominante (06/12: captura la3 saiu invertida, no D2)")
    a = ap.parse_args()

    ed = read_vcd(a.vcd, a.ch, a.invert)
    fr = frames(ed, a.nom)
    bit_nom = 1000.0 / a.nom
    tail = 8 * bit_nom  # ACK delim + EOF
    rows = []
    for i, f in enumerate(fr):
        dur_ack = f["last_rec"] - f["sof"]
        nxt = fr[i + 1]["sof"] if i + 1 < len(fr) else None
        rows.append(dict(i=i, sof_us=f["sof"] / 1e3, sof_to_ackend_us=dur_ack / 1e3,
                         frame_to_eof_us=(dur_ack + tail) / 1e3,
                         idle_after_eof_us=(nxt - f["last_rec"] - tail) / 1e3 if nxt else "",
                         sof_to_next_sof_us=(nxt - f["sof"]) / 1e3 if nxt else "",
                         n_edges=f["n_edges"]))

    print(f"{a.vcd}: {len(ed)} bordas, {len(fr)} frames (canal {a.ch}, {a.nom}/{a.data} Mbit/s)")
    if not rows:
        return
    for k in ("frame_to_eof_us", "idle_after_eof_us", "sof_to_next_sof_us"):
        v = [r[k] for r in rows if r[k] != ""]
        if v:
            print(f"  {k:20s} n={len(v):4d} min={min(v):8.2f} p50={st.median(v):8.2f} max={max(v):8.2f}")
    ifs = w.FD_IFS / a.nom
    for worst in (False, True):
        nb, db = w.fd_frame_bits(a.bytes, worst)
        m = w.wire_us(nb, db, a.nom, a.data)
        print(f"  modelo {a.bytes} B {'pior caso' if worst else 'sem stuffing'}: {m:.2f} µs com IFS, "
              f"{m - ifs:.2f} µs sem IFS (comparar com frame_to_eof)")
    if a.csv:
        with open(a.csv, "w", newline="") as f:
            wr = csv.DictWriter(f, fieldnames=list(rows[0]))
            wr.writeheader()
            wr.writerows(rows)
        print(f"  -> {a.csv}")


if __name__ == "__main__":
    main()
