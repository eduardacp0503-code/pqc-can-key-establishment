"""
wire_time_model.py -- Analytical physical-bus (wire) time model for the
PQC / classical handshakes measured over vcan, and estimated end-to-end
latency = measured vcan latency + sum of per-frame wire times.

Inputs (produced by the existing parsers, not re-parsed here):
  csv/handshake.csv      <- parse_results.py   (sweep_fd.txt, sweep_xl.txt,
                                                 classical_output.txt,
                                                 classical_xl_output.txt)
  csv/hybrid_matrix.csv  <- parse_hybrid_matrix.py (hybrid_matrix.txt, load=isolated)
  csv/hybrid.csv         <- parse_results.py   (sweep_hybrid_idle.txt,
                                                 sweep_hybrid_xl_idle.txt)

Outputs:
  csv/wire_time_model.csv                  long table: config x bus rate x stuffing bound
  csv/wire_time_model_crossover.csv        required data-phase rate to meet 5 / 3.5 ms
  figures/wire_time_model.{png,pdf}        estimated latency vs data-phase bit rate
  stdout                                   markdown summary tables (pasted into dados/wire_time_model.md)

Hypotheses (lower-bound scenario, see dados/wire_time_model.md):
  * frames transmitted back-to-back, bus otherwise idle, no lost arbitration,
    no error frames, no retransmission, 3-bit intermission between frames;
  * processing (vcan-measured) and wire time are additive (no overlap);
  * fragmentation exactly as implemented in code/handshake_*.c:
      CAN FD: every frame carries DLC=64 (last fragment zero-padded);
      CAN XL: chunks of up to 2048 B, last chunk carries only the remainder.

Run:  python "Research - uOttawa/analysis/wire_time_model.py"
Author: analysis script for E. C. Pissolatto's experimental paper.
"""
from __future__ import annotations

import math
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
CSV = HERE / "csv"
FIG = HERE / "figures"
FIG.mkdir(parents=True, exist_ok=True)

FD_PAYLOAD = 64      # code/handshake*.c: #define FRAME_LEN 64, fr.len = FRAME_LEN
XL_PAYLOAD = 2048    # code/handshake*_xl.c: FRAME_PAYLOAD / CANXL_MAX_DLEN 2048

DEADLINES_MS = [5.0, 10.0, 20.0, 100.0]
ABS_MS = 5.0
SAFE_MS = ABS_MS * (1 - 0.30)   # 3.5 ms (Sec. V-E of the paper)

# ---------------------------------------------------------------------------
# 1. Bit-level frame models
# ---------------------------------------------------------------------------
# CAN FD, base format (11-bit ID), ISO 11898-1:2015.  All assumptions are
# listed in dados/wire_time_model.md (table of premises).
FD_NOM_HEAD = 1 + 11 + 1 + 1 + 1 + 1 + 1   # SOF ID RRS IDE FDF res BRS = 17
FD_NOM_TAIL = 1 + 1 + 1 + 7                # CRC-delim ACK ACK-delim EOF = 10
FD_IFS = 3                                 # intermission
FD_ESI_DLC = 1 + 4
FD_SBC = 4                                 # stuff-bit count (3 Gray + parity)


def fd_frame_bits(n_bytes: int, worst_stuff: bool) -> tuple[int, int]:
    """Return (bits at nominal rate, bits at data rate) for one CAN FD frame."""
    if n_bytes > 16:
        crc, fsb = 21, 7        # CRC-21, fixed stuff bits in SBC+CRC field
    else:
        crc, fsb = 17, 6
    nom = FD_NOM_HEAD + FD_NOM_TAIL + FD_IFS
    data = FD_ESI_DLC + 8 * n_bytes + FD_SBC + crc + fsb
    if worst_stuff:
        # dynamic stuffing SOF..end of data field; worst case one stuff bit
        # every 4 bits after the first 5 -> floor((L-1)/4)
        L_total = FD_NOM_HEAD + FD_ESI_DLC + 8 * n_bytes
        s_total = (L_total - 1) // 4
        s_nom = (FD_NOM_HEAD - 1) // 4
        nom += s_nom
        data += s_total - s_nom
    return nom, data


# CAN XL (CiA 610-1 / ISO 11898-1:2024), 11-bit priority ID.
XL_NOM_HEAD = 1 + 11 + 1 + 1 + 1 + 1 + 1 + 1   # SOF PrioID RRS IDE FDF XLF resXL ADH = 18
# DAS: DAH AH1 AL1 AH2, todos na taxa nominal (a taxa volta "between the FCP(0)
# bit and the DAH bit"; CiA CANdictionary 2023 pp. 53-54 e pagina CiA "CAN XL").
# Corrigido 2026-09-27: antes o DAH era cobrado na taxa de dados.
XL_NOM_DAS = 4
XL_NOM_TAIL = 1 + 1 + 7                        # ACK slot, ACK delim, EOF
XL_IFS = 3
XL_DATA_ADS = 3                                # DH1 DH2 DL1 (ADS, data part)
XL_SDT, XL_SEC, XL_DLC, XL_SBC, XL_PCRC = 8, 1, 11, 3, 13
XL_VCID, XL_AF, XL_FCRC, XL_FCP = 8, 32, 32, 4
XL_FSB_PERIOD = 10                             # fixed stuff bit every 10 bits (data phase)


def xl_frame_bits(n_bytes: int, worst_stuff: bool, extra_nom: int = 0) -> tuple[int, int]:
    """Return (bits at nominal rate, bits at data rate) for one CAN XL frame.
    extra_nom: sensitivity term (+/- bits of unmodelled overhead, charged at the
    *nominal* rate, i.e. the pessimistic choice)."""
    nom = XL_NOM_HEAD + XL_NOM_DAS + XL_NOM_TAIL + XL_IFS + extra_nom
    stuffed_region = (XL_SDT + XL_SEC + XL_DLC + XL_SBC + XL_PCRC + XL_VCID
                      + XL_AF + 8 * n_bytes + XL_FCRC)
    fsb = stuffed_region // XL_FSB_PERIOD
    data = XL_DATA_ADS + stuffed_region + fsb + XL_FCP
    if worst_stuff:
        # stuffing dinamico so no campo de arbitragem SOF..resXL (17 bits).
        # Os bits fixos RRS=0, IDE=0, FDF=1, XLF=1, resXL=0 quebram as sequencias,
        # e o pior caso e 3 bits (derivacao propria; decodificador PicoScope: 0-3).
        # Antes: (17 - 1) // 4 = 4, 1 bit pessimista.
        nom += 3
    return nom, data


def fragments(msg_bytes: int, transport: str) -> list[int]:
    """Frame payload sizes exactly as the C code emits them."""
    if transport == "CAN FD":
        return [FD_PAYLOAD] * math.ceil(msg_bytes / FD_PAYLOAD)
    n = math.ceil(msg_bytes / XL_PAYLOAD)
    sizes = [XL_PAYLOAD] * (n - 1)
    sizes.append(msg_bytes - XL_PAYLOAD * (n - 1))
    return sizes


def handshake_bits(msgs: list[int], transport: str, worst: bool, extra_nom: int = 0):
    """Total (nominal bits, data bits, n_frames) for all messages of a handshake."""
    nom = data = nf = 0
    for m in msgs:
        for p in fragments(m, transport):
            if transport == "CAN FD":
                a, b = fd_frame_bits(p, worst)
            else:
                a, b = xl_frame_bits(p, worst, extra_nom)
            nom += a
            data += b
            nf += 1
    return nom, data, nf


def wire_us(nom_bits, data_bits, r_nom_mbps, r_data_mbps):
    return nom_bits / r_nom_mbps + data_bits / r_data_mbps     # bits / (bit/us)


# Bus configurations (nominal, data) in Mbit/s
FD_RATES = [("FD 1M (no BRS)", 1.0, 1.0),
            ("FD 500k/2M", 0.5, 2.0), ("FD 500k/5M", 0.5, 5.0), ("FD 500k/8M", 0.5, 8.0),
            ("FD 1M/2M", 1.0, 2.0), ("FD 1M/5M", 1.0, 5.0), ("FD 1M/8M", 1.0, 8.0)]
XL_RATES = [("XL 500k/10M", 0.5, 10.0), ("XL 500k/20M", 0.5, 20.0),
            ("XL 1M/10M", 1.0, 10.0), ("XL 1M/20M", 1.0, 20.0)]


# ---------------------------------------------------------------------------
# 2. Measured data (vcan)
# ---------------------------------------------------------------------------
def load_measured() -> pd.DataFrame:
    rows = []
    hs = pd.read_csv(CSV / "handshake.csv")
    hs = hs[(hs.metric == "Handshake total") & (hs.noise_fps == 0)
            & hs.source.isin(["sweep_fd.txt", "sweep_xl.txt",
                              "classical_output.txt", "classical_xl_output.txt"])]
    for r in hs.itertuples():
        rows.append(dict(group="KEM-only", source="results/" + r.source, transport=r.transport,
                         kem=r.alg, sig="-", pk=r.pk_bytes, ct=r.ct_bytes, sig_wire=0,
                         frames_logged=r.pk_frames + r.ct_frames,
                         n=r.n, p50_us=r.p50_us, avg_us=r.avg_us, max_us=r.max_us))
    hm = pd.read_csv(CSV / "hybrid_matrix.csv")
    hm = hm[(hm.metric == "Handshake total") & (hm.load == "isolated")]
    for r in hm.itertuples():
        rows.append(dict(group="Hybrid 4x8 (FD)", source="results/hybrid_matrix.txt",
                         transport="CAN FD", kem=r.kem, sig=r.sig, pk=r.pk_bytes,
                         ct=r.ct_bytes, sig_wire=r.sig_bytes, frames_logged=r.total_frames,
                         n=r.n, p50_us=r.p50_us, avg_us=r.avg_us, max_us=r.max_us))
    hy = pd.read_csv(CSV / "hybrid.csv")
    hy = hy[(hy.metric == "Handshake total") & (hy.condition == "idle")]
    for r in hy.itertuples():
        g = "Hybrid 3x3 (XL)" if r.transport == "CAN XL" else "Hybrid 3x3 (FD idle)"
        rows.append(dict(group=g, source="results/" + r.source, transport=r.transport,
                         kem=r.kem, sig=r.sig, pk=r.pk_bytes, ct=r.ct_bytes,
                         sig_wire=r.sig_bytes,
                         frames_logged=r.pk_frames + r.ct_frames + r.sig_frames,
                         n=r.n, p50_us=r.p50_us, avg_us=r.avg_us, max_us=r.max_us))
    df = pd.DataFrame(rows)
    df["config"] = np.where(df.sig == "-", df.kem, df.kem + " + " + df.sig)
    return df


def msgs_of(r) -> list[int]:
    m = [int(r.pk)]
    if r.sig_wire:
        m.append(int(r.sig_wire))
    m.append(int(r.ct))
    return m


# ---------------------------------------------------------------------------
# 3. vcan per-frame cost (double-counting check)
# ---------------------------------------------------------------------------
def vcan_per_frame_delta(meas: pd.DataFrame) -> tuple[float, dict]:
    """delta = (avg_FD - avg_XL) / (frames_FD - frames_XL), same KEM, KEM-only.
    Only ML-KEM: crypto identical on both transports, so the difference is the
    software cost of the extra vcan frames (syscalls, copies, wake-ups)."""
    k = meas[meas.group == "KEM-only"]
    out = {}
    for alg in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]:
        fd = k[(k.kem == alg) & (k.transport == "CAN FD")].iloc[0]
        xl = k[(k.kem == alg) & (k.transport == "CAN XL")].iloc[0]
        out[alg] = (fd.avg_us - xl.avg_us) / (fd.frames_logged - xl.frames_logged)
    return float(np.median(list(out.values()))), out


# ---------------------------------------------------------------------------
# 4. Classification helpers
# ---------------------------------------------------------------------------
def tri(max_ms: float) -> str:
    if max_ms <= SAFE_MS:
        return "safe"
    if max_ms <= ABS_MS:
        return "risky"
    return "fail"


def main():
    meas = load_measured()
    delta, delta_by = vcan_per_frame_delta(meas)

    # sanity: our fragmentation == frame counts logged by the C programs
    for r in meas.itertuples():
        _, _, nf = handshake_bits(msgs_of(r), r.transport, False)
        assert nf == r.frames_logged, (r.config, r.transport, nf, r.frames_logged)

    # ---- long table ------------------------------------------------------
    rows = []
    for r in meas.itertuples():
        rates = FD_RATES if r.transport == "CAN FD" else XL_RATES
        for rname, rn, rd in rates:
            for bound in ("no_stuff", "worst_stuff"):
                nb, db, nf = handshake_bits(msgs_of(r), r.transport, bound == "worst_stuff")
                w = wire_us(nb, db, rn, rd)
                corr = (nf - 1) * delta if r.transport == "CAN FD" else 0.0
                tot_avg = r.avg_us + w
                tot_max = r.max_us + w
                row = dict(group=r.group, source=r.source, transport=r.transport,
                           config=r.config, kem=r.kem, sig=r.sig,
                           msg_bytes="/".join(str(m) for m in msgs_of(r)),
                           n_frames=nf, n_trials=r.n, bus=rname, nominal_mbps=rn,
                           data_mbps=rd, stuffing=bound, nom_bits=nb, data_bits=db,
                           wire_us=round(w, 1), meas_avg_us=r.avg_us, meas_max_us=r.max_us,
                           total_avg_us=round(tot_avg, 1), total_max_us=round(tot_max, 1),
                           total_max_overlap_corr_us=round(tot_max - corr, 1),
                           abs_class=tri(tot_max / 1000),
                           abs_class_overlap_corr=tri((tot_max - corr) / 1000))
                for d in DEADLINES_MS:
                    row[f"pass_{int(d)}ms"] = tot_max / 1000 <= d
                rows.append(row)
    out = pd.DataFrame(rows)
    out.to_csv(CSV / "wire_time_model.csv", index=False)

    # ---- per-frame check against the paper's ~640 us ---------------------
    print("## Per-frame wire time, 64-B CAN FD frame and 2048-B CAN XL frame\n")
    for bound in (False, True):
        nb, db = fd_frame_bits(64, bound)
        print(f"FD 64 B, worst_stuff={bound}: nom={nb} data={db} total={nb+db} bits; "
              + ", ".join(f"{n}: {wire_us(nb, db, rn, rd):.1f} us" for n, rn, rd in FD_RATES))
    for bound in (False, True):
        for nbytes in (2048, 1184, 33):
            nb, db = xl_frame_bits(nbytes, bound)
            print(f"XL {nbytes} B, worst_stuff={bound}: nom={nb} data={db}; "
                  + ", ".join(f"{n}: {wire_us(nb, db, rn, rd):.1f} us" for n, rn, rd in XL_RATES))
    print(f"\nvcan per-frame software cost delta (FD-XL)/(frames): {delta_by} -> median {delta:.1f} us\n")

    # ---- summary tables for the report ------------------------------------
    def fmt(v):
        return f"{v/1000:.2f}"

    print("## KEM-only: wire time (ms) and estimated total max (ms) [no_stuff .. worst_stuff]\n")
    k = out[out.group == "KEM-only"]
    for tr, rates in (("CAN FD", FD_RATES), ("CAN XL", XL_RATES)):
        print(f"\n### {tr}\n")
        print("| Config | frames | meas avg / max (ms) | " + " | ".join(r[0] for r in rates) + " |")
        print("|---|---|---|" + "---|" * len(rates))
        for cfg in k[k.transport == tr].config.unique():
            sub = k[(k.transport == tr) & (k.config == cfg)]
            f0 = sub.iloc[0]
            cells = []
            for rname, _, _ in rates:
                lo = sub[(sub.bus == rname) & (sub.stuffing == "no_stuff")].iloc[0]
                hi = sub[(sub.bus == rname) & (sub.stuffing == "worst_stuff")].iloc[0]
                cells.append(f"w {fmt(lo.wire_us)}–{fmt(hi.wire_us)}; T {fmt(lo.total_max_us)}–{fmt(hi.total_max_us)} ({lo.abs_class}/{hi.abs_class})")
            print(f"| {cfg} | {f0.n_frames} | {fmt(f0.meas_avg_us)} / {fmt(f0.meas_max_us)} | " + " | ".join(cells) + " |")

    # ---- deadlines table (max-based) --------------------------------------
    print("\n## Deadline verdicts (estimated max, worst_stuff) — KEM-only\n")
    print("| Config | Bus | T_max (ms) | 5 | 10 | 20 | 100 | ABS tri |")
    print("|---|---|---|---|---|---|---|---|")
    for r in k[k.stuffing == "worst_stuff"].itertuples():
        pf = ["P" if getattr(r, f"pass_{int(d)}ms") else "F" for d in DEADLINES_MS]
        print(f"| {r.config} ({r.transport[-2:]}) | {r.bus} | {fmt(r.total_max_us)} | " + " | ".join(pf) + f" | {r.abs_class} |")

    # ---- ordering ML-KEM-768 vs ECDH-P256 ---------------------------------
    print("\n## Ordering ML-KEM-768 vs ECDH-P256 (KEM-only), estimated totals (ms)\n")
    print("| Bus | stuffing | ML-KEM-768 avg | ECDH avg | ML-KEM-768 max | ECDH max | faster (avg) | faster (max) |")
    print("|---|---|---|---|---|---|---|---|")
    for tr in ("CAN FD", "CAN XL"):
        a = k[(k.transport == tr) & (k.config == "ML-KEM-768")]
        b = k[(k.transport == tr) & (k.config == "ECDH-P256")]
        for (ra, rb) in zip(a.itertuples(), b.itertuples()):
            assert ra.bus == rb.bus and ra.stuffing == rb.stuffing
            fa = "ML-KEM" if ra.total_avg_us < rb.total_avg_us else "ECDH"
            fm = "ML-KEM" if ra.total_max_us < rb.total_max_us else "ECDH"
            print(f"| {ra.bus} | {ra.stuffing} | {fmt(ra.total_avg_us)} | {fmt(rb.total_avg_us)} | "
                  f"{fmt(ra.total_max_us)} | {fmt(rb.total_max_us)} | {fa} | {fm} |")

    # break-even data rate between ML-KEM-768 and ECDH-P256 on FD
    print("\n### Break-even CAN FD data-phase rate (ML-KEM-768 == ECDH-P256)\n")
    mk = meas[(meas.group == "KEM-only") & (meas.transport == "CAN FD") & (meas.kem == "ML-KEM-768")].iloc[0]
    ec = meas[(meas.group == "KEM-only") & (meas.transport == "CAN FD") & (meas.kem == "ECDH-P256")].iloc[0]
    for stat in ("avg_us", "max_us"):
        for worst in (False, True):
            nM, dM, _ = handshake_bits(msgs_of(mk), "CAN FD", worst)
            nE, dE, _ = handshake_bits(msgs_of(ec), "CAN FD", worst)
            for rn in (0.5, 1.0):
                den = getattr(ec, stat) - getattr(mk, stat) - (nM - nE) / rn
                rd = (dM - dE) / den if den > 0 else float("inf")
                print(f"stat={stat} worst_stuff={worst} nominal={rn} Mbit/s -> ML-KEM-768 faster for data rate > {rd:.2f} Mbit/s")

    # ---- required data rate to meet 5 / 3.5 ms ------------------------------
    print("\n## Required data-phase rate to meet threshold (Mbit/s; inf = impossible at this nominal rate)\n")
    targets = [("KEM-only", "CAN FD", "ML-KEM-768"),
               ("KEM-only", "CAN FD", "ECDH-P256"),
               ("Hybrid 4x8 (FD)", "CAN FD", "ML-KEM-768 + Falcon-512"),
               ("Hybrid 4x8 (FD)", "CAN FD", "ML-KEM-768 + ML-DSA-44"),
               ("Hybrid 4x8 (FD)", "CAN FD", "ML-KEM-512 + Falcon-512"),
               ("Hybrid 4x8 (FD)", "CAN FD", "ECDH-P256 + ECDSA-P256"),
               ("Hybrid 4x8 (FD)", "CAN FD", "ECDH-P256 + Falcon-512"),
               ("KEM-only", "CAN XL", "ML-KEM-768"),
               ("Hybrid 3x3 (XL)", "CAN XL", "ML-KEM-768 + Falcon-512"),
               ("Hybrid 3x3 (XL)", "CAN XL", "ML-KEM-768 + ML-DSA-44"),
               ("Hybrid 3x3 (XL)", "CAN XL", "ML-KEM-768 + ECDSA-P256")]
    xrows = []
    print("| Config | transport | stat | stuffing | nominal | 5 ms | 3.5 ms | floor @ inf data rate (ms) |")
    print("|---|---|---|---|---|---|---|---|")
    for g, tr, cfg in targets:
        r = meas[(meas.group == g) & (meas.transport == tr) & (meas.config == cfg)].iloc[0]
        for stat in ("avg_us", "max_us"):
            for worst in (False, True):
                nb, db, nf = handshake_bits(msgs_of(r), tr, worst)
                for rn in (0.5, 1.0):
                    floor_us = getattr(r, stat) + nb / rn
                    req = {}
                    for D in (5000.0, 3500.0):
                        den = D - floor_us
                        req[D] = db / den if den > 0 else float("inf")
                    xrows.append(dict(config=cfg, group=g, transport=tr, stat=stat,
                                      stuffing="worst_stuff" if worst else "no_stuff",
                                      nominal_mbps=rn, n_frames=nf,
                                      req_data_mbps_5ms=round(req[5000.0], 2),
                                      req_data_mbps_3p5ms=round(req[3500.0], 2),
                                      floor_ms=round(floor_us / 1000, 3)))
                    print(f"| {cfg} | {tr} | {stat[:3]} | {'worst' if worst else 'none'} | {rn} | "
                          f"{req[5000.0]:.2f} | {req[3500.0]:.2f} | {floor_us/1000:.2f} |")
    pd.DataFrame(xrows).to_csv(CSV / "wire_time_model_crossover.csv", index=False)

    # ---- zone counts --------------------------------------------------------
    print("\n## Zone counts (safe/risky/fail) — estimated max\n")
    print("| Group | Bus | no_stuff | worst_stuff | worst_stuff, overlap-corrected |")
    print("|---|---|---|---|---|")
    for g in ("Hybrid 4x8 (FD)", "Hybrid 3x3 (FD idle)", "Hybrid 3x3 (XL)"):
        sub = out[out.group == g]
        for bus in sub.bus.unique():
            cells = []
            for bound, col in (("no_stuff", "abs_class"), ("worst_stuff", "abs_class"),
                               ("worst_stuff", "abs_class_overlap_corr")):
                s = sub[(sub.bus == bus) & (sub.stuffing == bound)][col].value_counts()
                cells.append(f"{s.get('safe',0)}/{s.get('risky',0)}/{s.get('fail',0)}")
            print(f"| {g} | {bus} | " + " | ".join(cells) + " |")
    # measured-only reference
    for g in ("Hybrid 4x8 (FD)", "Hybrid 3x3 (FD idle)", "Hybrid 3x3 (XL)"):
        s = meas[meas.group == g].max_us.map(lambda v: tri(v / 1000)).value_counts()
        print(f"| {g} | vcan only (measured) | {s.get('safe',0)}/{s.get('risky',0)}/{s.get('fail',0)} | | |")

    # ---- XL sensitivity: +/-50 bits per frame at nominal rate --------------
    print("\n## CAN XL sensitivity: +/-50 unmodelled bits per frame charged at nominal rate\n")
    print("| Config | Bus | T_max base (ms) | -50 b | +50 b | class base/-50/+50 |")
    print("|---|---|---|---|---|---|")
    xl = meas[meas.transport == "CAN XL"]
    counts = {}
    for r in xl.itertuples():
        for rname, rn, rd in XL_RATES:
            vals = []
            for ex in (0, -50, 50):
                nb, db, _ = handshake_bits(msgs_of(r), "CAN XL", True, ex)
                vals.append(r.max_us + wire_us(nb, db, rn, rd))
            cls = [tri(v / 1000) for v in vals]
            if r.group == "Hybrid 3x3 (XL)":
                for ex, c in zip((0, -50, 50), cls):
                    counts.setdefault((rname, ex), []).append(c)
            if r.config in ("ML-KEM-768", "ML-KEM-768 + Falcon-512", "ML-KEM-768 + ML-DSA-44",
                            "ML-KEM-768 + ECDSA-P256", "ECDH-P256"):
                print(f"| {r.config} | {rname} | {vals[0]/1000:.2f} | {vals[1]/1000:.2f} | {vals[2]/1000:.2f} | {'/'.join(cls)} |")
    print("\nXL 3x3 counts (safe/risky/fail) base | -50 | +50:")
    for rname, _, _ in XL_RATES:
        cc = []
        for ex in (0, -50, 50):
            s = pd.Series(counts[(rname, ex)]).value_counts()
            cc.append(f"{s.get('safe',0)}/{s.get('risky',0)}/{s.get('fail',0)}")
        print(f"  {rname}: " + " | ".join(cc))

    # ---- which matrix cells change -----------------------------------------
    print("\n## 4x8 matrix, estimated max (ms), worst_stuff, per FD bus\n")
    hm = out[(out.group == "Hybrid 4x8 (FD)") & (out.stuffing == "worst_stuff")]
    piv = hm.pivot_table(index="config", columns="bus", values="total_max_us") / 1000
    piv = piv[[r[0] for r in FD_RATES]]
    print(piv.round(2).to_string())

    make_figure(meas)


# ---------------------------------------------------------------------------
# 5. Figure
# ---------------------------------------------------------------------------
def make_figure(meas: pd.DataFrame):
    """Figura do artigo (revisao 3, 2026-09-27): so arbitragem de 1 Mbit/s;
    no painel CAN XL, processamento estimado a partir da matriz FD fixada em nucleo
    (linha cheia) e maximos medidos no 3x3 XL nao fixado (pontilhado)."""
    plt.rcParams.update({"font.size": 8, "font.family": "serif", "axes.linewidth": 0.6,
                         "legend.fontsize": 6.5, "xtick.labelsize": 7, "ytick.labelsize": 7})
    delta, _ = vcan_per_frame_delta(meas)
    fig, axes = plt.subplots(1, 2, figsize=(7.16, 3.8), sharey=True)
    xr = {"CAN FD": np.linspace(1.0, 8.0, 141), "CAN XL": np.linspace(5.0, 20.0, 151)}
    marks = {"CAN FD": [1.0, 2.0, 5.0, 8.0], "CAN XL": [10.0, 20.0]}

    def row(g, tr, cfg):
        return meas[(meas.group == g) & (meas.transport == tr) & (meas.config == cfg)].iloc[0]

    def pinned_xl(cfg):
        """max do 4x8 FD fixado menos delta por frame economizado no XL."""
        r = row("Hybrid 4x8 (FD)", "CAN FD", cfg)
        m = msgs_of(r)
        _, _, nf_fd = handshake_bits(m, "CAN FD", False)
        _, _, nf_xl = handshake_bits(m, "CAN XL", False)
        return m, r.max_us - (nf_fd - nf_xl) * delta

    series = {
        "CAN FD": [("KEM-only", "ML-KEM-768", "ML-KEM-768 (KEM only)", "C0", "-", None),
                   ("KEM-only", "ECDH-P256", "ECDH-P256 (KEM only, provider path)", "C3", "-", None),
                   ("Hybrid 4x8 (FD)", "ML-KEM-768 + Falcon-512", "ML-KEM-768 + Falcon-512", "C2", "-", None),
                   ("Hybrid 4x8 (FD)", "ML-KEM-768 + ML-DSA-44", "ML-KEM-768 + ML-DSA-44", "C1", "-", None),
                   ("Hybrid 4x8 (FD)", "ECDH-P256 + Falcon-512", "ECDH-P256 + Falcon-512", "C5", "-", None),
                   ("Hybrid 4x8 (FD)", "ECDH-P256 + ECDSA-P256", "ECDH-P256 + ECDSA-P256", "C7", "-", None)],
        "CAN XL": [("KEM-only", "ML-KEM-768", "ML-KEM-768 (KEM only)", "C0", "-", None),
                   ("KEM-only", "ECDH-P256", "ECDH-P256 (KEM only, provider path)", "C3", "-", None),
                   (None, "ML-KEM-768 + Falcon-512", "ML-KEM-768 + Falcon-512 (pinned est.)", "C2", "-", "pinned"),
                   ("Hybrid 3x3 (XL)", "ML-KEM-768 + Falcon-512", "ML-KEM-768 + Falcon-512 (unpinned)", "C2", ":", None),
                   (None, "ML-KEM-768 + ML-DSA-44", "ML-KEM-768 + ML-DSA-44 (pinned est.)", "C1", "-", "pinned"),
                   ("Hybrid 3x3 (XL)", "ML-KEM-768 + ML-DSA-44", "ML-KEM-768 + ML-DSA-44 (unpinned)", "C1", ":", None)],
    }
    for ax, tr in zip(axes, ("CAN FD", "CAN XL")):
        for g, cfg, label, c, ls, kind in series[tr]:
            if kind == "pinned":
                m, proc = pinned_xl(cfg)
            else:
                r = row(g, tr, cfg)
                m, proc = msgs_of(r), r.max_us
            nl, dl, nf = handshake_bits(m, tr, False)
            nh, dh, _ = handshake_bits(m, tr, True)
            lo = (proc + wire_us(nl, dl, 1.0, xr[tr])) / 1000
            hi = (proc + wire_us(nh, dh, 1.0, xr[tr])) / 1000
            ax.plot(xr[tr], hi, ls=ls, color=c, lw=1.1, label=f"{label} [{nf} fr.]")
            if ls == "-":
                ax.fill_between(xr[tr], lo, hi, color=c, alpha=0.15, lw=0)
                mk = np.array(marks[tr])
                ax.plot(mk, (proc + wire_us(nh, dh, 1.0, mk)) / 1000, "o", ms=2.5, color=c)
        ax.axhline(5.0, color="k", lw=0.8)
        ax.axhline(3.5, color="k", lw=0.8, ls="--")
        ax.text(xr[tr][0], 5.0 * 0.97, " 5 ms reference", ha="left", va="top", fontsize=6.5)
        ax.text(xr[tr][0], 3.5 * 0.97, " 3.5 ms (30% margin)", ha="left", va="top", fontsize=6.5)
        ax.set_yscale("log")
        ax.set_xlabel("Data-phase bit rate (Mbit/s), 1 Mbit/s arbitration")
        ax.set_title(f"{tr} (payload {'64' if tr == 'CAN FD' else '2048'} B/frame)", fontsize=8)
        ax.grid(True, which="both", lw=0.3, alpha=0.5)
        ax.legend(loc="upper center", frameon=False, bbox_to_anchor=(0.5, -0.2), ncol=1)
    axes[0].set_ylabel("Estimated handshake latency (ms)\nprocessing max + wire time")
    axes[0].set_ylim(1.0, 80)
    fig.tight_layout()
    for ext in ("png", "pdf"):
        fig.savefig(FIG / f"wire_time_model.{ext}", dpi=300, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    main()
