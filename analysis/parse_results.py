#!/usr/bin/env python3
"""
parse_results.py — Fase 12

Lê os .txt em ../results/ e gera CSVs unificados em ./csv/:
  handshake.csv   (sweep_xl, sweep_xl_noise, classical_output, classical_xl_output)
  signatures.csv  (sweep_sig)
  session.csv     (session_output)
  attacks.csv     (eve_output, attacker_output)
"""

import csv
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parent / "results"
OUT = HERE / "csv"
OUT.mkdir(exist_ok=True)


# ---------- regex blocks ----------

# === <alg> over CAN FD/XL on vcan0  |  noise=N fps  |  trials=N ===
RE_HS_HEADER = re.compile(
    r"=== (?P<alg>[\w\-\.]+) over (?P<transport>CAN FD|CAN XL) on \w+"
    r"(?:\s*\|\s*noise=(?P<noise>\d+) fps)?"
    r"\s*\|\s*trials=(?P<trials>\d+)"
    r"(?:\s*\|.+?)?"
    r"\s*==="
)

# PK 1184 B (1 frames)  |  CT 1088 B (1 frames)  [optional |  payload/frame=N B]
RE_HS_SIZES = re.compile(
    r"PK\s+(?P<pk_bytes>\d+)\s+B\s*\((?P<pk_frames>\d+)\s+frames?\)"
    r"\s*\|\s*CT\s+(?P<ct_bytes>\d+)\s+B\s*\((?P<ct_frames>\d+)\s+frames?\)"
)

# Metric line: "Handshake total    n= 20  min=   236  p50=   241 ..."
RE_METRIC = re.compile(
    r"^(?P<metric>[\w\s\(\)]+?)\s+n=\s*(?P<n>\d+)\s+"
    r"min=\s*(?P<min>\d+)\s+p50=\s*(?P<p50>\d+)\s+"
    r"avg=\s*(?P<avg>\d+)\s+p95=\s*(?P<p95>\d+)\s+"
    r"max=\s*(?P<max>\d+)\s+sd=\s*(?P<sd>\d+)\s+\(us\)"
)

# Signature header: === ML-DSA-44 ===
RE_SIG_HEADER = re.compile(r"^===\s+(?P<alg>[\w\-\.]+)(?:\s+\([^)]+\))?\s+===\s*$")

# Public key:  1312 B
RE_SIG_PK = re.compile(r"^Public key:\s+(?P<bytes>\d+)\s+B\s*$")
RE_SIG_SK = re.compile(r"^Secret key:\s+(?P<bytes>\d+)\s+B\s*$")
# Signature:   2420 B  (fixed)   OR   Signature:   652-661 B  (variable, max 752 B)
RE_SIG_SIG = re.compile(
    r"^Signature:\s+(?P<lo>\d+)(?:-(?P<hi>\d+))?\s+B\s+"
    r"\((?P<kind>fixed|variable[^)]*)\)\s*$"
)
# CAN FD frames:  PK=21  Sig=38
RE_SIG_FD = re.compile(r"^CAN FD frames:\s+PK=(?P<pk>\d+)\s+Sig=(?P<sig>\d+)")
RE_SIG_XL = re.compile(r"^CAN XL frames:\s+PK=(?P<pk>\d+)\s+Sig=(?P<sig>\d+)")
# Special case ECDSA-P256: no PK line, "CAN FD frames: Sig=2"
RE_SIG_ECDSA_FRAME = re.compile(r"^CAN FD frames:\s+Sig=(?P<sig>\d+)")
RE_SIG_ECDSA_DESC = re.compile(
    r"^Signature:\s+(?P<lo>\d+)-(?P<hi>\d+)\s+B\s+\(ASN\.1[^)]*\)"
)

# Session: === <mode> over CAN FD/XL  |  N frames = N ===
RE_SES_HEADER = re.compile(
    r"=== (?P<mode>[\w\-]+) over (?P<transport>CAN FD|CAN XL)"
    r"\s*\|\s*N frames\s*=\s*(?P<n>\d+) ==="
)
RE_SES_HS = re.compile(r"^Handshake time:\s+(?P<us>\d+)\s+us")
RE_SES_DATA = re.compile(r"^Data phase total:\s+(?P<us>\d+)\s+us")
RE_SES_PERFRAME = re.compile(r"^Per-frame data:\s+(?P<us>[\d.]+)\s+us")
RE_SES_TOTAL = re.compile(r"^Session total:\s+(?P<us>\d+)\s+us")
RE_SES_TAGFAIL = re.compile(r"^Tag failures:\s+(?P<fail>\d+)\s*/\s*(?P<total>\d+)")


# ---------- parsers ----------

def parse_handshake_file(path: Path, rows: list):
    """sweep_xl.txt, sweep_xl_noise.txt, classical_output.txt, classical_xl_output.txt"""
    with path.open(encoding="utf-8") as f:
        text = f.read()

    src = path.name
    current = None  # dict accumulating header + sizes

    for line in text.splitlines():
        m = RE_HS_HEADER.search(line)
        if m:
            current = {
                "source": src,
                "alg": m.group("alg"),
                "transport": m.group("transport"),
                "noise_fps": int(m.group("noise") or 0),
                "trials": int(m.group("trials")),
                "pk_bytes": None,
                "ct_bytes": None,
                "pk_frames": None,
                "ct_frames": None,
            }
            continue

        if current is None:
            continue

        m = RE_HS_SIZES.search(line)
        if m:
            current["pk_bytes"] = int(m.group("pk_bytes"))
            current["ct_bytes"] = int(m.group("ct_bytes"))
            current["pk_frames"] = int(m.group("pk_frames"))
            current["ct_frames"] = int(m.group("ct_frames"))
            continue

        m = RE_METRIC.match(line)
        if m:
            rows.append({
                **current,
                "metric": m.group("metric").strip(),
                "n": int(m.group("n")),
                "min_us": int(m.group("min")),
                "p50_us": int(m.group("p50")),
                "avg_us": int(m.group("avg")),
                "p95_us": int(m.group("p95")),
                "max_us": int(m.group("max")),
                "sd_us": int(m.group("sd")),
            })


def parse_signature_file(path: Path, rows: list):
    """sweep_sig.txt"""
    text = path.read_text(encoding="utf-8")
    src = path.name
    current = None

    for line in text.splitlines():
        m = RE_SIG_HEADER.match(line)
        if m:
            current = {
                "source": src,
                "alg": m.group("alg"),
                "pk_bytes": None,
                "sk_bytes": None,
                "sig_bytes_lo": None,
                "sig_bytes_hi": None,
                "sig_variable": False,
                "canfd_pk_frames": None,
                "canfd_sig_frames": None,
                "canxl_pk_frames": None,
                "canxl_sig_frames": None,
            }
            continue

        if current is None:
            continue

        if (m := RE_SIG_PK.match(line)):
            current["pk_bytes"] = int(m.group("bytes"))
            continue
        if (m := RE_SIG_SK.match(line)):
            current["sk_bytes"] = int(m.group("bytes"))
            continue
        if (m := RE_SIG_SIG.match(line)) or (m := RE_SIG_ECDSA_DESC.match(line)):
            lo = int(m.group("lo"))
            hi = int(m.group("hi")) if m.group("hi") else lo
            current["sig_bytes_lo"] = lo
            current["sig_bytes_hi"] = hi
            current["sig_variable"] = lo != hi
            continue
        if (m := RE_SIG_FD.match(line)):
            current["canfd_pk_frames"] = int(m.group("pk"))
            current["canfd_sig_frames"] = int(m.group("sig"))
            continue
        if (m := RE_SIG_ECDSA_FRAME.match(line)) and current["canfd_sig_frames"] is None:
            current["canfd_sig_frames"] = int(m.group("sig"))
            continue
        if (m := RE_SIG_XL.match(line)):
            current["canxl_pk_frames"] = int(m.group("pk"))
            current["canxl_sig_frames"] = int(m.group("sig"))
            continue

        m = RE_METRIC.match(line)
        if m:
            rows.append({
                **current,
                "metric": m.group("metric").strip(),
                "n": int(m.group("n")),
                "min_us": int(m.group("min")),
                "p50_us": int(m.group("p50")),
                "avg_us": int(m.group("avg")),
                "p95_us": int(m.group("p95")),
                "max_us": int(m.group("max")),
                "sd_us": int(m.group("sd")),
            })


def parse_session_file(path: Path, rows: list):
    """session_output.txt"""
    text = path.read_text(encoding="utf-8")
    src = path.name
    current = None

    for line in text.splitlines():
        m = RE_SES_HEADER.search(line)
        if m:
            if current is not None:
                rows.append(current)
            current = {
                "source": src,
                "mode": m.group("mode"),
                "transport": m.group("transport"),
                "n_frames": int(m.group("n")),
                "handshake_us": None,
                "data_total_us": None,
                "per_frame_us": None,
                "session_total_us": None,
                "tag_failures": None,
            }
            continue

        if current is None:
            continue

        if (m := RE_SES_HS.match(line)):
            current["handshake_us"] = int(m.group("us"))
        elif (m := RE_SES_DATA.match(line)):
            current["data_total_us"] = int(m.group("us"))
        elif (m := RE_SES_PERFRAME.match(line)):
            current["per_frame_us"] = float(m.group("us"))
        elif (m := RE_SES_TOTAL.match(line)):
            current["session_total_us"] = int(m.group("us"))
        elif (m := RE_SES_TAGFAIL.match(line)):
            current["tag_failures"] = int(m.group("fail"))

    if current is not None:
        rows.append(current)


def parse_attack_files(eve_path: Path, attacker_path: Path, rows: list):
    """eve_output.txt + attacker_output.txt — collapse to scenario summary"""
    # Eve (passive)
    if eve_path.exists():
        text = eve_path.read_text(encoding="utf-8")
        m_legit = re.search(r"SS match:\s+(\d+)/(\d+)\s+trials", text)
        m_eve = re.search(r"Eve's derived SS matched legitimate SS:\s+(\d+)/(\d+)", text)
        if m_legit and m_eve:
            rows.append({
                "scenario": "passive_attacker_eve",
                "transport": "CAN FD",
                "legit_accepted": int(m_legit.group(1)),
                "legit_total": int(m_legit.group(2)),
                "attacks_rejected": int(m_eve.group(2)) - int(m_eve.group(1)),
                "attacks_total": int(m_eve.group(2)),
                "rejected_counter": 0,
                "rejected_gcm": 0,
                "notes": "Eve random sk; SS match negligible by IND-CCA2",
            })

    # Attacker (active)
    if attacker_path.exists():
        text = attacker_path.read_text(encoding="utf-8")
        m_accepted = re.search(r"Accepted \(legitimate\):\s+(\d+)\s*/\s*(\d+)", text)
        m_counter = re.search(r"Rejected.+?replay counter:\s+(\d+)\s*/\s*(\d+)", text)
        m_gcm = re.search(r"Rejected.+?GCM tag failure:\s+(\d+)\s*/\s*(\d+)", text)
        if m_accepted and m_counter and m_gcm:
            rejc = int(m_counter.group(1))
            rejg = int(m_gcm.group(1))
            rows.append({
                "scenario": "active_attacker_replay_forgery_tamper",
                "transport": "CAN FD",
                "legit_accepted": int(m_accepted.group(1)),
                "legit_total": int(m_accepted.group(2)),
                "attacks_rejected": rejc + rejg,
                "attacks_total": int(m_counter.group(2)) + int(m_gcm.group(2)),
                "rejected_counter": rejc,
                "rejected_gcm": rejg,
                "notes": "AES-GCM + counter-AAD; SecOC-like",
            })


# ---------- write CSV ----------

def write_csv(path: Path, rows: list, fieldnames: list):
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow(r)
    print(f"  wrote {path.relative_to(HERE)}  ({len(rows)} rows)")


# ---------- hybrid parser ----------

# === Hybrid: KEM=<kem> + SIG=<sig> | CAN FD|CAN XL on vcan0 | trials=N ===
RE_HYBRID_HEADER = re.compile(
    r"=== Hybrid: KEM=(?P<kem>[\w\-\.]+) \+ SIG=(?P<sig>[\w\-\.]+)"
    r"\s*\|\s*(?P<transport>CAN FD|CAN XL) on \w+"
    r"\s*\|\s*trials=(?P<trials>\d+)\s*==="
)

# KEM PK <N> B (<F> frames) | KEM CT <N> B (<F> frames) | SIG wire <N> B (<F> frames)
RE_HYBRID_SIZES = re.compile(
    r"KEM PK\s+(?P<pk_bytes>\d+)\s+B\s*\((?P<pk_frames>\d+)\s+frames?\)"
    r"\s*\|\s*KEM CT\s+(?P<ct_bytes>\d+)\s+B\s*\((?P<ct_frames>\d+)\s+frames?\)"
    r"\s*\|\s*SIG wire\s+(?P<sig_bytes>\d+)\s+B\s*\((?P<sig_frames>\d+)\s+frames?\)"
)

# SS match: 20/20 trials  |  Signature verify: 20/20 trials
RE_HYBRID_VERIFY = re.compile(
    r"SS match:\s+(?P<ss_ok>\d+)/(?P<ss_total>\d+)"
    r"\s+trials\s*\|\s*Signature verify:\s+(?P<sig_ok>\d+)/(?P<sig_total>\d+)"
)


def parse_hybrid_file(path: Path, rows: list, condition: str):
    """sweep_hybrid_idle.txt or sweep_hybrid_realistic.txt"""
    with path.open(encoding="utf-8") as f:
        text = f.read()

    src = path.name
    current = None  # combination context

    for line in text.splitlines():
        m = RE_HYBRID_HEADER.search(line)
        if m:
            sig_name = m.group("sig")
            # Drop SLH-DSA from candidate set (already classified offline-only in week 4)
            if "SLH" in sig_name.upper():
                current = None
                continue
            current = {
                "source": src,
                "condition": condition,
                "transport": m.group("transport"),
                "kem": m.group("kem"),
                "sig": sig_name,
                "trials": int(m.group("trials")),
                "pk_bytes": None, "ct_bytes": None, "sig_bytes": None,
                "pk_frames": None, "ct_frames": None, "sig_frames": None,
                "ss_match": None, "sig_verify": None,
            }
            continue

        if current is None:
            continue

        m = RE_HYBRID_SIZES.search(line)
        if m:
            current["pk_bytes"] = int(m.group("pk_bytes"))
            current["ct_bytes"] = int(m.group("ct_bytes"))
            current["sig_bytes"] = int(m.group("sig_bytes"))
            current["pk_frames"] = int(m.group("pk_frames"))
            current["ct_frames"] = int(m.group("ct_frames"))
            current["sig_frames"] = int(m.group("sig_frames"))
            continue

        m = RE_HYBRID_VERIFY.search(line)
        if m:
            current["ss_match"] = f"{m.group('ss_ok')}/{m.group('ss_total')}"
            current["sig_verify"] = f"{m.group('sig_ok')}/{m.group('sig_total')}"
            continue

        m = RE_METRIC.match(line)
        if m:
            rows.append({
                **current,
                "metric": m.group("metric").strip(),
                "n": int(m.group("n")),
                "min_us": int(m.group("min")),
                "p50_us": int(m.group("p50")),
                "avg_us": int(m.group("avg")),
                "p95_us": int(m.group("p95")),
                "max_us": int(m.group("max")),
                "sd_us": int(m.group("sd")),
            })


# ---------- main ----------

def main():
    print(f"reading from {RESULTS}")

    # handshake.csv
    hs_rows = []
    for name in ("sweep_fd.txt", "sweep_xl.txt", "sweep_xl_noise.txt",
                 "classical_output.txt", "classical_xl_output.txt"):
        p = RESULTS / name
        if p.exists():
            parse_handshake_file(p, hs_rows)
    write_csv(OUT / "handshake.csv", hs_rows, [
        "source", "alg", "transport", "noise_fps", "trials",
        "pk_bytes", "ct_bytes", "pk_frames", "ct_frames",
        "metric", "n", "min_us", "p50_us", "avg_us", "p95_us", "max_us", "sd_us",
    ])

    # signatures.csv
    sig_rows = []
    p = RESULTS / "sweep_sig.txt"
    if p.exists():
        parse_signature_file(p, sig_rows)
    write_csv(OUT / "signatures.csv", sig_rows, [
        "source", "alg",
        "pk_bytes", "sk_bytes",
        "sig_bytes_lo", "sig_bytes_hi", "sig_variable",
        "canfd_pk_frames", "canfd_sig_frames",
        "canxl_pk_frames", "canxl_sig_frames",
        "metric", "n", "min_us", "p50_us", "avg_us", "p95_us", "max_us", "sd_us",
    ])

    # session.csv
    ses_rows = []
    p = RESULTS / "session_output.txt"
    if p.exists():
        parse_session_file(p, ses_rows)
    write_csv(OUT / "session.csv", ses_rows, [
        "source", "mode", "transport", "n_frames",
        "handshake_us", "data_total_us", "per_frame_us",
        "session_total_us", "tag_failures",
    ])

    # attacks.csv
    atk_rows = []
    parse_attack_files(
        RESULTS / "eve_output.txt",
        RESULTS / "attacker_output.txt",
        atk_rows,
    )
    write_csv(OUT / "attacks.csv", atk_rows, [
        "scenario", "transport",
        "legit_accepted", "legit_total",
        "attacks_rejected", "attacks_total",
        "rejected_counter", "rejected_gcm",
        "notes",
    ])

    # hybrid.csv (KEM + signature combinations)
    hyb_rows = []
    for name, condition in [
        ("sweep_hybrid_idle.txt", "idle"),
        ("sweep_hybrid_realistic.txt", "syncan"),
        ("sweep_hybrid_hcrl.txt", "hcrl"),
        ("sweep_hybrid_xl_idle.txt", "idle"),
        ("sweep_hybrid_xl_syncan.txt", "syncan"),
        ("sweep_hybrid_xl_hcrl.txt", "hcrl"),
    ]:
        p = RESULTS / name
        if p.exists():
            parse_hybrid_file(p, hyb_rows, condition)
    write_csv(OUT / "hybrid.csv", hyb_rows, [
        "source", "condition", "transport", "kem", "sig", "trials",
        "pk_bytes", "ct_bytes", "sig_bytes",
        "pk_frames", "ct_frames", "sig_frames",
        "ss_match", "sig_verify",
        "metric", "n", "min_us", "p50_us", "avg_us", "p95_us", "max_us", "sd_us",
    ])

    print("done.")


if __name__ == "__main__":
    main()