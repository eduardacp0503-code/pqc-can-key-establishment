"""Frame counts for all 32 combinations (unilateral as measured, +mutual
signature, revised v2 critical path) and wire time of the v2 critical path."""
import csv, math, os, sys
sys.path.insert(0, os.path.dirname(__file__))
from canmodel import *   # noqa
OUT = os.path.join(os.path.dirname(__file__), "..", "results")
REQ_OVH = 4 + 1 + 4 + 16 + 16          # epoch, id-len, "ECU1", nonce, tag1
def v2_frames(kem, tr):
    ct = KEM[kem][1]
    if tr == "FD":
        return math.ceil((ct + REQ_OVH + 2) / 62) + 1   # REQ + RSP (2-B fragment header)
    return 2
rows = []
for k in KEMS:
    for s in SIGS:
        fd, xl = handshake_frames(k, s, "FD"), handshake_frames(k, s, "XL")
        sfd, sxl = len(fragments(SIG_WIRE[s], "FD")), len(fragments(SIG_WIRE[s], "XL"))
        rows.append([k, s, len(fragments(KEM[k][0], "FD")), len(fragments(KEM[k][1], "FD")), sfd,
                     fd, fd + sfd, xl, xl + sxl, v2_frames(k, "FD"), v2_frames(k, "XL")])
with open(os.path.join(OUT, "frame_counts_full.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["KEM", "SIG", "FD_PK", "FD_CT", "FD_SIG", "FD_unilateral", "FD_mutual",
                "XL_unilateral", "XL_mutual", "FD_v2_critical", "XL_v2_critical"])
    w.writerows(rows)
for k in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
    ct_fd_v1 = len(fragments(KEM[k][1], "FD"))
    n2 = v2_frames(k, "FD")
    for rd in (5, 8):
        C = fd_frame_bits(64).time_us(1, rd) / 1000
        print(f"{k} 1/{rd}: v1 CT path {ct_fd_v1} fr -> wire {ct_fd_v1*C:.2f} ms; "
              f"v2 REQ+RSP {n2} fr -> wire {n2*C:.2f} ms (+SW {n2*SW_PER_FRAME_US/1000:.2f}); "
              f"delta vs v1 incl. SW {(n2-ct_fd_v1)*(C+SW_PER_FRAME_US/1000):.2f} ms")
    for rd in (10, 20):
        req = KEM[k][1] + REQ_OVH + 2
        t = (xl_frame_bits(req).time_us(1, rd) + xl_frame_bits(18).time_us(1, rd)) / 1000
        print(f"{k} XL {rd}: v2 REQ+RSP wire {t:.2f} ms")
