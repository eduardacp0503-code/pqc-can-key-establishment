"""Bit-exact CAN FD dynamic-stuffing count for the actual handshake payloads.

The worst-case bound floor((L-1)/4) is reached only by alternating runs of
four equal bits. PQC public keys, ciphertexts and signatures are close to
uniformly random, but the manuscript's signature encoding zero-pads every
signature to the scheme maximum, which creates long runs of zero bits.  This
module serialises each 64-B frame exactly as ISO 11898-1 does (SOF, 11-bit
base ID, RRS, IDE, FDF, res, BRS, ESI, DLC, data, MSB first, dominant = 0),
applies the dynamic stuffing rule (complement bit after five equal bits, the
stuff bit counting toward the next run) up to the end of the data field, and
returns the number of dynamic stuff bits.  The fixed-stuffed CRC field does
not depend on the payload, so the frame length is then exact.
"""
from __future__ import annotations
import os, sys
sys.path.insert(0, os.path.dirname(__file__))
from canmodel import fd_dlc_len, fd_frame_bits, FD_DLC_SIZES

DLC_CODE = {s: i for i, s in enumerate(FD_DLC_SIZES)}


def fd_destuffed_bits(can_id: int, data: bytes) -> list[int]:
    n = len(data)
    assert n in DLC_CODE
    bits = [0]                                             # SOF (dominant)
    bits += [(can_id >> (10 - i)) & 1 for i in range(11)]  # base ID
    bits += [0, 0, 1, 0, 1, 0]                             # RRS IDE FDF res BRS ESI
    dlc = DLC_CODE[n]
    bits += [(dlc >> (3 - i)) & 1 for i in range(4)]
    for b in data:
        bits += [(b >> (7 - i)) & 1 for i in range(8)]
    return bits


def dynamic_stuff_count(bits: list[int]) -> tuple[int, int]:
    """Return (total stuff bits, stuff bits inserted within SOF..BRS)."""
    run_val, run_len = None, 0
    total = arb = 0
    for idx, b in enumerate(bits):
        if b == run_val:
            run_len += 1
        else:
            run_val, run_len = b, 1
        if run_len == 5:
            total += 1
            if idx < 17:            # stuff bit follows a bit inside SOF..BRS
                arb += 1
            run_val, run_len = 1 - b, 1   # stuff bit starts a new run
    return total, arb


def fd_frame_exact_us(can_id: int, data: bytes, r_nom: float, r_data: float) -> float:
    n = fd_dlc_len(len(data))
    data = data + bytes(n - len(data))
    tot, arb = dynamic_stuff_count(fd_destuffed_bits(can_id, data))
    base = fd_frame_bits(n, "none")
    nominal = base.nominal + arb
    dat = base.data + (tot - arb)
    return nominal / r_nom + dat / r_data, tot


def message_exact(can_id: int, msg: bytes, r_nom=1.0, r_data=8.0, pad_full=True):
    """Fragment msg into 64-B frames (zero padding of the last fragment) and
    return (wire time in us, list of per-frame dynamic stuff counts)."""
    t, stuffs = 0.0, []
    for i in range(0, len(msg), 64):
        frag = msg[i:i + 64]
        if pad_full:
            frag = frag + bytes(64 - len(frag))
        us, s = fd_frame_exact_us(can_id, frag, r_nom, r_data)
        t += us
        stuffs.append(s)
    return t, stuffs


if __name__ == "__main__":
    # self-test: worst-case pattern reaches floor((L-1)/4)
    from canmodel import FD_HDR_BITS
    import random
    rnd = random.Random(1)
    vals = [dynamic_stuff_count(fd_destuffed_bits(0x100, bytes(rnd.getrandbits(8) for _ in range(64))))[0]
            for _ in range(20000)]
    print("random 64-B payloads: mean stuff bits %.2f, max %d, bound %d" %
          (sum(vals) / len(vals), max(vals), (FD_HDR_BITS + 512 - 1) // 4))
    print("all-zero 64-B payload:", dynamic_stuff_count(fd_destuffed_bits(0x100, bytes(64)))[0])
