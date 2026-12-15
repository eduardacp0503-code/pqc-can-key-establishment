"""
Reproducible wire-time model for CAN FD and CAN XL.

Every constant is documented with its source. No value is fitted to the paper.

CAN FD (ISO 11898-1:2015/2024, base 11-bit identifier, FD frame with BRS):
  Field layout and bit counts follow include/linux/can/length.h (Hartkopp,
  Kleine-Budde, Mailhol), cited as [53] in the manuscript:
     header SOF..DLC            22 bits (SOF 1, ID 11, RRS 1, IDE 1, FDF 1,
                                         res 1, BRS 1, ESI 1, DLC 4)
     data                       8*n bits
     CRC field (n > 16 B)       stuff count 4 + CRC21 21 + CRC delim 1
                                + 7 fixed stuff bits                = 33
     CRC field (n <= 16 B)      4 + 17 + 1 + 6 fixed stuff bits     = 28
     footer                     ACK slot 1 + ACK delim 1 + EOF 7    =  9
     intermission (IFS)         3
  Dynamic stuffing applies from SOF to the end of the data field; worst case
  floor((L-1)/4) stuff bits for L destuffed bits (length.h, Davis et al. 2007).
  Bit-rate split: SOF..BRS (17 bits) and CRC delimiter, ACK, EOF, IFS
  (13 bits) at the nominal rate; ESI..CRC (incl. fixed stuff bits) at the
  data rate.  Worst-case dynamic stuff bits are apportioned by position:
  at most floor(16/4)=4 fall in SOF..BRS.

CAN XL (ISO 11898-1:2024 / CiA 610-1), per the worst-case transmission-time
  formula of Berisa et al. (Eq. 9), which counts
     37 nominal-rate bits (34 + up to 3 dynamic stuff bits in the arbitration
        field: SOF, priority ID 11, RRS, IDE, FDF, XLF, resXL, ADH, DAS/ACK
        field 6, EOF 7, IFS 3)
     119 + 8*s + floor((109 + 8*s)/10) data-rate bits (DH1, DH2, DL1, SDT 8,
        SEC 1, DLC 11, SBC 3, PCRC 13, VCID 8, AF 32, data, FCRC 32, FCP 4,
        4 phase-error bits; one fixed stuff bit after every 10 bits from DL1
        to the end of FCRC).
"""
from __future__ import annotations
import math
from dataclasses import dataclass

# ---------------------------------------------------------------- CAN FD ---
FD_HDR_BITS = 22          # SOF..DLC, length.h CANFD_FRAME_HEADER_SFF_BITS
FD_ARB_BITS = 17          # SOF..BRS, sent at nominal rate
FD_CRC21_FIELD = 33       # length.h CANFD_FRAME_CRC21_FIELD_BITS (incl. delim)
FD_CRC17_FIELD = 28       # length.h CANFD_FRAME_CRC17_FIELD_BITS (incl. delim)
FD_FOOTER = 9             # ACK slot, ACK delimiter, EOF
FD_IFS = 3
FD_DLC_SIZES = [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64]


def fd_dlc_len(n: int) -> int:
    """Smallest valid CAN FD data length >= n."""
    for s in FD_DLC_SIZES:
        if s >= n:
            return s
    raise ValueError(n)


@dataclass
class FrameBits:
    nominal: float  # bits at nominal (arbitration) rate
    data: float     # bits at data-phase rate

    def time_us(self, r_nom_mbps: float, r_data_mbps: float) -> float:
        return self.nominal / r_nom_mbps + self.data / r_data_mbps

    @property
    def total(self) -> float:
        return self.nominal + self.data


def fd_frame_bits(n_bytes: int, stuff: str = "worst", brs: bool = True,
                  dyn_stuff_bits: int | None = None) -> FrameBits:
    """Bits of one CAN FD base-format data frame carrying n_bytes.

    stuff: 'worst' (floor((L-1)/4)), 'none' (0 dynamic stuff bits) or
           'exact' (caller supplies dyn_stuff_bits from the bit-exact encoder).
    """
    n = fd_dlc_len(n_bytes)
    L = FD_HDR_BITS + 8 * n                      # dynamically stuffed span
    if stuff == "worst":
        s_tot = (L - 1) // 4
        s_arb = (FD_ARB_BITS - 1) // 4
    elif stuff == "none":
        s_tot, s_arb = 0, 0
    elif stuff == "exact":
        s_tot, s_arb = dyn_stuff_bits, min(dyn_stuff_bits, (FD_ARB_BITS - 1) // 4)
    else:
        raise ValueError(stuff)
    crc_field = FD_CRC21_FIELD if n > 16 else FD_CRC17_FIELD
    tail_nominal = 1 + FD_FOOTER + FD_IFS        # CRC delimiter + ACK/EOF + IFS
    nominal = FD_ARB_BITS + s_arb + tail_nominal
    data = (L - FD_ARB_BITS) + (s_tot - s_arb) + (crc_field - 1)
    if not brs:  # no bit-rate switching: everything at nominal rate
        return FrameBits(nominal + data, 0.0)
    return FrameBits(nominal, data)


def fd_frame_total_bits(n_bytes: int, worst: bool = True) -> int:
    """Total bits incl. IFS, as length.h can_frame_bits(true,false,worst,true,n)."""
    n = fd_dlc_len(n_bytes)
    L = FD_HDR_BITS + 8 * n
    stuffed = L + ((L - 1) // 4 if worst else 0)
    crc = FD_CRC21_FIELD if n > 16 else FD_CRC17_FIELD
    return stuffed + crc + FD_FOOTER + FD_IFS


# ---------------------------------------------------------------- CAN XL ---
XL_MAX_PAYLOAD = 2048


def xl_frame_bits(n_bytes: int, stuff: str = "worst") -> FrameBits:
    """CAN XL frame bits per Berisa et al., Eq. (9)."""
    assert 1 <= n_bytes <= XL_MAX_PAYLOAD
    nominal = 37 if stuff == "worst" else 34
    data = 119 + 8 * n_bytes + (109 + 8 * n_bytes) // 10
    return FrameBits(nominal, data)


# ------------------------------------------------------- fragmentation ----
def fragments(msg_len: int, transport: str, pad_full: bool = True) -> list[int]:
    """Payload sizes of the frames that carry one message.

    CAN FD: manual fragmentation into 64-B frames as in the manuscript
    (pad_full=True: every frame is sent with 64 B, the model assumption of
    the manuscript; pad_full=False: last fragment uses the smallest valid DLC).
    CAN XL: up to 2048 B per frame.
    """
    if transport == "FD":
        k = math.ceil(msg_len / 64)
        if pad_full:
            return [64] * k
        last = msg_len - 64 * (k - 1)
        return [64] * (k - 1) + [fd_dlc_len(last)]
    if transport == "XL":
        k = math.ceil(msg_len / XL_MAX_PAYLOAD)
        out = [XL_MAX_PAYLOAD] * (k - 1)
        out.append(msg_len - XL_MAX_PAYLOAD * (k - 1))
        return out
    raise ValueError(transport)


def message_wire_us(msg_len: int, transport: str, r_nom: float, r_data: float,
                    stuff: str = "worst", brs: bool = True,
                    pad_full: bool = True) -> float:
    t = 0.0
    for p in fragments(msg_len, transport, pad_full):
        fb = fd_frame_bits(p, stuff, brs) if transport == "FD" else xl_frame_bits(p, stuff)
        t += fb.time_us(r_nom, r_data)
    return t


def message_bits(msg_len: int, transport: str, stuff: str = "worst",
                 pad_full: bool = True) -> FrameBits:
    nom = dat = 0.0
    for p in fragments(msg_len, transport, pad_full):
        fb = fd_frame_bits(p, stuff) if transport == "FD" else xl_frame_bits(p, stuff)
        nom += fb.nominal
        dat += fb.data
    return FrameBits(nom, dat)


# --------------------------------------------------- artifact sizes -------
# Transmitted sizes in bytes. KEM: (public key, ciphertext). Sources:
# FIPS 203 (ML-KEM), liboqs 0.15 length_* constants, SEC 1 point encoding.
KEM = {
    "ML-KEM-512": (800, 768),
    "ML-KEM-768": (1184, 1088),
    "ML-KEM-1024": (1568, 1568),
    "ECDH-P256": (65, 65),     # uncompressed points (EC_KEY path of the matrix)
}
# Signature as sent in the authenticated handshake: 2-B length prefix +
# zero padding to the scheme's maximum length (manuscript, Table 1 caption).
# Max lengths: liboqs 0.15 (Falcon-512 752, Falcon-1024 1462, ML-DSA 2420/
# 3309/4627 per FIPS 204); ECDSA DER maxima 72/104/139 B (P-256/384/521).
SIG_MAX = {
    "Falcon-512": 752, "Falcon-1024": 1462,
    "ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627,
    "ECDSA-P256": 72, "ECDSA-P384": 104, "ECDSA-P521": 139,
}
SIG_WIRE = {k: v + 2 for k, v in SIG_MAX.items()}
KEMS = list(KEM)
SIGS = list(SIG_MAX)


def handshake_messages(kem: str, sig: str | None) -> list[int]:
    pk, ct = KEM[kem]
    msgs = [pk, ct]
    if sig:
        msgs.append(SIG_WIRE[sig])
    return msgs


def handshake_frames(kem: str, sig: str | None, transport: str) -> int:
    return sum(len(fragments(m, transport)) for m in handshake_messages(kem, sig))


def handshake_wire_us(kem, sig, transport, r_nom, r_data, stuff="worst",
                      brs=True, pad_full=True) -> float:
    return sum(message_wire_us(m, transport, r_nom, r_data, stuff, brs, pad_full)
               for m in handshake_messages(kem, sig))


def handshake_bits(kem, sig, transport, stuff="worst") -> FrameBits:
    nom = dat = 0.0
    for m in handshake_messages(kem, sig):
        fb = message_bits(m, transport, stuff)
        nom += fb.nominal
        dat += fb.data
    return FrameBits(nom, dat)


# Per-frame host software cost already contained in the vcan measurement
# (manuscript, Sec. VI-H: median 12.3 us, range 9.2-14.3 us).
SW_PER_FRAME_US = 12.3


def estimate_ms(proc_max_ms, kem, sig, transport, r_nom, r_data,
                bound="upper", stuff="worst", sw_us=SW_PER_FRAME_US):
    """Upper: measured vcan max + wire. Lower: max - n_frames*sw + wire."""
    wire = handshake_wire_us(kem, sig, transport, r_nom, r_data, stuff) / 1000
    t = proc_max_ms + wire
    if bound == "lower":
        t -= handshake_frames(kem, sig, transport) * sw_us / 1000
    return t


def required_data_rate(proc_ms, kem, sig, transport, deadline_ms, r_nom=1.0,
                       stuff="worst"):
    """Smallest data-phase rate (Mbit/s) meeting the deadline (upper estimate)."""
    fb = handshake_bits(kem, sig, transport, stuff)
    slack_us = deadline_ms * 1000 - proc_ms * 1000 - fb.nominal / r_nom
    if slack_us <= 0:
        return math.inf
    return fb.data / slack_us
