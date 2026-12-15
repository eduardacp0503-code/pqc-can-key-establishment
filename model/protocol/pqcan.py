"""Reference implementation of the revised handshake (v2) and of the
manuscript's measured behaviour (v1), over an in-process CAN FD bus model.

v1 (as measured, Sec. IV of the manuscript)
  * ECU2 sends PK (ID 0x100) and a length-prefixed, zero-padded signature
    over PK only (0x102); ECU1 sends CT (0x101).
  * ECU1 records the verification result but encapsulates regardless.
  * Fixed-count receiver: reads exactly ceil(len/64) frames of an ID,
    no fragment identity, no draining.  No key confirmation.

v2 (revised)
  * Pre-announced ephemeral key: ANN = (epoch, PK, sigma) with
    sigma = Sign(sk_id, "PQCAN-ANN-v2" | ECU2-id | KEM-id | SIG-id | epoch | PK).
  * ECU1 aborts on an invalid signature (fail closed) and accepts only an
    epoch newer than the last one accepted from that ECU2.
  * REQ = (epoch, ECU1-id, nonce, CT, tag1); keys = HKDF(ss, salt = SHA-256
    transcript); tag1/tag2 = HMAC key-confirmation tags (16 B); ECU2 uses
    each epoch key once and erases it; RSP = tag2.
  * Fragment header: 1 B sequence number + 1 B session tag; the first
    fragment carries the 2-B message length; out-of-sequence or foreign
    fragments are discarded, a failed message aborts the attempt, the
    receive queue is drained and the handshake is retried.
"""
from __future__ import annotations
import hashlib, hmac, os, random, struct
from collections import deque
from dataclasses import dataclass, field

import oqs
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

ID_ANN, ID_REQ, ID_RSP, ID_PK, ID_CT, ID_SIG = 0x100, 0x101, 0x102, 0x100, 0x101, 0x102


# ----------------------------------------------------------------- bus ----
@dataclass
class Frame:
    can_id: int
    data: bytes


class Bus:
    """Broadcast CAN FD bus model: every node has a receive queue."""

    def __init__(self):
        self.nodes: dict[str, deque] = {}
        self.adversary = None            # callable(frame, dst) -> list[Frame]
        self.frames_sent = 0

    def attach(self, name):
        self.nodes[name] = deque()
        return self.nodes[name]

    def send(self, src, frame: Frame):
        self.frames_sent += 1
        for name, q in self.nodes.items():
            if name == src:
                continue
            out = [frame] if self.adversary is None else self.adversary(frame, name)
            q.extend(out)

    def inject(self, frame: Frame, dst=None):
        for name, q in self.nodes.items():
            if dst is None or name == dst:
                q.append(frame)


def recv_id(q: deque, can_id: int):
    """Next frame with this ID (as a SocketCAN ID filter would deliver)."""
    for i, f in enumerate(q):
        if f.can_id == can_id:
            del q[i]
            return f
    return None


# ------------------------------------------------- v1 fragmentation -------
def v1_send(bus, src, can_id, msg: bytes):
    for i in range(0, len(msg), 64):
        frag = msg[i:i + 64]
        bus.send(src, Frame(can_id, frag + bytes(64 - len(frag))))


def v1_recv(q, can_id, length):
    n = -(-length // 64)
    out = b""
    for _ in range(n):
        f = recv_id(q, can_id)
        if f is None:
            return None                  # timeout
        out += f.data[:64].ljust(64, b"\0")
    return out[:length]


# ------------------------------------------------- v2 fragmentation -------
V2_PAYLOAD = 62


def v2_frames(can_id, msg: bytes, tag: int):
    body = struct.pack(">H", len(msg)) + msg
    return [Frame(can_id, bytes([seq & 0xFF, tag & 0xFF]) + body[i:i + V2_PAYLOAD].ljust(V2_PAYLOAD, b"\0"))
            for seq, i in enumerate(range(0, len(body), V2_PAYLOAD))]


def v2_send(bus, src, can_id, msg: bytes, tag: int):
    for f in v2_frames(can_id, msg, tag):
        bus.send(src, f)


def v2_recv(q, can_id, tag, max_len=8192):
    """Reassemble one message; foreign fragments (wrong tag) are discarded,
    an out-of-sequence fragment aborts the message (returns None).
    tag=None locks onto the tag of the first fragment with sequence 0."""
    buf, seq, need = b"", 0, None
    while need is None or len(buf) < need + 2:
        f = recv_id(q, can_id)
        if f is None:
            return None
        if tag is None and len(f.data) >= 2 and f.data[0] == 0:
            tag = f.data[1]
        if tag is None or len(f.data) < 2 or f.data[1] != (tag & 0xFF):
            continue                      # not ours: discard
        if f.data[0] != (seq & 0xFF):
            return None                   # sequence break: abort
        buf += f.data[2:]
        seq += 1
        if need is None:
            need = struct.unpack(">H", buf[:2])[0]
            if need > max_len:
                return None
    return buf[2:2 + need]


def drain(q, ids):
    for f in [f for f in q if f.can_id in ids]:
        q.remove(f)


# ---------------------------------------------------------- crypto -------
def hkdf(ss, salt, info, n=32):
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt, info=info).derive(ss)


def mac(k, m):
    return hmac.new(k, m, hashlib.sha256).digest()[:16]


@dataclass
class Identity:
    name: str
    sig_alg: str
    pk: bytes = b""
    signer: object = None

    def __post_init__(self):
        self.signer = oqs.Signature(self.sig_alg)
        self.pk = self.signer.generate_keypair()


def ann_body(ecu2, kem, sig, epoch, pk):
    return b"PQCAN-ANN-v2|" + ecu2.encode() + b"|" + kem.encode() + b"|" + sig.encode() + \
        b"|" + struct.pack(">I", epoch) + b"|" + pk


# --------------------------------------------------------------- v2 -------
class ECU2v2:
    def __init__(self, bus, ident: Identity, kem="ML-KEM-768"):
        self.bus, self.id, self.kem = bus, ident, kem
        self.q = bus.attach("ECU2")
        self.epoch = 0
        self.eph = {}                     # epoch -> (kem object, pk, sig)

    def announce(self):
        self.epoch += 1
        k = oqs.KeyEncapsulation(self.kem)
        pk = k.generate_keypair()
        s = self.id.signer.sign(ann_body(self.id.name, self.kem, self.id.sig_alg, self.epoch, pk))
        self.eph[self.epoch] = (k, pk, s)
        msg = struct.pack(">I", self.epoch) + struct.pack(">H", len(pk)) + pk + s
        v2_send(self.bus, "ECU2", ID_ANN, msg, tag=self.epoch)
        self.last_ann = msg
        return self.epoch

    def respond(self, epoch):
        req = v2_recv(self.q, ID_REQ, tag=epoch)
        if req is None:
            return "abort:req-reassembly", None
        e, = struct.unpack(">I", req[:4])
        if e not in self.eph:
            return "abort:unknown-or-used-epoch", None
        k, pk, s = self.eph.pop(e)        # one-time use; key erased
        idlen = req[4]
        ecu1 = req[5:5 + idlen]
        n1 = req[5 + idlen:21 + idlen]
        ct = req[21 + idlen:-16]
        t1 = req[-16:]
        ss = k.decap_secret(ct)
        tr = hashlib.sha256(ann_body(self.id.name, self.kem, self.id.sig_alg, e, pk) + s +
                            ecu1 + n1 + ct).digest()
        kc1, kc2, ks = (hkdf(ss, tr, l) for l in (b"kc1", b"kc2", b"session"))
        if not hmac.compare_digest(t1, mac(kc1, tr)):
            return "abort:key-confirmation", None
        v2_send(self.bus, "ECU2", ID_RSP, mac(kc2, tr), tag=e)
        return "ok", ks


class ECU1v2:
    def __init__(self, bus, name, peer_name, peer_pk, sig_alg, kem="ML-KEM-768"):
        self.bus, self.name, self.peer, self.peer_pk = bus, name, peer_name, peer_pk
        self.sig_alg, self.kem = sig_alg, kem
        self.q = bus.attach("ECU1")
        self.last_epoch = 0
        self.ann = None

    def receive_announcement(self, expect_epoch_tag=None):
        msg = v2_recv(self.q, ID_ANN, tag=expect_epoch_tag)
        if msg is None:
            return "abort:ann-reassembly"
        e, = struct.unpack(">I", msg[:4])
        L, = struct.unpack(">H", msg[4:6])
        pk, s = msg[6:6 + L], msg[6 + L:]
        if e <= self.last_epoch:
            return "abort:stale-epoch"
        ok = oqs.Signature(self.sig_alg).verify(
            ann_body(self.peer, self.kem, self.sig_alg, e, pk), s, self.peer_pk)
        if not ok:
            return "abort:signature"      # fail closed: no encapsulation
        self.last_epoch = e
        self.ann = (e, pk, s)
        return "ok"

    def request(self):
        e, pk, s = self.ann
        ct, ss = oqs.KeyEncapsulation(self.kem).encap_secret(pk)
        n1 = os.urandom(16)
        tr = hashlib.sha256(ann_body(self.peer, self.kem, self.sig_alg, e, pk) + s +
                            self.name.encode() + n1 + ct).digest()
        kc1, kc2, ks = (hkdf(ss, tr, l) for l in (b"kc1", b"kc2", b"session"))
        msg = struct.pack(">I", e) + bytes([len(self.name)]) + self.name.encode() + n1 + ct + mac(kc1, tr)
        v2_send(self.bus, "ECU1", ID_REQ, msg, tag=e)
        self.pending = (e, tr, kc2, ks)
        return msg

    def finish(self):
        e, tr, kc2, ks = self.pending
        rsp = v2_recv(self.q, ID_RSP, tag=e)
        if rsp is None:
            return "abort:no-confirmation", None
        if not hmac.compare_digest(rsp, mac(kc2, tr)):
            return "abort:key-confirmation", None
        return "ok", ks


# --------------------------------------------------------------- v1 -------
class V1Pair:
    """Manuscript behaviour: verification recorded but not enforced."""

    def __init__(self, bus, sig_alg="Falcon-512", kem="ML-KEM-768"):
        self.bus, self.kem, self.sig_alg = bus, kem, sig_alg
        self.ident = Identity("ECU2", sig_alg)
        self.q1, self.q2 = bus.attach("ECU1"), bus.attach("ECU2")
        d = oqs.KeyEncapsulation(kem).details
        self.pk_len, self.ct_len = d["length_public_key"], d["length_ciphertext"]
        self.sig_max = oqs.Signature(sig_alg).details["length_signature"]

    def offer(self, k=None):
        k = k or oqs.KeyEncapsulation(self.kem)
        pk = k.generate_keypair()
        s = self.ident.signer.sign(pk)
        v1_send(self.bus, "ECU2", ID_PK, pk)
        v1_send(self.bus, "ECU2", ID_SIG, struct.pack(">H", len(s)) + s + bytes(self.sig_max - len(s)))
        return k, pk, s

    def ecu1(self):
        pk = v1_recv(self.q1, ID_PK, self.pk_len)
        sm = v1_recv(self.q1, ID_SIG, self.sig_max + 2)
        if pk is None or sm is None:
            return None, None
        L = struct.unpack(">H", sm[:2])[0]
        verified = L <= self.sig_max and oqs.Signature(self.sig_alg).verify(pk, sm[2:2 + L], self.ident.pk)
        try:
            ct, ss = oqs.KeyEncapsulation(self.kem).encap_secret(pk)   # regardless
        except RuntimeError:
            # liboqs 0.15 ML-KEM rejects a malformed encapsulation key (FIPS 203
            # input check). A harness that ignores the return code still sends
            # a ciphertext-sized message, so the receiver is not stalled.
            self.encaps_rejected = getattr(self, "encaps_rejected", 0) + 1
            v1_send(self.bus, "ECU1", ID_CT, bytes(self.ct_len))
            return verified, None
        v1_send(self.bus, "ECU1", ID_CT, ct)
        return verified, hkdf(ss, None, b"session")

    def ecu2(self, k):
        ct = v1_recv(self.q2, ID_CT, self.ct_len)
        if ct is None:
            return None
        return hkdf(k.decap_secret(ct), None, b"session")
