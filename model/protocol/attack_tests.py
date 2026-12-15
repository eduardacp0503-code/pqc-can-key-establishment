"""Functional attack tests of v1 (as measured) and v2 (revised) handshakes.

Every run is classified separately:
  success           both ECUs hold the same key and every check passed
  abort:<reason>    a check failed and the protocol stopped (fail closed)
  silent-mismatch   both sides believe they succeeded but hold different keys
  attacker-key      the initiator accepted a key known to the adversary
Results: results/attack_tests.csv and results/attack_tests.txt
"""
import csv, os, random, struct, sys, time
from collections import Counter
sys.path.insert(0, os.path.dirname(__file__))
from pqcan import *            # noqa
import oqs

N = int(sys.argv[1]) if len(sys.argv) > 1 else 100
SIG = sys.argv[2] if len(sys.argv) > 2 else "Falcon-512"
KEM = "ML-KEM-768"
OUT = os.path.join(os.path.dirname(__file__), "..", "results")
os.makedirs(OUT, exist_ok=True)
rows, lines = [], []


def say(s):
    print(s); lines.append(s)


def record(scen, ver, c: Counter):
    for k, v in sorted(c.items()):
        rows.append([scen, ver, SIG, k, v, N])
    say(f"  {scen:34s} {ver}: " + ", ".join(f"{k}={v}" for k, v in sorted(c.items())))


def v2_setup():
    bus = Bus()
    ident = Identity("ECU2", SIG)
    e2 = ECU2v2(bus, ident, KEM)
    e1 = ECU1v2(bus, "ECU1", "ECU2", ident.pk, SIG, KEM)
    return bus, e1, e2


def v2_session(bus, e1, e2):
    ep = e2.announce()
    r = e1.receive_announcement()
    if r != "ok":
        drain(e1.q, {ID_ANN}); return r
    e1.request()
    r2, k2 = e2.respond(ep)
    r1, k1 = e1.finish()
    if r2 != "ok":
        return r2
    if r1 != "ok":
        return r1
    return "success" if k1 == k2 else "silent-mismatch"


# ---------------------------------------------------------------- S1 -----
say(f"Attack tests, {KEM} + {SIG}, N = {N} per scenario")
c = Counter()
bus, e1, e2 = v2_setup()
for _ in range(N):
    c[v2_session(bus, e1, e2)] += 1
record("S1 honest", "v2", c)
c = Counter(); bus = Bus(); p = V1Pair(bus, SIG, KEM)
for _ in range(N):
    k, pk, s = p.offer(); ver, k1 = p.ecu1(); k2 = p.ecu2(k)
    c["success" if (ver and k1 == k2) else "silent-mismatch"] += 1
record("S1 honest", "v1", c)

# ---------------------------------------------------------------- S2 -----
# man in the middle replaces the ephemeral public key and keeps the signature
c = Counter()
for _ in range(N):
    bus, e1, e2 = v2_setup()
    atk = oqs.KeyEncapsulation(KEM); apk = atk.generate_keypair()
    bus.adversary = lambda f, dst: [] if (dst == "ECU1" and f.can_id == ID_ANN) else [f]
    ep = e2.announce()
    m = e2.last_ann
    L = struct.unpack(">H", m[4:6])[0]
    forged = m[:6] + apk + m[6 + L:]
    for f in v2_frames(ID_ANN, forged, ep):
        bus.inject(f, "ECU1")
    r = e1.receive_announcement()
    c[r if r != "ok" else "attacker-key"] += 1
record("S2 PK substitution (MITM)", "v2", c)
c = Counter()
for _ in range(N):
    bus = Bus(); p = V1Pair(bus, SIG, KEM)
    atk = oqs.KeyEncapsulation(KEM); apk = atk.generate_keypair()
    k, pk, s = p.offer()
    # replace PK fragments in ECU1's queue by the attacker's key
    p.q1 = deque([f for f in p.q1 if f.can_id != ID_PK])
    for i in range(0, len(apk), 64):
        p.q1.appendleft(Frame(ID_PK, apk[i:i + 64].ljust(64, b"\0")))
    p.q1 = deque(sorted(p.q1, key=lambda f: f.can_id != ID_PK))
    pkf = [f for f in p.q1 if f.can_id == ID_PK][::-1]
    p.q1 = deque(pkf + [f for f in p.q1 if f.can_id != ID_PK])
    ver, k1 = p.ecu1()
    ct = v1_recv(p.q2, ID_CT, p.ct_len)
    katk = hkdf(atk.decap_secret(ct), None, b"session")
    c[("attacker-key" if k1 == katk else "other") + ("/verify=False" if not ver else "")] += 1
record("S2 PK substitution (MITM)", "v1", c)

# ---------------------------------------------------------------- S3 -----
# replay of an older captured announcement / offer
c = Counter()
for _ in range(N):
    bus, e1, e2 = v2_setup()
    v2_session(bus, e1, e2)
    old = e2.last_ann; old_ep = e2.epoch
    v2_session(bus, e1, e2)                      # ECU1 now at a newer epoch
    for f in v2_frames(ID_ANN, old, old_ep):
        bus.inject(f, "ECU1")
    r = e1.receive_announcement()
    c[r if r != "ok" else "accepted-replay"] += 1
record("S3 replay of old announcement", "v2", c)
c = Counter()
for _ in range(N):
    bus = Bus(); p = V1Pair(bus, SIG, KEM)
    k_old, pk_old, s_old = p.offer(); p.ecu1(); p.ecu2(k_old)
    # adversary replays (PK_old, sig_old); ECU2 meanwhile offers a fresh key
    k_new = oqs.KeyEncapsulation(KEM)
    v1_send(bus, "ECU2", ID_PK, pk_old)
    v1_send(bus, "ECU2", ID_SIG, struct.pack(">H", len(s_old)) + s_old + bytes(p.sig_max - len(s_old)))
    ver, k1 = p.ecu1()
    c["accepted-replay" + ("/verify=True" if ver else "/verify=False")] += 1
record("S3 replay of old offer", "v1", c)

# ---------------------------------------------------------------- S4 -----
c = Counter()
for _ in range(N):
    bus, e1, e2 = v2_setup()
    captured = []
    bus.adversary = lambda f, dst: (captured.append(f) if f.can_id == ID_REQ and dst == "ECU2" else None) or [f]
    ep = e2.announce(); e1.receive_announcement(); e1.request(); e2.respond(ep); e1.finish()
    bus.adversary = None
    for f in captured:
        bus.inject(f, "ECU2")
    r, _ = e2.respond(ep)
    c[r if r != "ok" else "accepted-replay"] += 1
record("S4 replay of session request", "v2", c)

# ---------------------------------------------------------------- S5 -----
def flip(f):
    d = bytearray(f.data); d[10] ^= 0x01; return Frame(f.can_id, bytes(d))


c = Counter()
bus, e1, e2 = v2_setup()
for _ in range(N):
    done = {"x": False}
    def adv(f, dst):
        if f.can_id == ID_REQ and dst == "ECU2" and not done["x"] and f.data[0] == 3:
            done["x"] = True; return [flip(f)]
        return [f]
    bus.adversary = adv
    c[v2_session(bus, e1, e2)] += 1
    drain(e1.q, {ID_ANN, ID_RSP}); drain(e2.q, {ID_REQ})
record("S5 ciphertext bit flip", "v2", c)
c = Counter()
for _ in range(N):
    bus = Bus(); p = V1Pair(bus, SIG, KEM)
    k, pk, s = p.offer(); ver, k1 = p.ecu1()
    p.q2 = deque(flip(f) if i == 3 else f for i, f in enumerate(p.q2))
    k2 = p.ecu2(k)
    c["success" if k1 == k2 else "silent-mismatch"] += 1
record("S5 ciphertext bit flip", "v1", c)

# ---------------------------------------------------------------- S6 -----
# one unsolicited frame on a handshake identifier per batch of 50 handshakes,
# as in the attack-trace replay of the manuscript (Sec. VI-E)
BATCH, NB = 50, 20
rnd = random.Random(3)
c = Counter()
for b in range(NB):
    bus = Bus(); p = V1Pair(bus, SIG, KEM)
    hit = rnd.randrange(BATCH)
    for j in range(BATCH):
        if j == hit:
            bus.inject(Frame(ID_PK, bytes(rnd.getrandbits(8) for _ in range(8))), "ECU1")
        k, pk, s = p.offer(); ver, k1 = p.ecu1(); k2 = p.ecu2(k)
        if k1 is None:
            c["verify-fail+encaps-rejected" if not ver else "encaps-rejected"] += 1
        else:
            c["success" if (ver and k1 == k2) else ("verify-fail+mismatch" if not ver and k1 != k2 else
                                                     "verify-fail" if not ver else "silent-mismatch")] += 1
say(f"  S6 one injected frame per {BATCH}-handshake batch, {NB} batches:")
record("S6 single injected fragment (random)", "v1", c)
for targeted in (False, True):
    c = Counter(); attempts = 0
    for b in range(NB):
        bus, e1, e2 = v2_setup()
        hit = rnd.randrange(BATCH)
        for j in range(BATCH):
            for attempt in range(3):          # bounded retry
                attempts += 1
                bus.adversary = None
                if j == hit and attempt == 0:
                    if targeted:
                        # header-correct forged fragment inserted right after the
                        # honest fragment with sequence 3 of the announcement
                        def adv(f, dst, ep=e2.epoch + 1):
                            if dst == "ECU1" and f.can_id == ID_ANN and f.data[0] == 3:
                                return [f, Frame(ID_ANN, bytes([4, ep & 0xFF]) + os.urandom(62))]
                            return [f]
                        bus.adversary = adv
                    else:
                        bus.inject(Frame(ID_ANN, bytes(rnd.getrandbits(8) for _ in range(8))), "ECU1")
                r = v2_session(bus, e1, e2)
                bus.adversary = None
                if r == "success":
                    c["success" + ("" if attempt == 0 else "-after-retry")] += 1
                    break
                c["attempt-" + r] += 1
                drain(e1.q, {ID_ANN, ID_RSP}); drain(e2.q, {ID_REQ})
            else:
                c["failed-after-3"] += 1
    record("S6 injected fragment, " + ("targeted header" if targeted else "random"), "v2", c)

# ------------------------------------------------------------ overhead ----
bus, e1, e2 = v2_setup(); before = bus.frames_sent; v2_session(bus, e1, e2)
v2f = bus.frames_sent - before
bus = Bus(); p = V1Pair(bus, SIG, KEM); k, pk, s = p.offer(); p.ecu1(); p.ecu2(k)
say(f"  frames per handshake on CAN FD: v1 {bus.frames_sent}, v2 {v2f} "
    f"(ANN with epoch and length, REQ with nonce and tag, 16-B confirmation)")
rows.append(["frames_per_handshake", "v1", SIG, "frames", bus.frames_sent, 1])
rows.append(["frames_per_handshake", "v2", SIG, "frames", v2f, 1])

tag = SIG.replace("-", "").lower()
with open(os.path.join(OUT, f"attack_tests_{tag}.csv"), "w", newline="") as f:
    w = csv.writer(f); w.writerow(["scenario", "version", "signature", "outcome", "count", "runs"]); w.writerows(rows)
open(os.path.join(OUT, f"attack_tests_{tag}.txt"), "w").write("\n".join(lines) + "\n")
