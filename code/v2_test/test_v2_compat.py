"""test_v2_compat.py — compatibilidade de bytes entre o pqcan_v2.c (C das ECUs v2) e o pqcan.py (referência).
14/12/2026.

O que é testado
  1. Primitivas: SHA-256, HMAC-SHA256 e HKDF-SHA256 do pqcan_v2.c contra hashlib/hmac/cryptography,
     nos vetores FIPS 180-4 ("abc"), RFC 4231 (casos 1 e 2), RFC 5869 (caso 1) e em entradas aleatórias;
     e o v2_selftest() embutido nas imagens (constantes conferidas aqui contra o Python).
  2. Handshake completo: o pqcan.py roda ECU2v2.announce / ECU1v2.receive_announcement / request /
     ECU2v2.respond / ECU1v2.finish sobre o Bus dele, e cada frame no fio é comparado byte a byte com o que
     o C gera com as mesmas entradas (pk, assinatura, ct, ss, nonce). Também ann_body e a chave de sessão.
  3. Remontagem: sequências aleatórias de fragmentos (tag alheia, fora de ordem, faltando, duplicados)
     dadas ao v2_recv do pqcan.py e ao v2_rx_push do C; os resultados têm de coincidir.

Sem o módulo `oqs` do Python (liboqs-python) nesta máquina, o KEM e a assinatura são SUBSTITUÍDOS por
dublês determinísticos com os tamanhos reais (FIPS 203/204, Falcon e ECDSA DER): o teste cobre todo o
formato v2 (anúncio, transcrito, HKDF, HMAC, fragmentação), não a matemática do ML-KEM/ML-DSA, que é a
mesma liboqs/PQClean já usada nas medições v1 (o C não verifica assinatura nem encapsula aqui: só
formata). Os dublês são usados mesmo que o `oqs` esteja instalado.

Uso (Python isolado):  python -I -X utf8 test_v2_compat.py --bin <v2_vectors> [--runner "wsl -d WSL --"]
  --bin: executável do v2_vectors.c (gcc -O2 -I.. -o v2_vectors v2_vectors.c ../pqcan_v2.c)
  --pqcan: caminho do pqcan.py (padrão: model/protocol/pqcan.py)
"""
import argparse, hashlib, hmac, importlib.util, os, random, shlex, subprocess, sys, types
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEF_PQCAN = HERE.parents[2] / "model" / "protocol" / "pqcan.py"

# tamanhos (FIPS 203 / FIPS 204 / Falcon / ECDSA DER máx.), os mesmos de handshake_matrix_v4.c e das MCUs
KEM = {"ML-KEM-512": (800, 768), "ML-KEM-768": (1184, 1088), "ML-KEM-1024": (1568, 1568), "ECDH-P256": (65, 65)}
SIG = {"ML-DSA-44": (1312, 2420), "ML-DSA-65": (1952, 3309), "ML-DSA-87": (2592, 4627),
       "Falcon-512": (897, 752), "Falcon-1024": (1793, 1462), "ECDSA-P256": (65, 72), "ECDSA-P384": (97, 104)}


def fake_oqs(rng):
    """Dublês determinísticos de oqs.KeyEncapsulation / oqs.Signature com os tamanhos reais."""
    m = types.ModuleType("oqs")
    state = {}

    class KeyEncapsulation:
        def __init__(self, alg):
            self.alg = alg
            self.pkl, self.ctl = KEM[alg]
            self.details = {"length_public_key": self.pkl, "length_ciphertext": self.ctl}

        def generate_keypair(self):
            self.pk = rng.randbytes(self.pkl)
            self.ss = rng.randbytes(32)
            self.ct = rng.randbytes(self.ctl)
            state["kem"] = self
            return self.pk

        def encap_secret(self, pk):
            k = state["kem"]
            assert pk == k.pk, "ECU1 encapsulou contra uma pk diferente da anunciada"
            return k.ct, k.ss

        def decap_secret(self, ct):
            return self.ss if ct == self.ct else hashlib.sha256(b"implicit-reject" + ct).digest()

    class Signature:
        def __init__(self, alg):
            self.alg = alg
            self.pkl, self.sigl = SIG[alg]
            self.details = {"length_signature": self.sigl}

        def generate_keypair(self):
            self.pk = rng.randbytes(self.pkl)
            return self.pk

        def sign(self, msg):
            # Falcon/ECDSA têm tamanho variável: tira até 8 bytes para exercitar o comprimento implícito
            n = self.sigl - (rng.randrange(0, 9) if self.alg.startswith(("Falcon", "ECDSA")) else 0)
            s = rng.randbytes(n)
            state.setdefault("signed", {})[(msg, s)] = True
            return s

        def verify(self, msg, s, pk):
            return (msg, s) in state.get("signed", {})

    m.KeyEncapsulation, m.Signature, m.state = KeyEncapsulation, Signature, state
    return m


def load_pqcan(path, oqs_mod):
    sys.modules["oqs"] = oqs_mod
    spec = importlib.util.spec_from_file_location("pqcan_ref", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["pqcan_ref"] = mod                   # o @dataclass do pqcan.py precisa do módulo registrado
    spec.loader.exec_module(mod)
    return mod


class C:
    def __init__(self, binpath, runner):
        self.cmd = (shlex.split(runner) if runner else []) + [binpath]

    def run(self, *args, stdin=None):
        r = subprocess.run(self.cmd + [str(a) for a in args], input=stdin, capture_output=True, text=True, timeout=60)
        if r.returncode:
            raise RuntimeError(f"v2_vectors {args[0]} saiu com {r.returncode}: {r.stderr.strip()}")
        return r.stdout


def hx(b):
    return b.hex() if b else "-"


def test_primitives(c, rng, fails):
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    out = c.run("selftest").split()
    if out != ["selftest", "0"]:
        fails.append(f"v2_selftest() = {out}")
    # as constantes embutidas no v2_selftest() conferidas contra o Python
    consts = [
        (hashlib.sha256(b"abc").hexdigest(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (hmac.new(b"\x0b" * 20, b"Hi There", hashlib.sha256).hexdigest(),
         "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        (hmac.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha256).hexdigest(),
         "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        (HKDF(algorithm=hashes.SHA256(), length=42, salt=bytes(range(13)), info=bytes(range(0xf0, 0xfa)))
         .derive(b"\x0b" * 22).hex(),
         "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
    ]
    for i, (py, k) in enumerate(consts, 1):
        if py != k:
            fails.append(f"constante {i} do v2_selftest difere do Python")
    n = 0
    for L in [0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 1000, 4097]:
        msg = rng.randbytes(L)
        if c.run("sha", hx(msg)).split()[1] != hashlib.sha256(msg).hexdigest():
            fails.append(f"sha len {L}")
        n += 1
    for kl in [0, 4, 20, 32, 64, 65, 131]:
        k, msg = rng.randbytes(kl), rng.randbytes(rng.randrange(0, 300))
        if c.run("hmac", hx(k), hx(msg)).split()[1] != hmac.new(k, msg, hashlib.sha256).hexdigest():
            fails.append(f"hmac klen {kl}")
        n += 1
    for _ in range(12):
        ikm, salt = rng.randbytes(rng.randrange(1, 80)), rng.randbytes(rng.randrange(0, 80))
        info, L = rng.randbytes(rng.randrange(0, 40)), rng.choice([16, 32, 42, 64, 100])
        ref = HKDF(algorithm=hashes.SHA256(), length=L, salt=salt or None, info=info).derive(ikm).hex()
        if c.run("hkdf", hx(ikm), hx(salt), hx(info), L).split()[1] != ref:
            fails.append(f"hkdf L={L}")
        n += 1
    return n


def run_reference(pq, kem, sig, epoch, nonce):
    """pqcan.py: um handshake v2 completo; devolve os frames no fio, ann_body, ks e os insumos."""
    bus = pq.Bus()
    wire = []
    orig = bus.send

    def send(src, frame):
        wire.append((frame.can_id, bytes(frame.data)))
        return orig(src, frame)
    bus.send = send
    ident = pq.Identity("ECU2", sig)
    e2 = pq.ECU2v2(bus, ident, kem)
    e1 = pq.ECU1v2(bus, "ECU1", "ECU2", ident.pk, sig, kem)
    e2.epoch = epoch - 1
    ep = e2.announce()
    assert ep == epoch
    r = e1.receive_announcement()
    assert r == "ok", r
    real_urandom = pq.os.urandom
    pq.os.urandom = lambda n: nonce
    try:
        e1.request()
    finally:
        pq.os.urandom = real_urandom
    st2, ks2 = e2.respond(epoch)
    st1, ks1 = e1.finish()
    assert st2 == "ok" and st1 == "ok" and ks1 == ks2, (st1, st2)
    e, pk, s = e1.ann
    return wire, pq.ann_body("ECU2", kem, sig, epoch, pk), pk, s, ks1, e1, e2


def test_handshakes(c, pq, oqs_mod, rng, fails):
    combos = [(k, s) for k in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024") for s in
              ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Falcon-512", "Falcon-1024")]
    combos += [(k, s) for k in ("ML-KEM-768", "ECDH-P256") for s in ("ECDSA-P256", "ECDSA-P384")]
    n = 0
    for (kem, sig) in combos:
        for epoch in (1, 300):                       # 300: a tag (epoch & 0xFF = 44) já deu a volta
            nonce = rng.randbytes(16)
            wire, ab, pk, s, ks, e1, e2 = run_reference(pq, kem, sig, epoch, nonce)
            req_frames = [d for (i, d) in wire if i == pq.ID_REQ]
            # ct e ss do lado de referência (dublê)
            kobj = oqs_mod.state["kem"]
            ct, ss = kobj.ct, kobj.ss
            out = c.run("hs", "ECU2", kem, sig, epoch, "ECU1", hx(pk), hx(s), hx(nonce), hx(ct), hx(ss)).splitlines()
            got = {}
            for line in out:
                key, _, val = line.partition(" ")
                got.setdefault(key, []).append(val)
            exp_ann = [d.hex() for (i, d) in wire if i == pq.ID_ANN]
            exp_req = [d.hex() for d in req_frames]
            exp_rsp = [d.hex() for (i, d) in wire if i == pq.ID_RSP]
            tag = f"{kem}+{sig} e={epoch}"
            checks = [("ann_body", got.get("ann_body", [""])[0] == ab.hex()),
                      ("frames ANN", got.get("ANN") == exp_ann),
                      ("frames REQ", got.get("REQ") == exp_req),
                      ("frames RSP", got.get("RSP") == exp_rsp),
                      ("ks", got.get("ks", [""])[0] == ks.hex()),
                      ("remontagem ANN no C", got.get("ecu1_ann_reassembly", [""])[0] == "1 1"),
                      ("ECU2 no C (REQ, época, tag1, ks)", got.get("ecu2_req", [""])[0] == "1 epoch_ok 1 kc_ok 1 ks_eq 1")]
            for name, ok in checks:
                if not ok:
                    fails.append(f"{tag}: {name}")
            n += 1
            print(f"  {tag:34s} ANN {len(exp_ann):3d} fr  REQ {len(exp_req):2d} fr  RSP {len(exp_rsp)} fr  "
                  f"{'ok' if all(ok for _, ok in checks) else 'FALHOU'}")
    return n


def test_reassembly(c, pq, rng, fails, trials=300):
    n = 0
    for _ in range(trials):
        msg = rng.randbytes(rng.randrange(0, 400))
        tag = rng.randrange(256)
        frames = [bytes(f.data) for f in pq.v2_frames(0x100, msg, tag)]
        seq = list(frames)
        for _ in range(rng.randrange(0, 4)):          # perturbações
            op = rng.randrange(5)
            if op == 0:                                # frame de outra sessão (tag alheia), seq qualquer
                f = bytes([rng.randrange(4), (tag + rng.randrange(1, 256)) & 0xFF]) + rng.randbytes(62)
                seq.insert(rng.randrange(len(seq) + 1), f)
            elif op == 1 and len(seq) > 1:            # troca dois vizinhos
                i = rng.randrange(len(seq) - 1); seq[i], seq[i + 1] = seq[i + 1], seq[i]
            elif op == 2 and seq:                      # perde um
                seq.pop(rng.randrange(len(seq)))
            elif op == 3 and seq:                      # duplica um
                i = rng.randrange(len(seq)); seq.insert(i, seq[i])
            # op 4: sem perturbação
        lock = rng.random() < 0.3
        q = __import__("collections").deque(pq.Frame(0x100, f) for f in seq)
        ref = pq.v2_recv(q, 0x100, None if lock else tag, max_len=8192)
        out = c.run("rx", -1 if lock else tag, 8192, stdin="\n".join(f.hex() for f in seq) + "\n").split()
        cres = bytes.fromhex(out[1]) if out[0] == "done" and len(out) > 1 else (b"" if out[0] == "done" else None)
        if ref != cres:
            fails.append(f"remontagem difere (lock={lock}, len={len(msg)}, {len(seq)} frames): py={ref is not None} c={out[0]}")
        n += 1
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--runner", default="")
    ap.add_argument("--pqcan", default=str(DEF_PQCAN))
    ap.add_argument("--seed", type=int, default=20261214)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    try:
        import oqs  # noqa: F401
        have_oqs = True
    except ImportError:
        have_oqs = False
    oqs_mod = fake_oqs(rng)
    print(f"oqs (liboqs-python) instalado: {'sim' if have_oqs else 'NÃO'} -> KEM/assinatura: "
          f"dublês determinísticos com os tamanhos reais")
    pq = load_pqcan(a.pqcan, oqs_mod)
    c = C(a.bin, a.runner)
    fails = []
    print("1) primitivas (SHA-256 / HMAC / HKDF) e v2_selftest")
    n1 = test_primitives(c, rng, fails)
    print(f"   {n1} comparações")
    print("2) handshakes completos (frames no fio, ann_body, ks)")
    n2 = test_handshakes(c, pq, oqs_mod, rng, fails)
    print("3) remontagem com perturbações (v2_recv x v2_rx_push)")
    n3 = test_reassembly(c, pq, rng, fails)
    print(f"   {n3} sequências")
    print()
    if fails:
        print(f"FALHAS ({len(fails)}):")
        for f in fails[:40]:
            print("  -", f)
        sys.exit(1)
    print(f"OK: {n1} primitivas, {n2} handshakes, {n3} remontagens; nenhum byte diferente do pqcan.py")


if __name__ == "__main__":
    main()
