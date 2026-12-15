"""Generate real handshake artifacts with liboqs 0.15.0 and OpenSSL (via
pyca/cryptography) for the bit-exact stuffing analysis. Output:
results/artifacts.json (hex strings)."""
import json, os, sys
import oqs
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization

N = int(sys.argv[1]) if len(sys.argv) > 1 else 200
out = {"kem": {}, "sig": {}, "liboqs": oqs.oqs_version(), "n": N}
for k in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
    lst = []
    for _ in range(N):
        with oqs.KeyEncapsulation(k) as r, oqs.KeyEncapsulation(k) as i:
            pk = r.generate_keypair(); ct, ss = i.encap_secret(pk)
            assert r.decap_secret(ct) == ss
            lst.append({"pk": pk.hex(), "ct": ct.hex()})
    out["kem"][k] = lst
lst = []
for _ in range(N):
    a = ec.generate_private_key(ec.SECP256R1()); b = ec.generate_private_key(ec.SECP256R1())
    enc = serialization.Encoding.X962; fmt = serialization.PublicFormat.UncompressedPoint
    lst.append({"pk": a.public_key().public_bytes(enc, fmt).hex(),
                "ct": b.public_key().public_bytes(enc, fmt).hex()})
out["kem"]["ECDH-P256"] = lst
msg = os.urandom(1184)
for s in ("Falcon-512", "Falcon-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
    with oqs.Signature(s) as sg:
        pk = sg.generate_keypair()
        out["sig"][s] = [sg.sign(os.urandom(1184)).hex() for _ in range(N)]
for name, curve, h in (("ECDSA-P256", ec.SECP256R1(), hashes.SHA256()),
                       ("ECDSA-P384", ec.SECP384R1(), hashes.SHA384()),
                       ("ECDSA-P521", ec.SECP521R1(), hashes.SHA512())):
    key = ec.generate_private_key(curve)
    out["sig"][name] = [key.sign(os.urandom(64), ec.ECDSA(h)).hex() for _ in range(N)]
os.makedirs("results", exist_ok=True)
json.dump(out, open("results/artifacts.json", "w"))
for s, v in out["sig"].items():
    L = [len(x) // 2 for x in v]
    print(s, "signature length min/mean/max", min(L), round(sum(L) / len(L), 1), max(L))
