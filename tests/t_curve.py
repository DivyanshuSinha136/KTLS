import ctypes, os, sys
sys.path.insert(0, os.path.dirname(__file__))
from kt import Lib, buf
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization as S
lib = Lib(sys.argv[1]); bad = 0
raw = dict(encoding=S.Encoding.Raw, format=S.PublicFormat.Raw)
# RFC 7748 6.1 vector
a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
bp = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
o = buf(32); lib.kt_x25519(o, a, bp)
if o.raw[:32].hex() != "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742": print("RFC7748 FAIL"); bad += 1
for t in range(60):
    sk = X25519PrivateKey.generate(); pk = X25519PrivateKey.generate().public_key()
    skb = sk.private_bytes(S.Encoding.Raw, S.PrivateFormat.Raw, S.NoEncryption())
    o = buf(32); lib.kt_x25519(o, skb, pk.public_bytes(**raw))
    if o.raw[:32] != sk.exchange(pk): print("X25519 FAIL"); bad += 1
# Ed25519 RFC 8032 test 1 (empty message)
seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
pkb = buf(32); lib.kt_ed25519_pubkey(seed, pkb)
if pkb.raw[:32].hex() != "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a": print("RFC8032 pub FAIL"); bad += 1
sg = buf(64); lib.kt_ed25519_sign(seed, pkb, b"", 0, sg)
if sg.raw[:64].hex() != "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b": print("RFC8032 sig FAIL"); bad += 1
for n in [0, 1, 5, 64, 100, 1000]:
    k = Ed25519PrivateKey.generate(); seed = k.private_bytes(S.Encoding.Raw, S.PrivateFormat.Raw, S.NoEncryption())
    pub = k.public_key().public_bytes(**raw); m = os.urandom(n)
    p2 = buf(32); lib.kt_ed25519_pubkey(seed, p2)
    if p2.raw[:32] != pub: print("ed pub FAIL"); bad += 1
    s2 = buf(64); lib.kt_ed25519_sign(seed, pub, m, n, s2)
    if s2.raw[:64] != k.sign(m): print("ed sign FAIL", n); bad += 1
    if lib.kt_ed25519_verify(pub, m, n, k.sign(m)) != 1: print("ed verify FAIL", n); bad += 1
    t = bytearray(k.sign(m)); t[5] ^= 4
    if lib.kt_ed25519_verify(pub, m, n, bytes(t)) != 0: print("ed accepted forged R"); bad += 1
    t = bytearray(k.sign(m)); t[40] ^= 1
    if lib.kt_ed25519_verify(pub, m, n, bytes(t)) != 0: print("ed accepted forged S"); bad += 1
    if n and lib.kt_ed25519_verify(pub, bytes([m[0] ^ 1]) + m[1:], n, k.sign(m)) != 0: print("ed accepted wrong msg"); bad += 1
# malleability: S + L must be rejected
k = Ed25519PrivateKey.generate(); m = b"hello"; sig = k.sign(m); pub = k.public_key().public_bytes(**raw)
L = 2**252 + 27742317777372353535851937790883648493
S2 = (int.from_bytes(sig[32:], "little") + L).to_bytes(32, "little")
if lib.kt_ed25519_verify(pub, m, 5, sig[:32] + S2) != 0: print("malleable sig accepted"); bad += 1
r = buf(64); 
if lib.kt_random(r, 64) != 1 or r.raw[:64] == bytes(64): print("random FAIL"); bad += 1
print("curve25519:", "FAIL" if bad else "ok", bad); sys.exit(1 if bad else 0)
