import ctypes, os, sys, time
sys.path.insert(0, os.path.dirname(__file__))
from kt import Lib, buf
from cryptography.hazmat.primitives import hashes, serialization as S
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, utils
lib = Lib(sys.argv[1]); bad = 0
HS = [hashes.SHA256(), hashes.SHA384(), hashes.SHA512()]
def check(n, c, extra=""):
    global bad
    if not c: print("FAIL", n, extra); bad += 1
def rsa_pub(k): return k.public_key().public_bytes(S.Encoding.DER, S.PublicFormat.PKCS1)
t0 = time.time()
for bits in (2048, 3072, 4096):
    k = rsa.generate_private_key(65537, bits); pub = rsa_pub(k)
    for hi, h in enumerate(HS):
        if bits > 2048 and hi == 0: continue
        m = os.urandom(50)
        s1 = k.sign(m, padding.PKCS1v15(), h)
        check(f"pkcs1 {bits} {h.name}", lib.kt_rsa_pkcs1(pub, len(pub), hi, m, len(m), s1, len(s1)) == 1)
        check("pkcs1 wrong msg", lib.kt_rsa_pkcs1(pub, len(pub), hi, m + b"x", len(m) + 1, s1, len(s1)) == 0)
        t = bytearray(s1); t[10] ^= 1
        check("pkcs1 bad sig", lib.kt_rsa_pkcs1(pub, len(pub), hi, m, len(m), bytes(t), len(t)) == 0)
        check("pkcs1 wrong hash alg", lib.kt_rsa_pkcs1(pub, len(pub), (hi + 1) % 3, m, len(m), s1, len(s1)) == 0)
        s2 = k.sign(m, padding.PSS(padding.MGF1(h), h.digest_size), h)
        check(f"pss {bits} {h.name}", lib.kt_rsa_pss(pub, len(pub), hi, m, len(m), s2, len(s2)) == 1)
        t = bytearray(s2); t[-3] ^= 1
        check("pss bad sig", lib.kt_rsa_pss(pub, len(pub), hi, m, len(m), bytes(t), len(t)) == 0)
        check("pss != pkcs1", lib.kt_rsa_pss(pub, len(pub), hi, m, len(m), s1, len(s1)) == 0 and lib.kt_rsa_pkcs1(pub, len(pub), hi, m, len(m), s2, len(s2)) == 0)
        s3 = k.sign(m, padding.PSS(padding.MGF1(h), 20), h)       # wrong salt length must be rejected (TLS: salt == hash len)
        check("pss wrong salt length rejected", lib.kt_rsa_pss(pub, len(pub), hi, m, len(m), s3, len(s3)) == 0)
print("rsa done", round(time.time() - t0, 1), "s")
t0 = time.time()
for name, cv, kt, size in (("P-256", ec.SECP256R1(), 3, 32), ("P-384", ec.SECP384R1(), 4, 48)):
    for rep in range(6):
        k = ec.generate_private_key(cv); pub = k.public_key().public_bytes(S.Encoding.X962, S.PublicFormat.UncompressedPoint)
        for hi, h in enumerate(HS):
            m = os.urandom(rep * 20 + 1)
            sg = k.sign(m, ec.ECDSA(h))
            check(f"ecdsa {name} {h.name}", lib.kt_ecdsa(kt, pub, len(pub), hi, m, len(m), sg, len(sg)) == 1)
            if rep == 0:
                t = bytearray(sg); t[len(t) // 2] ^= 1
                check("ecdsa tampered sig", lib.kt_ecdsa(kt, pub, len(pub), hi, m, len(m), bytes(t), len(t)) == 0)
                check("ecdsa wrong msg", lib.kt_ecdsa(kt, pub, len(pub), hi, m + b"!", len(m) + 1, sg, len(sg)) == 0)
                bp = bytearray(pub); bp[5] ^= 1
                check("ecdsa off-curve key", lib.kt_ecdsa(kt, bytes(bp), len(bp), hi, m, len(m), sg, len(sg)) == 0)
    # (r, s) edge cases
    r, s = utils.decode_dss_signature(sg)
    n = {32: 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551, 48: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973}[size]
    for label, (rr, ss) in {"r=0": (0, s), "s=0": (r, 0), "r=n": (n, s), "s=n": (r, n), "s=n+s": (r, s + n)}.items():
        enc = utils.encode_dss_signature(rr, ss)
        check(f"ecdsa {label} rejected", lib.kt_ecdsa(kt, pub, len(pub), 2, m, len(m), enc, len(enc)) == 0)
    check("ecdsa trailing garbage rejected", lib.kt_ecdsa(kt, pub, len(pub), 2, m, len(m), sg + b"\0", len(sg) + 1) == 0)
print("ecdsa done", round(time.time() - t0, 1), "s")
print("pk verify:", "FAIL" if bad else "ok", bad); sys.exit(1 if bad else 0)
