import ctypes, hashlib, hmac, os, sys
sys.path.insert(0, os.path.dirname(__file__))
from kt import Lib, buf
lib = Lib(sys.argv[1])
def call(fn, *args): return getattr(lib, fn)(*args)
bad = 0
for alg, (name, hl) in enumerate([("sha256", 32), ("sha384", 48), ("sha512", 64)]):
    for n in list(range(0, 300)) + [1000, 4097]:
        d = os.urandom(n); o = ctypes.create_string_buffer(64)
        call("kt_" + name, d, n, o)
        if o.raw[:hl] != getattr(hashlib, name)(d).digest(): print("HASH FAIL", name, n); bad += 1
    for kl in (0, 1, 31, 32, 63, 64, 65, 128, 129, 200):
        for ml in (0, 1, 55, 64, 200):
            k = os.urandom(kl); m = os.urandom(ml); o = ctypes.create_string_buffer(64)
            call("kt_hmac", alg, k, kl, m, ml, o)
            if o.raw[:hl] != hmac.new(k, m, name).digest(): print("HMAC FAIL", name, kl, ml); bad += 1
    # HKDF (RFC 5869 structure) against cryptography
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    H = {0: hashes.SHA256, 1: hashes.SHA384, 2: hashes.SHA512}[alg]
    for ol in (1, 16, 32, 100, 255):
        ikm = os.urandom(22); salt = os.urandom(13); info = os.urandom(10)
        o = buf(ol); lib.kt_hkdf(alg, salt, 13, ikm, 22, info, 10, o, ol)
        ref = HKDF(algorithm=H(), length=ol, salt=salt, info=info).derive(ikm)
        if o.raw != ref: print("HKDF FAIL", name, ol); bad += 1
print("hash/hmac/hkdf:", "FAIL" if bad else "ok", bad)
sys.exit(1 if bad else 0)
