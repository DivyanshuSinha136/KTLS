import ctypes, os, random, subprocess, sys
sys.path.insert(0, os.path.dirname(__file__))
from kt import Lib
import pki
def worker(path, seed, iters):
    lib = Lib(path); rnd = random.Random(seed)
    certs = []
    for kind in ("ed25519", "rsa", "p256", "p384"):
        k = pki.genkey(kind); r = pki.make("R", k, ca=True, sans=["a.example"], ips=["10.0.0.1"], eku=[__import__("cryptography").x509.oid.ExtendedKeyUsageOID.SERVER_AUTH])
        certs.append(pki.der(r))
    for i in range(iters):
        d = bytearray(rnd.choice(certs))
        for _ in range(rnd.choice([1, 1, 2, 3, 6])):
            k = rnd.randrange(len(d)); d[k] = rnd.choice([0, 255, rnd.randrange(256), d[k] ^ (1 << rnd.randrange(8))])
        if len(d) > 1 and rnd.random() < 0.2: d = d[:rnd.randrange(1, len(d) + 1)]
        if len(d) > 1 and rnd.random() < 0.1: d = d[:rnd.randrange(len(d))] + bytearray(os.urandom(rnd.randrange(30))) + d[rnd.randrange(len(d)):]
        p = lib.kt_x_new(bytes(d), len(d))
        if p:
            ch = (ctypes.c_long * 1)(p); tr = (ctypes.c_long * 1)(p)
            for h in (b"a.example", b"10.0.0.1", b"*.x", b""):
                lib.kt_x_verify(ch, 1, tr, 1, h, len(h), 1795000000, 1); lib.kt_x_match(p, h, len(h))
if __name__ == "__main__":
    if sys.argv[1] == "--worker": worker(sys.argv[2], int(sys.argv[3]), int(sys.argv[4])); sys.exit(0)
    bad = 0
    for sd in range(4):
        r = subprocess.run([sys.executable, __file__, "--worker", sys.argv[1], str(sd), sys.argv[2]])
        if r.returncode: print("CRASH seed", sd, r.returncode); bad += 1
    print("x509 fuzz:", "FAIL" if bad else "ok", f"({4 * int(sys.argv[2])} cases)"); sys.exit(1 if bad else 0)
