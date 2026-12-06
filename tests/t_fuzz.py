"""Fuzz the handshake parsers and record layer. Each worker runs in its own process so a crash is detected, not fatal."""
import ctypes, os, random, struct, subprocess, sys, signal
sys.path.insert(0, os.path.dirname(__file__))
from kt import Lib, buf
import pki
from cryptography.hazmat.primitives import serialization as S

def worker(path, seed, iters):
    lib = Lib(path); rnd = random.Random(seed)
    lk = pki.genkey("ed25519"); rk = pki.genkey("ed25519")
    root = pki.make("R", rk, ca=True); leaf = pki.make("L", lk, root, rk, sans=["localhost"])
    pem = pki.pem(leaf) + pki.pem(root)
    sd = lk.private_bytes(S.Encoding.Raw, S.PrivateFormat.Raw, S.NoEncryption())
    def mk(is_server, state, suite, flags=0):
        c = lib.kt_fz_ctx(); lib.kt_fz_chain(c, pem, len(pem), sd); lib.kt_fz_setkey(c, sd)
        lib.kt_fz_trust(c, pki.pem(root), len(pki.pem(root))); lib.kt_fz_flags(c, flags)
        return c, lib.kt_fz_conn(c, is_server, state, suite, b"localhost", 9)
    def hs(typ, body): return bytes([typ]) + len(body).to_bytes(3, "big") + body
    def rec(typ, payload): return bytes([typ, 3, 3]) + struct.pack(">H", len(payload)) + payload
    # real, valid plaintext messages as mutation seeds
    c, cl = mk(0, 1, 0x1303); 
    # build a client hello by running the real client start through a normal conn is not exposed here; use a hand-made one
    ch = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + b"\x00\x06\x13\x03\x13\x01\x13\x02\x01\x00" +
          struct.pack(">H", 0) )
    exts = (b"\x00\x2b\x00\x03\x02\x03\x04" + b"\x00\x0a\x00\x04\x00\x02\x00\x1d" + b"\x00\x0d\x00\x04\x00\x02\x08\x07" +
            b"\x00\x33\x00\x26\x00\x24\x00\x1d\x00\x20" + os.urandom(32) + b"\x00\x00\x00\x0e\x00\x0c\x00\x00\x09localhost".replace(b"\x00\x00\x09localhost", b"\x00\x00\x09localhost") +
            b"\x00\x10\x00\x0e\x00\x0c\x02h2\x08http/1.1")
    ch = ch[:-2] + struct.pack(">H", len(exts)) + exts
    sh = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + b"\x13\x03\x00" + struct.pack(">H", 46) +
          b"\x00\x2b\x00\x02\x03\x04" + b"\x00\x33\x00\x24\x00\x1d\x00\x20" + os.urandom(32))
    seeds = {("srv", 10): hs(1, ch), ("cli", 1): hs(2, sh)}
    msgtypes = {2: [8, 11, 15, 20, 4, 24, 13, 1, 2, 0, 255], 5: [8, 11, 15, 20, 4, 24, 13, 1, 2, 0, 255]}
    for it in range(iters):
        is_server = rnd.random() < 0.5
        state = rnd.choice([10, 11, 12, 13, 14, 20] if is_server else [1, 2, 3, 4, 5, 6, 20])
        suite = rnd.choice([0x1301, 0x1302, 0x1303])
        flags = rnd.choice([0, 1, 4, 8])
        c, t = mk(is_server, state, suite, flags)
        base = seeds.get(("srv", state) if is_server else ("cli", state))
        mode = rnd.random()
        if base and mode < 0.6:
            m = bytearray(base)
            for _ in range(rnd.choice([1, 1, 2, 4, 8])):
                k = rnd.randrange(len(m)); m[k] = rnd.choice([0, 255, rnd.randrange(256), (m[k] + 1) & 255])
            if rnd.random() < 0.15: m = m[:rnd.randrange(len(m) + 1)]
            if rnd.random() < 0.1: m += os.urandom(rnd.randrange(40))
            msg = bytes(m)
        else:
            typ = rnd.choice([1, 2, 4, 8, 11, 13, 15, 20, 24, rnd.randrange(256)])
            msg = hs(typ, os.urandom(rnd.choice([0, 1, 4, 20, 100, 400])))
        data = rec(22, msg)
        if rnd.random() < 0.1: data = os.urandom(rnd.randrange(1, 200))
        if rnd.random() < 0.05: data = b"\x16\x03\x03\xff\xff" + os.urandom(100)
        # random chunking
        pos = 0
        while pos < len(data):
            n = rnd.choice([1, 3, 7, 64, 100000]); chunk = data[pos:pos + n]; pos += n
            lib.kt_fz_feed(t, chunk, len(chunk))
        lib.kt_fz_free(t); lib.kt_fz_ctx_free(c)
    return 0

if __name__ == "__main__":
    if sys.argv[1] == "--worker":
        sys.exit(worker(sys.argv[2], int(sys.argv[3]), int(sys.argv[4])))
    path = sys.argv[1]; iters = int(sys.argv[2]) if len(sys.argv) > 2 else 300; procs = 6; bad = 0
    for sd in range(procs):
        r = subprocess.run([sys.executable, __file__, "--worker", path, str(1000 + sd), str(iters)], timeout=600)
        if r.returncode != 0:
            print("CRASH in worker seed", 1000 + sd, "rc", r.returncode, signal.Signals(-r.returncode).name if r.returncode < 0 else ""); bad += 1
    print("fuzz:", "FAIL" if bad else "ok", f"({procs * iters} cases)"); sys.exit(1 if bad else 0)
