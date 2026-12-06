import ctypes, os, sys
sys.path.insert(0, os.path.dirname(__file__))
from kt import Lib, buf
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305, AESGCM
lib = Lib(sys.argv[1]); bad = 0
# RFC 8439 2.8.2 known answer
key = bytes(range(0x80, 0xa0)); nonce = bytes.fromhex("070000004041424344454647")
aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
o = ctypes.create_string_buffer(len(pt) + 16); lib.kt_chacha20poly1305_seal(key, nonce, aad, len(aad), pt, len(pt), o)
if o.raw[-16:].hex() != "1ae10b594f09e26a7e902ecbd0600691": print("RFC8439 tag FAIL", o.raw[-16:].hex()); bad += 1
for n in list(range(0, 130)) + [1000, 4097, 16384]:
    for al in (0, 5, 16, 37):
        k = os.urandom(32); nn = os.urandom(12); a = os.urandom(al); p = os.urandom(n)
        o = ctypes.create_string_buffer(n + 16); lib.kt_chacha20poly1305_seal(k, nn, a, al, p, n, o)
        if o.raw != ChaCha20Poly1305(k).encrypt(nn, p, a): print("CC seal FAIL", n, al); bad += 1; continue
        d = ctypes.create_string_buffer(n + 1)
        if lib.kt_chacha20poly1305_open(k, nn, a, al, o.raw, n + 16, d) != 1 or d.raw[:n] != p: print("CC open FAIL", n); bad += 1
        t = bytearray(o.raw); t[(n + 7) % len(t)] ^= 1
        if lib.kt_chacha20poly1305_open(k, nn, a, al, bytes(t), n + 16, d) != 0: print("CC tamper accepted", n); bad += 1
for kl in (16, 32):
    for n in list(range(0, 70)) + [1000, 16384]:
        for al in (0, 3, 16, 29):
            k = os.urandom(kl); nn = os.urandom(12); a = os.urandom(al); p = os.urandom(n)
            o = ctypes.create_string_buffer(n + 16); lib.kt_aesgcm_seal(k, kl, nn, a, al, p, n, o)
            if o.raw != AESGCM(k).encrypt(nn, p, a): print("GCM seal FAIL", kl, n, al); bad += 1; continue
            d = ctypes.create_string_buffer(n + 1)
            if lib.kt_aesgcm_open(k, kl, nn, a, al, o.raw, n + 16, d) != 1 or d.raw[:n] != p: print("GCM open FAIL", n); bad += 1
            t = bytearray(o.raw); t[-1] ^= 0x80
            if lib.kt_aesgcm_open(k, kl, nn, a, al, bytes(t), n + 16, d) != 0: print("GCM tamper accepted"); bad += 1
print("aead:", "FAIL" if bad else "ok", bad); sys.exit(1 if bad else 0)
