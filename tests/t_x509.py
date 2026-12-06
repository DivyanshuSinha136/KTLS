import ctypes, os, sys, datetime
sys.path.insert(0, os.path.dirname(__file__))
from kt import Lib, buf
import pki
from cryptography.hazmat.primitives import hashes
lib = Lib(sys.argv[1]); bad = 0
NOW = int(pki.now().timestamp())
def load(c):
    d = pki.der(c); p = lib.kt_x_new(d, len(d))
    return p
def verify(chain, trust, host, now=NOW, purpose=1):
    ch = (ctypes.c_long * len(chain))(*chain); tr = (ctypes.c_long * max(1, len(trust)))(*trust)
    h = host.encode() if host is not None else None
    return lib.kt_x_verify(ch, len(chain), tr, len(trust), h, len(h) if h else 0, now, purpose)
def check(name, got, want):
    global bad
    if got != want: print("FAIL", name, "got", got, "want", want); bad += 1
X_OK, X_PARSE, X_EXPIRED, X_NOT_YET, X_UNTRUSTED, X_HOSTNAME, X_BADSIG, X_NOT_CA, X_PATHLEN, X_UNSUP, X_KU, X_CRIT, X_EMPTY = range(13)
rk = pki.genkey("ed25519"); ik = pki.genkey("ed25519"); lk = pki.genkey("ed25519")
root = pki.make("Root", rk, ca=True)
inter = pki.make("Inter", ik, root, rk, ca=True, pathlen=0)
leaf = pki.make("leaf", lk, inter, ik, sans=["example.com", "*.wild.example.org", "www.test.io"], ips=["192.0.2.7"])
R, I, L = load(root), load(inter), load(leaf)
assert R and I and L
check("parse not_before", lib.kt_x_field(L, 0), int(leaf.not_valid_before_utc.timestamp()))
check("parse not_after", lib.kt_x_field(L, 1), int(leaf.not_valid_after_utc.timestamp()))
check("key type ed25519", lib.kt_x_field(L, 2), 1)
check("ca flag", lib.kt_x_field(I, 3), 1); check("pathlen", lib.kt_x_field(I, 4), 0)
check("good chain", verify([L, I], [R], "example.com"), X_OK)
check("good chain, root sent too", verify([L, I, R], [R], "example.com"), X_OK)
check("wildcard ok", verify([L, I], [R], "a.wild.example.org"), X_OK)
check("wildcard not apex", verify([L, I], [R], "wild.example.org"), X_HOSTNAME)
check("wildcard not 2 labels", verify([L, I], [R], "a.b.wild.example.org"), X_HOSTNAME)
check("case-insens + trailing dot", verify([L, I], [R], "WWW.Test.IO."), X_OK)
check("ip san", verify([L, I], [R], "192.0.2.7"), X_OK)
check("ip not matched by dns", verify([L, I], [R], "192.0.2.8"), X_HOSTNAME)
check("wrong host", verify([L, I], [R], "evil.com"), X_HOSTNAME)
check("suffix attack", verify([L, I], [R], "example.com.evil.com"), X_HOSTNAME)
check("no host check", verify([L, I], [R], None), X_OK)
check("missing intermediate", verify([L], [R], "example.com"), X_UNTRUSTED)
check("trusting intermediate directly", verify([L], [I], "example.com"), X_OK)
check("expired", verify([L, I], [R], "example.com", NOW + 400 * 86400), X_EXPIRED)
check("not yet valid", verify([L, I], [R], "example.com", NOW - 100 * 86400), X_NOT_YET)
other = load(pki.make("OtherRoot", pki.genkey("ed25519"), ca=True))
check("untrusted root", verify([L, I], [other], "example.com"), X_UNTRUSTED)
check("empty trust", verify([L, I], [], "example.com"), X_UNTRUSTED)
# same subject name as root but different key -> bad signature, not accepted
fake_root = load(pki.make("Root", pki.genkey("ed25519"), ca=True))
check("name-colliding fake root", verify([L, I], [fake_root], "example.com"), X_BADSIG)
# pinned leaf (self-signed)
ss = pki.make("pinned", lk, sans=["pin.example"]); S_ = load(ss)
check("pinned leaf", verify([S_], [S_], "pin.example"), X_OK)
check("self-signed not trusted", verify([S_], [R], "pin.example"), X_UNTRUSTED)
# tampered leaf signature
d = bytearray(pki.der(leaf)); d[-5] ^= 1; tp = lib.kt_x_new(bytes(d), len(d))
check("tampered sig", verify([tp, I], [R], "example.com"), X_BADSIG)
d = bytearray(pki.der(leaf)); i = d.find(b"example.com"); d[i] = ord("x"); tp = lib.kt_x_new(bytes(d), len(d))
check("tampered body", verify([tp, I], [R], "xxample.com"), X_BADSIG)
# non-CA intermediate
nca = pki.make("NotCA", ik, root, rk, ca=False); l2 = pki.make("leaf2", lk, nca, ik, sans=["a.example"])
check("intermediate not CA", verify([load(l2), load(nca)], [R], "a.example"), X_NOT_CA)
nobc = pki.make("NoBC", ik, root, rk, bc=False); l3 = pki.make("leaf3", lk, nobc, ik, sans=["a.example"])
check("intermediate without basicConstraints", verify([load(l3), load(nobc)], [R], "a.example"), X_NOT_CA)
# pathlen: root -> I1(pathlen 0) -> I2 -> leaf  must fail
k1, k2 = pki.genkey("ed25519"), pki.genkey("ed25519")
i1 = pki.make("I1", k1, root, rk, ca=True, pathlen=0); i2 = pki.make("I2", k2, i1, k1, ca=True)
l4 = pki.make("leaf4", lk, i2, k2, sans=["a.example"])
check("pathlen exceeded", verify([load(l4), load(i2), load(i1)], [R], "a.example"), X_PATHLEN)
i1b = pki.make("I1", k1, root, rk, ca=True, pathlen=1); i2b = pki.make("I2", k2, i1b, k1, ca=True)
l5 = pki.make("leaf5", lk, i2b, k2, sans=["a.example"])
check("pathlen ok", verify([load(l5), load(i2b), load(i1b)], [R], "a.example"), X_OK)
# EKU
from cryptography.x509.oid import ExtendedKeyUsageOID as E
le = pki.make("e", lk, inter, ik, sans=["a.example"], eku=[E.CLIENT_AUTH])
check("EKU clientAuth only, used as server", verify([load(le), I], [R], "a.example", purpose=1), X_KU)
check("EKU clientAuth as client", verify([load(le), I], [R], "a.example", purpose=2), X_OK)
# keyUsage without digitalSignature
from cryptography import x509 as X
ku = X.KeyUsage(False, False, True, False, False, False, False, False, False)
lk2 = pki.make("k", lk, inter, ik, sans=["a.example"], ku=ku)
check("keyUsage lacks digitalSignature", verify([load(lk2), I], [R], "a.example"), X_KU)
# unknown critical extension -> parse refuses
check("unknown critical ext rejected", load(pki.make("c", lk, inter, ik, sans=["a.example"], critical_unknown=True)) in (0, None), True)
# no SAN: no CN fallback
nosan = pki.make("nosan.example", lk, inter, ik)
check("no SAN no CN fallback", verify([load(nosan), I], [R], "nosan.example"), X_HOSTNAME)
# garbage
for junk in (b"", b"\x30", b"\x30\x03\x01\x01", os.urandom(200), pki.der(leaf)[:-1], pki.der(leaf) + b"\0"):
    check("junk rejected", lib.kt_x_new(junk, len(junk)) in (0, None), True)
# PEM extraction
blob = pki.pem(root) + b"junk\n" + pki.pem(leaf)
pos = ctypes.c_long(0); out = ctypes.c_long(0); got = []
while True:
    n = lib.kt_pem_next(blob, len(blob), ctypes.byref(pos), ctypes.byref(out))
    if n < 0: break
    got.append(ctypes.string_at(out.value, n))
check("pem blocks", got == [pki.der(root), pki.der(leaf)], True)

# ---- RSA / ECDSA hierarchies (cert signature algorithms + key types) ----
from cryptography.hazmat.primitives import hashes as H
for rk_kind, ik_kind, lk_kind, hh in (("rsa", "rsa", "rsa", H.SHA256()), ("rsa", "rsa", "p256", H.SHA384()), ("p256", "p256", "p256", H.SHA256()),
                                       ("p384", "p384", "rsa", H.SHA384()), ("p384", "p256", "p384", H.SHA512()), ("rsa", "p256", "rsa", H.SHA512()),
                                       ("ed25519", "rsa", "p256", None)):
    a, b, c_ = pki.genkey(rk_kind), pki.genkey(ik_kind), pki.genkey(lk_kind)
    r_ = pki.make("R", a, ca=True, hash_alg=hh); i_ = pki.make("I", b, r_, a, ca=True, pathlen=0, hash_alg=hh)
    l_ = pki.make("L", c_, i_, b, sans=["h.example"], hash_alg=hh)
    Rr, Ii, Ll = load(r_), load(i_), load(l_)
    tag = f"{rk_kind}/{ik_kind}/{lk_kind}/{hh.name if hh else 'none'}"
    check("chain " + tag, verify([Ll, Ii], [Rr], "h.example"), X_OK)
    d = bytearray(pki.der(l_)); d[-9] ^= 0x10; tp = lib.kt_x_new(bytes(d), len(d))
    check("tampered " + tag, verify([tp, Ii], [Rr], "h.example") in (X_BADSIG, X_PARSE) if tp else True, True)
print("x509:", "FAIL" if bad else "ok", bad); sys.exit(1 if bad else 0)
