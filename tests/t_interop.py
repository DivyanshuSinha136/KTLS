import ctypes, os, socket, subprocess, sys, tempfile, time, threading
sys.path.insert(0, os.path.dirname(__file__))
from kt import Lib, buf
import pki
from cryptography.hazmat.primitives import serialization as S
lib = Lib(sys.argv[1]); bad = 0
NOW = int(pki.now().timestamp())
tmp = tempfile.mkdtemp()
def w(name, data):
    p = os.path.join(tmp, name); open(p, "wb").write(data); return p
def check(name, cond, extra=""):
    global bad
    print(("  ok   " if cond else "  FAIL ") + name, extra if not cond else "")
    if not cond: bad += 1

# --- PKI: Ed25519 root -> intermediate -> leaf (+ a client cert) ---
rk, ik, lk, ck = (pki.genkey("ed25519") for _ in range(4))
root = pki.make("KTLS Test Root", rk, ca=True)
inter = pki.make("KTLS Test Inter", ik, root, rk, ca=True, pathlen=0)
leaf = pki.make("server", lk, inter, ik, sans=["localhost", "ktls.test"])
client = pki.make("client", ck, inter, ik, sans=["client.test"], eku=[__import__("cryptography").x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH])
rootp = w("root.pem", pki.pem(root)); interp = w("inter.pem", pki.pem(inter))
chainp = w("chain.pem", pki.pem(leaf) + pki.pem(inter)); keyp = w("key.pem", pki.keypem(lk))
cchainp = w("cchain.pem", pki.pem(client) + pki.pem(inter)); ckeyp = w("ckey.pem", pki.keypem(ck))
def seed(k): return k.private_bytes(S.Encoding.Raw, S.PrivateFormat.Raw, S.NoEncryption())

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def new_ctx(trust=None, identity=None, flags=0, alpn=None):
    c = lib.kt_ctx_new()
    if trust is not None: assert lib.kt_ctx_add_trust_pem(c, trust, len(trust)) >= 1
    if identity: assert lib.kt_ctx_set_identity(c, identity[0], len(identity[0]), identity[1]) >= 1
    if alpn: lib.kt_ctx_set_alpn(c, alpn, len(alpn))
    lib.kt_ctx_set_flags(c, flags); lib.kt_ctx_set_time(c, NOW)
    return c

def flush(conn, sock):
    out = buf(65536)
    while lib.kt_conn_pending(conn) > 0:
        n = lib.kt_conn_take(conn, out, 65536); sock.sendall(out.raw[:n])

def drive(conn, sock, want, timeout=10):
    """pump until want() is true, the connection fails/closes, or timeout"""
    sock.settimeout(timeout); end = time.time() + timeout
    while not want():
        flush(conn, sock)
        if lib.kt_conn_state(conn) in (21, 22): break
        try: data = sock.recv(65536)
        except socket.timeout: break
        except ConnectionError: break
        if not data: break
        rc = lib.kt_conn_feed(conn, data, len(data)); flush(conn, sock)
        if rc < 0: break
        if time.time() > end: break
    flush(conn, sock)

def readall(conn, sock, n_min, timeout=10):
    got = b""; rb = buf(65536)
    def want():
        nonlocal got
        while True:
            n = lib.kt_conn_read(conn, rb, 65536)
            if n <= 0: break
            got += rb.raw[:n]
        return len(got) >= n_min
    drive(conn, sock, want, timeout); return got

# =================== client: libktls  ->  openssl s_server ===================
def run_server(extra, port):
    cmd = ["openssl", "s_server", "-accept", str(port), "-tls1_3", "-cert", chainp, "-cert_chain", interp, "-key", keyp, "-www", "-naccept", "1"] + extra
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT); time.sleep(0.4); return p

def client_run(port, host, trust, flags=0, identity=None, alpn=None, expect_http=True):
    ctx = new_ctx(trust, identity, flags, alpn)
    sock = socket.create_connection(("127.0.0.1", port))
    conn = lib.kt_conn_new(ctx, 0, host.encode(), len(host))
    lib.kt_conn_start(conn)
    drive(conn, sock, lambda: lib.kt_conn_handshake_done(conn) == 1)
    res = dict(done=lib.kt_conn_handshake_done(conn), err=lib.kt_conn_error(conn), ver=lib.kt_conn_verify_result(conn), cipher=lib.kt_conn_cipher(conn), body=b"")
    if res["done"] and expect_http:
        req = b"GET / HTTP/1.0\r\n\r\n"; lib.kt_conn_write(conn, req, len(req)); flush(conn, sock)
        res["body"] = readall(conn, sock, 200, 10)
        a = buf(32); n = lib.kt_conn_alpn(conn, a, 32); res["alpn"] = a.raw[:n]
    lib.kt_conn_close(conn); flush(conn, sock)
    sock.close(); lib.kt_conn_free(conn); lib.kt_ctx_free(ctx); return res

rootpem = pki.pem(root)
for suite, name in (("TLS_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305"), ("TLS_AES_128_GCM_SHA256", "AES-128-GCM"), ("TLS_AES_256_GCM_SHA384", "AES-256-GCM")):
    port = free_port(); sv = run_server(["-ciphersuites", suite, "-sigalgs", "ed25519"], port)
    r = client_run(port, "localhost", rootpem)
    check(f"client -> openssl server, {name}", r["done"] == 1 and b"s_server" in r["body"] and {"TLS_CHACHA20_POLY1305_SHA256": 0x1303, "TLS_AES_128_GCM_SHA256": 0x1301, "TLS_AES_256_GCM_SHA384": 0x1302}[suite] == r["cipher"], str(r)[:300])
    sv.kill(); sv.wait()
port = free_port(); sv = run_server(["-sigalgs", "ed25519"], port)
r = client_run(port, "wrong.example", rootpem)
check("client rejects wrong hostname", r["done"] == 0 and r["ver"] == 5, str(r)); sv.kill(); sv.wait()
port = free_port(); sv = run_server(["-sigalgs", "ed25519"], port)
other = pki.pem(pki.make("Other Root", pki.genkey("ed25519"), ca=True))
r = client_run(port, "localhost", other)
check("client rejects untrusted CA", r["done"] == 0 and r["ver"] in (4, 6), str(r)); sv.kill(); sv.wait()
port = free_port(); sv = run_server(["-sigalgs", "ed25519"], port)
r = client_run(port, "wrong.example", rootpem, flags=2)
check("F_NO_HOSTNAME skips only the name check", r["done"] == 1, str(r)); sv.kill(); sv.wait()
port = free_port(); sv = run_server(["-sigalgs", "ed25519"], port)
r = client_run(port, "localhost", None, flags=1, expect_http=False)
check("F_INSECURE_NOVERIFY connects without trust", r["done"] == 1, str(r)); sv.kill(); sv.wait()
port = free_port(); sv = run_server(["-sigalgs", "ed25519", "-alpn", "h2,http/1.1"], port)
r = client_run(port, "localhost", rootpem, alpn=b"\x08http/1.1\x02h2")
check("ALPN negotiated (server pref h2)", r["done"] == 1 and r.get("alpn") == b"h2", str(r)); sv.kill(); sv.wait()
port = free_port(); sv = run_server(["-sigalgs", "ed25519", "-Verify", "1", "-CAfile", rootp], port)
r = client_run(port, "localhost", rootpem, identity=(open(cchainp, "rb").read(), seed(ck)))
check("mutual TLS: client certificate accepted by openssl", r["done"] == 1 and b"s_server" in r["body"], str(r)); sv.kill(); sv.wait()
port = free_port(); sv = run_server(["-sigalgs", "ed25519", "-groups", "X25519"], port)
r = client_run(port, "localhost", rootpem)
check("openssl server forced to x25519 only", r["done"] == 1, str(r)); sv.kill(); sv.wait()


# =================== client verifying RSA / ECDSA server certificates ===================
for kind in ("rsa", "p256", "p384"):
    a, b, c_ = pki.genkey(kind), pki.genkey(kind), pki.genkey(kind)
    r_ = pki.make("Root-" + kind, a, ca=True); i_ = pki.make("Inter-" + kind, b, r_, a, ca=True, pathlen=0)
    l_ = pki.make("leaf", c_, i_, b, sans=["localhost"])
    cp_ = w(kind + "-chain.pem", pki.pem(l_)); ip_ = w(kind + "-inter.pem", pki.pem(i_)); kp_ = w(kind + "-key.pem", pki.keypem(c_))
    for suite in ("TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_256_GCM_SHA384"):
        port = free_port()
        sv = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-tls1_3", "-cert", cp_, "-cert_chain", ip_, "-key", kp_, "-www", "-naccept", "1", "-ciphersuites", suite], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        time.sleep(0.4)
        t0 = time.time(); r = client_run(port, "localhost", pki.pem(r_)); dt = time.time() - t0
        check(f"client verifies {kind} chain + CertificateVerify ({suite[4:12]})", r["done"] == 1 and b"s_server" in r["body"], f"{r} ver={r['ver']}")
        sv.kill(); sv.wait()

# =================== server: openssl s_client -> libktls ===================
def server_run(port, client_args, ctx, send=b"", expect=b"", close_after=True, timeout=12):
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(("127.0.0.1", port)); ls.listen(1)
    cp = subprocess.Popen(["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3"] + client_args,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    cp.stdin.write(b"hello from openssl\n"); cp.stdin.flush()
    ls.settimeout(8); sock, _ = ls.accept()
    conn = lib.kt_conn_new(ctx, 1, None, 0)
    got = readall(conn, sock, len(expect) if expect else 1, timeout=6) if expect else b""
    if not expect: drive(conn, sock, lambda: lib.kt_conn_handshake_done(conn) == 1, 6)
    info = dict(done=lib.kt_conn_handshake_done(conn), err=lib.kt_conn_error(conn), ver=lib.kt_conn_verify_result(conn), cipher=lib.kt_conn_cipher(conn))
    if info["done"] and send:
        lib.kt_conn_write(conn, send, len(send)); flush(conn, sock)
    if info["done"]: time.sleep(0.3)
    sni = buf(64); sn = lib.kt_conn_sni(conn, sni, 64); info["sni"] = sni.raw[:sn]
    lib.kt_conn_close(conn); flush(conn, sock)
    try: cp.stdin.close()
    except Exception: pass
    try: out, _ = cp.communicate(timeout=8)
    except Exception: cp.kill(); out = b""
    sock.close(); ls.close(); lib.kt_conn_free(conn)
    return info, got, out

for suite, name in (("TLS_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305"), ("TLS_AES_128_GCM_SHA256", "AES-128-GCM"), ("TLS_AES_256_GCM_SHA384", "AES-256-GCM")):
    ctx = new_ctx(None, (open(chainp, "rb").read(), seed(lk)))
    info, got, out = server_run(free_port(), ["-CAfile", rootp, "-verify_hostname", "localhost", "-servername", "localhost", "-ciphersuites", suite, "-sigalgs", "ed25519"], ctx, send=b"HELLO CLIENT\n", expect=b"hello from openssl\n")
    check(f"openssl client -> libktls server, {name}", info["done"] == 1 and got == b"hello from openssl\n" and b"HELLO CLIENT" in out and b"Verification: OK" in out and info["sni"] == b"localhost", f"{info} {got} {out[-400:]}")
    lib.kt_ctx_free(ctx)
ctx = new_ctx(None, (open(chainp, "rb").read(), seed(lk)), alpn=b"\x02h2\x08http/1.1")
info, got, out = server_run(free_port(), ["-CAfile", rootp, "-alpn", "http/1.1,h2"], ctx)
check("server ALPN (our preference h2)", info["done"] == 1 and b"ALPN protocol: h2" in out, f"{info} {out[-300:]}"); lib.kt_ctx_free(ctx)
# HelloRetryRequest: client offers only a P-256 key share but also lists x25519
ctx = new_ctx(None, (open(chainp, "rb").read(), seed(lk)))
info, got, out = server_run(free_port(), ["-CAfile", rootp, "-groups", "P-256:X25519", "-sigalgs", "ed25519"], ctx)
check("HelloRetryRequest path (client key share P-256, server picks X25519)", info["done"] == 1 and b"Verification: OK" in out, f"{info} {out[-500:]}"); lib.kt_ctx_free(ctx)
# client certificates
ctx = new_ctx(open(rootp, "rb").read(), (open(chainp, "rb").read(), seed(lk)), flags=8)
info, got, out = server_run(free_port(), ["-CAfile", rootp, "-cert", cchainp, "-cert_chain", interp, "-key", ckeyp, "-sigalgs", "ed25519"], ctx)
check("server requires + verifies client certificate", info["done"] == 1, f"{info} {out[-300:]}"); lib.kt_ctx_free(ctx)
ctx = new_ctx(open(rootp, "rb").read(), (open(chainp, "rb").read(), seed(lk)), flags=8)
info, got, out = server_run(free_port(), ["-CAfile", rootp, "-sigalgs", "ed25519"], ctx)
check("server rejects missing client certificate when required", info["done"] == 0, f"{info}"); lib.kt_ctx_free(ctx)
other_c = pki.make("evil", pki.genkey("ed25519"), sans=["x"]); ek = pki.genkey("ed25519")
w("evil.pem", pki.pem(pki.make("evil", ek, sans=["x"]))); w("evilk.pem", pki.keypem(ek))
ctx = new_ctx(open(rootp, "rb").read(), (open(chainp, "rb").read(), seed(lk)), flags=8)
info, got, out = server_run(free_port(), ["-CAfile", rootp, "-cert", os.path.join(tmp, "evil.pem"), "-key", os.path.join(tmp, "evilk.pem"), "-sigalgs", "ed25519"], ctx)
check("server rejects client cert from unknown CA", info["done"] == 0, f"{info}"); lib.kt_ctx_free(ctx)
# KeyUpdate from the openssl side ("K" command in s_client)
ctx = new_ctx(None, (open(chainp, "rb").read(), seed(lk)))
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); port = free_port(); ls.bind(("127.0.0.1", port)); ls.listen(1)
cp = subprocess.Popen(["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-CAfile", rootp], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
drained = []
threading.Thread(target=lambda: drained.append(cp.stdout.read()), daemon=True).start()
sock, _ = ls.accept(); conn = lib.kt_conn_new(ctx, 1, None, 0)
drive(conn, sock, lambda: lib.kt_conn_handshake_done(conn) == 1, 6)
cp.stdin.write(b"before\n"); cp.stdin.flush()
got = readall(conn, sock, 7, 6)
big = (b"0123456789abcdef" * 6250); lib.kt_conn_write(conn, big, len(big)); flush(conn, sock)
lib.kt_conn_key_update(conn); lib.kt_conn_write(conn, b"post-update", 11); flush(conn, sock)   # asks the peer to rotate too
time.sleep(0.3); cp.stdin.write(b"after\n"); cp.stdin.flush()
got += readall(conn, sock, 13, 6)
lib.kt_conn_key_update(conn); lib.kt_conn_write(conn, b"second", 6); flush(conn, sock)
time.sleep(1.5); lib.kt_conn_close(conn); flush(conn, sock); cp.stdin.close()
cp.wait(timeout=10); time.sleep(0.2); out = drained[0] if drained else b""
check("KeyUpdate both directions + 100 KB multi-record write", got == b"before\nafter\n" and out.count(b"0123456789abcdef") == 6250 and b"post-update" in out and b"second" in out and lib.kt_conn_error(conn) == 0, f"{got} {lib.kt_conn_error(conn)} count={out.count(bytes(b'0123456789abcdef'))} pu={b'post-update' in out} sec={b'second' in out}")
lib.kt_conn_free(conn); lib.kt_ctx_free(ctx); ls.close()
print("interop:", "FAIL" if bad else "ok", bad); sys.exit(1 if bad else 0)
