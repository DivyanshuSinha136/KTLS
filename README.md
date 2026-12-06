<p align="center">
  <img src="assets/banner.svg" alt="KTLS - TLS 1.3 written entirely in KingCobra" width="100%">
</p>

<p align="center">
  <b>A complete TLS 1.3 client and server, written in KingCobra and compiled by the self-hosted <code>kcs</code> compiler into a single shared library.</b><br>
  <sub>SHA-2 · HMAC/HKDF · ChaCha20-Poly1305 · AES-GCM · X25519 · Ed25519 · RSA · ECDSA · X.509 — every primitive lives in <code>src/*.kc</code>.</sub>
</p>

<p align="center">
  <img src="assets/stats.svg" alt="44 exports, 0 dependencies, 3 cipher suites, 24 interop scenarios" width="100%">
</p>

<p align="center">
  <a href="#-install--build"><img src="assets/icons/package.svg" width="20" align="absmiddle"> Install</a> &nbsp;·&nbsp;
  <a href="#-quick-start"><img src="assets/icons/rocket.svg" width="20" align="absmiddle"> Quick start</a> &nbsp;·&nbsp;
  <a href="#-how-it-works"><img src="assets/icons/layers.svg" width="20" align="absmiddle"> How it works</a> &nbsp;·&nbsp;
  <a href="API.md"><img src="assets/icons/book.svg" width="20" align="absmiddle"> API reference</a> &nbsp;·&nbsp;
  <a href="#-how-it-was-tested"><img src="assets/icons/flask.svg" width="20" align="absmiddle"> Tests</a> &nbsp;·&nbsp;
  <a href="#-limits-and-honest-caveats"><img src="assets/icons/warning.svg" width="20" align="absmiddle"> Caveats</a>
</p>

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/info.svg" width="30" align="absmiddle"> What is it?

KTLS is a TLS 1.3 ([RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)) client **and** server written entirely in the **KingCobra** language and built by the self-hosted `kcs` compiler (`kcs -shared`) into `libktls.so`.

There is **no libc, no OpenSSL, no C code and no linker** in the build. The shared object exports exactly **44 `kt_*` functions** and nothing else, so it can never collide with a libc symbol.

<table>
<tr>
<td width="33%" valign="top">
<img src="assets/icons/lock.svg" width="44"><br>
<b>Full TLS 1.3</b><br>
<sub>Client and server, HelloRetryRequest (server), KeyUpdate in both directions, ALPN, SNI, mutual TLS, alerts and <code>close_notify</code>.</sub>
</td>
<td width="33%" valign="top">
<img src="assets/icons/shield.svg" width="44"><br>
<b>Strict certificate checks</b><br>
<sub>Strict DER parser, chain building, validity dates, basicConstraints / pathLen / keyUsage / EKU, SAN matching with <b>no CN fallback</b>.</sub>
</td>
<td width="33%" valign="top">
<img src="assets/icons/swap.svg" width="44"><br>
<b>Sans-I/O design</b><br>
<sub>You move bytes between your socket and the engine. Works with blocking sockets, non-blocking sockets or any event loop.</sub>
</td>
</tr>
<tr>
<td width="33%" valign="top">
<img src="assets/icons/cpu.svg" width="44"><br>
<b>Tiny OS surface</b><br>
<sub>Linux uses raw syscalls. Windows imports six functions, macOS five. Nothing else is imported.</sub>
</td>
<td width="33%" valign="top">
<img src="assets/icons/globe.svg" width="44"><br>
<b>Three platforms</b><br>
<sub>Linux x86-64, Windows x64 and macOS x86-64, cross-built from any host with one <code>make</code> target each.</sub>
</td>
<td width="33%" valign="top">
<img src="assets/icons/code.svg" width="44"><br>
<b>Use it from anywhere</b><br>
<sub>C via <code>dlopen</code>, Python <code>ctypes</code>, any FFI, or <code>import "ktls.kc"</code> straight from KingCobra.</sub>
</td>
</tr>
</table>

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/package.svg" width="30" align="absmiddle"> Install & build

<p align="center"><img src="assets/targets.svg" alt="Build targets: Linux, Windows, macOS and relocatable object" width="100%"></p>

```sh
make                      # -> build/libktls.so        (KCS=/path/to/kcs if kcs is not on PATH; OPT=-O2 for the stock code generator)
make win                  # -> build/ktls.dll          (Windows x64 DLL, cross-built from Linux/macOS; same 44 kt_* exports)
make mac                  # -> build/ktls.dylib        (macOS x86-64 dylib, cross-built from anywhere; same 44 kt_* exports)
make obj                  # -> build/libktls.o         (relocatable object: gcc app.c build/libktls.o)
sh tests/run.sh           # full test + interop + fuzz suite
```

### <img src="assets/icons/terminal.svg" width="24" align="absmiddle"> As a `kcs` package

This directory is a `kcs` package (`kcs.toml`, name `ktls`).

```sh
kcs install                 # run inside this directory: copies the package into ~/.kcs/packages/ktls/1.2.0 (KCS_HOME moves the store)
kcs list                    # ktls 1.2.0*
```

Use it from any KingCobra program, anywhere, without `-I`:

```text
import "ktls.kc";           // the whole library, compiled into your program; call kt_sha256, kt_ctx_new, kt_conn_new, ...
```

```sh
kcs run examples/kc/hash.kc # prints the SHA-256 of "abc"
```

Other commands: `kcs build --release` builds the shared library to `build/release/ktls.so` (for C/Python via `ktls_dl.h`; `make` still builds `build/libktls.so`), `kcs run tests/smoke.kc` is a quick smoke test (exit status 0 = pass), `sh tests/run.sh` runs the full suite and `kcs uninstall ktls` removes the package.
Importing KTLS statically into a KingCobra program gives you the sans-I/O API of [`include/ktls.h`](include/ktls.h) as ordinary functions; the C-ABI restrictions (64-bit integers) are the same.

<details>
<summary><img src="assets/icons/windows.svg" width="22" align="absmiddle"> <b>Windows notes</b></summary>
<br>

```sh
make win                                                  # on Linux/macOS: build/ktls.dll (needs kcs; KCS=... if not on PATH)
kcs build --release                                       # on Windows (kcs.exe): build\release\ktls.dll
kcs prog.kc --target=windows -o prog.exe                  # a KingCobra program that does `import "ktls.kc"` (kcs install first)
```

* From C on Windows include `ktls_dl.h` (it uses `LoadLibraryA` / `GetProcAddress`) and call `ktls_open(&K, "ktls.dll")`. `examples/loopback.c` and `examples/tls_client.c` (Winsock, `-lws2_32`) build with MinGW.
* `include/ktls.h` types every integer as `kt_int` (`long long`) because `long` is 32 bits on Windows. On Linux this is the same ABI as before. From Python ctypes use `c_longlong` (= `c_long` on Linux).
* `kcs build --target=windows` on a Linux host also produces a valid PE DLL, but names it `ktls.so` (the extension follows the project's own target); `make win` names it `ktls.dll`.

</details>

<details>
<summary><img src="assets/icons/apple.svg" width="22" align="absmiddle"> <b>macOS notes</b></summary>
<br>

```sh
make mac                                                  # build/ktls.dylib (x86-64; Intel Macs and Rosetta 2)
kcs build --release                                       # on a Mac with kcs: build/release/ktls.dylib
kcs prog.kc --target=macos -o prog                        # a KingCobra program that does `import "ktls.kc"` (kcs install first)
```

* From C include `ktls_dl.h` (plain `dlopen`) and call `ktls_open(&K, "./ktls.dylib")`; build with `cc -arch x86_64 -I include examples/loopback.c -o loopback` (no `-ldl` needed).
* **`kcs` 2.5.0 has a bug that matters here:** a dylib's export trie is written as flat edges in definition order, and dyld takes the first edge that is a prefix of the name it looks up, so `dlsym("kt_x25519_base")` fails if `kt_x25519` was defined first. `src/ktls.kc` therefore defines the longer name first (commented there), and `tests/mac_check.c` resolves all 44 exports with a dyld-equivalent walk.
* The fix for `kcs` itself is `kcs-macho-export-order.patch` (next to this package; apply it to the kcc source, run `sh bootstrap.sh` and rebuild `bin/kcs.exe`). With it the order in `ktls.kc` no longer matters.
* The dylib carries no code signature (kcs writes none): fine for Intel Macs and Rosetta, but a hardened-runtime host app with library validation will refuse to load it. `codesign -s - build/ktls.dylib` ad-hoc signs it.

</details>

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/rocket.svg" width="30" align="absmiddle"> Quick start

### <img src="assets/icons/terminal.svg" width="24" align="absmiddle"> C: a client

```c
#include "ktls_dl.h"                       /* dlopen loader generated from ktls.h; or link libktls.o and include ktls.h */
ktls_api K; ktls_open(&K, "./libktls.so");
kt_ctx *ctx = K.ctx_new();
K.ctx_add_trust_pem(ctx, ca_pem, ca_len);                         /* e.g. /etc/ssl/certs/ca-certificates.crt */
kt_conn *c = K.conn_new(ctx, 0, "example.org", 11);               /* SNI + certificate name check */
K.conn_start(c);                                                  /* queue ClientHello */
/* loop: send K.conn_take(...) bytes; feed received bytes with K.conn_feed(...);
         when K.conn_handshake_done(c): K.conn_write(...), K.conn_read(...) */
```

Complete programs:

| Program | What it shows |
|---|---|
| [`examples/loopback.c`](examples/loopback.c) | client and server engines in one process, plus a benchmark |
| [`examples/tls_client.c`](examples/tls_client.c) | an HTTPS `GET` over a real socket |
| [`examples/kc/hash.kc`](examples/kc/hash.kc) | using KTLS from KingCobra (SHA-256 of `"abc"`) |

### <img src="assets/icons/hash.svg" width="24" align="absmiddle"> Python: ctypes

```python
import ctypes
L = ctypes.c_longlong                       # every KTLS integer is 64-bit
lib = ctypes.CDLL("./build/libktls.so")
lib.kt_sha256.argtypes = [ctypes.c_char_p, L, ctypes.c_void_p]

out = ctypes.create_string_buffer(32)
lib.kt_sha256(b"abc", 3, out)
print(out.raw.hex())                        # ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

> [!IMPORTANT]
> **Integers are 64-bit.** From FFI layers such as Python ctypes, pass every integer as `c_long` / `c_longlong`. A plain `c_int` leaves garbage in the upper half of stack-passed arguments.

<p align="center">
  <a href="API.md"><img src="assets/icons/book.svg" width="26" align="absmiddle"></a>
  <b><a href="API.md">The full function-by-function reference is in API.md</a></b>
</p>

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/layers.svg" width="30" align="absmiddle"> How it works

### <img src="assets/icons/cpu.svg" width="24" align="absmiddle"> Architecture

<p align="center"><img src="assets/architecture.svg" alt="KTLS architecture: application, C ABI, TLS engine, X.509, primitives, OS layer" width="100%"></p>

### <img src="assets/icons/swap.svg" width="24" align="absmiddle"> The sans-I/O loop

KTLS never touches a socket. You shuttle bytes in both directions, which keeps the library portable and makes it equally happy in a blocking loop, a `poll` loop or an async runtime.

<p align="center"><img src="assets/sans-io.svg" alt="Sans-I/O data flow between network, KTLS and your application" width="100%"></p>

### <img src="assets/icons/lock.svg" width="24" align="absmiddle"> The handshake

<p align="center"><img src="assets/handshake.svg" alt="TLS 1.3 handshake sequence" width="100%"></p>

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/check.svg" width="30" align="absmiddle"> What is implemented

| | Area | Support |
|:-:|---|---|
| <img src="assets/icons/lock.svg" width="28"> | **Protocol** | TLS 1.3 client **and** server; HelloRetryRequest (server); KeyUpdate (both directions, automatic rekey before 16 M records); alerts and `close_notify`; middlebox-compat CCS; ALPN; SNI; mutual TLS (server requests/requires a client cert; client presents one) |
| <img src="assets/icons/key.svg" width="28"> | **Cipher suites** | `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` (restrict with `kt_ctx_set_suites`) |
| <img src="assets/icons/zap.svg" width="28"> | **Key exchange** | X25519 (all-zero shared secret rejected) |
| <img src="assets/icons/shield.svg" width="28"> | **Signatures (verify)** | Ed25519, RSA-PSS-RSAE (SHA-256/384/512), RSA PKCS#1 v1.5 (certs), ECDSA P-256 / P-384, RSA 2048-8192 bit |
| <img src="assets/icons/key.svg" width="28"> | **Signatures (sign)** | Ed25519 (server and client identity keys) |
| <img src="assets/icons/cert.svg" width="28"> | **X.509** | strict DER parser; chain building; validity dates; basicConstraints / pathLen / keyUsage / EKU; SAN DNS (wildcards) + IPv4 matching, **no CN fallback**; unknown critical extensions rejected; PEM loading; trust anchors or pinned certificates |
| <img src="assets/icons/swap.svg" width="28"> | **I/O model** | "sans-I/O": you move bytes between your socket and `kt_conn_feed` / `take` / `read` / `write`; works with blocking, non-blocking or event-loop code |

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/flask.svg" width="30" align="absmiddle"> How it was tested

Everything lives in [`tests/`](tests/), and `sh tests/run.sh` runs it all at your chosen `OPT`.

<table>
<tr>
<td width="50%" valign="top">
<img src="assets/icons/hash.svg" width="36"><br>
<b>Known-answer and differential tests</b><br>
<sub>Against Python <code>cryptography</code> and <code>hashlib</code>: SHA-256/384/512 at every padding boundary, HMAC, HKDF, ChaCha20-Poly1305 (RFC 8439 vector), AES-128/256-GCM, X25519 (RFC 7748), Ed25519 (RFC 8032; byte-identical signatures; forged R/S, wrong message and malleable S+L rejected), RSA PKCS#1 + PSS (2048/3072/4096), ECDSA P-256/P-384 (tampering, off-curve keys, r/s range edge cases).</sub>
</td>
<td width="50%" valign="top">
<img src="assets/icons/cert.svg" width="36"><br>
<b>X.509</b><br>
<sub>About 60 checks on generated PKIs (expiry, wrong host, wildcard rules, IP SAN, untrusted/colliding CA, tampered cert, non-CA intermediate, pathLen, EKU, keyUsage, unknown critical extension, no-SAN, junk input) across every mix of Ed25519/RSA/P-256/P-384 chains. The 120 roots of the system CA bundle all parse.</sub>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="assets/icons/swap.svg" width="36"><br>
<b>Live interop with OpenSSL 3.0, both directions (24 scenarios)</b><br>
<sub>Each cipher suite, RSA/P-256/P-384/Ed25519 server chains, ALPN, HelloRetryRequest, mutual TLS (accepted / missing / unknown CA), hostname and trust failures, KeyUpdate both ways, 100 KB multi-record writes.</sub>
</td>
<td width="50%" valign="top">
<img src="assets/icons/bug.svg" width="36"><br>
<b>Fuzzing</b><br>
<sub>9,000 handshake-parser cases (every client/server state, mutated and random messages, random chunking) and 24,000 mutated certificates: no crash or hang. 3,000 connection lifecycles show no memory growth.</sub>
</td>
</tr>
</table>

The whole suite passes at `-O1` (default) and with the stock generator.

<img src="assets/icons/activity.svg" width="22" align="absmiddle"> **Rough speed** (that container, client→server loopback, `-O1`): handshake ≈ 18 ms; bulk ChaCha20-Poly1305 ≈ 29 MB/s, AES-GCM ≈ 8-9 MB/s (end to end: both sides encrypt/decrypt in one process).

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/warning.svg" width="30" align="absmiddle"> Limits and honest caveats

> [!WARNING]
> **Not audited and not battle-tested.** "Mature" here means broad spec coverage and the test evidence above, not years of deployment. Do not protect anything valuable with it before independent review.

<details open>
<summary><img src="assets/icons/lock.svg" width="22" align="absmiddle"> <b>Side channels</b></summary>
<br>

ChaCha20/Poly1305, X25519, Ed25519 and GHASH are written branch-free on secrets, but constant-time behaviour of the *compiled output* has not been verified. AES uses a table S-box (cache-timing leak), so prefer ChaCha20-Poly1305 (`kt_ctx_set_suites(ctx, 4)`) on shared hardware. RSA/ECDSA code only verifies public data and is not constant time.

</details>

<details open>
<summary><img src="assets/icons/alert.svg" width="22" align="absmiddle"> <b>Not implemented</b></summary>
<br>

TLS 1.2 and older, session tickets / PSK resumption, 0-RTT, secp256r1/secp384r1 key exchange (so servers must accept X25519, which nearly all do), server/client **signing** with RSA or ECDSA keys (identity keys are Ed25519), CRL/OCSP/revocation, name constraints (a critical nameConstraints extension makes validation fail closed), IPv6 SAN matching, certificate transparency.

</details>

<details open>
<summary><img src="assets/icons/globe.svg" width="22" align="absmiddle"> <b>Platforms</b></summary>
<br>

* Linux x86-64, Windows x64 and macOS **x86-64** only. The OS layer is tiny. Linux uses raw syscalls (`getrandom`, `mmap`/`munmap`, `time`). Windows imports six functions and nothing else: `VirtualAlloc`, `VirtualFree`, `GetCurrentProcess`, `TerminateProcess`, `GetSystemTimeAsFileTime` (kernel32) and `BCryptGenRandom` (bcrypt; Windows 7+). macOS imports five from libSystem and nothing else: `mmap`, `munmap`, `abort`, `arc4random_buf`, `time` (the supported API, not raw BSD syscalls). No msvcrt, no libc beyond that.
* **macOS is x86-64 only because `kcs` is: it has no arm64 userland target.** The dylib loads into Intel Mac processes and into x86-64 processes under Rosetta 2 (e.g. `arch -x86_64 python3`, or C built with `cc -arch x86_64`). A native arm64 process cannot load it. Supporting Apple Silicon natively needs an arm64 Mach-O backend in `kcs` itself.
* **Neither Windows nor macOS has been run on the real OS.** `ktls.dll` is loaded by a miniature PE loader and `ktls.dylib` by a miniature dyld (`tests/pe_loader.h`, `tests/macho_loader.h`) on Linux; each OS API is a strict shim (exact flags, 16-byte stack alignment checked at every call, 32-bit results returned with garbage in the upper half of rax, region sizes tracked, unknown imports refused). The full handshake/bulk loopback (3 cipher suites), the OS clock, OS randomness, large-block alloc/free with leak check, 40-connection lifecycle and out-of-memory aborts pass for both at `-O1` and `-O2`, and the exported and imported symbols are audited. That is the same level of evidence as kcc's own Windows/macOS output. Before relying on either, run `examples/loopback.c` on the real OS (MinGW on Windows; `cc -arch x86_64 -I include examples/loopback.c` on a Mac).

</details>

<details open>
<summary><img src="assets/icons/wrench.svg" width="22" align="absmiddle"> <b>Linking and encodings</b></summary>
<br>

* `kcs` shared objects have no section headers, so `ld` / `gcc -lktls` cannot link them: use `ktls_dl.h` (dlopen) or `make obj`.
* Ed25519 verification rejects non-canonical S but, like TweetNaCl, does not reject non-canonical encodings of the public key / R point.

</details>

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/folder.svg" width="30" align="absmiddle"> Layout

| File | Role |
|---|---|
| `src/ktls.kc` | the exported C API (the 44 `kt_*` functions) |
| `src/tls.kc` | handshake and record layer |
| `src/x509.kc`, `der.kc`, `pkverify.kc`, `bn.kc` | certificates and RSA/ECDSA |
| `src/curve25519.kc` · `chachapoly.kc` · `aes.kc` · `sha2.kc` · `hmac.kc` | primitives |
| `src/heap.kc` | private allocator |
| `src/consts.kc` | generated by `tools/gen_consts.py` (constants are derived and cross-checked, never typed in) |
| `include/ktls.h` | hand-written C header, documented in [API.md](API.md) |
| `include/ktls_dl.h` | generated from `ktls.h` by `tools/gen_dl.py` |
| `examples/` | `loopback.c`, `tls_client.c`, `kc/hash.kc`, and `pki/` (**TEST-ONLY** keys) |
| `tests/` | the whole suite; `pe_loader.h` / `win_*.c` test Windows, `macho_loader.h` / `mac_*.c` test macOS, `plat_misc.h` is the check list both share |
| `assets/` | the SVG banners, icons and animated diagrams used by this README and API.md |

`heap.kc`, `rng.kc` and `tls.kc` hold the only OS-specific code (`#ifdef __WINDOWS__` / `__MACOS__`).

<p align="center">
  <img src="assets/divider.svg" width="100%" alt=""><br>
  <sub>KTLS 1.2.0 · TLS 1.3 · written in KingCobra · see <a href="API.md">API.md</a> for the full reference</sub>
</p>
