<p align="center">
  <img src="assets/api-banner.svg" alt="KTLS API Reference" width="100%">
</p>

<p align="center">
  <b>Every exported <code>kt_*</code> function, flag, state and error code of <a href="README.md">KTLS</a> 1.2.0.</b><br>
  <sub>The C ABI is declared in <a href="include/ktls.h"><code>include/ktls.h</code></a> and implemented in <a href="src/ktls.kc"><code>src/ktls.kc</code></a>. 44 functions, nothing else is exported.</sub>
</p>

<p align="center">
  <a href="#-conventions"><img src="assets/icons/info.svg" width="20" align="absmiddle"> Conventions</a> &nbsp;·&nbsp;
  <a href="#-at-a-glance"><img src="assets/icons/list.svg" width="20" align="absmiddle"> At a glance</a> &nbsp;·&nbsp;
  <a href="#-lifecycle"><img src="assets/icons/refresh.svg" width="20" align="absmiddle"> Lifecycle</a> &nbsp;·&nbsp;
  <a href="#-constants"><img src="assets/icons/sliders.svg" width="20" align="absmiddle"> Constants</a> &nbsp;·&nbsp;
  <a href="#-context-api"><img src="assets/icons/folder.svg" width="20" align="absmiddle"> Context</a> &nbsp;·&nbsp;
  <a href="#-connection-api"><img src="assets/icons/plug.svg" width="20" align="absmiddle"> Connection</a> &nbsp;·&nbsp;
  <a href="#-primitives"><img src="assets/icons/hash.svg" width="20" align="absmiddle"> Primitives</a> &nbsp;·&nbsp;
  <a href="#-loader-ktls_dlh"><img src="assets/icons/package.svg" width="20" align="absmiddle"> Loader</a> &nbsp;·&nbsp;
  <a href="#-using-ktls-from-other-languages"><img src="assets/icons/code.svg" width="20" align="absmiddle"> Languages</a> &nbsp;·&nbsp;
  <a href="#-gotchas"><img src="assets/icons/bug.svg" width="20" align="absmiddle"> Gotchas</a>
</p>

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/info.svg" width="30" align="absmiddle"> Conventions

<table>
<tr>
<td width="25%" valign="top"><img src="assets/icons/hash.svg" width="38"><br><b>64-bit integers</b><br><sub>Every integer argument and result is a <code>kt_int</code> (<code>long long</code>). From FFI use <code>c_longlong</code>.</sub></td>
<td width="25%" valign="top"><img src="assets/icons/code.svg" width="38"><br><b>Plain pointers</b><br><sub>Buffers are <code>unsigned char *</code>. The context and connection are opaque pointers: <code>kt_ctx *</code> and <code>kt_conn *</code>.</sub></td>
<td width="25%" valign="top"><img src="assets/icons/warning.svg" width="38"><br><b>Not thread-safe</b><br><sub>Use one thread, or serialize every call into the library.</sub></td>
<td width="25%" valign="top"><img src="assets/icons/swap.svg" width="38"><br><b>Sans-I/O</b><br><sub>The library never opens a socket. You feed it received bytes and send the bytes it hands back.</sub></td>
</tr>
</table>

| Topic | Rule |
|---|---|
| **Types** | `typedef long long kt_int;` · `kt_ctx` = shared configuration · `kt_conn` = one TLS connection |
| **Header** | `include/ktls.h` is hand-written; `include/ktls_dl.h` is generated from it (`make header`) |
| **Ownership** | You free what you create: `kt_conn_free` for every `kt_conn_new`, `kt_ctx_free` for every `kt_ctx_new` |
| **Lifetime** | A connection keeps a pointer to its context. Keep the context alive until every connection made from it is freed |
| **Memory** | The library has its own private allocator (`heap.kc`); it never calls `malloc` |
| **Return values** | Most functions return `0`/`1`/a length on success and a negative number on failure; each entry below lists exactly what it returns |
| **Linking** | `kcs` shared objects have no section headers, so `-lktls` does not work. Load with [`ktls_dl.h`](#-loader-ktls_dlh) or link `build/libktls.o` (`make obj`) |

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/list.svg" width="30" align="absmiddle"> At a glance

<table>
<tr>
<td width="50%" valign="top">

**<img src="assets/icons/folder.svg" width="20" align="absmiddle"> Context** (9)

| Function | Purpose |
|---|---|
| [`kt_ctx_new`](#kt_ctx_new) | create a context |
| [`kt_ctx_free`](#kt_ctx_free) | destroy it |
| [`kt_ctx_add_trust_der`](#kt_ctx_add_trust_der) | trust one DER certificate |
| [`kt_ctx_add_trust_pem`](#kt_ctx_add_trust_pem) | trust every cert in a PEM bundle |
| [`kt_ctx_set_identity`](#kt_ctx_set_identity) | our certificate chain and Ed25519 key |
| [`kt_ctx_set_alpn`](#kt_ctx_set_alpn) | ALPN protocol list |
| [`kt_ctx_set_flags`](#kt_ctx_set_flags) | verification and client-cert flags |
| [`kt_ctx_set_suites`](#kt_ctx_set_suites) | enable cipher suites |
| [`kt_ctx_set_time`](#kt_ctx_set_time) | override the clock |

**<img src="assets/icons/tag.svg" width="20" align="absmiddle"> Version** (1)

| Function | Purpose |
|---|---|
| [`kt_version`](#kt_version) | version string |

</td>
<td width="50%" valign="top">

**<img src="assets/icons/plug.svg" width="20" align="absmiddle"> Connection** (19)

| Function | Purpose |
|---|---|
| [`kt_conn_new`](#kt_conn_new) | create a client or server connection |
| [`kt_conn_free`](#kt_conn_free) | destroy it |
| [`kt_conn_start`](#kt_conn_start) | client: queue ClientHello |
| [`kt_conn_feed`](#kt_conn_feed) | ciphertext in |
| [`kt_conn_pending`](#kt_conn_pending) | bytes waiting to be sent |
| [`kt_conn_take`](#kt_conn_take) | ciphertext out |
| [`kt_conn_read`](#kt_conn_read) | plaintext out |
| [`kt_conn_write`](#kt_conn_write) | plaintext in |
| [`kt_conn_close`](#kt_conn_close) | queue close_notify |
| [`kt_conn_key_update`](#kt_conn_key_update) | rotate send keys |
| [`kt_conn_handshake_done`](#kt_conn_handshake_done) | handshake finished? |
| [`kt_conn_state`](#kt_conn_state) | current state |
| [`kt_conn_error`](#kt_conn_error) | alert code |
| [`kt_conn_verify_result`](#kt_conn_verify_result) | certificate check result |
| [`kt_conn_peer_closed`](#kt_conn_peer_closed) | peer sent close_notify? |
| [`kt_conn_cipher`](#kt_conn_cipher) | negotiated suite |
| [`kt_conn_alpn`](#kt_conn_alpn) | negotiated protocol |
| [`kt_conn_sni`](#kt_conn_sni) | server: requested name |
| [`kt_conn_peer_cert`](#kt_conn_peer_cert) | peer certificate (DER) |

</td>
</tr>
</table>

**<img src="assets/icons/hash.svg" width="20" align="absmiddle"> Primitives** (15): [`kt_random`](#kt_random) · [`kt_sha256`](#kt_sha256-kt_sha384-kt_sha512) · [`kt_sha384`](#kt_sha256-kt_sha384-kt_sha512) · [`kt_sha512`](#kt_sha256-kt_sha384-kt_sha512) · [`kt_hmac`](#kt_hmac) · [`kt_hkdf`](#kt_hkdf) · [`kt_chacha20poly1305_seal`](#kt_chacha20poly1305_seal) · [`kt_chacha20poly1305_open`](#kt_chacha20poly1305_open) · [`kt_aesgcm_seal`](#kt_aesgcm_seal) · [`kt_aesgcm_open`](#kt_aesgcm_open) · [`kt_x25519`](#kt_x25519-kt_x25519_base) · [`kt_x25519_base`](#kt_x25519-kt_x25519_base) · [`kt_ed25519_pubkey`](#kt_ed25519_pubkey) · [`kt_ed25519_sign`](#kt_ed25519_sign) · [`kt_ed25519_verify`](#kt_ed25519_verify)

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/refresh.svg" width="30" align="absmiddle"> Lifecycle

A connection is a small state machine. Read it with [`kt_conn_state`](#kt_conn_state); once it reaches **FAILED** it never recovers.

<p align="center"><img src="assets/state-machine.svg" alt="Connection states: handshake, connected, closed, failed" width="100%"></p>

### <img src="assets/icons/swap.svg" width="24" align="absmiddle"> The byte-moving loop

<p align="center"><img src="assets/sans-io.svg" alt="Sans-I/O data flow" width="100%"></p>

The whole API reduces to four calls around your socket:

```c
n = recv(sock, buf, sizeof buf, 0);   kt_conn_feed(conn, buf, n);              // ciphertext in
while (kt_conn_pending(conn))         send(sock, buf, kt_conn_take(conn, buf, sizeof buf), 0);   // ciphertext out
m = kt_conn_read(conn, plain, sizeof plain);                                   // plaintext out
kt_conn_write(conn, data, len);       /* then drain pending bytes as above */  // plaintext in
```

### <img src="assets/icons/send.svg" width="24" align="absmiddle"> Client, step by step

```c
#include "ktls_dl.h"
ktls_api K;
if (!ktls_open(&K, "./libktls.so")) return 1;

kt_ctx *ctx = K.ctx_new();
K.ctx_add_trust_pem(ctx, ca_pem, ca_len);                    // 1. who do we trust
kt_conn *c = K.conn_new(ctx, 0, (const unsigned char *)"example.org", 11);   // 2. client; SNI + name check
K.conn_start(c);                                             // 3. queue ClientHello

unsigned char buf[16384];
for (;;) {
    while (K.conn_pending(c) > 0) {                          // 4. send whatever the engine produced
        kt_int n = K.conn_take(c, buf, sizeof buf);
        send_all(sock, buf, n);
    }
    if (K.conn_handshake_done(c)) break;                     // 5. done?
    kt_int n = recv(sock, buf, sizeof buf, 0);
    if (n <= 0) return 1;
    if (K.conn_feed(c, buf, n) < 0) {                        // 6. feed what arrived; < 0 = failed
        fprintf(stderr, "alert %lld, certificate check %lld\n",
                (long long)K.conn_error(c), (long long)K.conn_verify_result(c));
        return 1;
    }
}
K.conn_write(c, (const unsigned char *)"hello", 5);          // 7. application data
/* ... take/send, then feed/read ... */
K.conn_close(c);                                             // 8. queue close_notify, send it
K.conn_free(c); K.ctx_free(ctx);
```

### <img src="assets/icons/shield.svg" width="24" align="absmiddle"> Server and in-process loopback

A server needs an identity: a PEM chain (leaf first) and the 32-byte Ed25519 seed of the leaf key. This is the pattern used by [`examples/loopback.c`](examples/loopback.c), with client and server engines in one process:

```c
kt_ctx *cc = K.ctx_new(), *sc = K.ctx_new();
K.ctx_add_trust_pem(cc, root_pem, root_len);
K.ctx_set_identity(sc, chain_pem, chain_len, seed32);        // > 0 = number of certificates

kt_conn *c = K.conn_new(cc, 0, (const unsigned char *)"localhost", 9);
kt_conn *s = K.conn_new(sc, 1, NULL, 0);                     // server: no host
K.conn_start(c);

while (!(K.conn_handshake_done(c) && K.conn_handshake_done(s))) {
    pump(c, s);     // take from c, feed to s
    pump(s, c);     // take from s, feed to c
}
```

`pump` is the four-line helper from the loop above: `while (pending(from)) { n = take(from, buf, cap); feed(to, buf, n); }`, returning early if `feed` returns a negative value.

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/sliders.svg" width="30" align="absmiddle"> Constants

### <img src="assets/icons/shield.svg" width="24" align="absmiddle"> Context flags: `kt_ctx_set_flags`

OR them together.

| Constant | Value | Meaning |
|---|:-:|---|
| `KT_INSECURE_NOVERIFY` | `1` | **DANGEROUS.** Accept any peer certificate. Tests only |
| `KT_NO_HOSTNAME_CHECK` | `2` | Validate the chain but skip the server-name check |
| `KT_REQUEST_CLIENT_CERT` | `4` | Server: ask for a client certificate, accept none |
| `KT_REQUIRE_CLIENT_CERT` | `8` | Server: ask for one and fail the handshake without it |

### <img src="assets/icons/lock.svg" width="24" align="absmiddle"> Cipher suites

| Constant | Value (`kt_conn_cipher`) | Bit in `kt_ctx_set_suites` mask |
|---|:-:|:-:|
| `KT_TLS_AES_128_GCM_SHA256` | `0x1301` | `1` |
| `KT_TLS_AES_256_GCM_SHA384` | `0x1302` | `2` |
| `KT_TLS_CHACHA20_POLY1305_SHA256` | `0x1303` | `4` |

A mask of `0` enables all three. Prefer ChaCha20-Poly1305 (`4`) on shared hardware: the AES implementation uses a table S-box.

### <img src="assets/icons/activity.svg" width="24" align="absmiddle"> Connection states: `kt_conn_state`

| Constant | Value | Meaning |
|---|:-:|---|
| `KT_STATE_HANDSHAKE` | `1` (any value `< 20`) | handshake in progress |
| `KT_STATE_CONNECTED` | `20` | handshake finished, application data may flow |
| `KT_STATE_CLOSED` | `21` | the peer sent `close_notify` |
| `KT_STATE_FAILED` | `22` | fatal error: see `kt_conn_error` and `kt_conn_verify_result` |

Test for "still handshaking" with `state < 20`, not `state == 1`.

### <img src="assets/icons/cert.svg" width="24" align="absmiddle"> Certificate results: `kt_conn_verify_result`

| Constant | Value | Meaning |
|---|:-:|---|
| `KT_X_OK` | `0` | chain valid |
| `KT_X_PARSE` | `1` | certificate could not be parsed |
| `KT_X_EXPIRED` | `2` | past its validity period |
| `KT_X_NOT_YET` | `3` | not valid yet |
| `KT_X_UNTRUSTED` | `4` | no path to a trust anchor |
| `KT_X_HOSTNAME` | `5` | name does not match (SAN DNS or IPv4; **no CN fallback**) |
| `KT_X_BADSIG` | `6` | a signature in the chain is invalid |
| `KT_X_NOT_CA` | `7` | an issuer is not a CA |
| `KT_X_PATHLEN` | `8` | pathLenConstraint exceeded |
| `KT_X_UNSUPPORTED` | `9` | unsupported key or signature type |
| `KT_X_KEYUSAGE` | `10` | keyUsage / extended key usage does not allow this use |
| `KT_X_CRITICAL` | `11` | unknown critical extension (this includes critical nameConstraints) |
| `KT_X_EMPTY` | `12` | no certificate was presented |

### <img src="assets/icons/alert.svg" width="24" align="absmiddle"> Alerts: `kt_conn_error` and the negative return of `kt_conn_feed`

`kt_conn_error` is **the TLS alert description we sent**, or `0x100 | alert` when the **peer** sent a fatal alert. `0` means no error. `kt_conn_feed` returns `-error`.

| Code | Alert | Typical cause here |
|:-:|---|---|
| `10` | `unexpected_message` | bad record type or handshake message out of order |
| `20` | `bad_record_mac` | decryption failed or the record was tampered with |
| `22` | `record_overflow` | record longer than allowed |
| `40` | `handshake_failure` | no common parameters |
| `42` | `bad_certificate` | the peer's certificate failed validation |
| `45` | `certificate_expired` | expired certificate |
| `47` | `illegal_parameter` | invalid value in a handshake message |
| `48` | `unknown_ca` | chain does not reach a trust anchor |
| `50` | `decode_error` | malformed message |
| `51` | `decrypt_error` | signature or Finished check failed |
| `70` | `protocol_version` | peer does not speak TLS 1.3 |
| `80` | `internal_error` | for example the server has no identity configured, or the RNG failed |
| `109` | `missing_extension` | a mandatory extension is absent |
| `116` | `certificate_required` | `KT_REQUIRE_CLIENT_CERT` and the client sent none |
| `120` | `no_application_protocol` | ALPN lists do not overlap |

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/folder.svg" width="30" align="absmiddle"> Context API

A `kt_ctx` holds configuration shared by many connections: trust anchors, our own identity, ALPN protocols, flags, allowed suites and the clock. **Configure it completely before creating connections.**

---

### `kt_version`

```c
const char *kt_version(void);
```

Returns a static, NUL-terminated version string, currently `"KTLS 1.2.0 (TLS 1.3)"`. Do not free it.

---

### `kt_ctx_new`

```c
kt_ctx *kt_ctx_new(void);
```

Creates an empty context: no trust anchors, no identity, no ALPN, no flags, all cipher suites, real clock. Release it with [`kt_ctx_free`](#kt_ctx_free).

---

### `kt_ctx_free`

```c
void kt_ctx_free(kt_ctx *c);
```

Frees the context, its certificates and wipes the stored identity seed. `NULL` is accepted. Free every connection made from it first.

---

### `kt_ctx_add_trust_der`

```c
kt_int kt_ctx_add_trust_der(kt_ctx *c, const unsigned char *der, kt_int len);
```

Adds one DER-encoded certificate as a trust anchor (or a pinned certificate).

| Returns | Meaning |
|:-:|---|
| `1` | added |
| `0` | the certificate could not be parsed; nothing was added |

---

### `kt_ctx_add_trust_pem`

```c
kt_int kt_ctx_add_trust_pem(kt_ctx *c, const unsigned char *pem, kt_int len);
```

Adds every `CERTIFICATE` block found in a PEM buffer, for example `/etc/ssl/certs/ca-certificates.crt`. Blocks that do not parse are skipped.

**Returns** the number of certificates added (`0` if none).

---

### `kt_ctx_set_identity`

```c
kt_int kt_ctx_set_identity(kt_ctx *c, const unsigned char *chain_pem, kt_int len,
                           const unsigned char *ed25519_seed);
```

Sets **our** identity, needed by a server and by a client that must present a certificate (mutual TLS).

| Parameter | Meaning |
|---|---|
| `chain_pem` | our certificate first, then any intermediates, as PEM |
| `ed25519_seed` | the 32-byte private seed of the **leaf** key |

| Returns | Meaning |
|:-:|---|
| `n > 0` | number of certificates loaded; the key matches the leaf |
| `0` | no certificate could be parsed from the PEM |
| `-1` | the seed does not match the leaf certificate's public key (the leaf must hold an Ed25519 key) |

Identity keys are **Ed25519 only**. Call this once per context: the chain is appended to, not replaced.

---

### `kt_ctx_set_alpn`

```c
kt_int kt_ctx_set_alpn(kt_ctx *c, const unsigned char *protos, kt_int len);
```

Sets the ALPN protocol list in **wire format**: a sequence of `(length byte, name)` entries.

```c
static const unsigned char alpn[] = { 2,'h','2',  8,'h','t','t','p','/','1','.','1' };
K.ctx_set_alpn(ctx, alpn, sizeof alpn);
```

| Returns | Meaning |
|:-:|---|
| `0` | stored (replaces any earlier list) |
| `-1` | invalid: a zero-length name, entries that do not add up to `len`, or `len > 255` |

Client: the list is offered. Server: the first protocol **in the server's own order** that the client also offered is selected. If a client offered ALPN and nothing matches, the server fails with alert `120`. Read the outcome with [`kt_conn_alpn`](#kt_conn_alpn).

---

### `kt_ctx_set_flags`

```c
void kt_ctx_set_flags(kt_ctx *c, kt_int flags);
```

Sets the [context flags](#-context-flags-kt_ctx_set_flags) (OR-combined). The value replaces the previous one; it is not accumulated.

---

### `kt_ctx_set_suites`

```c
void kt_ctx_set_suites(kt_ctx *c, kt_int mask);
```

Bitmask of enabled suites: `1` = AES-128-GCM, `2` = AES-256-GCM, `4` = ChaCha20-Poly1305. `0` enables all.

```c
K.ctx_set_suites(ctx, 4);        // ChaCha20-Poly1305 only
```

---

### `kt_ctx_set_time`

```c
void kt_ctx_set_time(kt_ctx *c, kt_int unix_time);
```

Overrides the clock used for certificate validity checks, in Unix seconds. `0` (the default) uses the real clock. The bundled `examples/pki/` keys are valid from 2026-11-30, and the examples pin the clock with this call.

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/plug.svg" width="30" align="absmiddle"> Connection API

---

### `kt_conn_new`

```c
kt_conn *kt_conn_new(kt_ctx *c, kt_int is_server,
                     const unsigned char *host, kt_int host_len);
```

Creates one TLS connection.

| Parameter | Meaning |
|---|---|
| `c` | the configured context. **Must outlive the connection** |
| `is_server` | `0` = client, non-zero = server |
| `host`, `host_len` | client: the server name, used for SNI **and** the certificate name check. Servers pass `NULL, 0` |

A client starts in a handshake state; call [`kt_conn_start`](#kt_conn_start) to produce the ClientHello. A server waits for one from [`kt_conn_feed`](#kt_conn_feed).

---

### `kt_conn_free`

```c
void kt_conn_free(kt_conn *t);
```

Frees the connection and wipes its key material. `NULL` is accepted. Does not free the context.

---

### `kt_conn_start`

```c
kt_int kt_conn_start(kt_conn *t);
```

Client: generates the key share and queues the ClientHello (collect it with [`kt_conn_take`](#kt_conn_take)). On a server this does nothing and returns `0`.

| Returns | Meaning |
|:-:|---|
| `0` | ok |
| `< 0` | failure, `-80` (`internal_error`) when the system random generator refused |

---

### `kt_conn_feed`

```c
kt_int kt_conn_feed(kt_conn *t, const unsigned char *data, kt_int len);
```

Hands **received ciphertext** to the engine. Any amount is fine: partial records are buffered, several records per call are processed, and `len = 0` is accepted. Anything the engine wants to send in reply becomes available through [`kt_conn_pending`](#kt_conn_pending) / [`kt_conn_take`](#kt_conn_take).

| Returns | Meaning |
|:-:|---|
| `0` | ok (decrypted application data is waiting for [`kt_conn_read`](#kt_conn_read), or more bytes are needed) |
| `-alert` | the connection **failed**. For example `-42` is `bad_certificate`; the matching alert has already been queued for sending |
| `-(0x100 \| alert)` | the **peer** sent a fatal alert |

After a failure every further `kt_conn_feed` returns the same negative value. A `close_notify` from the peer is **not** an error: it returns `0` and moves the state to `KT_STATE_CLOSED`.

> [!TIP]
> After a failure, still drain [`kt_conn_take`](#kt_conn_take): the alert we generated is sitting in the output queue, and sending it is polite.

---

### `kt_conn_pending`

```c
kt_int kt_conn_pending(kt_conn *t);
```

Number of ciphertext bytes queued for the peer. Call it after **every** `feed`, `write`, `close` and `key_update`.

---

### `kt_conn_take`

```c
kt_int kt_conn_take(kt_conn *t, unsigned char *out, kt_int cap);
```

Moves up to `cap` queued ciphertext bytes into `out` and removes them from the queue. **Returns** the number of bytes copied (`0` if the queue is empty). Loop until `kt_conn_pending` is `0`.

---

### `kt_conn_read`

```c
kt_int kt_conn_read(kt_conn *t, unsigned char *out, kt_int cap);
```

Copies up to `cap` bytes of decrypted application data into `out`.

| Returns | Meaning |
|:-:|---|
| `n > 0` | bytes copied |
| `0` | nothing available yet |
| `-1` | the peer closed (`close_notify`) and all buffered data has been read |
| `-2` | the connection failed and nothing is buffered |

Buffered data is always returned before `-1` or `-2`, so call it in a loop until it stops returning positive values.

---

### `kt_conn_write`

```c
kt_int kt_conn_write(kt_conn *t, const unsigned char *data, kt_int len);
```

Encrypts application data. Large buffers are split into records of at most 16 384 bytes. The ciphertext is **queued**: send it with [`kt_conn_take`](#kt_conn_take). The library rotates the send keys by itself (KeyUpdate) well before 16 million records.

| Returns | Meaning |
|:-:|---|
| `len` | accepted and queued in full |
| `-1` | not connected yet, already failed, or [`kt_conn_close`](#kt_conn_close) was called |

---

### `kt_conn_close`

```c
kt_int kt_conn_close(kt_conn *t);
```

Queues a `close_notify` alert for the peer and blocks further writes. Always returns `0`. Calling it again does nothing. Send the queued bytes, then [`kt_conn_free`](#kt_conn_free).

---

### `kt_conn_key_update`

```c
kt_int kt_conn_key_update(kt_conn *t);
```

Rotates **our** send keys and asks the peer to rotate theirs. Optional: the engine already does this automatically, and honours the peer's requests.

| Returns | Meaning |
|:-:|---|
| `0` | KeyUpdate queued (send it) |
| `-1` | the connection is not in `KT_STATE_CONNECTED` |

---

### `kt_conn_handshake_done`

```c
kt_int kt_conn_handshake_done(kt_conn *t);
```

**Returns** `1` when the state is `KT_STATE_CONNECTED`, otherwise `0` (including after the peer closed or the connection failed).

---

### `kt_conn_state`

```c
kt_int kt_conn_state(kt_conn *t);
```

Returns the current [state](#-connection-states-kt_conn_state): `< 20` handshaking, `20` connected, `21` closed, `22` failed.

---

### `kt_conn_error`

```c
kt_int kt_conn_error(kt_conn *t);
```

Returns the [alert code](#-alerts-kt_conn_error-and-the-negative-return-of-kt_conn_feed): the alert **we sent**, or `0x100 | alert` if the **peer** sent a fatal alert. `0` = no error.

---

### `kt_conn_verify_result`

```c
kt_int kt_conn_verify_result(kt_conn *t);
```

Returns the [certificate verification result](#-certificate-results-kt_conn_verify_result), `KT_X_OK` (`0`) when the peer's chain was accepted. Use it together with `kt_conn_error` to explain a failed handshake: error `42` plus `KT_X_HOSTNAME` means the certificate was fine but named a different host.

---

### `kt_conn_peer_closed`

```c
kt_int kt_conn_peer_closed(kt_conn *t);
```

**Returns** `1` once the peer's `close_notify` has been received, otherwise `0`.

---

### `kt_conn_cipher`

```c
kt_int kt_conn_cipher(kt_conn *t);
```

Returns the negotiated suite: `0x1301`, `0x1302` or `0x1303`. Only meaningful once the handshake has progressed past ServerHello.

---

### `kt_conn_alpn`

```c
kt_int kt_conn_alpn(kt_conn *t, unsigned char *out, kt_int cap);
```

Copies the negotiated ALPN protocol name into `out` (not NUL-terminated) and **returns its length**. Returns `0` when no protocol was negotiated **or `cap` is too small**, so pass a buffer of at least 255 bytes if you are unsure.

---

### `kt_conn_sni`

```c
kt_int kt_conn_sni(kt_conn *t, unsigned char *out, kt_int cap);
```

Server: copies the server name the client asked for (SNI) into `out` and returns its length. Returns `0` if the client sent none or `cap` is too small. Use it to pick a context or certificate for a virtual host.

---

### `kt_conn_peer_cert`

```c
kt_int kt_conn_peer_cert(kt_conn *t, kt_int index, unsigned char *out, kt_int cap);
```

Returns the **DER length** of the peer's certificate number `index` (`0` = leaf, then intermediates in the order received). The bytes are copied to `out` only if `cap` is at least that length, so a first call with `cap = 0` is a safe way to ask for the size.

| Returns | Meaning |
|:-:|---|
| `len > 0` | DER length (copied if `cap >= len`) |
| `-1` | no certificate at that index, for example a server that received no client certificate |

```c
kt_int n = K.conn_peer_cert(c, 0, NULL, 0);          // size query
unsigned char *der = malloc(n);
K.conn_peer_cert(c, 0, der, n);                      // copy
```

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/hash.svg" width="30" align="absmiddle"> Primitives

The building blocks KTLS itself uses, exported for direct use. All are plain, stateless calls with caller-provided output buffers.

### <img src="assets/icons/zap.svg" width="24" align="absmiddle"> Randomness and hashing

---

### `kt_random`

```c
kt_int kt_random(unsigned char *buf, kt_int n);
```

Fills `buf` with `n` bytes from the operating system's CSPRNG (`getrandom` on Linux, `BCryptGenRandom` on Windows, `arc4random_buf` on macOS). **Returns** `1` on success, `0` if the system refused.

---

### `kt_sha256`, `kt_sha384`, `kt_sha512`

```c
void kt_sha256(const unsigned char *d, kt_int n, unsigned char out[32]);
void kt_sha384(const unsigned char *d, kt_int n, unsigned char out[48]);
void kt_sha512(const unsigned char *d, kt_int n, unsigned char out[64]);
```

One-shot hashes of `n` bytes at `d`. The output buffer must hold 32, 48 or 64 bytes.

```c
unsigned char h[32];
K.sha256((const unsigned char *)"abc", 3, h);   // ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

---

### `kt_hmac`

```c
kt_int kt_hmac(kt_int alg, const unsigned char *key, kt_int klen,
               const unsigned char *msg, kt_int mlen, unsigned char *out);
```

HMAC. `alg`: `0` = SHA-256 (32-byte output), `1` = SHA-384 (48), `2` = SHA-512 (64). **Returns** `0` on success, `-1` for an invalid `alg`.

---

### `kt_hkdf`

```c
kt_int kt_hkdf(kt_int alg, const unsigned char *salt, kt_int slen,
               const unsigned char *ikm, kt_int ilen,
               const unsigned char *info, kt_int infolen,
               unsigned char *okm, kt_int olen);
```

HKDF extract-and-expand (RFC 5869). `alg` as for `kt_hmac`; writes `olen` bytes to `okm`. **Returns** `0` on success, `-1` if `alg` is invalid or `olen` is negative or larger than `255 * hash length`.

### <img src="assets/icons/lock.svg" width="24" align="absmiddle"> Authenticated encryption (AEAD)

Both families use a **12-byte nonce** and append a **16-byte tag**: `out` receives `ciphertext || tag` (`len + 16` bytes). **Never reuse a nonce with the same key.**

---

### `kt_chacha20poly1305_seal`

```c
void kt_chacha20poly1305_seal(const unsigned char key[32], const unsigned char nonce[12],
                              const unsigned char *aad, kt_int aadlen,
                              const unsigned char *pt, kt_int len,
                              unsigned char *out /* len + 16 */);
```

ChaCha20-Poly1305 (RFC 8439) encryption.

---

### `kt_chacha20poly1305_open`

```c
kt_int kt_chacha20poly1305_open(const unsigned char key[32], const unsigned char nonce[12],
                                const unsigned char *aad, kt_int aadlen,
                                const unsigned char *ct, kt_int ctlen,
                                unsigned char *out);
```

Decrypts and authenticates. `ct` **includes the 16-byte tag** and `ctlen` counts it. `out` receives `ctlen - 16` bytes. **Returns** `1` if authentic, `0` if forged or corrupted (the contents of `out` must then be discarded).

---

### `kt_aesgcm_seal`

```c
kt_int kt_aesgcm_seal(const unsigned char *key, kt_int klen /* 16 | 32 */,
                      const unsigned char nonce[12],
                      const unsigned char *aad, kt_int aadlen,
                      const unsigned char *pt, kt_int len,
                      unsigned char *out /* len + 16 */);
```

AES-128-GCM (`klen = 16`) or AES-256-GCM (`klen = 32`). **Returns** `0` on success, `-1` for any other key length.

---

### `kt_aesgcm_open`

```c
kt_int kt_aesgcm_open(const unsigned char *key, kt_int klen,
                      const unsigned char nonce[12],
                      const unsigned char *aad, kt_int aadlen,
                      const unsigned char *ct, kt_int ctlen,
                      unsigned char *out);
```

AES-GCM decrypt and verify; `ct` includes the tag. **Returns** `1` if authentic, `0` if forged or the key length is not 16 or 32.

### <img src="assets/icons/key.svg" width="24" align="absmiddle"> Elliptic curves

---

### `kt_x25519`, `kt_x25519_base`

```c
void kt_x25519(unsigned char out[32], const unsigned char scalar[32], const unsigned char point[32]);
void kt_x25519_base(unsigned char out[32], const unsigned char scalar[32]);
```

X25519 (RFC 7748). `kt_x25519_base` computes the public key for a private scalar (the scalar times the base point); `kt_x25519` computes the shared secret with a peer's public point. Check for an all-zero shared secret yourself and reject it, as the TLS engine does.

```c
unsigned char a[32], A[32], b[32], B[32], s1[32], s2[32];
K.random(a, 32);  K.x25519_base(A, a);
K.random(b, 32);  K.x25519_base(B, b);
K.x25519(s1, a, B);  K.x25519(s2, b, A);     // s1 == s2
```

---

### `kt_ed25519_pubkey`

```c
void kt_ed25519_pubkey(const unsigned char seed[32], unsigned char pk[32]);
```

Derives the 32-byte public key from a 32-byte private seed (RFC 8032).

---

### `kt_ed25519_sign`

```c
void kt_ed25519_sign(const unsigned char seed[32], const unsigned char pk[32],
                     const unsigned char *msg, kt_int n, unsigned char sig[64]);
```

Signs `n` bytes. You pass both the seed **and** its public key `pk` (from `kt_ed25519_pubkey`). Signatures are deterministic and byte-identical to other RFC 8032 implementations.

---

### `kt_ed25519_verify`

```c
kt_int kt_ed25519_verify(const unsigned char pk[32], const unsigned char *msg, kt_int n,
                         const unsigned char sig[64]);
```

**Returns** `1` if the signature is valid, `0` otherwise. Non-canonical `S` values are rejected. Like TweetNaCl, non-canonical encodings of the public key or of `R` are **not** rejected.

```c
unsigned char seed[32], pk[32], sig[64];
K.random(seed, 32);
K.ed25519_pubkey(seed, pk);
K.ed25519_sign(seed, pk, msg, msg_len, sig);
int ok = (int)K.ed25519_verify(pk, msg, msg_len, sig);   // 1
```

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/package.svg" width="30" align="absmiddle"> Loader: `ktls_dl.h`

`include/ktls_dl.h` is **generated** from `ktls.h` by `tools/gen_dl.py` (`make header`): do not edit it. It loads the library at run time (`dlopen` on Linux/macOS, `LoadLibraryA` on Windows) and gathers every export in one struct, so no link step is needed.

```c
#include "ktls_dl.h"

ktls_api K;
if (!ktls_open(&K, "./libktls.so")) { /* file missing or an export is absent */ }

kt_ctx *ctx = K.ctx_new();          // every function: K.<name without the kt_ prefix>
```

| Item | Description |
|---|---|
| `ktls_api` | struct of function pointers, one per export; the field name is the function name without `kt_` (`K.conn_feed` = `kt_conn_feed`, `K.sha256`, `K.ed25519_verify`, ...) |
| `ktls_open(&K, path)` | loads the library and resolves **all 44** exports. Returns `1` on success, `0` if the file cannot be loaded or any symbol is missing |
| Paths | `"./libktls.so"` · `"ktls.dll"` · `"./ktls.dylib"` |
| `KTLS_LOAD(path)` / `KTLS_SYM(handle, name)` | define before including to supply your own loader |
| `KTLS_MS_ABI` | define to call a Windows DLL through a Linux test loader (`tests/pe_loader.h`) |
| Link flags | Linux: `-ldl` · macOS: none · Windows (MinGW): none, `-lws2_32` for sockets |

**Static alternative (Linux):** `make obj`, then `gcc app.c build/libktls.o` and include `ktls.h` instead. The functions are then called by their `kt_*` names directly.

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/code.svg" width="30" align="absmiddle"> Using KTLS from other languages

### <img src="assets/icons/terminal.svg" width="24" align="absmiddle"> KingCobra

```text
import "ktls.kc";               // after `kcs install`; compiles the whole library into your program

fn main() -> int {
    var out: u8[32];
    kt_sha256("abc", 3, &out[0]);
    println(kt_version());
    return 0;
}
```

Every `kt_*` function is an ordinary function. The 64-bit integer rules are the same. See [`examples/kc/hash.kc`](examples/kc/hash.kc).

### <img src="assets/icons/hash.svg" width="24" align="absmiddle"> Python (`ctypes`)

Every integer must be passed as `c_long` (`c_longlong` on Windows). The helper in [`tests/kt.py`](tests/kt.py) wraps this for the test suite. A minimal version:

```python
import ctypes
L = ctypes.c_longlong
lib = ctypes.CDLL("./build/libktls.so")

lib.kt_conn_new.restype = ctypes.c_void_p
lib.kt_conn_new.argtypes = [ctypes.c_void_p, L, ctypes.c_char_p, L]
lib.kt_conn_feed.restype = L
lib.kt_conn_feed.argtypes = [ctypes.c_void_p, ctypes.c_char_p, L]
lib.kt_conn_take.restype = L
lib.kt_conn_take.argtypes = [ctypes.c_void_p, ctypes.c_void_p, L]
```

Set `restype` explicitly for every function that returns a pointer or an integer: the default `c_int` truncates both.

<img src="assets/divider.svg" width="100%" alt="">

## <img src="assets/icons/bug.svg" width="30" align="absmiddle"> Gotchas

<table>
<tr>
<td width="50%" valign="top">

<img src="assets/icons/hash.svg" width="28" align="absmiddle"> **Pass 64-bit integers.** A C `int` argument leaves garbage in the upper half of stack-passed values. Use `kt_int` in C and `c_long`/`c_longlong` from FFI.

<img src="assets/icons/refresh.svg" width="28" align="absmiddle"> **Drain after every call.** `feed`, `write`, `close` and `key_update` can all queue bytes. Loop on `kt_conn_pending` / `kt_conn_take` each time, or your peer will stall.

<img src="assets/icons/layers.svg" width="28" align="absmiddle"> **The context outlives its connections.** Free connections first, then the context.

</td>
<td width="50%" valign="top">

<img src="assets/icons/cert.svg" width="28" align="absmiddle"> **Servers need an identity, and it is Ed25519.** Without [`kt_ctx_set_identity`](#kt_ctx_set_identity) a server fails the handshake with alert `80`. RSA and ECDSA keys can be *verified* but not used to sign.

<img src="assets/icons/globe.svg" width="28" align="absmiddle"> **Names come from SAN only.** There is no CN fallback and no IPv6 SAN matching. Pass the DNS name (or IPv4 address) you expect as `host`.

<img src="assets/icons/warning.svg" width="28" align="absmiddle"> **Never ship `KT_INSECURE_NOVERIFY`.** It disables certificate validation entirely.

</td>
</tr>
</table>

> [!WARNING]
> KTLS has not been independently audited. See [Limits and honest caveats](README.md#-limits-and-honest-caveats) in the README before relying on it.

<p align="center">
  <img src="assets/divider.svg" width="100%" alt=""><br>
  <sub>KTLS 1.2.0 · <a href="README.md">README</a> · <a href="include/ktls.h">ktls.h</a> · <a href="include/ktls_dl.h">ktls_dl.h</a></sub>
</p>
