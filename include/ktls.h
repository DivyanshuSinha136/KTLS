/*
 * ktls.h -- C interface of KTLS, a TLS 1.3 library written in KingCobra and compiled by kcs.
 *
 * Linking: kcs-built shared objects carry no section headers, so `gcc -lktls` cannot link them;
 *   - load at run time:  include "ktls_dl.h" (dlopen on Linux/macOS, LoadLibrary on Windows; no link step), or
 *   - link statically:   `make obj` -> build/libktls.o, then `gcc app.c build/libktls.o` (Linux only).
 * Windows: build/ktls.dll (`make win`, or `kcs build --release` on Windows) exports the same kt_* names (x64 only).
 * macOS:   build/ktls.dylib (`make mac`) -- x86-64 only (Intel Macs, or x86-64 processes under Rosetta 2).
 *
 * Every integer argument/result is a 64-bit `kt_int` (the KingCobra `int`; `long long`, which is the same as `long` on
 * Linux but NOT on Windows, where `long` has 32 bits). Pass 64-bit values, not `int`,
 * or the upper halves of stack-passed arguments are garbage (this matters from ctypes/FFI).
 * Pointers are plain byte pointers. NOT thread-safe: use one thread, or serialize all calls.
 *
 * The engine is transport-agnostic ("sans-I/O"): you move bytes between the socket and the engine:
 *     n = recv(sock, buf, ...);   kt_conn_feed(conn, buf, n);     // ciphertext in
 *     while (kt_conn_pending(conn)) { n = kt_conn_take(conn, buf, sizeof buf); send(sock, buf, n); }
 *     m = kt_conn_read(conn, plain, sizeof plain);                 // application data out
 *     kt_conn_write(conn, data, len);  then drain pending bytes    // application data in
 */
#ifndef KTLS_H
#define KTLS_H
#ifdef __cplusplus
extern "C" {
#endif

typedef long long kt_int;          /* 64-bit integer used for every argument and result */
typedef struct kt_ctx  kt_ctx;     /* shared configuration: trust anchors, identity, ALPN, flags */
typedef struct kt_conn kt_conn;    /* one TLS connection */

/* ---- context flags (kt_ctx_set_flags) ---- */
#define KT_INSECURE_NOVERIFY     1L  /* DANGEROUS: accept any peer certificate (tests only) */
#define KT_NO_HOSTNAME_CHECK     2L  /* validate the chain but skip the server-name check */
#define KT_REQUEST_CLIENT_CERT   4L  /* server: ask for a client certificate, accept none */
#define KT_REQUIRE_CLIENT_CERT   8L  /* server: ask for one and fail the handshake without it */

/* ---- cipher suites (kt_conn_cipher) ---- */
#define KT_TLS_AES_128_GCM_SHA256        0x1301L
#define KT_TLS_AES_256_GCM_SHA384        0x1302L
#define KT_TLS_CHACHA20_POLY1305_SHA256  0x1303L

/* ---- connection states (kt_conn_state) ---- */
#define KT_STATE_HANDSHAKE 1L   /* any value < 20 */
#define KT_STATE_CONNECTED 20L
#define KT_STATE_CLOSED    21L  /* peer sent close_notify */
#define KT_STATE_FAILED    22L  /* see kt_conn_error / kt_conn_verify_result */

/* ---- certificate verification results (kt_conn_verify_result) ---- */
#define KT_X_OK          0L
#define KT_X_PARSE       1L
#define KT_X_EXPIRED     2L
#define KT_X_NOT_YET     3L
#define KT_X_UNTRUSTED   4L   /* no path to a trust anchor */
#define KT_X_HOSTNAME    5L
#define KT_X_BADSIG      6L
#define KT_X_NOT_CA      7L
#define KT_X_PATHLEN     8L
#define KT_X_UNSUPPORTED 9L
#define KT_X_KEYUSAGE    10L
#define KT_X_CRITICAL    11L  /* unknown critical extension */
#define KT_X_EMPTY       12L

/* kt_conn_error(): a TLS alert description we sent (e.g. 42 bad_certificate, 51 decrypt_error, 20 bad_record_mac),
 * or 0x100|alert when the PEER sent a fatal alert. 0 = no error. */

const char *kt_version(void);

/* ---------------------------------------------------------------- TLS ---- */
kt_ctx *kt_ctx_new(void);
void    kt_ctx_free(kt_ctx *c);
kt_int    kt_ctx_add_trust_der(kt_ctx *c, const unsigned char *der, kt_int len);        /* 1 ok, 0 unparsable */
kt_int    kt_ctx_add_trust_pem(kt_ctx *c, const unsigned char *pem, kt_int len);        /* number of certs added */
/* chain_pem: our certificate then intermediates (PEM). ed25519_seed: 32-byte private seed of the leaf key.
 * Returns the number of certificates, <= 0 on error (also when the key does not match the leaf). */
kt_int    kt_ctx_set_identity(kt_ctx *c, const unsigned char *chain_pem, kt_int len, const unsigned char *ed25519_seed);
kt_int    kt_ctx_set_alpn(kt_ctx *c, const unsigned char *protos, kt_int len);         /* wire format: len-prefixed names */
void    kt_ctx_set_flags(kt_ctx *c, kt_int flags);
/* bitmask of enabled suites: 1 = AES-128-GCM, 2 = AES-256-GCM, 4 = ChaCha20-Poly1305; 0 = all */
void    kt_ctx_set_suites(kt_ctx *c, kt_int mask);
void    kt_ctx_set_time(kt_ctx *c, kt_int unix_time);                                  /* 0 = real clock */

/* host: server name for SNI and certificate checks (client). Use NULL,0 on servers. */
kt_conn *kt_conn_new(kt_ctx *c, kt_int is_server, const unsigned char *host, kt_int host_len);
void     kt_conn_free(kt_conn *t);
kt_int     kt_conn_start(kt_conn *t);                       /* client: queue the ClientHello */
kt_int     kt_conn_feed(kt_conn *t, const unsigned char *data, kt_int len);  /* 0 ok; <0 = -alert (connection failed) */
kt_int     kt_conn_pending(kt_conn *t);                     /* bytes waiting to be sent to the peer */
kt_int     kt_conn_take(kt_conn *t, unsigned char *out, kt_int cap);
kt_int     kt_conn_read(kt_conn *t, unsigned char *out, kt_int cap);   /* >0 bytes, 0 none yet, -1 peer closed, -2 failed */
kt_int     kt_conn_write(kt_conn *t, const unsigned char *data, kt_int len);  /* len, or -1 if not connected/closed */
kt_int     kt_conn_close(kt_conn *t);                       /* queue close_notify */
kt_int     kt_conn_key_update(kt_conn *t);                  /* rotate our send keys and ask the peer to rotate */
kt_int     kt_conn_handshake_done(kt_conn *t);
kt_int     kt_conn_state(kt_conn *t);
kt_int     kt_conn_error(kt_conn *t);
kt_int     kt_conn_verify_result(kt_conn *t);
kt_int     kt_conn_peer_closed(kt_conn *t);
kt_int     kt_conn_cipher(kt_conn *t);
kt_int     kt_conn_alpn(kt_conn *t, unsigned char *out, kt_int cap);   /* negotiated protocol length (0 = none) */
kt_int     kt_conn_sni(kt_conn *t, unsigned char *out, kt_int cap);    /* server: SNI the client sent */
kt_int     kt_conn_peer_cert(kt_conn *t, kt_int index, unsigned char *out, kt_int cap);  /* DER length; copies if cap suffices */

/* --------------------------------------------------------- primitives ---- */
kt_int kt_random(unsigned char *buf, kt_int n);                                   /* 1 ok */
void kt_sha256(const unsigned char *d, kt_int n, unsigned char out[32]);
void kt_sha384(const unsigned char *d, kt_int n, unsigned char out[48]);
void kt_sha512(const unsigned char *d, kt_int n, unsigned char out[64]);
kt_int kt_hmac(kt_int alg /*0=SHA-256,1=SHA-384,2=SHA-512*/, const unsigned char *key, kt_int klen, const unsigned char *msg, kt_int mlen, unsigned char *out);
kt_int kt_hkdf(kt_int alg, const unsigned char *salt, kt_int slen, const unsigned char *ikm, kt_int ilen, const unsigned char *info, kt_int infolen, unsigned char *okm, kt_int olen);
void kt_chacha20poly1305_seal(const unsigned char key[32], const unsigned char nonce[12], const unsigned char *aad, kt_int aadlen, const unsigned char *pt, kt_int len, unsigned char *out /* len+16 */);
kt_int kt_chacha20poly1305_open(const unsigned char key[32], const unsigned char nonce[12], const unsigned char *aad, kt_int aadlen, const unsigned char *ct /* incl. tag */, kt_int ctlen, unsigned char *out);  /* 1 ok, 0 forged */
kt_int kt_aesgcm_seal(const unsigned char *key, kt_int klen /*16|32*/, const unsigned char nonce[12], const unsigned char *aad, kt_int aadlen, const unsigned char *pt, kt_int len, unsigned char *out /* len+16 */);
kt_int kt_aesgcm_open(const unsigned char *key, kt_int klen, const unsigned char nonce[12], const unsigned char *aad, kt_int aadlen, const unsigned char *ct, kt_int ctlen, unsigned char *out);          /* 1 ok, 0 forged */
void kt_x25519(unsigned char out[32], const unsigned char scalar[32], const unsigned char point[32]);
void kt_x25519_base(unsigned char out[32], const unsigned char scalar[32]);
void kt_ed25519_pubkey(const unsigned char seed[32], unsigned char pk[32]);
void kt_ed25519_sign(const unsigned char seed[32], const unsigned char pk[32], const unsigned char *msg, kt_int n, unsigned char sig[64]);
kt_int kt_ed25519_verify(const unsigned char pk[32], const unsigned char *msg, kt_int n, const unsigned char sig[64]);  /* 1 valid */

#ifdef __cplusplus
}
#endif
#endif
