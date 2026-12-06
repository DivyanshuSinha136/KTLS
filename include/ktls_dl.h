/* ktls_dl.h -- GENERATED from ktls.h by tools/gen_dl.py (do not edit). Loads libktls.so (dlopen) or ktls.dll (LoadLibrary); no link step.
 * usage:  ktls_api k; if (!ktls_open(&k, "./libktls.so")) fail;  kt_conn *c = k.conn_new(ctx, 0, host, n);
 * Test hooks: define KTLS_LOAD(path) / KTLS_SYM(handle, name) before including to supply your own loader; define KTLS_MS_ABI
 * to call a Windows DLL through a Linux test loader (tests/pe_loader.h). */
#ifndef KTLS_DL_H
#define KTLS_DL_H
#include "ktls.h"
#if defined(KTLS_MS_ABI) && !defined(_WIN32)
#define KT_CALL __attribute__((ms_abi))
#else
#define KT_CALL
#endif
#ifndef KTLS_LOAD
#ifdef _WIN32
#include <windows.h>
#define KTLS_LOAD(path) ((void *)LoadLibraryA(path))
#define KTLS_SYM(h, name) ((void *)GetProcAddress((HMODULE)(h), name))
#else
#include <dlfcn.h>
#define KTLS_LOAD(path) dlopen(path, RTLD_NOW)
#define KTLS_SYM(h, name) dlsym(h, name)
#endif
#endif
typedef struct ktls_api {
    const char * (KT_CALL *version)(void);
    kt_ctx * (KT_CALL *ctx_new)(void);
    void (KT_CALL *ctx_free)(kt_ctx *c);
    kt_int (KT_CALL *ctx_add_trust_der)(kt_ctx *c, const unsigned char *der, kt_int len);
    kt_int (KT_CALL *ctx_add_trust_pem)(kt_ctx *c, const unsigned char *pem, kt_int len);
    kt_int (KT_CALL *ctx_set_identity)(kt_ctx *c, const unsigned char *chain_pem, kt_int len, const unsigned char *ed25519_seed);
    kt_int (KT_CALL *ctx_set_alpn)(kt_ctx *c, const unsigned char *protos, kt_int len);
    void (KT_CALL *ctx_set_flags)(kt_ctx *c, kt_int flags);
    void (KT_CALL *ctx_set_suites)(kt_ctx *c, kt_int mask);
    void (KT_CALL *ctx_set_time)(kt_ctx *c, kt_int unix_time);
    kt_conn * (KT_CALL *conn_new)(kt_ctx *c, kt_int is_server, const unsigned char *host, kt_int host_len);
    void (KT_CALL *conn_free)(kt_conn *t);
    kt_int (KT_CALL *conn_start)(kt_conn *t);
    kt_int (KT_CALL *conn_feed)(kt_conn *t, const unsigned char *data, kt_int len);
    kt_int (KT_CALL *conn_pending)(kt_conn *t);
    kt_int (KT_CALL *conn_take)(kt_conn *t, unsigned char *out, kt_int cap);
    kt_int (KT_CALL *conn_read)(kt_conn *t, unsigned char *out, kt_int cap);
    kt_int (KT_CALL *conn_write)(kt_conn *t, const unsigned char *data, kt_int len);
    kt_int (KT_CALL *conn_close)(kt_conn *t);
    kt_int (KT_CALL *conn_key_update)(kt_conn *t);
    kt_int (KT_CALL *conn_handshake_done)(kt_conn *t);
    kt_int (KT_CALL *conn_state)(kt_conn *t);
    kt_int (KT_CALL *conn_error)(kt_conn *t);
    kt_int (KT_CALL *conn_verify_result)(kt_conn *t);
    kt_int (KT_CALL *conn_peer_closed)(kt_conn *t);
    kt_int (KT_CALL *conn_cipher)(kt_conn *t);
    kt_int (KT_CALL *conn_alpn)(kt_conn *t, unsigned char *out, kt_int cap);
    kt_int (KT_CALL *conn_sni)(kt_conn *t, unsigned char *out, kt_int cap);
    kt_int (KT_CALL *conn_peer_cert)(kt_conn *t, kt_int index, unsigned char *out, kt_int cap);
    kt_int (KT_CALL *random)(unsigned char *buf, kt_int n);
    void (KT_CALL *sha256)(const unsigned char *d, kt_int n, unsigned char out[32]);
    void (KT_CALL *sha384)(const unsigned char *d, kt_int n, unsigned char out[48]);
    void (KT_CALL *sha512)(const unsigned char *d, kt_int n, unsigned char out[64]);
    kt_int (KT_CALL *hmac)(kt_int alg , const unsigned char *key, kt_int klen, const unsigned char *msg, kt_int mlen, unsigned char *out);
    kt_int (KT_CALL *hkdf)(kt_int alg, const unsigned char *salt, kt_int slen, const unsigned char *ikm, kt_int ilen, const unsigned char *info, kt_int infolen, unsigned char *okm, kt_int olen);
    void (KT_CALL *chacha20poly1305_seal)(const unsigned char key[32], const unsigned char nonce[12], const unsigned char *aad, kt_int aadlen, const unsigned char *pt, kt_int len, unsigned char *out);
    kt_int (KT_CALL *chacha20poly1305_open)(const unsigned char key[32], const unsigned char nonce[12], const unsigned char *aad, kt_int aadlen, const unsigned char *ct , kt_int ctlen, unsigned char *out);
    kt_int (KT_CALL *aesgcm_seal)(const unsigned char *key, kt_int klen , const unsigned char nonce[12], const unsigned char *aad, kt_int aadlen, const unsigned char *pt, kt_int len, unsigned char *out);
    kt_int (KT_CALL *aesgcm_open)(const unsigned char *key, kt_int klen, const unsigned char nonce[12], const unsigned char *aad, kt_int aadlen, const unsigned char *ct, kt_int ctlen, unsigned char *out);
    void (KT_CALL *x25519)(unsigned char out[32], const unsigned char scalar[32], const unsigned char point[32]);
    void (KT_CALL *x25519_base)(unsigned char out[32], const unsigned char scalar[32]);
    void (KT_CALL *ed25519_pubkey)(const unsigned char seed[32], unsigned char pk[32]);
    void (KT_CALL *ed25519_sign)(const unsigned char seed[32], const unsigned char pk[32], const unsigned char *msg, kt_int n, unsigned char sig[64]);
    kt_int (KT_CALL *ed25519_verify)(const unsigned char pk[32], const unsigned char *msg, kt_int n, const unsigned char sig[64]);
} ktls_api;
static inline int ktls_open(ktls_api *a, const char *path) {
    void *h = KTLS_LOAD(path);
    if (!h) return 0;
    *(void **)&a->version = KTLS_SYM(h, "kt_version"); if (!a->version) return 0;
    *(void **)&a->ctx_new = KTLS_SYM(h, "kt_ctx_new"); if (!a->ctx_new) return 0;
    *(void **)&a->ctx_free = KTLS_SYM(h, "kt_ctx_free"); if (!a->ctx_free) return 0;
    *(void **)&a->ctx_add_trust_der = KTLS_SYM(h, "kt_ctx_add_trust_der"); if (!a->ctx_add_trust_der) return 0;
    *(void **)&a->ctx_add_trust_pem = KTLS_SYM(h, "kt_ctx_add_trust_pem"); if (!a->ctx_add_trust_pem) return 0;
    *(void **)&a->ctx_set_identity = KTLS_SYM(h, "kt_ctx_set_identity"); if (!a->ctx_set_identity) return 0;
    *(void **)&a->ctx_set_alpn = KTLS_SYM(h, "kt_ctx_set_alpn"); if (!a->ctx_set_alpn) return 0;
    *(void **)&a->ctx_set_flags = KTLS_SYM(h, "kt_ctx_set_flags"); if (!a->ctx_set_flags) return 0;
    *(void **)&a->ctx_set_suites = KTLS_SYM(h, "kt_ctx_set_suites"); if (!a->ctx_set_suites) return 0;
    *(void **)&a->ctx_set_time = KTLS_SYM(h, "kt_ctx_set_time"); if (!a->ctx_set_time) return 0;
    *(void **)&a->conn_new = KTLS_SYM(h, "kt_conn_new"); if (!a->conn_new) return 0;
    *(void **)&a->conn_free = KTLS_SYM(h, "kt_conn_free"); if (!a->conn_free) return 0;
    *(void **)&a->conn_start = KTLS_SYM(h, "kt_conn_start"); if (!a->conn_start) return 0;
    *(void **)&a->conn_feed = KTLS_SYM(h, "kt_conn_feed"); if (!a->conn_feed) return 0;
    *(void **)&a->conn_pending = KTLS_SYM(h, "kt_conn_pending"); if (!a->conn_pending) return 0;
    *(void **)&a->conn_take = KTLS_SYM(h, "kt_conn_take"); if (!a->conn_take) return 0;
    *(void **)&a->conn_read = KTLS_SYM(h, "kt_conn_read"); if (!a->conn_read) return 0;
    *(void **)&a->conn_write = KTLS_SYM(h, "kt_conn_write"); if (!a->conn_write) return 0;
    *(void **)&a->conn_close = KTLS_SYM(h, "kt_conn_close"); if (!a->conn_close) return 0;
    *(void **)&a->conn_key_update = KTLS_SYM(h, "kt_conn_key_update"); if (!a->conn_key_update) return 0;
    *(void **)&a->conn_handshake_done = KTLS_SYM(h, "kt_conn_handshake_done"); if (!a->conn_handshake_done) return 0;
    *(void **)&a->conn_state = KTLS_SYM(h, "kt_conn_state"); if (!a->conn_state) return 0;
    *(void **)&a->conn_error = KTLS_SYM(h, "kt_conn_error"); if (!a->conn_error) return 0;
    *(void **)&a->conn_verify_result = KTLS_SYM(h, "kt_conn_verify_result"); if (!a->conn_verify_result) return 0;
    *(void **)&a->conn_peer_closed = KTLS_SYM(h, "kt_conn_peer_closed"); if (!a->conn_peer_closed) return 0;
    *(void **)&a->conn_cipher = KTLS_SYM(h, "kt_conn_cipher"); if (!a->conn_cipher) return 0;
    *(void **)&a->conn_alpn = KTLS_SYM(h, "kt_conn_alpn"); if (!a->conn_alpn) return 0;
    *(void **)&a->conn_sni = KTLS_SYM(h, "kt_conn_sni"); if (!a->conn_sni) return 0;
    *(void **)&a->conn_peer_cert = KTLS_SYM(h, "kt_conn_peer_cert"); if (!a->conn_peer_cert) return 0;
    *(void **)&a->random = KTLS_SYM(h, "kt_random"); if (!a->random) return 0;
    *(void **)&a->sha256 = KTLS_SYM(h, "kt_sha256"); if (!a->sha256) return 0;
    *(void **)&a->sha384 = KTLS_SYM(h, "kt_sha384"); if (!a->sha384) return 0;
    *(void **)&a->sha512 = KTLS_SYM(h, "kt_sha512"); if (!a->sha512) return 0;
    *(void **)&a->hmac = KTLS_SYM(h, "kt_hmac"); if (!a->hmac) return 0;
    *(void **)&a->hkdf = KTLS_SYM(h, "kt_hkdf"); if (!a->hkdf) return 0;
    *(void **)&a->chacha20poly1305_seal = KTLS_SYM(h, "kt_chacha20poly1305_seal"); if (!a->chacha20poly1305_seal) return 0;
    *(void **)&a->chacha20poly1305_open = KTLS_SYM(h, "kt_chacha20poly1305_open"); if (!a->chacha20poly1305_open) return 0;
    *(void **)&a->aesgcm_seal = KTLS_SYM(h, "kt_aesgcm_seal"); if (!a->aesgcm_seal) return 0;
    *(void **)&a->aesgcm_open = KTLS_SYM(h, "kt_aesgcm_open"); if (!a->aesgcm_open) return 0;
    *(void **)&a->x25519 = KTLS_SYM(h, "kt_x25519"); if (!a->x25519) return 0;
    *(void **)&a->x25519_base = KTLS_SYM(h, "kt_x25519_base"); if (!a->x25519_base) return 0;
    *(void **)&a->ed25519_pubkey = KTLS_SYM(h, "kt_ed25519_pubkey"); if (!a->ed25519_pubkey) return 0;
    *(void **)&a->ed25519_sign = KTLS_SYM(h, "kt_ed25519_sign"); if (!a->ed25519_sign) return 0;
    *(void **)&a->ed25519_verify = KTLS_SYM(h, "kt_ed25519_verify"); if (!a->ed25519_verify) return 0;
    return 1;
}
#endif
