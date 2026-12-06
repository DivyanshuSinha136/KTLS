/* plat_misc.h -- test body shared by win_misc.c and mac_misc.c: the parts of a non-Linux build that examples/loopback.c does not reach.
 * The including file sets up a loader and defines:  PLAT_NAME  PLAT_ALLOC_CALLS PLAT_FREE_CALLS PLAT_RANDOM_CALLS PLAT_TIME_CALLS
 * (counters of OS calls the library made)  PLAT_LIVE_LARGE() (live large-block mappings)  PLAT_FAIL_ALLOC (set to 1: the OS refuses
 * memory)  PLAT_ABORT_CODE (exit status of the platform's abort).  It checks:
 *   - known answers through the library (SHA-256, Ed25519 RFC 8032 test 1);
 *   - OS randomness: every length, distinct outputs, the OS call really made;
 *   - the OS clock: a handshake WITHOUT kt_ctx_set_time succeeds only if the clock conversion is right (the test certificates are valid
 *     from 2026-10-31 to 2036-11-27) and a context pinned to year 2001 is rejected;
 *   - large blocks (> 64 KiB): a 200 KB write arrives intact, and the mapping is released again;
 *   - connection lifecycles recycle memory; and out of memory ABORTS the process (never returns NULL into the library). */
#include "ktls_dl.h"
#include <sys/wait.h>
#include <unistd.h>

static ktls_api K;
static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } } while (0)
static unsigned char *slurp(const char *dir, const char *name, kt_int *n) {
    char p[512]; snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "rb"); if (!f) { perror(p); exit(2); }
    fseek(f, 0, SEEK_END); *n = ftell(f); rewind(f);
    unsigned char *b = malloc(*n + 1); if (fread(b, 1, *n, f) != (size_t)*n) exit(2); fclose(f); return b;
}
static kt_int pump(kt_conn *from, kt_conn *to) {
    static unsigned char buf[70000]; kt_int total = 0;
    while (K.conn_pending(from) > 0) { kt_int n = K.conn_take(from, buf, sizeof buf); total += n; if (K.conn_feed(to, buf, n) < 0) return -1; }
    return total;
}
/* handshake; time = 0 leaves the clock to the OS.  returns the client's verify result, or -1 if both sides connected */
static kt_int handshake(const char *dir, kt_int time, kt_conn **cout, kt_conn **vout) {
    kt_int rn, cn, sn;
    unsigned char *root = slurp(dir, "root.pem", &rn), *chain = slurp(dir, "chain.pem", &cn), *seed = slurp(dir, "server.seed", &sn);
    kt_ctx *cc = K.ctx_new(), *sc = K.ctx_new();
    K.ctx_add_trust_pem(cc, root, rn); K.ctx_set_identity(sc, chain, cn, seed);
    if (time) { K.ctx_set_time(cc, time); K.ctx_set_time(sc, time); }
    kt_conn *c = K.conn_new(cc, 0, (const unsigned char *)"localhost", 9), *v = K.conn_new(sc, 1, NULL, 0);
    K.conn_start(c);
    for (int i = 0; i < 10 && !(K.conn_handshake_done(c) && K.conn_handshake_done(v)); i++) if (pump(c, v) < 0 || pump(v, c) < 0) break;
    *cout = c; *vout = v; free(root); free(chain); free(seed);
    return (K.conn_handshake_done(c) && K.conn_handshake_done(v)) ? -1 : K.conn_verify_result(c);
}
static void hex(const unsigned char *b, int n, char *o) { for (int i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", b[i]); }

int main(int argc, char **argv) {
    if (argc < 3 || !ktls_open(&K, argv[1])) { fprintf(stderr, "usage: %s library pki-dir\n", argv[0]); return 2; }
    char h[130];
    unsigned char out[64]; K.sha256((const unsigned char *)"abc", 3, out); hex(out, 32, h);
    CHECK(!strcmp(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha256(abc)");
    static const unsigned char seed[32] = {0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60};
    K.ed25519_pubkey(seed, out); hex(out, 32, h);
    CHECK(!strcmp(h, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), "ed25519 public key (RFC 8032 test 1)");
    /* OS randomness */
    unsigned char r1[300], r2[300]; unsigned rc0 = PLAT_RANDOM_CALLS;
    CHECK(K.random(r1, 300) == 1 && K.random(r2, 300) == 1, "kt_random succeeds");
    CHECK(PLAT_RANDOM_CALLS > rc0, "kt_random reached the OS generator");
    CHECK(memcmp(r1, r2, 300) != 0, "kt_random: two outputs differ");
    int zero = 1; for (int i = 0; i < 300; i++) if (r1[i]) zero = 0; CHECK(!zero, "kt_random: not all zero");
    CHECK(K.random(r1, 0) == 1, "kt_random(0)");
    /* the OS clock */
    kt_conn *c, *v; kt_int r;
    r = handshake(argv[2], 0, &c, &v);
    CHECK(r == -1, "handshake with the OS clock succeeds");
    if (r != -1) printf("  verify result with OS clock: %lld\n", (long long)r);
    K.conn_free(c); K.conn_free(v);
    r = handshake(argv[2], 1000000000, &c, &v);               /* 2001: before the certificates' notBefore */
    CHECK(r == KT_X_NOT_YET, "year-2001 clock is rejected (certificate not yet valid)");
    K.conn_free(c); K.conn_free(v);
    /* large blocks */
    unsigned before_free = PLAT_FREE_CALLS;
    r = handshake(argv[2], 1796000000, &c, &v);
    CHECK(r == -1, "handshake");
    static unsigned char big[200000], got[200000]; memset(big, 0x5a, sizeof big);
    CHECK(K.conn_write(c, big, sizeof big) >= 0, "200 KB write");
    kt_int total = 0, n; pump(c, v);
    while ((n = K.conn_read(v, got + total, sizeof got - total)) > 0) total += n;
    CHECK(total == (kt_int)sizeof big && !memcmp(big, got, sizeof big), "200 KB arrives intact");
    K.conn_free(c); K.conn_free(v);
    CHECK(PLAT_FREE_CALLS > before_free, "a large block was released to the OS");
    CHECK(PLAT_LIVE_LARGE() == 0, "no large block is still mapped after everything was freed");
    /* lifecycle: blocks are recycled */
    unsigned a0 = PLAT_ALLOC_CALLS;
    for (int i = 0; i < 40; i++) { r = handshake(argv[2], 1796000000, &c, &v); CHECK(r == -1, "lifecycle handshake"); K.conn_free(c); K.conn_free(v); }
    CHECK(PLAT_ALLOC_CALLS - a0 < 40, "40 more connections need fewer than 40 new OS allocations");
    CHECK(PLAT_LIVE_LARGE() == 0, "no leaked large block after the lifecycle test");
    CHECK(PLAT_TIME_CALLS > 0, "the OS clock was actually consulted");
    /* out of memory must abort the process (in a child), not return NULL into the library */
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        kt_conn *cc, *vv; if (handshake(argv[2], 1796000000, &cc, &vv) != -1) _exit(70);
        PLAT_FAIL_ALLOC = 1;
        static unsigned char huge[3 << 20]; memset(huge, 1, sizeof huge);
        K.conn_write(cc, huge, sizeof huge);                  /* needs buffers > 64 KiB -> the OS is asked, refuses -> abort */
        _exit(71);                                            /* reached only if the library carried on after the OS said no */
    }
    int st = 0; waitpid(pid, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == PLAT_ABORT_CODE, "out of memory aborts the process (platform abort status)");
    if (!(WIFEXITED(st) && WEXITSTATUS(st) == PLAT_ABORT_CODE)) printf("  child status: %d (exited=%d)\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1, WIFEXITED(st));
    printf("%s calls: alloc x%u, free x%u, random x%u, time x%u\n", PLAT_NAME, PLAT_ALLOC_CALLS, PLAT_FREE_CALLS, PLAT_RANDOM_CALLS, PLAT_TIME_CALLS);
    printf("%s_misc: %s\n", PLAT_NAME, fails ? "FAILED" : "ok");
    return fails != 0;
}
