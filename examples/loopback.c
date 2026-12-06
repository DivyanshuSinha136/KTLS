/* loopback.c -- client and server engines in one process, bytes shuffled by hand (no sockets).
 *   Linux:    gcc -O2 -I include examples/loopback.c -o build/loopback -ldl && build/loopback build/libktls.so examples/pki
 *   macOS:    cc -arch x86_64 -O2 -I include examples/loopback.c -o build/loopback && build/loopback build/ktls.dylib examples/pki   (x86-64 only; not run on a real Mac)
 *   Windows:  gcc -O2 -I include examples\loopback.c -o build\loopback.exe && build\loopback.exe build\ktls.dll examples\pki   (MinGW; not run on real Windows)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "ktls_dl.h"

static ktls_api K;
static unsigned char *slurp(const char *dir, const char *name, kt_int *n) {
    char p[512]; snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "rb"); if (!f) { perror(p); exit(2); }
    fseek(f, 0, SEEK_END); *n = ftell(f); rewind(f);
    unsigned char *b = malloc(*n + 1); if (fread(b, 1, *n, f) != (size_t)*n) exit(2); fclose(f); return b;
}
/* move everything one side wants to send into the other side */
static kt_int pump(kt_conn *from, kt_conn *to) {
    unsigned char buf[20000]; kt_int total = 0;
    while (K.conn_pending(from) > 0) { kt_int n = K.conn_take(from, buf, sizeof buf); total += n; if (K.conn_feed(to, buf, n) < 0) return -1; }
    return total;
}
#ifdef _WIN32
#include <windows.h>
static double now(void) { LARGE_INTEGER f, c; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c); return (double)c.QuadPart / (double)f.QuadPart; }
#else
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
#endif

int main(int argc, char **argv) {
    if (argc < 3 || !ktls_open(&K, argv[1])) { fprintf(stderr, "usage: loopback libktls.so pki-dir\n"); return 2; }
    printf("%s\n", K.version());
    kt_int rn, cn, sn;
    unsigned char *root = slurp(argv[2], "root.pem", &rn), *chain = slurp(argv[2], "chain.pem", &cn), *seed = slurp(argv[2], "server.seed", &sn);
    struct { kt_int mask; const char *name; } suites[] = { {4, "ChaCha20-Poly1305"}, {1, "AES-128-GCM"}, {2, "AES-256-GCM"} };
    for (int s = 0; s < 3; s++) {
        kt_ctx *cc = K.ctx_new(), *sc = K.ctx_new();
        K.ctx_add_trust_pem(cc, root, rn); K.ctx_set_identity(sc, chain, cn, seed);
        K.ctx_set_suites(cc, suites[s].mask); K.ctx_set_time(cc, 1796000000); K.ctx_set_time(sc, 1796000000);
        kt_conn *c = K.conn_new(cc, 0, (const unsigned char *)"localhost", 9), *v = K.conn_new(sc, 1, NULL, 0);
        double t0 = now(); K.conn_start(c);
        for (int i = 0; i < 10 && !(K.conn_handshake_done(c) && K.conn_handshake_done(v)); i++) {
            if (pump(c, v) < 0 || pump(v, c) < 0) { fprintf(stderr, "handshake failed: client err %lld verify %lld, server err %lld\n", (long long)K.conn_error(c), (long long)K.conn_verify_result(c), (long long)K.conn_error(v)); return 1; }
        }
        double hs = now() - t0;
        if (!K.conn_handshake_done(c) || !K.conn_handshake_done(v)) { fprintf(stderr, "no handshake\n"); return 1; }
        /* bulk transfer: 8 MiB client -> server, in 16 KiB writes */
        enum { CH = 16384 }; static unsigned char data[CH], out[CH + 100]; memset(data, 'x', CH);
        kt_int want = 8LL << 20, got = 0; t0 = now();
        while (got < want) { K.conn_write(c, data, CH); pump(c, v); kt_int r; while ((r = K.conn_read(v, out, sizeof out)) > 0) got += r; }
        double dt = now() - t0;
        printf("%-18s suite=0x%llx  handshake %.1f ms   bulk %.2f MB/s\n", suites[s].name, (long long)K.conn_cipher(c), hs * 1000, got / dt / 1e6);
        K.conn_write(c, "ping", 4); pump(c, v); kt_int r = K.conn_read(v, out, sizeof out);
        if (r != 4 || memcmp(out, "ping", 4)) { fprintf(stderr, "echo failed\n"); return 1; }
        K.conn_close(c); pump(c, v); K.conn_read(v, out, sizeof out);
        if (K.conn_peer_closed(v) != 1) { fprintf(stderr, "close_notify not seen\n"); return 1; }
        K.conn_free(c); K.conn_free(v); K.ctx_free(cc); K.ctx_free(sc);
    }
    puts("loopback ok");
    return 0;
}
