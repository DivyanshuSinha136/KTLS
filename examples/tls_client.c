/* tls_client.c -- minimal HTTPS client on a real socket (POSIX sockets, or Winsock on Windows).
 *   Linux:    gcc -O2 -I include examples/tls_client.c -o build/tls_client -ldl
 *             build/tls_client build/libktls.so <ip> <port> <server-name> <ca.pem> [path]
 *   macOS:    cc -arch x86_64 -O2 -I include examples/tls_client.c -o build/tls_client   (then pass build/ktls.dylib; x86-64 only; not run on a real Mac)
 *   Windows:  gcc -O2 -I include examples\tls_client.c -o build\tls_client.exe -lws2_32     (MinGW; not run on real Windows)
 *             build\tls_client.exe build\ktls.dll <ip> <port> <server-name> <ca.pem> [path]
 * (hostname resolution is left to the caller: pass an IPv4 address and the name to verify.) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET sock_t;
#define sock_send(s, b, n) send(s, (const char *)(b), (int)(n), 0)
#define sock_recv(s, b, n) recv(s, (char *)(b), (int)(n), 0)
#define sock_close closesocket
#else
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
typedef int sock_t;
#define sock_send(s, b, n) write(s, b, n)
#define sock_recv(s, b, n) read(s, b, n)
#define sock_close close
#endif
#include "ktls_dl.h"

static ktls_api K;
static int flush_out(kt_conn *c, sock_t fd) {
    unsigned char b[16384];
    while (K.conn_pending(c) > 0) { kt_int n = K.conn_take(c, b, sizeof b); if (sock_send(fd, b, n) != n) return -1; }
    return 0;
}
int main(int argc, char **argv) {
    if (argc < 6 || !ktls_open(&K, argv[1])) { fprintf(stderr, "usage: tls_client libktls.so|ktls.dll ip port name ca.pem [path]\n"); return 2; }
    const char *path = argc > 6 ? argv[6] : "/";
    FILE *f = fopen(argv[5], "rb"); if (!f) { perror("ca"); return 2; }
    static unsigned char ca[1 << 20]; kt_int cal = (kt_int)fread(ca, 1, sizeof ca, f); fclose(f);
    kt_ctx *ctx = K.ctx_new();
    printf("trust anchors loaded: %lld\n", (long long)K.ctx_add_trust_pem(ctx, ca, cal));
#ifdef _WIN32
    WSADATA wsa; if (WSAStartup(MAKEWORD(2, 2), &wsa)) { fprintf(stderr, "WSAStartup failed\n"); return 1; }
#endif
    sock_t fd = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons((unsigned short)atoi(argv[3]));
    inet_pton(AF_INET, argv[2], &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof a)) { perror("connect"); return 1; }
    kt_conn *c = K.conn_new(ctx, 0, (const unsigned char *)argv[4], (kt_int)strlen(argv[4]));
    K.conn_start(c); flush_out(c, fd);
    unsigned char buf[16384]; int sent_req = 0; kt_int total = 0;
    for (;;) {
        kt_int n = sock_recv(fd, buf, sizeof buf);
        if (n <= 0) break;
        if (K.conn_feed(c, buf, n) < 0) { fprintf(stderr, "TLS failure: alert %lld, certificate check %lld\n", (long long)K.conn_error(c), (long long)K.conn_verify_result(c)); return 1; }
        flush_out(c, fd);
        if (K.conn_handshake_done(c) && !sent_req) {
            printf("connected, cipher 0x%llx\n", (long long)K.conn_cipher(c));
            char req[512]; int rl = snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", path, argv[4]);
            K.conn_write(c, (unsigned char *)req, rl); flush_out(c, fd); sent_req = 1;
        }
        kt_int r; while ((r = K.conn_read(c, buf, sizeof buf)) > 0) { total += r; fwrite(buf, 1, (size_t)r, stdout); }
        if (r == -1) break;
    }
    printf("\n[%lld bytes of application data]\n", (long long)total);
    K.conn_close(c); flush_out(c, fd); sock_close(fd);
    return total > 0 ? 0 : 1;
}
