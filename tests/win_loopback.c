/* win_loopback.c -- runs examples/loopback.c (full TLS 1.3 handshakes + bulk transfer, client and server in one process) against the
 * WINDOWS build, ktls.dll, loaded by the miniature PE loader in pe_loader.h.
 *   gcc -O2 -I include tests/win_loopback.c -o build/win_loopback && build/win_loopback build/ktls.dll examples/pki */
#include "pe_loader.h"
#define KTLS_LOAD(p) pe_load(p)
#define KTLS_SYM(h, n) pe_sym(h, n)
#define KTLS_MS_ABI 1
#include "../examples/loopback.c"

/* the Win32 calls the DLL actually made (the loader's shims count them) */
__attribute__((destructor)) static void pe_report(void) {
    fprintf(stderr, "pe_loader: VirtualAlloc x%u, VirtualFree x%u, BCryptGenRandom x%u, GetSystemTimeAsFileTime x%u\n", pe_alloc_calls, pe_free_calls, pe_random_calls, pe_time_calls);
}
