/* mac_loopback.c -- examples/loopback.c (full TLS 1.3 handshakes + bulk transfer, client and server in one process) against the
 * macOS build, ktls.dylib, loaded by the miniature Mach-O loader in macho_loader.h.
 *   gcc -O2 -I include tests/mac_loopback.c -o build/mac_loopback && build/mac_loopback build/ktls.dylib examples/pki */
#include "macho_loader.h"
#define KTLS_LOAD(p) macho_load(p)
#define KTLS_SYM(h, n) macho_sym(h, n)
#include "../examples/loopback.c"

__attribute__((destructor)) static void mac_report(void) {
    fprintf(stderr, "macho_loader: mmap x%u, munmap x%u, arc4random_buf x%u, time x%u\n", mac_alloc_calls, mac_free_calls, mac_random_calls, mac_time_calls);
}
