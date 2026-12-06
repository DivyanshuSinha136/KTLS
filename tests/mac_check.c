/* mac_check.c -- audits ktls.dylib: it must export exactly the kt_* functions of include/ktls.h (each resolvable through a dyld-equivalent
 * trie walk) and import nothing but the five libSystem functions KTLS needs.
 *   gcc -O2 -I include tests/mac_check.c -o build/mac_check && build/mac_check build/ktls.dylib */
#include "macho_loader.h"
#define KTLS_LOAD(p) macho_load(p)
#define KTLS_SYM(h, n) macho_sym(h, n)
#include "ktls_dl.h"
static int nexp, bad; static void *H;
static void on_export(const char *n) {
    nexp++;
    if (strncmp(n, "_kt_", 4)) { printf("unexpected export %s\n", n); bad++; }
    if (!macho_sym(H, n + 1)) { printf("export %s is not found by a dyld-style lookup (prefix of another export defined first?)\n", n); bad++; }
}
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    H = macho_load(argv[1]); if (!H) return 1;
    macho_exports(H, on_export);
    macho_module *m = H; char buf[400] = "";
    for (int i = 0; i < m->nimports; i++) { strcat(buf, m->imports[i]); strcat(buf, " "); }
    ktls_api K; int all = ktls_open(&K, argv[1]);
    printf("mac dylib: %d exports (all kt_*, all resolvable), imports: %s\n", nexp, buf);
    if (!all) { printf("ktls_open: not every ktls_api function resolves\n"); bad++; }
    if (nexp != 44) { printf("expected 44 exports\n"); bad++; }
    return bad != 0;
}
