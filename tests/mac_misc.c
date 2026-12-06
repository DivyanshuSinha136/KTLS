/* mac_misc.c -- macOS-specific checks (see plat_misc.h) against ktls.dylib in the miniature Mach-O loader.
 *   gcc -O2 -I include tests/mac_misc.c -o build/mac_misc && build/mac_misc build/ktls.dylib examples/pki */
#include "macho_loader.h"
#define KTLS_LOAD(p) macho_load(p)
#define KTLS_SYM(h, n) macho_sym(h, n)
#define PLAT_NAME "libSystem"
#define PLAT_ALLOC_CALLS mac_alloc_calls
#define PLAT_FREE_CALLS mac_free_calls
#define PLAT_RANDOM_CALLS mac_random_calls
#define PLAT_TIME_CALLS mac_time_calls
#define PLAT_LIVE_LARGE() mac_live_large()
#define PLAT_FAIL_ALLOC mac_fail_alloc
#define PLAT_ABORT_CODE 134
#include "plat_misc.h"
