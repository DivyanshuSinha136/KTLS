/* win_misc.c -- Windows-specific checks (see plat_misc.h) against ktls.dll in the miniature PE loader.
 *   gcc -O2 -I include tests/win_misc.c -o build/win_misc && build/win_misc build/ktls.dll examples/pki */
#include "pe_loader.h"
#define KTLS_LOAD(p) pe_load(p)
#define KTLS_SYM(h, n) pe_sym(h, n)
#define KTLS_MS_ABI 1
#define PLAT_NAME "Win32"
#define PLAT_ALLOC_CALLS pe_alloc_calls
#define PLAT_FREE_CALLS pe_free_calls
#define PLAT_RANDOM_CALLS pe_random_calls
#define PLAT_TIME_CALLS pe_time_calls
#define PLAT_LIVE_LARGE() pe_live_large()
#define PLAT_FAIL_ALLOC pe_fail_alloc
#define PLAT_ABORT_CODE 3
#include "plat_misc.h"
