/* pe_loader.h -- load a kcs-built Windows x64 DLL into a Linux process (a miniature PE loader) so KTLS's Windows build can be tested
 * without Windows or wine.  It maps the image at a base other than the preferred one (so the .reloc table is exercised), resolves the
 * import table to Win64-ABI shims (__attribute__((ms_abi))), runs the DLL entry point (DLL_PROCESS_ATTACH) if there is one, and finds
 * exports by name through the export directory.
 *
 * The shims are STRICT: they accept only the exact arguments the Win32 API documents for what KTLS uses (e.g. VirtualAlloc must be
 * MEM_COMMIT|MEM_RESERVE + PAGE_READWRITE, VirtualFree must be size 0 + MEM_RELEASE, BCryptGenRandom needs a NULL algorithm handle and
 * BCRYPT_USE_SYSTEM_PREFERRED_RNG) and they return a 32-bit result with GARBAGE in the upper half of rax, as the real functions may --
 * so a missing sign/zero-extension in the DLL shows up here.  What this does NOT prove: that it behaves the same on real Windows.
 * Use:  #define KTLS_LOAD(p) pe_load(p)   #define KTLS_SYM(h, n) pe_sym(h, n)   #define KTLS_MS_ABI  before "ktls_dl.h". */
#ifndef PE_LOADER_H
#define PE_LOADER_H
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <time.h>

#define PE_MS __attribute__((ms_abi))
static unsigned pe_alloc_calls, pe_free_calls, pe_random_calls, pe_time_calls;
static int pe_fail_alloc;                                          /* test hook: make VirtualAlloc fail (out of memory) */
static struct { void *p; size_t n; } pe_maps[8192]; static int pe_nmaps;     /* live VirtualAlloc regions */
static unsigned pe_misaligned;
/* Win64 requires rsp % 16 == 8 at function entry (i.e. the caller keeps 16-byte alignment before CALL); gcc keeps rbp = rsp+8 there */
#define PE_CHECK_ALIGN() do { if (((uintptr_t)__builtin_frame_address(0) & 15) != 0) { pe_misaligned++; fprintf(stderr, "pe: Win32 call with a misaligned stack\n"); exit(96); } } while (0)
static int pe_live_large(void) { int n = 0; for (int i = 0; i < pe_nmaps; i++) if (pe_maps[i].n != 1048576) n++; return n; }

static PE_MS void *sh_VirtualAlloc(void *addr, size_t size, uint32_t type, uint32_t prot) {
    PE_CHECK_ALIGN(); pe_alloc_calls++;
    if (pe_fail_alloc) return NULL;
    if (addr != NULL || type != 0x3000 || prot != 0x04 || size == 0) { fprintf(stderr, "pe: bad VirtualAlloc(%p, %zu, %#x, %#x)\n", addr, size, type, prot); return NULL; }
    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);   /* zero-filled, like Windows */
    if (p == MAP_FAILED || pe_nmaps >= 8192) return NULL;
    pe_maps[pe_nmaps].p = p; pe_maps[pe_nmaps].n = size; pe_nmaps++;
    return p;
}
static PE_MS uint64_t sh_VirtualFree(void *addr, size_t size, uint32_t type) {
    PE_CHECK_ALIGN(); pe_free_calls++;
    if (type != 0x8000 || size != 0) { fprintf(stderr, "pe: bad VirtualFree(%p, %zu, %#x): MEM_RELEASE needs size 0\n", addr, size, type); return 0xABCD000000000000ull; }
    for (int i = 0; i < pe_nmaps; i++) if (pe_maps[i].p == addr) {   /* must be the base address VirtualAlloc returned */
        munmap(addr, pe_maps[i].n); pe_maps[i] = pe_maps[--pe_nmaps];
        return 0xABCD000000000001ull;                              /* BOOL TRUE, upper half garbage */
    }
    fprintf(stderr, "pe: VirtualFree(%p): not the base of a VirtualAlloc region\n", addr); return 0xABCD000000000000ull;
}
static PE_MS int64_t sh_GetCurrentProcess(void) { PE_CHECK_ALIGN(); return -1; }     /* pseudo-handle */
static PE_MS uint64_t sh_TerminateProcess(int64_t h, uint32_t code) {
    PE_CHECK_ALIGN();
    if (h != -1) { fprintf(stderr, "pe: TerminateProcess on handle %lld\n", (long long)h); exit(99); }
    fprintf(stderr, "pe: TerminateProcess(self, %u)\n", code); fflush(NULL); exit((int)code);
}
static PE_MS void sh_GetSystemTimeAsFileTime(uint64_t *ft) {
    PE_CHECK_ALIGN(); pe_time_calls++;
    struct timespec t; clock_gettime(CLOCK_REALTIME, &t);
    *ft = ((uint64_t)t.tv_sec * 10000000ull) + (uint64_t)t.tv_nsec / 100 + 116444736000000000ull;
}
static PE_MS uint64_t sh_BCryptGenRandom(void *alg, uint8_t *buf, uint32_t n, uint32_t flags) {
    PE_CHECK_ALIGN(); pe_random_calls++;
    if (alg != NULL || flags != 2) { fprintf(stderr, "pe: bad BCryptGenRandom(alg=%p, flags=%#x)\n", alg, flags); return 0xC000000D; }   /* STATUS_INVALID_PARAMETER */
    size_t got = 0; while (got < n) { ssize_t r = getrandom(buf + got, n - got, 0); if (r <= 0) return 0xC0000001; got += (size_t)r; }
    return 0x1234567800000000ull;                                  /* STATUS_SUCCESS in eax, garbage above */
}
static void *pe_shim(const char *dll, const char *name) {
    static const struct { const char *d, *n; void *f; } tab[] = {
        { "kernel32.dll", "VirtualAlloc", (void *)sh_VirtualAlloc }, { "kernel32.dll", "VirtualFree", (void *)sh_VirtualFree },
        { "kernel32.dll", "GetCurrentProcess", (void *)sh_GetCurrentProcess }, { "kernel32.dll", "TerminateProcess", (void *)sh_TerminateProcess },
        { "kernel32.dll", "GetSystemTimeAsFileTime", (void *)sh_GetSystemTimeAsFileTime }, { "bcrypt.dll", "BCryptGenRandom", (void *)sh_BCryptGenRandom },
    };
    for (unsigned i = 0; i < sizeof tab / sizeof tab[0]; i++) if (!strcasecmp(tab[i].d, dll) && !strcmp(tab[i].n, name)) return tab[i].f;
    return NULL;
}

typedef struct { uint8_t *img; uint32_t nnames, *fun, *nam; uint16_t *ord; } pe_module;
static uint16_t pe_u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t pe_u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t pe_u64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
#define PE_FAIL(msg) do { fprintf(stderr, "pe_loader: %s\n", msg); return NULL; } while (0)

static void *pe_load(const char *path) {
    FILE *f = fopen(path, "rb"); if (!f) PE_FAIL("cannot open the DLL");
    fseek(f, 0, SEEK_END); long fsz = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *file = malloc(fsz); if (fread(file, 1, fsz, f) != (size_t)fsz) PE_FAIL("short read"); fclose(f);
    if (file[0] != 'M' || file[1] != 'Z') PE_FAIL("no MZ");
    const uint8_t *pe = file + pe_u32(file + 0x3C);
    if (memcmp(pe, "PE\0\0", 4)) PE_FAIL("no PE signature");
    if (pe_u16(pe + 4) != 0x8664) PE_FAIL("not x86-64");
    int nsec = pe_u16(pe + 6);
    if (!(pe_u16(pe + 22) & 0x2000)) PE_FAIL("not a DLL");
    const uint8_t *opt = pe + 24;
    if (pe_u16(opt) != 0x20B) PE_FAIL("not PE32+");
    uint32_t entry = pe_u32(opt + 16), image_size = pe_u32(opt + 56), hdr_size = pe_u32(opt + 60);
    uint64_t pref = pe_u64(opt + 24);
    const uint8_t *dd = opt + 112, *sec = opt + pe_u16(pe + 20);
    uint8_t *img = mmap((void *)(pref + 0x10000000), image_size, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (img == MAP_FAILED) PE_FAIL("cannot map the image");
    memcpy(img, file, hdr_size);
    for (int i = 0; i < nsec; i++) { const uint8_t *s = sec + 40 * i; if (pe_u32(s + 16)) memcpy(img + pe_u32(s + 12), file + pe_u32(s + 20), pe_u32(s + 16)); }
    int64_t delta = (int64_t)((uint64_t)img - pref);
    uint32_t rrva = pe_u32(dd + 5 * 8), rsz = pe_u32(dd + 5 * 8 + 4);                           /* base relocations */
    for (uint32_t o = 0; o < rsz;) {
        uint32_t page = pe_u32(img + rrva + o), blk = pe_u32(img + rrva + o + 4);
        if (blk < 8) PE_FAIL("bad reloc block");
        for (uint32_t e = 8; e < blk; e += 2) {
            uint16_t ent = pe_u16(img + rrva + o + e);
            if ((ent >> 12) == 10) { *(uint64_t *)(img + page + (ent & 0xFFF)) += delta; } else if ((ent >> 12) != 0) PE_FAIL("unsupported relocation type");
        }
        o += blk;
    }
    for (const uint8_t *d = img + pe_u32(dd + 1 * 8); pe_u32(d + 12); d += 20) {                /* imports */
        const char *dll = (const char *)img + pe_u32(d + 12);
        uint64_t *ilt = (uint64_t *)(img + (pe_u32(d) ? pe_u32(d) : pe_u32(d + 16))), *iat = (uint64_t *)(img + pe_u32(d + 16));
        for (; *ilt; ilt++, iat++) {
            if (*ilt >> 63) PE_FAIL("import by ordinal not supported");
            const char *name = (const char *)img + (*ilt & 0x7FFFFFFF) + 2;
            void *fn = pe_shim(dll, name);
            if (!fn) { fprintf(stderr, "pe_loader: no shim for %s!%s\n", dll, name); return NULL; }
            *iat = (uint64_t)fn;
        }
    }
    pe_module *m = calloc(1, sizeof *m); m->img = img;
    uint32_t erva = pe_u32(dd); if (!erva) PE_FAIL("no export directory");
    const uint8_t *ed = img + erva;
    m->nnames = pe_u32(ed + 24); m->fun = (uint32_t *)(img + pe_u32(ed + 28)); m->nam = (uint32_t *)(img + pe_u32(ed + 32)); m->ord = (uint16_t *)(img + pe_u32(ed + 36));
    for (uint32_t i = 1; i < m->nnames; i++) if (strcmp((char *)img + m->nam[i - 1], (char *)img + m->nam[i]) >= 0) PE_FAIL("export names not sorted (the Windows loader binary-searches them)");
    if (entry) {                                                                                 /* DllMain(hinst, DLL_PROCESS_ATTACH, NULL) must return TRUE */
        typedef PE_MS uint64_t (*dllmain_t)(void *, uint32_t, void *);
        uint32_t r = (uint32_t)((dllmain_t)(img + entry))(img, 1, NULL);
        if (!r) PE_FAIL("DllMain(DLL_PROCESS_ATTACH) returned FALSE");
    }
    fprintf(stderr, "pe_loader: %s at %p (preferred %#llx), %u exports, entry %s\n", path, (void *)img, (unsigned long long)pref, m->nnames, entry ? "called" : "none");
    return m;
}
static void *pe_sym(void *h, const char *name) {
    pe_module *m = h;
    for (uint32_t i = 0; i < m->nnames; i++) if (!strcmp((char *)m->img + m->nam[i], name)) return m->img + m->fun[m->ord[i]];
    return NULL;
}
#endif
