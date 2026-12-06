/* macho_loader.h -- load a kcs-built macOS x86-64 DYLIB into a Linux process (a miniature dyld) so KTLS's macOS build can be tested
 * without a Mac.  x86-64 code and the System V calling convention are the same on both systems, so the dylib's code runs natively:
 * the loader maps the segments at an arbitrary base (slide != 0, so the rebase opcodes are exercised), applies LC_DYLD_INFO rebase and
 * bind opcodes, binds every import to a libSystem shim, sets the segment protections (__TEXT r-x, __DATA rw-), and finds exports
 * through the export trie ("_name").
 *
 * The libSystem shims are STRICT: mmap must be (NULL, n, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON = 0x1002, -1, 0) and munmap must be
 * given exactly a region mmap returned; 32-bit results come back with garbage in the upper half of rax; and every call checks 16-byte
 * stack alignment (libSystem uses SSE and faults on a misaligned stack).  Unknown imports fail the load, so the dylib can import
 * nothing but the functions KTLS needs.  What this does NOT prove: that real dyld accepts the file (no code signature is written; it is
 * not run on a Mac) or that real libSystem behaves identically.
 * Use:  #define KTLS_LOAD(p) macho_load(p)   #define KTLS_SYM(h, n) macho_sym(h, n)   before "ktls_dl.h" (no KTLS_MS_ABI: same ABI as Linux). */
#ifndef MACHO_LOADER_H
#define MACHO_LOADER_H
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <time.h>

static unsigned mac_alloc_calls, mac_free_calls, mac_random_calls, mac_time_calls, mac_abort_calls;
static int mac_fail_alloc;                                         /* test hook: make mmap fail (out of memory) */
static struct { void *p; size_t n; } mac_maps[8192]; static int mac_nmaps;
#define MAC_CHECK_ALIGN() do { if (((uintptr_t)__builtin_frame_address(0) & 15) != 0) { fprintf(stderr, "macho: libSystem call with a misaligned stack\n"); exit(96); } } while (0)
static int mac_live_large(void) { int n = 0; for (int i = 0; i < mac_nmaps; i++) if (mac_maps[i].n != 1048576) n++; return n; }

static void *sh_mmap(void *addr, size_t len, int prot, int flags, int fd, long off) {
    MAC_CHECK_ALIGN(); mac_alloc_calls++;
    if (mac_fail_alloc) return (void *)-1;                         /* MAP_FAILED */
    if (addr != NULL || len == 0 || prot != 3 || flags != 0x1002 || fd != -1 || off != 0) {
        fprintf(stderr, "macho: bad mmap(%p, %zu, prot %#x, flags %#x, fd %d, off %ld)\n", addr, len, prot, flags, fd, off); return (void *)-1;
    }
    void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);   /* zero-filled */
    if (p == MAP_FAILED || mac_nmaps >= 8192) return (void *)-1;
    mac_maps[mac_nmaps].p = p; mac_maps[mac_nmaps].n = len; mac_nmaps++;
    return p;
}
static uint64_t sh_munmap(void *addr, size_t len) {
    MAC_CHECK_ALIGN(); mac_free_calls++;
    for (int i = 0; i < mac_nmaps; i++) if (mac_maps[i].p == addr && mac_maps[i].n == len) {
        munmap(addr, len); mac_maps[i] = mac_maps[--mac_nmaps];
        return 0x7777000000000000ull;                              /* int 0 in eax, garbage above */
    }
    fprintf(stderr, "macho: munmap(%p, %zu) does not match a region mmap returned\n", addr, len);
    return 0x7777000000000000ull | 0xFFFFFFFFull;                  /* -1 */
}
static void sh_abort(void) { MAC_CHECK_ALIGN(); mac_abort_calls++; fprintf(stderr, "macho: abort()\n"); fflush(NULL); exit(134); }
static void sh_arc4random_buf(void *buf, size_t n) {
    MAC_CHECK_ALIGN(); mac_random_calls++;
    size_t got = 0; while (got < n) { ssize_t r = getrandom((char *)buf + got, n - got, 0); if (r <= 0) { fprintf(stderr, "macho: getrandom failed\n"); exit(95); } got += (size_t)r; }
}
static long sh_time(long *t) { MAC_CHECK_ALIGN(); mac_time_calls++; long v = (long)time(NULL); if (t) *t = v; return v; }
static void *mac_shim(const char *name) {
    static const struct { const char *n; void *f; } tab[] = {
        { "_mmap", (void *)sh_mmap }, { "_munmap", (void *)sh_munmap }, { "_abort", (void *)sh_abort },
        { "_arc4random_buf", (void *)sh_arc4random_buf }, { "_time", (void *)sh_time },
    };
    for (unsigned i = 0; i < sizeof tab / sizeof tab[0]; i++) if (!strcmp(tab[i].n, name)) return tab[i].f;
    return NULL;
}

typedef struct { uint8_t *base; const uint8_t *trie; uint32_t trie_size; char imports[16][48]; int nimports; } macho_module;
static macho_module *mo_cur;                                       /* module being loaded (collects import names) */
static uint32_t mo_u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t mo_u64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static uint64_t mo_uleb(const uint8_t **p) { uint64_t v = 0; int sh = 0; for (;;) { uint8_t b = *(*p)++; v |= (uint64_t)(b & 0x7F) << sh; if (!(b & 0x80)) break; sh += 7; } return v; }
#define MO_FAIL(msg) do { fprintf(stderr, "macho_loader: %s\n", msg); return NULL; } while (0)

static void *macho_load(const char *path) {
    FILE *f = fopen(path, "rb"); if (!f) MO_FAIL("cannot open the dylib");
    fseek(f, 0, SEEK_END); long fsz = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *file = malloc(fsz); if (fread(file, 1, fsz, f) != (size_t)fsz) MO_FAIL("short read"); fclose(f);
    if (mo_u32(file) != 0xFEEDFACF) MO_FAIL("not a 64-bit Mach-O");
    if (mo_u32(file + 4) != 0x01000007) MO_FAIL("not x86-64");
    if (mo_u32(file + 12) != 6) MO_FAIL("not MH_DYLIB");
    uint32_t ncmds = mo_u32(file + 16), sizeofcmds = mo_u32(file + 20), flags = mo_u32(file + 24);
    if (!(flags & 0x4)) { /* MH_DYLDLINK */ MO_FAIL("MH_DYLDLINK not set"); }
    if (32 + sizeofcmds > (uint32_t)fsz) MO_FAIL("load commands run past the file");
    struct { uint64_t vm, vmsize, off, fsize; uint32_t prot; char name[17]; } seg[8]; int nseg = 0;
    uint32_t rb_off = 0, rb_sz = 0, bd_off = 0, bd_sz = 0, ex_off = 0, ex_sz = 0; int libs = 0, have_id = 0;
    const uint8_t *c = file + 32;
    for (uint32_t i = 0; i < ncmds; i++, c += mo_u32(c + 4)) {
        uint32_t cmd = mo_u32(c), sz = mo_u32(c + 4);
        if (sz < 8 || (sz & 7) || (c - file) + sz > 32 + sizeofcmds) MO_FAIL("bad load command size");
        if (cmd == 0x19) {
            if (nseg == 8) MO_FAIL("too many segments");
            memcpy(seg[nseg].name, c + 8, 16); seg[nseg].name[16] = 0;
            seg[nseg].vm = mo_u64(c + 24); seg[nseg].vmsize = mo_u64(c + 32); seg[nseg].off = mo_u64(c + 40); seg[nseg].fsize = mo_u64(c + 48); seg[nseg].prot = mo_u32(c + 60);
            if ((seg[nseg].vm | seg[nseg].vmsize | seg[nseg].off) & 0xFFF) MO_FAIL("segment not page aligned");
            if (seg[nseg].off + seg[nseg].fsize > (uint64_t)fsz || seg[nseg].fsize > seg[nseg].vmsize) MO_FAIL("segment outside the file / larger than its mapping");
            nseg++;
        } else if (cmd == 0x80000022 || cmd == 0x22) { rb_off = mo_u32(c + 8); rb_sz = mo_u32(c + 12); bd_off = mo_u32(c + 16); bd_sz = mo_u32(c + 20); ex_off = mo_u32(c + 40); ex_sz = mo_u32(c + 44); }
        else if (cmd == 0xC) { libs++; if (strcmp((const char *)c + mo_u32(c + 8), "/usr/lib/libSystem.B.dylib")) MO_FAIL("depends on a library other than libSystem"); }
        else if (cmd == 0xD) have_id = 1;
        else if (cmd == 0x80000028 || cmd == 5) MO_FAIL("an executable entry command in a dylib");
    }
    if (!have_id) MO_FAIL("no LC_ID_DYLIB");
    if (nseg < 3 || strcmp(seg[0].name, "__TEXT") || strcmp(seg[1].name, "__DATA")) MO_FAIL("unexpected segment layout");
    uint64_t span = 0, prev_end = 0;
    for (int i = 0; i < nseg; i++) { if (seg[i].vm < prev_end) MO_FAIL("overlapping segments"); prev_end = seg[i].vm + seg[i].vmsize; if (prev_end > span) span = prev_end; }
    uint8_t *base = mmap(NULL, span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) MO_FAIL("cannot map the image");
    int64_t slide = (int64_t)(uintptr_t)base;                       /* the dylib's preferred base is 0 */
    for (int i = 0; i < nseg; i++) memcpy(base + seg[i].vm, file + seg[i].off, seg[i].fsize);
    macho_module *mod = calloc(1, sizeof *mod); mo_cur = mod;
    /* rebase opcodes */
    int nrebased = 0;
    { const uint8_t *p = file + rb_off, *end = p + rb_sz; int si = 0; uint64_t off = 0; int type = 0;
      while (p < end) {
        uint8_t op = *p++, imm = op & 0xF; op &= 0xF0;
        if (op == 0x00) break;
        else if (op == 0x10) type = imm;
        else if (op == 0x20) { si = imm; off = mo_uleb(&p); }
        else if (op == 0x30) off += mo_uleb(&p);
        else if (op == 0x40) off += (uint64_t)imm * 8;
        else if (op == 0x50 || op == 0x60) {
            uint64_t n = op == 0x50 ? imm : mo_uleb(&p);
            if (type != 1) MO_FAIL("rebase type is not POINTER");
            for (uint64_t k = 0; k < n; k++) { if (si >= nseg || off + 8 > seg[si].vmsize) MO_FAIL("rebase outside its segment"); *(uint64_t *)(base + seg[si].vm + off) += slide; off += 8; nrebased++; }
        } else MO_FAIL("unsupported rebase opcode");
      } }
    /* bind opcodes */
    int nbound = 0;
    { const uint8_t *p = file + bd_off, *end = p + bd_sz; int si = 0, ord = 0, type = 0; uint64_t off = 0; const char *sym = NULL;
      while (p < end) {
        uint8_t op = *p++, imm = op & 0xF; op &= 0xF0;
        if (op == 0x00) break;
        else if (op == 0x10) ord = imm;
        else if (op == 0x20) ord = (int)mo_uleb(&p);
        else if (op == 0x40) { sym = (const char *)p; p += strlen(sym) + 1; }          /* SET_SYMBOL_TRAILING_FLAGS_IMM */
        else if (op == 0x50) type = imm;
        else if (op == 0x70) { si = imm; off = mo_uleb(&p); }
        else if (op == 0x90) {
            if (ord != 1 || type != 1 || !sym) MO_FAIL("bind: not a libSystem pointer import");
            void *fn = mac_shim(sym);
            if (!fn) { fprintf(stderr, "macho_loader: no libSystem shim for %s\n", sym); return NULL; }
            if (si >= nseg || off + 8 > seg[si].vmsize) MO_FAIL("bind outside its segment");
            *(uint64_t *)(base + seg[si].vm + off) = (uint64_t)fn; off += 8; nbound++;
            if (mo_cur && mo_cur->nimports < 16) snprintf(mo_cur->imports[mo_cur->nimports++], 48, "%s", sym);
        } else MO_FAIL("unsupported bind opcode");
      } }
    for (int i = 0; i < nseg; i++) {                                 /* real protections: __TEXT is not writable */
        int pr = seg[i].prot & 7;
        if (mprotect(base + seg[i].vm, seg[i].vmsize, pr) != 0) MO_FAIL("mprotect failed");
    }
    macho_module *m = mod; mo_cur = NULL; m->base = base; m->trie = file + ex_off; m->trie_size = ex_sz;
    if (!ex_sz) MO_FAIL("no export trie");
    fprintf(stderr, "macho_loader: %s at %p (preferred 0), %d rebases, %d binds, libSystem only\n", path, (void *)base, nrebased, nbound);
    return m;
}
/* every exported name (walks the whole trie): calls cb(name_with_underscore) */
static void mo_walk(const uint8_t *trie, uint64_t off, char *acc, size_t len, void (*cb)(const char *)) {
    const uint8_t *p = trie + off; uint64_t tsz = mo_uleb(&p); const uint8_t *q = p + tsz; int nch = *q++;
    if (tsz) { acc[len] = 0; cb(acc); }
    for (int i = 0; i < nch; i++) { const char *edge = (const char *)q; q += strlen(edge) + 1; uint64_t child = mo_uleb(&q); size_t el = strlen(edge);
        memcpy(acc + len, edge, el); mo_walk(trie, child, acc, len + el, cb); }
}
static void macho_exports(void *h, void (*cb)(const char *)) { macho_module *m = h; char acc[512]; mo_walk(m->trie, 0, acc, 0, cb); }
static void *macho_sym(void *h, const char *name) {
    macho_module *m = h; char want[256]; snprintf(want, sizeof want, "_%s", name);
    const char *rest = want; uint64_t off = 0;
    for (;;) {
        const uint8_t *p = m->trie + off; uint64_t tsz = mo_uleb(&p);
        if (*rest == 0) { if (!tsz) return NULL; (void)mo_uleb(&p); return m->base + mo_uleb(&p); }
        const uint8_t *q = p + tsz; int nch = *q++, hit = 0;
        for (int i = 0; i < nch; i++) {
            const char *edge = (const char *)q; q += strlen(edge) + 1; uint64_t child = mo_uleb(&q);
            size_t el = strlen(edge);
            if (!strncmp(rest, edge, el)) { rest += el; off = child; hit = 1; break; }
        }
        if (!hit) return NULL;
    }
}
#endif
