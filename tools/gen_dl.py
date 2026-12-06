#!/usr/bin/env python3
"""Generates include/ktls_dl.h (a dlopen loader) from include/ktls.h so the two cannot drift apart."""
import re, os
root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
h = open(os.path.join(root, "include/ktls.h")).read()
h = re.sub(r'/\*.*?\*/', '', h, flags=re.S)                 # drop comments first
decls = []
for m in re.finditer(r'^(?!#)\s*([A-Za-z_][^;(]*?)\b(kt_\w+)\(([^;]*)\);', h, re.M):
    ret, name, args = m.group(1).strip(), m.group(2), " ".join(m.group(3).split())
    decls.append((ret, name, args))
o = ['/* ktls_dl.h -- GENERATED from ktls.h by tools/gen_dl.py (do not edit). Loads libktls.so (dlopen) or ktls.dll (LoadLibrary); no link step.',
     ' * usage:  ktls_api k; if (!ktls_open(&k, "./libktls.so")) fail;  kt_conn *c = k.conn_new(ctx, 0, host, n);',
     ' * Test hooks: define KTLS_LOAD(path) / KTLS_SYM(handle, name) before including to supply your own loader; define KTLS_MS_ABI',
     ' * to call a Windows DLL through a Linux test loader (tests/pe_loader.h). */',
     '#ifndef KTLS_DL_H', '#define KTLS_DL_H', '#include "ktls.h"',
     '#if defined(KTLS_MS_ABI) && !defined(_WIN32)', '#define KT_CALL __attribute__((ms_abi))', '#else', '#define KT_CALL', '#endif',
     '#ifndef KTLS_LOAD', '#ifdef _WIN32', '#include <windows.h>',
     '#define KTLS_LOAD(path) ((void *)LoadLibraryA(path))', '#define KTLS_SYM(h, name) ((void *)GetProcAddress((HMODULE)(h), name))',
     '#else', '#include <dlfcn.h>', '#define KTLS_LOAD(path) dlopen(path, RTLD_NOW)', '#define KTLS_SYM(h, name) dlsym(h, name)', '#endif', '#endif',
     'typedef struct ktls_api {']
for ret, name, args in decls: o.append(f'    {ret} (KT_CALL *{name[3:]})({args});')
o += ['} ktls_api;', 'static inline int ktls_open(ktls_api *a, const char *path) {', '    void *h = KTLS_LOAD(path);', '    if (!h) return 0;']
for ret, name, args in decls: o.append(f'    *(void **)&a->{name[3:]} = KTLS_SYM(h, "{name}"); if (!a->{name[3:]}) return 0;')
o += ['    return 1;', '}', '#endif', '']
open(os.path.join(root, "include/ktls_dl.h"), "w").write("\n".join(o))
print(len(decls), "functions")
