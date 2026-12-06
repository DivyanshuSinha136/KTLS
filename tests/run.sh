#!/bin/sh
# KTLS test suite.   usage: sh tests/run.sh [build-dir]     OPT=-O1 sh tests/run.sh build-o1
# Needs: python3 + the `cryptography` package, openssl (for the interop tests), gcc (examples).
here="$(cd "$(dirname "$0")" && pwd)"; root="$here/.."; out="${1:-$root/build}"
KCS="${KCS:-$(command -v kcs || echo "$root/../kcc/bin/kcs")}"; OPT="${OPT--O1}"; fail=0
mkdir -p "$out"
"$KCS" -I "$root/src" -ffreestanding "$root/src/ktls.kc" -shared $OPT -o "$out/libktls.so" || exit 1
"$KCS" -I "$root/src" -ffreestanding "$here/test_hooks.kc" -shared $OPT -o "$out/test_hooks.so" || exit 1
"$KCS" -I "$root/src" -ffreestanding "$here/fuzz_hooks.kc" -shared $OPT -o "$out/fuzz.so" || exit 1
run() { name="$1"; shift; printf '%s: ' "$name"; if "$@" > "$out/$name.log" 2>&1; then tail -1 "$out/$name.log"; else echo FAIL; tail -15 "$out/$name.log"; fail=1; fi; }
run hash      python3 "$here/t_hash.py"  "$out/libktls.so"
run aead      python3 "$here/t_aead.py"  "$out/libktls.so"
run curve     python3 "$here/t_curve.py" "$out/libktls.so"
run x509      python3 "$here/t_x509.py"  "$out/test_hooks.so"
run pk        python3 "$here/t_pk.py"    "$out/test_hooks.so"
run fuzz-x509 python3 "$here/t_fuzz_x509.py" "$out/test_hooks.so" 6000
run fuzz-tls  python3 "$here/t_fuzz.py"  "$out/fuzz.so" 1500
run interop   python3 "$here/t_interop.py" "$out/libktls.so"
if gcc -O2 -I "$root/include" "$root/examples/loopback.c" -o "$out/loopback" -ldl 2>/dev/null; then
  run loopback "$out/loopback" "$out/libktls.so" "$root/examples/pki"
fi
# Windows build: ktls.dll loaded by a miniature PE loader (tests/pe_loader.h) with strict Win32 shims -- needs gcc, no Windows/wine
"$KCS" -I "$root/src" -ffreestanding "$root/src/ktls.kc" -shared --target=windows $OPT -o "$out/ktls.dll" || fail=1
if gcc -O2 -I "$root/include" "$here/win_loopback.c" -o "$out/win_loopback" 2>/dev/null && gcc -O2 -I "$root/include" "$here/win_misc.c" -o "$out/win_misc" 2>/dev/null; then
  run win-loopback "$out/win_loopback" "$out/ktls.dll" "$root/examples/pki"
  run win-misc     "$out/win_misc" "$out/ktls.dll" "$root/examples/pki"
  # the Windows DLL must export only kt_* and import only the six Win32 functions KTLS needs
  wx=$(objdump -p "$out/ktls.dll" | awk '/Ordinal\/Name Pointer/{f=1;next} f&&NF>=2{print $NF}' | grep -vc '^kt_')
  wi=$(objdump -p "$out/ktls.dll" | awk '/DLL Name/{d=$3} NF==3 && $1 ~ /^[0-9a-f]+$/ && $2 ~ /^[0-9]+$/ && d!=""{print d"!"$3}' | sort | tr '\n' ' ')
  [ "$wx" = 0 ] && [ "$wi" = "bcrypt.dll!BCryptGenRandom kernel32.dll!GetCurrentProcess kernel32.dll!GetSystemTimeAsFileTime kernel32.dll!TerminateProcess kernel32.dll!VirtualAlloc kernel32.dll!VirtualFree " ] \
    && echo "windows dll: exports only kt_*; imports $wi" || { echo "windows dll: UNEXPECTED exports/imports: $wx / $wi"; fail=1; }
fi
# macOS build: ktls.dylib loaded by a miniature dyld (tests/macho_loader.h) with strict libSystem shims -- needs gcc, no Mac
"$KCS" -I "$root/src" -ffreestanding "$root/src/ktls.kc" -shared --target=macos $OPT -o "$out/ktls.dylib" || fail=1
if gcc -O2 -I "$root/include" "$here/mac_loopback.c" -o "$out/mac_loopback" 2>/dev/null && gcc -O2 -I "$root/include" "$here/mac_misc.c" -o "$out/mac_misc" 2>/dev/null \
   && gcc -O2 -I "$root/include" "$here/mac_check.c" -o "$out/mac_check" 2>/dev/null; then
  run mac-loopback "$out/mac_loopback" "$out/ktls.dylib" "$root/examples/pki"
  run mac-misc     "$out/mac_misc" "$out/ktls.dylib" "$root/examples/pki"
  run mac-exports  "$out/mac_check" "$out/ktls.dylib"
fi
# the public ABI must export only kt_* symbols
extra=$(nm -D "$out/libktls.so" | awk '$2=="T"||$2=="D"||$2=="B"{print $3}' | grep -v '^kt_' | head -3)
[ -z "$extra" ] && echo "exports: only kt_* ($(nm -D "$out/libktls.so" | grep -c ' T kt_') functions)" || { echo "exports: LEAK $extra"; fail=1; }
[ $fail -eq 0 ] && echo "ALL TESTS PASSED ($out)" || echo "SOME TESTS FAILED"
exit $fail
