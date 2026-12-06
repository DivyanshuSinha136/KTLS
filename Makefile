# KTLS -- TLS 1.3 library written in KingCobra, built to a shared library by kcs.
KCS     ?= $(shell command -v kcs 2>/dev/null || echo ../kcc/bin/kcs)
OPT     ?= -O1
OUT     ?= build
PREFIX  ?= /usr/local
FLAGS    = -I src -ffreestanding

all: $(OUT)/libktls.so

$(OUT)/libktls.so: src/*.kc
	@mkdir -p $(OUT)
	$(KCS) $(FLAGS) src/ktls.kc -shared $(OPT) -o $@

# Windows x64 DLL (cross-built from any host; on Windows itself `kcs build --release` also gives ktls.dll)
win: $(OUT)/ktls.dll
$(OUT)/ktls.dll: src/*.kc
	@mkdir -p $(OUT)
	$(KCS) $(FLAGS) src/ktls.kc -shared --target=windows $(OPT) -o $@

# macOS x86-64 dylib (cross-built from any host; Intel Macs or x86-64 processes under Rosetta 2 -- kcs has no arm64 userland target)
mac: $(OUT)/ktls.dylib
$(OUT)/ktls.dylib: src/*.kc
	@mkdir -p $(OUT)
	$(KCS) $(FLAGS) src/ktls.kc -shared --target=macos $(OPT) -o $@

# relocatable object: `gcc app.c build/libktls.o` (kcs .so files have no section headers, so -lktls cannot link them)
obj: $(OUT)/libktls.o
$(OUT)/libktls.o: src/*.kc
	@mkdir -p $(OUT)
	$(KCS) $(FLAGS) src/ktls.kc -c $(OPT) -o $@

consts:                      # regenerate src/consts.kc (needs python3 + cryptography for the cross-checks)
	python3 tools/gen_consts.py src/consts.kc
header:                      # regenerate include/ktls_dl.h from include/ktls.h
	python3 tools/gen_dl.py

test:
	OPT='$(OPT)' KCS='$(KCS)' sh tests/run.sh $(OUT)

install: all
	install -d $(DESTDIR)$(PREFIX)/lib $(DESTDIR)$(PREFIX)/include
	install -m 755 $(OUT)/libktls.so $(DESTDIR)$(PREFIX)/lib/libktls.so
	install -m 644 include/ktls.h include/ktls_dl.h $(DESTDIR)$(PREFIX)/include/


clean:
	rm -rf $(OUT)

.PHONY: all win mac obj consts header test install clean
