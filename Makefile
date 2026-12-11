CC      ?= gcc
CFLAGS  ?= -O3 -std=gnu11 -march=native -Wall -Wextra -Wno-unused-function -Iinclude
LDFLAGS ?= -lcrypto -lpthread -lm
SRC     := src/rr.c src/arith.h src/params.h src/repair_peel.h src/repair_ct1.h include/rr_ilrpc.h
# Test-build sources: the oracle harness is #included by test_v2.c, dudect_v2.c (oracle build), trace_v2.c.
TSRC    := $(SRC) tests/harness.h
KATREF  := results/kat

all: build/librr_ilrpc.a build/librr_ilrpc.so build/rr-ilrpc build/test_v2_10397 build/test_v2_9789 build/kat build/bench_v2 build/bench_tcp_gcm build/dudect_v2_10397 build/dudect_v2_9789 \
     build/dudect_v2_oracle_10397 build/dudect_v2_oracle_9789

build:
	mkdir -p build

build/rr10397.o: $(SRC) | build
	$(CC) $(CFLAGS) -fPIC -DRR_PROFILE=10397 -c src/rr.c -o $@
build/rr9789.o: $(SRC) | build
	$(CC) $(CFLAGS) -fPIC -DRR_PROFILE=9789 -c src/rr.c -o $@
build/librr_ilrpc.a: build/rr10397.o build/rr9789.o
	ar rcs $@ $^
build/librr_ilrpc.so: build/rr10397.o build/rr9789.o
	$(CC) -shared $^ -o $@ $(LDFLAGS)
build/rr-ilrpc: tools/rr_ilrpc_cli.c build/librr_ilrpc.a | build
	$(CC) $(CFLAGS) $< build/librr_ilrpc.a -o $@ $(LDFLAGS)

build/test_v2_%: tests/test_v2.c $(TSRC) | build
	$(CC) $(CFLAGS) -DRR_PROFILE=$* $< -o $@ $(LDFLAGS)
build/diag_v2_%: tests/test_v2.c $(TSRC) | build
	$(CC) $(CFLAGS) -DRR_DIAG -DRR_PROFILE=$* $< -o $@ $(LDFLAGS)
build/test_v2_9789_ct1: tests/test_v2.c $(TSRC) | build
	$(CC) $(CFLAGS) -DRR_PROFILE=9789 -DRR_DEPTH=1 $< -o $@ $(LDFLAGS)
# Timing (dudect). Production build: public API only, linked against the release objects in
# build/librr_ilrpc.a (no RR_TEST_ORACLE); runs the non-forced pairs 1, 2, 6.
build/dudect_v2_%: tests/dudect_v2.c build/librr_ilrpc.a include/rr_ilrpc.h src/params.h | build
	$(CC) $(CFLAGS) -DRR_PROFILE=$* $< build/librr_ilrpc.a -o $@ $(LDFLAGS)
# Oracle-enabled TEST build (src/rr.c compiled in with RR_TEST_ORACLE); needed for the forced-defect
# pairs 3, 4, 5. Not the production code object.
build/dudect_v2_oracle_%: tests/dudect_v2.c $(TSRC) | build
	$(CC) $(CFLAGS) -DRR_DUDECT_ORACLE -DRR_PROFILE=$* $< -o $@ $(LDFLAGS)
build/kat: tests/kat.c build/librr_ilrpc.a | build
	$(CC) $(CFLAGS) $< build/librr_ilrpc.a -o $@ $(LDFLAGS)
build/bench_v2: tests/bench_v2.c build/librr_ilrpc.a | build
	$(CC) $(CFLAGS) $< build/librr_ilrpc.a -o $@ $(LDFLAGS)
build/bench_tcp_gcm: tests/bench_tcp_gcm.c build/librr_ilrpc.a | build
	$(CC) $(CFLAGS) $< build/librr_ilrpc.a -o $@ $(LDFLAGS)

# Quick functional gate (minutes); the full v2 campaign is tests/run_all.sh.
# KATs are regenerated into a fresh temporary directory and must be byte-identical to the
# immutable checked-in vectors in results/kat (checked by kat itself and again by cmp).
test: build/test_v2_10397 build/test_v2_9789 build/kat
	./build/test_v2_10397 natural 20000 32
	./build/test_v2_9789 natural 20000 32
	./build/test_v2_10397 forced 1 300 32
	./build/test_v2_10397 forced 2 300 32
	./build/test_v2_10397 forced 3 300 32
	./build/test_v2_9789 forced 1 300 32
	./build/test_v2_9789 forced 2 300 32
	./build/test_v2_10397 invalid 800
	./build/test_v2_9789 invalid 800
	@set -e; t=$$(mktemp -d); trap 'rm -rf "$$t"' EXIT; \
	./build/kat "$$t" 100 $(KATREF); \
	cmp "$$t/rr103_97.kat" $(KATREF)/rr103_97.kat; \
	cmp "$$t/rr97_89.kat" $(KATREF)/rr97_89.kat; \
	echo "KAT: fresh vectors byte-identical to $(KATREF)"

# Maintainer action only: overwrite the checked-in reference vectors (review the diff before committing).
kat-update: build/kat
	./build/kat $(KATREF) 100

# Quick sanity run of the production-linked timing binaries (200,000 measurements: 100,000
# calibration + 100,000 counted per pair; not a leakage verdict).
dudect-sanity: build/dudect_v2_10397 build/dudect_v2_9789
	./build/dudect_v2_10397 1 200000 4096 0 0 1
	./build/dudect_v2_9789 1 200000 4096 0 0 1

san:
	tests/run_san.sh

clean:
	rm -rf build

.PHONY: all test kat-update dudect-sanity san clean

# Control-flow trace: KEM + harness instrumented, callback not.
build/trace_v2_%: tests/trace_v2.c tests/trace_cb.c $(TSRC) | build
	$(CC) -O3 -std=gnu11 -march=native -Iinclude -c tests/trace_cb.c -o build/trace_cb.o
	$(CC) -O3 -std=gnu11 -march=native -Iinclude -fsanitize-coverage=trace-pc -DRR_PROFILE=$* tests/trace_v2.c build/trace_cb.o -o $@ $(LDFLAGS)

build/decaps_timing_9789_ct%: tools/decaps_timing.c $(SRC) | build
	$(CC) $(CFLAGS) -DRR_PROFILE=9789 -DRR_DEPTH=$* $< -o $@ $(LDFLAGS)
