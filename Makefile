CC      ?= gcc
CFLAGS  ?= -O3 -std=gnu11 -march=native -Wall -Wextra -Wno-unused-function -Iinclude
LDFLAGS ?= -lcrypto -lpthread -lm
SRC     := src/rr.c src/arith.h src/params.h src/repair_peel.h src/repair_ct1.h include/rr_ilrpc.h

all: build/librr_ilrpc.a build/librr_ilrpc.so build/rr-ilrpc build/test_v2_10397 build/test_v2_9789 build/kat build/bench_v2 build/bench_tcp_gcm build/dudect_v2_10397 build/dudect_v2_9789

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

build/test_v2_%: tests/test_v2.c $(SRC) | build
	$(CC) $(CFLAGS) -DRR_PROFILE=$* $< -o $@ $(LDFLAGS)
build/diag_v2_%: tests/test_v2.c $(SRC) | build
	$(CC) $(CFLAGS) -DRR_DIAG -DRR_PROFILE=$* $< -o $@ $(LDFLAGS)
build/test_v2_9789_ct1: tests/test_v2.c $(SRC) | build
	$(CC) $(CFLAGS) -DRR_PROFILE=9789 -DRR_DEPTH=1 $< -o $@ $(LDFLAGS)
build/dudect_v2_%: tests/dudect_v2.c tests/test_v2.c $(SRC) | build
	$(CC) $(CFLAGS) -DRR_PROFILE=$* $< -o $@ $(LDFLAGS)
build/kat: tests/kat.c build/librr_ilrpc.a | build
	$(CC) $(CFLAGS) $< build/librr_ilrpc.a -o $@ $(LDFLAGS)
build/bench_v2: tests/bench_v2.c build/librr_ilrpc.a | build
	$(CC) $(CFLAGS) $< build/librr_ilrpc.a -o $@ $(LDFLAGS)
build/bench_tcp_gcm: tests/bench_tcp_gcm.c build/librr_ilrpc.a | build
	$(CC) $(CFLAGS) $< build/librr_ilrpc.a -o $@ $(LDFLAGS)

# Quick functional gate (minutes); the full v2 campaign is tests/run_all.sh.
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
	./build/kat

san:
	tests/run_san.sh

clean:
	rm -rf build

.PHONY: all test san clean

# Control-flow trace: KEM + harness instrumented, callback not.
build/trace_v2_%: tests/trace_v2.c tests/trace_cb.c tests/harness.h $(SRC) | build
	$(CC) -O3 -std=gnu11 -march=native -Iinclude -c tests/trace_cb.c -o build/trace_cb.o
	$(CC) -O3 -std=gnu11 -march=native -Iinclude -fsanitize-coverage=trace-pc -DRR_PROFILE=$* tests/trace_v2.c build/trace_cb.o -o $@ $(LDFLAGS)

build/decaps_timing_9789_ct%: tools/decaps_timing.c $(SRC) | build
	$(CC) $(CFLAGS) -DRR_PROFILE=9789 -DRR_DEPTH=$* $< -o $@ $(LDFLAGS)
