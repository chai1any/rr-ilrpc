CC      ?= gcc
CFLAGS  ?= -O3 -std=gnu11 -march=native -Wall -Wextra -Wno-unused-function -Iinclude
LDFLAGS ?= -lcrypto -lpthread -lm

all: build/librr_ilrpc.a build/test_rr83 build/test_rr103 build/live_tls_kex_bench

build:
	mkdir -p build

build/rr83.o: src/rr.c src/arith.h src/repair.h include/rr_ilrpc.h | build
	$(CC) $(CFLAGS) -DRR_N=83 -c src/rr.c -o $@

build/rr103.o: src/rr.c src/arith.h src/repair.h include/rr_ilrpc.h | build
	$(CC) $(CFLAGS) -DRR_N=103 -c src/rr.c -o $@

build/librr_ilrpc.a: build/rr83.o build/rr103.o
	ar rcs $@ $^

build/test_rr83: tests/test_rr.c src/rr.c src/arith.h src/repair.h include/rr_ilrpc.h | build
	$(CC) $(CFLAGS) -DRR_N=83 tests/test_rr.c -o $@ $(LDFLAGS)

build/test_rr103: tests/test_rr.c src/rr.c src/arith.h src/repair.h include/rr_ilrpc.h | build
	$(CC) $(CFLAGS) -DRR_N=103 tests/test_rr.c -o $@ $(LDFLAGS)

build/live_tls_kex_bench: examples/live_tls_kex_bench.c build/librr_ilrpc.a include/rr_ilrpc.h | build
	$(CC) $(CFLAGS) examples/live_tls_kex_bench.c build/librr_ilrpc.a -o $@ $(LDFLAGS)

test: all
	./build/test_rr83 check 2000 200 200
	./build/test_rr103 check 2000 200 200
	./build/live_tls_kex_bench 200

san: | build
	$(CC) -O1 -g -std=gnu11 -march=native -fsanitize=address,undefined -fno-sanitize-recover=all -Iinclude -DRR_N=83 tests/test_rr.c -o build/san83 $(LDFLAGS)
	$(CC) -O1 -g -std=gnu11 -march=native -fsanitize=address,undefined -fno-sanitize-recover=all -Iinclude -DRR_N=103 tests/test_rr.c -o build/san103 $(LDFLAGS)
	./build/san83 check 100 50 40
	./build/san103 check 100 50 40

clean:
	rm -rf build

.PHONY: all test san clean
