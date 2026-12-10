#!/bin/sh
# ASan + UBSan suite under two toolchains (logs to stdout).
#  - gcc 14:   -fsanitize=address,undefined; ASan fake-stack (use-after-return) disabled because GCC
#              emits 64-byte-aligned AVX-512 spills that its fake stack does not align (vmovdqa64 #GP).
#  - clang 19: -fsanitize=address,undefined with detect_stack_use_after_return=1 and leak detection.
set -eu
CPUS=${1:-0-28}
T=$(taskset -c "$CPUS" nproc)
SANF="-O1 -g -std=gnu11 -march=native -fsanitize=address,undefined -fno-sanitize-recover=all -Iinclude"
for cc in gcc clang; do
  for p in 10397 9789; do $cc $SANF -DRR_PROFILE=$p tests/test_v2.c -o build/san_${cc}_$p -lcrypto -lpthread -lm; done
  $cc $SANF -DRR_PROFILE=10397 -c src/rr.c -o build/san_${cc}_rr10397.o
  $cc $SANF -DRR_PROFILE=9789 -c src/rr.c -o build/san_${cc}_rr9789.o
  $cc $SANF tests/kat.c build/san_${cc}_rr10397.o build/san_${cc}_rr9789.o -o build/san_${cc}_kat -lcrypto -lpthread -lm
  if [ $cc = gcc ]; then UAR=0; else UAR=1; fi
  export ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:detect_stack_use_after_return=$UAR
  export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
  echo "== $($cc --version | head -1) | ASAN_OPTIONS=$ASAN_OPTIONS"
  for p in 10397 9789; do
    taskset -c "$CPUS" ./build/san_${cc}_$p natural 10000 "$T"
    for d in 1 2 3; do
      [ $p = 9789 ] && [ $d = 3 ] && continue
      taskset -c "$CPUS" ./build/san_${cc}_$p forced $d 1000 "$T"
    done
    taskset -c "$CPUS" ./build/san_${cc}_$p invalid 2000
  done
  mkdir -p build/san_kat_$cc
  taskset -c "$CPUS" ./build/san_${cc}_kat build/san_kat_$cc 100
  cmp build/san_kat_$cc/rr103_97.kat results/kat/rr103_97.kat && cmp build/san_kat_$cc/rr97_89.kat results/kat/rr97_89.kat && echo "sanitized KAT output identical to release KAT files"
done
echo "sanitizer suite: 0 sanitizer reports (any report aborts this script with a nonzero status)"
