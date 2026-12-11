#!/usr/bin/env bash
# ASan + UBSan suite under two toolchains (logs to stdout).
#  - gcc 14:   -fsanitize=address,undefined; ASan fake-stack (use-after-return) disabled because GCC
#              emits 64-byte-aligned AVX-512 spills that its fake stack does not align (vmovdqa64 #GP).
#  - clang 19: -fsanitize=address,undefined with detect_stack_use_after_return=1 and leak detection.
# Every run's exit status is checked and every log is validated for the exact expected counts.
# Sanitized KAT output goes to a temporary directory and must be byte-identical to results/kat.
set -euo pipefail
cd "$(dirname "$0")/.."
. tests/lib_check.sh
CPUS=${1:-0-$(( $(nproc --all) < 29 ? $(nproc --all) - 1 : 28 ))}
T=$(taskset -c "$CPUS" nproc)
mkdir -p build
LOGDIR=$(mktemp -d)
trap 'rm -rf "$LOGDIR"' EXIT
SANF="-O1 -g -std=gnu11 -march=native -fsanitize=address,undefined -fno-sanitize-recover=all -Iinclude"
step() { # name cmd...  (output to stdout and $LOGDIR/name.log; the command's own status decides)
  local name=$1; shift
  taskset -c "$CPUS" "$@" 2>&1 | tee "$LOGDIR/$name.log"
}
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
    step ${cc}_${p}_natural ./build/san_${cc}_$p natural 10000 "$T"
    expect_exchange "$LOGDIR/${cc}_${p}_natural.log" 10000 10000 0
    for d in 1 2 3; do
      [ $p = 9789 ] && [ $d = 3 ] && continue
      step ${cc}_${p}_forced$d ./build/san_${cc}_$p forced $d 1000 "$T"
      expect_exchange "$LOGDIR/${cc}_${p}_forced$d.log" 1000 1000 0
    done
    step ${cc}_${p}_invalid ./build/san_${cc}_$p invalid 2000
    expect_invalid "$LOGDIR/${cc}_${p}_invalid.log" 2000
  done
  KD=$(mktemp -d -p "$LOGDIR")
  step ${cc}_kat ./build/san_${cc}_kat "$KD" 100 results/kat
  expect_kat "$LOGDIR/${cc}_kat.log" 100
  cmp "$KD/rr103_97.kat" results/kat/rr103_97.kat
  cmp "$KD/rr97_89.kat" results/kat/rr97_89.kat
  echo "sanitized KAT output identical to release KAT files"
done
echo "sanitizer suite: all runs PASS, 0 sanitizer reports (any report aborts this script with a nonzero status)"
