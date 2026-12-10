#!/bin/sh
# Static constant-time audit of the production objects + control-flow trace equality.
# Usage: tests/audit_ct.sh [samples_per_class]   (run from the repository root after `make`)
set -eu
PER=${1:-20}
CC=${CC:-gcc}
mkdir -p build
for p in 10397 9789; do
  obj=build/rr$p.o
  echo "== static audit: $obj ($( $CC --version | head -1 ), -O3 -march=native)"
  objdump -d --no-show-raw-insn "$obj" > build/rr$p.dis
  echo "hardware divide instructions (div/idiv/divq...): $(grep -cE '\s(div|idiv)[bwlq]?\s' build/rr$p.dis || true)"
  echo "variable-latency vector/fp divide or sqrt (vdiv*/vsqrt*/sqrt*): $(grep -cE '\s(v?div[ps][sd]|v?sqrt[ps][sd])\s' build/rr$p.dis || true)"
  echo "calls to non-CT libc compare (memcmp/strcmp/bcmp): $(grep -cE 'call.*<(memcmp|strcmp|bcmp)' build/rr$p.dis || true)"
  echo "conditional branches per function (jcc inventory; data-independence is established by the trace test below):"
  awk '/^[0-9a-f]+ <.*>:$/ {fn=$2} /\tj[a-z]+ / && !/\tjmp / {n[fn]++} END {for (f in n) printf "  %-44s %d\n", f, n[f]}' build/rr$p.dis | sort
  echo "external call targets (relocations):"
  objdump -dr "$obj" | grep -oE 'R_X86_64_PLT32\s+\S+' | awk '{print $2}' | sed 's/-0x4$//' | sort | uniq -c | sed 's/^/  /'
done
echo "== dynamic control-flow trace (GCC -fsanitize-coverage=trace-pc, every basic block of the KEM)"
make -s build/trace_v2_10397 build/trace_v2_9789
./build/trace_v2_10397 "$PER"
./build/trace_v2_9789 "$PER"
echo "== negative control: one deliberate secret branch (if (ny != Y_BASE) nop) must be detected"
$CC -O3 -std=gnu11 -march=native -Iinclude -c tests/trace_cb.c -o build/trace_cb.o
$CC -O3 -std=gnu11 -march=native -Iinclude -fsanitize-coverage=trace-pc -DRR_TRACE_NEGATIVE_CONTROL \
    -DRR_PROFILE=10397 tests/trace_v2.c build/trace_cb.o -o build/trace_neg -lcrypto -lpthread -lm
if ./build/trace_neg 3 | grep RESULT | grep -q FAIL; then echo "negative control: DETECTED (trace test is sensitive)"; else echo "negative control: NOT DETECTED"; exit 1; fi
