#!/usr/bin/env bash
# 11 dudect jobs (6 class pairs for 103-97, 5 for 97-89), each N measurements (default 10,000,000:
# 100,000 calibration + 9,900,000 counted) on its own physical core (29..39; SMT siblings 69..79 left
# idle). The primary pair (103-97 forced delta=3) runs on core 39. Pools: P (default 262,144)
# independently generated samples per class, built on cpus 0-28, 40-68.
#
# Builds:
#   pairs 1, 2, 6 (valid vs bit-flip, valid vs all-zero, fixed vs random key):
#       build/dudect_v2_<profile>         PRODUCTION: public API linked against build/librr_ilrpc.a
#   pairs 3, 4, 5 (valid vs planted delta = 1, 2, 3):
#       build/dudect_v2_oracle_<profile>  ORACLE TEST BUILD: src/rr.c compiled with RR_TEST_ORACLE
# (The archived results/dudect logs from before this split were all produced by the oracle test build.)
#
# Usage: tests/run_dudect.sh [measurements] [pool]
set -euo pipefail
cd "$(dirname "$0")/.."
. tests/lib_check.sh
N=${1:-10000000}
P=${2:-262144}
OUT=results/dudect
mkdir -p "$OUT"
make -s build/dudect_v2_10397 build/dudect_v2_9789 build/dudect_v2_oracle_10397 build/dudect_v2_oracle_9789
declare -A PID=()
run() { # profile pair cpu
  local bin=./build/dudect_v2_$1
  case $2 in 3|4|5) bin=./build/dudect_v2_oracle_$1 ;; esac
  nohup "$bin" "$2" "$N" "$P" "$3" 0 29 40 29 > "$OUT/dudect_$1_pair$2.log" 2>&1 &
  PID[$1_pair$2]=$!
}
run 10397 5 39; run 10397 4 38; run 10397 3 37; run 10397 1 36; run 10397 2 35; run 10397 6 34
run 9789 4 33; run 9789 3 32; run 9789 1 31; run 9789 2 30; run 9789 6 29
failed=0
for job in "${!PID[@]}"; do
  if wait "${PID[$job]}"; then echo "exit 0: $job"; else echo "exit $?: $job" >&2; failed=1; fi
done
[ "$failed" = 0 ] || fail "at least one dudect job exited nonzero (see $OUT)"
for job in "${!PID[@]}"; do
  expect_dudect "$OUT/dudect_$job.log" "$N"
done
grep -h '^RESULT ' "$OUT"/dudect_*.log
echo "dudect: all ${#PID[@]} jobs PASS"
