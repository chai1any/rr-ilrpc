#!/usr/bin/env bash
# Full v2 correctness campaign. Logs go to results/. Usage: tests/run_all.sh [cpu-list]
# cpu-list restricts the parallel jobs (default: all online cpus); thread count follows the list size.
# Every step's exit status is checked (pipefail) and every log is validated for the exact expected
# outcome; any deviation stops the campaign with a nonzero status.
set -euo pipefail
cd "$(dirname "$0")/.."
. tests/lib_check.sh
CPUS=${1:-0-$(($(nproc --all) - 1))}
T=$(taskset -c "$CPUS" nproc)
R=results
mkdir -p "$R"
make -s build/test_v2_10397 build/test_v2_9789 build/test_v2_9789_ct1 build/kat
run() { # name cmd...  (exit status of the command, not of tee, decides)
  local name=$1; shift
  echo "\$ $*" | tee "$R/$name.log"
  taskset -c "$CPUS" "$@" 2>&1 | tee -a "$R/$name.log"
}
# 1. forced exact-defect trials through full decapsulation (re-encryption + key comparison)
run forced_103_97_d1 ./build/test_v2_10397 forced 1 10000 "$T"; expect_exchange "$R/forced_103_97_d1.log" 10000 10000 0
run forced_103_97_d2 ./build/test_v2_10397 forced 2 10000 "$T"; expect_exchange "$R/forced_103_97_d2.log" 10000 10000 0
run forced_103_97_d3 ./build/test_v2_10397 forced 3 10000 "$T"; expect_exchange "$R/forced_103_97_d3.log" 10000 10000 0
run forced_97_89_d1  ./build/test_v2_9789 forced 1 10000 "$T";  expect_exchange "$R/forced_97_89_d1.log" 10000 10000 0
run forced_97_89_d2  ./build/test_v2_9789 forced 2 10000 "$T";  expect_exchange "$R/forced_97_89_d2.log" 10000 10000 0
# CT-1 comparison decoder on 97-89: delta=1 must pass; delta=2 is outside its design and is a
# negative control whose exact expected outcome is 0 correct, 1,000 rejected, 0 wrong keys
# (test_v2 exits 1 because not every trial was correct; that status is expected here).
run ct1_97_89_d1 ./build/test_v2_9789_ct1 forced 1 10000 "$T"; expect_exchange "$R/ct1_97_89_d1.log" 10000 10000 0
set +e
run ct1_97_89_d2 ./build/test_v2_9789_ct1 forced 2 1000 "$T"
st=$?
set -e
[ "$st" = 1 ] || fail "CT-1 delta=2 negative control exited $st, expected 1"
expect_exchange "$R/ct1_97_89_d2.log" 1000 0 1000
# 2. natural unconditioned exchanges
run natural_103_97 ./build/test_v2_10397 natural 1000000 "$T"; expect_exchange "$R/natural_103_97.log" 1000000 1000000 0
run natural_97_89  ./build/test_v2_9789 natural 1000000 "$T";  expect_exchange "$R/natural_97_89.log" 1000000 1000000 0
# 3. malformed / adversarial ciphertexts (8 kinds x 2,500) and malformed public keys
run invalid_103_97 ./build/test_v2_10397 invalid 20000; expect_invalid "$R/invalid_103_97.log" 20000
run invalid_97_89  ./build/test_v2_9789 invalid 20000;  expect_invalid "$R/invalid_97_89.log" 20000
# 4. deterministic KATs: two independent fresh generations in temporary directories, each compared
#    byte for byte with the immutable checked-in vectors in results/kat (never overwritten here;
#    regenerating them is the maintainer target `make kat-update`).
K1=$(mktemp -d); K2=$(mktemp -d)
trap 'rm -rf "$K1" "$K2"' EXIT
run kat ./build/kat "$K1" 100 "$R/kat"
./build/kat "$K2" 100 "$R/kat" > /dev/null
expect_kat "$R/kat.log" 100
for f in rr103_97.kat rr97_89.kat; do
  cmp "$K1/$f" "$R/kat/$f"
  cmp "$K2/$f" "$R/kat/$f"
done
echo "KAT files reproducible and identical to $R/kat" | tee -a "$R/kat.log"
echo "campaign complete: all steps PASS"
