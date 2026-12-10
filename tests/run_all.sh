#!/bin/sh
# Full v2 correctness campaign. Logs go to results/. Usage: tests/run_all.sh [cpu-list]
# cpu-list restricts the parallel jobs (default: all cpus); thread count follows the list size.
set -eu
CPUS=${1:-0-79}
T=$(taskset -c "$CPUS" nproc)
R=results
mkdir -p $R
make -s build/test_v2_10397 build/test_v2_9789 build/test_v2_9789_ct1 build/kat
run() { name=$1; shift; echo "\$ $*" | tee $R/$name.log; taskset -c "$CPUS" "$@" 2>&1 | tee -a $R/$name.log; }
# 1. forced exact-defect trials through full decapsulation (re-encryption + key comparison)
run forced_103_97_d1 ./build/test_v2_10397 forced 1 10000 "$T"
run forced_103_97_d2 ./build/test_v2_10397 forced 2 10000 "$T"
run forced_103_97_d3 ./build/test_v2_10397 forced 3 10000 "$T"
run forced_97_89_d1  ./build/test_v2_9789 forced 1 10000 "$T"
run forced_97_89_d2  ./build/test_v2_9789 forced 2 10000 "$T"
# CT-1 comparison decoder on 97-89: delta=1 must pass, delta=2 is outside its design
run ct1_97_89_d1 ./build/test_v2_9789_ct1 forced 1 10000 "$T"
run ct1_97_89_d2 ./build/test_v2_9789_ct1 forced 2 1000 "$T" || true
# 2. natural unconditioned exchanges
run natural_103_97 ./build/test_v2_10397 natural 1000000 "$T"
run natural_97_89  ./build/test_v2_9789 natural 1000000 "$T"
# 3. malformed / adversarial ciphertexts (8 kinds x 2,500)
run invalid_103_97 ./build/test_v2_10397 invalid 20000
run invalid_97_89  ./build/test_v2_9789 invalid 20000
# 4. deterministic KATs (generated twice, must be byte-identical)
mkdir -p $R/kat build/kat2
run kat ./build/kat $R/kat 100
./build/kat build/kat2 100 > /dev/null
cmp $R/kat/rr103_97.kat build/kat2/rr103_97.kat && cmp $R/kat/rr97_89.kat build/kat2/rr97_89.kat && echo "KAT files reproducible" | tee -a $R/kat.log
echo "campaign complete"
