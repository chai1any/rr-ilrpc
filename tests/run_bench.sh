#!/usr/bin/env bash
# Benchmarks (run on an otherwise idle machine). Logs to results/.
# pipefail makes a failing benchmark binary fail the script even though its output goes through tee;
# each log is then checked for its expected summary output.
set -euo pipefail
cd "$(dirname "$0")/.."
. tests/lib_check.sh
R=results
make -s build/bench_v2 build/bench_tcp_gcm build/decaps_timing_9789_ct1 build/decaps_timing_9789_ct2
echo "== single-core latency: 7 interleaved runs x 2,000 exchanges, pinned to cpu 39" | tee $R/bench_latency.log
taskset -c 39 ./build/bench_v2 lat 7 2000 | tee -a $R/bench_latency.log
grep -q '^| RR-ILRPC-103-97' $R/bench_latency.log && grep -q '^| RR-ILRPC-97-89' $R/bench_latency.log ||
  fail "$R/bench_latency.log: summary table rows missing"
echo "== live loopback TCP + AES-256-GCM: 7 runs x 2,000 exchanges, server cpu 39, client cpu 37" | tee $R/bench_tcp_gcm.log
./build/bench_tcp_gcm 7 2000 39 37 | tee -a $R/bench_tcp_gcm.log
grep -q '^| RR-ILRPC' $R/bench_tcp_gcm.log || fail "$R/bench_tcp_gcm.log: summary table rows missing"
echo "== RR-ILRPC-97-89 decoder comparison, CT-1 (511-w single scan) vs CT-2 (shipped), 7 alternating runs, cpu 39" | tee $R/ct1_vs_ct2_97_89.log
for i in 1 2 3 4 5 6 7; do
  taskset -c 39 ./build/decaps_timing_9789_ct1 2000 | tee -a $R/ct1_vs_ct2_97_89.log
  taskset -c 39 ./build/decaps_timing_9789_ct2 2000 | tee -a $R/ct1_vs_ct2_97_89.log
done
echo "== multi-core full-exchange throughput (10 s per point)" | tee $R/bench_mt.log
for t in 1 8 32 64; do ./build/bench_v2 mt $t 10 | tee -a $R/bench_mt.log; done
echo "benchmarks complete: every binary exited 0"
