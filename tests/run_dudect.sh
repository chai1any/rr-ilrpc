#!/bin/sh
# 11 dudect jobs (6 class pairs for 103-97, 5 for 97-89), each 10,000,000 measurements on its own
# physical core (29..39; SMT siblings 69..79 left idle). The primary pair (103-97 forced delta=3)
# runs on core 39. Pools: 262,144 independently generated samples per class, built on cpus 0-28, 40-68.
# Usage: tests/run_dudect.sh [measurements] [pool]
set -eu
N=${1:-10000000}
P=${2:-262144}
OUT=results/dudect
mkdir -p "$OUT"
make -s build/dudect_v2_10397 build/dudect_v2_9789
run() { # profile pair cpu
  nohup ./build/dudect_v2_$1 "$2" "$N" "$P" "$3" 0 29 40 29 > "$OUT/dudect_$1_pair$2.log" 2>&1 &
}
run 10397 5 39; run 10397 4 38; run 10397 3 37; run 10397 1 36; run 10397 2 35; run 10397 6 34
run 9789 4 33; run 9789 3 32; run 9789 1 31; run 9789 2 30; run 9789 6 29
wait
grep -h RESULT "$OUT"/dudect_*.log
