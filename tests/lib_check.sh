# Result validators shared by tests/run_*.sh (bash; source after `set -euo pipefail`).
# Each validator parses the key=value lines a test binary printed and exits nonzero unless the
# exact expected outcome is present. Exit codes are checked separately by the callers.

# kv <key> <line>: value of key=value in line (empty if absent).
kv() { sed -n "s/.*[[:space:]]$1=\([^[:space:]]*\).*/\1/p; s/^$1=\([^[:space:]]*\).*/\1/p" <<<"$2" | head -n1; }

fail() { echo "VALIDATION FAILED: $*" >&2; exit 1; }

# expect_exchange <log> <trials> <correct> <rejected>
# Exactly one summary line (mode=forced|natural) with the given trial, correct and rejected counts
# and wrong_key=0.
expect_exchange() {
  local log=$1 n=$2 want_ok=$3 want_rej=$4 lines line
  lines=$(grep -E '(^|[[:space:]])mode=(forced|natural)[[:space:]]' "$log" || true)
  [ "$(grep -c . <<<"$lines")" = 1 ] && [ -n "$lines" ] || fail "$log: expected exactly one summary line"
  line=$lines
  [ "$(kv trials "$line")" = "$n" ] || fail "$log: trials=$(kv trials "$line"), expected $n"
  [ "$(kv correct "$line")" = "$want_ok" ] || fail "$log: correct=$(kv correct "$line"), expected $want_ok"
  [ "$(kv rejected "$line")" = "$want_rej" ] || fail "$log: rejected=$(kv rejected "$line"), expected $want_rej"
  [ "$(kv wrong_key "$line")" = 0 ] || fail "$log: wrong_key=$(kv wrong_key "$line"), expected 0"
  echo "PASS $log: trials=$n correct=$want_ok rejected=$want_rej wrong_key=0"
}

# expect_invalid <log> <count>
# Every malformed-ciphertext kind: count = equals_SHAKE256_rej = deterministic, accepted_as_valid = 0,
# kinds summing to <count>; malformed public keys: every encapsulation returned -1.
expect_invalid() {
  local log=$1 want=$2 total=0 kinds=0 line c
  while IFS= read -r line; do
    c=$(kv count "$line")
    [ -n "$c" ] && [ "$(kv equals_SHAKE256_rej "$line")" = "$c" ] && [ "$(kv deterministic "$line")" = "$c" ] &&
      [ "$(kv accepted_as_valid "$line")" = 0 ] || fail "$log: bad invalid-ciphertext line: $line"
    total=$((total + c)); kinds=$((kinds + 1))
  done < <(grep -E '[[:space:]]invalid=' "$log")
  [ "$total" = "$want" ] && [ "$kinds" -ge 7 ] || fail "$log: $kinds kinds totalling $total, expected $want"
  line=$(grep -E 'malformed_pk' "$log" || true)
  [ -n "$line" ] && [ "$(kv count "$line")" -gt 0 ] && [ "$(kv count "$line")" = "$(kv encaps_returned_minus1 "$line")" ] ||
    fail "$log: malformed public-key check missing or failed"
  echo "PASS $log: $total malformed ciphertexts in $kinds kinds, $(kv count "$line") malformed public keys"
}

# expect_dudect <log> <measurements>
# One RESULT line with the requested measurements, measurements - 100,000 counted, zero bad outputs,
# max |t| below 4.5 and verdict PASS.
expect_dudect() {
  local log=$1 n=$2 line
  line=$(grep '^RESULT ' "$log" || true)
  [ "$(grep -c '^RESULT ' "$log" || true)" = 1 ] || fail "$log: expected exactly one RESULT line"
  [ "$(kv measurements "$line")" = "$n" ] || fail "$log: measurements=$(kv measurements "$line"), expected $n"
  [ "$(kv counted "$line")" = "$((n - 100000))" ] || fail "$log: counted=$(kv counted "$line"), expected $((n - 100000))"
  [ "$(kv bad_outputs "$line")" = 0 ] || fail "$log: bad_outputs=$(kv bad_outputs "$line")"
  awk -v t="$(kv max_abs_t_over_101_tests "$line")" 'BEGIN { exit !(t != "" && t + 0 < 4.5) }' ||
    fail "$log: max |t| = $(kv max_abs_t_over_101_tests "$line") (threshold 4.5)"
  [ "$(kv verdict "$line")" = "PASS(|t|<4.5)" ] || fail "$log: verdict=$(kv verdict "$line")"
  echo "PASS $log: $(kv build "$line") pair=$(kv pair "$line") counted=$(kv counted "$line") max|t|=$(kv max_abs_t_over_101_tests "$line")"
}

# expect_kat <log> <vectors>: both profiles report <vectors> vectors and failures=0.
expect_kat() {
  local log=$1 n=$2 p line
  for p in RR-ILRPC-103-97 RR-ILRPC-97-89; do
    line=$(grep "^$p vectors=" "$log" || true)
    [ "$(kv vectors "$line")" = "$n" ] && [ "$(kv failures "$line")" = 0 ] || fail "$log: $p KAT line missing or failed"
  done
  echo "PASS $log: $n vectors per profile, 0 failures"
}
