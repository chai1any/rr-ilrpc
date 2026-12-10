# RR-ILRPC v2 — verification and benchmark summary

Environment ([environment.txt](environment.txt)):

- AMD EPYC 9B45: 40 cores × 2 SMT, 1 socket
- Linux 6.12.113
- GCC 14.2.0 (`-O3 -std=gnu11 -march=native`) and clang 19.1.7 (sanitizer cross-check)
- OpenSSL 3.5.10 (1 Dec 2026). The brief named 3.5.9, but 3.5.10 is what is installed and measured.

Every number below is copied from a raw log in this directory.

## 1. Parameters and moduli

| Profile | (n,m,r,d) | PK | CT | Total | vs ML-KEM-1024 | Chart secret `tb` | Repair |
|---|---|---:|---:|---:|---:|---:|---|
| RR-ILRPC-103-97 | (103,97,8,9) | 1,249 | 1,146 | **2,395 B** | −23.6% | 712 bit = 89 B | CT-3 |
| RR-ILRPC-97-89 | (97,89,8,9) | 1,080 | 983 | **2,063 B** | −34.2% | 648 bit = 81 B | CT-2 |

Irreducibility ([polys.txt](polys.txt)): z^97+z^6+1, z^89+z^38+1, X^103+X^9+1 and X^97+X^6+1 are all irreducible
over F_2, by both sympy and an independent Rabin test. gcd(103,97) = gcd(97,89) = 1, so each ring modulus stays
irreducible over its coefficient field.

Modeled DFR: exact rationals ([dfr_model.txt](dfr_model.txt), [defect_model.txt](defect_model.txt)), with the
iid rank model for the defect and Möbius inversion for the product deficiency p_S.

| Profile | P(δ=1) | P(δ=2) | P(δ=3) | P(δ≥4) | p_S | Union bound at shipped depth |
|---|---:|---:|---:|---:|---:|---:|
| 103-97 | 2^-31.00 | 2^-64.58 | 2^-100.39 | 2^-138.30 | 2^-136.00 | **2^-135.733** (depth 3) |
| 97-89 | 2^-25.00 | 2^-52.58 | 2^-82.39 | 2^-114.30 | 2^-72.00 | **2^-71.999** (depth 2); CT-1 would be 2^-52.585 |

These figures assume perfect repair up to the depth. Section 9 covers what is actually established.

## 2. KDF (v2)

All hashes are SHAKE256 over `"RR-ILRPC-103-97/v2/"` or `"RR-ILRPC-97-89/v2/"`, then a purpose tag, then
fixed-length inputs:

- `coins = H(…"coins" ‖ pkh ‖ tb)`
- `key = H(…"key" ‖ pkh ‖ tb ‖ ct)`, derived directly from the full chart secret with no 32-byte intermediate
- `reject = H(…"rej" ‖ z[64] ‖ ct)`
- `pkh = SHA3-256(pk)`
- the key-generation structure seed is 64 bytes (`…"keygen"`); together with z, a key-generation seed is 128 B.

## 3. Correctness campaign ([campaign.log](campaign.log) and per-run logs)

Planted ("forced") trials draw the coin bits uniformly from the solutions of δ random syndrome functionals,
through a test-only programmable coin oracle. Each trial verifies dim S = 72 − δ exactly (0 resampled draws
were needed), then runs the full `decaps` (repair, re-encryption, FO check) and compares all 32 key bytes.

| Run | Trials | Correct | Rejected | Wrong key |
|---|---:|---:|---:|---:|
| 103-97 forced δ=1 | 10,000 | **10,000** | 0 | 0 |
| 103-97 forced δ=2 | 10,000 | **10,000** | 0 | 0 |
| 103-97 forced δ=3 | 10,000 | **10,000** | 0 | 0 |
| 97-89 forced δ=1 (CT-2) | 10,000 | **10,000** | 0 | 0 |
| 97-89 forced δ=2 (CT-2) | 10,000 | **10,000** | 0 | 0 |
| 97-89 forced δ=1, CT-1 comparison build | 10,000 | 10,000 | 0 | 0 |
| 97-89 forced δ=2, CT-1 comparison build | 1,000 | 0 | 1,000 | 0 (outside CT-1's depth, as expected) |
| 103-97 natural exchanges | 1,000,000 | **1,000,000** | 0 | 0 |
| 97-89 natural exchanges | 1,000,000 | **1,000,000** | 0 | 0 |

Decoder diagnostics, final algorithm with a ground-truth observer ([diag_100k.log](diag_100k.log)): 100,000
planted trials each for 103-97 δ=1/2/3 and 97-89 δ=1/2.

- All **500,000/500,000** were correct.
- In every stage, **0** voted (peeled) vectors fell outside the true bad-functional space.
- Spurious *candidates* do occur: for example, 1,098 among 1.99 M stage-1 candidates at δ=3. The vote always
  discarded them.

## 4. Malformed inputs ([invalid_independent_ref.log](invalid_independent_ref.log))

Each profile was tested with 8 kinds × 2,500 = 20,000 malformed ciphertexts: single bit flip, all-zero,
all-0xFF, one non-canonical trailing bit, a valid ciphertext under the wrong secret key, random bytes,
last-data-byte flip, and swapped halves. For every one:

- the output equals an **independently computed** `SHAKE256("RR-ILRPC-…/v2/rej" ‖ z ‖ ct)` bit for bit (raw EVP
  in the test, not the library's hash);
- the output is identical on repeated decapsulation;
- it is never accepted as the valid key.

Non-canonical public keys: 200/200 per profile make `encaps` return −1.

## 5. Sanitizers ([sanitizers.log](sanitizers.log))

The suite ran under two configurations:

- GCC 14 ASan+UBSan, with use-after-return off. GCC's fake stack misaligns 64-byte AVX-512 spills:
  `vmovdqa64` faults in `vote()` only when fake-stack is on. This is diagnosed in the toolchain, not the code.
- clang 19 ASan+UBSan with `detect_stack_use_after_return=1` and leak detection.

Per toolchain and profile, it covered 10,000 natural roundtrips, 1,000 planted trials per defect stratum,
2,000 invalid ciphertexts, and the 100-vector KATs. Result: **0 reports**, exit 0. The sanitized KAT files are
byte-identical to the release KATs.

## 6. KATs ([kat/](kat/), [kat.log](kat.log))

| File | Vectors | SHA-256 |
|---|---:|---|
| `rr103_97.kat` | 100 | `35c38188b00b12de0e3bd5b4f27d56a94a25b9a8fb01392a77c69d8709967e52` |
| `rr97_89.kat` | 100 | `b2d20d3fa15a14fa4a7c03ec64537f66f73f3053783b33e2b3d6fc6ea150d055` |

Each record holds seed, coins, pk, ct, ss, and the implicit-rejection key for ct with bit 0 flipped. Both files
are reproducible byte-for-byte across runs and builds.

## 7. Constant-time evidence

**Static** ([audit_ct.log](audit_ct.log)), on the production objects:

- 0 `div`/`idiv`, 0 vector/FP divide or sqrt, 0 calls to `memcmp`/`strcmp`/`bcmp`.
- External calls are only OpenSSL EVP/SHAKE/SHA3, `CRYPTO_memcmp`, `OPENSSL_cleanse`, `RAND_priv_bytes`,
  `memcpy`/`memset`/`strlen`, and asserts on public table setup.
- Conditional branches are inventoried per function in the log. The dynamic trace below establishes that they
  are data-independent.

**Dynamic control-flow trace.** The whole KEM plus harness were built with GCC `-fsanitize-coverage=trace-pc`.
Each trace is an FNV-1a hash of every basic-block PC, relative to the callback so it is ASLR-stable. Ten input
classes × 20 samples per profile were traced: valid, δ=1, δ=2, δ=3, bit flip, all-zero, all-0xFF, non-canonical,
random, and wrong key. Every sample of every class gave one identical trace per operation:

| Profile | Decaps trace | Blocks | KeyGen | Encaps |
|---|---|---:|---|---|
| 103-97 | `29cc97b0d3410a5f` | 349,230 | `/111,372` blocks | `/4,928` blocks |
| 97-89 | `4775660c90d697dd` | 116,753 | `/91,328` blocks | `/4,475` blocks |

Negative control: inserting a single `if (ny != Y_BASE) nop` is **detected**.

**dudect** ([dudect/](dudect/)):

- 10,000,000 measurements per class pair, of which the first 100,000 calibrate the crop thresholds.
- Each class has its own pool of **262,144 independently generated** samples: fresh key, fresh chart secret,
  fresh ciphertext (the fixed-key class shares one key).
- Classes are interleaved in shuffled balanced blocks. Each sample is copied into one working buffer before
  timing. `rdtscp`+`lfence`.
- Each job is pinned to its own physical core (29–39; the δ=3 pair on core 39), with SMT siblings idle.
- Welch t is computed on the raw distribution plus 100 dudect percentile crops. Every output key was checked.

| Profile | Pair | Core | t (raw) | t (crop 50%) | t (crop ≈90%) | **max \|t\| over 101 tests** | Bad outputs |
|---|---|---:|---:|---:|---:|---:|---:|
| 103-97 | valid vs bit-flip invalid | 36 | 1.359 | 1.984 | 1.231 | **2.652** | 0 |
| 103-97 | valid vs all-zero ct | 35 | −0.016 | −1.624 | −0.493 | **2.249** | 0 |
| 103-97 | valid vs forced δ=1 | 37 | −1.340 | 0.070 | −0.101 | **1.526** | 0 |
| 103-97 | valid vs forced δ=2 | 38 | 0.242 | −1.332 | −2.567 | **3.414** | 0 |
| 103-97 | valid vs forced δ=3 | 39 | −0.525 | −0.209 | 0.140 | **2.146** | 0 |
| 103-97 | fixed key vs random keys | 34 | 0.286 | −0.058 | −0.982 | **1.423** | 0 |
| 97-89 | valid vs bit-flip invalid | 31 | 0.021 | −0.708 | 1.658 | **3.173** | 0 |
| 97-89 | valid vs all-zero ct | 30 | 0.335 | 0.072 | 0.006 | **0.697** | 0 |
| 97-89 | valid vs forced δ=1 | 32 | 1.459 | 0.356 | 0.074 | **1.532** | 0 |
| 97-89 | valid vs forced δ=2 | 33 | −0.694 | −1.113 | −0.703 | **1.205** | 0 |
| 97-89 | fixed key vs random keys | 29 | −0.373 | −0.107 | −0.073 | **0.814** | 0 |

All 11 pass the |t| < 4.5 criterion, even when taking the maximum over 101 tests. For comparison, v1 reached
|t| = 3.32 on a 64-input pool at 800,000 measurements.

The forced classes run under a test build, so the coin oracle is present in both classes. It is branch-free and
armed for every measurement.

## 8. Benchmarks ([bench_latency.log](bench_latency.log), [bench_tcp_gcm.log](bench_tcp_gcm.log), [bench_mt.log](bench_mt.log), [ct1_vs_ct2_97_89.log](ct1_vs_ct2_97_89.log))

Single core 39, 7 interleaved runs × 2,000. Cells are the median of run medians (min–max of run medians), in µs:

| Scheme | KeyGen | Encaps | Decaps | Full exchange |
|---|---:|---:|---:|---:|
| RR-ILRPC-103-97 | 104.4 (104.3–104.5) | 13.7 (13.7–13.7) | **270.9** (270.5–271.6) | 391.1 (390.8–391.5) |
| RR-ILRPC-97-89 | 82.9 (82.8–82.9) | 12.3 (12.3–12.3) | **98.6** (98.5–98.6) | 193.9 (193.7–194.0) |
| ML-KEM-1024 | 51.9 (51.7–52.0) | 50.4 (50.3–50.5) | 45.3 (45.2–45.3) | 147.7 (147.4–147.9) |

Live loopback TCP + AES-256-GCM: 7 runs × 2,000 exchanges, server core 39, client core 37.

| Scheme | KEM wire | Total wire | RTT µs median (range) |
|---|---:|---:|---:|
| RR-ILRPC-103-97 | 2,395 | 2,581 | 434.9 (434.2–441.0) |
| RR-ILRPC-97-89 | 2,063 | 2,249 | 228.4 (228.1–229.3) |
| ML-KEM-1024 | 3,136 | 3,322 | 189.2 (189.1–189.5) |

Full exchanges per second (threads pinned to cpus 0..T−1; 64 threads uses 24 SMT siblings):

| Threads | 103-97 | 97-89 | ML-KEM-1024 |
|---:|---:|---:|---:|
| 1 | 2,564 | 5,096 | 6,705 |
| 8 | 19,595 | 40,203 | 52,774 |
| 32 | 71,775 | 144,507 | 174,823 |
| 64 | 95,831 | 195,065 | 219,561 |

97-89 decoder choice: CT-1 decaps 157.6–158.0 µs, versus 98.5–100.1 µs for CT-2 (7 alternating runs). CT-2 is
faster, passes 110,000/110,000 at δ=2 where CT-1 fails, and models at 2^-72.00. **CT-2 is shipped.**

The 103-97 CT-3 decaps of 270.9 µs meets the < 500 µs target and lands in the 250–400 µs aim. That is about
190× faster than the 52 ms 11,811-plane geometric covering.

## 9. Issues found, deviations from the brief, and open items

1. **Spurious rank-one hits are real at t = 5, m = 97.** The first CT-3 build peeled the span of all hits and
   failed 16/3,000 at δ=3. Every failure came from isolated candidates outside the bad space: 4-row kernels ×
   25-dim G give 100 products, which do not always span the 89-dim E^⊥. The 7-row scans at m=97 showed none, and
   at m=89 they appeared about once per 6,000 trials. **Fix:** each stage now uses a constant-time 16-slot
   majority vote and peels one vector, instead of a 2-slot echelon table, masked by a residual-defect counter
   (equivalent to the ny ≥ 26/27 masks).
2. **Schedule widened from the brief, on measured reliability.** The brief's schedule was 8 t=5 subsets in
   stage 1, then T_A/T_B, then T_A. On 100,000 δ=3 trials it failed 5 times: 4 complete stage-2 misses (T_A and
   T_B overlap in 5 rows, so their misses correlate), 1 stage-1 miss, and 1 stage-1 false vote. The shipped
   schedule is:
   - stage 1 (δ=3 only): 12 t=5 subsets;
   - stage 2: T_A, T_B plus 2 t=5 subsets;
   - stage 3: T_A.

   The 18 t=5 subsets have pairwise overlap ≤ 3, so no 4-row kernel repeats across scans. Result: 0/300,000
   failures, at 270.9 µs. A heavier variant (16 + 4 + 2 t=5 scans) was also 100,000/100,000 at ~350 µs and was
   not shipped. 97-89 stage 2 uses four 7-row subsets.
3. The brief's "zero dual slots create trivial e_j hits" concern does not arise in this dependency formulation.
   A zero product column contributes a unit dependency that forces u_j = 0. The active-column filter is kept
   anyway, as defence in depth. The ker(L_T)·F_rest harvest was not needed (rank-0 elements are rare at these
   t) and was not implemented.
4. **A development bug was caught by the diagnostics before any campaign ran.** A nonzero test (`ct_lt(0,x)`) was
   applied to full 64-bit bitmaps and broke all repairs. The δ=0 microbenchmark could not see it, because valid
   ciphertexts need no repair. It was fixed with `ct_nz`. All logs above come from the fixed code.
5. GCC ASan fake-stack incompatibility with 64-byte AVX-512 spills (see §5). The clang run covers use-after-return.
6. **Repair success is empirical.** Zero failures in 110,000 trials per stratum gives a 95% conditional bound of
   about 2.7e-5. The modeled DFRs (2^-135.73 and 2^-72.00) assume perfect repair to depth. A bound proved from the
   measurements alone is far weaker, ≈ 2^-31 · 2.7e-5 ≈ 2^-46 for 103-97. The higher strata are deterministic up
   to spurious hits, which the vote rejects; that argument is heuristic and unproved.
7. CT evidence covers this CPU and compiler (Zen 5, GCC 14). It requires AVX-512 + VPCLMULQDQ. The trace binary
   is instrumented, so the production binary is covered by the static scan and dudect.
8. On compute and loopback RTT, ML-KEM-1024 remains faster. RR-ILRPC's gain is wire size.
9. **Repository hygiene, not changed.** `LICENSE-MIT` names "Cobalt-769 contributors", and `paper/template.typ`
   has a stale running header. Both are pre-existing, and the v1 whitepaper in `paper/` was not updated for v2.
   The README carries no internal names or local paths.
