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

Modeled DFR: exact rationals ([dfr_model.txt](dfr_model.txt), [defect_model.txt](defect_model.txt)). Four events
are kept apart:

1. *product rank loss*, b = dim(FE) < 72;
2. the *syndrome defect* δ = b − dim S, i.e. rank loss relative to the product;
3. *closure surplus*, (F·S^⊥)^⊥ strictly larger than E;
4. *repair failure*.

The iid rank model gives P(δ) under full product rank (b = 72). p_S is a *closure-surplus surrogate*: the exact
Möbius-inversion probability that 9 independent uniform 64-spaces of F_2^(m−8) meet nontrivially. The real
scaled spaces share F and E, so p_S is a model quantity. The union P(δ > depth) + p_S does not count product
rank loss or repair failure.

| Profile | P(δ=1) | P(δ=2) | P(δ=3) | P(δ≥4) | p_S | Union bound at shipped depth |
|---|---:|---:|---:|---:|---:|---:|
| 103-97 | 2^-31.00 | 2^-64.58 | 2^-100.39 | 2^-138.30 | 2^-136.00 | **2^-135.733** (depth 3) |
| 97-89 | 2^-25.00 | 2^-52.58 | 2^-82.39 | 2^-114.30 | 2^-72.00 | **2^-71.999** (depth 2); CT-1 would be 2^-52.585 |

These figures assume full product rank and perfect repair up to the depth. The 97-89 union is
2^-71.9989 ≈ 1.0007 · 2^-72, so the strict modeled bound is ≤ 2^-71.99 (shown rounded as 2^-71.999). Section 9
covers what is actually established.

## 2. KDF (v2)

All hashes except the public-key digest `pkh = SHA3-256(pk)` are SHAKE256 over `"RR-ILRPC-103-97/v2/"` or
`"RR-ILRPC-97-89/v2/"`, then a purpose tag, then fixed-length inputs:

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
- Spurious *candidates* do occur: for example, 1,039 among 1,986,946 stage-1 candidates at δ=3 in this archived
  log (a later rerun saw 1,076 of 1,988,888; counts vary across draws). The vote always discarded them.
- Only these 500,000 diagnostic trials ran the ground-truth observer; the 50,000 campaign trials above did not.
- This archived log uses the old diagnostic format. Its "chosen" column counted the vote's proposal before the
  peel gate, so at δ=1 and δ=2 the 103-97 stage-1 counts (100,000 each) are proposals that were never applied
  (stage 1 is gated on ny = 28). Its "scans" counter counted 32-candidate chunks, not full scans. The zero
  false-choice counts remain zero when restricted to applied peels. The diagnostic build now reports
  `votes_proposed`, `peels_applied`, `false_proposed`, `false_applied`, `chunks32_without_candidate`,
  `max_distinct_candidates` and `votes_over_16_distinct` using the same gate as `peel_one`
  (`make build/diag_v2_10397 && build/diag_v2_10397 forced 3 100000 <threads>`).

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
- Inventory of external calls (names from the relocation list in the log): OpenSSL EVP/SHAKE/SHA3,
  `CRYPTO_memcmp`, `OPENSSL_cleanse`, `RAND_priv_bytes`, `memcpy`/`memset`/`strlen`, `pthread_once` (one-time
  public table setup), and asserts on public table setup. The compare counts come from plain disassembly of the
  relocatable objects. This is an inventory, not a proof.
- Conditional branches are inventoried per function in the log. The dynamic trace below establishes that they
  are data-independent.

**Dynamic control-flow trace.** The whole KEM plus harness were built with GCC `-fsanitize-coverage=trace-pc`.
Each trace is an FNV-1a hash of every basic-block PC, relative to the callback so it is ASLR-stable. The input
classes are valid, δ=1, δ=2, δ=3, bit flip, all-zero, all-0xFF, non-canonical, random, and wrong key, with 20
samples each. That gives 10 classes (200 invocations) for 103-97 and 9 classes (180) for 97-89, which skips δ=3
because it is beyond its depth. KeyGen and Encaps are traced through the deterministic `_derand` entry points on
fresh random seeds. Every sample of every class gave one identical trace per operation:

| Profile | Decaps trace | Blocks | KeyGen | Encaps |
|---|---|---:|---|---|
| 103-97 | `29cc97b0d3410a5f` | 349,230 | `/111,372` blocks | `/4,928` blocks |
| 97-89 | `4775660c90d697dd` | 116,753 | `/91,328` blocks | `/4,475` blocks |

Negative control: inserting a single `if (ny != Y_BASE) nop` is **detected**.

**dudect** ([dudect/](dudect/)):

- 10,000,000 measurements per class pair. The first 100,000 calibrate the crop thresholds, and 9,900,000 are
  counted.
- The baseline class is *natural valid*: unconditioned honest ciphertexts, with no δ = 0 test.
- Each class has its own pool of **262,144 independently generated** samples: fresh key, fresh chart secret,
  fresh ciphertext. Pools cycle modulo 262,144. The fixed-key class shares one key and the all-zero class one
  ciphertext, so each holds one component constant.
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

**Build attribution.** All 11 archived runs above used the **oracle-enabled test build**: `rr.c` compiled
directly with `RR_TEST_ORACLE`, so the branch-free coin oracle is armed for every measured decapsulation,
including in the ordinary pairs. They are test-build measurements, not measurements of the production library.
The build now separates the two:

- the non-forced pairs (1: valid vs bit flip, 2: valid vs all-zero, 6: fixed vs random key) link against the
  production `librr_ilrpc.a`, with no `RR_TEST_ORACLE`;
- the forced-defect pairs (3/4/5) remain clearly labeled oracle-enabled test binaries.

A sanity run of the production-linked binaries (`make dudect-sanity`, 200,000 measurements; 100,000 counted per pair after 100,000 calibration; six production pairs across both profiles; max |t| over 101 tests 1.454–3.496, all < 4.5; 0 bad outputs; pinned smoke run on cores 30–35) shows that they link and run
cleanly. It is a smoke test; the 10M runs have not been repeated on the production build.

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
faster, passes 110,000/110,000 at δ=2, and models at ≤ 2^-71.99. A CT-1 build rejected 1,000/1,000 separately
planted δ=2 trials (a smaller, separate sample). **CT-2 is shipped.**

The 103-97 CT-3 decaps of 270.9 µs meets the < 500 µs target and lands in the 250–400 µs aim. That is about
190× faster than the 52 ms 11,811-plane geometric covering.

## 9. Issues found, deviations from the brief, and open items

1. **Spurious rank-one hits are real at t = 5, m = 97.** The first CT-3 build peeled the span of all hits and
   failed 16/3,000 at δ=3. Every failure came from isolated candidates outside the bad space: 4-row kernels ×
   25-dim G give 100 products, which do not always span the 89-dim E^⊥. The 7-row scans at m=97 showed none, and
   at m=89 they appeared about once per 6,000 trials. **Fix:** each stage now uses a constant-time 16-slot
   bounded plurality vote and peels one vector, instead of a 2-slot echelon table, masked by a residual-defect counter
   (equivalent to the ny ≥ 26/27 masks).
2. **Schedule widened from the brief, on measured reliability.** The brief's schedule was 8 t=5 subsets in
   stage 1, then T_A/T_B, then T_A. On 100,000 δ=3 trials it failed 5 times: 4 complete stage-2 misses (T_A and
   T_B overlap in 5 rows, so their misses correlate), 1 stage-1 miss, and 1 stage-1 false vote. These are 6
   events in 5 failed trials, so the categories overlap: at least one trial showed two of them. The shipped
   schedule is:
   - stage 1 (δ=3 only): 12 t=5 subsets;
   - stage 2: T_A, T_B plus 2 t=5 subsets;
   - stage 3: T_A.

   The table holds 18 t=5 subsets with pairwise overlap ≤ 3. The schedule uses 14 of them (indices 0–11 in
   stage 1 and 14–15 in stage 2), so no 4-row kernel repeats across scans. Result: 0/300,000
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
6. **Repair success is empirical.** The measurement-only 95% Clopper–Pearson bounds (1 − 0.05^(1/N), zero
   failures) are reported separately:
   - natural: 0/1,000,000 per profile gives < 3.00e-6 per profile;
   - planted: 0/110,000 per stratum gives < 2.73e-5 per stratum.

   The planted bound holds under the planted sampling law, which has not been shown to equal the natural law
   conditioned on δ. The intervals are not simultaneous. The modeled DFRs (≤ 2^-135.73 and ≤ 2^-71.99) assume
   full product rank and perfect repair to depth. Multiplying the planted δ=1 bound by the *modeled* factor
   2^-31 gives ≈ 2^-31 · 2.73e-5 ≈ 2^-46 for 103-97. That is an illustrative single-stratum model-weighted
   contribution, not a bound: it uses an unmeasured model factor and omits the other strata and events.
   Rank-nullity guarantees a nonempty kernel only for t=7, δ=2. The t=5, δ=3 scans and the bounded 16-slot
   plurality vote are heuristic and verified empirically (0 / 500,000 wrong peels). A worst-case repair proof
   remains open.
7. CT evidence covers this CPU and compiler (Zen 5, GCC 14). It requires AVX-512 + VPCLMULQDQ. The trace binary
   is instrumented, and the archived dudect runs used the oracle-enabled test build (§7). Only the static scan
   inspects the production objects. The production-linked dudect binaries have had a 100,000-counted sanity run
   only.
8. On compute and loopback RTT, ML-KEM-1024 remains faster. RR-ILRPC's gain is wire size.
9. **Repository hygiene (resolved).** This historical note no longer applies. `LICENSE-MIT` now names the
   authors, the monograph's running title is current, and the monograph in `paper/` documents v2 (v1 appears
   only as retired history). The README carries no internal names or local paths.
