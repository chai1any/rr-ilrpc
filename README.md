<p align="center">
  <a href="https://encryption.red">
    <img src="logo/encryption-red.svg" alt="ENCRYPTION.red" width="380" />
  </a>
</p>

<p align="center">
  <a href="https://chony.si">
    <img src="logo/chony-badge.png" alt="Chony Inc" height="22" align="absmiddle" />
  </a>
  &nbsp;A research by <a href="https://chony.si"><strong>Chony Inc</strong></a>
</p>

# RR-ILRPC v2 — Constant-Time Rank-Metric KEM with Sub-2.4 KB Category 5 Wire Size

> Part of the unified [`chai1any/encryption`](https://github.com/chai1any/encryption) monorepo &middot; [encryption.red](https://encryption.red) &middot; [Monograph PDF](https://encryption.red/monograph.pdf)

```sh
curl -fsSL https://encryption.red/install.sh | sh
```

**RR-ILRPC** (*Support-Rounded Ideal-LRPC*) is a research key-encapsulation mechanism over binary
extension-field ideal codes $\mathbb{F}_{2^m}[X]/(P(X))$. It is neither lattice- nor isogeny-based. Ciphertexts are
*support-rounded*: the $n \cdot r$ low-order chart bits are omitted and recovered by the decoder. Decapsulation
always runs a fixed-schedule, branch-free **rank-one peeling repair**. This repair recovers syndrome-space
defects up to depth 3 (`RR-ILRPC-103-97`) or depth 2 (`RR-ILRPC-97-89`) before a Fujisaki–Okamoto
re-encryption check with implicit rejection.

- **Monograph & site:** [encryption.red](https://encryption.red) · [monograph.pdf](https://encryption.red/monograph.pdf)
- **Authors:** Chaitanya Mishra (`chaitanya@chony.si`) and Aditya Singh Bhandari (Mony) at [Chony](https://chony.si)
- **Built with:** Tow, Fusion, and Dork
- **License:** dual-licensed `MIT OR Apache-2.0`
- **Status:** research code. It needs external cryptanalysis and implementation review before any deployment.

## Profiles

| Profile | `(n, m, r, d)` | PK | CT | PK + CT | vs ML-KEM-1024 (3,136 B) | Repair | Modeled DFR |
|---|---|---:|---:|---:|---:|---|---:|
| **`RR-ILRPC-103-97`** (static key) | (103, 97, 8, 9) | 1,249 B | 1,146 B | **2,395 B** | **−23.6%** | CT-3 (defect ≤ 3) | $\le 2^{-135.73}$ |
| **`RR-ILRPC-97-89`** (ephemeral) | (97, 89, 8, 9) | 1,080 B | 983 B | **2,063 B** | **−34.2%** | CT-2 (defect ≤ 2) | $\le 2^{-71.99}$ |

Moduli, each verified irreducible over $\mathbb{F}_2$ by sympy and by an independent Rabin test
(`tools/verify_polys.py`). With $\gcd(n, m) = 1$ the ring modulus stays irreducible over $\mathbb{F}_{2^m}$:

| Profile | Coefficient field $\mathbb{F}_{2^m}$ | Ring $K$ |
|---|---|---|
| 103-97 | $z^{97} + z^{6} + 1$ | $X^{103} + X^{9} + 1$ |
| 97-89 | $z^{89} + z^{38} + 1$ | $X^{97} + X^{6} + 1$ |

**What "modeled DFR" means.** Four events are kept apart:

1. *Product rank loss*: $b = \dim(FE) < 72$.
2. The *syndrome defect* $\delta = b - \dim S$, i.e. syndrome rank loss relative to the product.
3. *Closure surplus*: the closure $(F \cdot S^\perp)^\perp$ is strictly larger than $E$.
4. *Repair failure*: peeling does not recover $E$ even though $\delta$ is within depth.

The modeled DFR is the exact union P(δ > depth) + $p_S$. P(δ > depth) comes from an iid binary rank model
that assumes full product rank ($b = 72$). $p_S$ is a *closure-surplus surrogate*: the exact Möbius-inversion
probability that 9 independent uniform 64-spaces of $\mathbb{F}_2^{m-8}$ meet nontrivially. The real scaled
spaces share $F$ and $E$, so $p_S$ is a model quantity, not a derived probability. Both are recomputed in
`tools/dfr_model.py` and `tools/defect_model.py`. The union counts neither product rank loss nor repair
failure; it assumes full product rank and that repair succeeds for every defect up to its depth. The repair is
verified empirically (below), not proved. The 97-89 union is $2^{-71.9989}$, so the strict bound is
$\le 2^{-71.99}$ (≈ $2^{-72}$). Section *Limitations* states exactly what is and is not established.

## v2 design changes

- **Direct KDF, no 256-bit bottleneck.** Every hash except `pkh = SHA3-256(pk)` is SHAKE256 over a profile-specific domain label
  (`"RR-ILRPC-103-97/v2/…"`, `"RR-ILRPC-97-89/v2/…"`) followed by fixed-length inputs:
  - `coins[n] = SHAKE256(label‖"coins" ‖ pkh ‖ tb)`
  - `key[32] = SHAKE256(label‖"key" ‖ pkh ‖ tb ‖ ct)`, taken **directly from the full 712-bit / 648-bit
    chart secret `tb`**
  - `reject[32] = SHAKE256(label‖"rej" ‖ z ‖ ct)` with a **512-bit** rejection secret `z`
  - `pkh = SHA3-256(pk)`. Key generation expands a 64-byte structure seed (`label‖"keygen"`); together with
    `z`, a key-generation seed is 128 bytes.
- **Always-on CT-3 / CT-2 rank-one peeling repair** (`src/repair_peel.h`), described below.
- **Clean dual-profile API** (`include/rr_ilrpc.h`): `rr103_97_*` and `rr97_89_*` link into one process. Each
  profile provides `keygen`, `encaps`, `decaps` and `clear`. Known-answer tests use `keygen_derand` and
  `encaps_derand`.

### The rank-one peeling decoder

Notation:

- $S$ is the syndrome support and $y_0, \dots, y_{ny-1}$ is a basis of $S^\perp$.
- $G = (FE)^\perp$ has dimension $m - b$, which is $m - 72$ under full product rank.
- $ny - (m - 72) = \delta + (72 - b)$. This equals $\delta = \dim U$, the dimension of the bad functionals
  $U = \mathrm{Ann}(G)$, only when $b = 72$. The residual counter uses $m - 72$, so it assumes full product rank.
- The C code uses the coefficient functional $\lambda = \mathrm{coef}_{m-1}$ rather than the trace. By
  nondegeneracy $\lambda(u) = \mathrm{Tr}(\theta u)$ for some $\theta \ne 0$ (the two differ, e.g.
  $\mathrm{Tr}(1) = 1$ but $\mathrm{coef}_{m-1}(1) = 0$), and $\theta$ cancels in the double closure
  $(F \cdot S^\perp)^\perp$.

For $t$ rows $T$ of the secret basis $F$, consider $L_T(a) = (\lambda(a f_l y_j))$. Every $a \in E$ gives rows
in $U$, so a rank-one $L_T(a) = w \otimes u$ yields a bad functional $u$. Existence is only partly proved. For
a fixed $u \in U$, forcing all $t$ rows onto the line through $u$ imposes up to $t(\delta - 1)$ conditions on
the 8 unknowns of $a \in E$. At $t = 7$, $\delta = 2$, rank-nullity ($8 > 7$) guarantees a nonzero kernel
(possibly giving a zero rather than a rank-one matrix). At $t = 5$, $\delta = 3$ (up to 10 conditions),
coverage is heuristic. A scan does three things at fixed addresses:

1. Find all linear dependencies among the $t \cdot Y$ products $f_l y_j$, by branch-free tagged AVX-512
   elimination.
2. Transpose them.
3. For every nonzero $w \in \mathbb{F}_2^t$ (eight per AVX-512 block), extract one kernel vector $u$.

Peeling $u$ replaces $S^\perp$ by $\ker u$ (pivot = lowest set bit of $u$). After $\delta$ correct peels,
$E \subseteq (F \cdot G)^\perp$, with equality when the closure surplus is zero, and $E$ is read off.

| Stage | `RR-ILRPC-103-97` (Y = 28 dual slots) | `RR-ILRPC-97-89` (Y = 19) |
|---|---|---|
| 1 (applied only when `ny == 28`, δ = 3) | 12 five-row subsets of F (table indices 0–11) | — |
| 2 | $T_A = F_{0..6}$, $T_B = F_{2..8}$ (t = 7) plus 2 five-row subsets (indices 14–15) | $T_A$, $T_B$, $F_{\{0,1,4..8\}}$, $F_{\{0..3,6..8\}}$ (t = 7) |
| 3 | $T_A$ (t = 7) on the updated products | $T_A$ (t = 7) on the updated products |

The table in `src/repair_peel.h` holds 18 five-row subsets with pairwise overlap ≤ 3. The schedule uses 14 of
them.

Each stage feeds all candidates into a **constant-time bounded 16-slot plurality vote**: two AVX-512 registers,
identical work per candidate. The first 16 distinct nonzero candidates get slots and later new values are
dropped. The highest count wins, with ties going to the first seen. The stage peels the winner, masked by
`residual = ny − (m − 72) − peels so far` (and, in 103-97 stage 1, by `ny == 28`). This is a heuristic rule,
not a proved majority guarantee.
Every loop bound, memory address and branch is independent of secret data.

Why a vote rather than a span table? The diagnostics found that five-row scans at $m = 97$ return *isolated
spurious* hits. Four rows times $G$ give 100 products, and these need not span the 89-dimensional $E^\perp$.
Peeling the span of all hits therefore failed in 16 of 3,000 δ = 3 trials. Real bad functionals recur across
many $w$ and subsets, while spurious ones were observed as singletons. With the vote, ground-truth checking of
every stage in 500,000 planted trials found **0** spurious peels (`results/diag_100k.log`). That is empirical
evidence; a worst-case repair proof remains open.

Zero dual slots ($j \ge ny$) and already-peeled columns contribute unit dependencies, so they force $u_j = 0$
in every hit. As defence in depth, hits touching an inactive column are also discarded by mask.

## Measured results

All numbers come from logs in [`results/`](results/); the full digest is
[`results/SUMMARY_V2.md`](results/SUMMARY_V2.md). Machine: AMD EPYC 9B45 (Zen 5), GCC 14.2 `-O3 -march=native`,
OpenSSL 3.5.10 for the ML-KEM-1024 baseline.

**Single-core latency** (core 39 pinned; 7 interleaved runs × 2,000 exchanges; cell = median of run medians,
range = min–max of run medians; every operation starts from wire bytes):

| Scheme | PK + CT | KeyGen µs | Encaps µs | Decaps µs | Full exchange µs |
|---|---:|---:|---:|---:|---:|
| `RR-ILRPC-103-97` (CT-3) | 2,395 B | 104.4 (104.3–104.5) | 13.7 (13.7–13.7) | **270.9** (270.5–271.6) | 391.1 (390.8–391.5) |
| `RR-ILRPC-97-89` (CT-2) | 2,063 B | 82.9 (82.8–82.9) | 12.3 (12.3–12.3) | **98.6** (98.5–98.6) | 193.9 (193.7–194.0) |
| ML-KEM-1024 (OpenSSL 3.5.10) | 3,136 B | 51.9 (51.7–52.0) | 50.4 (50.3–50.5) | 45.3 (45.2–45.3) | 147.7 (147.4–147.9) |

**Live loopback TCP + AES-256-GCM** (one round trip carries KeyGen → PK → Encaps → CT → Decaps → GCM record each way
→ ack; 7 runs × 2,000 exchanges; server core 39, client core 37):

| Scheme | KEM wire | Total wire / exchange | RTT µs, median (range) |
|---|---:|---:|---:|
| `RR-ILRPC-103-97` | 2,395 B | 2,581 B | 434.9 (434.2–441.0) |
| `RR-ILRPC-97-89` | 2,063 B | 2,249 B | 228.4 (228.1–229.3) |
| ML-KEM-1024 | 3,136 B | 3,322 B | 189.2 (189.1–189.5) |

**Multi-core full-exchange throughput** (exchanges/s, 10 s per point; threads pinned to cpus 0..T−1, so 64
threads include 24 SMT siblings):

| Threads | `RR-ILRPC-103-97` | `RR-ILRPC-97-89` | ML-KEM-1024 |
|---:|---:|---:|---:|
| 1 | 2,564 | 5,096 | 6,705 |
| 8 | 19,595 | 40,203 | 52,774 |
| 32 | 71,775 | 144,507 | 174,823 |
| 64 | 95,831 | 195,065 | 219,561 |

**Decoder choice for 97-89:** CT-1 (one 511-w scan, depth 1, modeled $2^{-52.58}$) decapsulates in 157.8 µs; CT-2
decapsulates in 98.6 µs (7 alternating runs each). CT-2 passes 110,000/110,000 planted δ = 2 trials and reaches modeled
$\le 2^{-71.99}$. A CT-1 build rejected 1,000/1,000 separately planted δ = 2 trials, a smaller sample. CT-2 is shipped.

RR-ILRPC's advantage is wire size: 23.6% and 34.2% fewer bytes than ML-KEM-1024. On compute and loopback RTT,
ML-KEM-1024 is faster on this machine.

## Verification summary

| Check | Result |
|---|---|
| Planted-defect trials (full decaps + key comparison), 103-97 | δ=1/2/3: **10,000/10,000 each** (campaign, no observer) + **100,000/100,000 each** (diagnostic build, 0 spurious peels) |
| Planted-defect trials, 97-89 (CT-2) | δ=1/2: **10,000/10,000 each** + **100,000/100,000 each** |
| Natural unconditioned exchanges | **1,000,000/1,000,000** per profile |
| Malformed ciphertexts (bit flip, all-zero, all-0xFF, non-canonical trailing bit, wrong key, random, last-byte flip, swapped halves) | 20,000 per profile; all equal an **independent** SHAKE256(label‖"rej"‖z‖ct) bit for bit, deterministic, none accepted |
| Malformed public keys (non-canonical trailing bit) | 200/200 per profile rejected by `encaps` (−1) |
| ASan + UBSan, GCC 14 and clang 19 (clang with use-after-return and leak detection) | 0 reports; 10,000 roundtrips + 1,000 per defect stratum + 2,000 invalid + KATs per profile and toolchain |
| Deterministic KATs (100 vectors each) | SHA-256 `35c38188…967e52` (103-97), `b2d20d3f…150d055` (97-89); byte-identical across runs and sanitizer builds |
| Static binary audit (`objdump`) | 0 `div`/`idiv`, 0 FP divide/sqrt, 0 non-CT `memcmp` |
| Control-flow trace (GCC `trace-pc`, every basic block) | one hash per operation across valid, δ=1/2/3, bit-flip, all-zero, all-0xFF, non-canonical, random and wrong-key inputs (10 classes × 20 for 103-97; 9 × 20 for 97-89, which has no δ=3); KeyGen/Encaps traced via the `_derand` entry points on fresh seeds; a deliberately inserted secret branch is detected |
| dudect, 10,000,000 timings per class pair (100k calibration, 9.9M counted), fresh pools of 262,144 independent samples per class, natural-valid baseline; **oracle-enabled test build** | all **11** pairs pass; max \|t\| over 101 tests = **3.414** (103-97) and **3.173** (97-89); 0 wrong outputs |

## Limitations

- **Repair success is measured, not proved.** The measurement-only 95% Clopper–Pearson bounds
  ($1 - 0.05^{1/N}$, zero failures) are reported separately:
  - *natural*: 0/1,000,000 unconditioned exchanges per profile give $< 3.00 \times 10^{-6}$ per profile;
  - *planted*: 0/110,000 trials per stratum give $< 2.73 \times 10^{-5}$ per stratum.

  The planted bound holds under the planted sampling law (fixed key, δ random linear constraints on the coins,
  a sampled solution, then a syndrome-rank filter). That law has not been shown to equal the natural law
  conditioned on δ. The per-stratum intervals are not simultaneous. Nothing stronger follows from the
  measurements. The modeled DFRs above assume full product rank and perfect repair to the stated depth.
  Multiplying the planted δ = 1 bound by the *modeled* factor $2^{-31}$ gives about
  $2^{-31} \cdot 2.73 \times 10^{-5} \approx 2^{-46}$ for 103-97. That is an illustrative single-stratum
  model-weighted contribution, not a bound: the $2^{-31}$ comes from the iid model, it assumes the planted law
  matches the natural one, and it omits the other strata, product rank loss and closure surplus.
- Planted defects come from a **programmable coin oracle** compiled only into test binaries (`RR_TEST_ORACLE`).
  Natural defects (P(δ=1) = 2^-31 at 103-97) cannot be observed in practical sample sizes.
- Constant-time evidence (dudect, traces, static scan) applies to this CPU and compiler. It is not a formal
  proof and does not cover other microarchitectures. Matching traces on finite inputs do not prove that every
  input follows them. The archived 10M dudect runs used the oracle-enabled test build (`rr.c` compiled with
  `RR_TEST_ORACLE`). Only the static scan inspects the production objects. The non-forced dudect pairs now link
  against the production `librr_ilrpc.a` and have had a sanity run only (`make dudect-sanity`, 200,000 measurements; 100,000 counted per pair, all six production pairs |t| < 4.5, max 3.496, 0 bad outputs).
  The implementation requires AVX-512 with VPCLMULQDQ.
- Security estimates (algebraic/MinRank attack costs) come from the earlier parameter analysis. Static-key
  CCA in the QROM, and failure-boosting by adversaries who search for failing plaintexts, remain open.
- The monograph in [`../paper/`](../paper/) (published as [monograph.pdf](https://encryption.red/monograph.pdf))
  documents v2; the retired v1 profiles (`83-89`, `103-89`) appear there only as history.

## Build, test, benchmark

```sh
make                      # library (build/librr_ilrpc.a) + test, KAT, bench and dudect binaries
make test                 # quick functional gate; KATs go to a temp dir and must cmp-equal results/kat/*.kat
make kat-update           # maintainer only: regenerate results/kat after an intentional format change
make dudect-sanity        # 200,000-measurement (100,000 counted) smoke run of the production-linked dudect pairs
make san                  # ASan + UBSan suite (gcc and clang)
tests/run_all.sh          # full correctness campaign -> results/
tests/audit_ct.sh 20      # static audit + control-flow trace equality + negative control
tests/run_dudect.sh       # 11 dudect jobs, 10M each: pairs 1/2/6 production-linked (build/dudect_v2_<p>),
                          # pairs 3/4/5 oracle-enabled test build (build/dudect_v2_oracle_<p>)
tests/run_bench.sh        # latency, live TCP + AES-256-GCM, CT-1 vs CT-2, multi-core throughput
```

```c
#include "rr_ilrpc.h"
uint8_t pk[RR103_97_PUBLICKEYBYTES], ct[RR103_97_CIPHERTEXTBYTES], k1[32], k2[32];
rr103_97_secret sk;
rr103_97_keygen(pk, &sk);          /* 0 on success */
rr103_97_encaps(ct, k1, pk);       /* -1 on malformed pk */
rr103_97_decaps(k2, ct, &sk);      /* implicit rejection: always 0 for well-sized input */
rr103_97_clear(&sk);
```
