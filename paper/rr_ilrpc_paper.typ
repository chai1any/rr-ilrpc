#import "template.typ": *

#show: neurips-paper.with(
  title: "RR-ILRPC: Sub-2 KB Constant-Time Rank-Metric Key Encapsulation at NIST Category 5 and the Ideal-Code Support-Minors Koszul Kernel",
  author: "Chaitanya Mishra  ·  Aditya Singh Bhandari (Mony)",
  affiliation: "Chony",
  email: "chaitanya@chony.si",
  collab: "Built with Tow, Fusion, and Dork",
  date: "December 2026",
  abstract: [
    Post-quantum key encapsulation at NIST Category 5 faces a sharp structural bottleneck: ML-KEM-1024 transmits $3,136$ bytes, lattice schemes with Assumption-H-free decryption-failure proofs floor near $2.1$--$2.45$ KB, and Hamming-metric or LPN schemes scale as $Theta(lambda^2)$ ($>= 10$ KB). We introduce *RR-ILRPC* (*Support-Rounded Ideal-LRPC*), a standalone, non-lattice, non-isogeny rank-metric KEM over ideal codes in $R = FF_(2^m)[X] \/ (P(X))$. By sampling the error support $E subset FF_(2^m)$ as the graph of a binary chart matrix $T in FF_2^((m-r) times r)$ and choosing $e_1 in E^n$ to cancel the low $r$ coordinates of $h dot e_2$, RR-ILRPC omits $n dot r$ bits from every ciphertext at zero extra decryption cost. Combined with a *trace-dual closure* $E = (F dot S^perp)^perp$, *kernel-search defect repair* $A_T = (T dot S^perp)^perp$, and a zero-byte *Plain-chart Fujisaki--Okamoto* transform, RR-ILRPC achieves *$1,765$ B* (`RR-ILRPC-83-89`, $-43.7\%$ vs. ML-KEM-1024, security $2^(283.05)$) for ephemeral key exchange and *$2,189$ B* (`RR-ILRPC-103-89`, $-30.2\%$, security $2^(297.27)$) with always-on constant-time $delta = 1$ repair (`2,063` B with variable-time $delta <= 4$ repair, modeled $"DFR" = 2^(-146.2)$ across $68.8$ million natural exchanges and $426,200$ forced-defect ciphertexts with zero failures).

    On the cryptanalytic side, we uncover a *structural kernel* $S = omega_K and Lambda^(r-2)(V)$ inherent to every ideal $[2n, n]$ rank-metric code, prove an exact degree-$(1,1)$ identity showing that MaxMinors row-rank loss transfers one-for-one to mixed Support-Minors matrices, and show across $45,072$ matrices ($b = 1..3$, $a = 0..5$) that higher-degree propagation is governed by a *Koszul differential* with an exact closed-form dimension law $dim S'_j(a)$ (verified $52\/52$ exact $FF_2$ ranks). While this breaks "underdetermined" toy ideal instances one degree early, $S'(a) = 0$ for all $a >= r - 1$ and the fill ratio stays $<= 0.795 < 1$ for $a <= 6$, costing *zero bits* at Category 5. Finally, we engineer a unified constant-time VPCLMULQDQ C library running full CT-FO exchanges (including always-on $delta=1$ repair) in *$237.3$ µs* (`1,765` B) and *$281.7$ µs* (`2,189` B) on AMD EPYC 9B45, passing $800,000$-sample `dudect` with $|t| <= 3.32$ across all classes and achieving $320.3$ µs live loopback TCP+AES-256-GCM handshakes.
  ],
)

= Introduction

Post-quantum key encapsulation at NIST Category 5 ($2^(272)$ classical gate threshold under conservative $omega = 2$ linear algebra) is heavily concentrated on Module-LWE (`ML-KEM-1024`, $1,568 + 1,568 = 3,136$ B). Across noisy-linear-algebra paradigms, element sizes are governed by how noise grows under ring multiplication: Hamming weight grows multiplicatively ($w dot t$) forcing $Theta(lambda^2)$ bits (`BIKE-L5` $10,276$ B, `HQC-256` $21,658$ B); rank weight grows as $r dot d$ forcing $Theta(lambda^(4\/3))$ bits; and Euclidean norm grows additively in log-scale forcing $Theta(lambda log lambda)$ bits. Meanwhile, our systematic falsification of alternative non-lattice families (girth-$>=5$ planted local CSPs barred by the *Monotone Seed Lemma*, non-abelian Coxeter/RAAG actions, finite dynamical system products, and stationary-MinRank below 1 KB) confirms that rank-metric ideal codes and higher-dimensional isogenies are the only viable compact non-lattice contenders at Category 5.

We present *RR-ILRPC*, an original rank-metric KEM that breaks the sub-2 KB barrier at Category 5 with sub-millisecond constant-time software execution, together with a complete algebraic cryptanalysis of ideal-code Support-Minors systems.

== Summary of Contributions

1. *Support-Rounded Ideal-LRPC (Section 2):* Parametrizing the secret error space $E subset FF_(2^m)$ as a chart graph $E = {(a, T a) : a in FF_2^r}$ allows the sender to cancel the low $r$ bits of every ciphertext coordinate, shrinking ciphertexts from $n m$ to $n(m - r)$ bits (`1,561` B minimal ephemeral at `(79,83)`, `1,765` B balanced ephemeral at `(83,89)`, `2,063` B static-key FO at `(97,89)`, `2,189` B always-on constant-time repair at `(103,89)`).
2. *Dual-Closure & Kernel-Search Repair (Section 3):* Replacing nine-fold subspace intersections with the trace-dual closure $E = (F dot S^perp)^perp$ and structural kernel-search subspaces $A_T = (T dot S^perp)^perp$ recovers $426,200\/426,200$ forced-defect ciphertexts ($delta in {1, 2, 3, 4, 5}$ plus structured strata) and $68,800,000\/68,800,000$ natural exchanges with zero failures, achieving a modeled DFR of $2^(-146.2)$ at `(97,89)` (`2,063` B) and always-on constant-time $delta = 1$ repair at `(103,89)` (`2,189` B).
3. *Ideal-Code Support-Minors Koszul Kernel (Section 4):* We discover a structural kernel $S = omega_K and Lambda^(r-2)(V)$ present in every ideal $[2n, n]$ rank-metric code, prove an exact degree-$(1,1)$ rank-transfer identity to mixed Support Minors ($36\/36$ toy matrices), and verify across $45,072$ matrices ($b = 1..3$) that higher-degree kernels follow a Koszul differential with an exact closed-form formula for $dim S'_j(a)$ ($52\/52$ exact $FF_2$ ranks). We also screen all parameter sets against MinRank 2.0 (ePrint 2026/2733) and prove support rounding causes zero rank reduction across paired systems.
4. *Unified Constant-Time VPCLMULQDQ Implementation & Live TCP Benchmark (Section 5):* Full constant-time KeyGen, Encaps, and Decaps (including always-on $delta=1$ repair, Plain-chart zero-byte FO, and implicit rejection) run in `73.5 / 10.8 / 152.9` µs (`237.3` µs total) at `1,765` B and `109.7 / 13.5 / 158.2` µs (`281.7` µs total) at `2,189` B, passing $800,000$-sample `dudect` ($|t| <= 3.32$) and live loopback TCP+AES-256-GCM handshakes against OpenSSL 3.5.9 `ML-KEM-1024`.

= The RR-ILRPC Construction

Let $n, m$ be distinct primes, $FF = FF_(2^m)$, $K = FF_2[X] \/ (P(X))$ for an irreducible degree-$n$ polynomial $P in FF_2[X]$, and $R = FF[X] \/ (P(X)) tilde.equiv K times.o_(FF_2) FF$. Let $r$ and $d$ be the error and key rank weights (for Category 5, $r = 8, d = 9$, so $r d = 72$).

== Chart Parametrization & Support Rounding

Call an $r$-dimensional $FF_2$-subspace $E subset FF_(2^m)$ a *chart support* if its projection onto the low $r$ coordinates is bijective. Every chart support admits a unique canonical basis $g_0, dots, g_(r-1)$ whose low $r$ bits form the identity matrix $I_r$ and whose high $m - r$ bits form a binary matrix $T in FF_2^((m-r) times r)$. There are exactly $2^(r(m-r))$ chart supports—a fraction $0.2899$ of the Grassmannian at $(m, r) = (83, 8)$, costing only $1.786$ bits of uniform support entropy.

- *KeyGen:* Sample a uniform $d$-dimensional subspace $F = chevron.l f_0, dots, f_(d-1) chevron.r subset FF$ and vectors $x, y in F^n$ with $x != 0$ and $dim chevron.l x, y chevron.r_2 = d$. Compute the public key $h = x^(-1) y in R$ (packed into $ceil(n m \/ 8)$ bytes) and a 32-byte implicit-rejection seed $z$.
- *Encaps (Plain-Chart Zero-Byte FO):* Sample a uniform chart matrix $T in FF_2^((m-r) times r)$ (at $m = 89, r = 8$, $T$ is $81$ bytes). Derive deterministic coins $c_"coins" = "SHAKE256"("label" || H("pk") || T)$ to form $e_2 in E^n$, compute $w = h dot e_2 in R$, and for each coordinate $j in {0, dots, n-1}$ select the unique $e_(1,j) in E$ matching the low $r$ bits of $w_j$. Set $c = w + e_1$. Because the low $r$ bits of every $c_j$ are identically zero, transmit only the high $m - r$ bits: $"CT" = ceil(n(m - r) \/ 8)$ bytes. Derive the shared key $K_"out" = "SHAKE256"("key" || "SHAKE256"("chart" || H("pk") || T) || c)$.
- *Decaps:* Unpack $c$ (checking canonical zero-padding bits), compute the syndrome $s = x dot c = x dot e_1 + y dot e_2 in (E dot F)^n$, recover candidate chart $hat(T)$ via constant-time dual closure and always-on $delta = 1$ repair, deterministically re-encode $hat(c) = "Encode"(hat(T), h, H("pk"))$, and constant-time select between the real key (if $hat(c) = c$ and canonical) and the implicit-rejection key $"SHAKE256"("rej" || z || c)$.

== NIST Category 1, 3, and 5 Parameter Family

Table 1 lists the verified RR-ILRPC parameter sets across NIST Categories 1 ($>= 2^(143)$), 3 ($>= 2^(207)$), and 5 ($>= 2^(272)$) under conservative $omega = 2$ bit-operation accounting across AGHT, guessing-enhanced GRS, hybrid MaxMinors, hybrid Support Minors (`SM+`), subsupport guessing (ePrint 2025/2168), refined Ourivski–Johansson (ePrint 2026/1291), and MinRank 2.0 (ePrint 2026/2733), all maintaining $>= 10$ bits of margin (except the `1,759` B original baseline at $+6.7$ bits).

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto, auto),
    inset: 5pt,
    align: (left, center, right, right, right, right, right),
    [*Profile*], [$(n, m, r, d)$], [*PK*], [*CT*], [*Total*], [*vs. ML-KEM*], [*Min Attack ($log_2$)*],
    [Cat 1 Ephemeral], [(67, 71, 7, 8)], [595 B], [536 B], [1,131 B], [$-27.9\%$], [180.6 (+37.6)],
    [Cat 3 Ephemeral], [(83, 79, 8, 8)], [820 B], [737 B], [1,557 B], [$-31.5\%$], [218.7 (+11.7)],
    [Cat 3 Static-CT1], [(97, 83, 8, 8)], [1,007 B], [910 B], [1,917 B], [$-15.6\%$], [229.6 (+22.6)],
    [Cat 5 Min Ephemeral], [(79, 83, 8, 9)], [820 B], [741 B], [*1,561 B*], [*-50.2%*], [282.4 (+10.4)],
    [`RR-ILRPC-83-89` (CT-FO)], [(83, 89, 8, 9)], [924 B], [841 B], [*1,765 B*], [*-43.7%*], [*283.1 (+11.1)*],
    [`RR-ILRPC-97-89` (FO-$delta<=4$)], [(97, 89, 8, 9)], [1,080 B], [983 B], [*2,063 B*], [*-34.2%*], [*297.2 (+25.2)*],
    [`RR-ILRPC-103-89` (CT-FO)], [(103, 89, 8, 9)], [1,146 B], [1,043 B], [*2,189 B*], [*-30.2%*], [*297.3 (+25.3)*],
  ),
  caption: [RR-ILRPC parameter family vs. ML-KEM-512 ($1,568$ B), ML-KEM-768 ($2,272$ B), and ML-KEM-1024 ($3,136$ B).],
)

= Dual-Closure Decoding, Kernel-Search Repair, and DFR Analysis

Let $S = chevron.l s_0, dots, s_(n-1) chevron.r_2 subset.eq E dot F$ be the syndrome span, $b = dim(E dot F) <= r d$, and $delta = b - dim S$ the *syndrome defect*. Standard LRPC decoding intersects $d$ subspaces $inter.big_(i=0)^(d-1) f_i^(-1) S$.

== Trace-Dual Closure & Structural Kernel Search

Equip $FF_(2^m)$ with its nondegenerate trace pairing $tau(u, v) = "Tr"_(FF_(2^m)\/FF_2)(u v)$. For any subspace $S subset FF$, the LRPC intersection satisfies the exact dual identity
$ E subset.eq inter.big_(i=0)^(d-1) f_i^(-1) S = (F dot S^perp)^perp. $
Computing $S^perp$ (dimension $m - dim S$), multiplying by the $d$ basis elements of $F$, and taking one orthogonal complement replaces $d - 1$ sequential intersections with a single binary RREF pass.

When $delta >= 1$, $S$ misses $delta$ dimensions of $E dot F$. For any $t$-dimensional subspace $T subset F$, the dual subspace $A_T = (T dot S^perp)^perp$ contains every $a in E$ such that $a dot T subset S$, and is generically junk-free whenever $t(m - dim S) > m$. Because every $a in E$ admits such a $T$ of dimension $d - delta$, structural coverage holds through $delta <= 4$ at $m = 89$ ($d = 9$). For constant-time $delta = 1$ repair (`RR-ILRPC-103-89` and `RR-ILRPC-83-89`), when $dim S = r d - 1$ ($dim S^perp = m - r d + 1 = 18$), the missing product constraint corresponds to a single linear dependence $u in FF_2^18$ among the $d$ blocks of $F dot S^perp$, which is extracted obliviously via a fixed-schedule branchless solver and eliminated before computing the kernel.

== Modeled DFR and Empirical Campaigns

Under the independent-column defect model and independent-quotient closure model, at `(97, 89, 8, 9)` (`2,063` B), $P[delta > 4] = 2^(-148.3)$ and $P["surplus" >= 2] = 2^(-146.6)$, yielding a modeled $"DFR" = 2^(-146.2)$ (with surplus-1 resolved via $2^8$ candidate chart checks). Both sub-models match direct empirical sampling where observable: at `(79, 89)` across $2,000,000$ trials, $delta = 1$ occurred $15,709$ times (predicted $15,579$) and $delta = 2$ occurred $20$ times (predicted $20.3$); at `(97, 83)` across $64,000,000$ trials, surplus $>= 1$ occurred $3$ times (predicted $3.8$). Across $68,800,000$ natural exchanges and $426,200$ forced-defect ciphertexts at `(97, 89)` ($120,000$ each at $delta = 1, 2, 3$; $50,000$ at $delta = 4$; $200$ at $delta = 5$; $16,200$ structured/product-deficient strata), zero decoding failures and zero wrong keys occurred.

For *constant-time* static-key operation, any variable-time repair reveals whether a defect occurred (~25 bits per event). Setting `(103, 89)` (`2,189` B) with *always-on* constant-time $delta = 1$ repair reduces unmasked $delta >= 2$ events to $P[delta >= 2] = 2^(-64.6)$ (below a $2^(64)$ decryption-query bound) and closure surplus $>= 1$ to $2^(-72)$. We explicitly note that modeled tails below $2^(-64)$ extrapolate beyond direct sampling, and a formal QROM / find-failing-plaintext-without-key proof remains open.

= Cryptanalysis: The Ideal-Code Support-Minors Koszul Kernel

During live falsification of toy ideal-LRPC instances, MaxMinors returned larger kernels than published generic equation counts predict. We isolated and proved the algebraic mechanism.

== Structural MaxMinors Kernel and Degree-$(1,1)$ Support-Minors Transfer

Let $V = FF_2^(2n) tilde.equiv K^2$ be the ambient space of an ideal $[2n, n]$ code $G$ over $FF_(2^m)$. Because $G^perp$ is a 1-dimensional line over $K times.o FF_(2^m)$, every $K$-bilinear determinant 2-form $omega_gamma(psi, psi') = lambda(gamma dot det_K(psi, psi'))$ ($gamma in K$) vanishes on $G^perp$. Consequently, the public subspace
$ S = omega_K and Lambda^(r-2)(V) subset.eq Lambda^r(V) $
lies in the kernel of *every* MaxMinors system of an ideal $[2n, n]$ code (`29,526/29,526` ideal matrices verified).

*Theorem 1 (Degree-$(1,1)$ Support-Minors Rank Transfer).* For the raw affine Support-Minors linearization over $B = FF_(2^m)$ with binary Plücker unknowns $p_I$ and extension-field unknowns $x_j p_I$,
$ "rank"_2("SM") = m [binom(2n, r+1) - binom(n, r+1)] + "rank"_2("MM"_(chevron.l G, y chevron.r)). $
*Proof sketch.* Pairing unfolded equations with $(r+1)$-forms over $B$ via trace shows that product columns are annihilated iff contraction by $G$ vanishes (space $Lambda^(r+1) G^perp$, giving the first term). Contracting the remaining forms by $y$ maps onto $Lambda^r(chevron.l G, y chevron.r^perp)$, whose unfolded binary coordinates are exactly the pure MaxMinors row space. Hence any ideal-code MaxMinors rank loss transfers *one-for-one* to mixed Support Minors (verified on $36\/36$ toy matrices).

== Higher-Degree Koszul Propagation ($b = 1, 2, 3$) and Exact $dim S'_j(a)$ Law

Sweeping $45,072$ Support-Minors matrices across generic, ideal, and ideal-LRPC codes ($b = 1..3$, hybrid guesses $a = 0..5$, both standard and rounded ciphertexts) shows that at $a = 0$, ideal systems carry a public kernel $kappa_b subset "Sym"^b times.o S$ plus $T$ eigenline tangent vectors, allowing toy instances such as $(r, n, m) = (3, 7, 13)$ to be solved modulo $S$ at $b = 1$ (nullity $301 + 1$) where generic codes require $b = 2$.

However, the linearized Support-Minors map acts as a *Koszul differential* on $"Sym"^b times.o S'_r(a)$, where $S'_j(a) = S_j inter Lambda^j(V')$ is the surviving public space after $a$ hybrid column guesses. We derive the exact closed-form dimension formula:
$ dim S'_j(a) = binom(2n - a, j) - 2^j binom(n, j) + sum_t (-1)^t binom(n, t) binom(n - 1 - t, j - 1 - t) binom(j + a - 1 - 2t, a - 1 - 2t). $
This formula matches exact $FF_2$ ranks in $52\/52$ tested cases ($n in {5, 7, 11, 13}$, $j = 3..7$, all $a$). Crucially, $S'(a)$ is generated in degree $a + 2$, so *$S'_r(a) = 0$ identically for all $a >= r - 1$* (`16,230/16,230` prime-$n$ matrices). At Category 5 (`(83,89)` and `(97,89)`, $r = 8$), for $a <= 6$ the Koszul fill ratio $(N_b + kappa_b)\/(M_b - 1)$ never exceeds $0.795 < 1.0$ (even the trivial upper bound $kappa_b <= "#monomials" dot dim S'$ stays $<= 0.955 < 1.0$), while for $a >= 7$ the ideal system is identical to the generic system. Thus the ideal kernel costs *0 bits* at Category 5.

== Support-Rounding & MinRank 2.0 Audit

Across $14,952$ paired standard vs. support-rounded Support-Minors matrices, $14,216$ were identical in every rank (matching the $14,256\/14,952$ independent standard-ciphertext control). Chart-linearized Macaulay systems matched on $283\/290$ pairs (control $287\/290$), with one toy bidegree $(4, 3)$ at $(5, 7, 2)$ showing an $80$-row sparsification that did not change the solving degree. Finally, screening all 24 affine and projective embeddings of field-equation MinRank 2.0 (ePrint 2026/2733) produced zero hits below our portfolio minima (`283.05` and `297.27` bits).

= Constant-Time Implementation, Timing Audit, and Live TCP Benchmarks

We implement a self-contained C library (`librr_ilrpc.a`) supporting both `RR-ILRPC-83-89` (`1,765` B) and `RR-ILRPC-103-89` (`2,189` B) in the same binary, using VPCLMULQDQ ring multiplication (`3.5` µs), Itoh–Tsujii field inversion, norm-based ring inversion (`45.2` µs), branchless $FF_2$ / $FF_(2^89)$ RREF elimination, always-on constant-time $delta = 1$ repair, Plain-chart FO re-encryption, and constant-time implicit rejection with `OPENSSL_cleanse` zeroization.

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto, auto),
    inset: 5pt,
    align: (left, right, right, right, right, right, right),
    [*Scheme*], [*Wire*], [*KeyGen*], [*Encaps*], [*CT-FO Decaps*], [*Total Exch.*], [*Live TCP+GCM*],
    [ML-KEM-1024 (OpenSSL 3.5.9)], [3,136 B], [—], [—], [—], [—], [251.1 µs],
    [`RR-ILRPC-83-89` (CT-FO)], [*1,765 B*], [73.5 µs], [10.8 µs], [152.9 µs], [*237.3 µs*], [*320.3 µs*],
    [`RR-ILRPC-103-89` (CT-FO)], [*2,189 B*], [109.7 µs], [13.5 µs], [158.2 µs], [*281.7 µs*], [*325.8 µs*],
  ),
  caption: [5-run medians on pinned AMD EPYC 9B45 CPU 39 (500 trials/run) and 200 live loopback TCP (`127.0.0.1`) + AES-256-GCM handshakes. Both profiles pass `10,000` fresh + `1,000` forced $delta=1$ + `1,000` invalid tests and ASan+UBSan with zero errors.],
)

== Side-Channel Verification (`dudect` & PC Traces)

Running $100,000$ interleaved measurements per class across four adversarial classes on CPU 39 ($800,000$ total measurements on full `Decaps`) yielded all Welch $|t| <= 3.32$:
- `RR-ILRPC-83-89`: valid vs. bit-flip invalid $|t| <= 1.85$; valid vs. all-zero CT $|t| <= 1.27$; normal vs. forced $delta = 1$ repair $|t| <= 1.70$; fixed-secret vs. random-secret $|t| <= 1.75$.
- `RR-ILRPC-103-89`: valid vs. bit-flip invalid $|t| <= 2.63$; valid vs. all-zero CT $|t| <= 1.19$; normal vs. forced $delta = 1$ repair $|t| <= 3.32$ ($t_(0.99) = -1.44$, $t_(0.50) = 0.16$); fixed-secret vs. random-secret $|t| <= 2.89$.
Every main-path instruction trace matched identically across $494,738$ executed instructions.

= Conclusion

RR-ILRPC demonstrates that rank-metric ideal codes with support-rounded ciphertexts, dual-closure kernel-search repair, and VPCLMULQDQ constant-time algebra can deliver *sub-2 KB Category 5 post-quantum key encapsulation* (`1,765` B ephemeral, $-43.7\%$; `2,189` B static-key CT-FO, $-30.2\%$) at `~0.24`–`0.28` ms—over $250 times$ faster than compact isogeny schemes while remaining independent of lattice assumptions. Our Koszul-differential analysis of the ideal-code Support-Minors kernel provides both a sharp cryptanalytic tool for the rank-metric community and strong quantitative evidence that ideal structure costs zero security bits in the Category 5 hybrid regime.
