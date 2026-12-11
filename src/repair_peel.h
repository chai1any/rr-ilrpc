/* Constant-time rank-one peeling repair (CT-2 for RR-ILRPC-97-89, CT-3 for RR-ILRPC-103-97).
 *
 * S is the span of the syndrome coefficients, y_0..y_{ny-1} a basis of S^perp (slots ny..Y-1
 * are zero), B = F E (dim 72) and G = B^perp (dim Y_BASE) inside S^perp. A coordinate vector
 * u in F_2^Y is a functional on S^perp in the y basis; the bad functionals U = Ann(G) form a
 * space of dimension delta = ny - Y_BASE.
 *
 * For t basis rows T of F let L_T(a) = (lambda(a f_l y_j))_{l in T, j < Y}. If a is in E,
 * every row of L_T(a) lies in U, so a rank-one L_T(a) = w (x) u has u in U. The converse (a hit
 * comes from some a in E, hence is a bad functional) is a generic-key HEURISTIC: it holds when the
 * products ker(w) G span E^perp, which is expected when (t-1) Y_BASE comfortably exceeds m - 8.
 * It is not a worst-case proof. Spurious hits do occur (5-row scans at m = 97), and the vote below
 * filters them; the ground-truth diagnostics (RR_DIAG builds) recorded zero wrong peels.
 *
 * w (x) u lies in im L_T iff it is orthogonal to every linear dependency N among the
 * products {f_l y_j : l in T}. The scan finds those dependencies by tagged elimination at
 * fixed addresses, transposes them, and for each nonzero w in F_2^t extracts one u from the
 * kernel of the matrix with columns sum_l w_l N[l][j] (eight w per AVX-512 block).
 *
 * Peeling u with lowest set bit p (the pivot) replaces S^perp by ker u: y_j += u_j y_p and y_p = 0. Zero
 * columns (slots j >= ny and peeled pivots) give unit dependencies and therefore force
 * u_j = 0 in every hit; hits that still touch an inactive column are discarded as well. */
#define PEEL_MAXT 7
#define PEEL_KWMAX ((PEEL_MAXT * RR_Y + 63) / 64)
#define PEEL_ROWS (64 * PEEL_KWMAX)
#define ALWAYS_INLINE static inline __attribute__((always_inline))

typedef uint64_t lanes __attribute__((vector_size(64)));
static inline lanes broadcast(uint64_t value) { return (lanes){0} + value; }

typedef struct {
    uint64_t lo[PEEL_ROWS] __attribute__((aligned(64)));
    uint64_t hi[PEEL_ROWS] __attribute__((aligned(64)));
    uint64_t tag[PEEL_KWMAX][PEEL_ROWS] __attribute__((aligned(64)));
    uint64_t image[PEEL_ROWS][PEEL_KWMAX]; /* image[e] bit k: dependency k uses product e */
    lanes blk[RR_Y][PEEL_KWMAX], row[RR_Y][PEEL_KWMAX], tg[RR_Y];
} peel_scratch;

static inline uint64_t ct_lt(uint64_t a, uint64_t b) { return ct_barrier((a - b) >> 63); } /* a, b < 2^63 */
static inline uint64_t ct_nz(uint64_t x) { return ct_barrier((x | (0 - x)) >> 63); }       /* any x */

/* In-place transpose of a 64 x 64 bit matrix, a[row] bit col. */
static void transpose64(uint64_t a[64]) {
    uint64_t m = 0x00000000FFFFFFFFULL;
    for (int j = 32; j; j >>= 1, m ^= m << j)
        for (int k = 0; k < 64; k = ((k | j) + 1) & ~j) {
            uint64_t t = ((a[k] >> j) ^ a[k | j]) & m;
            a[k] ^= t << j;
            a[k | j] ^= t;
        }
}

/* One scan over the t rows sel[0..t-1] of F. Writes 8 << (t-3) hit candidates (zero = none). */
ALWAYS_INLINE void peel_scan(uint64_t *hits, peel_scratch *s, const fe *prod, const uint8_t *sel, const int t,
                             uint64_t active) {
    const int eq = t * RR_Y, nb = (eq + 7) / 8, kw = (eq + 63) / 64;
    /* 1. Dependencies among the products: branchless elimination with unit tags. */
    for (int i = 0; i < 64 * kw; i++) {
        fe v = i < eq ? prod[sel[i / RR_Y] * RR_Y + i % RR_Y] : 0;
        s->lo[i] = (uint64_t)v;
        s->hi[i] = (uint64_t)(v >> 64);
        for (int q = 0; q < kw; q++)
            s->tag[q][i] = (i < eq && i / 64 == q) ? (uint64_t)1 << (i % 64) : 0;
    }
    /* Row-candidate bitmaps: one bit per row, so the pivot (lowest candidate row) is selected from
     * at most four 64-bit words instead of through a per-block dependency chain. */
    uint64_t used[PEEL_KWMAX] = {0};
    uint8_t cb[PEEL_ROWS / 8], pk[PEEL_ROWS / 8];
    for (int c = RR_M - 1; c >= 0; c--) {
        const uint64_t *src = c >= 64 ? s->hi : s->lo;
        const __m512i bit = _mm512_set1_epi64((long long)((uint64_t)1 << (c & 63)));
        uint64_t cand[PEEL_KWMAX] = {0}, pick[PEEL_KWMAX];
        for (int b = 0; b < nb; b++)
            cand[b / 8] |= (uint64_t)_mm512_test_epi64_mask(_mm512_load_si512(src + 8 * b), bit) << (8 * (b % 8));
        uint64_t found = 0;
        for (int q = 0; q < kw; q++) {
            cand[q] &= ~used[q];
            pick[q] = cand[q] & (0 - cand[q]) & (found - 1); /* found is 0 or 1 */
            found |= ct_nz(cand[q]);
            used[q] |= pick[q];
        }
        __m512i plo = _mm512_setzero_si512(), phi = plo, pt[PEEL_KWMAX];
        for (int q = 0; q < kw; q++)
            pt[q] = plo;
        for (int b = 0; b < nb; b++) {
            const uint8_t cbb = (uint8_t)(cand[b / 8] >> (8 * (b % 8))), pkb = (uint8_t)(pick[b / 8] >> (8 * (b % 8)));
            cb[b] = cbb;
            pk[b] = pkb;
            plo = _mm512_or_si512(plo, _mm512_maskz_mov_epi64(pkb, _mm512_load_si512(s->lo + 8 * b)));
            phi = _mm512_or_si512(phi, _mm512_maskz_mov_epi64(pkb, _mm512_load_si512(s->hi + 8 * b)));
            for (int q = 0; q < kw; q++)
                pt[q] = _mm512_or_si512(pt[q], _mm512_maskz_mov_epi64(pkb, _mm512_load_si512(s->tag[q] + 8 * b)));
        }
        const __m512i vl = _mm512_set1_epi64(_mm512_reduce_or_epi64(plo));
        const __m512i vh = _mm512_set1_epi64(_mm512_reduce_or_epi64(phi));
        __m512i vt[PEEL_KWMAX];
        for (int q = 0; q < kw; q++)
            vt[q] = _mm512_set1_epi64(_mm512_reduce_or_epi64(pt[q]));
        for (int b = 0; b < nb; b++) {
            const __mmask8 el = (__mmask8)(cb[b] & ~pk[b]);
            __m512i x = _mm512_load_si512(s->lo + 8 * b), y = _mm512_load_si512(s->hi + 8 * b);
            _mm512_store_si512(s->lo + 8 * b, _mm512_mask_xor_epi64(x, el, x, vl));
            _mm512_store_si512(s->hi + 8 * b, _mm512_mask_xor_epi64(y, el, y, vh));
            for (int q = 0; q < kw; q++) {
                __m512i z = _mm512_load_si512(s->tag[q] + 8 * b);
                _mm512_store_si512(s->tag[q] + 8 * b, _mm512_mask_xor_epi64(z, el, z, vt[q]));
            }
        }
    }
    /* Rows never used as pivots are now zero; their tags are the dependencies. */
    for (int b = 0; b < nb; b++)
        for (int q = 0; q < kw; q++)
            _mm512_store_si512(s->tag[q] + 8 * b,
                               _mm512_maskz_mov_epi64((__mmask8) ~(used[b / 8] >> (8 * (b % 8))),
                                                      _mm512_load_si512(s->tag[q] + 8 * b)));
    /* 2. image[e] bit k = tag_k bit e. */
    for (int p = 0; p < kw; p++)
        for (int q = 0; q < kw; q++) {
            uint64_t blk[64];
            memcpy(blk, s->tag[p] + 64 * q, sizeof(blk));
            transpose64(blk);
            for (int r = 0; r < 64; r++)
                s->image[64 * p + r][q] = blk[r];
        }
    /* 3. For each w (Gray order over the upper t-3 bits) find the first dependent column. */
    const lanes index = {0, 1, 2, 3, 4, 5, 6, 7};
    for (int i = 0; i < RR_Y; i++)
        for (int k = 0; k < kw; k++) {
            lanes v = {0};
            for (int l = 0; l < 3; l++)
                v ^= (0 - ((index >> l) & 1)) & s->image[l * RR_Y + i][k];
            s->blk[i][k] = v;
        }
    for (unsigned block = 0; block < (1u << (t - 3)); block++) {
        if (block) {
            const int l = 3 + __builtin_ctz(block);
            for (int i = 0; i < RR_Y; i++)
                for (int k = 0; k < kw; k++)
                    s->blk[i][k] ^= s->image[l * RR_Y + i][k];
        }
        for (int i = 0; i < RR_Y; i++) {
            for (int k = 0; k < kw; k++)
                s->row[i][k] = s->blk[i][k];
            s->tg[i] = broadcast((uint64_t)1 << i);
        }
        lanes result = {0};
        for (int i = 0; i < RR_Y; i++) {
            lanes free_word = broadcast(UINT64_MAX), piv[PEEL_KWMAX];
            for (int k = 0; k < kw; k++) {
                lanes v = s->row[i][k];
                piv[k] = (v & (0 - v)) & free_word;
                free_word &= (lanes)(v == 0);
            }
            result |= s->tg[i] & free_word & (lanes)(result == 0);
            for (int j = i + 1; j < RR_Y; j++) {
                lanes hit = {0};
                for (int k = 0; k < kw; k++)
                    hit |= s->row[j][k] & piv[k];
                const lanes use = (lanes)(hit != 0);
                for (int k = 0; k < kw; k++)
                    s->row[j][k] ^= s->row[i][k] & use;
                s->tg[j] ^= s->tg[i] & use;
            }
        }
        if (!block)
            result &= (lanes)(index != 0); /* w = 0 */
        result &= (lanes)((result & broadcast(~active)) == 0);
        memcpy(hits + 8 * block, &result, sizeof(result));
    }
}

/* Constant-time vote: a bounded 16-slot plurality rule. The first 16 distinct nonzero candidates
 * (in scan order) get slots; later distinct values are ignored, repeats of slotted values are counted.
 * Returns the slotted value with the highest count (ties: the first seen), or 0 if there is none.
 * Slots are held in two AVX-512 registers; every candidate costs the same instructions.
 * Real bad functionals recur across many w and subsets; a spurious hit (an element outside E
 * whose restriction happens to be rank one) is an isolated singleton. */
static uint64_t vote(const uint64_t *hits, int k) {
    __m512i v0 = _mm512_setzero_si512(), v1 = v0, c0 = v0, c1 = v0;
    const __m512i one = _mm512_set1_epi64(1);
    uint32_t occ = 0;
    for (int i = 0; i < k; i++) {
        const uint64_t h = hits[i];
        const __m512i hv = _mm512_set1_epi64((long long)h);
        const uint32_t eq = ((uint32_t)_mm512_cmpeq_epi64_mask(v0, hv) | ((uint32_t)_mm512_cmpeq_epi64_mask(v1, hv) << 8)) & occ;
        const uint32_t nz = (uint32_t)ct_nz(h);
        const uint32_t fresh = nz & (uint32_t)ct_barrier(((uint64_t)eq - 1) >> 63); /* nonzero and unmatched */
        const uint32_t empty = ~occ & 0xffff, ins = empty & (0 - empty) & (0 - fresh);
        const uint32_t add = eq | ins;
        v0 = _mm512_mask_mov_epi64(v0, (__mmask8)ins, hv);
        v1 = _mm512_mask_mov_epi64(v1, (__mmask8)(ins >> 8), hv);
        c0 = _mm512_mask_add_epi64(c0, (__mmask8)add, c0, one);
        c1 = _mm512_mask_add_epi64(c1, (__mmask8)(add >> 8), c1, one);
        occ |= ins;
    }
    uint64_t vec[16], cnt[16], best = 0, cbest = 0;
    _mm512_storeu_si512(vec, v0);
    _mm512_storeu_si512(vec + 8, v1);
    _mm512_storeu_si512(cnt, c0);
    _mm512_storeu_si512(cnt + 8, c1);
    for (int s = 0; s < 16; s++) {
        const uint64_t better = 0 - ct_lt(cbest, cnt[s]);
        best = (vec[s] & better) | (best & ~better);
        cbest = (cnt[s] & better) | (cbest & ~better);
    }
    OPENSSL_cleanse(vec, sizeof(vec));
    return best;
}

/* Peel one functional u (masked to zero when take = 0): pivot = lowest set bit, chosen by mask. */
static void peel_one(fe *prod, uint64_t u, uint64_t *residual, uint64_t *active, uint64_t gate) {
    const uint64_t take = ct_barrier(ct_nz(u) & ct_nz(*residual) & gate);
    u &= 0 - take;
    const uint64_t pivot = u & (0 - u);
    for (int l = 0; l < D; l++) {
        fe yp = 0;
        for (int j = 0; j < RR_Y; j++)
            yp ^= prod[l * RR_Y + j] & ct_mask128(ct_barrier(0 - ((pivot >> j) & 1)));
        for (int j = 0; j < RR_Y; j++)
            prod[l * RR_Y + j] ^= yp & ct_mask128(ct_barrier(0 - ((u >> j) & 1)));
    }
    *residual -= take;
    *active &= ~pivot;
}

#ifdef RR_DIAG
/* Test-only observer: stage number, candidate hits, voted candidate, current products, and whether
 * peel_one will apply it (computed with the same gate and take rule as peel_one). */
static void rr_diag_stage(int stage, const uint64_t *hits, int k, uint64_t chosen, const fe *prod, uint64_t residual,
                          uint64_t applied);
#define DIAG(stage, hits, k, chosen, gate)                                                                     \
    rr_diag_stage(stage, hits, k, chosen, prod, *residual, ct_nz(chosen) & ct_nz(*residual) & (gate))
#else
#define DIAG(stage, hits, k, chosen, gate) ((void)0)
#endif

/* Fixed public schedules; each stage collects candidates, votes one bad functional and peels it.
 *
 * At m = 97 a 5-row scan can return isolated spurious hits (its 4-row kernels times the 25-dim G
 * give 100 products, which need not span the 89-dimensional E^perp); 7-row scans use 6 x Y_BASE
 * products. The vote discards the isolated spurious hits because real bad functionals recur.
 *
 *   RR-ILRPC-103-97 (CT-3)
 *     stage 1, applied only when ny = Y (delta = 3): 12 five-row subsets
 *     stage 2: T_A = F[0..6], T_B = F[2..8] and two five-row subsets
 *     stage 3: T_A, on the updated products
 *   RR-ILRPC-97-89 (CT-2; at m = 89 five-row scans are unusable: 4 x 17 < 81)
 *     stage 2: T_A, T_B, T_C = F[0,1,4..8], T_D = F[0..3,6..8]
 *     stage 3: T_A on the updated products
 *
 * The table T5 holds 18 five-row subsets with pairwise intersections of at most three rows, so no
 * 4-row kernel (the source of spurious hits) repeats across scans (randomized greedy packing, seed
 * 64). The schedule uses 14 of them: indices 0-11 in stage 1 and 14-15 in stage 2 (CT-3 only). */
static const uint8_t T7[4][7] = {{0, 1, 2, 3, 4, 5, 6}, {2, 3, 4, 5, 6, 7, 8}, {0, 1, 4, 5, 6, 7, 8}, {0, 1, 2, 3, 6, 7, 8}};
static const uint8_t T5[18][5] = {{2, 4, 5, 6, 7}, {0, 1, 4, 7, 8}, {0, 1, 3, 5, 8}, {0, 1, 2, 6, 7}, {0, 2, 3, 7, 8},
                                  {1, 3, 5, 6, 7}, {2, 3, 4, 5, 8}, {0, 2, 4, 6, 8}, {1, 2, 3, 4, 7}, {0, 1, 3, 4, 6},
                                  {1, 4, 5, 6, 8}, {1, 2, 5, 7, 8}, {0, 2, 3, 5, 6}, {0, 5, 6, 7, 8}, {0, 1, 2, 4, 5},
                                  {0, 3, 4, 5, 7}, {3, 4, 6, 7, 8}, {1, 2, 3, 6, 8}};
#if RR_DEPTH >= 3
enum { S1_T5 = 12, S2_T7 = 2, S2_T5 = 2, S3_T7 = 1, S3_T5 = 0 };
#else
enum { S2_T7 = 4, S2_T5 = 0, S3_T7 = 1, S3_T5 = 0, S1_T5 = 0 };
#endif
/* Scans T7[0..n7-1] then T5[f5..f5+n5-1]; returns the number of candidates written. */
static int peel_stage(uint64_t *hits, peel_scratch *s, const fe *prod, int n7, int f5, int n5, uint64_t active) {
    int k = 0;
    for (int i = 0; i < n7; i++, k += 128)
        peel_scan(hits + k, s, prod, T7[i], 7, active);
    for (int i = 0; i < n5; i++, k += 32)
        peel_scan(hits + k, s, prod, T5[f5 + i], 5, active);
    return k;
}

static void peel_repair(fe *prod, uint64_t *residual, uint64_t *active, uint64_t ny, peel_scratch *s) {
    uint64_t hits[512] __attribute__((aligned(64))), u;
    int k;
#if RR_DEPTH >= 3
    k = peel_stage(hits, s, prod, 0, 0, S1_T5, *active);
    u = vote(hits, k);
    DIAG(1, hits, k, u, ct_eq_mask(ny, RR_Y) & 1);
    peel_one(prod, u, residual, active, ct_eq_mask(ny, RR_Y) & 1);
#else
    (void)ny;
#endif
    k = peel_stage(hits, s, prod, S2_T7, 14, S2_T5, *active);
    u = vote(hits, k);
    DIAG(2, hits, k, u, 1);
    peel_one(prod, u, residual, active, 1);
    k = peel_stage(hits, s, prod, S3_T7, 0, S3_T5, *active);
    u = vote(hits, k);
    DIAG(3, hits, k, u, 1);
    peel_one(prod, u, residual, active, 1);
    OPENSSL_cleanse(hits, sizeof(hits));
    u = 0;
}
