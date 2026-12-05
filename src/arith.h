/* Field, ring and binary-space arithmetic adapted from Round 5 rrct.c. */
#include <assert.h>
#include <immintrin.h>
#include <stdint.h>
#include <string.h>
#include <openssl/crypto.h>
#define RR_M 89
#define RANK 8
#define D 9
#define CT_YSLOTS 18
#define CT_ESLOTS 9
typedef __uint128_t fe;
static const fe mask = ((fe)1 << RR_M) - 1;
#if RR_N == 83
#define TAP 7
#elif RR_N == 103
#define TAP 9
#else
#error unsupported profile
#endif
static inline fe times_reduction(fe h) {
#if RR_M == 83
    return h ^ (h << 2) ^ (h << 4) ^ (h << 7);
#elif RR_M == 89
    return h ^ (h << 38);
#else
#error Unsupported coefficient field
#endif
}
static inline fe mul(fe a, fe b) {
    __m128i x = (__m128i)a, y = (__m128i)b;
    fe l = (fe)_mm_clmulepi64_si128(x, y, 0x00);
    fe cross = (fe)(_mm_clmulepi64_si128(x, y, 0x10) ^ _mm_clmulepi64_si128(x, y, 0x01));
    fe u = (fe)_mm_clmulepi64_si128(x, y, 0x11) ^ (cross >> 64);
    l ^= cross << 64;
    fe folded = (l & mask) ^ times_reduction((l >> RR_M) ^ (u << (128 - RR_M)));
    return (folded & mask) ^ times_reduction(folded >> RR_M);
}
static fe choose(const fe *b, int k, unsigned bits) {
    fe v = 0;
    for (int j = 0; j < k; j++)
        v ^= b[j] & -(fe)((bits >> j) & 1);
    return v;
}
// ------------------------------------------------------------------ field
static inline fe red256(fe l, fe u) {
    fe folded = (l & mask) ^ times_reduction((l >> RR_M) ^ (u << (128 - RR_M)));
    return (folded & mask) ^ times_reduction(folded >> RR_M);
}
static inline fe fsq(fe a) {
    __m128i x = (__m128i)a;
    return red256((fe)_mm_clmulepi64_si128(x, x, 0x00), (fe)_mm_clmulepi64_si128(x, x, 0x11));
}
// Itoh-Tsujii: a^(2^m - 2) through beta_k = a^(2^k - 1); the chain depends on m only. inv(0) = 0.
static fe ct_inv(fe a) {
    const int e = RR_M - 1;
    fe beta = a;
    int k = 1;
    for (int bit = 30 - __builtin_clz(e); bit >= 0; bit--) {
        fe t = beta;
        for (int i = 0; i < k; i++)
            t = fsq(t);
        beta = mul(t, beta);
        k *= 2;
        if ((e >> bit) & 1) {
            beta = mul(fsq(beta), a);
            k++;
        }
    }
    return fsq(beta);
}

// ------------------------------------------------------------------ ring product
// Karatsuba on the two 64-bit limbs, three unreduced accumulators, one field reduction per coefficient.
// Loop bounds depend on public indices only.
static void fast_product(fe *out, const fe *a, const fe *b) {
    // Convolution order: the three unreduced accumulators of an output coefficient stay in registers.
    // b is stored reversed so that both operands are read with ascending addresses.
    fe ar[RR_N + 4], as[RR_N + 4], br[RR_N + 4], bs[RR_N + 4], tmp[2 * RR_N - 1];
    for (int j = 0; j < RR_N; j++) {
        ar[j] = a[j];
        as[j] = (a[j] ^ (a[j] >> 64)) & ~(uint64_t)0;
        br[j] = b[RR_N - 1 - j];
        bs[j] = (br[j] ^ (br[j] >> 64)) & ~(uint64_t)0;
    }
    for (int k = 0; k < 2 * RR_N - 1; k++) {
        const int from = k < RR_N ? 0 : k - RR_N + 1, to = k < RR_N ? k : RR_N - 1, off = RR_N - 1 - k;
        fe l, h, c;
#if defined(__VPCLMULQDQ__) && defined(__AVX512F__) && !defined(CT_NO_VPCLMUL)
        __m512i L = _mm512_setzero_si512(), H = L, X = L;
        int i = from, left = to - from + 1;
        for (; left >= 4; left -= 4, i += 4) {
            __m512i va = _mm512_loadu_si512(ar + i), vb = _mm512_loadu_si512(br + (off + i));
            L = _mm512_xor_si512(L, _mm512_clmulepi64_epi128(va, vb, 0x00));
            H = _mm512_xor_si512(H, _mm512_clmulepi64_epi128(va, vb, 0x11));
            X = _mm512_xor_si512(X, _mm512_clmulepi64_epi128(_mm512_loadu_si512(as + i),
                                                             _mm512_loadu_si512(bs + (off + i)), 0x00));
        }
        if (left) {
            const __mmask8 mk = (__mmask8)((1u << (2 * left)) - 1);
            __m512i va = _mm512_maskz_loadu_epi64(mk, ar + i), vb = _mm512_maskz_loadu_epi64(mk, br + (off + i));
            L = _mm512_xor_si512(L, _mm512_clmulepi64_epi128(va, vb, 0x00));
            H = _mm512_xor_si512(H, _mm512_clmulepi64_epi128(va, vb, 0x11));
            X = _mm512_xor_si512(X, _mm512_clmulepi64_epi128(_mm512_maskz_loadu_epi64(mk, as + i),
                                                             _mm512_maskz_loadu_epi64(mk, bs + (off + i)), 0x00));
        }
#define FOLD512(v)                                                                                 \
    ({                                                                                             \
        __m256i t_ = _mm256_xor_si256(_mm512_castsi512_si256(v), _mm512_extracti64x4_epi64(v, 1)); \
        (fe) _mm_xor_si128(_mm256_castsi256_si128(t_), _mm256_extracti128_si256(t_, 1));           \
    })
        l = FOLD512(L);
        h = FOLD512(H);
        c = FOLD512(X) ^ l ^ h;
#else
        __m128i L = _mm_setzero_si128(), H = L, X = L;
        for (int i = from; i <= to; i++) {
            __m128i xa = (__m128i)ar[i], xb = (__m128i)br[off + i];
            L = _mm_xor_si128(L, _mm_clmulepi64_si128(xa, xb, 0x00));
            H = _mm_xor_si128(H, _mm_clmulepi64_si128(xa, xb, 0x11));
            X = _mm_xor_si128(X, _mm_clmulepi64_si128((__m128i)as[i], (__m128i)bs[off + i], 0x00));
        }
        l = (fe)L;
        h = (fe)H;
        c = (fe)X ^ l ^ h;
#endif
        tmp[k] = red256(l ^ (c << 64), h ^ (c >> 64));
    }
    for (int i = 2 * RR_N - 2; i >= RR_N; i--) {
        tmp[i - RR_N] ^= tmp[i];
        tmp[i - RR_N + TAP] ^= tmp[i];
#if RR_N == 83
        tmp[i - RR_N + 4] ^= tmp[i];
        tmp[i - RR_N + 2] ^= tmp[i];
#endif
    }
    memcpy(out, tmp, RR_N * sizeof(fe));
}
// ------------------------------------------------------------------ public tables
#define CT_MAXFROB 16
static struct {
    int ready;
    int nfrob, frob_k[CT_MAXFROB];
    fe frob[CT_MAXFROB][RR_N]; // frob[t][j] = X^(j q^k) mod P as a bit vector, k = frob_k[t]
    uint8_t c0[2 * RR_N - 1];  // constant coefficient of X^k mod P
    fe tau_col[RR_M];          // tau(z^i)
    fe tauinv_col[RR_M];       // tau^{-1}(e_j)
} pub;
static fe k_low(void) {
    fe lower = ((fe)1 << TAP) | 1;
#if RR_N == 83
    lower |= 20;
#endif
    return lower;
}
static fe k_mul(fe a, fe b) { // K = F_2[X]/(P); public data only
    fe out = 0;
    const fe lower = k_low(), kmask = ((fe)1 << RR_N) - 1;
    for (int j = 0; j < RR_N; j++) {
        out ^= a & -(b & 1);
        b >>= 1;
        fe carry = a >> (RR_N - 1);
        a = ((a << 1) & kmask) ^ (lower & -carry);
    }
    return out;
}
static const fe *frob_table(int k) {
    for (int t = 0; t < pub.nfrob; t++)
        if (pub.frob_k[t] == k)
            return pub.frob[t];
    assert(pub.nfrob < CT_MAXFROB);
    int t = pub.nfrob++;
    pub.frob_k[t] = k;
    fe base = 2; // X
    for (int i = 0; i < (RR_M * k) % RR_N; i++)
        base = k_mul(base, base);
    fe cur = 1;
    for (int j = 0; j < RR_N; j++) {
        pub.frob[t][j] = cur;
        cur = k_mul(cur, base);
    }
    return pub.frob[t];
}
// Value barrier and mask helpers. GCC 14 turned `x & -(fe)(cnt == s)` into a compare-and-branch on the
// secret counter (found by the dudect stage tests); the barrier hides the 0/1 origin of the mask.
static inline uint64_t ct_barrier(uint64_t x) {
    __asm__("" : "+r"(x));
    return x;
}
static inline uint64_t ct_eq_mask(uint64_t a, uint64_t b) { // all ones iff a == b
    uint64_t d = ct_barrier(a ^ b);
    return ct_barrier(((d | (0 - d)) >> 63) - 1);
}
static inline fe ct_mask128(uint64_t m) { return ((fe)m << 64) | m; }
static inline int parity128(fe v) { return __builtin_parityll((uint64_t)v ^ (uint64_t)(v >> 64)); }
static fe tau_apply(const fe *col, fe v) {
    fe out = 0;
    for (int j = 0; j < RR_M; j++)
        out ^= col[j] & ct_mask128(ct_barrier(0 - ((uint64_t)(v >> j) & 1)));
    return out;
}
static void ct_init(void) {
    if (pub.ready)
        return;
    // Frobenius tables needed by the inversion chain on n - 1, and by the final shift.
    int k = 1, e = RR_N - 1;
    frob_table(1);
    for (int bit = 30 - __builtin_clz(e); bit >= 0; bit--) {
        frob_table(k);
        k *= 2;
        if ((e >> bit) & 1)
            k++;
    }
    assert(k == RR_N - 1);
    fe cur = 1;
    for (int i = 0; i < 2 * RR_N - 1; i++) {
        pub.c0[i] = cur & 1;
        cur = k_mul(cur, 2);
    }
    // tau(a)_j = lambda(a z^j), lambda = coefficient of z^(m-1); Hankel matrix h_{i+j}.
    uint8_t h[2 * RR_M - 1];
    fe zp = 1;
    for (int i = 0; i < 2 * RR_M - 1; i++) {
        h[i] = (zp >> (RR_M - 1)) & 1;
        zp = mul(zp, 2);
    }
    for (int i = 0; i < RR_M; i++) {
        fe c = 0;
        for (int j = 0; j < RR_M; j++)
            c |= (fe)h[i + j] << j;
        pub.tau_col[i] = c;
    }
    // Invert the public matrix (columns tau_col) by Gauss-Jordan on [T | I].
    fe a[RR_M], b[RR_M]; // row r of T and of the accumulated inverse
    for (int r = 0; r < RR_M; r++) {
        a[r] = 0;
        for (int i = 0; i < RR_M; i++)
            a[r] |= (fe)((pub.tau_col[i] >> r) & 1) << i;
        b[r] = (fe)1 << r;
    }
    for (int c = 0; c < RR_M; c++) {
        int p = c;
        while (p < RR_M && !((a[p] >> c) & 1))
            p++;
        assert(p < RR_M);
        fe t = a[p];
        a[p] = a[c];
        a[c] = t;
        t = b[p];
        b[p] = b[c];
        b[c] = t;
        for (int r = 0; r < RR_M; r++)
            if (r != c && ((a[r] >> c) & 1)) {
                a[r] ^= a[c];
                b[r] ^= b[c];
            }
    }
    for (int j = 0; j < RR_M; j++) { // column j of the inverse
        fe c = 0;
        for (int r = 0; r < RR_M; r++)
            c |= (fe)((b[r] >> j) & 1) << r;
        pub.tauinv_col[j] = c;
    }
    pub.ready = 1;
}

// ------------------------------------------------------------------ ring inverse (norm trick)
static void frob_apply(fe *out, const fe *a, const fe *tab) { // branches on the public table only
    fe o[RR_N] = {0};
    for (int j = 0; j < RR_N; j++) {
        uint64_t lo = (uint64_t)tab[j], hi = (uint64_t)(tab[j] >> 64);
        while (lo) {
            o[__builtin_ctzll(lo)] ^= a[j];
            lo &= lo - 1;
        }
        while (hi) {
            o[64 + __builtin_ctzll(hi)] ^= a[j];
            hi &= hi - 1;
        }
    }
    memcpy(out, o, sizeof(o));
}
// x^{-1} = x^{rho-1} / N(x), rho = 1 + q + ... + q^{n-1}, gamma_k = x^{1+q+...+q^{k-1}}.
static void ct_ring_inverse(fe out[RR_N], const fe x[RR_N]) {
    fe g[RR_N], t[RR_N];
    memcpy(g, x, sizeof(g));
    int k = 1;
    const int e = RR_N - 1;
    for (int bit = 30 - __builtin_clz(e); bit >= 0; bit--) {
        frob_apply(t, g, frob_table(k));
        fast_product(g, t, g);
        k *= 2;
        if ((e >> bit) & 1) {
            frob_apply(t, g, frob_table(1));
            fast_product(g, t, x);
            k++;
        }
    }
    frob_apply(t, g, frob_table(1)); // t = x^{rho-1}
    fe norm = 0;
    for (int i = 0; i < RR_N; i++) {
        fe u = 0;
        for (int j = 0; j < RR_N; j++)
            if (pub.c0[i + j])
                u ^= t[j];
        norm ^= mul(x[i], u);
    }
    fe ni = ct_inv(norm);
    for (int i = 0; i < RR_N; i++)
        out[i] = mul(t[i], ni);
}

// ------------------------------------------------------------------ branchless F_2 linear algebra
typedef struct {
    uint64_t lo[RR_M], hi[RR_M]; // slot i is zero or has its highest set bit at position i
} cttab;
static inline void ct_insert(cttab *t, fe v) {
    uint64_t vl = (uint64_t)v, vh = (uint64_t)(v >> 64);
    for (int i = RR_M - 1; i >= 64; i--) {
        uint64_t b = (vh >> (i - 64)) & 1, piv = (t->hi[i] >> (i - 64)) & 1;
        uint64_t mb = -b, take = -(b & (piv ^ 1));
        vh ^= t->hi[i] & mb;
        vl ^= t->lo[i] & mb;
        t->hi[i] |= vh & take;
        t->lo[i] |= vl & take;
        vh &= ~take;
        vl &= ~take;
    }
    for (int i = 63; i >= 0; i--) { // vh is zero here; slots below 64 have no high limb
        uint64_t b = (vl >> i) & 1, piv = (t->lo[i] >> i) & 1;
        uint64_t mb = -b, take = -(b & (piv ^ 1));
        vl ^= t->lo[i] & mb;
        t->lo[i] |= vl & take;
        vl &= ~take;
    }
}
#if defined(__AVX512F__) && !defined(CT_SCALAR_LINALG)
#define CT_BATCH 1
// Batched branchless echelon of k vectors (AVX-512, 8 rows per lane group). Columns are processed from
// the top bit down; the pivot is the first unused row with that bit, selected with k-mask arithmetic,
// extracted with a masked OR and removed from the other unused rows with a masked XOR. Unused rows never
// keep a bit above the current column, so the pivot is final when chosen and goes to the public slot c.
#define CT_ROWMAX (((D * CT_YSLOTS > RR_N ? D * CT_YSLOTS : RR_N) + 7) & ~7)
static void ct_echelon(cttab *t, const fe *v, int k) {
    uint64_t lo[CT_ROWMAX] __attribute__((aligned(64))), hi[CT_ROWMAX] __attribute__((aligned(64)));
    const int nv = (k + 7) / 8;
    uint8_t used[CT_ROWMAX / 8] = {0}, cb[CT_ROWMAX / 8], sel[CT_ROWMAX / 8];
    assert(k <= CT_ROWMAX);
    for (int j = 0; j < 8 * nv; j++) {
        lo[j] = j < k ? (uint64_t)v[j] : 0;
        hi[j] = j < k ? (uint64_t)(v[j] >> 64) : 0;
    }
    for (int c = RR_M - 1; c >= 0; c--) {
        const uint64_t *src = c >= 64 ? hi : lo;
        const __m512i bit = _mm512_set1_epi64((long long)((uint64_t)1 << (c & 63)));
        __m512i plo = _mm512_setzero_si512(), phi = _mm512_setzero_si512();
        uint8_t found = 0;
        for (int b = 0; b < nv; b++) {
            uint8_t cand = (uint8_t)(_mm512_test_epi64_mask(_mm512_load_si512(src + 8 * b), bit) & ~used[b]);
            uint8_t s = (uint8_t)(cand & -cand & (found - 1)); // found is 0 or 1
            found |= (uint8_t)(cand != 0);
            cb[b] = cand;
            sel[b] = s;
            used[b] |= s;
            // full-width loads, masking in registers: no memory operation depends on the secret mask
            const __m512i mk = _mm512_maskz_set1_epi64(s, -1);
            plo = _mm512_or_si512(plo, _mm512_and_si512(mk, _mm512_load_si512(lo + 8 * b)));
            phi = _mm512_or_si512(phi, _mm512_and_si512(mk, _mm512_load_si512(hi + 8 * b)));
        }
        const uint64_t pl = (uint64_t)_mm512_reduce_or_epi64(plo), ph = (uint64_t)_mm512_reduce_or_epi64(phi);
        t->lo[c] = pl;
        t->hi[c] = ph;
        const __m512i vl = _mm512_set1_epi64((long long)pl), vh = _mm512_set1_epi64((long long)ph);
        for (int b = 0; b < nv; b++) {
            const __mmask8 el = (__mmask8)(cb[b] & ~sel[b]);
            __m512i x = _mm512_load_si512(lo + 8 * b), y = _mm512_load_si512(hi + 8 * b);
            _mm512_store_si512(lo + 8 * b, _mm512_mask_xor_epi64(x, el, x, vl));
            _mm512_store_si512(hi + 8 * b, _mm512_mask_xor_epi64(y, el, y, vh));
        }
    }
}
#else
#define CT_BATCH 0
static void ct_echelon(cttab *t, const fe *v, int k) {
    memset(t, 0, sizeof(*t));
    for (int j = 0; j < k; j++)
        ct_insert(t, v[j]);
}
#endif
static inline uint64_t ct_slot_used(const cttab *t, int i) {
    return i >= 64 ? (t->hi[i] >> (i - 64)) & 1 : (t->lo[i] >> i) & 1;
}
static uint64_t ct_dim(const cttab *t) {
    uint64_t d = 0;
    for (int i = 0; i < RR_M; i++)
        d += ct_slot_used(t, i);
    return d;
}
// Reduced echelon form: clear bit i from every higher slot. Indices are public.
static void ct_rref(cttab *t) {
    for (int i = 0; i < 64 && i < RR_M; i++) {
        uint64_t pl = t->lo[i];
        for (int j = i + 1; j < RR_M; j++)
            t->lo[j] ^= pl & -((t->lo[j] >> i) & 1);
    }
    for (int i = 64; i < RR_M; i++) {
        uint64_t pl = t->lo[i], ph = t->hi[i];
        for (int j = i + 1; j < RR_M; j++) {
            uint64_t m = -((t->hi[j] >> (i - 64)) & 1);
            t->lo[j] ^= pl & m;
            t->hi[j] ^= ph & m;
        }
    }
}
static void transpose128(fe a[128]) {
    fe m = ((fe)1 << 64) - 1;
    for (int j = 64; j; j >>= 1, m ^= m << j)
        for (int k = 0; k < 128; k = (k + j + 1) & ~j) {
            fe t = ((a[k] >> j) ^ a[k + j]) & m;
            a[k + j] ^= t;
            a[k] ^= t << j;
        }
}
// Dot-product orthogonal complement of the row space of a table in reduced form, compacted
// obliviously into `slots` outputs. Returns the full kernel dimension (may exceed `slots`).
static uint64_t ct_kernel(fe *out, int slots, const cttab *t) {
    fe a[128];
    uint64_t fr[RR_M];
    for (int j = 0; j < RR_M; j++) {
        fr[j] = ct_slot_used(t, j) ^ 1;
        a[j] = ((fe)t->hi[j] << 64) | t->lo[j] | ((fe)fr[j] << j);
    }
    for (int j = RR_M; j < 128; j++)
        a[j] = 0;
    transpose128(a);
    for (int s = 0; s < slots; s++)
        out[s] = 0;
    uint64_t cnt = 0;
    for (int c = 0; c < RR_M; c++) {
        fe v = a[c] & ct_mask128(ct_barrier(0 - fr[c]));
        for (int s = 0; s < slots; s++)

            out[s] |= v & ct_mask128(ct_eq_mask(cnt, (uint64_t)s));

        cnt += fr[c];
    }
    return cnt;
}
// Canonical basis (reduced, highest pivot first) of the span of k vectors; returns the rank.
