/* Shared test fixtures: programmable coin oracle, fresh and planted-defect samples.
 * Included (after src/rr.c with RR_TEST_ORACLE) by test_v2.c, dudect_v2.c and trace_v2.c. */
#include <stdio.h>
#include <stdlib.h>
_Static_assert(RR_PROFILE != 10397 || (PK == RR103_97_PUBLICKEYBYTES && CT == RR103_97_CIPHERTEXTBYTES &&
                                       TB == RR103_97_ENCAPSCOINBYTES), "103-97 sizes");
_Static_assert(RR_PROFILE != 9789 || (PK == RR97_89_PUBLICKEYBYTES && CT == RR97_89_CIPHERTEXTBYTES &&
                                      TB == RR97_89_ENCAPSCOINBYTES), "97-89 sizes");

static void check(int ok, const char *what) {
    if (!ok) {
        fprintf(stderr, "test invariant failed: %s\n", what);
        exit(1);
    }
}

/* ------------------------------------------------------------------ programmable oracle */
static __thread struct {
    uint8_t tb[TB], coins[RR_N];
    unsigned armed;
} planted;
static void rr_test_oracle(const uint8_t tb[TB], uint8_t coins[RR_N]) {
    /* Branch-free so that instrumented traces and timing see one path. */
    unsigned eq = ct_barrier((uint64_t)(CRYPTO_memcmp(tb, planted.tb, TB) == 0)) & planted.armed;
    uint8_t m = (uint8_t)(0 - eq);
    for (int i = 0; i < RR_N; i++)
        coins[i] = (uint8_t)((planted.coins[i] & m) | (coins[i] & ~m));
}

typedef struct {
    uint8_t pk[PK], ct[CT], key[32], tb[TB], coins[RR_N];
    secret sk;
} sample;
#ifdef RR_DIAG
static __thread fe planted_f[D], planted_f0;
#endif

static void rnd(void *p, size_t n) { check(RAND_bytes(p, (int)n) == 1, "RAND_bytes"); }
static uint64_t rnd64(void) {
    uint64_t v;
    rnd(&v, sizeof(v));
    return v;
}

/* Ring element of the rounded ciphertext for given coins (identical arithmetic to encode()). */
static void cipher_word(fe w[RR_N], const fe g[RANK], const fe h[RR_N], const uint8_t coins[RR_N]) {
    fe e[RR_N];
    for (int i = 0; i < RR_N; i++)
        e[i] = choose(g, RANK, coins[i]);
    fast_product(w, h, e);
    for (int i = 0; i < RR_N; i++)
        w[i] ^= choose(g, RANK, (uint8_t)w[i]);
}
static int span_dim(const fe *v, int k) {
    cttab t;
    memset(&t, 0, sizeof(t));
    for (int i = 0; i < k; i++)
        ct_insert(&t, v[i]);
    return (int)ct_dim(&t);
}
static int syndrome_rank(const secret *sk, const uint8_t ct[CT]) {
    fe c[RR_N], sx[RR_N];
    unpack(c, ct, RANK);
    fast_product(sx, sk->x, c);
    return span_dim(sx, RR_N);
}
static void fresh(sample *s) {
    check(API(keygen)(s->pk, &s->sk) == 0, "keygen");
    planted.armed = 0;
    rnd(s->tb, TB);
    check(API(encaps_derand)(s->ct, s->key, s->pk, s->tb) == 0, "encaps");
    check(hash(s->coins, RR_N, "coins", s->sk.pkh, 32, s->tb, TB, NULL, 0), "coins"); /* the oracle's own output */
}

/* Plant an exact defect delta >= 1. Returns the number of rejected draws. */
enum { NB = 8 * RR_N, NW = (NB + 63) / 64 };
static int forced(sample *s, int delta) {
    int retries = 0;
    check(API(keygen)(s->pk, &s->sk) == 0, "keygen");
    fe y[RR_N];
    fast_product(y, s->sk.x, s->sk.h); /* x h = y */
    for (;;) {
        rnd(s->tb, TB);
        fe g[RANK], phi[3];
        bits_to_basis(g, s->tb);
        for (int i = 0; i < delta; i++)
            phi[i] = (((fe)rnd64() << 64) | rnd64()) & mask;
        /* Equation rows over the NB coin bits: row (i, k) = parity(phi_i & sx_k). */
        static __thread uint64_t A[3 * RR_N][NW];
        const int rows = delta * RR_N;
        memset(A, 0, sizeof(A));
        for (int b = 0; b < NB; b++) {
            uint8_t coins[RR_N] = {0};
            coins[b / 8] = (uint8_t)(1u << (b % 8));
            fe w[RR_N], sx[RR_N];
            cipher_word(w, g, s->sk.h, coins);
            fast_product(sx, s->sk.x, w);
            for (int i = 0; i < delta; i++)
                for (int k = 0; k < RR_N; k++)
                    A[i * RR_N + k][b / 64] |= (uint64_t)parity128(phi[i] & sx[k]) << (b % 64);
        }
        /* Reduced row echelon form, then a uniform kernel vector. */
        int pivcol[3 * RR_N], rank = 0;
        for (int col = 0; col < NB && rank < rows; col++) {
            int p = -1;
            for (int r = rank; r < rows; r++)
                if ((A[r][col / 64] >> (col % 64)) & 1) {
                    p = r;
                    break;
                }
            if (p < 0)
                continue;
            for (int q = 0; q < NW; q++) {
                uint64_t t = A[p][q];
                A[p][q] = A[rank][q];
                A[rank][q] = t;
            }
            for (int r = 0; r < rows; r++)
                if (r != rank && ((A[r][col / 64] >> (col % 64)) & 1))
                    for (int q = 0; q < NW; q++)
                        A[r][q] ^= A[rank][q];
            pivcol[rank++] = col;
        }
        uint64_t x[NW];
        rnd(x, sizeof(x));
        x[NW - 1] &= NB % 64 ? (UINT64_C(1) << (NB % 64)) - 1 : UINT64_MAX;
        for (int r = 0; r < rank; r++) { /* clear pivots, then set each from its row */
            x[pivcol[r] / 64] &= ~(UINT64_C(1) << (pivcol[r] % 64));
        }
        for (int r = 0; r < rank; r++) {
            uint64_t par = 0;
            for (int q = 0; q < NW; q++)
                par ^= A[r][q] & x[q];
            x[pivcol[r] / 64] |= (uint64_t)__builtin_parityll(par) << (pivcol[r] % 64);
        }
        memcpy(s->coins, x, RR_N);
        memcpy(planted.tb, s->tb, TB);
        memcpy(planted.coins, s->coins, RR_N);
        planted.armed = 1;
        check(API(encaps_derand)(s->ct, s->key, s->pk, s->tb) == 0, "encaps");
        if (syndrome_rank(&s->sk, s->ct) == 72 - delta)
            return retries;
        retries++;
    }
}

