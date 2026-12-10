/* RR-ILRPC v2 KEM. Compiled once per profile (-DRR_PROFILE=10397 or 9789). */
#include "../include/rr_ilrpc.h"
#include "arith.h"
#if RR_DEPTH == 1
#include "repair_ct1.h"
#else
#include "repair_peel.h"
#endif
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <pthread.h>
typedef API(secret) secret;
enum {
    PK = (RR_N * RR_M + 7) / 8,
    CT = (RR_N * (RR_M - RANK) + 7) / 8,
    TB = RANK * (RR_M - RANK) / 8,   /* full chart secret: 712 or 648 bits */
    KEYGEN_SEED = 128,               /* 64 bytes structure seed || 64 bytes rejection secret z */
};
_Static_assert(RANK * (RR_M - RANK) % 8 == 0, "chart secret must be whole bytes");
_Static_assert(sizeof(((secret *)0)->z) == 64, "512-bit rejection secret");
static pthread_once_t once = PTHREAD_ONCE_INIT;

/* Little-endian bit stream. A padded staging array makes every access,
 * including the final coefficient of either encoding, unconditional. */
static void pack(uint8_t *out, const fe *v, int skip) {
    uint8_t buf[PK + 16] = {0};
    int bits = RR_M - skip;
    for (int i = 0; i < RR_N; i++) {
        unsigned pos = i * bits;
        fe word = (v[i] >> skip) << (pos % 8), old;
        memcpy(&old, buf + pos / 8, sizeof(old));
        word |= old;
        memcpy(buf + pos / 8, &word, sizeof(word));
    }
    memcpy(out, buf, (RR_N * bits + 7) / 8);
    OPENSSL_cleanse(buf, sizeof(buf));
}
/* Returns 1 iff the unused trailing bits are zero (canonical encoding). */
static unsigned unpack(fe *v, const uint8_t *in, int skip) {
    uint8_t buf[PK + 16] = {0};
    unsigned bits = RR_M - skip, len = (RR_N * bits + 7) / 8;
    memcpy(buf, in, len);
    for (unsigned i = 0; i < RR_N; i++) {
        unsigned pos = i * bits;
        fe word;
        memcpy(&word, buf + pos / 8, sizeof(word));
        v[i] = ((word >> (pos % 8)) << skip) & mask;
    }
    unsigned unused = 8 * len - RR_N * bits;
    return (buf[len - 1] >> (8 - unused)) == 0;
}
/* SHAKE256(RR_LABEL || label || a || b || c), all inputs of fixed length per call site. */
static int hash(uint8_t *out, size_t size, const char *label, const uint8_t *a, size_t na, const uint8_t *b,
                size_t nb, const uint8_t *c, size_t nc) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx && EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) &&
             EVP_DigestUpdate(ctx, RR_LABEL, strlen(RR_LABEL)) && EVP_DigestUpdate(ctx, label, strlen(label)) &&
             EVP_DigestUpdate(ctx, a, na) && EVP_DigestUpdate(ctx, b, nb) && EVP_DigestUpdate(ctx, c, nc) &&
             EVP_DigestFinalXOF(ctx, out, size);
    EVP_MD_CTX_free(ctx);
    if (!ok)
        OPENSSL_cleanse(out, size);
    return ok;
}
void API(clear)(secret *sk) { OPENSSL_cleanse(sk, sizeof(*sk)); }
static void public_key(uint8_t pk[PK], secret *sk, const fe y[RR_N]) {
    fe xi[RR_N];
    ct_ring_inverse(xi, sk->x);
    fast_product(sk->h, xi, y);
    pack(pk, sk->h, 0);
    OPENSSL_cleanse(xi, sizeof(xi));
}
int API(keygen_derand)(uint8_t pk[PK], secret *sk, const uint8_t seed[KEYGEN_SEED]) {
    pthread_once(&once, ct_init);
    struct {
        fe f[D];
        uint16_t sel[2 * RR_N];
    } coins;
    int ok = hash((uint8_t *)&coins, sizeof(coins), "keygen", seed, 64, NULL, 0, NULL, 0);
    cttab f = {0}, both = {0};
    fe y[RR_N], nonzero = 0;
    for (int j = 0; j < D; j++) {
        sk->f[j] = coins.f[j] & mask;
        ct_insert(&f, sk->f[j]);
    }
    for (int i = 0; i < RR_N; i++) {
        sk->x[i] = choose(sk->f, D, coins.sel[i]);
        y[i] = choose(sk->f, D, coins.sel[RR_N + i]);
        nonzero |= sk->x[i];
        ct_insert(&both, sk->x[i]);
        ct_insert(&both, y[i]);
    }
    uint64_t good = ct_eq_mask(ct_dim(&f), D) & ct_eq_mask(ct_dim(&both), D);
    good &= ~ct_eq_mask((uint64_t)nonzero | (uint64_t)(nonzero >> 64), 0);
    memcpy(sk->z, seed + 64, 64);
    public_key(pk, sk, y);
    ok &= EVP_Digest(pk, PK, sk->pkh, NULL, EVP_sha3_256(), NULL);
    OPENSSL_cleanse(&coins, sizeof(coins));
    OPENSSL_cleanse(y, sizeof(y));
    OPENSSL_cleanse(&f, sizeof(f));
    OPENSSL_cleanse(&both, sizeof(both));
    /* A rank-deficient draw (probability below 2^-80) is reported after the arithmetic. */
    if (!(good & (unsigned)ok)) {
        API(clear)(sk);
        memset(pk, 0, PK);
        return -1;
    }
    return 0;
}
int API(keygen)(uint8_t pk[PK], secret *sk) {
    uint8_t seed[KEYGEN_SEED];
    int rc = -1;
    for (int attempt = 0; attempt < 8 && rc; attempt++) {
        if (RAND_priv_bytes(seed, sizeof(seed)) != 1)
            break;
        rc = API(keygen_derand)(pk, sk, seed);
    }
    OPENSSL_cleanse(seed, sizeof(seed));
    if (rc) {
        API(clear)(sk);
        memset(pk, 0, PK);
    }
    return rc;
}
static void bits_to_basis(fe *g, const uint8_t *tb) {
    for (int i = 0; i < RANK; i++) {
        g[i] = (fe)1 << i;
        for (int j = 0; j < RR_M - RANK; j++) {
            int p = i * (RR_M - RANK) + j;
            g[i] |= (fe)((tb[p / 8] >> (p % 8)) & 1) << (RANK + j);
        }
    }
}
#ifdef RR_TEST_ORACLE
/* Test builds only: programmable coin oracle used to plant syndrome defects. */
static void rr_test_oracle(const uint8_t tb[TB], uint8_t coins[RR_N]);
#endif
static int encode(uint8_t ct[CT], const uint8_t tb[TB], const fe *h, const uint8_t pkh[32]) {
    uint8_t coins[RR_N];
    fe g[RANK], e[RR_N], w[RR_N];
    int ok = hash(coins, RR_N, "coins", pkh, 32, tb, TB, NULL, 0);
#ifdef RR_TEST_ORACLE
    rr_test_oracle(tb, coins);
#endif
    bits_to_basis(g, tb);
    for (int i = 0; i < RR_N; i++)
        e[i] = choose(g, RANK, coins[i]);
    fast_product(w, h, e);
    for (int i = 0; i < RR_N; i++)
        w[i] ^= choose(g, RANK, (uint8_t)w[i]);
    pack(ct, w, RANK);
    OPENSSL_cleanse(g, sizeof(g));
    OPENSSL_cleanse(e, sizeof(e));
    OPENSSL_cleanse(w, sizeof(w));
    OPENSSL_cleanse(coins, sizeof(coins));
    return ok;
}
/* v2: the session key is derived directly from the full chart secret, with no intermediate seed. */
static int derive(uint8_t key[32], const uint8_t pkh[32], const uint8_t tb[TB], const uint8_t ct[CT]) {
    return hash(key, 32, "key", pkh, 32, tb, TB, ct, CT);
}
static int reject_key(uint8_t key[32], const uint8_t z[64], const uint8_t ct[CT]) {
    return hash(key, 32, "rej", z, 64, ct, CT, NULL, 0);
}
int API(encaps_derand)(uint8_t ct[CT], uint8_t key[32], const uint8_t pk[PK], const uint8_t tb[TB]) {
    pthread_once(&once, ct_init);
    fe h[RR_N];
    uint8_t pkh[32];
    int ok = unpack(h, pk, 0) && EVP_Digest(pk, PK, pkh, NULL, EVP_sha3_256(), NULL) && encode(ct, tb, h, pkh) &&
             derive(key, pkh, tb, ct);
    OPENSSL_cleanse(h, sizeof(h));
    if (!ok) {
        memset(ct, 0, CT);
        memset(key, 0, 32);
        return -1;
    }
    return 0;
}
int API(encaps)(uint8_t ct[CT], uint8_t key[32], const uint8_t pk[PK]) {
    uint8_t tb[TB];
    int rc = RAND_priv_bytes(tb, TB) == 1 ? API(encaps_derand)(ct, key, pk, tb) : -1;
    OPENSSL_cleanse(tb, sizeof(tb));
    if (rc) {
        memset(ct, 0, CT);
        memset(key, 0, 32);
    }
    return rc;
}
static void recover(uint8_t tb[TB], const fe sx[RR_N], const secret *sk) {
    struct {
        cttab s, w;
        fe y[RR_Y], prod[D * RR_Y], e[RANK], chart[RANK];
#if RR_DEPTH >= 2
        peel_scratch ps;
#endif
    } tmp;
    ct_echelon(&tmp.s, sx, RR_N);
    ct_rref(&tmp.s);
    const uint64_t ny = ct_kernel(tmp.y, RR_Y, &tmp.s);
    for (int j = 0; j < RR_Y; j++)
        tmp.y[j] = tau_apply(pub.tauinv_col, tmp.y[j]);
    for (int l = 0; l < D; l++)
        for (int j = 0; j < RR_Y; j++)
            tmp.prod[l * RR_Y + j] = mul(sk->f[l], tmp.y[j]);
#if RR_DEPTH == 1
    unsigned u = missing(tmp.prod) & ct_eq_mask(ny, RR_Y);
    unsigned pivot = u & (0 - u);
    for (int l = 0; l < D; l++) {
        fe yp = choose(tmp.prod + l * RR_Y, RR_Y, pivot);
        for (int j = 0; j < RR_Y; j++)
            tmp.prod[l * RR_Y + j] ^= yp & -(fe)((u >> j) & 1);
    }
#else
    /* residual = ny - Y_BASE when Y_BASE <= ny <= Y, else 0 (the decoder then fails closed). */
    const uint64_t in_range = (1 ^ ct_lt(ny, RR_YBASE)) & (1 ^ ct_lt(RR_Y, ny));
    uint64_t residual = (ny - RR_YBASE) & (0 - in_range), active = 0;
    for (int j = 0; j < RR_Y; j++)
        active |= ct_lt((uint64_t)j, ny) << j;
    peel_repair(tmp.prod, &residual, &active, ny, &tmp.ps);
#endif
#ifdef RR_TRACE_NEGATIVE_CONTROL /* audit only: a deliberate secret-dependent branch */
    if (ny != RR_YBASE)
        __asm__ volatile("nop");
#endif
    ct_echelon(&tmp.w, tmp.prod, D * RR_Y);
    ct_rref(&tmp.w);
    ct_kernel(tmp.e, RANK, &tmp.w);
    memset(tmp.chart, 0, sizeof(tmp.chart));
    for (int i = 0; i < RANK; i++) {
        fe v = tau_apply(pub.tauinv_col, tmp.e[i]);
        for (int j = 0; j < RANK; j++) {
            uint64_t bit = (v >> j) & 1, used = (tmp.chart[j] >> j) & 1;
            fe take = ct_mask128(ct_barrier(0 - (bit & (used ^ 1))));
            v ^= tmp.chart[j] & -(fe)bit;
            tmp.chart[j] |= v & take;
            v &= ~take;
        }
    }
    memset(tb, 0, TB);
    for (int i = RANK - 1; i >= 0; i--) {
        for (int j = i + 1; j < RANK; j++)
            tmp.chart[i] ^= tmp.chart[j] & -(fe)((tmp.chart[i] >> j) & 1);
        for (int j = 0; j < RR_M - RANK; j++) {
            int pos = i * (RR_M - RANK) + j;
            tb[pos / 8] |= (uint8_t)(((tmp.chart[i] >> (RANK + j)) & 1) << (pos % 8));
        }
    }
    OPENSSL_cleanse(&tmp, sizeof(tmp));
}
int API(decaps)(uint8_t key[32], const uint8_t ct[CT], const secret *sk) {
    pthread_once(&once, ct_init);
    fe c[RR_N], sx[RR_N];
    uint8_t tb[TB], re[CT], accept[32], reject[32];
    unsigned canonical = unpack(c, ct, RANK);
    fast_product(sx, sk->x, c);
    recover(tb, sx, sk);
    int ok = encode(re, tb, sk->h, sk->pkh);
    unsigned valid = canonical & (CRYPTO_memcmp(re, ct, CT) == 0);
    ok &= derive(accept, sk->pkh, tb, ct);
    ok &= reject_key(reject, sk->z, ct);
    unsigned select = ct_barrier(0 - valid);
    for (int i = 0; i < 32; i++)
        key[i] = (accept[i] & select) | (reject[i] & ~select);
    OPENSSL_cleanse(c, sizeof(c));
    OPENSSL_cleanse(sx, sizeof(sx));
    OPENSSL_cleanse(tb, sizeof(tb));
    OPENSSL_cleanse(re, sizeof(re));
    OPENSSL_cleanse(accept, 32);
    OPENSSL_cleanse(reject, 32);
    if (!ok) {
        memset(key, 0, 32);
        return -1;
    }
    return 0;
}
