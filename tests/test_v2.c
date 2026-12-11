/* RR-ILRPC v2 correctness, forced-defect, malformed-ciphertext and decoder-diagnostic harness.
 * Built once per profile: -DRR_PROFILE=10397 or 9789 (see Makefile).
 *
 *   test_v2 forced <delta> <count> <threads>     planted exact-defect ciphertexts through full decaps
 *   test_v2 natural <count> <threads>            unconditioned keygen/encaps/decaps exchanges
 *   test_v2 invalid <count>                      malformed ciphertexts vs SHAKE256(label||rej||z||ct)
 *   diag_v2_<profile> forced <delta> <count> <threads>
 *                                                RR_DIAG build (make build/diag_v2_10397 or _9789): the
 *                                                forced run plus per-stage candidate / vote / peel counts
 *
 * Defects are planted through a programmable coin oracle (RR_TEST_ORACLE): for a fresh key and
 * chart secret tb, the coin bits are drawn uniformly from the solutions of the linear system
 * phi_i(sx_k) = 0 (delta random functionals, every syndrome coefficient), so that dim S = 72 - delta
 * exactly (verified). Encapsulation and the re-encryption inside decapsulation both read the
 * programmed coins; everything else is the production code path. */
#define _GNU_SOURCE
#define RR_TEST_ORACLE 1
#include "../src/rr.c"
#include "harness.h"
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/* ------------------------------------------------------------------ decoder diagnostics */
#ifdef RR_DIAG
typedef struct {
    uint64_t cand[4], false_cand[4], chunks[4], chunks_empty[4];
    uint64_t proposed[4], applied[4], false_proposed[4], false_applied[4];
    uint64_t max_distinct[4], saturated[4];
} diag_stats;
static __thread diag_stats *dstat;
static FILE *diag_dump;
static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}
/* applied: 1 iff peel_one applies `chosen` (same gate and take rule, see DIAG in repair_peel.h).
 * True bad functionals in the current coordinates: u_j = lambda(b y_j), b in B = F E. */
static void rr_diag_stage(int stage, const uint64_t *hits, int k, uint64_t chosen, const fe *prod,
                          uint64_t residual, uint64_t applied) {
    if (!dstat)
        return;
    fe g[RANK], y[RR_Y], f0inv = ct_inv(planted_f0);
    bits_to_basis(g, planted.tb);
    for (int j = 0; j < RR_Y; j++)
        y[j] = mul(f0inv, prod[j]);
    uint64_t tab[64] = {0}; /* echelon of U by highest bit */
    for (int l = 0; l < D; l++)
        for (int i = 0; i < RANK; i++) {
            fe b = mul(planted_f[l], g[i]);
            uint64_t u = 0;
            for (int j = 0; j < RR_Y; j++)
                u |= (uint64_t)((mul(b, y[j]) >> (RR_M - 1)) & 1) << j;
            for (int c = RR_Y - 1; c >= 0 && u; c--)
                if ((u >> c) & 1) {
                    if (tab[c])
                        u ^= tab[c];
                    else {
                        tab[c] = u;
                        u = 0;
                    }
                }
        }
#define OUTSIDE_U(v)                                                                                           \
    ({                                                                                                         \
        uint64_t r_ = (v);                                                                                     \
        for (int c_ = RR_Y - 1; c_ >= 0 && r_; c_--)                                                           \
            if (((r_ >> c_) & 1) && tab[c_])                                                                   \
                r_ ^= tab[c_];                                                                                 \
        r_ != 0;                                                                                               \
    })
    if (stage == 1 && diag_dump && residual == 3) { /* one line per delta-3 trial: hex:scan:real */
        flockfile(diag_dump);
        for (int i = 0; i < k; i++)
            if (hits[i])
                fprintf(diag_dump, "%llx:%d:%d ", (unsigned long long)hits[i], i / 32, !OUTSIDE_U(hits[i]));
        fputc('\n', diag_dump);
        funlockfile(diag_dump);
    }
    uint64_t sorted[512], distinct = 0;
    for (int i = 0; i < k; i++) {
        if (!hits[i])
            continue;
        sorted[distinct++] = hits[i];
        dstat->cand[stage]++;
        dstat->false_cand[stage] += OUTSIDE_U(hits[i]);
    }
    qsort(sorted, distinct, sizeof(uint64_t), cmp_u64);
    uint64_t nd = 0;
    for (uint64_t i = 0; i < distinct; i++)
        nd += !i || sorted[i] != sorted[i - 1];
    if (nd > dstat->max_distinct[stage])
        dstat->max_distinct[stage] = nd;
    dstat->saturated[stage] += nd > 16; /* the vote only slots the first 16 distinct candidates */
    for (int i = 0; i < k; i += 32) { /* 32-candidate chunks: one 5-row scan, a quarter of a 7-row scan */
        int any = 0;
        for (int j = 0; j < 32; j++)
            any |= hits[i + j] != 0;
        dstat->chunks_empty[stage] += !any;
        dstat->chunks[stage]++;
    }
    const int bad_choice = chosen && OUTSIDE_U(chosen);
    dstat->proposed[stage] += chosen != 0;
    dstat->false_proposed[stage] += bad_choice;
    dstat->applied[stage] += applied;
    dstat->false_applied[stage] += applied && bad_choice;
#undef OUTSIDE_U
}
#endif

/* ------------------------------------------------------------------ parallel drivers */
typedef struct {
    int mode, delta, count, id;
    uint64_t ok, rejected, wrong, retries;
#ifdef RR_DIAG
    diag_stats ds;
#endif
} job;
enum { MODE_FORCED, MODE_NATURAL };
static void *worker(void *arg) {
    job *j = arg;
    sample *s = malloc(sizeof(*s));
#ifdef RR_DIAG
    dstat = &j->ds;
#endif
    for (int i = 0; i < j->count; i++) {
        uint8_t out[32], rej[32];
        if (j->mode == MODE_FORCED)
            j->retries += forced(s, j->delta);
        else
            fresh(s);
#ifdef RR_DIAG
        memcpy(planted_f, s->sk.f, sizeof(planted_f));
        planted_f0 = s->sk.f[0];
#endif
        check(API(decaps)(out, s->ct, &s->sk) == 0, "decaps");
        if (!memcmp(out, s->key, 32))
            j->ok++;
        else {
            check(reject_key(rej, s->sk.z, s->ct), "rej");
            if (!memcmp(out, rej, 32))
                j->rejected++;
            else
                j->wrong++;
        }
        API(clear)(&s->sk);
    }
    planted.armed = 0;
    free(s);
    return NULL;
}
static int run_parallel(int mode, int delta, int count, int threads) {
    job *jobs = calloc(threads, sizeof(job));
    pthread_t *tid = calloc(threads, sizeof(pthread_t));
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int t = 0; t < threads; t++) {
        jobs[t] = (job){.mode = mode, .delta = delta, .count = count / threads + (t < count % threads), .id = t};
        pthread_create(&tid[t], NULL, worker, &jobs[t]);
    }
    uint64_t ok = 0, rejected = 0, wrong = 0, retries = 0;
#ifdef RR_DIAG
    diag_stats tot = {0};
#endif
    for (int t = 0; t < threads; t++) {
        pthread_join(tid[t], NULL);
        ok += jobs[t].ok;
        rejected += jobs[t].rejected;
        wrong += jobs[t].wrong;
        retries += jobs[t].retries;
#ifdef RR_DIAG
        for (int st = 0; st < 4; st++) {
            const diag_stats *d = &jobs[t].ds;
            tot.cand[st] += d->cand[st];
            tot.false_cand[st] += d->false_cand[st];
            tot.chunks[st] += d->chunks[st];
            tot.chunks_empty[st] += d->chunks_empty[st];
            tot.proposed[st] += d->proposed[st];
            tot.applied[st] += d->applied[st];
            tot.false_proposed[st] += d->false_proposed[st];
            tot.false_applied[st] += d->false_applied[st];
            tot.saturated[st] += d->saturated[st];
            if (d->max_distinct[st] > tot.max_distinct[st])
                tot.max_distinct[st] = d->max_distinct[st];
        }
#endif
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double secs = (double)(t1.tv_sec - t0.tv_sec) + 1e-9 * (double)(t1.tv_nsec - t0.tv_nsec);
    printf("profile=%s mode=%s delta=%d trials=%d threads=%d correct=%llu rejected=%llu wrong_key=%llu "
           "resampled_draws=%llu seconds=%.1f\n",
           RR_LABEL, mode == MODE_FORCED ? "forced" : "natural", mode == MODE_FORCED ? delta : 0, count, threads,
           (unsigned long long)ok, (unsigned long long)rejected, (unsigned long long)wrong,
           (unsigned long long)retries, secs);
#ifdef RR_DIAG
    for (int st = 1; st < 4; st++) {
        if (!tot.chunks[st])
            continue;
#define U(x) (unsigned long long)(x)
        printf("  stage%d: candidates=%llu false_candidates=%llu chunks32_without_candidate=%llu/%llu "
               "votes_proposed=%llu peels_applied=%llu false_proposed=%llu false_applied=%llu "
               "max_distinct_candidates=%llu votes_over_16_distinct=%llu\n",
               st, U(tot.cand[st]), U(tot.false_cand[st]), U(tot.chunks_empty[st]), U(tot.chunks[st]),
               U(tot.proposed[st]), U(tot.applied[st]), U(tot.false_proposed[st]), U(tot.false_applied[st]),
               U(tot.max_distinct[st]), U(tot.saturated[st]));
#undef U
    }
#endif
    fflush(stdout);
    free(jobs);
    free(tid);
    return (int)(ok != (uint64_t)count);
}

/* ------------------------------------------------------------------ malformed ciphertexts */
/* Independent implicit-rejection reference: raw EVP SHAKE256 over the literal label, z and ct. */
static void reference_reject(uint8_t out[32], const uint8_t z[64], const uint8_t *ct) {
    static const char label[] = RR_LABEL "rej";
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    check(c && EVP_DigestInit_ex(c, EVP_shake256(), NULL) && EVP_DigestUpdate(c, label, sizeof(label) - 1) &&
              EVP_DigestUpdate(c, z, 64) && EVP_DigestUpdate(c, ct, CT) && EVP_DigestFinalXOF(c, out, 32),
          "reference SHAKE256");
    EVP_MD_CTX_free(c);
}
static int invalid(int count) {
    const char *names[] = {"bitflip", "all_zero", "all_ff", "noncanonical_trailing", "wrong_key", "random",
                           "flip_last_byte", "swap_halves"};
    enum { KINDS = 8 };
    uint64_t total[KINDS] = {0}, match_rej[KINDS] = {0}, accepted[KINDS] = {0}, deterministic[KINDS] = {0};
    sample *s = malloc(sizeof(*s)), *other = malloc(sizeof(*other));
    const unsigned unused = 8 * CT - RR_N * (RR_M - RANK);
    for (int i = 0; i < count; i++) {
        int kind = i % KINDS;
        if (kind == 3 && unused == 0)
            kind = 0;
        fresh(s);
        uint8_t bad[CT], out[32], again[32], rej[32];
        memcpy(bad, s->ct, CT);
        const secret *key = &s->sk;
        switch (kind) {
        case 0: {
            unsigned bit = (unsigned)(rnd64() % (RR_N * (RR_M - RANK)));
            bad[bit / 8] ^= (uint8_t)(1u << (bit % 8));
            break;
        }
        case 1: memset(bad, 0, CT); break;
        case 2: memset(bad, 0xff, CT); break;
        case 3: bad[CT - 1] |= (uint8_t)(1u << (7 - rnd64() % unused)); break; /* one unused bit set */
        case 4: fresh(other); key = &other->sk; break;                         /* valid ct, wrong key */
        case 5: rnd(bad, CT); break;
        case 6: bad[CT - 1 - unused / 8] ^= 0x01; break;
        case 7:
            for (int b = 0; b < CT / 2; b++) {
                uint8_t t = bad[b];
                bad[b] = bad[CT / 2 + b];
                bad[CT / 2 + b] = t;
            }
            break;
        }
        check(API(decaps)(out, bad, key) == 0, "decaps");
        check(API(decaps)(again, bad, key) == 0, "decaps");
        reference_reject(rej, key->z, bad);
        total[kind]++;
        match_rej[kind] += !memcmp(out, rej, 32);
        deterministic[kind] += !memcmp(out, again, 32);
        accepted[kind] += !memcmp(out, s->key, 32);
        if (kind == 4)
            API(clear)(&other->sk);
        API(clear)(&s->sk);
    }
    /* Malformed public keys: any set unused trailing bit must make encapsulation fail with -1. */
    const unsigned pk_unused = 8 * PK - RR_N * RR_M;
    int pk_rejected = 0, pk_total = 0;
    for (int i = 0; i < 200 && pk_unused; i++) {
        fresh(s);
        uint8_t pk[PK], ct[CT], key[32];
        memcpy(pk, s->pk, PK);
        pk[PK - 1] |= (uint8_t)(1u << (7 - (unsigned)(rnd64() % pk_unused)));
        pk_total++;
        pk_rejected += API(encaps)(ct, key, pk) == -1;
        API(clear)(&s->sk);
    }
    printf("profile=%s malformed_pk(noncanonical_trailing) count=%d encaps_returned_minus1=%d\n", RR_LABEL, pk_total,
           pk_rejected);
    int fail = pk_rejected != pk_total;
    for (int k = 0; k < KINDS; k++) {
        if (!total[k])
            continue;
        printf("profile=%s invalid=%s count=%llu equals_SHAKE256_rej=%llu deterministic=%llu accepted_as_valid=%llu\n",
               RR_LABEL, names[k], (unsigned long long)total[k], (unsigned long long)match_rej[k],
               (unsigned long long)deterministic[k], (unsigned long long)accepted[k]);
        fail |= match_rej[k] != total[k] || deterministic[k] != total[k] || accepted[k] != 0;
    }
    free(s);
    free(other);
    return fail;
}

int main(int argc, char **argv) {
    pthread_once(&once, ct_init);
#ifdef RR_DIAG
    if (getenv("RR_DIAG_DUMP"))
        diag_dump = fopen(getenv("RR_DIAG_DUMP"), "w");
#endif
    if (argc == 5 && !strcmp(argv[1], "forced"))
        return run_parallel(MODE_FORCED, atoi(argv[2]), atoi(argv[3]), atoi(argv[4]));
    if (argc == 4 && !strcmp(argv[1], "natural"))
        return run_parallel(MODE_NATURAL, 0, atoi(argv[2]), atoi(argv[3]));
    if (argc == 3 && !strcmp(argv[1], "invalid"))
        return invalid(atoi(argv[2]));
    fprintf(stderr, "usage: forced <delta> <count> <threads> | natural <count> <threads> | invalid <count>\n");
    return 2;
}
