/* dudect-style leakage test for RR-ILRPC v2 decapsulation.
 *
 *   dudect_v2 <pair> <measurements> <pool> <measure_cpu> <gen_cpu_first> <gen_cpu_count> [<gen_cpu_first2> <count2>]
 *
 * pair 1: valid (delta = 0) vs single-bit-flip invalid ciphertext
 *      2: valid vs all-zero ciphertext
 *      3: valid vs planted delta = 1 repair        4: valid vs planted delta = 2 repair
 *      5: valid vs planted delta = 3 repair (CT-3 profile only)
 *      6: fixed secret key vs random secret keys (all valid ciphertexts)
 *
 * Every class draws from its own pool of `pool` independently generated samples (fresh key, fresh
 * chart secret, fresh ciphertext per sample; the fixed-key class shares one key). Pools are built
 * in parallel on the generator CPUs, then the measuring thread pins itself to measure_cpu. Classes
 * are interleaved in independently shuffled balanced blocks of 256; each measurement copies its
 * sample into one fixed working buffer and arms the test coin oracle with that sample's chart
 * secret and coins (outside the timed region), so both classes run with identical memory layout.
 * Every output key is checked (untimed) against the expected accept or reject key.
 *
 * Statistics follow dudect: Welch's t on the raw distribution and on 100 upper-tail crops with
 * thresholds at percentiles 1 - 0.5^(10 (k+1)/100) of the first 100,000 pooled measurements. */
#define _GNU_SOURCE
#define RR_TEST_ORACLE 1
#include "../src/rr.c"
#include "harness.h"
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <x86intrin.h>

typedef struct {
    sample s;
    uint8_t expect[32];
} entry;
static entry *pool[2];
static int pair, poolsize;
static secret fixed_key;
static uint8_t fixed_pk[PK];

static void make(entry *e, int cls) {
    sample *s = &e->s;
    if (cls == 0 || pair == 1 || pair == 2) {
        if (pair == 6 && cls == 0) { /* fixed secret key, fresh ciphertext */
            s->sk = fixed_key;
            memcpy(s->pk, fixed_pk, PK);
            planted.armed = 0;
            rnd(s->tb, TB);
            check(API(encaps_derand)(s->ct, s->key, s->pk, s->tb) == 0, "encaps");
            check(hash(s->coins, RR_N, "coins", s->sk.pkh, 32, s->tb, TB, NULL, 0), "coins");
        } else
            fresh(s);
        memcpy(e->expect, s->key, 32);
        if (cls == 1 && pair == 1) {
            unsigned bit = (unsigned)(rnd64() % (RR_N * (RR_M - RANK)));
            s->ct[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        }
        if (cls == 1 && pair == 2)
            memset(s->ct, 0, CT);
        if (cls == 1 && pair <= 2)
            check(reject_key(e->expect, s->sk.z, s->ct), "rej");
    } else if (pair == 6) {
        fresh(s);
        memcpy(e->expect, s->key, 32);
    } else {
        forced(s, pair - 2);
        memcpy(e->expect, s->key, 32);
    }
}

typedef struct {
    int cls, cpu, first, count;
} genjob;
static void *gen(void *arg) {
    genjob *g = arg;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(g->cpu, &set);
    pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
    for (int i = g->first; i < g->first + g->count; i++)
        make(&pool[g->cls][i], g->cls);
    planted.armed = 0;
    return NULL;
}

/* ------------------------------------------------------------------ Welch statistics */
enum { CROPS = 100, TESTS = CROPS + 1 };
typedef struct {
    double n[2], mean[2], m2[2];
} welch;
static void wpush(welch *w, int cls, double x) {
    w->n[cls]++;
    double d = x - w->mean[cls];
    w->mean[cls] += d / w->n[cls];
    w->m2[cls] += d * (x - w->mean[cls]);
}
static double wt(const welch *w) {
    if (w->n[0] < 2 || w->n[1] < 2)
        return 0;
    double v0 = w->m2[0] / (w->n[0] - 1), v1 = w->m2[1] / (w->n[1] - 1);
    return (w->mean[0] - w->mean[1]) / sqrt(v0 / w->n[0] + v1 / w->n[1]);
}
static int cmpd(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv) {
    if (argc != 7 && argc != 9) {
        fprintf(stderr, "usage: dudect_v2 <pair> <measurements> <pool> <measure_cpu> <gen_first> <gen_count> [<gen_first2> <gen_count2>]\n");
        return 2;
    }
    pthread_once(&once, ct_init);
    pair = atoi(argv[1]);
    const long n = atol(argv[2]);
    poolsize = atoi(argv[3]);
    const int mcpu = atoi(argv[4]);
    int gcpu[256], ng = 0;
    for (int r = 0; r < (argc - 5) / 2; r++)
        for (int i = 0; i < atoi(argv[6 + 2 * r]); i++)
            gcpu[ng++] = atoi(argv[5 + 2 * r]) + i;
    if (pair < 1 || pair > 6 || (pair == 5 && RR_DEPTH < 3))
        return 2;
    const char *names[] = {"", "valid vs bit-flip invalid", "valid vs all-zero ct", "valid vs forced delta=1",
                           "valid vs forced delta=2", "valid vs forced delta=3", "fixed key vs random keys"};
    check(API(keygen)(fixed_pk, &fixed_key) == 0, "keygen");
    for (int c = 0; c < 2; c++)
        check((pool[c] = calloc((size_t)poolsize, sizeof(entry))) != NULL, "pool alloc");
    /* ---- parallel pool generation */
    time_t g0 = time(NULL);
    pthread_t tid[256];
    genjob jobs[256];
    for (int c = 0; c < 2; c++) {
        for (int t = 0; t < ng; t++) {
            jobs[t] = (genjob){.cls = c, .cpu = gcpu[t], .first = (int)((long)poolsize * t / ng),
                               .count = (int)((long)poolsize * (t + 1) / ng - (long)poolsize * t / ng)};
            pthread_create(&tid[t], NULL, gen, &jobs[t]);
        }
        for (int t = 0; t < ng; t++)
            pthread_join(tid[t], NULL);
    }
    /* ---- measurement on one pinned core */
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(mcpu, &set);
    check(sched_setaffinity(0, sizeof(set), &set) == 0, "affinity");
    printf("profile=%s pair=%d (%s) measurements=%ld pool_per_class=%d cpu=%d gen_threads=%d gen_seconds=%ld\n",
           RR_LABEL, pair, names[pair], n, poolsize, sched_getcpu(), ng, (long)(time(NULL) - g0));
    fflush(stdout);
    static entry work;
    welch w[TESTS];
    memset(w, 0, sizeof(w));
    double thr[CROPS];
    const long calib = 100000;
    double *cal = malloc(sizeof(double) * calib);
    long idx[2] = {0, 0}, bad = 0, counted = 0;
    uint8_t order[256];
    for (long i = 0; i < n; i++) {
        const int off = (int)(i % 256);
        if (!off) {
            uint32_t r[256];
            rnd(r, sizeof(r));
            for (int j = 0; j < 256; j++)
                order[j] = (uint8_t)(j & 1);
            for (int j = 255; j; j--) {
                int k = (int)(r[j] % (uint32_t)(j + 1));
                uint8_t t = order[k];
                order[k] = order[j];
                order[j] = t;
            }
        }
        const int cls = order[off];
        work = pool[cls][idx[cls]++ % poolsize];
        memcpy(planted.tb, work.s.tb, TB);
        memcpy(planted.coins, work.s.coins, RR_N);
        planted.armed = 1;
        uint8_t key[32];
        unsigned aux;
        _mm_lfence();
        const uint64_t t0 = __rdtscp(&aux);
        _mm_lfence();
        int rc = API(decaps)(key, work.s.ct, &work.s.sk);
        _mm_lfence();
        const uint64_t t1 = __rdtscp(&aux);
        _mm_lfence();
        bad += rc || memcmp(key, work.expect, 32);
        const double x = (double)(t1 - t0);
        if (i < calib) {
            cal[i] = x;
            if (i == calib - 1) {
                qsort(cal, calib, sizeof(double), cmpd);
                for (int k = 0; k < CROPS; k++)
                    thr[k] = cal[(long)((1 - pow(0.5, 10.0 * (k + 1) / CROPS)) * (calib - 1))];
            }
            continue; /* calibration window: thresholds only, as in dudect */
        }
        counted++;
        wpush(&w[0], cls, x);
        for (int k = 0; k < CROPS; k++)
            if (x < thr[k])
                wpush(&w[1 + k], cls, x);
        if ((i + 1) % 1000000 == 0 || i + 1 == n) {
            double tmax = 0;
            int kmax = 0;
            for (int k = 0; k < TESTS; k++)
                if (fabs(wt(&w[k])) > tmax)
                    tmax = fabs(wt(&w[k])), kmax = k;
            printf("progress=%ld counted=%ld n0=%.0f n1=%.0f mean0=%.1f mean1=%.1f t_raw=%.3f t_max=%.3f (test %d) bad=%ld\n",
                   i + 1, counted, w[0].n[0], w[0].n[1], w[0].mean[0], w[0].mean[1], wt(&w[0]), tmax, kmax, bad);
            fflush(stdout);
        }
    }
    double tmax = 0;
    for (int k = 0; k < TESTS; k++)
        tmax = fmax(tmax, fabs(wt(&w[k])));
    printf("RESULT profile=%s pair=%d (%s) measurements=%ld counted=%ld cpu=%d t_raw=%.3f t_crop50=%.3f t_crop90=%.3f "
           "max_abs_t_over_101_tests=%.3f bad_outputs=%ld verdict=%s\n",
           RR_LABEL, pair, names[pair], n, counted, sched_getcpu(), wt(&w[0]), wt(&w[1 + 9]), wt(&w[1 + 33]), tmax, bad,
           tmax < 4.5 && !bad ? "PASS(|t|<4.5)" : "FAIL");
    return !(tmax < 4.5 && !bad);
}
