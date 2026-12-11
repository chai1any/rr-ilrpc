/* RR-ILRPC v2 vs OpenSSL ML-KEM-1024: single-core latency (interleaved runs) and multi-core throughput.
 *
 *   bench_v2 lat <runs> <iters>             run under taskset; schemes interleaved inside every run
 *   bench_v2 mt <threads> <seconds>         full-exchange throughput, thread i pinned to cpu order[i]
 *
 * Every operation starts from wire bytes: Encaps takes the encoded public key (ML-KEM: EVP import +
 * encapsulate), Decaps takes the encoded ciphertext and a ready secret key. A full exchange is the
 * per-iteration wall time t3 - t0 of KeyGen + Encaps + Decaps; the shared-key comparison and cleanup
 * run after t3 (multi-core mode counts completed exchanges including the comparison). Medians of
 * even-length samples are the midpoint of the two middle values. */
#define _GNU_SOURCE
#include "../include/rr_ilrpc.h"
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC_RAW, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}
static void die(const char *m) {
    fprintf(stderr, "fatal: %s\n", m);
    exit(1);
}
static int cmpu(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

/* ------------------------------------------------------------------ uniform scheme interface */
typedef struct {
    uint8_t pk[1600], ct[1600], k1[32], k2[32];
    rr103_97_secret s103;
    rr97_89_secret s97;
    EVP_PKEY *ml;
} state;
typedef struct {
    const char *name;
    size_t pk, ct;
    void (*keygen)(state *);
    void (*encaps)(state *);
    void (*decaps)(state *);
    void (*done)(state *);
} scheme;

static void k103(state *s) { if (rr103_97_keygen(s->pk, &s->s103)) die("keygen"); }
static void e103(state *s) { if (rr103_97_encaps(s->ct, s->k1, s->pk)) die("encaps"); }
static void d103(state *s) { if (rr103_97_decaps(s->k2, s->ct, &s->s103)) die("decaps"); }
static void x103(state *s) { rr103_97_clear(&s->s103); }
static void k97(state *s) { if (rr97_89_keygen(s->pk, &s->s97)) die("keygen"); }
static void e97(state *s) { if (rr97_89_encaps(s->ct, s->k1, s->pk)) die("encaps"); }
static void d97(state *s) { if (rr97_89_decaps(s->k2, s->ct, &s->s97)) die("decaps"); }
static void x97(state *s) { rr97_89_clear(&s->s97); }

static void kml(state *s) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
    s->ml = NULL;
    size_t len = 0;
    if (!c || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_generate(c, &s->ml) <= 0 ||
        EVP_PKEY_get_octet_string_param(s->ml, OSSL_PKEY_PARAM_PUB_KEY, s->pk, sizeof(s->pk), &len) <= 0 ||
        len != 1568)
        die("ml-kem keygen");
    EVP_PKEY_CTX_free(c);
}
static void eml(state *s) {
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-1024", NULL, s->pk, 1568);
    EVP_PKEY_CTX *c = peer ? EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL) : NULL;
    size_t ctl = 1568, kl = 32;
    if (!c || EVP_PKEY_encapsulate_init(c, NULL) <= 0 || EVP_PKEY_encapsulate(c, s->ct, &ctl, s->k1, &kl) <= 0)
        die("ml-kem encaps");
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(peer);
}
static void dml(state *s) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, s->ml, NULL);
    size_t kl = 32;
    if (!c || EVP_PKEY_decapsulate_init(c, NULL) <= 0 || EVP_PKEY_decapsulate(c, s->k2, &kl, s->ct, 1568) <= 0)
        die("ml-kem decaps");
    EVP_PKEY_CTX_free(c);
}
static void xml(state *s) { EVP_PKEY_free(s->ml); }

static const scheme schemes[] = {
    {"RR-ILRPC-103-97", 1249, 1146, k103, e103, d103, x103},
    {"RR-ILRPC-97-89", 1080, 983, k97, e97, d97, x97},
    {"ML-KEM-1024", 1568, 1568, kml, eml, dml, xml},
};
enum { NS = 3, OPS = 4 };
static const char *opname[OPS] = {"KeyGen", "Encaps", "Decaps", "Full exchange"};

/* ------------------------------------------------------------------ latency */
static int lat(int runs, int iters) {
    double med[NS][OPS][64];
    uint64_t *v[OPS];
    for (int o = 0; o < OPS; o++)
        v[o] = malloc(sizeof(uint64_t) * iters);
    state *s = calloc(1, sizeof(state));
    printf("# OpenSSL: %s | cpu=%d | runs=%d iters/run=%d\n", OpenSSL_version(OPENSSL_VERSION), sched_getcpu(), runs,
           iters);
    for (int r = 0; r < runs; r++)
        for (int q = 0; q < NS; q++) {
            int si = (q + r) % NS; /* rotate scheme order every run */
            const scheme *sc = &schemes[si];
            for (int i = -iters / 10; i < iters; i++) {
                uint64_t t0 = ns();
                sc->keygen(s);
                uint64_t t1 = ns();
                sc->encaps(s);
                uint64_t t2 = ns();
                sc->decaps(s);
                uint64_t t3 = ns();
                if (memcmp(s->k1, s->k2, 32))
                    die("shared keys differ");
                sc->done(s);
                if (i >= 0) {
                    v[0][i] = t1 - t0;
                    v[1][i] = t2 - t1;
                    v[2][i] = t3 - t2;
                    v[3][i] = t3 - t0;
                }
            }
            for (int o = 0; o < OPS; o++) {
                qsort(v[o], iters, sizeof(uint64_t), cmpu);
                med[si][o][r] = (v[o][iters / 2] + v[o][(iters - 1) / 2]) / 2000.0;
            }
            printf("run=%d scheme=%s keygen=%.2f encaps=%.2f decaps=%.2f exchange=%.2f (us, run medians)\n", r,
                   sc->name, med[si][0][r], med[si][1][r], med[si][2][r], med[si][3][r]);
            fflush(stdout);
        }
    printf("\n| Scheme | Wire (PK+CT) | KeyGen µs | Encaps µs | Decaps µs | Full exchange µs |\n|---|---:|---:|---:|---:|---:|\n");
    for (int si = 0; si < NS; si++) {
        printf("| %s | %zu B |", schemes[si].name, schemes[si].pk + schemes[si].ct);
        for (int o = 0; o < OPS; o++) {
            double x[64];
            memcpy(x, med[si][o], sizeof(double) * runs);
            for (int a = 0; a < runs; a++)
                for (int b = a + 1; b < runs; b++)
                    if (x[b] < x[a]) {
                        double t = x[a];
                        x[a] = x[b];
                        x[b] = t;
                    }
            printf(" %.1f (%.1f–%.1f) |", runs % 2 ? x[runs / 2] : (x[runs / 2 - 1] + x[runs / 2]) / 2, x[0],
                   x[runs - 1]);
        }
        puts("");
    }
    puts("\nCells: median of the per-run medians (min–max of the per-run medians).");
    (void)opname;
    return 0;
}

/* ------------------------------------------------------------------ throughput */
static atomic_int stop;
typedef struct {
    int si, cpu;
    uint64_t count;
} mtjob;
static void *mt_worker(void *arg) {
    mtjob *j = arg;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(j->cpu, &set);
    pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
    state *s = calloc(1, sizeof(state));
    while (!atomic_load_explicit(&stop, memory_order_relaxed)) {
        const scheme *sc = &schemes[j->si];
        sc->keygen(s);
        sc->encaps(s);
        sc->decaps(s);
        if (memcmp(s->k1, s->k2, 32))
            die("shared keys differ");
        sc->done(s);
        j->count++;
    }
    free(s);
    return NULL;
}
static int mt(int threads, double seconds) {
    printf("# threads=%d seconds=%.1f; thread i pinned to cpu i (cpus 0-39 are distinct physical cores, 40-79 their SMT siblings)\n",
           threads, seconds);
    for (int si = 0; si < NS; si++) {
        mtjob *j = calloc(threads, sizeof(mtjob));
        pthread_t *t = calloc(threads, sizeof(pthread_t));
        atomic_store(&stop, 0);
        uint64_t t0 = ns();
        for (int i = 0; i < threads; i++) {
            j[i] = (mtjob){.si = si, .cpu = i};
            pthread_create(&t[i], NULL, mt_worker, &j[i]);
        }
        struct timespec d = {(time_t)seconds, (long)((seconds - (time_t)seconds) * 1e9)};
        nanosleep(&d, NULL);
        atomic_store(&stop, 1);
        uint64_t total = 0;
        for (int i = 0; i < threads; i++) {
            pthread_join(t[i], NULL);
            total += j[i].count;
        }
        double el = (ns() - t0) / 1e9;
        printf("scheme=%s threads=%d exchanges=%llu elapsed=%.2fs exchanges_per_sec=%.0f\n", schemes[si].name,
               threads, (unsigned long long)total, el, total / el);
        fflush(stdout);
        free(j);
        free(t);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "lat"))
        return lat(atoi(argv[2]), atoi(argv[3]));
    if (argc == 4 && !strcmp(argv[1], "mt"))
        return mt(atoi(argv[2]), atof(argv[3]));
    fprintf(stderr, "usage: bench_v2 lat <runs> <iters> | mt <threads> <seconds>\n");
    return 2;
}
