/* Single-profile KeyGen/Encaps/Decaps timing (used for the 97-89 CT-1 vs CT-2 decoder comparison).
 *   decaps_timing <iters>   -> one line of medians in microseconds */
#define _GNU_SOURCE
#include "../src/rr.c"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <sched.h>
static uint64_t ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC_RAW, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }
static int cmpu(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return (x > y) - (x < y); }
int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 2000;
    uint64_t *v[3] = {malloc(8 * n), malloc(8 * n), malloc(8 * n)};
    for (int i = -n / 10; i < n; i++) {
        uint8_t pk[PK], ct[CT], k1[32], k2[32]; secret sk;
        uint64_t t0 = ns(); if (API(keygen)(pk, &sk)) return 1;
        uint64_t t1 = ns(); if (API(encaps)(ct, k1, pk)) return 1;
        uint64_t t2 = ns(); if (API(decaps)(k2, ct, &sk) || memcmp(k1, k2, 32)) return 1;
        uint64_t t3 = ns();
        if (i >= 0) { v[0][i] = t1 - t0; v[1][i] = t2 - t1; v[2][i] = t3 - t2; }
        API(clear)(&sk);
    }
    for (int k = 0; k < 3; k++) qsort(v[k], n, 8, cmpu);
    printf("profile=%s depth=CT-%d cpu=%d keygen_us=%.2f encaps_us=%.2f decaps_us=%.2f\n", RR_LABEL, RR_DEPTH, sched_getcpu(),
           v[0][n / 2] / 1e3, v[1][n / 2] / 1e3, v[2][n / 2] / 1e3);
    return 0;
}
