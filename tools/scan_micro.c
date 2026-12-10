/* Microbenchmark of the repair building blocks (development aid). */
#define RR_TEST_ORACLE 1
#include "../src/rr.c"
#include <stdio.h>
#include <time.h>
static void rr_test_oracle(const uint8_t tb[TB], uint8_t coins[RR_N]) { (void)tb; (void)coins; }
static uint64_t ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC_RAW, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }
int main(void) {
    pthread_once(&once, ct_init);
    uint8_t pk[PK], ct[CT], k1[32], k2[32]; secret sk;
    API(keygen)(pk, &sk); API(encaps)(ct, k1, pk);
    static peel_scratch ps; fe prod[D * RR_Y]; uint64_t hits[512];
    for (int i = 0; i < D * RR_Y; i++) prod[i] = mul(sk.f[i / RR_Y], (fe)(i * 7919 + 1) * 0x9e3779b97f4a7c15ull) & mask;
    enum { N = 2000 };
    uint64_t t0 = ns();
    for (int i = 0; i < N; i++) peel_scan(hits, &ps, prod, T5[i % 18], 5, (1u << RR_Y) - 1);
    uint64_t t1 = ns();
    for (int i = 0; i < N; i++) peel_scan(hits, &ps, prod, T7[i % 4], 7, (1u << RR_Y) - 1);
    uint64_t t2 = ns();
    for (int i = 0; i < N; i++) API(decaps)(k2, ct, &sk);
    uint64_t t3 = ns();
    for (int i = 0; i < N; i++) vote(hits, 512);
    uint64_t t4 = ns();
    printf("%s scan5=%.2fus scan7=%.2fus vote512=%.2fus decaps=%.2fus ok=%d\n", RR_LABEL, (t1 - t0) / 1e3 / N,
           (t2 - t1) / 1e3 / N, (t4 - t3) / 1e3 / N, (t3 - t2) / 1e3 / N, !memcmp(k1, k2, 32));
}
