/* Control-flow trace equality for RR-ILRPC v2 (KEM code compiled with -fsanitize-coverage=trace-pc).
 * For every input class, every sample's KeyGen / Encaps / Decaps basic-block PC sequence is hashed;
 * the test passes iff all samples of all classes give one hash and one block count per operation.
 *   trace_v2 <samples_per_class> */
#define _GNU_SOURCE
#define RR_TEST_ORACLE 1
#include "../src/rr.c"
#include "harness.h"
extern uint64_t rr_trace_hash, rr_trace_count;
extern int rr_trace_on;
static void begin(void) { rr_trace_hash = 0xcbf29ce484222325ULL; rr_trace_count = 0; rr_trace_on = 1; }
static void end(uint64_t *h, uint64_t *c) { rr_trace_on = 0; *h = rr_trace_hash; *c = rr_trace_count; }
int main(int argc, char **argv) {
    const int per = argc > 1 ? atoi(argv[1]) : 20;
    pthread_once(&once, ct_init);
    const char *names[] = {"valid delta=0", "forced delta=1", "forced delta=2", "forced delta=3", "bit-flip invalid",
                           "all-zero ct", "all-0xFF ct", "non-canonical trailing bit", "random ct", "wrong secret key"};
    const unsigned unused = 8 * CT - RR_N * (RR_M - RANK);
    uint64_t ref[3] = {0}, refc[3] = {0};
    int mismatches = 0, runs = 0;
    sample *s = malloc(sizeof(*s)), *o = malloc(sizeof(*o));
    uint8_t key[32];
    { fresh(s); API(decaps)(key, s->ct, &s->sk); } /* warm provider caches before tracing */
    for (int cls = 0; cls < 10; cls++) {
        if (cls == 3 && RR_DEPTH < 3)
            continue;
        if (cls == 7 && unused == 0)
            continue;
        uint64_t h[3], c[3];
        int cls_ok = 1;
        for (int i = 0; i < per; i++) {
            /* KeyGen and Encaps traced on fresh randomness for every sample */
            uint8_t seed[RR_KEYGENSEEDBYTES], pk[PK], ct[CT], k1[32], tb[TB];
            secret sk;
            rnd(seed, sizeof(seed));
            rnd(tb, TB);
            planted.armed = 0;
            begin(); API(keygen_derand)(pk, &sk, seed); end(&h[0], &c[0]);
            begin(); API(encaps_derand)(ct, k1, pk, tb); end(&h[1], &c[1]);
            API(clear)(&sk);
            /* Decaps on the class input */
            if (cls >= 1 && cls <= 3)
                forced(s, cls);
            else
                fresh(s);
            const secret *dk = &s->sk;
            switch (cls) {
            case 4: s->ct[(rnd64() % CT)] ^= (uint8_t)(1u << (rnd64() % 8)); s->ct[CT - 1] &= unused ? (uint8_t)(0xff >> unused) : 0xff; break;
            case 5: memset(s->ct, 0, CT); break;
            case 6: memset(s->ct, 0xff, CT); break;
            case 7: s->ct[CT - 1] |= 0x80; break;
            case 8: rnd(s->ct, CT); break;
            case 9: fresh(o); dk = &o->sk; break;
            }
            memcpy(planted.tb, s->tb, TB);
            memcpy(planted.coins, s->coins, RR_N);
            planted.armed = 1;
            begin(); API(decaps)(key, s->ct, dk); end(&h[2], &c[2]);
            planted.armed = 0;
            if (!runs++)
                memcpy(ref, h, sizeof(ref)), memcpy(refc, c, sizeof(refc));
            for (int op = 0; op < 3; op++)
                if (h[op] != ref[op] || c[op] != refc[op])
                    mismatches++, cls_ok = 0;
        }
        printf("profile=%s class=%-28s samples=%d keygen=%016llx/%llu encaps=%016llx/%llu decaps=%016llx/%llu %s\n",
               RR_LABEL, names[cls], per, (unsigned long long)h[0], (unsigned long long)c[0], (unsigned long long)h[1],
               (unsigned long long)c[1], (unsigned long long)h[2], (unsigned long long)c[2], cls_ok ? "identical" : "DIFFERENT");
    }
    printf("RESULT profile=%s traced_invocations=%d (x3 ops) mismatches=%d decaps_trace=%016llx blocks=%llu verdict=%s\n",
           RR_LABEL, runs, mismatches, (unsigned long long)ref[2], (unsigned long long)refc[2], mismatches ? "FAIL" : "PASS");
    return mismatches != 0;
}
