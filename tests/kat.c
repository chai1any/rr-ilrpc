/* Deterministic known-answer tests for both RR-ILRPC v2 profiles (public API only).
 *
 *   kat <outdir> [count] [refdir]
 *       writes <outdir>/rr103_97.kat and <outdir>/rr97_89.kat and prints their SHA-256. With refdir
 *       (normally results/kat, the immutable checked-in vectors) each fresh file must also be
 *       byte-identical to <refdir>/<name>.kat; any mismatch makes the exit status nonzero.
 *       <outdir> must not be <refdir>: regenerating the reference vectors is a separate maintainer
 *       action (make kat-update).
 *
 * Vector i uses keygen seed (128 B) || encaps coins (TB B) = SHAKE256("RR-ILRPC v2 KAT/<profile>/" || le32(i)).
 * Each record: seed, coins, pk, ct, ss (accepting decapsulation, checked against encapsulation), and
 * ss_rej = decapsulation of ct with bit 0 flipped (the implicit-rejection key). */
#include "../include/rr_ilrpc.h"
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void hex(FILE *f, const char *name, const uint8_t *p, size_t n) {
    fprintf(f, "%s = ", name);
    for (size_t i = 0; i < n; i++)
        fprintf(f, "%02X", p[i]);
    fputc('\n', f);
}
static void shake(uint8_t *out, size_t n, const char *label, uint32_t i) {
    uint8_t le[4] = {(uint8_t)i, (uint8_t)(i >> 8), (uint8_t)(i >> 16), (uint8_t)(i >> 24)};
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c || !EVP_DigestInit_ex(c, EVP_shake256(), NULL) || !EVP_DigestUpdate(c, label, strlen(label)) ||
        !EVP_DigestUpdate(c, le, 4) || !EVP_DigestFinalXOF(c, out, n))
        exit(1);
    EVP_MD_CTX_free(c);
}
static int sha256_file(const char *path, char out[65]) {
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_DigestInit_ex(c, EVP_sha256(), NULL);
    uint8_t buf[65536], md[32];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        EVP_DigestUpdate(c, buf, n);
    EVP_DigestFinal_ex(c, md, NULL);
    EVP_MD_CTX_free(c);
    fclose(f);
    for (int i = 0; i < 32; i++)
        sprintf(out + 2 * i, "%02x", md[i]);
    return 0;
}

#define PROFILE(p, PKB, CTB, TBB, LABEL)                                                                   \
    static int kat_##p(const char *dir, int count) {                                                       \
        char path[1024];                                                                                   \
        snprintf(path, sizeof(path), "%s/" #p ".kat", dir);                                               \
        FILE *f = fopen(path, "w");                                                                        \
        if (!f)                                                                                            \
            return 1;                                                                                      \
        fprintf(f, "# " LABEL " v2 known-answer tests; PK %d B, CT %d B\n\n", PKB, CTB);                   \
        int bad = 0;                                                                                       \
        for (int i = 0; i < count; i++) {                                                                  \
            uint8_t rnd[RR_KEYGENSEEDBYTES + TBB], pk[PKB], ct[CTB], ss[32], ss2[32], rej[32];             \
            p##_secret sk;                                                                                 \
            shake(rnd, sizeof(rnd), "RR-ILRPC v2 KAT/" LABEL "/", (uint32_t)i);                            \
            if (p##_keygen_derand(pk, &sk, rnd) || p##_encaps_derand(ct, ss, pk, rnd + RR_KEYGENSEEDBYTES) || \
                p##_decaps(ss2, ct, &sk) || memcmp(ss, ss2, 32))                                           \
                bad++;                                                                                     \
            ct[0] ^= 1;                                                                                    \
            if (p##_decaps(rej, ct, &sk) || !memcmp(rej, ss, 32))                                          \
                bad++;                                                                                     \
            ct[0] ^= 1;                                                                                    \
            fprintf(f, "count = %d\n", i);                                                                 \
            hex(f, "seed", rnd, RR_KEYGENSEEDBYTES);                                                       \
            hex(f, "coins", rnd + RR_KEYGENSEEDBYTES, TBB);                                                \
            hex(f, "pk", pk, PKB);                                                                         \
            hex(f, "ct", ct, CTB);                                                                         \
            hex(f, "ss", ss, 32);                                                                          \
            hex(f, "ss_rej_ct0_bit0_flipped", rej, 32);                                                    \
            fputc('\n', f);                                                                                \
            p##_clear(&sk);                                                                                \
        }                                                                                                  \
        if (ferror(f))                                                                                     \
            bad++;                                                                                         \
        if (fclose(f) != 0)                                                                                \
            bad++;                                                                                         \
        char h[65];                                                                                        \
        sha256_file(path, h);                                                                              \
        printf("%s vectors=%d failures=%d sha256(%s)=%s\n", LABEL, count, bad, #p ".kat", h);              \
        return bad != 0;                                                                                   \
    }
PROFILE(rr103_97, RR103_97_PUBLICKEYBYTES, RR103_97_CIPHERTEXTBYTES, RR103_97_ENCAPSCOINBYTES, "RR-ILRPC-103-97")
PROFILE(rr97_89, RR97_89_PUBLICKEYBYTES, RR97_89_CIPHERTEXTBYTES, RR97_89_ENCAPSCOINBYTES, "RR-ILRPC-97-89")

/* Byte-for-byte comparison of <dir>/<name> against <ref>/<name>. Returns 0 iff identical. */
static int compare(const char *dir, const char *ref, const char *name) {
    char a[1024], b[1024];
    snprintf(a, sizeof(a), "%s/%s", dir, name);
    snprintf(b, sizeof(b), "%s/%s", ref, name);
    FILE *fa = fopen(a, "rb"), *fb = fopen(b, "rb");
    int same = fa && fb;
    while (same) {
        int ca = fgetc(fa), cb = fgetc(fb);
        same = ca == cb;
        if (ca == EOF || cb == EOF)
            break;
    }
    same = same && !ferror(fa) && !ferror(fb);
    if (fa)
        fclose(fa);
    if (fb)
        fclose(fb);
    printf("KAT %s vs reference %s: %s\n", a, b, same ? "identical" : "MISMATCH");
    return !same;
}

int main(int argc, char **argv) {
    if (argc < 2 || argc > 4) {
        fprintf(stderr, "usage: kat <outdir> [count] [refdir]\n");
        return 2;
    }
    const char *dir = argv[1], *ref = argc > 3 ? argv[3] : NULL;
    int count = argc > 2 ? atoi(argv[2]) : 100;
    int rc = kat_rr103_97(dir, count) | kat_rr97_89(dir, count);
    if (ref) {
        rc |= compare(dir, ref, "rr103_97.kat");
        rc |= compare(dir, ref, "rr97_89.kat");
    }
    return rc;
}
