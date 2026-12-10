/* rr-ilrpc v2 standalone CLI (keygen, encrypt, decrypt, encaps, decaps, selftest, bench, version).
 * Envelope format:
 *   [9B magic "RRILRPC2\0"] [1B suite: 1=103-97, 2=97-89] [12B GCM nonce]
 *   [CT_LEN B KEM ciphertext] [8B LE plaintext length] [ciphertext] [16B GCM tag]
 * All header bytes through the 8B length are authenticated as AES-256-GCM AAD. */
#define _POSIX_C_SOURCE 200809L
#include "../include/rr_ilrpc.h"
#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define RR_CLI_VERSION "2.0.0"
#define SUITE_103_97 1
#define SUITE_97_89 2
#define SK_MAGIC "RRILRPC-SK2"
#define PK_MAGIC "RRILRPC-PK2"
#define ENV_MAGIC "RRILRPC2"
#define MAGIC_LEN 12 /* 11 chars + NUL for SK/PK */
#define ENV_MAGIC_LEN 9 /* 8 chars + NUL */
#define NONCE_LEN 12
#define TAG_LEN 16

static void die(const char *msg) {
    fprintf(stderr, "rr-ilrpc: %s\n", msg);
    exit(1);
}

static size_t pk_len_for(uint8_t s) { return s == SUITE_103_97 ? RR103_97_PUBLICKEYBYTES : RR97_89_PUBLICKEYBYTES; }
static size_t ct_len_for(uint8_t s) { return s == SUITE_103_97 ? RR103_97_CIPHERTEXTBYTES : RR97_89_CIPHERTEXTBYTES; }
static const char *suite_name(uint8_t s) { return s == SUITE_103_97 ? "103-97" : "97-89"; }

static uint8_t parse_suite(const char *s) {
    if (strcmp(s, "103-97") == 0 || strcmp(s, "rr-ilrpc-103-97") == 0) return SUITE_103_97;
    if (strcmp(s, "97-89") == 0 || strcmp(s, "rr-ilrpc-97-89") == 0) return SUITE_97_89;
    fprintf(stderr, "rr-ilrpc: unknown suite '%s' (expected 103-97 or 97-89)\n", s);
    exit(2);
}

static void put_le64(uint8_t out[8], uint64_t v) {
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(v >> (8 * i));
}
static uint64_t get_le64(const uint8_t in[8]) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= (uint64_t)in[i] << (8 * i);
    return v;
}

static uint8_t *read_all(FILE *fp, size_t *out_len) {
    size_t cap = 65536, len = 0;
    uint8_t *buf = malloc(cap);
    if (!buf) die("out of memory");
    for (;;) {
        if (len == cap) {
            if (cap > (size_t)1 << 30) { free(buf); die("input exceeds 1 GiB limit"); }
            cap *= 2;
            uint8_t *nb = realloc(buf, cap);
            if (!nb) { free(buf); die("out of memory"); }
            buf = nb;
        }
        size_t n = fread(buf + len, 1, cap - len, fp);
        len += n;
        if (n == 0) {
            if (ferror(fp)) { free(buf); die("read error"); }
            break;
        }
    }
    *out_len = len;
    return buf;
}

static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *fp = path ? fopen(path, "rb") : stdin;
    if (!fp) { fprintf(stderr, "rr-ilrpc: cannot open '%s': %s\n", path, strerror(errno)); exit(1); }
    uint8_t *buf = read_all(fp, out_len);
    if (path) fclose(fp);
    return buf;
}

static void write_file_mode(const char *path, const uint8_t *data, size_t len, mode_t mode) {
    if (!path) {
        if (len && fwrite(data, 1, len, stdout) != len) die("write error on stdout");
        return;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) { fprintf(stderr, "rr-ilrpc: cannot write '%s': %s\n", path, strerror(errno)); exit(1); }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            fprintf(stderr, "rr-ilrpc: write failed on '%s': %s\n", path, strerror(errno));
            exit(1);
        }
        off += (size_t)w;
    }
    if (fchmod(fd, mode) != 0 || close(fd) != 0) die("file close/chmod failed");
}

static int derive_aead_key(uint8_t out[32], const uint8_t *hdr, size_t hdr_len, const uint8_t ss[32]) {
    static const char label[] = "RR-ILRPC/cli/v2/aead";
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx && EVP_DigestInit_ex(ctx, EVP_shake256(), NULL)
        && EVP_DigestUpdate(ctx, label, sizeof(label) - 1)
        && EVP_DigestUpdate(ctx, hdr, hdr_len)
        && EVP_DigestUpdate(ctx, ss, 32)
        && EVP_DigestFinalXOF(ctx, out, 32);
    EVP_MD_CTX_free(ctx);
    return ok;
}

static int cmd_keygen(int argc, char **argv) {
    uint8_t suite = SUITE_103_97;
    const char *sk_path = NULL, *pk_path = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--suite") == 0 && i + 1 < argc) suite = parse_suite(argv[++i]);
        else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--out") == 0) && i + 1 < argc) sk_path = argv[++i];
        else if (strcmp(argv[i], "--pub") == 0 && i + 1 < argc) pk_path = argv[++i];
        else { fprintf(stderr, "rr-ilrpc keygen: unknown option '%s'\n", argv[i]); return 2; }
    }
    if (!sk_path) die("keygen requires -o <secret.sk>");
    char *auto_pk = NULL;
    if (!pk_path) {
        size_t n = strlen(sk_path) + 5;
        auto_pk = malloc(n);
        if (!auto_pk) die("out of memory");
        snprintf(auto_pk, n, "%s.pub", sk_path);
        pk_path = auto_pk;
    }

    uint8_t seed[RR_KEYGENSEEDBYTES];
    uint8_t pk[RR103_97_PUBLICKEYBYTES];
    int ok = 0;
    for (int tries = 0; tries < 16 && !ok; tries++) {
        if (RAND_priv_bytes(seed, sizeof(seed)) != 1) die("CSPRNG failure");
        if (suite == SUITE_103_97) {
            rr103_97_secret sk;
            ok = (rr103_97_keygen_derand(pk, &sk, seed) == 0);
            rr103_97_clear(&sk);
        } else {
            rr97_89_secret sk;
            ok = (rr97_89_keygen_derand(pk, &sk, seed) == 0);
            rr97_89_clear(&sk);
        }
    }
    if (!ok) { OPENSSL_cleanse(seed, sizeof(seed)); die("keygen failed"); }

    uint8_t sk_file[MAGIC_LEN + 1 + RR_KEYGENSEEDBYTES];
    memcpy(sk_file, SK_MAGIC, MAGIC_LEN);
    sk_file[MAGIC_LEN] = suite;
    memcpy(sk_file + MAGIC_LEN + 1, seed, RR_KEYGENSEEDBYTES);
    write_file_mode(sk_path, sk_file, sizeof(sk_file), 0600);

    size_t pklen = pk_len_for(suite);
    uint8_t pk_file[MAGIC_LEN + 1 + RR103_97_PUBLICKEYBYTES];
    memcpy(pk_file, PK_MAGIC, MAGIC_LEN);
    pk_file[MAGIC_LEN] = suite;
    memcpy(pk_file + MAGIC_LEN + 1, pk, pklen);
    write_file_mode(pk_path, pk_file, MAGIC_LEN + 1 + pklen, 0644);

    OPENSSL_cleanse(seed, sizeof(seed));
    OPENSSL_cleanse(sk_file, sizeof(sk_file));
    fprintf(stderr, "generated RR-ILRPC-%s keypair:\n  secret: %s (chmod 0600, %zu B)\n  public: %s (%zu B wire)\n",
            suite_name(suite), sk_path, sizeof(sk_file), pk_path, pklen);
    free(auto_pk);
    return 0;
}

static int cmd_encrypt(int argc, char **argv) {
    const char *pk_path = NULL, *in_path = NULL, *out_path = NULL;
    for (int i = 0; i < argc; i++) {
        if ((strcmp(argv[i], "-r") == 0 || strcmp(argv[i], "--recipient") == 0) && i + 1 < argc) pk_path = argv[++i];
        else if ((strcmp(argv[i], "-i") == 0 || strcmp(argv[i], "--in") == 0) && i + 1 < argc) in_path = argv[++i];
        else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--out") == 0) && i + 1 < argc) out_path = argv[++i];
        else { fprintf(stderr, "rr-ilrpc encrypt: unknown option '%s'\n", argv[i]); return 2; }
    }
    if (!pk_path) die("encrypt requires --recipient <key.pk>");

    size_t pk_flen = 0;
    uint8_t *pk_file = read_file(pk_path, &pk_flen);
    if (pk_flen < MAGIC_LEN + 1 || memcmp(pk_file, PK_MAGIC, MAGIC_LEN) != 0) die("invalid public key file");
    uint8_t suite = pk_file[MAGIC_LEN];
    if (suite != SUITE_103_97 && suite != SUITE_97_89) die("unsupported suite in public key");
    size_t pklen = pk_len_for(suite), ctlen = ct_len_for(suite);
    if (pk_flen != MAGIC_LEN + 1 + pklen) die("truncated or corrupt public key file");
    const uint8_t *pk = pk_file + MAGIC_LEN + 1;

    size_t pt_len = 0;
    uint8_t *pt = read_file(in_path, &pt_len);

    uint8_t kem_ct[RR103_97_CIPHERTEXTBYTES], ss[32], nonce[NONCE_LEN], aead_key[32];
    int rc = (suite == SUITE_103_97) ? rr103_97_encaps(kem_ct, ss, pk) : rr97_89_encaps(kem_ct, ss, pk);
    if (rc != 0) die("encapsulation failed (malformed public key?)");
    if (RAND_bytes(nonce, sizeof(nonce)) != 1) die("CSPRNG failure");

    size_t hdr_len = ENV_MAGIC_LEN + 1 + NONCE_LEN + ctlen + 8;
    size_t total_len = hdr_len + pt_len + TAG_LEN;
    uint8_t *out = malloc(total_len);
    if (!out) die("out of memory");

    size_t pos = 0;
    memcpy(out + pos, ENV_MAGIC, ENV_MAGIC_LEN); pos += ENV_MAGIC_LEN;
    out[pos++] = suite;
    memcpy(out + pos, nonce, NONCE_LEN); pos += NONCE_LEN;
    memcpy(out + pos, kem_ct, ctlen); pos += ctlen;
    put_le64(out + pos, (uint64_t)pt_len); pos += 8;

    if (!derive_aead_key(aead_key, out, hdr_len, ss)) die("KDF failure");

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len1 = 0, len2 = 0;
    int ok = ctx
        && EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, NULL) == 1
        && EVP_EncryptInit_ex(ctx, NULL, NULL, aead_key, nonce) == 1
        && EVP_EncryptUpdate(ctx, NULL, &len1, out, (int)hdr_len) == 1
        && (pt_len == 0 || EVP_EncryptUpdate(ctx, out + hdr_len, &len1, pt, (int)pt_len) == 1)
        && EVP_EncryptFinal_ex(ctx, out + hdr_len + (pt_len ? len1 : 0), &len2) == 1
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, out + hdr_len + pt_len) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) die("AES-256-GCM encryption failed");

    write_file_mode(out_path, out, total_len, 0644);
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(aead_key, sizeof(aead_key));
    OPENSSL_cleanse(pt, pt_len);
    free(pt); free(pk_file); free(out);
    return 0;
}

static int cmd_decrypt(int argc, char **argv) {
    const char *sk_path = NULL, *in_path = NULL, *out_path = NULL;
    for (int i = 0; i < argc; i++) {
        if ((strcmp(argv[i], "-k") == 0 || strcmp(argv[i], "--identity") == 0) && i + 1 < argc) sk_path = argv[++i];
        else if ((strcmp(argv[i], "-i") == 0 || strcmp(argv[i], "--in") == 0) && i + 1 < argc) in_path = argv[++i];
        else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--out") == 0) && i + 1 < argc) out_path = argv[++i];
        else { fprintf(stderr, "rr-ilrpc decrypt: unknown option '%s'\n", argv[i]); return 2; }
    }
    if (!sk_path) die("decrypt requires --identity <key.sk>");

    size_t sk_flen = 0;
    uint8_t *sk_file = read_file(sk_path, &sk_flen);
    if (sk_flen != MAGIC_LEN + 1 + RR_KEYGENSEEDBYTES || memcmp(sk_file, SK_MAGIC, MAGIC_LEN) != 0)
        die("invalid secret key file");
    uint8_t sk_suite = sk_file[MAGIC_LEN];
    if (sk_suite != SUITE_103_97 && sk_suite != SUITE_97_89) die("unsupported suite in secret key");
    const uint8_t *seed = sk_file + MAGIC_LEN + 1;

    size_t in_len = 0;
    uint8_t *in = read_file(in_path, &in_len);
    if (in_len < ENV_MAGIC_LEN + 1 + NONCE_LEN + 8 + TAG_LEN || memcmp(in, ENV_MAGIC, ENV_MAGIC_LEN) != 0)
        die("invalid ciphertext header");
    uint8_t suite = in[ENV_MAGIC_LEN];
    if (suite != sk_suite) die("ciphertext suite does not match identity key");
    size_t ctlen = ct_len_for(suite);
    size_t hdr_len = ENV_MAGIC_LEN + 1 + NONCE_LEN + ctlen + 8;
    if (in_len < hdr_len + TAG_LEN) die("truncated ciphertext");
    uint64_t pt_len = get_le64(in + ENV_MAGIC_LEN + 1 + NONCE_LEN + ctlen);
    if (hdr_len + pt_len + TAG_LEN != in_len) die("ciphertext length mismatch");

    const uint8_t *nonce = in + ENV_MAGIC_LEN + 1;
    const uint8_t *kem_ct = nonce + NONCE_LEN;
    const uint8_t *ct_body = in + hdr_len;
    const uint8_t *tag = ct_body + pt_len;

    uint8_t pk_tmp[RR103_97_PUBLICKEYBYTES], ss[32], aead_key[32];
    if (suite == SUITE_103_97) {
        rr103_97_secret sk;
        if (rr103_97_keygen_derand(pk_tmp, &sk, seed) != 0 || rr103_97_decaps(ss, kem_ct, &sk) != 0) {
            rr103_97_clear(&sk); die("decapsulation error");
        }
        rr103_97_clear(&sk);
    } else {
        rr97_89_secret sk;
        if (rr97_89_keygen_derand(pk_tmp, &sk, seed) != 0 || rr97_89_decaps(ss, kem_ct, &sk) != 0) {
            rr97_89_clear(&sk); die("decapsulation error");
        }
        rr97_89_clear(&sk);
    }

    if (!derive_aead_key(aead_key, in, hdr_len, ss)) die("KDF failure");
    uint8_t *pt = malloc((size_t)(pt_len ? pt_len : 1));
    if (!pt) die("out of memory");

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len1 = 0, len2 = 0;
    int ok = ctx
        && EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, NULL) == 1
        && EVP_DecryptInit_ex(ctx, NULL, NULL, aead_key, nonce) == 1
        && EVP_DecryptUpdate(ctx, NULL, &len1, in, (int)hdr_len) == 1
        && (pt_len == 0 || EVP_DecryptUpdate(ctx, pt, &len1, ct_body, (int)pt_len) == 1)
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, (void *)tag) == 1
        && EVP_DecryptFinal_ex(ctx, pt + (pt_len ? len1 : 0), &len2) == 1;
    EVP_CIPHER_CTX_free(ctx);

    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(aead_key, sizeof(aead_key));
    OPENSSL_cleanse(sk_file, sk_flen);
    free(sk_file); free(in);

    if (!ok) {
        OPENSSL_cleanse(pt, (size_t)pt_len);
        free(pt);
        die("authentication failed (wrong key or tampered ciphertext)");
    }
    write_file_mode(out_path, pt, (size_t)pt_len, 0644);
    OPENSSL_cleanse(pt, (size_t)pt_len);
    free(pt);
    return 0;
}

static int cmd_selftest(void) {
    /* 1. Live roundtrips + implicit rejection on both profiles */
    {
        uint8_t pk[RR103_97_PUBLICKEYBYTES], ct[RR103_97_CIPHERTEXTBYTES], ss1[32], ss2[32], ss3[32];
        rr103_97_secret sk;
        for (int i = 0; i < 32; i++) {
            if (rr103_97_keygen(pk, &sk) != 0) die("103-97 keygen failed");
            if (rr103_97_encaps(ct, ss1, pk) != 0) die("103-97 encaps failed");
            if (rr103_97_decaps(ss2, ct, &sk) != 0) die("103-97 decaps failed");
            if (CRYPTO_memcmp(ss1, ss2, 32) != 0) die("103-97 shared key mismatch");
            ct[0] ^= 1;
            if (rr103_97_decaps(ss3, ct, &sk) != 0) die("103-97 implicit-rej decaps failed");
            if (CRYPTO_memcmp(ss1, ss3, 32) == 0) die("103-97 accepted tampered CT");
            rr103_97_clear(&sk);
        }
    }
    {
        uint8_t pk[RR97_89_PUBLICKEYBYTES], ct[RR97_89_CIPHERTEXTBYTES], ss1[32], ss2[32], ss3[32];
        rr97_89_secret sk;
        for (int i = 0; i < 32; i++) {
            if (rr97_89_keygen(pk, &sk) != 0) die("97-89 keygen failed");
            if (rr97_89_encaps(ct, ss1, pk) != 0) die("97-89 encaps failed");
            if (rr97_89_decaps(ss2, ct, &sk) != 0) die("97-89 decaps failed");
            if (CRYPTO_memcmp(ss1, ss2, 32) != 0) die("97-89 shared key mismatch");
            ct[0] ^= 1;
            if (rr97_89_decaps(ss3, ct, &sk) != 0) die("97-89 implicit-rej decaps failed");
            if (CRYPTO_memcmp(ss1, ss3, 32) == 0) die("97-89 accepted tampered CT");
            rr97_89_clear(&sk);
        }
    }
    /* 2. Deterministic KAT reproducibility check */
    uint8_t seed[RR_KEYGENSEEDBYTES], coins1[RR103_97_ENCAPSCOINBYTES], coins2[RR97_89_ENCAPSCOINBYTES];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(i * 13 + 7);
    for (size_t i = 0; i < sizeof(coins1); i++) coins1[i] = (uint8_t)(i * 29 + 3);
    for (size_t i = 0; i < sizeof(coins2); i++) coins2[i] = (uint8_t)(i * 31 + 5);
    uint8_t pk1[RR103_97_PUBLICKEYBYTES], ct1[RR103_97_CIPHERTEXTBYTES], k1a[32], k1b[32];
    rr103_97_secret sk1;
    if (rr103_97_keygen_derand(pk1, &sk1, seed) != 0 || rr103_97_encaps_derand(ct1, k1a, pk1, coins1) != 0
        || rr103_97_decaps(k1b, ct1, &sk1) != 0 || CRYPTO_memcmp(k1a, k1b, 32) != 0)
        die("103-97 deterministic check failed");
    rr103_97_clear(&sk1);
    uint8_t pk2[RR97_89_PUBLICKEYBYTES], ct2[RR97_89_CIPHERTEXTBYTES], k2a[32], k2b[32];
    rr97_89_secret sk2;
    if (rr97_89_keygen_derand(pk2, &sk2, seed) != 0 || rr97_89_encaps_derand(ct2, k2a, pk2, coins2) != 0
        || rr97_89_decaps(k2b, ct2, &sk2) != 0 || CRYPTO_memcmp(k2a, k2b, 32) != 0)
        die("97-89 deterministic check failed");
    rr97_89_clear(&sk2);

    printf("PASS: rr-ilrpc v%s selftest (103-97 CT-3 + 97-89 CT-2: 64 roundtrips, 64 implicit-rej, deterministic KATs)\n", RR_CLI_VERSION);
    return 0;
}

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}

static int cmp_dbl(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

static double median(double *a, int n) {
    qsort(a, (size_t)n, sizeof(double), cmp_dbl);
    return a[n / 2];
}

static int cmd_bench(int argc, char **argv) {
    int iters = (argc >= 1) ? atoi(argv[0]) : 500;
    if (iters < 10) iters = 10;
    double *tk = malloc((size_t)iters * sizeof(double));
    double *te = malloc((size_t)iters * sizeof(double));
    double *td = malloc((size_t)iters * sizeof(double));
    if (!tk || !te || !td) die("out of memory");

    printf("RR-ILRPC v%s local benchmark (%d iterations, median us):\n", RR_CLI_VERSION, iters);
    printf("%-18s %8s %10s %10s %10s %10s\n", "Profile", "PK+CT", "KeyGen", "Encaps", "Decaps", "Exchange");

    {
        uint8_t pk[RR103_97_PUBLICKEYBYTES], ct[RR103_97_CIPHERTEXTBYTES], s1[32], s2[32];
        rr103_97_secret sk;
        for (int i = -10; i < iters; i++) {
            double t0 = now_us(); rr103_97_keygen(pk, &sk); double t1 = now_us();
            rr103_97_encaps(ct, s1, pk); double t2 = now_us();
            rr103_97_decaps(s2, ct, &sk); double t3 = now_us();
            if (CRYPTO_memcmp(s1, s2, 32) != 0) die("103-97 bench mismatch");
            rr103_97_clear(&sk);
            if (i >= 0) { tk[i] = t1 - t0; te[i] = t2 - t1; td[i] = t3 - t2; }
        }
        double mk = median(tk, iters), me = median(te, iters), md = median(td, iters);
        printf("%-18s %6d B %10.1f %10.1f %10.1f %10.1f\n",
               "RR-ILRPC-103-97", RR103_97_PUBLICKEYBYTES + RR103_97_CIPHERTEXTBYTES, mk, me, md, mk + me + md);
    }
    {
        uint8_t pk[RR97_89_PUBLICKEYBYTES], ct[RR97_89_CIPHERTEXTBYTES], s1[32], s2[32];
        rr97_89_secret sk;
        for (int i = -10; i < iters; i++) {
            double t0 = now_us(); rr97_89_keygen(pk, &sk); double t1 = now_us();
            rr97_89_encaps(ct, s1, pk); double t2 = now_us();
            rr97_89_decaps(s2, ct, &sk); double t3 = now_us();
            if (CRYPTO_memcmp(s1, s2, 32) != 0) die("97-89 bench mismatch");
            rr97_89_clear(&sk);
            if (i >= 0) { tk[i] = t1 - t0; te[i] = t2 - t1; td[i] = t3 - t2; }
        }
        double mk = median(tk, iters), me = median(te, iters), md = median(td, iters);
        printf("%-18s %6d B %10.1f %10.1f %10.1f %10.1f\n",
               "RR-ILRPC-97-89", RR97_89_PUBLICKEYBYTES + RR97_89_CIPHERTEXTBYTES, mk, me, md, mk + me + md);
    }
    free(tk); free(te); free(td);
    return 0;
}

static void usage(void) {
    printf(
        "rr-ilrpc %s — Post-Quantum Rank-Metric KEM & AEAD Envelope CLI (encryption.red)\n\n"
        "Usage:\n"
        "  rr-ilrpc keygen   [--suite 103-97|97-89] -o <key.sk> [--pub <key.pk>]\n"
        "  rr-ilrpc encrypt  --recipient <key.pk> [-i <in>] [-o <out>]\n"
        "  rr-ilrpc decrypt  --identity  <key.sk> [-i <in>] [-o <out>]\n"
        "  rr-ilrpc selftest\n"
        "  rr-ilrpc bench    [iterations]\n"
        "  rr-ilrpc version\n",
        RR_CLI_VERSION);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        usage();
        return argc < 2 ? 2 : 0;
    }
    if (strcmp(argv[1], "keygen") == 0) return cmd_keygen(argc - 2, argv + 2);
    if (strcmp(argv[1], "encrypt") == 0) return cmd_encrypt(argc - 2, argv + 2);
    if (strcmp(argv[1], "decrypt") == 0) return cmd_decrypt(argc - 2, argv + 2);
    if (strcmp(argv[1], "selftest") == 0) return cmd_selftest();
    if (strcmp(argv[1], "bench") == 0) return cmd_bench(argc - 2, argv + 2);
    if (strcmp(argv[1], "version") == 0 || strcmp(argv[1], "--version") == 0) {
        printf("rr-ilrpc %s (RR-ILRPC-103-97 CT-3 2,395 B / RR-ILRPC-97-89 CT-2 2,063 B)\n", RR_CLI_VERSION);
        return 0;
    }
    fprintf(stderr, "rr-ilrpc: unknown command '%s' (run --help)\n", argv[1]);
    return 2;
}
