/* rr-ilrpc v2 standalone CLI: keygen, encrypt, decrypt, selftest, bench, version.
 * (The raw KEM operations encaps/decaps are library functions only; see include/rr_ilrpc.h.)
 * Envelope format:
 *   [9B magic "RRILRPC2\0"] [1B suite: 1=103-97, 2=97-89] [12B GCM nonce]
 *   [CT_LEN B KEM ciphertext] [8B LE plaintext length] [ciphertext] [16B GCM tag]
 * All header bytes through the 8B length are authenticated as AES-256-GCM AAD.
 *
 * Size policy: plaintexts are limited to MAX_PT_LEN bytes (1 GiB) and envelopes to
 * MAX_ENV_LEN = MAX_PT_LEN + MAX_HDR_LEN + TAG_LEN bytes, so every envelope this tool writes can be
 * read back. Both limits are enforced by probing for EOF exactly at the limit.
 *
 * File modes: secret keys and decrypted plaintext are written with mode 0600. Public keys and
 * envelopes are created with mode 0666 filtered by the caller's umask (no forced chmod). */
#define _POSIX_C_SOURCE 200809L
#include "../include/rr_ilrpc.h"
#include <errno.h>
#include <limits.h>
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
#ifndef MAX_PT_LEN
#define MAX_PT_LEN (1ULL << 30) /* 1 GiB; override with -DMAX_PT_LEN=<n> for boundary tests */
#endif
#define MAX_HDR_LEN (ENV_MAGIC_LEN + 1 + NONCE_LEN + RR103_97_CIPHERTEXTBYTES + 8)
#define MAX_ENV_LEN (MAX_PT_LEN + MAX_HDR_LEN + TAG_LEN)
#define MAX_KEY_FILE_LEN 4096
_Static_assert(MAX_PT_LEN <= INT_MAX, "AES-GCM update lengths are passed as int");
_Static_assert(MAX_ENV_LEN <= SIZE_MAX, "envelope limit must fit size_t");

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

/* Reads the whole stream; fails if it holds more than `limit` bytes (EOF is probed at the limit). */
static uint8_t *read_all(FILE *fp, size_t limit, size_t *out_len, const char *what) {
    size_t cap = limit < 65536 ? limit : 65536, len = 0; /* invariant: len <= cap <= limit */
    uint8_t *buf = malloc(cap ? cap : 1);
    if (!buf) die("out of memory");
    for (;;) {
        if (len == limit) {
            int c = fgetc(fp);
            if (c != EOF) {
                free(buf);
                fprintf(stderr, "rr-ilrpc: %s exceeds the %zu-byte limit\n", what, limit);
                exit(1);
            }
            if (ferror(fp)) { free(buf); die("read error"); }
            break;
        }
        if (len == cap) {
            size_t ncap = cap > limit / 2 ? limit : cap * 2;
            uint8_t *nb = realloc(buf, ncap);
            if (!nb) { free(buf); die("out of memory"); }
            buf = nb;
            cap = ncap;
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

static uint8_t *read_file(const char *path, size_t limit, size_t *out_len, const char *what) {
    FILE *fp = path ? fopen(path, "rb") : stdin;
    if (!fp) { fprintf(stderr, "rr-ilrpc: cannot open '%s': %s\n", path, strerror(errno)); exit(1); }
    uint8_t *buf = read_all(fp, limit, out_len, what);
    if (path) fclose(fp);
    return buf;
}

/* Writes data to path (or stdout when path is NULL). secret != 0 creates the file with mode 0600 and
 * tightens an existing regular file to 0600; otherwise the file is created with 0666 & ~umask. Returns
 * 0 on success and -1 (after a diagnostic, and after removing a partially written regular file) on any error,
 * including a failed flush of stdout. */
static int write_file_mode(const char *path, const uint8_t *data, size_t len, int secret) {
    if (!path) {
        if ((len && fwrite(data, 1, len, stdout) != len) || fflush(stdout) != 0 || ferror(stdout)) {
            fprintf(stderr, "rr-ilrpc: write error on stdout: %s\n", strerror(errno));
            return -1;
        }
        return 0;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, secret ? 0600 : 0666);
    if (fd < 0) { fprintf(stderr, "rr-ilrpc: cannot write '%s': %s\n", path, strerror(errno)); return -1; }
    struct stat st;
    int err = fstat(fd, &st) != 0 ? errno : 0;
    const int regular = !err && S_ISREG(st.st_mode);
    if (!err && secret && regular && fchmod(fd, 0600) != 0) err = errno;
    for (size_t off = 0; !err && off < len;) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) err = w < 0 ? errno : EIO;
        else off += (size_t)w;
    }
    if (close(fd) != 0 && !err) err = errno;
    if (err) {
        fprintf(stderr, "rr-ilrpc: write failed on '%s': %s\n", path, strerror(err));
        if (regular) unlink(path); /* never unlink device nodes or other special files */
        return -1;
    }
    return 0;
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
    int wrc = write_file_mode(sk_path, sk_file, sizeof(sk_file), 1);
    OPENSSL_cleanse(seed, sizeof(seed));
    OPENSSL_cleanse(sk_file, sizeof(sk_file));
    if (wrc != 0) { free(auto_pk); return 1; }

    size_t pklen = pk_len_for(suite);
    uint8_t pk_file[MAGIC_LEN + 1 + RR103_97_PUBLICKEYBYTES];
    memcpy(pk_file, PK_MAGIC, MAGIC_LEN);
    pk_file[MAGIC_LEN] = suite;
    memcpy(pk_file + MAGIC_LEN + 1, pk, pklen);
    if (write_file_mode(pk_path, pk_file, MAGIC_LEN + 1 + pklen, 0) != 0) { free(auto_pk); return 1; }

    fprintf(stderr, "generated RR-ILRPC-%s keypair:\n  secret: %s (mode 0600, %zu B)\n  public: %s (%zu B wire)\n",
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
    uint8_t *pk_file = read_file(pk_path, MAX_KEY_FILE_LEN, &pk_flen, "public key file");
    if (pk_flen < MAGIC_LEN + 1 || memcmp(pk_file, PK_MAGIC, MAGIC_LEN) != 0) die("invalid public key file");
    uint8_t suite = pk_file[MAGIC_LEN];
    if (suite != SUITE_103_97 && suite != SUITE_97_89) die("unsupported suite in public key");
    size_t pklen = pk_len_for(suite), ctlen = ct_len_for(suite);
    if (pk_flen != MAGIC_LEN + 1 + pklen) die("truncated or corrupt public key file");
    const uint8_t *pk = pk_file + MAGIC_LEN + 1;

    size_t pt_len = 0;
    uint8_t *pt = read_file(in_path, MAX_PT_LEN, &pt_len, "plaintext");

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

    int wrc = write_file_mode(out_path, out, total_len, 0);
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(aead_key, sizeof(aead_key));
    OPENSSL_cleanse(pt, pt_len);
    free(pt); free(pk_file); free(out);
    return wrc != 0;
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
    uint8_t *sk_file = read_file(sk_path, MAX_KEY_FILE_LEN, &sk_flen, "secret key file");
    if (sk_flen != MAGIC_LEN + 1 + RR_KEYGENSEEDBYTES || memcmp(sk_file, SK_MAGIC, MAGIC_LEN) != 0)
        die("invalid secret key file");
    uint8_t sk_suite = sk_file[MAGIC_LEN];
    if (sk_suite != SUITE_103_97 && sk_suite != SUITE_97_89) die("unsupported suite in secret key");
    const uint8_t *seed = sk_file + MAGIC_LEN + 1;

    size_t in_len = 0;
    uint8_t *in = read_file(in_path, MAX_ENV_LEN, &in_len, "envelope");
    if (in_len < ENV_MAGIC_LEN + 1 + NONCE_LEN + 8 + TAG_LEN || memcmp(in, ENV_MAGIC, ENV_MAGIC_LEN) != 0)
        die("invalid ciphertext header");
    uint8_t suite = in[ENV_MAGIC_LEN];
    if (suite != sk_suite) die("ciphertext suite does not match identity key");
    size_t ctlen = ct_len_for(suite);
    size_t hdr_len = ENV_MAGIC_LEN + 1 + NONCE_LEN + ctlen + 8;
    if (in_len < hdr_len + TAG_LEN) die("truncated ciphertext");
    uint64_t pt_len = get_le64(in + ENV_MAGIC_LEN + 1 + NONCE_LEN + ctlen);
    /* in_len >= hdr_len + TAG_LEN here, so the remaining byte count cannot underflow. */
    if (pt_len > MAX_PT_LEN || pt_len != (uint64_t)(in_len - hdr_len - TAG_LEN)) die("ciphertext length mismatch");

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
    int wrc = write_file_mode(out_path, pt, (size_t)pt_len, 1);
    OPENSSL_cleanse(pt, (size_t)pt_len);
    free(pt);
    return wrc != 0;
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

/* Same convention as tests/bench_v2.c: midpoint of the two middle elements for even counts. */
static double median(double *a, int n) {
    qsort(a, (size_t)n, sizeof(double), cmp_dbl);
    return (a[n / 2] + a[(n - 1) / 2]) / 2;
}

/* Per iteration: t0 KeyGen t1 Encaps t2 Decaps t3. Exchange = t3 - t0 measured per iteration (not the
 * sum of the three medians); the shared-key comparison and the secret wipe run after t3. Every API
 * status is checked. */
#define BENCH_PROFILE(p, NAME, PKB, CTB)                                                              \
    {                                                                                                 \
        uint8_t pk[PKB], ct[CTB], s1[32], s2[32];                                                     \
        p##_secret sk;                                                                                \
        for (int i = -10; i < iters; i++) {                                                           \
            double t0 = now_us();                                                                     \
            int r0 = p##_keygen(pk, &sk);                                                             \
            double t1 = now_us();                                                                     \
            int r1 = r0 ? -1 : p##_encaps(ct, s1, pk);                                                \
            double t2 = now_us();                                                                     \
            int r2 = r1 ? -1 : p##_decaps(s2, ct, &sk);                                               \
            double t3 = now_us();                                                                     \
            if (r0 || r1 || r2) { p##_clear(&sk); die(NAME " bench: API call failed"); }              \
            if (CRYPTO_memcmp(s1, s2, 32) != 0) { p##_clear(&sk); die(NAME " bench mismatch"); }      \
            p##_clear(&sk);                                                                           \
            if (i >= 0) { tk[i] = t1 - t0; te[i] = t2 - t1; td[i] = t3 - t2; tx[i] = t3 - t0; }       \
        }                                                                                             \
        printf("%-18s %6d B %10.1f %10.1f %10.1f %10.1f\n", NAME, PKB + CTB, median(tk, iters),        \
               median(te, iters), median(td, iters), median(tx, iters));                              \
        OPENSSL_cleanse(s1, 32);                                                                      \
        OPENSSL_cleanse(s2, 32);                                                                      \
    }

static int cmd_bench(int argc, char **argv) {
    int iters = (argc >= 1) ? atoi(argv[0]) : 500;
    if (iters < 10) iters = 10;
    double *tk = malloc((size_t)iters * sizeof(double));
    double *te = malloc((size_t)iters * sizeof(double));
    double *td = malloc((size_t)iters * sizeof(double));
    double *tx = malloc((size_t)iters * sizeof(double));
    if (!tk || !te || !td || !tx) die("out of memory");

    printf("RR-ILRPC v%s local benchmark (%d iterations after 10 warm-up, median us; Exchange = median of\n"
           "per-iteration KeyGen+Encaps+Decaps wall time):\n", RR_CLI_VERSION, iters);
    printf("%-18s %8s %10s %10s %10s %10s\n", "Profile", "PK+CT", "KeyGen", "Encaps", "Decaps", "Exchange");
    BENCH_PROFILE(rr103_97, "RR-ILRPC-103-97", RR103_97_PUBLICKEYBYTES, RR103_97_CIPHERTEXTBYTES)
    BENCH_PROFILE(rr97_89, "RR-ILRPC-97-89", RR97_89_PUBLICKEYBYTES, RR97_89_CIPHERTEXTBYTES)
    free(tk); free(te); free(td); free(tx);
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

static int dispatch(int argc, char **argv) {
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

int main(int argc, char **argv) {
    int rc = dispatch(argc, argv);
    /* Report buffered stdout failures (e.g. a full device) instead of exiting with success. */
    if ((fflush(stdout) != 0 || ferror(stdout)) && rc == 0) {
        fprintf(stderr, "rr-ilrpc: write error on stdout\n");
        rc = 1;
    }
    return rc;
}
