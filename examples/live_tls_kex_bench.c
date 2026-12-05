/* Live loopback TCP (127.0.0.1) Post-Quantum KEM + AES-256-GCM Handshake Benchmark:
 * Compares OpenSSL 3.5.9 ML-KEM-1024 (3,136 B) vs RR-ILRPC-83-89 (1,765 B, -43.7%)
 * and RR-ILRPC-103-89 (2,189 B, -30.2%) over real TCP sockets with real encrypted records.
 */
#define _GNU_SOURCE
#include "../include/rr_ilrpc.h"
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC_RAW, &t);
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}

static int send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n <= 0) return -1;
        p += n; len -= (size_t)n;
    }
    return 0;
}

static int recv_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    while (len > 0) {
        ssize_t n = recv(fd, p, len, 0);
        if (n <= 0) return -1;
        p += n; len -= (size_t)n;
    }
    return 0;
}

static int aead_encrypt(const uint8_t key[32], const uint8_t iv[12],
                        const uint8_t *pt, size_t pt_len, uint8_t *ct, uint8_t tag[16]) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, ok = ctx
        && EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv)
        && EVP_EncryptUpdate(ctx, ct, &len, pt, (int)pt_len)
        && EVP_EncryptFinal_ex(ctx, ct + len, &len)
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int aead_decrypt(const uint8_t key[32], const uint8_t iv[12],
                        const uint8_t *ct, size_t ct_len, const uint8_t tag[16], uint8_t *pt) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, ok = ctx
        && EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv)
        && EVP_DecryptUpdate(ctx, pt, &len, ct, (int)ct_len)
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag)
        && EVP_DecryptFinal_ex(ctx, pt + len, &len);
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}

enum { MODE_MLKEM1024 = 0, MODE_RR83 = 1, MODE_RR103 = 2 };

typedef struct {
    int listen_fd;
    int mode;
    int iters;
    size_t wire_pk;
    size_t wire_ct;
    int ok_count;
} server_args;

static void *server_thread(void *arg) {
    server_args *sa = (server_args *)arg;
    const uint8_t iv[12] = {1,2,3,4,5,6,7,8,9,10,11,12};
    const char *msg = "RR-ILRPC live authenticated handshake payload";
    const size_t msg_len = strlen(msg);
    uint8_t pk[2048], ct[2048], key[32], rec_ct[128], rec_pt[128], tag[16];

    for (int i = 0; i < sa->iters; i++) {
        int cfd = accept(sa->listen_fd, NULL, NULL);
        if (cfd < 0) break;
        int one = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

        if (sa->mode == MODE_MLKEM1024) {
            EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
            EVP_PKEY *pkey = NULL;
            size_t pklen = sizeof(pk), ctlen = 1568, klen = 32;
            if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_generate(kctx, &pkey) <= 0) abort();
            if (EVP_PKEY_get_octet_string_param(pkey, "pub", pk, sizeof(pk), &pklen) <= 0) abort();
            sa->wire_pk = pklen;
            if (send_all(cfd, pk, pklen) != 0) abort();
            if (recv_all(cfd, ct, ctlen) != 0) abort();
            sa->wire_ct = ctlen;
            EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(pkey, NULL);
            if (!dctx || EVP_PKEY_decapsulate_init(dctx, NULL) <= 0 ||
                EVP_PKEY_decapsulate(dctx, key, &klen, ct, ctlen) <= 0) abort();
            EVP_PKEY_CTX_free(dctx);
            EVP_PKEY_free(pkey);
            EVP_PKEY_CTX_free(kctx);
        } else if (sa->mode == MODE_RR83) {
            rr83_secret sk;
            if (rr83_keygen(pk, &sk) != 0) abort();
            sa->wire_pk = 924; sa->wire_ct = 841;
            if (send_all(cfd, pk, 924) != 0) abort();
            if (recv_all(cfd, ct, 841) != 0) abort();
            if (rr83_decaps(key, ct, &sk) != 0) abort();
            rr83_clear(&sk);
        } else {
            rr103_secret sk;
            if (rr103_keygen(pk, &sk) != 0) abort();
            sa->wire_pk = 1146; sa->wire_ct = 1043;
            if (send_all(cfd, pk, 1146) != 0) abort();
            if (recv_all(cfd, ct, 1043) != 0) abort();
            if (rr103_decaps(key, ct, &sk) != 0) abort();
            rr103_clear(&sk);
        }

        if (recv_all(cfd, rec_ct, msg_len) != 0 || recv_all(cfd, tag, 16) != 0) abort();
        if (aead_decrypt(key, iv, rec_ct, msg_len, tag, rec_pt) != 0) abort();
        if (memcmp(rec_pt, msg, msg_len) != 0) abort();
        if (send_all(cfd, "OK", 2) != 0) abort();
        sa->ok_count++;
        close(cfd);
    }
    return NULL;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void run_mode(const char *name, int mode, int iters) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 16) != 0) abort();
    socklen_t alen = sizeof(addr);
    getsockname(lfd, (struct sockaddr *)&addr, &alen);

    server_args sa = { .listen_fd = lfd, .mode = mode, .iters = iters };
    pthread_t th;
    pthread_create(&th, NULL, server_thread, &sa);

    const uint8_t iv[12] = {1,2,3,4,5,6,7,8,9,10,11,12};
    const char *msg = "RR-ILRPC live authenticated handshake payload";
    const size_t msg_len = strlen(msg);
    uint8_t pk[2048], ct[2048], key[32], rec_ct[128], tag[16], ack[2];
    uint64_t *rtts = calloc((size_t)iters, sizeof(uint64_t));

    for (int i = 0; i < iters; i++) {
        uint64_t t0 = now_ns();
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) abort();

        if (mode == MODE_MLKEM1024) {
            if (recv_all(fd, pk, 1568) != 0) abort();
            EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-1024", NULL, pk, 1568);
            if (!pkey) abort();
            EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new(pkey, NULL);
            size_t ctlen = sizeof(ct), klen = 32;
            if (!ectx || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0 ||
                EVP_PKEY_encapsulate(ectx, ct, &ctlen, key, &klen) <= 0) abort();
            EVP_PKEY_CTX_free(ectx);
            EVP_PKEY_free(pkey);
            if (send_all(fd, ct, ctlen) != 0) abort();
        } else if (mode == MODE_RR83) {
            if (recv_all(fd, pk, 924) != 0) abort();
            if (rr83_encaps(ct, key, pk) != 0) abort();
            if (send_all(fd, ct, 841) != 0) abort();
        } else {
            if (recv_all(fd, pk, 1146) != 0) abort();
            if (rr103_encaps(ct, key, pk) != 0) abort();
            if (send_all(fd, ct, 1043) != 0) abort();
        }

        if (aead_encrypt(key, iv, (const uint8_t *)msg, msg_len, rec_ct, tag) != 0) abort();
        if (send_all(fd, rec_ct, msg_len) != 0 || send_all(fd, tag, 16) != 0) abort();
        if (recv_all(fd, ack, 2) != 0 || memcmp(ack, "OK", 2) != 0) abort();
        close(fd);
        rtts[i] = now_ns() - t0;
    }

    pthread_join(th, NULL);
    close(lfd);
    qsort(rtts, (size_t)iters, sizeof(uint64_t), cmp_u64);
    double med_us = (double)rtts[iters / 2] / 1000.0;
    double p95_us = (double)rtts[(iters * 95) / 100] / 1000.0;
    size_t tot = sa.wire_pk + sa.wire_ct;
    double delta_pct = (1.0 - (double)tot / 3136.0) * 100.0;
    printf("%-18s | PK=%4zu B | CT=%4zu B | KEM wire=%4zu B (%+5.1f%%) | live TCP+GCM median=%6.1f us (p95=%6.1f us) | %d/%d PASS\n",
           name, sa.wire_pk, sa.wire_ct, tot, -delta_pct, med_us, p95_us, sa.ok_count, iters);
    free(rtts);
}

int main(int argc, char **argv) {
    int iters = argc > 1 ? atoi(argv[1]) : 200;
    printf("=== Live Loopback TCP (127.0.0.1) Category-5 KEM + AES-256-GCM Handshake (%d handshakes each) ===\n", iters);
    run_mode("ML-KEM-1024", MODE_MLKEM1024, iters);
    run_mode("RR-ILRPC-83-89", MODE_RR83, iters);
    run_mode("RR-ILRPC-103-89", MODE_RR103, iters);
    return 0;
}
