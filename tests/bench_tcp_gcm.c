/* Live loopback TCP key exchange + AES-256-GCM records: RR-ILRPC v2 profiles vs OpenSSL ML-KEM-1024.
 *
 *   bench_tcp_gcm <runs> <exchanges_per_run> <server_cpu> <client_cpu>
 *
 * One TCP connection (127.0.0.1, TCP_NODELAY) per (run, scheme); schemes interleaved in rotating order
 * inside every run. One exchange, timed on the client from its request byte to the final ack:
 *   client -> server  1-byte request
 *   server: KeyGen, send PK
 *   client: Encaps(PK), send CT
 *   server: Decaps(CT), send AES-256-GCM record (12 B IV || 64 B payload || 16 B tag) under the shared key
 *   client: decrypt + verify, send its own GCM record
 *   server: decrypt + verify, send 1-byte ack
 * Wire bytes are counted from send() return values on both sides. */
#define _GNU_SOURCE
#include "../include/rr_ilrpc.h"
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { RR103, RR97, MLKEM, NS };
static const char *NAME[NS] = {"RR-ILRPC-103-97", "RR-ILRPC-97-89", "ML-KEM-1024"};
static const size_t PKL[NS] = {1249, 1080, 1568}, CTL[NS] = {1146, 983, 1568};
enum { PAY = 64, REC = 12 + PAY + 16 };

static void die(const char *m) {
    fprintf(stderr, "fatal: %s\n", m);
    exit(1);
}
static uint64_t ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC_RAW, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}
static size_t wire; /* bytes sent by both sides in the current exchange (server and client alternate) */
static void tx(int fd, const void *b, size_t n) {
    const uint8_t *p = b;
    for (size_t left = n; left;) {
        ssize_t k = send(fd, p, left, 0);
        if (k <= 0)
            die("send");
        p += k;
        left -= (size_t)k;
    }
    __atomic_add_fetch(&wire, n, __ATOMIC_RELAXED);
}
static void rx(int fd, void *b, size_t n) {
    uint8_t *p = b;
    for (size_t left = n; left;) {
        ssize_t k = recv(fd, p, left, 0);
        if (k <= 0)
            die("recv");
        p += k;
        left -= (size_t)k;
    }
}
static void seal(const uint8_t key[32], const uint8_t *pt, uint8_t rec[REC]) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int len;
    if (RAND_bytes(rec, 12) != 1 || !c || !EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, rec) ||
        !EVP_EncryptUpdate(c, rec + 12, &len, pt, PAY) || !EVP_EncryptFinal_ex(c, rec + 12 + len, &len) ||
        !EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, rec + 12 + PAY))
        die("gcm seal");
    EVP_CIPHER_CTX_free(c);
}
static void open_(const uint8_t key[32], const uint8_t rec[REC], uint8_t *pt) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int len;
    if (!c || !EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, rec) ||
        !EVP_DecryptUpdate(c, pt, &len, rec + 12, PAY) ||
        !EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)(rec + 12 + PAY)) ||
        EVP_DecryptFinal_ex(c, pt + len, &len) <= 0)
        die("gcm open: authentication failed (shared keys differ)");
    EVP_CIPHER_CTX_free(c);
}
static void pin(int cpu) {
    cpu_set_t s;
    CPU_ZERO(&s);
    CPU_SET(cpu, &s);
    pthread_setaffinity_np(pthread_self(), sizeof(s), &s);
}

typedef struct {
    int lfd, scheme, n, cpu;
} srv;
static void *server(void *arg) {
    srv *a = arg;
    pin(a->cpu);
    int fd = accept(a->lfd, NULL, NULL), one = 1;
    if (fd < 0)
        die("accept");
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    uint8_t pk[1600], ct[1600], key[32], rec[REC], pt[PAY], req;
    for (int i = 0; i < a->n; i++) {
        rx(fd, &req, 1);
        rr103_97_secret s1;
        rr97_89_secret s2;
        EVP_PKEY *ml = NULL;
        size_t pkl = 0, kl = 32;
        if (a->scheme == RR103) {
            if (rr103_97_keygen(pk, &s1)) die("keygen");
        } else if (a->scheme == RR97) {
            if (rr97_89_keygen(pk, &s2)) die("keygen");
        } else {
            EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
            if (!c || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_generate(c, &ml) <= 0 ||
                EVP_PKEY_get_octet_string_param(ml, OSSL_PKEY_PARAM_PUB_KEY, pk, sizeof(pk), &pkl) <= 0)
                die("ml-kem keygen");
            EVP_PKEY_CTX_free(c);
        }
        tx(fd, pk, PKL[a->scheme]);
        rx(fd, ct, CTL[a->scheme]);
        if (a->scheme == RR103) {
            if (rr103_97_decaps(key, ct, &s1)) die("decaps");
            rr103_97_clear(&s1);
        } else if (a->scheme == RR97) {
            if (rr97_89_decaps(key, ct, &s2)) die("decaps");
            rr97_89_clear(&s2);
        } else {
            EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, ml, NULL);
            if (!c || EVP_PKEY_decapsulate_init(c, NULL) <= 0 || EVP_PKEY_decapsulate(c, key, &kl, ct, 1568) <= 0)
                die("ml-kem decaps");
            EVP_PKEY_CTX_free(c);
            EVP_PKEY_free(ml);
        }
        memset(pt, 'S', PAY);
        seal(key, pt, rec);
        tx(fd, rec, REC);
        rx(fd, rec, REC);
        open_(key, rec, pt);
        if (pt[0] != 'C')
            die("payload");
        tx(fd, "A", 1);
    }
    close(fd);
    return NULL;
}
static int cmpu(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}
static double run_one(int scheme, int n, int scpu, size_t *bytes) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in ad = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = 0};
    socklen_t al = sizeof(ad);
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(lfd, (struct sockaddr *)&ad, sizeof(ad)) || listen(lfd, 1) || getsockname(lfd, (struct sockaddr *)&ad, &al))
        die("listen");
    srv a = {.lfd = lfd, .scheme = scheme, .n = n + n / 10, .cpu = scpu}; /* includes warm-up */
    pthread_t t;
    pthread_create(&t, NULL, server, &a);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(fd, (struct sockaddr *)&ad, sizeof(ad)))
        die("connect");
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    uint64_t *v = malloc(sizeof(uint64_t) * n);
    uint8_t pk[1600], ct[1600], key[32], rec[REC], pt[PAY], ack;
    for (int i = -n / 10; i < n; i++) { /* first 10% (extra exchanges) warm up */
        const int real = i >= 0;
        __atomic_store_n(&wire, 0, __ATOMIC_RELAXED);
        uint64_t t0 = ns();
        tx(fd, "R", 1);
        rx(fd, pk, PKL[scheme]);
        if (scheme == RR103) {
            if (rr103_97_encaps(ct, key, pk)) die("encaps");
        } else if (scheme == RR97) {
            if (rr97_89_encaps(ct, key, pk)) die("encaps");
        } else {
            EVP_PKEY *peer = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-1024", NULL, pk, 1568);
            EVP_PKEY_CTX *c = peer ? EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL) : NULL;
            size_t ctl = 1568, kl = 32;
            if (!c || EVP_PKEY_encapsulate_init(c, NULL) <= 0 || EVP_PKEY_encapsulate(c, ct, &ctl, key, &kl) <= 0)
                die("ml-kem encaps");
            EVP_PKEY_CTX_free(c);
            EVP_PKEY_free(peer);
        }
        tx(fd, ct, CTL[scheme]);
        rx(fd, rec, REC);
        open_(key, rec, pt);
        if (pt[0] != 'S')
            die("payload");
        memset(pt, 'C', PAY);
        seal(key, pt, rec);
        tx(fd, rec, REC);
        rx(fd, &ack, 1);
        uint64_t t1 = ns();
        if (real)
            v[i] = t1 - t0;
        *bytes = __atomic_load_n(&wire, __ATOMIC_RELAXED);
    }
    close(fd);
    pthread_join(t, NULL);
    close(lfd);
    qsort(v, n, sizeof(uint64_t), cmpu);
    double med = (v[n / 2] + v[(n - 1) / 2]) / 2000.0;
    free(v);
    return med;
}
int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: bench_tcp_gcm <runs> <exchanges_per_run> <server_cpu> <client_cpu>\n");
        return 2;
    }
    int runs = atoi(argv[1]), n = atoi(argv[2]), scpu = atoi(argv[3]), ccpu = atoi(argv[4]);
    pin(ccpu);
    printf("# %s | loopback TCP_NODELAY | server cpu %d, client cpu %d | runs=%d exchanges/run=%d (+10%% warm-up)\n",
           OpenSSL_version(OPENSSL_VERSION), scpu, ccpu, runs, n);
    double med[NS][64];
    size_t bytes[NS];
    for (int r = 0; r < runs; r++)
        for (int q = 0; q < NS; q++) {
            int s = (q + r) % NS;
            med[s][r] = run_one(s, n, scpu, &bytes[s]);
            printf("run=%d scheme=%s median_rtt_us=%.2f wire_bytes=%zu\n", r, NAME[s], med[s][r], bytes[s]);
            fflush(stdout);
        }
    printf("\n| Scheme | KEM wire (PK+CT) | Total wire / exchange | Live TCP+GCM RTT µs: median (min–max of %d run medians) |\n|---|---:|---:|---:|\n",
           runs);
    for (int s = 0; s < NS; s++) {
        double x[64];
        memcpy(x, med[s], sizeof(double) * runs);
        for (int a = 0; a < runs; a++)
            for (int b = a + 1; b < runs; b++)
                if (x[b] < x[a]) {
                    double t = x[a];
                    x[a] = x[b];
                    x[b] = t;
                }
        printf("| %s | %zu B | %zu B | %.1f (%.1f–%.1f) |\n", NAME[s], PKL[s] + CTL[s], bytes[s],
               runs % 2 ? x[runs / 2] : (x[runs / 2 - 1] + x[runs / 2]) / 2, x[0], x[runs - 1]);
    }
    return 0;
}
