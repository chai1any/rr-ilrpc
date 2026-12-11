#ifndef RR_ILRPC_H
#define RR_ILRPC_H
/* RR-ILRPC v2 public API. Two profiles that link into the same process:
 *
 *   rr103_97_*  RR-ILRPC-103-97  (n,m,r,d) = (103,97,8,9)  PK 1,249 B  CT 1,146 B  static-key, CT-3 repair
 *   rr97_89_*   RR-ILRPC-97-89   (n,m,r,d) = (97,89,8,9)   PK 1,080 B  CT   983 B  ephemeral,  CT-2 repair
 *
 * Return conventions:
 *   *_keygen          0 on success; -1 on entropy/provider failure (it retries rank-deficient draws
 *                     internally, up to 8 fresh seeds).
 *   *_keygen_derand   0 on success; -1 on provider failure or when the seed derives a rank-deficient
 *                     key (probability below 2^-80; retry with a fresh seed).
 *   *_encaps, *_encaps_derand
 *                     0 on success; -1 on entropy/provider failure or a malformed (non-canonical)
 *                     public key.
 *   *_decaps          0 for every ciphertext of the fixed length if the provider succeeds; invalid
 *                     ciphertexts yield the implicit-rejection key SHAKE256(label || "rej" || z || ct).
 *                     -1 only on provider failure.
 *   *_clear           void; wipes a secret struct. Secret structs must be wiped with *_clear().
 *
 * *_keygen_derand / *_encaps_derand take the caller's randomness explicitly and exist for
 * known-answer tests. Production callers should use *_keygen / *_encaps. */
#include <stdint.h>

#define RR103_97_PUBLICKEYBYTES 1249
#define RR103_97_CIPHERTEXTBYTES 1146
#define RR103_97_ENCAPSCOINBYTES 89 /* 712-bit chart secret */
#define RR97_89_PUBLICKEYBYTES 1080
#define RR97_89_CIPHERTEXTBYTES 983
#define RR97_89_ENCAPSCOINBYTES 81 /* 648-bit chart secret */
#define RR_KEYGENSEEDBYTES 128     /* 64-byte structure seed || 64-byte rejection secret z */
#define RR_SHAREDKEYBYTES 32

#define RR_API(p, n, pkbytes, ctbytes, coinbytes)                                                    \
    typedef struct {                                                                               \
        __uint128_t x[n], f[9], h[n];                                                              \
        uint8_t pkh[32], z[64];                                                                    \
    } p##_secret;                                                                                  \
    int p##_keygen(uint8_t pk[pkbytes], p##_secret *sk);                                           \
    int p##_encaps(uint8_t ct[ctbytes], uint8_t key[32], const uint8_t pk[pkbytes]);               \
    int p##_decaps(uint8_t key[32], const uint8_t ct[ctbytes], const p##_secret *sk);              \
    int p##_keygen_derand(uint8_t pk[pkbytes], p##_secret *sk, const uint8_t seed[RR_KEYGENSEEDBYTES]); \
    int p##_encaps_derand(uint8_t ct[ctbytes], uint8_t key[32], const uint8_t pk[pkbytes],         \
                          const uint8_t coins[coinbytes]);                                         \
    void p##_clear(p##_secret *sk)

RR_API(rr103_97, 103, RR103_97_PUBLICKEYBYTES, RR103_97_CIPHERTEXTBYTES, RR103_97_ENCAPSCOINBYTES);
RR_API(rr97_89, 97, RR97_89_PUBLICKEYBYTES, RR97_89_CIPHERTEXTBYTES, RR97_89_ENCAPSCOINBYTES);
#undef RR_API
#endif
