#ifndef RR6_H
#define RR6_H
#include <stdint.h>
/* Fixed-size buffers. Both profiles link into the same process. Returns -1
 * on entropy/provider failure or malformed public key. Decapsulation returns
 * 0 for every ciphertext of the required length if the provider succeeds. */
#define RR_API(n,pkbytes,ctbytes) \
typedef struct { __uint128_t x[n], f[9], h[n]; uint8_t pkh[32], z[32]; } rr##n##_secret; \
int rr##n##_keygen(uint8_t pk[pkbytes], rr##n##_secret *sk); \
int rr##n##_encaps(uint8_t ct[ctbytes], uint8_t key[32], const uint8_t pk[pkbytes]); \
int rr##n##_decaps(uint8_t key[32], const uint8_t ct[ctbytes], const rr##n##_secret *sk); \
void rr##n##_clear(rr##n##_secret *sk)
RR_API(83,924,841);
RR_API(103,1146,1043);
#undef RR_API
#endif
