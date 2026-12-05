#include "../include/rr_ilrpc.h"
#include "arith.h"
#include "repair.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <pthread.h>
#if RR_N == 83
#define API(s) rr83_##s
#else
#define API(s) rr103_##s
#endif
typedef API(secret) secret;
enum { PK=(RR_N*RR_M+7)/8, CT=(RR_N*(RR_M-RANK)+7)/8, TB=81 };
static pthread_once_t once=PTHREAD_ONCE_INIT;

/* Little-endian bit stream. A padded staging array makes every access,
 * including the final coefficient of either encoding, unconditional. */
static void pack(uint8_t *out,const fe *v,int skip) {
    uint8_t buf[PK+16]={0};
    int bits=RR_M-skip;
    for(int i=0;i<RR_N;i++) {
        unsigned pos=i*bits;
        fe word=(v[i]>>skip)<<(pos%8), old;
        memcpy(&old,buf+pos/8,sizeof(old));
        word |= old;
        memcpy(buf+pos/8,&word,sizeof(word));
    }
    memcpy(out,buf,(RR_N*bits+7)/8);
    OPENSSL_cleanse(buf,sizeof(buf));
}
static unsigned unpack(fe *v,const uint8_t *in,int skip) {
    uint8_t buf[PK+16]={0};
    unsigned bits=RR_M-skip, len=(RR_N*bits+7)/8;
    memcpy(buf,in,len);
    for(unsigned i=0;i<RR_N;i++) {
        unsigned pos=i*bits;
        fe word;
        memcpy(&word,buf+pos/8,sizeof(word));
        v[i]=((word>>(pos%8))<<skip)&mask;
    }
    unsigned unused=8*len-RR_N*bits;
    return (buf[len-1]>>(8-unused))==0;
}
static int hash(uint8_t *out,size_t size,const char *label,const uint8_t *a,size_t na,const uint8_t *b,size_t nb) {
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    int ok=ctx && EVP_DigestInit_ex(ctx,EVP_shake256(),NULL) && EVP_DigestUpdate(ctx,label,strlen(label))
        && EVP_DigestUpdate(ctx,a,na) && EVP_DigestUpdate(ctx,b,nb) && EVP_DigestFinalXOF(ctx,out,size);
    EVP_MD_CTX_free(ctx);
    if(!ok) OPENSSL_cleanse(out,size);
    return ok;
}
void API(clear)(secret *sk) { OPENSSL_cleanse(sk,sizeof(*sk)); }
static void public_key(uint8_t pk[PK],secret *sk,const fe y[RR_N]) {
    fe xi[RR_N];
    ct_ring_inverse(xi,sk->x);
    fast_product(sk->h,xi,y);
    pack(pk,sk->h,0);
    OPENSSL_cleanse(xi,sizeof(xi));
}
int API(keygen)(uint8_t pk[PK],secret *sk) {
    pthread_once(&once,ct_init);
    struct { fe f[D]; uint16_t sel[2*RR_N]; uint8_t z[32]; } coins;
    if(RAND_priv_bytes((unsigned char*)&coins,sizeof(coins))!=1) {
        OPENSSL_cleanse(&coins,sizeof(coins)); API(clear)(sk); memset(pk,0,PK); return -1;
    }
    cttab f={0}, both={0};
    fe y[RR_N], nonzero=0;
    for(int j=0;j<D;j++) { sk->f[j]=coins.f[j]&mask; ct_insert(&f,sk->f[j]); }
    for(int i=0;i<RR_N;i++) {
        sk->x[i]=choose(sk->f,D,coins.sel[i]);
        y[i]=choose(sk->f,D,coins.sel[RR_N+i]);
        nonzero |= sk->x[i];
        ct_insert(&both,sk->x[i]); ct_insert(&both,y[i]);
    }
    uint64_t good=ct_eq_mask(ct_dim(&f),D)&ct_eq_mask(ct_dim(&both),D);
    good &= ~ct_eq_mask((uint64_t)nonzero|(uint64_t)(nonzero>>64),0);
    memcpy(sk->z,coins.z,32);
    public_key(pk,sk,y);
    int ok=EVP_Digest(pk,PK,sk->pkh,NULL,EVP_sha3_256(),NULL);
    OPENSSL_cleanse(&coins,sizeof(coins)); OPENSSL_cleanse(y,sizeof(y));
    OPENSSL_cleanse(&f,sizeof(f)); OPENSSL_cleanse(&both,sizeof(both));
    /* Explicitly report a failed draw, after completing the arithmetic. */
    if(!(good & (unsigned)ok)) { API(clear)(sk); memset(pk,0,PK); return -1; }
    return 0;
}
static void bits_to_basis(fe *g,const uint8_t *tb) {
    for(int i=0;i<RANK;i++) {
        g[i]=(fe)1<<i;
        for(int j=0;j<81;j++) {
            int p=i*81+j;
            g[i]|=(fe)((tb[p/8]>>(p%8))&1)<<(RANK+j);
        }
    }
}
static int encode(uint8_t ct[CT],const uint8_t tb[TB],const fe *h,const uint8_t pkh[32]) {
    uint8_t coins[RR_N];
    fe g[RANK],e[RR_N],w[RR_N];
    int ok=hash(coins,RR_N,"RR5-ILRPC/v1/coins",pkh,32,tb,TB);
    bits_to_basis(g,tb);
    for(int i=0;i<RR_N;i++) e[i]=choose(g,RANK,coins[i]);
    fast_product(w,h,e);
    for(int i=0;i<RR_N;i++) w[i]^=choose(g,RANK,(uint8_t)w[i]);
    pack(ct,w,RANK);
    OPENSSL_cleanse(g,sizeof(g)); OPENSSL_cleanse(e,sizeof(e));
    OPENSSL_cleanse(w,sizeof(w)); OPENSSL_cleanse(coins,sizeof(coins));
    return ok;
}
static int derive(uint8_t key[32],const uint8_t pkh[32],const uint8_t tb[TB],const uint8_t ct[CT]) {
    uint8_t seed[32];
    int ok=hash(seed,32,"RR5-ILRPC/v1/chart-secret",pkh,32,tb,TB);
    ok &= hash(key,32,"RR5-ILRPC/v1/key",seed,32,ct,CT);
    OPENSSL_cleanse(seed,32);
    return ok;
}
int API(encaps)(uint8_t ct[CT],uint8_t key[32],const uint8_t pk[PK]) {
    fe h[RR_N]; uint8_t tb[TB],pkh[32];
    int ok=unpack(h,pk,0) && EVP_Digest(pk,PK,pkh,NULL,EVP_sha3_256(),NULL)
        && RAND_priv_bytes(tb,TB)==1 && encode(ct,tb,h,pkh) && derive(key,pkh,tb,ct);
    OPENSSL_cleanse(tb,sizeof(tb));
    if(!ok) { memset(ct,0,CT); memset(key,0,32); return -1; }
    return 0;
}
static void recover(uint8_t tb[TB],const fe sx[RR_N],const secret *sk) {
    struct { cttab s,w; fe y[Y], prod[EQUATIONS], e[RANK], chart[RANK]; } tmp;
    ct_echelon(&tmp.s,sx,RR_N);
    ct_rref(&tmp.s);
    uint64_t ny=ct_kernel(tmp.y,Y,&tmp.s);
    for(int j=0;j<Y;j++) tmp.y[j]=tau_apply(pub.tauinv_col,tmp.y[j]);
    for(int l=0;l<D;l++) for(int j=0;j<Y;j++) tmp.prod[l*Y+j]=mul(sk->f[l],tmp.y[j]);
    unsigned u=missing(tmp.prod) & ct_eq_mask(ny,Y);
    unsigned pivot=u & (0-u);
    for(int l=0;l<D;l++) {
        fe yp=choose(tmp.prod+l*Y,Y,pivot);
        for(int j=0;j<Y;j++) tmp.prod[l*Y+j]^=yp & -(fe)((u>>j)&1);
    }
    ct_echelon(&tmp.w,tmp.prod,EQUATIONS);
    ct_rref(&tmp.w);
    ct_kernel(tmp.e,RANK,&tmp.w);
    memset(tmp.chart,0,sizeof(tmp.chart));
    for(int i=0;i<RANK;i++) {
        fe v=tau_apply(pub.tauinv_col,tmp.e[i]);
        for(int j=0;j<RANK;j++) {
            uint64_t bit=(v>>j)&1, used=(tmp.chart[j]>>j)&1;
            fe take=ct_mask128(ct_barrier(0-(bit & (used^1))));
            v ^= tmp.chart[j] & -(fe)bit;
            tmp.chart[j] |= v & take;
            v &= ~take;
        }
    }
    memset(tb,0,TB);
    for(int i=RANK-1;i>=0;i--) {
        for(int j=i+1;j<RANK;j++) tmp.chart[i]^=tmp.chart[j] & -(fe)((tmp.chart[i]>>j)&1);
        for(int j=0;j<81;j++) {
            int pos=i*81+j;
            tb[pos/8] |= (uint8_t)(((tmp.chart[i]>>(RANK+j))&1)<<(pos%8));
        }
    }
    OPENSSL_cleanse(&tmp,sizeof(tmp));
}
int API(decaps)(uint8_t key[32],const uint8_t ct[CT],const secret *sk) {
    pthread_once(&once,ct_init);
    fe c[RR_N],sx[RR_N];
    uint8_t tb[TB],re[CT],accept[32],reject[32];
    unsigned canonical=unpack(c,ct,RANK);
    fast_product(sx,sk->x,c);
    recover(tb,sx,sk);
    int ok=encode(re,tb,sk->h,sk->pkh);
    unsigned valid=canonical & (CRYPTO_memcmp(re,ct,CT)==0);
    ok &= derive(accept,sk->pkh,tb,ct);
    ok &= hash(reject,32,"RR5-ILRPC/v1/rej",sk->z,32,ct,CT);
    unsigned select=ct_barrier(0-valid);
    for(int i=0;i<32;i++) key[i]=(accept[i]&select)|(reject[i]&~select);
    OPENSSL_cleanse(sx,sizeof(sx)); OPENSSL_cleanse(tb,sizeof(tb));
    OPENSSL_cleanse(accept,32); OPENSSL_cleanse(reject,32);
    if(!ok) { memset(key,0,32); return -1; }
    return 0;
}
