/* CT-1 comparison decoder (v1): one rank-one scan over all 511 w in F_2^9. Built only with RR_DEPTH=1. */
/* L(a)_{lj} = lambda(a f_l y_j). For a codimension-one defect, each
 * a in E maps to w tensor u, where u is the missing coset in S-dual
 * coordinates. Search all 511 w in eight parallel lanes. */
enum { Y = RR_Y, EQUATIONS = D * Y, WORDS = (EQUATIONS+63)/64 };
typedef struct { uint64_t v[WORDS]; } syndrome_bits;
static void quotient(syndrome_bits image[EQUATIONS], const fe products[EQUATIONS]) {
    syndrome_bits pivot[EQUATIONS] = {0};
    for (int c = 0; c < RR_M; ++c) {
        syndrome_bits row = {0};
        for (int j = 0; j < EQUATIONS; ++j)
            row.v[j/64] |= (uint64_t)((products[j] >> c) & 1) << (j%64);
        for (int j = 0; j < EQUATIONS; ++j) {
            uint64_t bit = (row.v[j/64] >> (j%64)) & 1;
            uint64_t used = (pivot[j].v[j/64] >> (j%64)) & 1;
            uint64_t take = ct_barrier(0 - (bit & (used ^ 1)));
            for (int k = j/64; k < WORDS; ++k) {
                row.v[k] ^= pivot[j].v[k] & (0-bit);
                pivot[j].v[k] |= row.v[k] & take;
                row.v[k] &= ~take;
            }
        }
    }
    /* Reduce every unit vector modulo im L. Substitution in descending
     * index order makes all the required unit images already available. */
    for (int j = EQUATIONS-1; j >= 0; --j) {
        syndrome_bits row = {0};
        uint64_t used = pivot[j].v[j/64] >> (j%64) & 1;
        row.v[j/64] = (used ^ 1) << (j%64);
        for (int i = j+1; i < EQUATIONS; ++i) {
            uint64_t m = 0 - (pivot[j].v[i/64] >> (i%64) & 1);
            for (int k = i/64; k < WORDS; ++k) row.v[k] ^= image[i].v[k] & m;
        }
        image[j] = row;
    }
    OPENSSL_cleanse(pivot, sizeof(pivot));
}
typedef uint64_t lanes __attribute__((vector_size(64)));
static inline lanes broadcast(uint64_t value) { return (lanes){0} + value; }
static unsigned missing(const fe products[EQUATIONS]) {
    syndrome_bits image[EQUATIONS];
    quotient(image,products);
    lanes blocks[Y][WORDS], rows[Y][WORDS], tags[Y];
    const lanes index = {0,1,2,3,4,5,6,7};
    for (int i=0;i<Y;i++) for(int k=0;k<WORDS;k++) {
        lanes v = {0};
        for(int l=0;l<3;l++) v ^= (0-((index>>l)&1)) & image[l*Y+i].v[k];
        blocks[i][k] = v;
    }
    lanes votes[Y] = {0}, hits = {0};
    for(unsigned block=0;block<64;block++) {
        /* Gray traversal changes one of the six upper bits at a time. */
        if(block) {
            int l=3+__builtin_ctz(block);
            for(int i=0;i<Y;i++) for(int k=0;k<WORDS;k++)
                blocks[i][k] ^= image[l*Y+i].v[k];
        }
        memcpy(rows,blocks,sizeof(rows));
        for(int i=0;i<Y;i++) tags[i]=broadcast(UINT64_C(1)<<i);
        lanes result={0};
        for(int i=0;i<Y;i++) {
            lanes free_word=broadcast(UINT64_MAX), pivot[WORDS];
            for(int k=0;k<WORDS;k++) {
                lanes v=rows[i][k];
                pivot[k]=(v & (0-v)) & free_word;
                free_word &= (lanes)(v==0);
            }
            result |= tags[i] & free_word & (lanes)(result==0);
            for(int j=i+1;j<Y;j++) {
                lanes bit={0};
                for(int k=0;k<WORDS;k++) bit |= rows[j][k] & pivot[k];
                lanes use=(lanes)(bit!=0);
                for(int k=0;k<WORDS;k++) rows[j][k] ^= rows[i][k] & use;
                tags[j] ^= tags[i] & use;
            }
        }
        if(!block) result &= (lanes)(index!=0);
        hits -= (lanes)(result!=0);
        for(int i=0;i<Y;i++) votes[i]+=(result>>i)&1;
    }
    unsigned count=(unsigned)_mm512_reduce_add_epi64((__m512i)hits), u=0;
    for(int i=0;i<Y;i++)
        u |= (unsigned)(2*_mm512_reduce_add_epi64((__m512i)votes[i])>count)<<i;
    OPENSSL_cleanse(image,sizeof(image));
    OPENSSL_cleanse(blocks,sizeof(blocks));
    OPENSSL_cleanse(rows,sizeof(rows));
    OPENSSL_cleanse(tags,sizeof(tags));
    OPENSSL_cleanse(votes,sizeof(votes));
    return u;
}
