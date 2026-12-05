#define _GNU_SOURCE
#include "../src/rr.c"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <sched.h>
typedef struct {uint8_t pk[PK], ct[CT], key[32]; secret sk;} sample;
static uint64_t ticks(void) {struct timespec t; clock_gettime(CLOCK_MONOTONIC_RAW,&t); return t.tv_sec*UINT64_C(1000000000)+t.tv_nsec;}
static void check(int ok) {if(!ok) {fprintf(stderr,"test invariant failed\n"); exit(1);}}
static int cmp(const void *a,const void *b) {
    uint64_t x=*(const uint64_t*)a,y=*(const uint64_t*)b;
    return (x>y)-(x<y);
}
static void fixture(sample *s,int force) {
    check(API(keygen)(s->pk,&s->sk)==0);
    if(force) {
        /* Each x coefficient annihilates the whole rounded-coordinate
         * space under lambda. This forces a real syndrome constraint
         * independently of the SHAKE output. */
        fe y[RR_N]; uint16_t sel[2*RR_N];
        check(RAND_bytes((void*)sel,sizeof(sel))==1);
        for(int j=0;j<8;j++) s->sk.f[j]=pub.tauinv_col[j];
        for(int i=0;i<RR_N;i++) {
            s->sk.x[i]=choose(s->sk.f,8,sel[i]);
            y[i]=choose(s->sk.f,D,sel[i+RR_N]);
        }
        public_key(s->pk,&s->sk,y);
        check(EVP_Digest(s->pk,PK,s->sk.pkh,NULL,EVP_sha3_256(),NULL));
    }
    check(API(encaps)(s->ct,s->key,s->pk)==0);
}
static int syndrome_rank(sample *s) {
    fe c[RR_N],sx[RR_N]; cttab t;
    unpack(c,s->ct,RANK); fast_product(sx,s->sk.x,c); ct_echelon(&t,sx,RR_N);
    return ct_dim(&t);
}
static void tamper(sample *s,unsigned kind,int index) {
    switch(kind) {
        case 0: s->ct[0]^=1U<<(index%8); break;
        case 1: memset(s->ct,0,CT); break;
        case 2: check(RAND_bytes(s->ct,CT)==1); break;
        default: s->ct[CT-1]|=128;
    }
    check(hash(s->key,32,"RR5-ILRPC/v1/rej",s->sk.z,32,s->ct,CT));
}
static int validation(int n,int forced,int invalid) {
    int wrong=0,rejected=0,rank_miss=0;
    for(int i=0;i<n+forced+invalid;i++) {
        sample s; uint8_t out[32],bad[32];
        int f=i>=n && i<n+forced;
        fixture(&s,f);
        if(f && syndrome_rank(&s)!=71) {rank_miss++; i--; continue;}
        if(i>=n+forced) tamper(&s,(i-n-forced)%4,i);
        check(API(decaps)(out,s.ct,&s.sk)==0);
        if(memcmp(s.key,out,32)) {
            check(hash(bad,32,"RR5-ILRPC/v1/rej",s.sk.z,32,s.ct,CT));
            if(!memcmp(bad,out,32)) rejected++; else wrong++;
        }
        API(clear)(&s.sk);
    }
    printf("n=%d fresh=%d forced_rank71=%d skipped_other_ranks=%d invalid=%d rejected_valid=%d other_mismatch=%d\n",
        RR_N,n,forced,rank_miss,invalid,rejected,wrong);
    return wrong||rejected;
}
static int bench(int n) {
    uint64_t (*v)[n]=calloc(4,sizeof(*v)); int bad=0;
    for(int i=-10;i<n;i++) {
        sample s; uint8_t out[32]; uint64_t t[4];
        t[0]=ticks(); int a=API(keygen)(s.pk,&s.sk); t[1]=ticks();
        int b=API(encaps)(s.ct,s.key,s.pk); t[2]=ticks();
        int c=API(decaps)(out,s.ct,&s.sk); t[3]=ticks();
        bad+=a||b||c||memcmp(out,s.key,32);
        if(i>=0) {for(int j=0;j<3;j++) v[j][i]=t[j+1]-t[j]; v[3][i]=t[3]-t[0];}
    }
    printf("%d,%d,%d,%d",RR_N,sched_getcpu(),n,bad);
    for(int i=0;i<4;i++) {qsort(v[i],n,sizeof(uint64_t),cmp); printf(",%.3f",(v[i][n/2]+v[i][(n-1)/2])/2000.);}
    puts(""); free(v); return bad!=0;
}
static int timing(int kind,int n) {
    /* Equal-size pools, same working address, balanced independently
     * shuffled blocks, untimed output checks for every measurement. */
    enum {POOL=64, BLOCK=256};
    sample (*pool)[POOL]=calloc(2,sizeof(*pool)), work;
    uint64_t *v[2]={malloc((n/2+BLOCK)*8),malloc((n/2+BLOCK)*8)};
    unsigned char order[BLOCK];
    int count[2]={0},bad=0;
    sample fixed; fixture(&fixed,0);
    for(int b=0;b<2;b++) for(int i=0;i<POOL;i++) {
        sample *s=&pool[b][i];
        do {
            if(kind==3 && b==0) {*s=fixed; check(API(encaps)(s->ct,s->key,s->pk)==0);}
            else fixture(s,b && kind==2);
        } while (b && kind==2 && syndrome_rank(s)!=71);
        if(b && kind<2) tamper(s,kind,i);
    }
    for(int i=0;i<n;i++) {
        int off=i%BLOCK;
        if(!off) {
            uint32_t rnd[BLOCK]; check(RAND_bytes((void*)rnd,sizeof(rnd))==1);
            for(int j=0;j<BLOCK;j++) order[j]=j%2;
            for(int j=BLOCK-1;j;j--) {int k=rnd[j]%(j+1); int tmp=order[k]; order[k]=order[j]; order[j]=tmp;}
        }
        int b=order[off]; work=pool[b][count[b]%POOL]; uint8_t key[32];
        uint64_t start=ticks(); int rc=API(decaps)(key,work.ct,&work.sk); uint64_t end=ticks();
        v[b][count[b]++]=end-start; bad+=rc||memcmp(key,work.key,32);
    }
    printf("profile=%d core=%d kind=%d n0=%d n1=%d bad=%d",RR_N,sched_getcpu(),kind,count[0],count[1],bad);
    for(int b=0;b<2;b++) qsort(v[b],count[b],sizeof(uint64_t),cmp);
    const double crops[]={1,.99,.90,.50};
    for(int j=0;j<4;j++) {
        int cut=(int)(fmin(count[0],count[1])*crops[j])-1;
        /* Common threshold from pooled empirical distribution. */
        uint64_t threshold=UINT64_MAX;
        if(j) {
            int x=0,y=0;
            for(int k=0;k<(int)(n*crops[j]);k++)
                threshold=(y==count[1] || (x<count[0] && v[0][x]<=v[1][y]))?v[0][x++]:v[1][y++];
        }
        double mean[2]={0},var[2]={0}; (void)cut;
        for(int b=0;b<2;b++) {
            int k=0; double m2=0;
            for(;k<count[b] && v[b][k]<=threshold;k++) {
                double delta=v[b][k]-mean[b]; mean[b]+=delta/(k+1); m2+=delta*(v[b][k]-mean[b]);
            }
            var[b]=m2/(k-1)/k;
        }
        printf(" t%.2f=%.3f",crops[j],(mean[0]-mean[1])/sqrt(var[0]+var[1]));
    }
    puts(""); free(pool);free(v[0]);free(v[1]); return bad!=0;
}
int main(int argc,char **argv) {
    if(argc==5 && !strcmp(argv[1],"check")) return validation(atoi(argv[2]),atoi(argv[3]),atoi(argv[4]));
    if(argc==3 && !strcmp(argv[1],"bench")) return bench(atoi(argv[2]));
    if(argc==4 && !strcmp(argv[1],"timing")) return timing(atoi(argv[2]),atoi(argv[3]));
    return 2;
}
