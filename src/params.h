/* Profile selection. rr.c is compiled once per profile; all internals are static,
 * so both profiles link into one process through their prefixed public API. */
#ifndef RR_PARAMS_H
#define RR_PARAMS_H
#ifndef RR_PROFILE
#error "define RR_PROFILE=10397 or RR_PROFILE=9789"
#endif
#if RR_PROFILE == 10397
/* RR-ILRPC-103-97: K = F_2[X]/(X^103+X^9+1), F_2^97 = F_2[z]/(z^97+z^6+1). */
#define RR_N 103
#define RR_NTAP 9
#define RR_M 97
#define RR_MTAP 6
#define RR_DEPTH 3 /* repaired syndrome defects 0..3 (CT-3) */
#define RR_LABEL "RR-ILRPC-103-97/v2/"
#define API(s) rr103_97_##s
#elif RR_PROFILE == 9789
/* RR-ILRPC-97-89: K = F_2[X]/(X^97+X^6+1), F_2^89 = F_2[z]/(z^89+z^38+1). */
#define RR_N 97
#define RR_NTAP 6
#define RR_M 89
#define RR_MTAP 38
#ifndef RR_DEPTH
#define RR_DEPTH 2 /* CT-2; build with -DRR_DEPTH=1 for the CT-1 comparison decoder */
#endif
#define RR_LABEL "RR-ILRPC-97-89/v2/"
#define API(s) rr97_89_##s
#else
#error "unsupported RR_PROFILE"
#endif
#define RR_YBASE (RR_M - 72) /* dim (F E)^perp when dim F E = r d = 72 */
#define RR_Y (RR_YBASE + RR_DEPTH)
#endif
