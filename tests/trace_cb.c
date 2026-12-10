/* Uninstrumented coverage callback for trace_v2: FNV-1a over the sequence of basic-block PCs, taken
 * relative to this function so that hashes are reproducible across runs despite ASLR. */
#include <stdint.h>
uint64_t rr_trace_hash, rr_trace_count;
int rr_trace_on;
void __sanitizer_cov_trace_pc(void) {
    if (rr_trace_on) {
        uint64_t pc = (uint64_t)((uintptr_t)__builtin_return_address(0) - (uintptr_t)&__sanitizer_cov_trace_pc);
        for (int i = 0; i < 8; i++)
            rr_trace_hash = (rr_trace_hash ^ ((pc >> (8 * i)) & 0xff)) * 0x100000001b3ULL;
        rr_trace_count++;
    }
}
