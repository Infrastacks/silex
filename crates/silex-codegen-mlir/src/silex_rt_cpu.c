// Compile separately from the optimized Silex module. Both predicates are
// target-independent so tests can exercise every missing feature on any host.
#include <stdint.h>
#define BIT(n) (1u << (n))
static __attribute__((unused)) int silex_cpu_x86_64_v3_features_ok(
    uint32_t max_std, uint32_t max_ext, uint32_t l1_ecx, uint32_t l1_edx,
    uint32_t l7_ebx, uint32_t ext1_ecx, uint64_t xcr0) {
    const uint32_t ecx = BIT(0) | BIT(9) | BIT(12) | BIT(13) | BIT(19) |
                         BIT(20) | BIT(22) | BIT(23) | BIT(27) | BIT(28) | BIT(29);
    const uint32_t edx = BIT(15) | BIT(24) | BIT(25) | BIT(26);
    const uint32_t ebx = BIT(3) | BIT(5) | BIT(8);
    const uint32_t ext = BIT(0) | BIT(5);
    return max_std >= 7 && max_ext >= 0x80000001u &&
           (l1_ecx & ecx) == ecx && (l1_edx & edx) == edx &&
           (l7_ebx & ebx) == ebx && (ext1_ecx & ext) == ext &&
           (xcr0 & 6ULL) == 6ULL;
}
static __attribute__((unused)) int silex_cpu_armv8_dotprod_hwcap_ok(
    unsigned long hwcap) {
    return (hwcap & (1UL << 20)) != 0;
}

#if defined(__x86_64__) || (defined(__aarch64__) && defined(__linux__))
// Linux LP64 declarations keep cross-compilation independent of a libc sysroot.
extern long write(int, const void *, unsigned long);
extern void _exit(int) __attribute__((noreturn));
#if defined(__x86_64__)
#include <cpuid.h>
void __silex_cpu_guard_x86_64_v3(void) {
    unsigned a, b, c, d, ecx, edx, ebx, ext, lo, hi;
    unsigned max_std = __get_cpuid_max(0, 0);
    unsigned max_ext = __get_cpuid_max(0x80000000u, 0);
    if (max_std >= 7 && max_ext >= 0x80000001u) {
        __cpuid(1, a, b, ecx, edx);
        __cpuid_count(7, 0, a, ebx, c, d);
        __cpuid(0x80000001u, a, b, ext, d);
        if (ecx & BIT(27)) {
            __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
            if (silex_cpu_x86_64_v3_features_ok(max_std, max_ext, ecx, edx,
                                               ebx, ext, ((uint64_t)hi << 32) | lo))
                return;
        }
    }
    static const char msg[] = "Silex requires x86-64-v3 with OS AVX support.\n";
#else
extern unsigned long getauxval(unsigned long);
void __silex_cpu_guard_armv8_dotprod(void) {
    if (silex_cpu_armv8_dotprod_hwcap_ok(getauxval(16UL)))
        return;
    static const char msg[] = "Silex requires ARMv8 dot product support.\n";
#endif
    (void)write(2, msg, sizeof msg - 1);
    _exit(126);
}
#endif
