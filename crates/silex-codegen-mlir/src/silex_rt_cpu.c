// Compile separately from the optimized Silex module. The predicates are
// target-independent so tests can exercise every missing feature on any host.
#include <stdint.h>
#define BIT(n) (1u << (n))
static int v3_leaf1_ok(uint32_t l1_ecx, uint32_t l1_edx) {
    const uint32_t ecx = BIT(0) | BIT(9) | BIT(12) | BIT(13) | BIT(19) |
                         BIT(20) | BIT(22) | BIT(23) | BIT(27) | BIT(28) | BIT(29);
    const uint32_t edx = BIT(15) | BIT(24) | BIT(25) | BIT(26);
    return (l1_ecx & ecx) == ecx && (l1_edx & edx) == edx;
}
static int v3_ext1_ok(uint32_t ext1_ecx) {
    const uint32_t ext = BIT(0) | BIT(5);
    return (ext1_ecx & ext) == ext;
}
static __attribute__((unused)) int silex_cpu_x86_64_v3_features_ok(
    uint32_t max_std, uint32_t max_ext, uint32_t l1_ecx, uint32_t l1_edx,
    uint32_t l7_ebx, uint32_t ext1_ecx, uint64_t xcr0) {
    const uint32_t ebx = BIT(3) | BIT(5) | BIT(8);
    return max_std >= 7 && max_ext >= 0x80000001u &&
           v3_leaf1_ok(l1_ecx, l1_edx) && (l7_ebx & ebx) == ebx &&
           v3_ext1_ok(ext1_ecx) && (xcr0 & 6ULL) == 6ULL;
}
static __attribute__((unused)) int silex_cpu_armv8_dotprod_hwcap_ok(
    unsigned long hwcap) {
    return (hwcap & (1UL << 20)) != 0;
}

static __attribute__((unused)) int silex_cpu_x86_64_vnni_int8_features_ok(
    uint32_t max_std, uint32_t max_ext, uint32_t l1_ecx, uint32_t l1_edx,
    uint32_t l7_0_eax, uint32_t l7_0_ebx, uint32_t l7_1_edx,
    uint32_t ext1_ecx, uint64_t xcr0) {
    return silex_cpu_x86_64_v3_features_ok(max_std, max_ext, l1_ecx, l1_edx,
                                           l7_0_ebx, ext1_ecx, xcr0) &&
           l7_0_eax >= 1 && (l7_1_edx & BIT(4)) != 0;
}

typedef struct { unsigned eax, ebx, ecx, edx; } silex_cpuid_regs;

#define AVX512_XCR0 0xE6ULL
static __attribute__((unused)) int silex_cpu_x86_64_avx512_vnni_features_ok(
    uint32_t max_std, uint32_t max_ext, uint32_t l1_ecx, uint32_t l1_edx,
    uint32_t l7_ebx, uint32_t l7_ecx, uint32_t ext1_ecx, uint64_t xcr0) {
    const uint32_t ebx = BIT(16) | BIT(17) | BIT(30) | BIT(31);
    return silex_cpu_x86_64_v3_features_ok(max_std, max_ext, l1_ecx, l1_edx,
                                           l7_ebx, ext1_ecx, xcr0) &&
           (l7_ebx & ebx) == ebx && (l7_ecx & BIT(11)) != 0 &&
           (xcr0 & AVX512_XCR0) == AVX512_XCR0;
}

static __attribute__((unused)) int silex_cpu_avx512_vnni_probe(
    silex_cpuid_regs (*query)(unsigned, unsigned), uint64_t (*read_xcr0)(void)) {
    const unsigned max_std = query(0, 0).eax;
    if (max_std < 7)
        return 0;
    const unsigned max_ext = query(0x80000000u, 0).eax;
    if (max_ext < 0x80000001u)
        return 0;
    const unsigned ext = query(0x80000001u, 0).ecx;
    if (!v3_ext1_ok(ext))
        return 0;
    const silex_cpuid_regs l1 = query(1, 0);
    if (!v3_leaf1_ok(l1.ecx, l1.edx))
        return 0;
    const silex_cpuid_regs l7 = query(7, 0);
    // Check CPUID alone by supplying the required state mask. Only after
    // all features (including OSXSAVE) pass is XGETBV safe to execute.
    if (!silex_cpu_x86_64_avx512_vnni_features_ok(
            max_std, max_ext, l1.ecx, l1.edx, l7.ebx, l7.ecx, ext, AVX512_XCR0))
        return 0;
    return (read_xcr0() & AVX512_XCR0) == AVX512_XCR0;
}

static __attribute__((unused)) int silex_cpu_vnni_probe(
    silex_cpuid_regs (*query)(unsigned, unsigned), uint64_t (*read_xcr0)(void)) {
    unsigned max_std = query(0, 0).eax;
    unsigned max_ext = query(0x80000000u, 0).eax;
    if (max_std < 7 || max_ext < 0x80000001u)
        return 0;
    const silex_cpuid_regs l1 = query(1, 0);
    const unsigned l1_ecx = l1.ecx, l1_edx = l1.edx;
    if (!(l1_ecx & BIT(27)))
        return 0;
    const uint64_t xcr0 = read_xcr0();
    const silex_cpuid_regs l7 = query(7, 0);
    const unsigned l7_0_eax = l7.eax, l7_0_ebx = l7.ebx;
    if (l7_0_eax < 1)
        return 0;
    const unsigned l7_1_edx = query(7, 1).edx;
    const unsigned ext1_ecx = query(0x80000001u, 0).ecx;
    return silex_cpu_x86_64_vnni_int8_features_ok(
        max_std, max_ext, l1_ecx, l1_edx, l7_0_eax, l7_0_ebx, l7_1_edx,
        ext1_ecx, xcr0);
}

// Linux LP64 declarations keep cross-compilation independent of a libc sysroot.
extern long write(int, const void *, unsigned long);
extern void _exit(int) __attribute__((noreturn));
#if defined(SILEX_CPU_GUARD_X86_64_VNNI_INT8) || defined(SILEX_CPU_GUARD_X86_64_AVX512_VNNI)
#include <cpuid.h>
static silex_cpuid_regs cpu_query(unsigned leaf, unsigned subleaf) {
    silex_cpuid_regs r;
    __cpuid_count(leaf, subleaf, r.eax, r.ebx, r.ecx, r.edx);
    return r;
}
static uint64_t cpu_xcr0(void) {
    unsigned lo, hi;
    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    return ((uint64_t)hi << 32) | lo;
}
#endif

#ifdef SILEX_CPU_GUARD_X86_64_AVX512_VNNI
static const char avx512_vnni_msg[] = "Silex requires x86-64-v3 with AVX-512 VNNI and OS AVX-512 support.\n";
void __silex_cpu_guard_x86_64_avx512_vnni(void) {
    if (silex_cpu_avx512_vnni_probe(cpu_query, cpu_xcr0))
        return;
    (void)write(2, avx512_vnni_msg, sizeof avx512_vnni_msg - 1);
    _exit(126);
}
#endif

#ifdef SILEX_CPU_GUARD_X86_64_VNNI_INT8
static const char x86_64_vnni_int8_msg[] = "Silex requires x86-64-v3 with AVX-VNNI-INT8 and OS AVX support.\n";
void __silex_cpu_guard_x86_64_vnni_int8(void) {
    if (silex_cpu_vnni_probe(cpu_query, cpu_xcr0))
        return;
    (void)write(2, x86_64_vnni_int8_msg, sizeof x86_64_vnni_int8_msg - 1);
    _exit(126);
}
#endif

#ifdef SILEX_CPU_GUARD_X86_64_V3
#include <cpuid.h>
static const char x86_64_v3_msg[] = "Silex requires x86-64-v3 with OS AVX support.\n";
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
    (void)write(2, x86_64_v3_msg, sizeof x86_64_v3_msg - 1);
    _exit(126);
}
#endif

#ifdef SILEX_CPU_GUARD_ARMV8_DOTPROD
extern unsigned long getauxval(unsigned long);
static const char armv8_dotprod_msg[] = "Silex requires ARMv8 dot product support.\n";
void __silex_cpu_guard_armv8_dotprod(void) {
    if (silex_cpu_armv8_dotprod_hwcap_ok(getauxval(16UL)))
        return;
    (void)write(2, armv8_dotprod_msg, sizeof armv8_dotprod_msg - 1);
    _exit(126);
}
#endif
