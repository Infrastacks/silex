#define SILEX_RT_OS_INCLUDED 1
// Shared prelude for the process and confinement translation units.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>

enum {
    SX_EPERM = 1, SX_ENOENT = 2, SX_EIO = 5, SX_E2BIG = 7, SX_EAGAIN = 11,
    SX_EACCES = 13, SX_EINVAL = 22, SX_EMFILE = 24, SX_EPIPE = 32, SX_ERANGE = 34, SX_ENOSYS = 38, SX_EILSEQ = 84
};

#if defined(SILEX_ARGS_ONLY)
// No filesystem helpers in the argument runtime.
#elif defined(__linux__)
#include <sys/prctl.h>
// Each expansion has a fixed syscall number. No libc syscall fallback.
#define STUB(name, nr) \
static inline long name(long a, long b, long c, long d) { \
    KERNEL_CALL(nr) \
    if (result < 0) { errno = (int)-result; return -1; } \
    return result; \
}
#if defined(__x86_64__)
#define KERNEL_CALL(nr) \
    register long fourth __asm__("r10") = d; \
    long result; \
    __asm__ volatile("syscall" : "=a"(result) \
        : "a"((long)(nr)), "D"(a), "S"(b), "d"(c), "r"(fourth) \
        : "rcx", "r11", "memory", "cc");
#elif defined(__aarch64__)
#define KERNEL_CALL(nr) \
    register long result __asm__("x0") = a; \
    register long arg1 __asm__("x1") = b; \
    register long arg2 __asm__("x2") = c; \
    register long arg3 __asm__("x3") = d; \
    register long number __asm__("x8") = nr; \
    __asm__ volatile("svc 0" : "+r"(result) \
        : "r"(arg1), "r"(arg2), "r"(arg3), "r"(number) : "memory", "cc");
#else
#error unsupported architecture
#endif
STUB(sx_openat2, 437)
STUB(sx_close_range, 436)
static int checked_open(int dir, const char *path, int flags) {
    struct { uint64_t flags, mode, resolve; } how = {flags, 0, 4}; // RESOLVE_NO_SYMLINKS
    return (int)sx_openat2(dir, (long)path, (long)&how, sizeof how);
}
#elif !defined(__APPLE__)
#error unsupported platform
#endif
