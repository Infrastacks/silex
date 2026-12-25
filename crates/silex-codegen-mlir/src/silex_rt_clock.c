#include <errno.h>
#include <stdint.h>
#include <time.h>

#define SX_EINVAL 22
int __silex_clock_monotonic_ns(uint64_t *out) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return errno;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000 ||
        (uint64_t)ts.tv_sec > (UINT64_MAX - (uint64_t)ts.tv_nsec) / 1000000000)
        return SX_EINVAL;
    *out = (uint64_t)ts.tv_sec * 1000000000 + (uint64_t)ts.tv_nsec;
    return 0;
}

int __silex_clock_utc_secs(uint64_t *out) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return errno;
    if (ts.tv_sec < 0) return SX_EINVAL;
    *out = (uint64_t)ts.tv_sec;
    return 0;
}
