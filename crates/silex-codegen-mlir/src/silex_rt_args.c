// Written once by main before confinement, user code or worker creation.
#include <string.h>
enum { MAX_ARGS = 256, MAX_BYTES = 4096 };
static uint8_t data[MAX_ARGS][MAX_BYTES];
static size_t lengths[MAX_ARGS];
static int count;
static int initialized;

void __silex_args_init(int argc, char **argv) {
    if (initialized || argc < 1 || argc - 1 > MAX_ARGS || !argv) _exit(126);
    initialized = 1;
    count = argc - 1;
    for (int i = 0; i < count; ++i) {
        const char *arg = argv[i + 1];
        if (!arg) _exit(126);
        size_t n = 0;
        while (n <= MAX_BYTES && arg[n]) ++n;
        if (n > MAX_BYTES) _exit(126);
        memcpy(data[i], arg, n);
        lengths[i] = n;
    }
}

int __silex_args_count(void) { return count; }

// RFC 3629 restricts the second byte for four lead bytes. All subsequent
// continuation bytes use the full 80..BF range.
static int valid_utf8(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n;) {
        unsigned c = p[i++];
        if (c < 0x80) continue;
        if (c < 0xc2 || c > 0xf4) return 0;
        size_t more = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
        if (more > n - i) return 0;
        unsigned lo = c == 0xe0 ? 0xa0 : c == 0xf0 ? 0x90 : 0x80;
        unsigned hi = c == 0xed ? 0x9f : c == 0xf4 ? 0x8f : 0xbf;
        if (p[i] < lo || p[i] > hi) return 0;
        ++i;
        while (--more) {
            if ((p[i++] & 0xc0) != 0x80) return 0;
        }
    }
    return 1;
}

int __silex_args_copy(size_t idx, uint8_t *dst, size_t capacity, size_t *out) {
    if (idx >= (size_t)count) return SX_EINVAL;
    size_t n = lengths[idx];
    if (n > capacity) return SX_ERANGE;
    if (!valid_utf8(data[idx], n)) return SX_EILSEQ;
    if (n) memcpy(dst, data[idx], n);
    *out = n;
    return 0;
}
