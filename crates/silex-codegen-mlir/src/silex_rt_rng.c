#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/random.h>

static int fill(uint8_t *buf, size_t n) {
    size_t done = 0;
    while (done < n) {
        size_t remaining = n - done;
#ifdef __APPLE__
        size_t chunk = remaining > 256 ? 256 : remaining;
        if (getentropy(buf + done, chunk) == 0) {
            done += chunk;
            continue;
        }
        int error = errno;
        // The failed chunk has no reported byte count.
        done += chunk;
#else
        ssize_t count = getrandom(buf + done, remaining, 0);
        if (count > 0) {
            done += (size_t)count;
            continue;
        }
        if (count < 0 && errno == EINTR) continue;
        int error = count == 0 ? EIO : errno;
#endif
        volatile uint8_t *wipe = buf;
        while (done) wipe[--done] = 0;
        return error ? error : EIO;
    }
    return 0;
}

int __silex_rng_fill(uint8_t *buf, size_t n) { return fill(buf, n); }
int __silex_rng_fill_enclave(uint8_t *buf, size_t n) { return fill(buf, n); }
