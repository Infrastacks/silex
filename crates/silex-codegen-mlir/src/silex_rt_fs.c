// Native filesystem ABI. Buffers come from checked host or enclave views.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <unistd.h>

enum {
    SX_EBADF = 9, SX_ENOMEM = 12, SX_EFBIG = 27,
    SX_EPERM = 1, SX_ENOENT = 2, SX_EIO = 5, SX_EAGAIN = 11, SX_EACCES = 13,
    SX_EEXIST = 17, SX_EXDEV = 18, SX_ENOTDIR = 20, SX_EISDIR = 21,
    SX_EINVAL = 22, SX_EMFILE = 24, SX_ELOOP = 40, SX_EOVERFLOW = 75,
    SX_EMSGSIZE = 90, SX_ETIMEDOUT = 110, SX_ECONNREFUSED = 111, SX_EOTHER = 255
};
enum {
    FS_OPEN_READ = 1, FS_OPEN_WRITE = 2, FS_OPEN_CREATE = 4,
    FS_OPEN_EXCL = 8, FS_OPEN_TRUNC = 16, FS_OPEN_APPEND = 32
};

static int portable(int e) {
    switch (e) {
#define MAP(code) case code: return SX_##code
        MAP(EBADF); MAP(ENOMEM); MAP(EFBIG);
        MAP(EPERM); MAP(ENOENT); MAP(EIO); MAP(EAGAIN); MAP(EACCES);
        MAP(EEXIST); MAP(EXDEV); MAP(ENOTDIR); MAP(EISDIR); MAP(EINVAL);
        MAP(EMFILE); MAP(ELOOP); MAP(EOVERFLOW); MAP(EMSGSIZE);
        MAP(ETIMEDOUT); MAP(ECONNREFUSED);
#undef MAP
        case ENXIO: return SX_EPERM;
        default: return SX_EOTHER;
    }
}

static int path_copy(char *dst, const char *src, size_t n, size_t limit, int absolute) {
    if (!n || n > limit || !src) return 0;
    memcpy(dst, src, n);
    dst[n] = 0;
    if (absolute && dst[0] != '/') return 0;
    if (absolute && n == 1) return 1;
    size_t start = absolute;
    for (size_t i = start; i <= n; ++i) {
        if (i < n && (!dst[i] || dst[i] == '\\')) return 0;
        if (i == n || dst[i] == '/') {
            size_t len = i - start;
            if (!len || (dst[start] == '.' &&
                (len == 1 || (len == 2 && dst[start + 1] == '.')))) return 0;
            start = i + 1;
        }
    }
    return 1;
}

#define DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
#ifdef __linux__
enum { SX_RESOLVE_NO_XDEV = 1, SX_RESOLVE_NO_MAGICLINKS = 2,
       SX_RESOLVE_NO_SYMLINKS = 4, SX_RESOLVE_BENEATH = 8 };
#define ANCHOR (SX_RESOLVE_NO_MAGICLINKS | SX_RESOLVE_NO_SYMLINKS)
#define BELOW (ANCHOR | SX_RESOLVE_BENEATH | SX_RESOLVE_NO_XDEV)

// No generic syscall import or fallback. Negative kernel returns are -errno.
static int openat2_stub(int dir, const char *path, int flags, int mode, int resolve) {
    struct { uint64_t flags, mode, resolve; } how = {flags, mode, resolve};
#if defined(__x86_64__)
    register long size __asm__("r10") = sizeof how;
    long result;
    __asm__ volatile("syscall" : "=a"(result)
        : "a"(437L), "D"((long)dir), "S"(path), "d"(&how), "r"(size)
        : "rcx", "r11", "memory", "cc");
#elif defined(__aarch64__)
    register long result __asm__("x0") = dir;
    register const char *name __asm__("x1") = path;
    register const void *args __asm__("x2") = &how;
    register long size __asm__("x3") = sizeof how;
    register long number __asm__("x8") = 437;
    __asm__ volatile("svc 0" : "+r"(result)
        : "r"(name), "r"(args), "r"(size), "r"(number) : "memory", "cc");
#else
#error unsupported Linux architecture
#endif
    if (result < 0) { errno = (int)-result; return -1; }
    return (int)result;
}
#elif !defined(__APPLE__)
#error unsupported native filesystem
#endif

// Replace the owned directory only on success. The caller always closes it.
static int descend(int *dir, char *path, dev_t device) {
#ifdef __linux__
    (void)device;
    int next = openat2_stub(*dir, path, DIR_FLAGS, 0, BELOW);
    if (next < 0) return portable(errno);
    close(*dir);
    *dir = next;
#else
    while (path) {
        char *part = path;
        path = strchr(part, '/');
        if (path) *path++ = 0;
        int next = openat(*dir, part, DIR_FLAGS | O_NOFOLLOW);
        struct stat st;
        if (next < 0) {
            int e = errno;
            if (e == ENOTDIR && !fstatat(*dir, part, &st, AT_SYMLINK_NOFOLLOW)
                && S_ISLNK(st.st_mode)) return SX_ELOOP;
            return portable(e);
        }
        close(*dir);
        *dir = next;
        if (fstat(next, &st)) return portable(errno);
        if (st.st_dev != device) return SX_EXDEV;
    }
#endif
    return 0;
}

static int open_leaf(int dir, const char *leaf, dev_t device, unsigned flags, int *out) {
    struct stat pre, st;
    int exists = !fstatat(dir, leaf, &pre, AT_SYMLINK_NOFOLLOW);
    if (exists) {
        if (S_ISLNK(pre.st_mode)) return SX_ELOOP;
        if (!S_ISREG(pre.st_mode)) return SX_EPERM;
        if (flags & FS_OPEN_EXCL) return SX_EEXIST;
    } else if (errno != ENOENT || !(flags & FS_OPEN_CREATE)) {
        return portable(errno);
    }
    int writing = flags & FS_OPEN_WRITE;
    int oflags = O_NONBLOCK | O_NOCTTY | O_NOFOLLOW | O_CLOEXEC;
    oflags |= writing ? ((flags & FS_OPEN_READ) ? O_RDWR : O_WRONLY) : O_RDONLY;
    if (flags & FS_OPEN_CREATE) oflags |= O_CREAT;
    if (flags & FS_OPEN_EXCL) oflags |= O_EXCL;
    if (flags & FS_OPEN_APPEND) oflags |= O_APPEND;
    int fd;
    do {
#ifdef __linux__
        fd = openat2_stub(dir, leaf, oflags, (oflags & O_CREAT) ? 0600 : 0, BELOW);
#else
        fd = openat(dir, leaf, oflags, 0600);
#endif
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return portable(errno);
    int error = SX_EPERM;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) ||
        (exists && !(oflags & O_CREAT) && (st.st_dev != pre.st_dev || st.st_ino != pre.st_ino)) ||
        (writing && st.st_nlink != 1)) goto fail;
#ifdef __APPLE__
    if (st.st_dev != device) { error = SX_EXDEV; goto fail; }
#else
    (void)device;
#endif
    if (fd < 3) {
        int high = fcntl(fd, F_DUPFD_CLOEXEC, 3);
        if (high < 0) goto system_error;
        close(fd);
        fd = high;
    }
    if (flags & FS_OPEN_TRUNC) {
        int tr;
        do { tr = ftruncate(fd, 0); } while (tr < 0 && errno == EINTR);
        if (tr < 0) goto system_error;
    }
    int status = fcntl(fd, F_GETFL);
    if (status < 0 || fcntl(fd, F_SETFL, status & ~O_NONBLOCK)) goto system_error;
    *out = fd;
    return 0;
system_error:
    error = portable(errno);
fail:
    close(fd);
    return error;
}

int __silex_fs_open(unsigned mode_tag, const char *base_root, size_t bn,
                    const char *sub_root, size_t sn, const char *rel_path, size_t rn,
                    unsigned flags, int *out) {
    char base[257], sub[257], rel[4097];
    if (mode_tag != 1 && mode_tag != 2) return SX_EACCES;
    if (!flags || (flags & ~63u) || ((flags & 60) && !(flags & FS_OPEN_WRITE)) ||
        ((flags & FS_OPEN_EXCL) && !(flags & FS_OPEN_CREATE)) ||
        ((flags & FS_OPEN_TRUNC) && (flags & FS_OPEN_APPEND))) return SX_EINVAL;
    if (mode_tag == 1 && (flags & FS_OPEN_WRITE)) return SX_EACCES;
    if (!path_copy(base, base_root, bn, 256, 1) ||
        (sn && !path_copy(sub, sub_root, sn, 256, 0)) ||
        !path_copy(rel, rel_path, rn, 4096, 0)) return SX_EINVAL;
    int dir;
    do {
#ifdef __linux__
        dir = openat2_stub(AT_FDCWD, base, DIR_FLAGS, 0, ANCHOR);
#else
        dir = open(base, DIR_FLAGS | O_NOFOLLOW_ANY);
#endif
    } while (dir < 0 && errno == EINTR);
    if (dir < 0) return portable(errno);
    struct stat st;
    int error = fstat(dir, &st) ? portable(errno) : 0;
    if (!error && sn) error = descend(&dir, sub, st.st_dev);
    char *leaf = strrchr(rel, '/');
    if (!error && leaf) {
        *leaf++ = 0;
        error = descend(&dir, rel, st.st_dev);
    }
    if (!error) error = open_leaf(dir, leaf ? leaf : rel, st.st_dev, flags, out);
    close(dir);
    return error;
}

static int transfer(int fd, uint64_t offset, void *buf, size_t len,
                    size_t *out, int positioned, int writing) {
    if (fd < 3) return SX_EINVAL;
    if (positioned && (offset > INT64_MAX || len > INT64_MAX - offset)) return SX_EOVERFLOW;
    if (positioned && writing) {
        int flags = fcntl(fd, F_GETFL);
        if (flags < 0) return portable(errno);
        if (flags & O_APPEND) return SX_EINVAL;
    }
    if (len > 0x7ffff000) len = 0x7ffff000;
    ssize_t n;
    do {
        if (writing) n = positioned ? pwrite(fd, buf, len, offset) : write(fd, buf, len);
        else n = positioned ? pread(fd, buf, len, offset) : read(fd, buf, len);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return portable(errno);
    *out = (size_t)n;
    return 0;
}

int __silex_fs_read(int fd, void *buf, size_t len, size_t *out) {
    return transfer(fd, 0, buf, len, out, 0, 0);
}
int __silex_fs_read_enclave(int fd, void *buf, size_t len, size_t *out) {
    int error = transfer(fd, 0, buf, len, out, 0, 0);
    if (error) {
        volatile unsigned char *dst = buf;
        for (size_t i = 0; i < len; ++i) dst[i] = 0;
    }
    return error;
}
int __silex_fs_write(int fd, const void *buf, size_t len, size_t *out) {
    return transfer(fd, 0, (void *)buf, len, out, 0, 1);
}
int __silex_fs_pread(int fd, uint64_t off, void *buf, size_t len, size_t *out) {
    return transfer(fd, off, buf, len, out, 1, 0);
}
int __silex_fs_pwrite(int fd, uint64_t off, const void *buf, size_t len, size_t *out) {
    return transfer(fd, off, (void *)buf, len, out, 1, 1);
}
int __silex_fs_sync(int fd) {
    if (fd < 3) return SX_EINVAL;
    int result;
    do {
#ifdef __APPLE__
        result = fcntl(fd, F_FULLFSYNC);
#else
        result = fsync(fd);
#endif
    } while (result < 0 && errno == EINTR);
    return result ? portable(errno) : 0;
}
int __silex_fs_close(int fd) {
    if (fd < 3) return SX_EINVAL;
    return close(fd) ? portable(errno) : 0;
}

#define MMAP_RO_MAX_BYTES 4294967296ULL

static void release_snapshot(void *buf, size_t len) {
    if (munmap(buf, len) != 0) _exit(126);
}

int32_t __silex_fs_mmap_close(uint64_t ptr, size_t len) {
    if (!ptr || !len) return SX_EINVAL;
    release_snapshot((void *)(uintptr_t)ptr, len);
    return 0;
}

// A file-backed mapping can change or fault after verification. Copy into
// private anonymous storage and seal it before publishing either output.
int32_t __silex_fs_mmap_ro(int32_t fd, size_t max_bytes, uint64_t *out_ptr, size_t *out_len) {
    if (out_ptr) *out_ptr = 0;
    if (out_len) *out_len = 0;
    if (fd < 3) return SX_EBADF;

    int error = SX_EINVAL;
    void *buf = MAP_FAILED;
    size_t len = 0;
    struct stat st;
    if (!out_ptr || !out_len || !max_bytes || (uint64_t)max_bytes > MMAP_RO_MAX_BYTES)
        goto done;
    if (fstat(fd, &st)) {
        error = portable(errno);
        goto done;
    }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0) goto done;
    if ((uint64_t)st.st_size > (uint64_t)max_bytes || (uint64_t)st.st_size > (uint64_t)SIZE_MAX) {
        error = SX_EFBIG;
        goto done;
    }
    len = (size_t)st.st_size;
    buf = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) {
        error = portable(errno);
        goto done;
    }
    if (!buf) {
        error = SX_ENOMEM;
        goto done;
    }
    for (size_t off = 0; off < len;) {
        size_t step = len - off;
        if (step > 0x7ffff000ULL) step = (size_t)0x7ffff000ULL;
        ssize_t n = pread(fd, (uint8_t *)buf + off, step, (off_t)off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            error = n ? portable(errno) : SX_EIO;
            goto done;
        }
        off += (size_t)n;
    }
    uint8_t probe;
    ssize_t r;
    do {
        r = pread(fd, &probe, 1, (off_t)len);
    } while (r < 0 && errno == EINTR);
    if (r != 0) {
        error = r < 0 ? portable(errno) : SX_EIO;
        goto done;
    }
    error = mprotect(buf, len, PROT_READ) ? portable(errno) : 0;
done:
    if (error && buf != MAP_FAILED) release_snapshot(buf, len);
    if (close(fd) && !error) {
        error = portable(errno);
        release_snapshot(buf, len);
    }
    if (!error) {
        *out_ptr = (uint64_t)(uintptr_t)buf;
        *out_len = len;
    }
    return error;
}

static int silex_fs_strict_meta_ok(const struct stat *st, uid_t euid) {
    return (st->st_uid == 0 || st->st_uid == euid) && st->st_nlink == 1 &&
           !(st->st_mode & 0022) && !(st->st_mode & (S_ISUID | S_ISGID));
}

static int same_timestamp(struct timespec a, struct timespec b) {
    return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
}

static int same_file_metadata(const struct stat *pre, const struct stat *post) {
    if (post->st_dev != pre->st_dev || post->st_ino != pre->st_ino ||
        post->st_uid != pre->st_uid || post->st_gid != pre->st_gid || post->st_mode != pre->st_mode ||
        post->st_nlink != 1 || post->st_size != pre->st_size ||
#ifdef __APPLE__
        !same_timestamp(post->st_mtimespec, pre->st_mtimespec) ||
        !same_timestamp(post->st_ctimespec, pre->st_ctimespec)
#else
        !same_timestamp(post->st_mtim, pre->st_mtim) ||
        !same_timestamp(post->st_ctim, pre->st_ctim)
#endif
    ) {
        return 0;
    }
    return 1;
}

static void wipe_enclave_bytes(void *buf, size_t len) {
    if (buf && len > 0) {
        volatile unsigned char *p = (volatile unsigned char *)buf;
        for (size_t i = 0; i < len; ++i) p[i] = 0;
    }
}

static int silex_fs_secret_meta_ok(const struct stat *st, uid_t euid) {
    mode_t mode = st->st_mode & 07777;
    return S_ISREG(st->st_mode) && st->st_uid == euid && st->st_nlink == 1 &&
           (mode == 0600 || mode == 0400);
}

int __silex_fs_read_enclave_strict(int fd, void *buf, size_t len, size_t *out) {
    if (out) *out = 0;
    int error = SX_EBADF;
    if (fd < 3) goto fail;
    error = SX_EINVAL;
    if (!out || (len && !buf)) goto fail;

    int fl = fcntl(fd, F_GETFL);
    if (fl < 0) {
        error = portable(errno);
        goto fail;
    }
    error = SX_EPERM;
    if ((fl & O_ACCMODE) != O_RDONLY) goto fail;
    struct stat pre, post;
    if (fstat(fd, &pre)) {
        error = portable(errno);
        goto fail;
    }
    if (!S_ISREG(pre.st_mode) || pre.st_size <= 0) {
        error = SX_EINVAL;
        goto fail;
    }
    if (!silex_fs_secret_meta_ok(&pre, geteuid())) goto fail;
    if ((uint64_t)pre.st_size > (uint64_t)len || (uint64_t)pre.st_size > (uint64_t)SIZE_MAX) {
        error = SX_EFBIG;
        goto fail;
    }

    // Read only into the destination. Check for growth via metadata, never a stack probe.
    size_t total = (size_t)pre.st_size;
    for (size_t off = 0; off < total;) {
        size_t step = total - off > 0x7ffff000ULL ? 0x7ffff000ULL : total - off;
        ssize_t n = pread(fd, (uint8_t *)buf + off, step, (off_t)off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            error = n < 0 ? portable(errno) : SX_EIO;
            goto fail;
        }
        off += (size_t)n;
    }
    if (fstat(fd, &post) || !same_file_metadata(&pre, &post)) goto fail;
    wipe_enclave_bytes((uint8_t *)buf + total, len - total);
    *out = total;
    return 0;

fail:
    wipe_enclave_bytes(buf, len);
    return error;
}

// Compare two observations of the open file. They do not authenticate its bytes.
int32_t __silex_fs_mmap_ro_strict(int32_t fd, size_t max_bytes, uint64_t *out_ptr, size_t *out_len) {
    if (out_ptr) *out_ptr = 0;
    if (out_len) *out_len = 0;
    if (fd < 3) return SX_EBADF;

    int error = SX_EINVAL;
    void *buf = MAP_FAILED;
    size_t len = 0;
    struct stat pre, post;
    if (!out_ptr || !out_len || !max_bytes || (uint64_t)max_bytes > MMAP_RO_MAX_BYTES)
        goto done;
    if (fstat(fd, &pre)) {
        error = portable(errno);
        goto done;
    }
    if (!S_ISREG(pre.st_mode) || pre.st_size <= 0) goto done;
    if ((uint64_t)pre.st_size > (uint64_t)max_bytes || (uint64_t)pre.st_size > (uint64_t)SIZE_MAX) {
        error = SX_EFBIG;
        goto done;
    }
    if (!silex_fs_strict_meta_ok(&pre, geteuid())) {
        error = SX_EPERM;
        goto done;
    }
    len = (size_t)pre.st_size;
    buf = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) {
        error = portable(errno);
        goto done;
    }
    if (!buf) {
        error = SX_ENOMEM;
        goto done;
    }
    for (size_t off = 0; off < len;) {
        size_t step = len - off;
        if (step > 0x7ffff000ULL) step = (size_t)0x7ffff000ULL;
        ssize_t n = pread(fd, (uint8_t *)buf + off, step, (off_t)off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            error = n ? portable(errno) : SX_EIO;
            goto done;
        }
        off += (size_t)n;
    }
    uint8_t probe;
    ssize_t r;
    do {
        r = pread(fd, &probe, 1, (off_t)len);
    } while (r < 0 && errno == EINTR);
    if (r != 0) {
        error = SX_EIO;
        goto done;
    }
    if (fstat(fd, &post) || !same_file_metadata(&pre, &post)) {
        error = SX_EPERM;
        goto done;
    }
    error = mprotect(buf, len, PROT_READ) ? portable(errno) : 0;
done:
    if (error && buf != MAP_FAILED) release_snapshot(buf, len);
    if (close(fd) && !error) {
        error = portable(errno);
        release_snapshot(buf, len);
    }
    if (!error) {
        *out_ptr = (uint64_t)(uintptr_t)buf;
        *out_len = len;
    }
    return error;
}
