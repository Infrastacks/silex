// Native net ABI. Pointers and lengths come from checked host views.
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum {
    SX_EPERM = 1, SX_ENOENT = 2, SX_EIO = 5, SX_EAGAIN = 11, SX_EACCES = 13,
    SX_EEXIST = 17, SX_EXDEV = 18, SX_ENOTDIR = 20, SX_EISDIR = 21,
    SX_EINVAL = 22, SX_EMFILE = 24, SX_ELOOP = 40, SX_EOVERFLOW = 75,
    SX_EMSGSIZE = 90, SX_ETIMEDOUT = 110, SX_ECONNREFUSED = 111, SX_EOTHER = 255
};
static int portable(int e) {
    switch (e) {
#define MAP(code) case code: return SX_##code
        MAP(EPERM); MAP(ENOENT); MAP(EIO); MAP(EAGAIN); MAP(EACCES);
        MAP(EEXIST); MAP(EXDEV); MAP(ENOTDIR); MAP(EISDIR); MAP(EINVAL);
        MAP(EMFILE); MAP(ELOOP); MAP(EOVERFLOW); MAP(EMSGSIZE);
        MAP(ETIMEDOUT); MAP(ECONNREFUSED);
#undef MAP
        case ENXIO: return SX_EPERM;
        default: return SX_EOTHER;
    }
}

static int fd_floor(int fd) {
    if (fd < 0 || fd >= 3) return fd;
    int copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    int saved = errno;
    close(fd);
    errno = saved;
    return copy;
}

static int64_t now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>

typedef struct { uint32_t ip; uint16_t port, pad; } NetAddrV4;
_Static_assert(sizeof(NetAddrV4) == 8, "NetAddrV4 ABI");

// Match policy.rs, including the ban on numeric and hex final DNS labels.
static int dns_name(const char *s, size_t n) {
    size_t start = 0;
    for (size_t i = 0; i <= n; ++i) {
        if (i < n && s[i] != '.') {
            char c = s[i];
            if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-') return 0;
            continue;
        }
        if (i == start || i - start > 63 || s[start] == '-' || s[i - 1] == '-') return 0;
        if (i == n) break;
        start = i + 1;
    }
    int hex = n - start >= 2 && s[start] == '0' && s[start + 1] == 'x';
    for (size_t i = start + (hex ? 2 : 0); i < n; ++i) {
        if (s[i] >= '0' && s[i] <= '9') continue;
        if (!hex || s[i] < 'a' || s[i] > 'f') return 1;
    }
    return 0;
}

static int ipv4(const char *s, size_t len, struct in_addr *addr) {
    uint32_t ip = 0;
    size_t i = 0;
    for (int part = 0; part < 4; ++part) {
        size_t start = i;
        unsigned value = 0;
        while (i < len && s[i] >= '0' && s[i] <= '9') {
            value = value * 10 + s[i++] - '0';
            if (value > 255) return 0;
        }
        if (i == start || (i - start > 1 && s[start] == '0')) return 0;
        ip = ip * 256 + value;
        if (part < 3 && (i == len || s[i++] != '.')) return 0;
    }
    addr->s_addr = htonl(ip);
    return i == len;
}

static int denied4(uint32_t ip) {
    static const struct { uint32_t base; int bits; } ranges[] = {
        {0,8}, {0x0a000000,8}, {0x64400000,10}, {0x7f000000,8},
        {0xa83f8110,32}, {0xa9fe0000,16}, {0xac100000,12}, {0xc0000000,24},
        {0xc0000200,24}, {0xc0586300,24}, {0xc0a80000,16}, {0xc6120000,15},
        {0xc6336400,24}, {0xcb007100,24}, {0xe0000000,4}, {0xf0000000,4}
    };
    for (size_t i = 0; i < sizeof ranges / sizeof *ranges; ++i)
        if (!((ip ^ ranges[i].base) >> (32 - ranges[i].bits))) return 1;
    return 0;
}

static int denied(const struct sockaddr *addr) {
    if (addr->sa_family == AF_INET)
        return denied4(ntohl(((const struct sockaddr_in *)addr)->sin_addr.s_addr));
    if (addr->sa_family != AF_INET6) return 1;
    const struct in6_addr *v6 = &((const struct sockaddr_in6 *)addr)->sin6_addr;
    const unsigned char *b = v6->s6_addr;
    if (IN6_IS_ADDR_V4MAPPED(v6)) {
        uint32_t embedded;
        memcpy(&embedded, b + 12, 4);
        if (denied4(ntohl(embedded))) return 1;
    }
    // Outside 2000::/3 this also rejects mapped, NAT64 and local addresses.
    return (b[0] & 0xe0) != 0x20 || (b[0] == 0x20 && (b[1] == 2 ||
        (b[1] == 1 && ((!b[2] && !b[3]) || (b[2] == 0x0d && b[3] == 0xb8)))));
}

static int prepare(int fd, int accepted) {
    fd = fd_floor(fd);
#ifdef __APPLE__
    int one = 1;
    if (fd >= 0 && (fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(fd, F_SETFL, O_NONBLOCK)
        // Accepted sockets inherit SO_NOSIGPIPE from the listener.
        || (!accepted && setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one)))) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
#else
    (void)accepted;
#endif
    return fd;
}

static int finish_connect(int fd, int64_t deadline) {
    struct pollfd p = {fd, POLLOUT, 0};
    for (;;) {
        int64_t now = now_ms();
        if (now < 0) return SX_EIO;
        int64_t left = deadline > now ? deadline - now : 0;
        int n = poll(&p, 1, left > INT_MAX ? INT_MAX : (int)left);
        if (n < 0 && errno != EINTR) return portable(errno);
        if (n > 0) {
            int err = 0;
            socklen_t len = sizeof err;
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)) return portable(errno);
            return err ? portable(err) : 0;
        }
        if (!left || (!n && left <= INT_MAX)) return SX_ETIMEDOUT;
    }
}

static int attempt(struct sockaddr *addr, socklen_t len, int type, int local,
                   int64_t deadline, int *out) {
    int flags = type;
#ifdef __linux__
    flags |= SOCK_NONBLOCK | SOCK_CLOEXEC;
#endif
    int fd = prepare(socket(addr->sa_family, flags, 0), 0);
    if (fd < 0) return portable(errno);
    int rc = 0;
    if (local) {
        int one = 1;
        if ((type == SOCK_STREAM && setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one)) ||
            bind(fd, addr, len) || (type == SOCK_STREAM && listen(fd, SOMAXCONN)))
            rc = portable(errno);
    } else if (connect(fd, addr, len)) {
        rc = errno == EINPROGRESS || errno == EINTR ? finish_connect(fd, deadline) : portable(errno);
    }
    if (rc) close(fd);
    else *out = fd;
    return rc;
}

#define ENDPOINT int tag, const char *policy, size_t size, const char *host, size_t len, uint32_t port
#define ARGS tag, policy, size, host, len, port
static int endpoint(ENDPOINT, uint32_t timeout, int type, int local, int *out) {
    if (tag != 1 && tag != (local ? 3 : 2)) return SX_EACCES;
    unsigned allowed = 0;
    size_t colon = 0;
    if (tag != 1) {
        if (!policy || !size || size > 259) return SX_EACCES;
        while (colon < size && policy[colon] != ':') ++colon;
        if (!colon || colon + 1 >= size || policy[colon + 1] == '0') return SX_EACCES;
        for (size_t i = colon + 1; i < size; ++i) {
            if (policy[i] < '0' || policy[i] > '9') return SX_EACCES;
            allowed = allowed * 10 + policy[i] - '0';
            if (allowed > 65535) return SX_EACCES;
        }
    }
    if (!len || len > 253 || !host || !port || port > 65535) return SX_EINVAL;
    char name[255];
    memcpy(name, host, len);
    struct sockaddr_in v4 = {0};
    v4.sin_family = AF_INET;
    v4.sin_port = htons(port);
#ifdef __APPLE__
    v4.sin_len = sizeof v4;
#endif
    int literal = ipv4(name, len, &v4.sin_addr);
    if (!literal && !dns_name(name, len)) return SX_EINVAL;
    if (tag != 1 && (allowed != port || colon != len || memcmp(policy, name, len))) return SX_EACCES;
    if (tag == 3 && !literal) return SX_EACCES;
    int64_t start = now_ms();
    if (start < 0) return SX_EIO;
    if (literal) return attempt((struct sockaddr *)&v4, sizeof v4, type, local, start + timeout, out);

    // Linux hosts files normally list localhost without a trailing dot.
    // Never connect a restricted localhost grant to a search-domain result.
    int localhost = tag == 2 && len == 9 && !memcmp(name, "localhost", 9);
    if (!localhost) name[len++] = '.';
    name[len] = 0;
    struct addrinfo hints = {0}, *list = NULL;
    hints.ai_socktype = type;
    if (getaddrinfo(name, NULL, &hints, &list) || !list) return SX_EOTHER;
    int rc = SX_EACCES;
    // Validate the complete answer before opening the first socket.
    for (struct addrinfo *a = list; a; a = a->ai_next) {
        if (!a->ai_addr || a->ai_family != a->ai_addr->sa_family ||
            !((a->ai_family == AF_INET && a->ai_addrlen == sizeof(struct sockaddr_in)) ||
              (a->ai_family == AF_INET6 && a->ai_addrlen == sizeof(struct sockaddr_in6))) ||
            (tag == 2 && denied(a->ai_addr))) goto done;
    }
    if (localhost) goto done;
    rc = SX_EINVAL;
    for (struct addrinfo *a = list; a; a = a->ai_next) {
        if (type == SOCK_DGRAM && a->ai_family != AF_INET) continue;
        if (a->ai_family == AF_INET) ((struct sockaddr_in *)a->ai_addr)->sin_port = htons(port);
        else ((struct sockaddr_in6 *)a->ai_addr)->sin6_port = htons(port);
        rc = attempt(a->ai_addr, a->ai_addrlen, type, local, start + timeout, out);
        if (!rc || rc == SX_ETIMEDOUT) break;
    }
done:
    freeaddrinfo(list);
    return rc;
}

// A stream handle includes a generation. Never let a stale handle act on
// a recycled descriptor, even when close races a half-close.
#include <stdatomic.h>
static struct { atomic_bool busy; unsigned generation; int live, shut; } streams[65536];
static void lock_stream(int fd) {
    while (atomic_exchange_explicit(&streams[fd].busy, 1, memory_order_acquire)) {}
}
static void unlock_stream(int fd) {
    atomic_store_explicit(&streams[fd].busy, 0, memory_order_release);
}
static int register_stream(int fd, int *out) {
    // Retire exhausted slots instead of wrapping a generation or refusing
    // every subsequent connection when the OS reuses its lowest free fd.
    while (fd >= 3 && fd < 65536) {
        lock_stream(fd);
        if (streams[fd].generation <= 32767) break;
        unlock_stream(fd);
        int next = fcntl(fd, F_DUPFD_CLOEXEC, fd + 1);
        close(fd);
        fd = next;
    }
    if (fd < 3 || fd >= 65536) {
        if (fd >= 0) close(fd);
        return SX_EMFILE;
    }
    streams[fd].live = 1;
    streams[fd].shut = 0;
    *out = (int)((streams[fd].generation << 16) | (unsigned)fd);
    unlock_stream(fd);
    return 0;
}
// Hold the slot across the syscall so close cannot recycle the descriptor.
int __silex_net_stream_acquire(int handle) {
    int fd = handle & 65535;
    if (handle < 0 || fd < 3) return -1;
    lock_stream(fd);
    if (streams[fd].live && streams[fd].generation == (unsigned)handle >> 16) return fd;
    unlock_stream(fd);
    return -1;
}
void __silex_net_stream_release(int fd) { unlock_stream(fd); }
int __silex_net_tcp_shutdown_write(int handle) {
    int fd = __silex_net_stream_acquire(handle);
    int rc = SX_EINVAL;
    if (fd >= 0) {
        rc = 0;
        if (!streams[fd].shut) {
            if (shutdown(fd, SHUT_WR)) rc = portable(errno);
            else streams[fd].shut = 1;
        }
    }
    if (fd >= 0) unlock_stream(fd);
    return rc;
}
int __silex_net_tcp_connect(ENDPOINT, uint32_t timeout, int *out) {
    int fd;
    int rc = endpoint(ARGS, timeout, SOCK_STREAM, 0, &fd);
    return rc ? rc : register_stream(fd, out);
}
int __silex_net_tcp_bind(ENDPOINT, int *out) { return endpoint(ARGS, 0, SOCK_STREAM, 1, out); }
int __silex_net_udp_connect(ENDPOINT, int *out) { return endpoint(ARGS, 0, SOCK_DGRAM, 0, out); }
int __silex_net_udp_bind(ENDPOINT, int *out) { return endpoint(ARGS, 0, SOCK_DGRAM, 1, out); }

int __silex_net_tcp_accept(int fd, int *out) {
    int child;
    for (;;) {
#ifdef __linux__
        child = accept4(fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
#else
        child = accept(fd, NULL, NULL);
#endif
        if (child >= 0) break;
        if (errno == EINTR || errno == ECONNABORTED) continue;
#ifdef __linux__
        if (errno == EPROTO) continue;
#endif
        return portable(errno);
    }
    child = prepare(child, 1);
    if (child < 0) return portable(errno);
    return register_stream(child, out);
}

static size_t limit(size_t n) { return n > 0x7ffff000 ? 0x7ffff000 : n; }
static int transfer(int fd, void *buf, size_t len, size_t *out, int writing) {
#ifdef __linux__
    int flags = MSG_NOSIGNAL;
#else
    int flags = 0;
#endif
    ssize_t n;
    do {
        n = writing ? send(fd, buf, limit(len), flags) : recv(fd, buf, limit(len), 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return portable(errno);
    *out = (size_t)n;
    return 0;
}

#define TRANSFER int fd, void *buf, size_t len, size_t *out
static int stream_transfer(TRANSFER, int writing) {
    int raw = __silex_net_stream_acquire(fd);
    int rc = raw < 0 ? SX_EINVAL : transfer(raw, buf, len, out, writing);
    if (raw >= 0) unlock_stream(raw);
    return rc;
}
int __silex_net_tcp_read(TRANSFER) { return stream_transfer(fd, buf, len, out, 0); }
int __silex_net_tcp_write(TRANSFER) { return stream_transfer(fd, buf, len, out, 1); }
int __silex_net_udp_send(TRANSFER) { return transfer(fd, buf, len, out, 1); }

int __silex_net_udp_recv_from(int fd, void *buf, size_t len, NetAddrV4 *peer, size_t *out) {
    struct sockaddr_storage addr;
    socklen_t size = sizeof addr;
    ssize_t n;
#ifdef __APPLE__
    // Darwin recvfrom reports copied bytes. Receive the full datagram to detect truncation.
    unsigned char packet[65536];
    void *dst = packet;
    size_t capacity = sizeof packet;
#else
    void *dst = buf;
    size_t capacity = limit(len);
#endif
    do {
        n = recvfrom(fd, dst, capacity, MSG_TRUNC, (struct sockaddr *)&addr, &size);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return portable(errno);
    if ((size_t)n > len) return SX_EMSGSIZE;
    if (addr.ss_family != AF_INET) return SX_EINVAL;
    struct sockaddr_in *src = (struct sockaddr_in *)&addr;
    *peer = (NetAddrV4){src->sin_addr.s_addr, ntohs(src->sin_port), 0};
#ifdef __APPLE__
    if (n) memcpy(buf, packet, (size_t)n);
#endif
    *out = (size_t)n;
    return 0;
}

int __silex_net_tcp_close(int handle) {
    int fd = __silex_net_stream_acquire(handle);
    int rc = SX_EINVAL;
    if (fd >= 0) {
        streams[fd].live = 0;
        ++streams[fd].generation;
        rc = close(fd) ? portable(errno) : 0;
    }
    if (fd >= 0) unlock_stream(fd);
    return rc;
}
int __silex_net_listener_close(int fd) { return close(fd) ? portable(errno) : 0; }
int __silex_net_udp_close(int fd) { return close(fd) ? portable(errno) : 0; }
