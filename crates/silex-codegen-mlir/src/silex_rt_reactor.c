// Native reactor ABI. Pointers and lengths come from checked host views.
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

typedef struct { uint64_t token; uint32_t readiness, pad; } NetEvent;
_Static_assert(sizeof(NetEvent) == 16, "NetEvent ABI");

#ifdef __linux__
#include <sys/epoll.h>
typedef struct epoll_event Event;
#else
#include <sys/event.h>
#include <stdatomic.h>
typedef struct kevent Event;

// EV_ADD updates an existing filter. Serialize duplicate checks with changes.
typedef struct { int queue, socket; uint64_t token; unsigned interest; } Registration;
static Registration registrations[256];
static atomic_flag lock = ATOMIC_FLAG_INIT;
static void acquire(void) { while (atomic_flag_test_and_set(&lock)) {} }
static void release(void) { atomic_flag_clear(&lock); }

static int change(int q, int fd, int filter, int flags, uint64_t token) {
    Event ev;
    EV_SET(&ev, fd, filter, flags, 0, 0, (void *)(uintptr_t)token);
    int rc;
    do { rc = kevent(q, &ev, 1, NULL, 0, NULL); } while (rc < 0 && errno == EINTR);
    return rc < 0 ? errno : 0;
}

// Closing a socket removes its filters. EV_ENABLE preserves the stored token
// on live filters. Only ENOENT for every requested filter proves staleness.
static int evict_stale(Registration *r) {
    if ((r->interest & 1) && change(r->queue, r->socket, EVFILT_READ, EV_ENABLE, r->token) != ENOENT)
        return 0;
    if ((r->interest & 2) && change(r->queue, r->socket, EVFILT_WRITE, EV_ENABLE, r->token) != ENOENT)
        return 0;
    r->queue = 0;
    return 1;
}

static int update(int q, int fd, uint64_t token, unsigned interest) {
    int slot = -1;
    for (int i = 0; i < 256; ++i) {
        if (!registrations[i].queue) slot = i;
        if (registrations[i].queue != q || registrations[i].socket != fd) continue;
        if (evict_stale(&registrations[i])) {
            slot = i;
            break;
        }
        if (interest) return SX_EEXIST;
        int r = change(q, fd, EVFILT_READ, EV_DELETE, 0);
        int w = change(q, fd, EVFILT_WRITE, EV_DELETE, 0);
        if (r && r != ENOENT) return portable(r);
        if (w && w != ENOENT) return portable(w);
        registrations[i].queue = 0;
        return 0;
    }
    if (!interest) return SX_ENOENT;
    if (slot < 0) {
        for (int i = 0; i < 256; ++i)
            if (evict_stale(&registrations[i])) slot = i;
        if (slot < 0) return SX_EMFILE;
    }
    int err = 0;
    if (interest & 1) err = change(q, fd, EVFILT_READ, EV_ADD | EV_CLEAR, token);
    if (err) return portable(err);
    if (interest & 2) err = change(q, fd, EVFILT_WRITE, EV_ADD | EV_CLEAR, token);
    if (err) {
        if (interest & 1) change(q, fd, EVFILT_READ, EV_DELETE, 0);
        return portable(err);
    }
    registrations[slot] = (Registration){q, fd, token, interest};
    return 0;
}
#endif

int __silex_reactor_new(int *out) {
#ifdef __linux__
    int q = fd_floor(epoll_create1(EPOLL_CLOEXEC));
#else
    int q = fd_floor(kqueue());
    if (q >= 0 && fcntl(q, F_SETFD, FD_CLOEXEC)) {
        int rc = portable(errno);
        close(q);
        return rc;
    }
#endif
    if (q < 0) return portable(errno);
    *out = q;
    return 0;
}

static int control(int q, int fd, uint64_t token, unsigned interest, int add) {
    if (add && (!interest || interest > 3)) return SX_EINVAL;
#ifdef __linux__
    Event ev = {0};
    ev.events = EPOLLET | EPOLLRDHUP;
    if (interest & 1) ev.events |= EPOLLIN;
    if (interest & 2) ev.events |= EPOLLOUT;
    ev.data.u64 = token;
    return epoll_ctl(q, add ? EPOLL_CTL_ADD : EPOLL_CTL_DEL, fd, &ev) ? portable(errno) : 0;
#else
    acquire();
    int rc = update(q, fd, token, interest);
    release();
    return rc;
#endif
}

#define SOCKET_OPS(kind) \
int __silex_reactor_register_##kind(int q, int fd, uint64_t token, unsigned interest) { \
    return control(q, fd, token, interest, 1); \
} \
int __silex_reactor_deregister_##kind(int q, int fd) { \
    return control(q, fd, 0, 0, 0); \
}
SOCKET_OPS(tcp_listener)
extern int __silex_net_stream_acquire(int handle);
extern void __silex_net_stream_release(int fd);
static int stream_control(int q, int stream, uint64_t token, unsigned interest, int add) {
#ifdef SILEX_REACTOR_ONLY
    // No network runtime is linked, so no stream handle can be live.
    (void)q; (void)stream; (void)token; (void)interest; (void)add;
    return SX_EINVAL;
#else
    int fd = __silex_net_stream_acquire(stream);
    if (fd < 0) return SX_EINVAL;
    int rc = control(q, fd, token, interest, add);
    __silex_net_stream_release(fd);
    return rc;
#endif
}
int __silex_reactor_register_tcp_stream(int q, int stream, uint64_t token, unsigned interest) {
    return stream_control(q, stream, token, interest, 1);
}
int __silex_reactor_deregister_tcp_stream(int q, int stream) {
    return stream_control(q, stream, 0, 0, 0);
}
SOCKET_OPS(udp)

int __silex_reactor_poll(int q, int timeout, NetEvent *events, size_t len, size_t *out) {
    if (!len || timeout < -1) return SX_EINVAL;
    Event batch[64];
    int cap = len < 64 ? (int)len : 64;
    int64_t start = now_ms();
    if (start < 0) return SX_EIO;
    int wait = timeout, count;
    for (;;) {
#ifdef __linux__
        count = epoll_wait(q, batch, cap, wait);
#else
        struct timespec ts = {wait / 1000, (wait % 1000) * 1000000L};
        count = kevent(q, NULL, 0, batch, cap, wait < 0 ? NULL : &ts);
#endif
        if (count >= 0) break;
        if (errno != EINTR) return portable(errno);
        if (timeout >= 0) {
            int64_t now = now_ms();
            if (now < 0) return SX_EIO;
            if (now >= start + timeout) { *out = 0; return 0; }
            wait = (int)(start + timeout - now);
        }
    }
    size_t used = 0;
#ifndef __linux__
    uintptr_t ids[64];
#endif
    for (int i = 0; i < count; ++i) {
        Event e = batch[i];
#ifdef __linux__
        unsigned bits = (e.events & EPOLLIN ? 1 : 0) | (e.events & EPOLLOUT ? 2 : 0);
        if (e.events & (EPOLLHUP | EPOLLERR | EPOLLRDHUP)) bits |= 4;
        events[used++] = (NetEvent){e.data.u64, bits, 0};
#else
        unsigned bits = e.filter == EVFILT_READ ? 1 : 2;
        if (e.flags & (EV_EOF | EV_ERROR)) bits |= 4;
        size_t j = 0;
        while (j < used && ids[j] != e.ident) ++j;
        if (j == used) {
            ids[used] = e.ident;
            events[used++] = (NetEvent){(uintptr_t)e.udata, 0, 0};
        }
        events[j].readiness |= bits;
#endif
    }
    *out = used;
    return 0;
}

int __silex_reactor_close(int q) {
#ifndef __linux__
    acquire();
    for (int i = 0; i < 256; ++i)
        if (registrations[i].queue == q) registrations[i].queue = 0;
    release();
#endif
    return close(q) ? portable(errno) : 0;
}
