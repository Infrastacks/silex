// All pointers denote checked host views or compiler-owned constants.
#include <signal.h>
#include <poll.h>
#include <time.h>
#include <limits.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/wait.h>
#ifdef __APPLE__
#include <spawn.h>
static int checked_open(int dir, const char *path, int flags) {
    return openat(dir, path, flags | O_NOFOLLOW);
}
#endif

typedef struct { int reader, writer; } PipePair;
typedef struct { uint8_t kind, pad[3]; int32_t code; } ProcExit;
_Static_assert(sizeof(PipePair) == 8 && sizeof(ProcExit) == 8, "process ABI");

static int portable(int e) {
    switch (e) {
#define MAP(code) case code: return SX_##code
        MAP(EPERM); MAP(ENOENT); MAP(E2BIG); MAP(EAGAIN); MAP(EACCES);
        MAP(EINVAL); MAP(EMFILE); MAP(EPIPE); MAP(ENOSYS);
#undef MAP
        case ENOTDIR: case ELOOP: case ENOEXEC: return SX_EACCES;
        default: return SX_EIO;
    }
}

static int floor_fd(int fd) {
    if (fd < 0 || fd >= 3) return fd;
    int copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    int saved = errno;
    close(fd);
    errno = saved;
    return copy;
}

int __silex_proc_pipe(PipePair *out) {
    int f[2];
#ifdef __linux__
    if (pipe2(f, O_CLOEXEC)) return portable(errno);
#else
    if (pipe(f)) return portable(errno);
    if (fcntl(f[0], F_SETFD, FD_CLOEXEC) || fcntl(f[1], F_SETFD, FD_CLOEXEC)
        || fcntl(f[1], F_SETNOSIGPIPE, 1)) goto fail;
#endif
    if ((f[0] = floor_fd(f[0])) < 0 || (f[1] = floor_fd(f[1])) < 0) goto fail;
    *out = (PipePair){ f[0], f[1] };
    return 0;
fail: {
    int e = portable(errno);
    if (f[0] >= 0) close(f[0]);
    if (f[1] >= 0) close(f[1]);
    return e;
}
}

static int transfer(int fd, void *buf, uint64_t n, uint64_t *out, int writing) {
    if (fd < 3) return SX_EINVAL;
    if (n > 0x7ffff000) n = 0x7ffff000;
    ssize_t rc;
    do { rc = writing ? write(fd, buf, n) : read(fd, buf, n); }
    while (rc < 0 && errno == EINTR);
    if (rc < 0) return portable(errno);
    *out = (uint64_t)rc;
    return 0;
}
int __silex_proc_pipe_read(int fd, void *buf, uint64_t n, uint64_t *out) {
    return transfer(fd, buf, n, out, 0);
}
int __silex_proc_pipe_write(int fd, void *buf, uint64_t n, uint64_t *out) {
    return transfer(fd, buf, n, out, 1);
}
int __silex_proc_pipe_read_close(int fd) {
    if (fd < 3) return SX_EINVAL;
    return close(fd) ? portable(errno) : 0;
}
int __silex_proc_pipe_write_close(int fd) {
    return __silex_proc_pipe_read_close(fd);
}

// Keep a reference to each checked directory until its child is open.
static int executable(const char *path, int *out) {
    size_t n = strlen(path);
    if (n < 2 || n > 256 || path[0] != '/') return SX_EACCES;
    int fd = AT_FDCWD;
    char part[257] = "/";
    size_t i = 1;
    for (;;) {
        int leaf = i == n;
        int next = checked_open(fd, part, O_RDONLY | O_CLOEXEC |
                                (leaf ? O_NONBLOCK : O_DIRECTORY));
        int saved = errno;
        if (fd >= 0) close(fd);
        if (next < 0) return portable(saved);
        fd = next;
        struct stat st;
        if (fstat(fd, &st) || (st.st_uid && st.st_uid != geteuid()) || (st.st_mode & 0022))
            break;
        if (leaf) {
            uint32_t magic;
            if (!S_ISREG(st.st_mode) || !(st.st_mode & 0111) || (st.st_mode & (S_ISUID | S_ISGID))
                || pread(fd, &magic, 4, 0) != 4) break;
#ifdef __linux__
            if (magic != 0x464c457f) break;
#else
            if (magic != 0xfeedfacf && magic != 0xcffaedfe &&
                magic != 0xcafebabe && magic != 0xbebafeca) break;
#endif
            *out = fd;
            return 0;
        }
        if (!S_ISDIR(st.st_mode)) break;
        if (i > 1) ++i;
        size_t start = i;
        while (i < n && path[i] != '/') {
            unsigned char ch = path[i];
            if (ch < 33 || ch > 126 || ch == '"' || ch == '\\') goto denied;
            part[i - start] = path[i];
            ++i;
        }
        size_t len = i - start;
        if (!len || (part[0] == '.' && (len == 1 || (len == 2 && part[1] == '.')))) break;
        part[len] = 0;
    }
denied:
    close(fd);
    return SX_EACCES;
}

typedef struct { uint32_t generation; pid_t pid; } Slot;
static Slot slots[64];
static atomic_flag lock = ATOMIC_FLAG_INIT;
static void acquire(void) { while (atomic_flag_test_and_set(&lock)) {} }
static void release(void) { atomic_flag_clear(&lock); }

// pid == -1 reserves a slot during spawn or reap. Never recycle a generation.
static int reap(pid_t pid, int terminate) {
    if (terminate && kill(pid, SIGKILL) && errno != ESRCH) _exit(127);
    int status;
    pid_t r;
    do { r = waitpid(pid, &status, 0); } while (r < 0 && errno == EINTR);
    if (r != pid || (!WIFEXITED(status) && !WIFSIGNALED(status))) _exit(127);
    return status;
}

// Recompute the remaining interval after every wakeup, including EINTR.
static int64_t now_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) _exit(127);
    return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}
static int remaining(int64_t deadline) {
    int64_t ns = deadline - now_ns();
    if (ns <= 0) return 0;
    int64_t ms = (ns + 999999) / 1000000;
    return ms > INT_MAX ? INT_MAX : (int)ms;
}
int __silex_proc_pipe_read_timeout(int fd, void *buf, uint64_t n, uint32_t ms, uint64_t *out) {
    if (fd < 3) return SX_EINVAL;
    if (!n) { *out = 0; return 0; }
    int64_t deadline = now_ns() + (int64_t)ms * 1000000;
    // Another reader can drain the pipe between poll and read.
    int saved_flags = fcntl(fd, F_GETFL, 0);
    if (saved_flags < 0) return portable(errno);
    int changed = !(saved_flags & O_NONBLOCK);
    if (changed && fcntl(fd, F_SETFL, saved_flags | O_NONBLOCK) < 0)
        return portable(errno);
    int result = 110;
    struct pollfd p = {fd, POLLIN, 0};
    for (;;) {
        int rc = poll(&p, 1, remaining(deadline));
        if (rc > 0) {
            ssize_t count = read(fd, buf, n > 0x7ffff000 ? 0x7ffff000 : n);
            if (count >= 0) { *out = (uint64_t)count; result = 0; break; }
            if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                result = portable(errno);
                break;
            }
        } else if (rc < 0 && errno != EINTR) {
            result = portable(errno);
            break;
        }
        if (!remaining(deadline)) break;
    }
    if (changed) {
        while (fcntl(fd, F_SETFL, saved_flags) < 0)
            if (errno != EINTR) return portable(errno);
    }
    return result;
}

static int finish(uint64_t h, ProcExit *out, int terminate, int64_t deadline) {
    uint32_t i = (uint32_t)h;
    if (i >= 64) return SX_EINVAL;
    acquire();
    pid_t pid = slots[i].pid;
    if (pid <= 0 || slots[i].generation != h >> 32) {
        release();
        return SX_EINVAL;
    }
    slots[i].pid = -1;
    release();
    int status, error = 0;
    if (deadline < 0) status = reap(pid, terminate);
    else for (;;) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid && (WIFEXITED(status) || WIFSIGNALED(status))) break;
        if (r < 0 && errno != EINTR) _exit(127);
        int left = remaining(deadline);
        if (!left || (poll(NULL, 0, left > 5 ? 5 : left) < 0 && errno != EINTR)) {
            error = left ? SX_EIO : 110;
            status = reap(pid, 1);
            break;
        }
    }
    acquire();
    slots[i].pid = 0;
    release();
    if (error) return error;
    *out = (ProcExit){ WIFSIGNALED(status) ? 1 : 0, {0,0,0},
        WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status) };
    return 0;
}
int __silex_proc_wait(uint64_t h, ProcExit *out) { return finish(h, out, 0, -1); }
int __silex_proc_kill(uint64_t h, ProcExit *out) { return finish(h, out, 1, -1); }
int __silex_proc_wait_timeout(uint64_t h, uint32_t ms, ProcExit *out) {
    return finish(h, out, 0, now_ns() + (int64_t)ms * 1000000);
}

#ifdef __linux__
static _Noreturn void child_fail(int status_w) {
    int e = errno;
    while (write(status_w, &e, sizeof e) < 0 && errno == EINTR) {}
    _exit(127);
}

static int launch(pid_t *pid, int exe, char **argv, char **env, int io[3]) {
    int status[2];
    if (pipe2(status, O_CLOEXEC)) return portable(errno);
    *pid = fork();
    if (!*pid) {
        int w = status[1];
        if (exe < 5 && (exe = fcntl(exe, F_DUPFD_CLOEXEC, 5)) < 0) child_fail(w);
        if (w < 5) {
            int copy = fcntl(w, F_DUPFD_CLOEXEC, 5);
            if (copy < 0) child_fail(w);
            w = copy;
        }
        // All stdio sources were raised above 2 before fork.
        for (int i = 0; i < 3; ++i) if (dup2(io[i], i) < 0) child_fail(w);
        if (dup2(exe, 3) < 0 || fcntl(3, F_SETFD, FD_CLOEXEC) || dup2(w, 4) < 0)
            child_fail(w);
        w = 4;
        struct sigaction action = { .sa_handler = SIG_DFL };
        if (fcntl(w, F_SETFD, FD_CLOEXEC) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
            || sigemptyset(&action.sa_mask) || sigaction(SIGPIPE, &action, NULL)
            || sigaction(SIGCHLD, &action, NULL) || sigprocmask(SIG_SETMASK, &action.sa_mask, NULL)
            || sx_close_range(5, ~0U, 0, 0)) child_fail(w);
        fexecve(3, argv, env);
        child_fail(w);
    }
    int e = errno;
    close(status[1]);
    if (*pid < 0) { close(status[0]); return portable(e); }
    ssize_t count;
    do { count = read(status[0], &e, sizeof e); } while (count < 0 && errno == EINTR);
    close(status[0]);
    if (!count) return 0;
    reap(*pid, count != sizeof e);
    return count == sizeof e ? portable(e) : SX_EIO;
}
#else
static int launch(pid_t *pid, int exe, char **argv, char **env, int io[3]) {
    // Darwin has no fexecve. The path must be protected from same-uid replacement.
    (void)exe;
    posix_spawnattr_t attr;
    posix_spawn_file_actions_t files;
    sigset_t mask, defaults;
    if (sigemptyset(&mask) || sigemptyset(&defaults) || sigaddset(&defaults, SIGPIPE)
        || sigaddset(&defaults, SIGCHLD)) return SX_EIO;
    int e = posix_spawnattr_init(&attr);
    if (e) return portable(e);
    e = posix_spawn_file_actions_init(&files);
    int initialized = !e;
    if (!e) e = posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT |
                                         POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
    if (!e) e = posix_spawnattr_setsigdefault(&attr, &defaults);
    if (!e) e = posix_spawnattr_setsigmask(&attr, &mask);
    for (int i = 1; !e && i < 3; ++i) {
        if (io[i] >= 3 && fcntl(io[i], F_SETNOSIGPIPE, 0) < 0) e = errno;
    }
    for (int i = 0; !e && i < 3; ++i) e = posix_spawn_file_actions_adddup2(&files, io[i], i);
    if (!e) e = posix_spawn(pid, argv[0], &files, &attr, argv, env);
    int cleanup = initialized ? posix_spawn_file_actions_destroy(&files) : 0;
    if (posix_spawnattr_destroy(&attr) || cleanup) {
        if (!e) reap(*pid, 1);
        return SX_EIO;
    }
    return e ? portable(e) : 0;
}
#endif

static int spawn(const char *path, const void *data, uint64_t n, int io[3], uint64_t *out) {
    char snapshot[8192], *argv[66], *env[] = {NULL};
    if (n > sizeof snapshot) return SX_E2BIG;
    if (n) memcpy(snapshot, data, n);
    if (n && snapshot[n-1]) return SX_EINVAL;
    argv[0] = (char *)path;
    unsigned argc = 1;
    for (size_t i = 0; i < n; ++i) {
        if (!i || !snapshot[i-1]) {
            if (argc == 65) return SX_E2BIG;
            argv[argc++] = snapshot + i;
        }
    }
    argv[argc] = NULL;
    int exe = -1;
    int e = executable(path, &exe);
    if (e) return e;
    struct sigaction action = { .sa_handler = SIG_DFL };
    if (sigemptyset(&action.sa_mask) || sigaction(SIGCHLD, &action, NULL)) {
        close(exe);
        return SX_EIO;
    }
    acquire();
    unsigned i = 0;
    while (i < 64 && (slots[i].pid || slots[i].generation == UINT32_MAX)) ++i;
    if (i == 64) { release(); close(exe); return SX_EMFILE; }
    slots[i].pid = -1;
    release();
    pid_t pid = -1;
    e = launch(&pid, exe, argv, env, io);
    close(exe);
    acquire();
    slots[i].pid = e ? 0 : pid;
    if (!e) *out = ((uint64_t)++slots[i].generation << 32) | i;
    release();
    return e;
}

int __silex_proc_spawn(const char *path, const void *data, uint64_t n, uint64_t *out) {
    int fd = floor_fd(checked_open(AT_FDCWD, "/dev/null", O_RDWR | O_CLOEXEC));
    if (fd < 0) return portable(errno);
    int io[] = {fd, fd, fd};
    int e = spawn(path, data, n, io, out);
    close(fd);
    return e;
}
int __silex_proc_spawn_io(const char *path, const void *data, uint64_t n,
                          int in, int out, int err, uint64_t *handle) {
    int io[] = {in, out, err};
    int e = SX_EINVAL;
    if (in >= 3 && out >= 3 && err >= 3 && in != out && in != err && out != err)
        e = spawn(path, data, n, io, handle);
    if (in >= 3) close(in);
    if (out >= 3 && out != in) close(out);
    if (err >= 3 && err != in && err != out) close(err);
    return e;
}
