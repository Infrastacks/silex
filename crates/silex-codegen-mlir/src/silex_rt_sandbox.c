#ifndef SILEX_RT_OS_INCLUDED
#include "silex_rt_os.h"
#endif
#include <sys/resource.h>
// Startup only. No user code runs after an error.
#ifdef __APPLE__
#include <libproc.h>
#include <sandbox.h>
static int scrub(void) {
    // Reject a full list. A truncated list cannot prove that every fd was seen.
    static struct proc_fdinfo fds[65536];
    errno = 0;
    int n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, fds, sizeof fds);
    if (n < 0 || (!n && errno) || (size_t)n >= sizeof fds || n % sizeof fds[0]) return -1;
    for (size_t i = 0; i < (size_t)n / sizeof fds[0]; ++i)
        if (fds[i].proc_fd >= 3 && close(fds[i].proc_fd)) return -1;
    return 0;
}
#else
static int scrub(void) {
    if (sx_close_range(3, ~0U, 0, 0)) return -1;
    return 0;
}
#endif

static unsigned le16(const uint8_t *p) { return p[0] | (unsigned)p[1] << 8; }

static int validate(const uint8_t *p, size_t n) {
    if (!p || n < 4 || (p[0] == 1 ? (p[1] & ~3U) : p[0] == 2 ? (p[1] & ~7U) : 1U) || le16(p+2) > 64) return SX_EINVAL;
    unsigned count = le16(p+2);
    size_t pos = 4;
    for (unsigned i = 0; i < count; ++i) {
        if (n-pos < 3 || (p[pos] != 1 && p[pos] != 2)) return SX_EINVAL;
        size_t len = le16(p+pos+1);
        pos += 3;
        if (!len || len > 256 || len > n-pos || p[pos] != '/') return SX_EINVAL;
        const uint8_t *root = p + pos;
        size_t start = 1;
        for (size_t j = 1; len > 1 && j <= len; ++j) {
            if (j == len || root[j] == '/') {
                if (j == start || (root[start] == '.' &&
                    (j-start == 1 || (j-start == 2 && root[start+1] == '.')))) return SX_EINVAL;
                start = j+1;
            } else if (root[j] < 33 || root[j] > 126 || root[j] == '\\' || root[j] == '"')
                return SX_EINVAL;
        }
        pos += len;
    }
    return pos == n ? 0 : SX_EINVAL;
}

#ifdef __APPLE__
typedef struct { char bytes[16384]; size_t used; } Profile;
static int append(Profile *profile, const char *s, size_t n) {
    if (n >= sizeof profile->bytes - profile->used) return -1;
    for (size_t i = 0; i < n; ++i) profile->bytes[profile->used++] = s[i];
    profile->bytes[profile->used] = 0;
    return 0;
}
#define ADD(s) if (append(&profile, s, sizeof(s)-1)) return SX_E2BIG
static int confine(const uint8_t *p) {
    Profile profile;
    profile.used = 0;
    ADD("(version 1) (deny default)\n"
        "(allow process-info-pidinfo (target self))\n"
        "(allow sysctl-read (sysctl-name \"hw.ncpu\") (sysctl-name \"hw.pagesize\") "
        "(sysctl-name \"kern.osrelease\"))\n");
    unsigned count = le16(p+2);
    p += 4;
    for (unsigned i = 0; i < count; ++i) {
        unsigned len = le16(p+1);
        ADD("(allow file-read* ");
        if (*p == 2) { ADD("file-write* "); }
        ADD("(subpath \"");
        if (append(&profile, (const char *)p+3, len)) return SX_E2BIG;
        ADD("\"))\n");
        p += len+3;
    }
    char *error = NULL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    int rc = sandbox_init(profile.bytes, 0, &error);
    if (error) sandbox_free_error(error);
#pragma clang diagnostic pop
    return rc ? SX_EPERM : 0;
}
#else
#include <sys/mman.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>

STUB(create_ruleset, 444)
STUB(add_rule, 445)
STUB(restrict_self, 446)
#ifdef __x86_64__
STUB(install_filter, 317)
#define ARCH AUDIT_ARCH_X86_64
enum { Map = 9, Protect = 10 };
// read write pread64 pwrite64 close fstat newfstatat fcntl fsync ftruncate openat2
// brk munmap rt_sigaction rt_sigprocmask rt_sigreturn clock_gettime
// exit exit_group getpid gettid futex sched_yield rseq restart_syscall geteuid
static const unsigned core[] = {0,1,17,18,3,5,262,72,74,77,437,
    12,11,13,14,15,228,60,231,39,186,202,24,334,219,107};
#else
STUB(install_filter, 277)
#define ARCH AUDIT_ARCH_AARCH64
enum { Map = 222, Protect = 226 };
// Same order as the x86_64 table.
static const unsigned core[] = {63,64,67,68,57,80,79,25,82,46,437,
    214,215,134,135,139,113,93,94,172,178,98,124,293,128,175};
#endif

static int filter(int allow_thread, int allow_rng) {
    enum { N = sizeof core / sizeof core[0] };
    struct sock_filter code[2*N+32];
    unsigned k = 0;
#define EMIT(insn) do { \
    if (k >= sizeof code / sizeof code[0]) return SX_E2BIG; \
    code[k++] = (struct sock_filter)insn; \
} while (0)
#define DENY BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)
    EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)));
    EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0));
    EMIT(DENY);
    EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
#ifdef __x86_64__
    EMIT(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000, 0, 1));
    EMIT(DENY);
#endif
    // Both supported audit architectures are little endian. Linux takes
    // prot from the low word. High bits cannot hide an executable mapping.
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error unsupported seccomp argument byte order
#endif
    EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, Map, 1, 0));
    EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, Protect, 0, 4));
    EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])));
    EMIT(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1));
    EMIT(DENY);
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    if (allow_rng) {
#ifdef __x86_64__
        enum { Random = 318 };
#else
        enum { Random = 278 };
#endif
        EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, Random, 0, 1));
        EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }
    if (allow_thread) {
#ifdef __x86_64__
        enum { Clone = 56, Robust = 273, Advise = 28 };
#else
        enum { Clone = 220, Robust = 99, Advise = 233 };
#endif
        // Force clone3 callers to fall back to clone with visible flags.
        EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 435, 0, 1));
        EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS));
        EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, Robust, 0, 1));
        EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, Advise, 0, 1));
        EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, Clone, 0, 5));
        EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])));
        // Require CLONE_THREAD and reject all namespace flags, including NEWTIME.
        EMIT(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x7e030080U));
        EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x10000, 0, 1));
        EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        EMIT(DENY);
    }
    for (unsigned i = 0; i < N; ++i) {
        EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, core[i], 0, 1));
        EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }
    EMIT(DENY);
    struct sock_fprog program = { (unsigned short)k, code };
    return install_filter(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC,
                          (long)&program, 0) == 0 ? 0 : SX_EPERM;
}

// Fixed Landlock ABI v3, including all rights introduced by v1 and v2.
enum {
    EXECUTE = 1, WRITE_FILE = 2, READ_FILE = 4, READ_DIR = 8, REMOVE_DIR = 16,
    REMOVE_FILE = 32, MAKE_CHAR = 64, MAKE_DIR = 128, MAKE_REG = 256,
    MAKE_SOCK = 512, MAKE_FIFO = 1024, MAKE_BLOCK = 2048, MAKE_SYM = 4096,
    REFER = 8192, TRUNCATE = 16384
};
static int confine(const uint8_t *p) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return SX_EPERM;
    if (create_ruleset(0, 0, 1, 0) < 3) return SX_ENOSYS;
    uint64_t handled_access_fs = EXECUTE | WRITE_FILE | READ_FILE | READ_DIR | REMOVE_DIR |
        REMOVE_FILE | MAKE_CHAR | MAKE_DIR | MAKE_REG | MAKE_SOCK | MAKE_FIFO | MAKE_BLOCK |
        MAKE_SYM | REFER | TRUNCATE;
    int rules = (int)create_ruleset((long)&handled_access_fs, sizeof handled_access_fs, 0, 0);
    if (rules < 0) return SX_EPERM;
    int allow_thread = p[1] & 1, allow_rng = p[1] & 4;
    unsigned count = le16(p+2);
    p += 4;
    for (unsigned i = 0; i < count; ++i) {
        char root[257];
        unsigned len = le16(p+1);
        for (unsigned j = 0; j < len; ++j) root[j] = p[3+j];
        root[len] = 0;
        int fd = checked_open(AT_FDCWD, root, O_PATH | O_CLOEXEC);
        if (fd < 0) goto fail;
        struct stat st;
        struct __attribute__((packed)) { uint64_t access; int32_t parent; } rule =
            { READ_FILE | READ_DIR, fd };
        if (*p == 2) rule.access |= WRITE_FILE | REMOVE_DIR | REMOVE_FILE |
                                    MAKE_DIR | MAKE_REG | TRUNCATE;
        int bad = fstat(fd, &st) || !S_ISDIR(st.st_mode) || add_rule(rules, 1, (long)&rule, 0);
        if (close(fd) || bad) goto fail;
        p += len+3;
    }
    if (restrict_self(rules, 0, 0, 0)) goto fail;
    if (close(rules)) return SX_EIO;
    return filter(allow_thread, allow_rng);
fail:
    close(rules);
    return SX_EPERM;
}
#endif

#include <poll.h>
#include <signal.h>

#ifdef SILEX_STDIO
#include <stdatomic.h>

static atomic_flag taken = ATOMIC_FLAG_INIT;
typedef struct { int input, output; } StdioPair;

int __silex_stdio_take(StdioPair *out) {
    if (atomic_flag_test_and_set(&taken)) return 16;
    *out = (StdioPair){0, 1};
    return 0;
}

static int stream_io(int fd, void *buf, uint64_t n, uint64_t *out, int writing) {
    if (fd != writing) return SX_EINVAL;
    if (n > 0x7ffff000) n = 0x7ffff000;
    ssize_t rc;
    do { rc = writing ? write(fd, buf, n) : read(fd, buf, n); }
    while (rc < 0 && errno == EINTR);
    if (rc < 0) return errno == EPIPE ? SX_EPIPE : errno == EAGAIN ? SX_EAGAIN : SX_EIO;
    *out = (uint64_t)rc;
    return 0;
}
int __silex_stdin_read(int fd, void *buf, uint64_t n, uint64_t *out) {
    return stream_io(fd, buf, n, out, 0);
}
int __silex_stdout_write(int fd, void *buf, uint64_t n, uint64_t *out) {
    return stream_io(fd, buf, n, out, 1);
}
int __silex_stdin_close(int fd) { return fd != 0 || close(fd) ? SX_EIO : 0; }
int __silex_stdout_close(int fd) { return fd != 1 || close(fd) ? SX_EIO : 0; }
#endif

// Use only fixed stage names. Never include a policy path or Seatbelt text.
// Polling leaves the parent's open file description unchanged.
static void diagnostic_timeout(int signo) {
    (void)signo;
    _exit(126);
}

static _Noreturn void fail_start(int fd, const char *stage, unsigned error) {
    struct pollfd pfd = { .fd = fd, .events = POLLOUT };
    struct sigaction action = { .sa_handler = SIG_IGN };
    if (fd >= 0 && poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLOUT) &&
        !(pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) &&
        !sigemptyset(&action.sa_mask) && !sigaction(SIGPIPE, &action, NULL)) {
        char line[96] = "silex-sandbox: stage=";
        size_t pos = sizeof "silex-sandbox: stage=" - 1;
        while (*stage && pos < sizeof line - 20) line[pos++] = *stage++;
        const char *label = " errno=";
        while (*label) line[pos++] = *label++;
        char digits[10];
        unsigned count = 0;
        do {
            digits[count++] = '0' + error % 10;
            error /= 10;
        } while (error);
        while (count) line[pos++] = digits[--count];
        line[pos++] = '\n';
        // A competing writer can consume POLLOUT after poll returns.
        // Bound that race even if the parent blocked or ignored SIGALRM.
        action.sa_handler = diagnostic_timeout;
        sigset_t mask;
        if (sigaction(SIGALRM, &action, NULL) || sigemptyset(&mask) ||
            sigaddset(&mask, SIGALRM) || sigprocmask(SIG_UNBLOCK, &mask, NULL))
            _exit(126);
        alarm(1);
        ssize_t ignored = write(fd, line, pos);
        (void)ignored;
    }
    _exit(126);
}

int __silex_sandbox_init(const uint8_t *p, size_t n) {
    int e = validate(p, n);
    if (e) fail_start(2, "policy", e);
    int streams = p[1] & 2;
#ifdef SILEX_STDIO
    if (!streams) fail_start(2, "policy", EINVAL);
#else
    if (streams) fail_start(2, "policy", EINVAL);
#endif
    if (scrub()) fail_start(2, "scrub", errno ? errno : EIO);
    int diag_fd = -1;
    if (fcntl(2, F_GETFD) >= 0) {
        diag_fd = fcntl(2, F_DUPFD_CLOEXEC, 3);
        if (diag_fd < 0) fail_start(2, "duplicate", errno);
    } else if (errno != EBADF) {
        fail_start(2, "stderr", errno);
    }
#ifdef SILEX_STDIO
    struct stat input, output;
    if (fstat(0, &input) || fstat(1, &output)) fail_start(diag_fd, "fifo", errno);
    if (!S_ISFIFO(input.st_mode) || !S_ISFIFO(output.st_mode))
        fail_start(diag_fd, "fifo", EINVAL);
    struct sigaction action = { .sa_handler = SIG_IGN };
    if (sigemptyset(&action.sa_mask) || sigaction(SIGPIPE, &action, NULL))
        fail_start(diag_fd, "signal", errno);
#endif
#ifdef __APPLE__
    int fd = open("/dev/null", O_RDWR | O_CLOEXEC);
#else
    int fd = checked_open(AT_FDCWD, "/dev/null", O_RDWR | O_CLOEXEC);
#endif
    if (fd < 0) fail_start(diag_fd, "null", errno);
    for (int i = streams ? 2 : 0; i < 3; ++i)
        if (dup2(fd, i) < 0) fail_start(diag_fd, "redirect", errno);
    if (fd > 2 && close(fd)) fail_start(diag_fd, "redirect", errno);
    struct rlimit zero = { 0, 0 };
    if (setrlimit(RLIMIT_CORE, &zero)) fail_start(diag_fd, "rlimit", errno);
#ifdef __linux__
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)) fail_start(diag_fd, "dumpable", errno);
#endif
    e = confine(p);
#ifdef __APPLE__
    if (e) fail_start(diag_fd, "seatbelt", e);
#else
    if (e) fail_start(diag_fd, "confine", e);
#endif
    if (diag_fd >= 0 && close(diag_fd)) fail_start(diag_fd, "close", errno);
    return 0;
}
