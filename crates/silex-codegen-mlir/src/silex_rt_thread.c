#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef void (*trampoline)(uintptr_t, uintptr_t);
enum state { FREE, LIVE, JOINING, RETIRED };
struct slot {
    enum state state;
    uint32_t generation;
    pthread_t thread;
    trampoline run;
    void *args, *result;
    size_t arg_size, ret_size, ret_align;
    atomic_uint completed;
};
static struct slot slots[64];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static void check(int error) {
    if (error) _exit(125);
}

enum { THREAD_MAX_TRANSFER = 65536, THREAD_MAX_ALIGN = 4096 };
static void *allocate(size_t size, size_t align) {
    check(size > THREAD_MAX_TRANSFER || !align || align > THREAD_MAX_ALIGN || (align & (align - 1)));
    if (!size) return NULL;
    void *p;
    check(posix_memalign(&p, align < sizeof(void *) ? sizeof(void *) : align, size));
    return p;
}

static void wipe(void *p, size_t n) {
    volatile unsigned char *bytes = p;
    while (n) bytes[--n] = 0;
    free(p);
}

static void *worker(void *opaque) {
    struct slot *s = opaque;
    s->run((uintptr_t)s->args, (uintptr_t)s->result);
    atomic_store_explicit(&s->completed, 1, memory_order_release);
    return NULL;
}

uint64_t __silex_thread_spawn(trampoline run, uintptr_t src, size_t arg_size,
                              size_t arg_align, size_t ret_size, size_t ret_align) {
    check(!run || (arg_size && !src));
    check(pthread_mutex_lock(&lock));
    uint32_t i = 0;
    while (i < 64 && slots[i].state != FREE) ++i;
    check(i == 64);
    struct slot *s = &slots[i];
    s->args = allocate(arg_size, arg_align);
    s->result = allocate(ret_size, ret_align);
    if (arg_size) memcpy(s->args, (const void *)src, arg_size);
    s->arg_size = arg_size;
    s->ret_size = ret_size;
    s->ret_align = ret_align;
    s->run = run;
    atomic_store_explicit(&s->completed, 0, memory_order_relaxed);
    uint64_t handle = ((uint64_t)++s->generation << 32) | i;
    pthread_attr_t attr;
    check(pthread_attr_init(&attr));
    check(pthread_attr_setstacksize(&attr, 2 * 1024 * 1024));
    check(pthread_create(&s->thread, &attr, worker, s));
    check(pthread_attr_destroy(&attr));
    s->state = LIVE;
    check(pthread_mutex_unlock(&lock));
    return handle;
}

void __silex_thread_join(uint64_t handle, uintptr_t dst, size_t size, size_t align) {
    check(pthread_mutex_lock(&lock));
    uint32_t i = (uint32_t)handle;
    check(i >= 64);
    struct slot *s = &slots[i];
    check(s->state != LIVE || s->generation != handle >> 32 ||
          s->ret_size != size || s->ret_align != align || (size && !dst));
    s->state = JOINING;
    check(pthread_mutex_unlock(&lock));

    check(pthread_join(s->thread, NULL));
    check(atomic_load_explicit(&s->completed, memory_order_acquire) != 1);
    if (size) memcpy((void *)dst, s->result, size);
    wipe(s->args, s->arg_size);
    wipe(s->result, size);
    check(pthread_mutex_lock(&lock));
    s->state = s->generation == UINT32_MAX ? RETIRED : FREE;
    check(pthread_mutex_unlock(&lock));
}

#include <errno.h>

enum { PAR_MAX_THREADS = 64, PAR_MAX_ARGS = 8 };
static atomic_size_t par_busy;
typedef void (*par_trampoline)(size_t, void *, size_t, const void *);
struct silex_par_state {
    atomic_size_t next_chunk;
    size_t num_chunks, chunk_len, out_len, elem_size;
    void *out_ptr;
    const void *ctx;
    par_trampoline run;
};

static size_t par_reserve(size_t want) {
    size_t busy = atomic_load_explicit(&par_busy, memory_order_relaxed);
    for (;;) {
        size_t free_slots = PAR_MAX_THREADS - busy;
        size_t n = want < free_slots ? want : free_slots;
        if (!n || atomic_compare_exchange_weak_explicit(
                &par_busy, &busy, busy + n, memory_order_relaxed, memory_order_relaxed))
            return n;
    }
}

// The terminal value is a sentinel, even when it is SIZE_MAX.
static size_t par_claim(struct silex_par_state *st) {
    size_t idx = atomic_load_explicit(&st->next_chunk, memory_order_relaxed);
    while (idx < st->num_chunks && !atomic_compare_exchange_weak_explicit(
            &st->next_chunk, &idx, idx + 1, memory_order_relaxed, memory_order_relaxed)) {}
    return idx;
}

static void silex_par_claim_loop(struct silex_par_state *st) {
    for (;;) {
        size_t idx = par_claim(st);
        if (idx >= st->num_chunks) break;
        size_t start = idx * st->chunk_len;
        size_t rem = st->out_len - start;
        size_t take = st->chunk_len < rem ? st->chunk_len : rem;
        st->run(idx, (uint8_t *)st->out_ptr + start * st->elem_size, take, st->ctx);
    }
}

static void *par_worker(void *opaque) {
    check(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL));
    silex_par_claim_loop(opaque);
    return NULL;
}

#ifndef SILEX_PAR_TEST_HOOKS
#define par_create pthread_create
#define par_join pthread_join
#endif

int32_t __silex_par_for_chunks(par_trampoline run, size_t threads, size_t chunk_len,
                               uintptr_t out, size_t len, uintptr_t ctx, size_t elem_size) {
    if (!threads || threads > PAR_MAX_THREADS || !chunk_len || !elem_size || !run)
        return EINVAL;
    if (!len) return 0;
    if (!out || len > SIZE_MAX / elem_size) return EINVAL;
    size_t chunks = (len - 1) / chunk_len + 1;
    struct silex_par_state st = {0, chunks, chunk_len, len, elem_size,
                                 (void *)out, (const void *)ctx, run};
    pthread_t ids[PAR_MAX_THREADS];
    int old_cancel;
    check(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old_cancel));
    size_t reserved = par_reserve((threads < chunks ? threads : chunks) - 1);
    size_t spawned = 0;
    pthread_attr_t attr;
    if (reserved && !pthread_attr_init(&attr)) {
        if (!pthread_attr_setstacksize(&attr, 2 * 1024 * 1024)) {
            while (spawned < reserved) {
                if (par_create(&ids[spawned], &attr, par_worker, &st)) break;
                ++spawned;
            }
        }
        pthread_attr_destroy(&attr);
    }
    atomic_fetch_sub_explicit(&par_busy, reserved - spawned, memory_order_relaxed);
    silex_par_claim_loop(&st);
    for (size_t i = 0; i < spawned; ++i)
        if (par_join(ids[i], NULL)) _exit(126);
    atomic_fetch_sub_explicit(&par_busy, spawned, memory_order_relaxed);
    check(pthread_setcancelstate(old_cancel, NULL));
    return 0;
}
