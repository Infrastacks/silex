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
