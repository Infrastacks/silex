#ifndef SILEX_GPU_RT_H
#include "silex_gpu_rt.h"
#endif
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>

typedef struct {
    unsigned char *base;
    size_t len;
    bool confidential, gpu, live;
} Allocation;

static Allocation buffers[1024];
static size_t used;
// Verified LLVM allocas have lexical lifetimes, independent of heap ownership.
void silex_sim_fail(void);
static Allocation stack_slots[16384];
static size_t depth;
// Constants may be uploaded, but must never be accepted as download destinations.
static Allocation constants[4096];
static size_t constant_count;
// A host registration cannot relabel any part of a heap allocation.
static void check_host_registration(void *base, size_t len) {
    uintptr_t p = (uintptr_t)base;
    if (!p || len > UINTPTR_MAX - p) silex_sim_fail();
    for (size_t i = 0; i < used; ++i) {
        uintptr_t other = (uintptr_t)buffers[i].base;
        if (p <= other ? other - p < len : p - other < buffers[i].len)
            silex_sim_fail();
    }
}
void silex_sim_constant(void *base, size_t len) {
    check_host_registration(base, len);
    for (size_t i = 0; i < constant_count; ++i)
        if (constants[i].base == base && constants[i].len == len) return;
    if (constant_count == 4096) silex_sim_fail();
    constants[constant_count++] = (Allocation){base, len, false, false, true};
}

void silex_sim_push(void *base, size_t len, size_t secret) {
    check_host_registration(base, len);
    if (depth == 16384) silex_sim_fail();
    stack_slots[depth++] = (Allocation){base, len, secret, false, true};
}
void silex_sim_pop(size_t count) {
    if (count > depth) silex_sim_fail();
    depth -= count;
}

static void wipe(Allocation *a) {
    if (a->confidential) {
        volatile unsigned char *p = a->base;
        for (size_t i = 0; i < a->len; ++i) p[i] = 0;
    }
}

void silex_sim_teardown(void) {
    for (size_t i = 0; i < depth; ++i) wipe(&stack_slots[i]);
    for (size_t i = 0; i < used; ++i) wipe(&buffers[i]);
    silex_gpu_rt_shutdown();
    for (size_t i = 0; i < used; ++i) free(buffers[i].base);
    used = depth = constant_count = 0;
}

static void clear_failed_tile(void);
void silex_sim_fail(void) {
    clear_failed_tile();
    silex_sim_teardown();
    _exit(97);
}

static void *allocate(size_t len, bool confidential, bool gpu) {
    if (!len || used == 1024 || len > SIZE_MAX / 2) silex_sim_fail();
    void *p = calloc(len, 1);
    if (!p) silex_sim_fail();
    buffers[used++] = (Allocation){p, len, confidential, gpu, true};
    return p;
}

void *silex_sim_alloc_gpu(size_t len, bool confidential) {
    return allocate(len, confidential, true);
}

void *silex_sim_fixture(size_t len, size_t gpu, size_t confidential) {
    return gpu ? silex_sim_alloc_gpu(len, confidential) : allocate(len, confidential, false);
}

static Allocation *span(uintptr_t p, size_t len, bool gpu, bool confidential) {
    if (!p || len > UINTPTR_MAX - p) silex_sim_fail();
    if (!gpu) {
        for (size_t i = depth; i > 0; --i) {
            Allocation *a = &stack_slots[i - 1];
            uintptr_t base = (uintptr_t)a->base;
            if (p < base || p - base >= a->len) continue;
            if (confidential != a->confidential || len > a->len - (p - base)) silex_sim_fail();
            return a;
        }
    }
    for (size_t i = 0; i < used; ++i) {
        Allocation *a = &buffers[i];
        uintptr_t base = (uintptr_t)a->base;
        if (p < base || p - base >= a->len) continue;
        if (!a->live || gpu != a->gpu || confidential != a->confidential ||
            len > a->len - (p - base)) silex_sim_fail();
        return a;
    }
    silex_sim_fail();
    return NULL;
}

void silex_sim_free_gpu(void *p) {
    for (size_t i = 0; i < used; ++i) {
        Allocation *a = &buffers[i];
        if (p == a->base && a->live && a->gpu) {
            wipe(a);
            a->live = false; // quarantine until teardown to prevent stale address reuse
            return;
        }
    }
    silex_sim_fail();
}

void silex_sim_copy_to_gpu(uintptr_t src, uintptr_t dst, size_t n, size_t secret, size_t enclave) {
    span(dst, n, true, secret);
    if (enclave && !secret) silex_sim_fail();
    bool constant = false;
    for (size_t i = 0; i < constant_count; ++i) {
        uintptr_t base = (uintptr_t)constants[i].base;
        if (src >= base && src - base < constants[i].len) {
            if (enclave || n > constants[i].len - (src - base)) silex_sim_fail();
            constant = true;
            break;
        }
    }
    if (!constant) span(src, n, false, enclave);
    memcpy((void *)dst, (void *)src, n);
}

void silex_sim_copy_from_gpu(uintptr_t src, uintptr_t dst, size_t n, size_t secret, size_t enclave) {
    span(src, n, true, secret);
    if (secret != enclave) silex_sim_fail();
    span(dst, n, false, enclave);
    memcpy((void *)dst, (void *)src, n);
}

void silex_sim_check(uintptr_t p, size_t count, size_t width, size_t secret) {
    if (!width || count > SIZE_MAX / width) silex_sim_fail();
    span(p, count * width, true, secret);
}

size_t silex_sim_launch(size_t grid, size_t block) {
    if (!grid || !block || block > 1024 || grid > 16777216 / block) silex_sim_fail();
    return grid * block;
}

/* One namespace prevents a handle of one kind from naming another kind.
 * Ownership by id suffices because close retires every child before reuse. */
enum ResourceKind { Vacant, Session, Stream, Buffer, Module, Kernel };
typedef struct {
    uint32_t kind, elem_bytes;
} ArgSpec;
typedef struct {
    uint32_t req, max, warp, count;
    ArgSpec args[64];
} Signature;
typedef struct {
    enum ResourceKind kind;
    uint32_t generation, owner, parent, protection;
    bool live, poisoned;
    Signature signature;
    Allocation storage;
} Resource;

enum { ResourceLimit = 1024 };
static Resource resources[ResourceLimit + 1];
static bool initialized;

static uint32_t reserve(enum ResourceKind kind, uint32_t owner) {
    for (uint32_t i = 1; i <= ResourceLimit; ++i) {
        Resource *r = &resources[i];
        if (r->kind != Vacant || r->generation == UINT32_MAX) continue;
        if (!r->generation) r->generation = 1;
        r->kind = kind;
        r->live = true;
        r->owner = owner;
        return i;
    }
    return 0;
}

static void retire(Resource *r) {
    if (r->storage.base) {
        wipe(&r->storage);
        free(r->storage.base);
    }
    *r = (Resource){.generation = r->generation == UINT32_MAX ? UINT32_MAX : r->generation + 1};
}

static silex_gpu_status_t validate_resource(uint32_t id, uint32_t generation,
                                            enum ResourceKind kind, uint32_t owner) {
    if (!initialized) return SILEX_GPU_ERR_NOT_INITIALIZED;
    if (!id || id > ResourceLimit || !generation) return SILEX_GPU_ERR_INVALID_HANDLE;
    Resource *r = &resources[id];
    if (r->generation && generation < r->generation) return SILEX_GPU_ERR_STALE_HANDLE;
    if (!r->live || r->kind != kind || generation != r->generation) return SILEX_GPU_ERR_INVALID_HANDLE;
    if (r->owner != owner) return SILEX_GPU_ERR_FOREIGN_HANDLE;
    return SILEX_GPU_OK;
}

static silex_gpu_status_t validate_session(silex_gpu_session_t s) {
    silex_gpu_status_t status = validate_resource(s.id, s.generation, Session, 0);
    if (!status && resources[s.id].poisoned) return SILEX_GPU_ERR_SESSION_POISONED;
    return status;
}

static silex_gpu_status_t rt_init(uint32_t version) {
    if (version != SILEX_GPU_RT_ABI_VERSION) return SILEX_GPU_ERR_ABI_MISMATCH;
    initialized = true;
    return SILEX_GPU_OK;
}

static void rt_shutdown(void) {
    for (uint32_t i = 1; i <= ResourceLimit; ++i)
        if (resources[i].kind != Vacant) retire(&resources[i]);
    initialized = false;
}

static silex_gpu_status_t session_open(uint32_t mode, uint32_t protection,
                                         uint32_t ordinal, silex_gpu_session_t *out) {
    if (out) *out = (silex_gpu_session_t){0, 0};
    if (!initialized) return SILEX_GPU_ERR_NOT_INITIALIZED;
    if (!out || mode > SILEX_GPU_MODE_SIM || protection > SILEX_GPU_PROT_CONFIDENTIAL)
        return SILEX_GPU_ERR_INVALID_ARG;
    if (mode == SILEX_GPU_MODE_REAL) return SILEX_GPU_ERR_UNSUPPORTED;
    if (ordinal) return SILEX_GPU_ERR_INVALID_ARG;
    uint32_t id = reserve(Session, 0);
    if (!id) return SILEX_GPU_ERR_CAPACITY;
    resources[id].protection = protection;
    *out = (silex_gpu_session_t){id, resources[id].generation};
    return SILEX_GPU_OK;
}

static silex_gpu_status_t session_close(silex_gpu_session_t s) {
    silex_gpu_status_t status = validate_resource(s.id, s.generation, Session, 0);
    if (status) return status;
    for (uint32_t i = 1; i <= ResourceLimit; ++i)
        if (resources[i].owner == s.id) retire(&resources[i]);
    retire(&resources[s.id]);
    return SILEX_GPU_OK;
}

static silex_gpu_status_t stream_create(silex_gpu_session_t s, silex_gpu_stream_t *out) {
    if (out) *out = (silex_gpu_stream_t){0, 0};
    silex_gpu_status_t status = validate_session(s);
    if (status) return status;
    if (!out) return SILEX_GPU_ERR_INVALID_ARG;
    uint32_t id = reserve(Stream, s.id);
    if (!id) return SILEX_GPU_ERR_CAPACITY;
    *out = (silex_gpu_stream_t){id, resources[id].generation};
    return SILEX_GPU_OK;
}

static silex_gpu_status_t stream_destroy(silex_gpu_session_t s, silex_gpu_stream_t stream) {
    silex_gpu_status_t status = validate_session(s);
    if (status) return status;
    status = validate_resource(stream.id, stream.generation, Stream, s.id);
    if (!status) retire(&resources[stream.id]);
    return status;
}

static silex_gpu_status_t buffer_alloc(silex_gpu_session_t s, uint64_t n,
                                         uint32_t protection, silex_gpu_buffer_t *out) {
    if (out) *out = (silex_gpu_buffer_t){0, 0};
    silex_gpu_status_t status = validate_session(s);
    if (status) return status;
    if (!out || !n || protection > SILEX_GPU_PROT_CONFIDENTIAL) return SILEX_GPU_ERR_INVALID_ARG;
    if (protection > resources[s.id].protection) return SILEX_GPU_ERR_PROTECTION_MISMATCH;
    if (n > SIZE_MAX / 2) return SILEX_GPU_ERR_OVERFLOW;
    uint32_t id = reserve(Buffer, s.id);
    if (!id) return SILEX_GPU_ERR_CAPACITY;
    Resource *r = &resources[id];
    r->protection = protection;
    r->storage.len = (size_t)n;
    r->storage.base = calloc(1, n);
    r->storage.confidential = protection != 0;
    r->storage.gpu = r->storage.live = true;
    if (!r->storage.base) {
        retire(r);
        return SILEX_GPU_ERR_CAPACITY;
    }
    *out = (silex_gpu_buffer_t){id, r->generation};
    return SILEX_GPU_OK;
}

static silex_gpu_status_t buffer_free(silex_gpu_session_t s, silex_gpu_buffer_t buf) {
    silex_gpu_status_t status = validate_session(s);
    if (status) return status;
    status = validate_resource(buf.id, buf.generation, Buffer, s.id);
    if (!status) retire(&resources[buf.id]);
    return status;
}

/* Compare distances so neither end address needs to be formed. */
static bool ranges_overlap(const void *a, uint64_t alen, const void *b, uint64_t blen) {
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return alen && blen && (x <= y ? y - x < alen : x - y < blen);
}

static silex_gpu_status_t transfer(
    silex_gpu_session_t s, silex_gpu_stream_t stream, silex_gpu_buffer_t buf,
    uint64_t offset, void *host, uint64_t host_len, uint64_t n,
    uint32_t direction, uint32_t protection, uint64_t *done) {
    bool host_overflow = host && (host_len > SIZE_MAX || host_len > UINTPTR_MAX - (uintptr_t)host);
    bool overlap = host && done && ranges_overlap(host, host_len, done, sizeof(*done));
    if (done && !overlap) *done = 0;
    silex_gpu_status_t status = validate_session(s);
    if (status) return status;
    status = validate_resource(stream.id, stream.generation, Stream, s.id);
    if (status) return status;
    status = validate_resource(buf.id, buf.generation, Buffer, s.id);
    if (status) return status;
    if (!done || !host || overlap || protection > SILEX_GPU_PROT_CONFIDENTIAL)
        return SILEX_GPU_ERR_INVALID_ARG;
    Resource *r = &resources[buf.id];
    if (n > SIZE_MAX || host_overflow) return SILEX_GPU_ERR_OVERFLOW;
    if (offset > r->storage.len || n > r->storage.len - offset || n > host_len)
        return SILEX_GPU_ERR_OUT_OF_RANGE;
    if (ranges_overlap(host, host_len, r->storage.base, r->storage.len))
        return SILEX_GPU_ERR_INVALID_ARG;
    if (direction == SILEX_GPU_DIR_H2D) {
        if (protection > r->protection) return SILEX_GPU_ERR_PROTECTION_MISMATCH;
    } else if (direction == SILEX_GPU_DIR_D2H) {
        if (r->protection > protection) return SILEX_GPU_ERR_PROTECTION_MISMATCH;
    } else {
        return SILEX_GPU_ERR_DIRECTION_MISMATCH;
    }
    if (n) {
        unsigned char *device = r->storage.base + offset;
        if (direction == SILEX_GPU_DIR_H2D) memcpy(device, host, n);
        else memcpy(host, device, n);
    }
    *done = n;
    return SILEX_GPU_OK;
}

static bool header(const char *p, const char *token) {
    size_t len = strlen(token);
    return !strncmp(p, token, len) && p[len] && p[len] != '\n' && p[len] != ' ';
}

static silex_gpu_status_t module_load(silex_gpu_session_t s, uint32_t format,
    const uint8_t *bytes, uint64_t n, silex_gpu_module_t *out) {
    if (!out || (bytes && ranges_overlap(bytes, n, out, sizeof(*out))))
        return SILEX_GPU_ERR_INVALID_ARG;
    *out = (silex_gpu_module_t){0, 0};
    silex_gpu_status_t status = validate_session(s);
    if (status) return status;
    if (format == SILEX_GPU_MODULE_SPIRV) return SILEX_GPU_ERR_UNSUPPORTED;
    if (format != SILEX_GPU_MODULE_PTX) return SILEX_GPU_ERR_INVALID_ARG;
    if (!bytes || !n || n > 16 * 1024 * 1024 || memchr(bytes, 0, n))
        return SILEX_GPU_ERR_MODULE_INVALID;
    char *copy = malloc(n + 1);
    if (!copy) return SILEX_GPU_ERR_CAPACITY;
    memcpy(copy, bytes, n);
    copy[n] = 0;
    bool version = false, target = false;
    for (const char *p = copy; p; ) {
        if (header(p, ".version ")) version = true;
        if (version && header(p, ".target ")) target = true;
        if (!strncmp(p, ".visible ", 9)) break;
        p = strchr(p, '\n');
        if (p) ++p;
    }
    if (!target || strstr(copy, "/*")) {
        free(copy);
        return SILEX_GPU_ERR_MODULE_INVALID;
    }
    uint32_t id = reserve(Module, s.id);
    if (!id) {
        free(copy);
        return SILEX_GPU_ERR_CAPACITY;
    }
    resources[id].storage.base = (unsigned char *)copy;
    resources[id].storage.len = n;
    *out = (silex_gpu_module_t){id, resources[id].generation};
    return SILEX_GPU_OK;
}

static silex_gpu_status_t module_unload(silex_gpu_session_t s, silex_gpu_module_t m) {
    silex_gpu_status_t status = validate_session(s);
    if (status) return status;
    status = validate_resource(m.id, m.generation, Module, s.id);
    if (status) return status;
    for (uint32_t i = 1; i <= ResourceLimit; ++i)
        if (resources[i].parent == m.id) retire(&resources[i]);
    retire(&resources[m.id]);
    return SILEX_GPU_OK;
}

static bool initial(char c) {
    return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
static bool digit(char c) { return c >= '0' && c <= '9'; }
static bool consume(const char **p, const char *token) {
    size_t n = strlen(token);
    if (strncmp(*p, token, n)) return false;
    *p += n;
    return true;
}

/* All decimal fields in the signature are bounded by 1024. */
static bool decimal(const char **p, uint32_t *out) {
    if (!digit(**p) || (**p == '0' && digit((*p)[1]))) return false;
    uint32_t n = 0;
    while (digit(**p)) {
        n = n * 10 + (uint32_t)(*(*p)++ - '0');
        if (n > 1024) return false;
    }
    *out = n;
    return true;
}

static bool parse_signature(const char *p, Signature *sig, uint32_t *words) {
    if (!consume(&p, " block=") || !decimal(&p, &sig->req) ||
        !consume(&p, ":") || !decimal(&p, &sig->max) ||
        !consume(&p, ":") || !decimal(&p, &sig->warp) || !consume(&p, " ") ||
        !sig->max || sig->req > sig->max || sig->warp > 1 ||
        (sig->warp && (sig->req % 32 || sig->max < 32))) return false;
    if (consume(&p, "none")) return *p == '\n';
    do {
        if (*words >= 64) return false;
        ArgSpec *a = &sig->args[sig->count++];
        if (consume(&p, "u64")) {
            a->kind = SILEX_GPU_ARG_SCALAR_U64;
            ++*words;
        } else {
            if (consume(&p, "ro")) a->kind = SILEX_GPU_ARG_SLICE_RO;
            else if (consume(&p, "rw")) a->kind = SILEX_GPU_ARG_SLICE_RW;
            else return false;
            uint32_t w;
            if (!decimal(&p, &w) || !w || w > 32 || (w & (w - 1))) return false;
            a->elem_bytes = w;
            *words += 2;
        }
    } while (consume(&p, ","));
    return *words <= 64 && *p == '\n';
}

static bool parse_params(const char *p, uint32_t words) {
    if (!consume(&p, "(")) return false;
    p += strspn(p, " \t\r\n");
    for (uint32_t i = 0; i < words; ++i) {
        uint32_t index;
        if (!consume(&p, ".param .u64 arg") || !decimal(&p, &index) || index != i)
            return false;
        p += strspn(p, " \t\r\n");
        if (i + 1 < words && !consume(&p, ",")) return false;
        p += strspn(p, " \t\r\n");
    }
    return *p == ')';
}

static bool named(const char **p, const char *prefix, const char *name) {
    return consume(p, prefix) && consume(p, name) && !initial(**p) && !digit(**p);
}

static const char *skip_ptx_space(const char *p) {
    for (;;) {
        p += strspn(p, " \t\r\n\f\v");
        if (p[0] != '/' || p[1] != '/') return p;
        p += strcspn(p, "\n");
    }
}

static silex_gpu_status_t lookup(const char *text, const char *name, Signature *sig) {
    const char *expected = NULL;
    uint32_t words = 0;
    bool found = false;
    for (const char *line = text; line; ) {
        const char *next = strchr(line, '\n');
        if (next) ++next;
        const char *p = line;
        if (named(&p, "// silex.abi.v2 ", name)) {
            if (expected || !parse_signature(p, sig, &words)) return SILEX_GPU_ERR_MODULE_INVALID;
            expected = next;
        }
        // Find every declaration, but accept only the compiler's canonical one.
        for (const char *q = line; *q && *q != '\n'; ++q) {
            if (q[0] == '/' && q[1] == '/') break;
            if (*q != '.' || strncmp(q, ".entry", 6)) continue;
            p = skip_ptx_space(q + 6);
            if (p == q + 6 || !named(&p, "", name)) continue;
            const char *canonical = line;
            if (found || line != expected || !named(&canonical, ".visible .entry ", name) ||
                canonical != p || !parse_params(p, words))
                return SILEX_GPU_ERR_MODULE_INVALID;
            found = true;
        }
        line = next;
    }
    if (found) return SILEX_GPU_OK;
    return expected ? SILEX_GPU_ERR_MODULE_INVALID : SILEX_GPU_ERR_KERNEL_NOT_FOUND;
}

static silex_gpu_status_t kernel_get(silex_gpu_session_t s, silex_gpu_module_t m,
    const char *name, uint64_t n, silex_gpu_kernel_t *out) {
    if (!out || (name && ranges_overlap(name, n, out, sizeof(*out))))
        return SILEX_GPU_ERR_INVALID_ARG;
    *out = (silex_gpu_kernel_t){0, 0};
    if (!name || !n || n > 256) return SILEX_GPU_ERR_INVALID_ARG;
    char name_buf[257];
    memcpy(name_buf, name, n);
    name_buf[n] = 0;
    for (size_t i = 0; i < n; ++i)
        if (!initial(name_buf[i]) && !(i && digit(name_buf[i]))) return SILEX_GPU_ERR_INVALID_ARG;
    silex_gpu_status_t status = validate_session(s);
    if (status) return status;
    status = validate_resource(m.id, m.generation, Module, s.id);
    if (status) return status;
    Signature sig = {0};
    status = lookup((const char *)resources[m.id].storage.base, name_buf, &sig);
    if (status) return status;
    uint32_t id = reserve(Kernel, s.id);
    if (!id) return SILEX_GPU_ERR_CAPACITY;
    resources[id].parent = m.id;
    resources[id].signature = sig;
    *out = (silex_gpu_kernel_t){id, resources[id].generation};
    return SILEX_GPU_OK;
}

static silex_gpu_status_t stream_sync(silex_gpu_session_t s, silex_gpu_stream_t stream) {
    silex_gpu_status_t status = validate_session(s);
    if (status) return status;
    return validate_resource(stream.id, stream.generation, Stream, s.id);
}

static silex_gpu_status_t buffer_wipe(silex_gpu_session_t s, silex_gpu_stream_t stream,
                                         silex_gpu_buffer_t buf) {
    silex_gpu_status_t status = stream_sync(s, stream);
    if (status) return status;
    status = validate_resource(buf.id, buf.generation, Buffer, s.id);
    if (status) return status;
    Allocation *a = &resources[buf.id].storage;
    memset(a->base, 0, a->len);
    return SILEX_GPU_OK;
}

static silex_gpu_status_t launch(silex_gpu_session_t s, silex_gpu_stream_t stream,
    silex_gpu_kernel_t kernel, const silex_gpu_launch_desc_t *d,
    const silex_gpu_arg_t *args, uint32_t count) {
    silex_gpu_status_t status = stream_sync(s, stream);
    if (status) return status;
    status = validate_resource(kernel.id, kernel.generation, Kernel, s.id);
    if (status) return status;
    if (!d || (count && !args)) return SILEX_GPU_ERR_INVALID_ARG;
    const Signature *sig = &resources[kernel.id].signature;
    uint32_t block = d->block_x;
    if (d->grid_y != 1 || d->grid_z != 1 || d->block_y != 1 || d->block_z != 1 ||
        !block || block > 1024 || !d->grid_x || d->grid_x > 16777216u / block ||
        d->shared_mem_bytes || d->flags || (sig->req && block != sig->req) ||
        block > sig->max || (sig->warp && block % 32) || count != sig->count)
        return SILEX_GPU_ERR_LAUNCH_INVALID;
    uint32_t protection = UINT32_MAX;
    for (uint32_t i = 0; i < count; ++i) {
        const silex_gpu_arg_t *a = &args[i];
        if (a->kind != sig->args[i].kind || a->_pad || a->elem_bytes != sig->args[i].elem_bytes)
            return SILEX_GPU_ERR_LAUNCH_INVALID;
        if (a->kind == SILEX_GPU_ARG_SCALAR_U64) {
            if (a->protection || a->buffer.id || a->buffer.generation || a->byte_offset || a->elem_count)
                return SILEX_GPU_ERR_LAUNCH_INVALID;
            continue;
        }
        status = validate_resource(a->buffer.id, a->buffer.generation, Buffer, s.id);
        if (status) return status;
        const Resource *r = &resources[a->buffer.id];
        if (a->protection != r->protection || a->protection > resources[s.id].protection ||
            (protection != UINT32_MAX && protection != a->protection))
            return SILEX_GPU_ERR_PROTECTION_MISMATCH;
        protection = a->protection;
        uint32_t w = a->elem_bytes;
        if (a->scalar_u64 || a->byte_offset % w ||
            a->elem_count > (UINT64_MAX - a->byte_offset) / w ||
            a->byte_offset + a->elem_count * w > r->storage.len)
            return SILEX_GPU_ERR_LAUNCH_INVALID;
        for (uint32_t j = 0; j < i; ++j)
            if (args[j].kind != SILEX_GPU_ARG_SCALAR_U64 &&
                args[j].buffer.id == a->buffer.id && args[j].buffer.generation == a->buffer.generation)
                return SILEX_GPU_ERR_LAUNCH_INVALID;
    }
    return SILEX_GPU_ERR_UNSUPPORTED;
}

static silex_gpu_status_t attest(silex_gpu_session_t s, const uint8_t *nonce,
    uint64_t n, uint8_t *report, uint64_t cap, uint64_t *len) {
    if (!len || (nonce && ranges_overlap(nonce, n, len, sizeof(*len))) ||
        (report && ranges_overlap(report, cap, len, sizeof(*len))))
        return SILEX_GPU_ERR_INVALID_ARG;
    *len = 0;
    if (!nonce || n != 32 || (cap && !report) || ranges_overlap(nonce, n, report, cap) ||
        cap > UINTPTR_MAX - (uintptr_t)report) return SILEX_GPU_ERR_INVALID_ARG;
    silex_gpu_status_t status = validate_session(s);
    return status ? status : SILEX_GPU_ERR_UNSUPPORTED;
}

/* Public calls hold this mutex from output validation through publication.
 * Internal helpers call only unlocked helpers. */
static pthread_mutex_t runtime_lock = PTHREAD_MUTEX_INITIALIZER;

silex_gpu_status_t silex_gpu_session_activate_confidential(
    silex_gpu_session_t s, const silex_gpu_cc_policy_t *policy) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t status = !initialized ? SILEX_GPU_ERR_NOT_INITIALIZED
                                : !policy ? SILEX_GPU_ERR_INVALID_ARG
                                          : validate_session(s);
    pthread_mutex_unlock(&runtime_lock);
    return status ? status : SILEX_GPU_ERR_ATTESTATION_REQUIRED;
}

silex_gpu_status_t silex_gpu_rt_init(uint32_t version) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = rt_init(version);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

void silex_gpu_rt_shutdown(void) {
    pthread_mutex_lock(&runtime_lock);
    rt_shutdown();
    pthread_mutex_unlock(&runtime_lock);
}

silex_gpu_status_t silex_gpu_session_open(uint32_t mode, uint32_t protection,
                                         uint32_t ordinal, silex_gpu_session_t *out) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = session_open(mode, protection, ordinal, out);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_session_close(silex_gpu_session_t s) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = session_close(s);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_stream_create(silex_gpu_session_t s, silex_gpu_stream_t *out) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = stream_create(s, out);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_stream_destroy(silex_gpu_session_t s, silex_gpu_stream_t stream) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = stream_destroy(s, stream);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_buffer_alloc(silex_gpu_session_t s, uint64_t n,
                                         uint32_t protection, silex_gpu_buffer_t *out) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = buffer_alloc(s, n, protection, out);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_buffer_free(silex_gpu_session_t s, silex_gpu_buffer_t buf) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = buffer_free(s, buf);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_transfer(
    silex_gpu_session_t s, silex_gpu_stream_t stream, silex_gpu_buffer_t buf,
    uint64_t offset, void *host, uint64_t host_len, uint64_t n,
    uint32_t direction, uint32_t protection, uint64_t *done) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = transfer(s, stream, buf, offset, host, host_len, n, direction, protection, done);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_module_load(silex_gpu_session_t s, uint32_t format,
    const uint8_t *bytes, uint64_t n, silex_gpu_module_t *out) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = module_load(s, format, bytes, n, out);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_module_unload(silex_gpu_session_t s, silex_gpu_module_t m) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = module_unload(s, m);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_kernel_get(silex_gpu_session_t s, silex_gpu_module_t m,
    const char *name, uint64_t n, silex_gpu_kernel_t *out) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = kernel_get(s, m, name, n, out);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_stream_sync(silex_gpu_session_t s, silex_gpu_stream_t stream) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = stream_sync(s, stream);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_buffer_wipe(silex_gpu_session_t s, silex_gpu_stream_t stream,
                                         silex_gpu_buffer_t buf) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = buffer_wipe(s, stream, buf);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_launch(silex_gpu_session_t s, silex_gpu_stream_t stream,
    silex_gpu_kernel_t kernel, const silex_gpu_launch_desc_t *d,
    const silex_gpu_arg_t *args, uint32_t count) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = launch(s, stream, kernel, d, args, count);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_attest(silex_gpu_session_t s, const uint8_t *nonce,
    uint64_t n, uint8_t *report, uint64_t cap, uint64_t *len) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = attest(s, nonce, n, report, cap, len);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

// Only one lane executes kernel instructions at a time. A rendezvous releases
// the lock until all lanes arrive at the same instruction in the same phase.
typedef struct Shadow {
    uintptr_t address;
    uint64_t writer, *readers;
    size_t count;
    struct Shadow *next;
} Shadow;
enum { Buckets = 4096 };
static Shadow *global_bytes[Buckets], *shared_bytes[Buckets];
static void clear_shadow(Shadow **table) {
    for (size_t i = 0; i < Buckets; ++i) {
        while (table[i]) {
            Shadow *old = table[i];
            table[i] = old->next;
            free(old->readers);
            free(old);
        }
    }
}
typedef void (*LaneKernel)(size_t,size_t,size_t,size_t);
static struct {
    size_t grid, dim, bid, bytes, arrived, phase, site, mask;
    unsigned char *tile;
    LaneKernel invoke;
    float lanes[1024];
} group;
static void clear_failed_tile(void) {
    if (!group.tile) return;
    volatile unsigned char *tile = group.tile;
    for (size_t i=0; i<group.bytes; ++i) tile[i]=0;
    for (size_t i=0; i<group.bytes; ++i) if (tile[i]) _exit(98);
}
static pthread_mutex_t lane_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t phase_done = PTHREAD_COND_INITIALIZER;
static _Thread_local size_t lane;

uintptr_t silex_sim_shared(size_t offset) {
    if (offset >= group.bytes) silex_sim_fail();
    return (uintptr_t)(group.tile + offset);
}
void silex_sim_access(uintptr_t p, size_t offset, size_t width, size_t flags) {
    uintptr_t start = (uintptr_t)group.tile;
    p += offset;
    bool global = (flags & 2) != 0;
    if (!global && (p < start || p - start >= group.bytes)) return; // private
    if (!global && width > group.bytes - (p - start)) silex_sim_fail();
    uint64_t tid = global ? (uint64_t)group.bid * group.dim + lane : lane;
    for (size_t i = 0; i < width; ++i) {
        uintptr_t key = p+i;
        Shadow **head = &(global ? global_bytes : shared_bytes)[key % Buckets];
        Shadow *s = *head;
        while (s && s->address != key) s = s->next;
        if (!s) {
            s = calloc(1,sizeof *s);
            if (!s) silex_sim_fail();
            s->address = key;
            s->writer = UINT64_MAX;
            s->next = *head;
            *head = s;
        }
        if (s->writer != UINT64_MAX && s->writer != tid) silex_sim_fail();
        if (flags & 1) {
            for (size_t j=0; j<s->count; ++j)
                if (s->readers[j] != tid) silex_sim_fail();
            s->writer = tid;
        } else {
            size_t j=0;
            while (j<s->count && s->readers[j]!=tid) ++j;
            if (j==s->count) {
                uint64_t *readers = realloc(s->readers,(j+1)*sizeof *readers);
                if (!readers) silex_sim_fail();
                s->readers = readers;
                readers[s->count++] = tid;
            }
        }
    }
}
static void rendezvous(size_t site, size_t mask, bool barrier) {
    size_t phase = group.phase;
    if (group.arrived && (site != group.site || mask != group.mask)) silex_sim_fail();
    group.site = site;
    group.mask = mask;
    if (++group.arrived == group.dim) {
        if (barrier) clear_shadow(shared_bytes);
        group.arrived = 0;
        ++group.phase;
        pthread_cond_broadcast(&phase_done);
    } else {
        while (phase == group.phase)
            if (pthread_cond_wait(&phase_done,&lane_lock)) silex_sim_fail();
    }
}
void silex_sim_barrier(size_t site) { rendezvous(site,0,true); }
float silex_sim_shuffle(float value, uint32_t mask, size_t site) {
    if (mask>=32 || group.dim%32) silex_sim_fail();
    group.lanes[lane] = value;
    rendezvous(site,mask+1,false);
    float result = group.lanes[lane ^ mask];
    rendezvous(site,mask+33,false);
    return result;
}
static void *run_lane(void *arg) {
    pthread_mutex_lock(&lane_lock);
    lane = (uintptr_t)arg;
    for (size_t i=lane; i<group.bytes; i+=group.dim) group.tile[i]=0;
    rendezvous(SIZE_MAX,0,true);
    group.invoke(group.grid,group.dim,group.bid,lane);
    rendezvous(SIZE_MAX-1,0,true);
    for (size_t i=lane; i<group.bytes; i+=group.dim)
        ((volatile unsigned char *)group.tile)[i]=0;
    pthread_mutex_unlock(&lane_lock);
    return NULL;
}
void silex_sim_run(LaneKernel invoke, size_t grid, size_t dim, size_t bytes) {
    silex_sim_launch(grid,dim);
    group.invoke=invoke;
    group.grid=grid;
    group.dim=dim;
    group.bytes=bytes;
    group.tile=malloc(bytes ? bytes : 1);
    if (!group.tile) silex_sim_fail();
    pthread_t workers[1024];
    for (group.bid=0; group.bid<grid; ++group.bid) {
        memset(group.tile,0xa5,bytes);
        for (size_t i=1; i<dim; ++i)
            if (pthread_create(&workers[i],NULL,run_lane,(void *)i)) {
                pthread_mutex_lock(&lane_lock);
                silex_sim_fail();
            }
        run_lane(NULL);
        for (size_t i=1; i<dim; ++i)
            if (pthread_join(workers[i],NULL)) {
                pthread_mutex_lock(&lane_lock);
                silex_sim_fail();
            }
        for (size_t i=0; i<bytes; ++i)
            if (((volatile unsigned char *)group.tile)[i]) silex_sim_fail();
    }
    free(group.tile);
    group.tile=NULL;
    clear_shadow(global_bytes);
}
