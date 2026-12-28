/* Opt-in host backend. Verification scope is mock libcuda on macOS/Linux,
 * with no physical GPU testing. The absolute path pins only libcuda. Its
 * transitive loads are outside Silex's control. This backend cannot start
 * under cap Sandbox, which blocks PROT_EXEC and GPU ioctl.
 *
 * A context-fatal CUDA error poisons the session.
 * No driver-side wipe is attempted on a poisoned context. Quarantined
 * allocations remain held for the host process lifetime until the OS
 * kernel driver reclaims them on process exit. */
#include "silex_gpu_rt.h"
#include <dlfcn.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#ifndef SILEX_CUDA_DRIVER_PATH
#error "SILEX_CUDA_DRIVER_PATH must be defined as an absolute path to libcuda"
#endif

typedef int CUresult;
typedef int CUdevice;
typedef struct CUctx_st *CUcontext;
typedef struct CUstream_st *CUstream;
typedef struct CUmod_st *CUmodule;
typedef struct CUfunc_st *CUfunction;
typedef unsigned long long CUdeviceptr;
enum {
    CUDA_ERROR_OUT_OF_MEMORY = 2,
    CUDA_ERROR_ILLEGAL_ADDRESS = 700,
    CUDA_ERROR_LAUNCH_TIMEOUT = 702,
    CUDA_ERROR_ASSERT = 710,
    CUDA_ERROR_HARDWARE_STACK_ERROR = 714,
    CUDA_ERROR_LAUNCH_FAILED = 719
};

static bool context_fatal(CUresult result) {
    return result == CUDA_ERROR_ILLEGAL_ADDRESS ||
           result == CUDA_ERROR_LAUNCH_TIMEOUT ||
           result == CUDA_ERROR_ASSERT ||
           (result >= CUDA_ERROR_HARDWARE_STACK_ERROR && result <= CUDA_ERROR_LAUNCH_FAILED);
}

/* Keep declarations and the mandatory symbol list in lockstep. */
#define CUDA_API(X) \
    X(cuInit, unsigned) \
    X(cuDeviceGetCount, int *) \
    X(cuDeviceGet, CUdevice *, int) \
    X(cuCtxCreate_v2, CUcontext *, unsigned, CUdevice) \
    X(cuCtxDestroy_v2, CUcontext) \
    X(cuCtxPushCurrent_v2, CUcontext) \
    X(cuCtxPopCurrent_v2, CUcontext *) \
    X(cuCtxSynchronize, void) \
    X(cuStreamCreate, CUstream *, unsigned) \
    X(cuStreamDestroy_v2, CUstream) \
    X(cuStreamSynchronize, CUstream) \
    X(cuMemAlloc_v2, CUdeviceptr *, size_t) \
    X(cuMemFree_v2, CUdeviceptr) \
    X(cuMemsetD8Async, CUdeviceptr, unsigned char, size_t, CUstream) \
    X(cuMemcpyHtoD_v2, CUdeviceptr, const void *, size_t) \
    X(cuMemcpyDtoH_v2, void *, CUdeviceptr, size_t) \
    X(cuModuleLoadDataEx, CUmodule *, const void *, unsigned, int *, void **) \
    X(cuModuleUnload, CUmodule) \
    X(cuModuleGetFunction, CUfunction *, CUmodule, const char *) \
    X(cuLaunchKernel, CUfunction, unsigned, unsigned, unsigned, unsigned, unsigned, unsigned, unsigned, CUstream, void **, void **)

#define DECLARE(name, ...) typedef CUresult (*name##_fn)(__VA_ARGS__);
CUDA_API(DECLARE)
#undef DECLARE
typedef struct {
    void *library;
#define FIELD(name, ...) name##_fn name;
    CUDA_API(FIELD)
#undef FIELD
} Driver;
static Driver cu;
static bool quarantined;
static void *pinned_library;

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
    CUcontext ctx;
    CUstream stream;
    CUdeviceptr dev_ptr;
    size_t len;
    CUmodule module;
    char *ptx;
    CUfunction function;
} Resource;

enum { ResourceLimit = 1024 };
static Resource resources[ResourceLimit + 1];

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
    free(r->ptx);
    *r = (Resource){.generation = r->generation == UINT32_MAX ? UINT32_MAX : r->generation + 1};
}

static silex_gpu_status_t validate_resource(uint32_t id, uint32_t generation,
                                            enum ResourceKind kind, uint32_t owner) {
    if (!cu.library) return SILEX_GPU_ERR_NOT_INITIALIZED;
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
    if (SILEX_CUDA_DRIVER_PATH[0] != '/') return SILEX_GPU_ERR_INVALID_ARG;
    if (cu.library) return SILEX_GPU_OK;
    Driver driver = {.library = dlopen(SILEX_CUDA_DRIVER_PATH, RTLD_NOW | RTLD_LOCAL)};
    if (!driver.library) return SILEX_GPU_ERR_UNSUPPORTED;
#define LOAD(name, ...) \
    driver.name = (name##_fn)dlsym(driver.library, #name); \
    if (!driver.name) { dlclose(driver.library); return SILEX_GPU_ERR_UNSUPPORTED; }
    CUDA_API(LOAD)
#undef LOAD
    if (driver.cuInit(0)) {
        dlclose(driver.library);
        return SILEX_GPU_ERR_DEVICE_FAULT;
    }
    // Reserve a second reference before any context can be created. If a
    // session is quarantined, keep this reference until process exit so
    // library unload hooks cannot reclaim the context during shutdown.
    if (pinned_library && pinned_library != driver.library) {
        dlclose(driver.library);
        return SILEX_GPU_ERR_UNSUPPORTED;
    }
    if (!pinned_library) {
        pinned_library = dlopen(SILEX_CUDA_DRIVER_PATH, RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
        if (pinned_library != driver.library) {
            if (pinned_library) dlclose(pinned_library);
            pinned_library = NULL;
            dlclose(driver.library);
            return SILEX_GPU_ERR_UNSUPPORTED;
        }
    }
    cu = driver;
    return SILEX_GPU_OK;
}

static silex_gpu_status_t session_open(uint32_t mode, uint32_t protection,
                                      uint32_t ordinal, silex_gpu_session_t *out) {
    if (out) *out = (silex_gpu_session_t){0};
    if (!cu.library) return SILEX_GPU_ERR_NOT_INITIALIZED;
    if (!out) return SILEX_GPU_ERR_INVALID_ARG;
    if (mode == SILEX_GPU_MODE_SIM) return SILEX_GPU_ERR_UNSUPPORTED;
    if (mode != SILEX_GPU_MODE_REAL) return SILEX_GPU_ERR_INVALID_ARG;
    if (protection == SILEX_GPU_PROT_CONFIDENTIAL) return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
    if (protection != SILEX_GPU_PROT_ORDINARY) return SILEX_GPU_ERR_INVALID_ARG;
    int count;
    CUdevice dev;
    if (cu.cuDeviceGetCount(&count)) return SILEX_GPU_ERR_DEVICE_FAULT;
    if (count <= 0 || ordinal >= (uint32_t)count) return SILEX_GPU_ERR_INVALID_ARG;
    if (cu.cuDeviceGet(&dev, (int)ordinal)) return SILEX_GPU_ERR_DEVICE_FAULT;
    uint32_t id = reserve(Session, 0);
    if (!id) return SILEX_GPU_ERR_CAPACITY;
    Resource *r = &resources[id];
    CUcontext popped = NULL;
    if (cu.cuCtxCreate_v2(&r->ctx, 0, dev)) {
        retire(r);
        return SILEX_GPU_ERR_DEVICE_FAULT;
    }
    if (cu.cuCtxPopCurrent_v2(&popped) || popped != r->ctx) {
        // The thread's current context may be unknown. Never destroy it.
        quarantined = true;
        retire(r);
        return SILEX_GPU_ERR_DEVICE_FAULT;
    }
    *out = (silex_gpu_session_t){id, r->generation};
    return SILEX_GPU_OK;
}

static silex_gpu_status_t poison(Resource *session) {
    quarantined = true;
    session->poisoned = true;
    return SILEX_GPU_ERR_DEVICE_FAULT;
}

static silex_gpu_status_t push(Resource *session) {
    return cu.cuCtxPushCurrent_v2(session->ctx) ? poison(session) : SILEX_GPU_OK;
}

// A failed pop leaves the calling thread's current CUDA context unknown.
// Only publish outputs after this check, even when the driver call succeeded.
static silex_gpu_status_t pop(Resource *session, CUresult result) {
    CUcontext popped = NULL;
    if (cu.cuCtxPopCurrent_v2(&popped) || popped != session->ctx ||
        context_fatal(result)) return poison(session);
    return result ? SILEX_GPU_ERR_DEVICE_FAULT : SILEX_GPU_OK;
}

static CUresult wipe(Resource *r, CUstream stream) {
    return cu.cuCtxSynchronize() ||
           cu.cuMemsetD8Async(r->dev_ptr, 0, r->len, stream) ||
           cu.cuCtxSynchronize();
}

// Called only with a healthy context current. Stop on the first error.
static CUresult release(Resource *r) {
    switch (r->kind) {
    case Buffer: return wipe(r, NULL) || cu.cuMemFree_v2(r->dev_ptr);
    case Module: return cu.cuModuleUnload(r->module);
    case Stream: return cu.cuStreamDestroy_v2(r->stream);
    default: return 0;
    }
}

static void retire_session(uint32_t id) {
    for (uint32_t i = 1; i <= ResourceLimit; ++i)
        if (resources[i].owner == id) retire(&resources[i]);
    retire(&resources[id]);
}

static silex_gpu_status_t session_close(silex_gpu_session_t s) {
    silex_gpu_status_t status = validate_resource(s.id, s.generation, Session, 0);
    if (status) return status;
    Resource *session = &resources[s.id];
    if (!session->poisoned) {
        if (push(session)) return SILEX_GPU_ERR_DEVICE_FAULT;
        const enum ResourceKind order[] = {Buffer, Module, Stream};
        for (size_t k = 0; k < sizeof(order) / sizeof(order[0]); ++k) {
            for (uint32_t i = 1; i <= ResourceLimit; ++i) {
                Resource *r = &resources[i];
                if (r->owner != s.id || r->kind != order[k]) continue;
                if (release(r)) {
                    poison(session);
                    return pop(session, 1);
                }
                retire(r);
            }
        }
        if (pop(session, 0)) return SILEX_GPU_ERR_DEVICE_FAULT;
        if (cu.cuCtxDestroy_v2(session->ctx)) return poison(session);
    }
    retire_session(s.id);
    return SILEX_GPU_OK;
}

static void rt_shutdown(void) {
    if (!cu.library) return;
    for (uint32_t i = 1; i <= ResourceLimit; ++i) {
        Resource *r = &resources[i];
        if (r->kind == Session && session_close((silex_gpu_session_t){i, r->generation}))
            retire_session(i);
    }
    dlclose(cu.library);
    if (!quarantined) {
        dlclose(pinned_library);
        pinned_library = NULL;
    }
    cu = (Driver){0};
}

static silex_gpu_status_t stream_create(silex_gpu_session_t s, silex_gpu_stream_t *out) {
    if (out) *out = (silex_gpu_stream_t){0};
    silex_gpu_status_t status = validate_session(s);
    if (status) return status;
    if (!out) return SILEX_GPU_ERR_INVALID_ARG;
    uint32_t id = reserve(Stream, s.id);
    if (!id) return SILEX_GPU_ERR_CAPACITY;
    Resource *session = &resources[s.id], *r = &resources[id];
    status = push(session);
    if (!status) status = pop(session, cu.cuStreamCreate(&r->stream, 0));
    if (status) retire(r);
    else *out = (silex_gpu_stream_t){id, r->generation};
    return status;
}

static silex_gpu_status_t destroy(silex_gpu_session_t s, uint32_t id, uint32_t generation,
                                  enum ResourceKind kind) {
    silex_gpu_status_t status = validate_session(s);
    if (status) return status;
    status = validate_resource(id, generation, kind, s.id);
    if (status) return status;
    Resource *session = &resources[s.id];
    if (push(session)) return SILEX_GPU_ERR_DEVICE_FAULT;
    if (pop(session, release(&resources[id]))) return poison(session);
    if (kind == Module) {
        for (uint32_t i = 1; i <= ResourceLimit; ++i)
            if (resources[i].parent == id && resources[i].owner == s.id) retire(&resources[i]);
    }
    retire(&resources[id]);
    return SILEX_GPU_OK;
}

static silex_gpu_status_t stream_destroy(silex_gpu_session_t s, silex_gpu_stream_t stream) {
    return destroy(s, stream.id, stream.generation, Stream);
}

static silex_gpu_status_t buffer_alloc(silex_gpu_session_t s, uint64_t n,
                                      uint32_t protection, silex_gpu_buffer_t *out) {
    if (out) *out = (silex_gpu_buffer_t){0};
    silex_gpu_status_t status = validate_session(s);
    if (status) return status;
    if (!out || !n || protection > SILEX_GPU_PROT_CONFIDENTIAL) return SILEX_GPU_ERR_INVALID_ARG;
    if (protection) return SILEX_GPU_ERR_PROTECTION_MISMATCH;
    if (n > SIZE_MAX / 2) return SILEX_GPU_ERR_OVERFLOW;
    uint32_t id = reserve(Buffer, s.id);
    if (!id) return SILEX_GPU_ERR_CAPACITY;
    Resource *session = &resources[s.id], *r = &resources[id];
    r->len = (size_t)n;
    if (push(session)) {
        retire(r);
        return SILEX_GPU_ERR_DEVICE_FAULT;
    }
    CUresult result = cu.cuMemAlloc_v2(&r->dev_ptr, r->len);
    if (result) {
        retire(r);
        status = pop(session, result);
        return !session->poisoned && result == CUDA_ERROR_OUT_OF_MEMORY
            ? SILEX_GPU_ERR_CAPACITY : status;
    }
    if (cu.cuMemsetD8Async(r->dev_ptr, 0, r->len, NULL) || cu.cuCtxSynchronize()) {
        poison(session);
        return pop(session, 1);
    }
    status = pop(session, 0);
    if (!status) *out = (silex_gpu_buffer_t){id, r->generation};
    return status;
}

static silex_gpu_status_t buffer_free(silex_gpu_session_t s, silex_gpu_buffer_t buf) {
    return destroy(s, buf.id, buf.generation, Buffer);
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
    if (offset > r->len || n > r->len - offset || n > host_len)
        return SILEX_GPU_ERR_OUT_OF_RANGE;
    if (ranges_overlap(host, host_len, (const void *)(uintptr_t)r->dev_ptr, r->len))
        return SILEX_GPU_ERR_INVALID_ARG;
    if (direction == SILEX_GPU_DIR_H2D) {
        if (protection > r->protection) return SILEX_GPU_ERR_PROTECTION_MISMATCH;
    } else if (direction == SILEX_GPU_DIR_D2H) {
        if (r->protection > protection) return SILEX_GPU_ERR_PROTECTION_MISMATCH;
    } else {
        return SILEX_GPU_ERR_DIRECTION_MISMATCH;
    }
    if (offset > UINT64_MAX - r->dev_ptr) return SILEX_GPU_ERR_OVERFLOW;
    Resource *session = &resources[s.id];
    if (push(session)) return SILEX_GPU_ERR_DEVICE_FAULT;
    CUresult result = 0;
    if (n) {
        CUdeviceptr device = r->dev_ptr + offset;
        result = direction == SILEX_GPU_DIR_H2D
            ? cu.cuMemcpyHtoD_v2(device, host, (size_t)n)
            : cu.cuMemcpyDtoH_v2(host, device, (size_t)n);
    }
    status = pop(session, result);
    if (!status) *done = n;
    return status;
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
    Resource *session = &resources[s.id], *r = &resources[id];
    r->ptx = copy;
    status = push(session);
    if (!status) status = pop(session, cu.cuModuleLoadDataEx(&r->module, copy, 0, NULL, NULL));
    if (status) retire(r);
    else *out = (silex_gpu_module_t){id, r->generation};
    return status;
}

static silex_gpu_status_t module_unload(silex_gpu_session_t s, silex_gpu_module_t m) {
    return destroy(s, m.id, m.generation, Module);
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
    status = lookup(resources[m.id].ptx, name_buf, &sig);
    if (status) return status;
    uint32_t id = reserve(Kernel, s.id);
    if (!id) return SILEX_GPU_ERR_CAPACITY;
    Resource *session = &resources[s.id], *r = &resources[id];
    status = push(session);
    if (!status)
        status = pop(session, cu.cuModuleGetFunction(&r->function, resources[m.id].module, name_buf));
    if (status) {
        retire(r);
        return status;
    }
    r->parent = m.id;
    r->signature = sig;
    *out = (silex_gpu_kernel_t){id, r->generation};
    return SILEX_GPU_OK;
}

static silex_gpu_status_t validate_stream(silex_gpu_session_t s, silex_gpu_stream_t stream) {
    silex_gpu_status_t status = validate_session(s);
    if (status) return status;
    return validate_resource(stream.id, stream.generation, Stream, s.id);
}

static silex_gpu_status_t sync_current(Resource *session, CUstream stream) {
    CUresult result = cu.cuStreamSynchronize(stream);
    if (result) poison(session);
    return pop(session, result);
}

static silex_gpu_status_t stream_sync(silex_gpu_session_t s, silex_gpu_stream_t stream) {
    silex_gpu_status_t status = validate_stream(s, stream);
    if (status) return status;
    Resource *session = &resources[s.id];
    if (push(session)) return SILEX_GPU_ERR_DEVICE_FAULT;
    return sync_current(session, resources[stream.id].stream);
}

static silex_gpu_status_t buffer_wipe(silex_gpu_session_t s, silex_gpu_stream_t stream,
                                         silex_gpu_buffer_t buf) {
    silex_gpu_status_t status = validate_stream(s, stream);
    if (status) return status;
    status = validate_resource(buf.id, buf.generation, Buffer, s.id);
    if (status) return status;
    Resource *session = &resources[s.id];
    if (push(session)) return SILEX_GPU_ERR_DEVICE_FAULT;
    if (pop(session, wipe(&resources[buf.id], resources[stream.id].stream)))
        return poison(session);
    return SILEX_GPU_OK;
}

static silex_gpu_status_t launch(silex_gpu_session_t s, silex_gpu_stream_t stream,
    silex_gpu_kernel_t kernel, const silex_gpu_launch_desc_t *d,
    const silex_gpu_arg_t *args, uint32_t count) {
    silex_gpu_status_t status = validate_stream(s, stream);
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
    uint64_t param_words[64];
    void *kernel_params[64] = {0};
    uint32_t words = 0;
    uint32_t protection = UINT32_MAX;
    for (uint32_t i = 0; i < count; ++i) {
        const silex_gpu_arg_t *a = &args[i];
        if (a->kind != sig->args[i].kind || a->_pad || a->elem_bytes != sig->args[i].elem_bytes)
            return SILEX_GPU_ERR_LAUNCH_INVALID;
        if (a->kind == SILEX_GPU_ARG_SCALAR_U64) {
            if (a->protection || a->buffer.id || a->buffer.generation || a->byte_offset || a->elem_count)
                return SILEX_GPU_ERR_LAUNCH_INVALID;
            param_words[words++] = a->scalar_u64;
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
            a->byte_offset + a->elem_count * w > r->len)
            return SILEX_GPU_ERR_LAUNCH_INVALID;
        if (a->byte_offset > UINT64_MAX - r->dev_ptr) return SILEX_GPU_ERR_LAUNCH_INVALID;
        param_words[words++] = r->dev_ptr + a->byte_offset;
        param_words[words++] = a->elem_count;
        for (uint32_t j = 0; j < i; ++j)
            if (args[j].kind != SILEX_GPU_ARG_SCALAR_U64 &&
                args[j].buffer.id == a->buffer.id && args[j].buffer.generation == a->buffer.generation)
                return SILEX_GPU_ERR_LAUNCH_INVALID;
    }
    for (uint32_t i = 0; i < words; ++i) kernel_params[i] = &param_words[i];
    Resource *session = &resources[s.id];
    CUstream st = resources[stream.id].stream;
    if (push(session)) return SILEX_GPU_ERR_DEVICE_FAULT;
    CUresult result = cu.cuLaunchKernel(resources[kernel.id].function, d->grid_x, 1, 1,
                                       block, 1, 1, 0, st, kernel_params, NULL);
    if (result) return pop(session, result);
    return sync_current(session, st);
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
    if (status) return status;
    Resource *session = &resources[s.id];
    if (push(session) || pop(session, 0)) return SILEX_GPU_ERR_DEVICE_FAULT;
    return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
}

/* Public calls hold this mutex from output validation through publication.
 * Internal helpers call only unlocked helpers. */
static pthread_mutex_t runtime_lock = PTHREAD_MUTEX_INITIALIZER;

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

