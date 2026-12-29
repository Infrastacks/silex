#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

/* Opt-in host backend. Verification scope is mock libcuda on macOS/Linux,
 * with no physical GPU testing. Absolute paths pin libcuda and optional NVML. Its
 * transitive loads are outside Silex's control. This backend cannot start
 * under cap Sandbox, which blocks PROT_EXEC and GPU ioctl.
 *
 * A context-fatal CUDA error poisons the session.
 * No driver-side wipe is attempted on a poisoned context. Quarantined
 * allocations remain held for the host process lifetime until the OS
 * kernel driver reclaims them on process exit. An unpublished, popped
 * context has no application allocations. Destroy it on failed identity
 * checks without clearing any quarantine triggered by those checks. */
#include "silex_gpu_rt.h"
#include <dlfcn.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(silex_gpu_cc_policy_t) == 152, "policy size");
_Static_assert(offsetof(silex_gpu_cc_policy_t, profile) == 0, "profile");
_Static_assert(offsetof(silex_gpu_cc_policy_t, flags) == 4, "flags");
_Static_assert(offsetof(silex_gpu_cc_policy_t, trusted_root_der) == 8, "trusted_root_der");
_Static_assert(offsetof(silex_gpu_cc_policy_t, trusted_root_len) == 16, "trusted_root_len");
_Static_assert(offsetof(silex_gpu_cc_policy_t, edge_crls_der) == 24, "edge_crls_der");
_Static_assert(offsetof(silex_gpu_cc_policy_t, edge_crls_len) == 32, "edge_crls_len");
_Static_assert(offsetof(silex_gpu_cc_policy_t, min_utc_secs) == 40, "min_utc_secs");
_Static_assert(offsetof(silex_gpu_cc_policy_t, required_edge_mask) == 48, "required_edge_mask");
_Static_assert(offsetof(silex_gpu_cc_policy_t, _pad) == 49, "_pad");
_Static_assert(offsetof(silex_gpu_cc_policy_t, expected_fwid) == 56, "expected_fwid");
_Static_assert(offsetof(silex_gpu_cc_policy_t, expected_measurement_record_sha384) == 104, "expected_measurement_record_sha384");

#if defined(SILEX_NVML_PATH) && defined(SILEX_GPU_CUDA_ENABLE_CONFIDENTIAL_COMPUTE)
#define CC_ENABLED 1
#include "silex_gpu_cc_verifier.h"
#include <time.h>
#ifdef __linux__
#include <errno.h>
#include <sys/random.h>
#endif
typedef struct { char bytes[16]; } CUuuid;
#define CC_NVML_API(X) \
    X(nvmlSystemGetConfComputeGpusReadyState, unsigned int *) \
    X(nvmlDeviceGetUUID, void *, char *, unsigned int)
#else
#define CC_ENABLED 0
#define CC_NVML_API(X)
#endif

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

#ifdef SILEX_NVML_PATH
/* Mirror the NVML wire-facing structures without an SDK dependency. */
typedef struct {
    unsigned int environment, ccFeature, devToolsMode;
} nvmlConfComputeSystemState_t;
_Static_assert(sizeof(nvmlConfComputeSystemState_t) == 12, "NVML state size");
_Static_assert(offsetof(nvmlConfComputeSystemState_t, environment) == 0, "environment");
_Static_assert(offsetof(nvmlConfComputeSystemState_t, ccFeature) == 4, "ccFeature");
_Static_assert(offsetof(nvmlConfComputeSystemState_t, devToolsMode) == 8, "devToolsMode");

typedef struct {
    unsigned int isCecAttestationReportPresent;
    unsigned int attestationReportSize;
    unsigned int cecAttestationReportSize;
    unsigned char nonce[32];
    unsigned char attestationReport[8192];
    unsigned char cecAttestationReport[4096];
} nvmlConfComputeGpuAttestationReport_t;
_Static_assert(sizeof(nvmlConfComputeGpuAttestationReport_t) == 12332, "NVML size");
_Static_assert(offsetof(nvmlConfComputeGpuAttestationReport_t, isCecAttestationReportPresent) == 0, "isCecAttestationReportPresent");
_Static_assert(offsetof(nvmlConfComputeGpuAttestationReport_t, attestationReportSize) == 4, "attestationReportSize");
_Static_assert(offsetof(nvmlConfComputeGpuAttestationReport_t, cecAttestationReportSize) == 8, "cecAttestationReportSize");
_Static_assert(offsetof(nvmlConfComputeGpuAttestationReport_t, nonce) == 12, "nonce");
_Static_assert(offsetof(nvmlConfComputeGpuAttestationReport_t, attestationReport) == 44, "attestationReport");
_Static_assert(offsetof(nvmlConfComputeGpuAttestationReport_t, cecAttestationReport) == 8236, "cecAttestationReport");

typedef struct {
    unsigned int certChainSize;
    unsigned int attestationCertChainSize;
    unsigned char certChain[4096];
    unsigned char attestationCertChain[5120];
} nvmlConfComputeGpuCertificate_t;
_Static_assert(sizeof(nvmlConfComputeGpuCertificate_t) == 9224, "NVML size");
_Static_assert(offsetof(nvmlConfComputeGpuCertificate_t, certChainSize) == 0, "certChainSize");
_Static_assert(offsetof(nvmlConfComputeGpuCertificate_t, attestationCertChainSize) == 4, "attestationCertChainSize");
_Static_assert(offsetof(nvmlConfComputeGpuCertificate_t, certChain) == 8, "certChain");
_Static_assert(offsetof(nvmlConfComputeGpuCertificate_t, attestationCertChain) == 4104, "attestationCertChain");

#define NVML_API(X) \
    CC_NVML_API(X) \
    X(nvmlInit_v2, void) \
    X(nvmlShutdown, void) \
    X(nvmlSystemGetConfComputeState, nvmlConfComputeSystemState_t *) \
    X(nvmlDeviceGetHandleByPciBusId_v2, const char *, void **) \
    X(nvmlDeviceGetMigMode, void *, unsigned int *, unsigned int *) \
    X(nvmlDeviceGetConfComputeGpuAttestationReport, void *, nvmlConfComputeGpuAttestationReport_t *) \
    X(nvmlDeviceGetConfComputeGpuCertificate, void *, nvmlConfComputeGpuCertificate_t *)

typedef struct {
    void *library;
#define FIELD(name, ...) int (*name)(__VA_ARGS__);
    NVML_API(FIELD)
#undef FIELD
} Nvml;
static Nvml nvml;

static bool init_nvml(void) {
    // A quarantined runtime retains its initialized NVML reference.
    if (nvml.library) return true;
    Nvml api = {.library = dlopen(SILEX_NVML_PATH, RTLD_NOW | RTLD_LOCAL)};
    if (!api.library) return false;
#define LOAD(name, ...) \
    api.name = (int (*)(__VA_ARGS__))dlsym(api.library, #name); \
    if (!api.name) goto fail;
    NVML_API(LOAD)
#undef LOAD
    if (api.nvmlInit_v2()) goto fail;
    nvml = api;
    return true;
fail:
    dlclose(api.library);
    return false;
}

static silex_gpu_status_t check_cc_state(void) {
    nvmlConfComputeSystemState_t state = {0};
    if (nvml.nvmlSystemGetConfComputeState(&state)) return SILEX_GPU_ERR_DEVICE_FAULT;
    if (state.environment != 2u || state.ccFeature != 1u || state.devToolsMode != 0u)
        return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
    return SILEX_GPU_OK;
}
#endif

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
#ifdef SILEX_NVML_PATH
#if CC_ENABLED
    CUresult (*cuDeviceGetUuid)(CUuuid *, CUdevice);
#endif
    CUresult (*cuDeviceGetPCIBusId)(char *, int, CUdevice);
#endif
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
#ifdef SILEX_NVML_PATH
#if CC_ENABLED
    CUdevice cu_dev;
#endif
    void *nvml_device;
    uint32_t device_ordinal;
#endif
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

static silex_gpu_status_t live_session(silex_gpu_session_t s) {
    silex_gpu_status_t status = validate_resource(s.id, s.generation, Session, 0);
    if (!status && resources[s.id].poisoned) return SILEX_GPU_ERR_SESSION_POISONED;
    return status;
}

/* Compute operations require a published context. */
static silex_gpu_status_t validate_session(silex_gpu_session_t s) {
    silex_gpu_status_t status = live_session(s);
    if (status) return status;
    Resource *session = &resources[s.id];
    if (!session->ctx) return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
    if (session->protection == SILEX_GPU_PROT_CONFIDENTIAL && quarantined)
        return SILEX_GPU_ERR_SESSION_POISONED;
    return SILEX_GPU_OK;
}

static silex_gpu_status_t rt_init(uint32_t version) {
    if (version != SILEX_GPU_RT_ABI_VERSION) return SILEX_GPU_ERR_ABI_MISMATCH;
    if (SILEX_CUDA_DRIVER_PATH[0] != '/') return SILEX_GPU_ERR_INVALID_ARG;
#ifdef SILEX_NVML_PATH
    if (SILEX_NVML_PATH[0] != '/') return SILEX_GPU_ERR_DEVICE_FAULT;
#endif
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
#ifdef SILEX_NVML_PATH
    driver.cuDeviceGetPCIBusId = (CUresult (*)(char *, int, CUdevice))
        dlsym(driver.library, "cuDeviceGetPCIBusId");
    bool loaded = driver.cuDeviceGetPCIBusId != NULL;
#if CC_ENABLED
    driver.cuDeviceGetUuid = (CUresult (*)(CUuuid *, CUdevice))
        dlsym(driver.library, "cuDeviceGetUuid");
    loaded = loaded && driver.cuDeviceGetUuid;
#endif
    if (!loaded || !init_nvml()) {
        if (!quarantined) {
            dlclose(pinned_library);
            pinned_library = NULL;
        }
        dlclose(driver.library);
        return SILEX_GPU_ERR_DEVICE_FAULT;
    }
#endif
    cu = driver;
    return SILEX_GPU_OK;
}

#ifdef SILEX_NVML_PATH
static silex_gpu_status_t check_mig_disabled(void *device) {
    unsigned int current = 1, pending = 1;
    if (nvml.nvmlDeviceGetMigMode(device, &current, &pending)) return SILEX_GPU_ERR_DEVICE_FAULT;
    if (current || pending) return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
    return SILEX_GPU_OK;
}

static silex_gpu_status_t open_attest_only(uint32_t ordinal, silex_gpu_session_t *out) {
    if (quarantined) return SILEX_GPU_ERR_SESSION_POISONED;
    silex_gpu_status_t status = check_cc_state();
    if (status) return status;
    if (ordinal > INT32_MAX) return SILEX_GPU_ERR_INVALID_ARG;
    CUdevice dev;
    char pci[32];
    memset(pci, 0xff, sizeof(pci));
    void *device = NULL;
    if (cu.cuDeviceGet(&dev, (int)ordinal) ||
        cu.cuDeviceGetPCIBusId(pci, sizeof(pci), dev) ||
        !pci[0] || !memchr(pci, 0, sizeof(pci)) ||
        nvml.nvmlDeviceGetHandleByPciBusId_v2(pci, &device) || !device)
        return SILEX_GPU_ERR_DEVICE_FAULT;
    status = check_mig_disabled(device);
    if (status) return status;
    uint32_t id = reserve(Session, 0);
    if (!id) return SILEX_GPU_ERR_CAPACITY;
    Resource *slot = &resources[id];
    slot->protection = SILEX_GPU_PROT_CONFIDENTIAL;
    slot->ctx = NULL;
#if CC_ENABLED
    slot->cu_dev = dev;
#endif
    slot->nvml_device = device;
    slot->device_ordinal = ordinal;
    *out = (silex_gpu_session_t){id, slot->generation};
    return SILEX_GPU_OK;
}
#endif

static silex_gpu_status_t session_open(uint32_t mode, uint32_t protection,
                                      uint32_t ordinal, silex_gpu_session_t *out) {
    if (out) *out = (silex_gpu_session_t){0};
    if (!cu.library) return SILEX_GPU_ERR_NOT_INITIALIZED;
    if (!out) return SILEX_GPU_ERR_INVALID_ARG;
    if (mode == SILEX_GPU_MODE_SIM) return SILEX_GPU_ERR_UNSUPPORTED;
    if (mode != SILEX_GPU_MODE_REAL) return SILEX_GPU_ERR_INVALID_ARG;
    if (protection == SILEX_GPU_PROT_CONFIDENTIAL) {
#ifdef SILEX_NVML_PATH
        return open_attest_only(ordinal, out);
#else
        return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
#endif
    }
    if (protection != SILEX_GPU_PROT_ORDINARY) return SILEX_GPU_ERR_INVALID_ARG;
    int count;
    CUdevice dev;
    if (cu.cuDeviceGetCount(&count)) return SILEX_GPU_ERR_DEVICE_FAULT;
    if (count <= 0 || ordinal >= (uint32_t)count) return SILEX_GPU_ERR_INVALID_ARG;
    if (cu.cuDeviceGet(&dev, (int)ordinal)) return SILEX_GPU_ERR_DEVICE_FAULT;
    uint32_t id = reserve(Session, 0);
    if (!id) return SILEX_GPU_ERR_CAPACITY;
    Resource *r = &resources[id];
    r->protection = protection;
#ifdef SILEX_NVML_PATH
    r->device_ordinal = ordinal;
#endif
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
    if (!session->poisoned && session->ctx) {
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
#ifdef SILEX_NVML_PATH
        nvml.nvmlShutdown();
        dlclose(nvml.library);
        nvml = (Nvml){0};
#endif
        dlclose(pinned_library);
        pinned_library = NULL;
    }
    cu = (Driver){0};
}

static silex_gpu_status_t stream_create(silex_gpu_session_t s, silex_gpu_stream_t *out) {
    silex_gpu_status_t status = validate_session(s);
    if (out) *out = (silex_gpu_stream_t){0};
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
    silex_gpu_status_t status = validate_session(s);
    if (out) *out = (silex_gpu_buffer_t){0};
    if (status) return status;
    if (!out || !n || protection > SILEX_GPU_PROT_CONFIDENTIAL) return SILEX_GPU_ERR_INVALID_ARG;
    if (protection != resources[s.id].protection) return SILEX_GPU_ERR_PROTECTION_MISMATCH;
    if (n > SIZE_MAX / 2) return SILEX_GPU_ERR_OVERFLOW;
    uint32_t id = reserve(Buffer, s.id);
    if (!id) return SILEX_GPU_ERR_CAPACITY;
    Resource *session = &resources[s.id], *r = &resources[id];
    r->protection = protection;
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
    silex_gpu_status_t status = validate_session(s);
    bool host_overflow = host && (host_len > SIZE_MAX || host_len > UINTPTR_MAX - (uintptr_t)host);
    bool overlap = host && done && ranges_overlap(host, host_len, done, sizeof(*done));
    if (done && !overlap) *done = 0;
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
        if (protection != r->protection) return SILEX_GPU_ERR_PROTECTION_MISMATCH;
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
    silex_gpu_status_t status = validate_session(s);
    if (!out || (bytes && ranges_overlap(bytes, n, out, sizeof(*out))))
        return status == SILEX_GPU_ERR_ATTESTATION_REQUIRED ? status : SILEX_GPU_ERR_INVALID_ARG;
    *out = (silex_gpu_module_t){0, 0};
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
    silex_gpu_status_t status = validate_session(s);
    if (!out || (name && ranges_overlap(name, n, out, sizeof(*out))))
        return status == SILEX_GPU_ERR_ATTESTATION_REQUIRED ? status : SILEX_GPU_ERR_INVALID_ARG;
    *out = (silex_gpu_kernel_t){0, 0};
    if (status == SILEX_GPU_ERR_ATTESTATION_REQUIRED) return status;
    if (!name || !n || n > 256) return SILEX_GPU_ERR_INVALID_ARG;
    char name_buf[257];
    memcpy(name_buf, name, n);
    name_buf[n] = 0;
    for (size_t i = 0; i < n; ++i)
        if (!initial(name_buf[i]) && !(i && digit(name_buf[i]))) return SILEX_GPU_ERR_INVALID_ARG;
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

#ifdef SILEX_NVML_PATH
static void put_le32(uint8_t *p, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) p[i] = (uint8_t)(value >> (8 * i));
}

static silex_gpu_status_t fetch_envelope(Resource *slot, const uint8_t nonce_copy[32],
    nvmlConfComputeGpuAttestationReport_t *att_report, nvmlConfComputeGpuCertificate_t *gpu_cert,
    uint8_t *out, uint64_t cap, uint64_t *len) {
    memcpy(att_report->nonce, nonce_copy, 32);
    if (nvml.nvmlDeviceGetConfComputeGpuAttestationReport(slot->nvml_device, att_report) ||
        nvml.nvmlDeviceGetConfComputeGpuCertificate(slot->nvml_device, gpu_cert))
        return SILEX_GPU_ERR_DEVICE_FAULT;
    uint32_t r = att_report->attestationReportSize, c = gpu_cert->attestationCertChainSize;
    if (!r || r > sizeof(att_report->attestationReport) ||
        !c || c > sizeof(gpu_cert->attestationCertChain)) return SILEX_GPU_ERR_DEVICE_FAULT;
    size_t total = 52u + (size_t)r + (size_t)c;
    if (total > cap) return SILEX_GPU_ERR_CAPACITY;
    memcpy(out, "SXGA", 4);
    put_le32(out + 4, 1);
    put_le32(out + 8, slot->device_ordinal);
    memcpy(out + 12, nonce_copy, 32);
    put_le32(out + 44, r);
    put_le32(out + 48, c);
    memcpy(out + 52, att_report->attestationReport, r);
    memcpy(out + 52 + r, gpu_cert->attestationCertChain, c);
    *len = total;
    return SILEX_GPU_OK;
}

static silex_gpu_status_t collect_evidence(silex_gpu_session_t s, const uint8_t *nonce,
                                           uint8_t *out, uint64_t cap, uint64_t *len) {
    if (!cu.library) return SILEX_GPU_ERR_NOT_INITIALIZED;
    if (quarantined) return SILEX_GPU_ERR_SESSION_POISONED;
    silex_gpu_status_t status = live_session(s);
    if (status == SILEX_GPU_ERR_STALE_HANDLE) return SILEX_GPU_ERR_INVALID_HANDLE;
    if (status) return status;
    Resource *slot = &resources[s.id];
    if (slot->protection != SILEX_GPU_PROT_CONFIDENTIAL)
        return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
    status = check_cc_state();
    if (status) return status;

    status = check_mig_disabled(slot->nvml_device);
    if (status) return status;

    uint8_t nonce_copy[32];
    memcpy(nonce_copy, nonce, sizeof(nonce_copy));
    nvmlConfComputeGpuAttestationReport_t att_report = {0};
    nvmlConfComputeGpuCertificate_t gpu_cert = {0};
    return fetch_envelope(slot, nonce_copy, &att_report, &gpu_cert, out, cap, len);
}
#endif

static silex_gpu_status_t attest(silex_gpu_session_t s, const uint8_t *nonce,
    uint64_t n, uint8_t *report, uint64_t cap, uint64_t *len) {
    if (!len || (report && ranges_overlap(report, cap, len, sizeof(*len))) ||
        (nonce && ranges_overlap(nonce, n, len, sizeof(*len))))
        return SILEX_GPU_ERR_INVALID_ARG;
    *len = 0;
    if ((cap && !report) || cap > UINTPTR_MAX - (uintptr_t)report ||
        (nonce && ranges_overlap(nonce, n, report, cap))) return SILEX_GPU_ERR_INVALID_ARG;
#ifdef SILEX_NVML_PATH
    silex_gpu_status_t status = SILEX_GPU_ERR_INVALID_ARG;
    if (nonce && n == 32 && n <= UINTPTR_MAX - (uintptr_t)nonce)
        status = collect_evidence(s, nonce, report, cap, len);
    if (status && cap) memset(report, 0, (size_t)cap);
    return status;
#else
    if (!nonce || n != 32) return SILEX_GPU_ERR_INVALID_ARG;
    silex_gpu_status_t status = validate_session(s);
    if (status) return status;
    Resource *session = &resources[s.id];
    if (push(session) || pop(session, 0)) return SILEX_GPU_ERR_DEVICE_FAULT;
    return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
#endif
}

/* Public calls hold this mutex from output validation through publication.
 * Internal helpers call only unlocked helpers. */
static pthread_mutex_t runtime_lock = PTHREAD_MUTEX_INITIALIZER;

#if CC_ENABLED
/* Only accessed under runtime_lock. The public wrapper clears the entire
 * workspace on every exit, including failures before the first NVML call. */
static struct {
    uint8_t cc_root_copy[4096], cc_crls_copy[262144];
    nvmlConfComputeGpuAttestationReport_t cc_report;
    nvmlConfComputeGpuCertificate_t cc_certs;
    uint8_t cc_envelope[SILEX_GPU_ATTEST_MAX_ENVELOPE_BYTES];
    uint8_t nonce[32], pre_uuid[16], post_uuid[16];
    char pre_pci[32], post_pci[32];
} scratch;

static void volatile_zero(void *buf, size_t n) {
    volatile uint8_t *p = buf;
    while (n--) *p++ = 0;
}

static bool fresh_nonce(uint8_t nonce[32]) {
#ifdef __linux__
    size_t offset = 0;
    while (offset < 32) {
        ssize_t n = getrandom(nonce + offset, 32 - offset, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        offset += (size_t)n;
    }
    return true;
#elif defined(__APPLE__)
    arc4random_buf(nonce, 32);
    return true;
#else
    (void)nonce;
    return false;
#endif
}

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_uuid(const char str[48], uint8_t uuid[16]) {
    if (memcmp(str, "GPU-", 4) || str[40]) return false;
    size_t pos = 4;
    for (unsigned i = 0; i < 16; ++i) {
        if ((i == 4 || i == 6 || i == 8 || i == 10) && str[pos++] != '-') return false;
        int hi = hex_digit(str[pos++]), lo = hex_digit(str[pos++]);
        if (hi < 0 || lo < 0) return false;
        uuid[i] = (uint8_t)(hi * 16 + lo);
    }
    return true;
}

static silex_gpu_status_t verify_cc_device_state(Resource *slot, uint8_t uuid[16], char pci[32]) {
    silex_gpu_status_t status = check_cc_state();
    if (status) return status;
    unsigned int ready = 0;
    if (nvml.nvmlSystemGetConfComputeGpusReadyState(&ready)) return SILEX_GPU_ERR_DEVICE_FAULT;
    if (ready != 1) return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
    status = check_mig_disabled(slot->nvml_device);
    if (status) return status;

    memset(pci, 0xff, 32);
    CUresult rc = cu.cuDeviceGetPCIBusId(pci, 32, slot->cu_dev);
    if (rc) return context_fatal(rc) ? poison(slot) : SILEX_GPU_ERR_DEVICE_FAULT;
    void *device = NULL;
    if (!pci[0] || !memchr(pci, 0, 32) || nvml.nvmlDeviceGetHandleByPciBusId_v2(pci, &device))
        return SILEX_GPU_ERR_DEVICE_FAULT;
    if (device != slot->nvml_device) return SILEX_GPU_ERR_ATTESTATION_REQUIRED;

    CUuuid cuda_uuid = {0};
    rc = cu.cuDeviceGetUuid(&cuda_uuid, slot->cu_dev);
    if (rc) return context_fatal(rc) ? poison(slot) : SILEX_GPU_ERR_DEVICE_FAULT;
    char str[48];
    memset(str, 0xff, sizeof(str));
    if (nvml.nvmlDeviceGetUUID(device, str, sizeof(str))) return SILEX_GPU_ERR_DEVICE_FAULT;
    if (!parse_uuid(str, uuid)) return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
    volatile uint8_t diff = 0;
    for (unsigned i = 0; i < 16; ++i) diff |= uuid[i] ^ (uint8_t)cuda_uuid.bytes[i];
    return diff ? SILEX_GPU_ERR_ATTESTATION_REQUIRED : SILEX_GPU_OK;
}

static bool valid_policy(const silex_gpu_cc_policy_t *p) {
    if (p->flags || !p->min_utc_secs || p->min_utc_secs > 253402300799ULL) return false;
    for (size_t i = 0; i < sizeof(p->_pad); ++i)
        if (p->_pad[i]) return false;
    if (p->profile == SILEX_GPU_ATTEST_PROFILE_HOPPER_V2) {
        if (!p->required_edge_mask || p->required_edge_mask > 15) return false;
    } else if (p->profile == SILEX_GPU_ATTEST_PROFILE_BLACKWELL_V1) {
        if (p->required_edge_mask || p->edge_crls_len > 131072) return false;
    } else return false;
    return p->trusted_root_der && p->trusted_root_len &&
           p->trusted_root_len <= sizeof(scratch.cc_root_copy) &&
           p->trusted_root_len <= UINTPTR_MAX - (uintptr_t)p->trusted_root_der &&
           p->edge_crls_der && p->edge_crls_len &&
           p->edge_crls_len <= sizeof(scratch.cc_crls_copy) &&
           p->edge_crls_len <= UINTPTR_MAX - (uintptr_t)p->edge_crls_der;
}

static silex_gpu_status_t create_verified_context(Resource *slot) {
    CUcontext ctx = NULL, popped = NULL;
    CUresult rc = cu.cuCtxCreate_v2(&ctx, 0, slot->cu_dev);
    if (rc) return context_fatal(rc) ? poison(slot) : SILEX_GPU_ERR_DEVICE_FAULT;
    if (!ctx || cu.cuCtxPopCurrent_v2(&popped) || popped != ctx) return poison(slot);

    silex_gpu_status_t status = verify_cc_device_state(slot, scratch.post_uuid, scratch.post_pci);
    if (status || memcmp(scratch.post_uuid, scratch.pre_uuid, 16) ||
        strcmp(scratch.post_pci, scratch.pre_pci)) {
        if (cu.cuCtxDestroy_v2(ctx)) return poison(slot);
        return status ? status : SILEX_GPU_ERR_ATTESTATION_REQUIRED;
    }
    slot->ctx = ctx;
    return SILEX_GPU_OK;
}
#endif

static silex_gpu_status_t activate_confidential(silex_gpu_session_t s,
                                                const silex_gpu_cc_policy_t *policy) {
    if (!cu.library) return SILEX_GPU_ERR_NOT_INITIALIZED;
    if (!policy) return SILEX_GPU_ERR_INVALID_ARG;
    silex_gpu_status_t status = validate_resource(s.id, s.generation, Session, 0);
    if (status) return status;
    if (quarantined) return SILEX_GPU_ERR_SESSION_POISONED;
    Resource *slot = &resources[s.id];
    if (slot->protection != SILEX_GPU_PROT_CONFIDENTIAL) return SILEX_GPU_ERR_PROTECTION_MISMATCH;
    if (slot->ctx) return SILEX_GPU_ERR_INVALID_ARG;
#if CC_ENABLED
    silex_gpu_cc_policy_t pol = *policy;
    if (!valid_policy(&pol)) return SILEX_GPU_ERR_INVALID_ARG;
    memcpy(scratch.cc_root_copy, pol.trusted_root_der, pol.trusted_root_len);
    memcpy(scratch.cc_crls_copy, pol.edge_crls_der, pol.edge_crls_len);

    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) || ts.tv_sec <= 0 ||
        (uint64_t)ts.tv_sec > 253402300799ULL || (uint64_t)ts.tv_sec < pol.min_utc_secs)
        return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
    if (!fresh_nonce(scratch.nonce)) return SILEX_GPU_ERR_DEVICE_FAULT;
    status = verify_cc_device_state(slot, scratch.pre_uuid, scratch.pre_pci);
    if (status) return status;

    memset(&scratch.cc_report, 0, sizeof(scratch.cc_report));
    memset(&scratch.cc_certs, 0, sizeof(scratch.cc_certs));
    uint64_t len = 0;
    status = fetch_envelope(slot, scratch.nonce, &scratch.cc_report, &scratch.cc_certs,
                            scratch.cc_envelope, sizeof(scratch.cc_envelope), &len);
    if (status) return status;
    if (silex_cc_verify_gpu_evidence(pol.profile, scratch.cc_envelope, len,
            scratch.cc_root_copy, pol.trusted_root_len, scratch.cc_crls_copy, pol.edge_crls_len,
            pol.required_edge_mask, (uint64_t)ts.tv_sec, scratch.nonce, sizeof(scratch.nonce),
            pol.expected_fwid, sizeof(pol.expected_fwid), pol.expected_measurement_record_sha384,
            sizeof(pol.expected_measurement_record_sha384)) != 1u)
        return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
    return create_verified_context(slot);
#else
    return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
#endif
}

silex_gpu_status_t silex_gpu_session_activate_confidential(
    silex_gpu_session_t s, const silex_gpu_cc_policy_t *policy) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t status = activate_confidential(s, policy);
#if CC_ENABLED
    volatile_zero(&scratch, sizeof(scratch));
#endif
    pthread_mutex_unlock(&runtime_lock);
    return status;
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

