#ifndef SILEX_GPU_RT_H
#define SILEX_GPU_RT_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Synchronous, single-process ABI. A runtime mutex serializes all calls.
 * Use separate OS processes for multi-tenant isolation. SIM is for synthetic
 * data only. It validates launches but never executes PTX or attests.
 * Handles are opaque. Closing a session invalidates all its children.
 * Provide valid storage for each stated length. Output handles and counts
 * must be disjoint from input and report storage and are zero on error
 * when disjoint. No caller-owned pointer is retained after return. */
#define SILEX_GPU_RT_ABI_VERSION 2u
/* SXGA v1: "SXGA", version, unverified device_ordinal, nonce[32], report_len,
 * cert_chain_len, report, cert_chain. Integers are little-endian u32.
 * The caller must verify the evidence. Maximum size is 52 + 8192 + 5120. */
#define SILEX_GPU_ATTEST_MAX_ENVELOPE_BYTES 13364u
typedef int32_t silex_gpu_status_t;
enum silex_gpu_status {
    SILEX_GPU_OK = 0,
    SILEX_GPU_ERR_ABI_MISMATCH = 1,
    SILEX_GPU_ERR_UNSUPPORTED = 2,
    SILEX_GPU_ERR_INVALID_HANDLE = 3,
    SILEX_GPU_ERR_STALE_HANDLE = 4,
    SILEX_GPU_ERR_FOREIGN_HANDLE = 5,
    SILEX_GPU_ERR_OUT_OF_RANGE = 6,
    SILEX_GPU_ERR_PROTECTION_MISMATCH = 7,
    SILEX_GPU_ERR_DIRECTION_MISMATCH = 8,
    SILEX_GPU_ERR_OVERFLOW = 9,
    SILEX_GPU_ERR_INVALID_ARG = 10,
    SILEX_GPU_ERR_CAPACITY = 11,
    SILEX_GPU_ERR_NOT_INITIALIZED = 12,
    SILEX_GPU_ERR_MODULE_INVALID = 13,
    SILEX_GPU_ERR_KERNEL_NOT_FOUND = 14,
    SILEX_GPU_ERR_LAUNCH_INVALID = 15,
    SILEX_GPU_ERR_ATTESTATION_REQUIRED = 16,
    SILEX_GPU_ERR_DEVICE_FAULT = 17,
    SILEX_GPU_ERR_SESSION_POISONED = 18
};
enum { SILEX_GPU_MODE_REAL = 0, SILEX_GPU_MODE_SIM = 1 };
enum { SILEX_GPU_PROT_ORDINARY = 0, SILEX_GPU_PROT_CONFIDENTIAL = 1 };
enum { SILEX_GPU_DIR_H2D = 1, SILEX_GPU_DIR_D2H = 2 };

typedef struct { uint32_t id, generation; } silex_gpu_session_t;
typedef struct { uint32_t id, generation; } silex_gpu_stream_t;
typedef struct { uint32_t id, generation; } silex_gpu_buffer_t;

silex_gpu_status_t silex_gpu_rt_init(uint32_t abi_version);
void silex_gpu_rt_shutdown(void);
silex_gpu_status_t silex_gpu_session_open(uint32_t mode, uint32_t protection,
                                         uint32_t device_ordinal, silex_gpu_session_t *out_session);
enum {
    SILEX_GPU_ATTEST_PROFILE_HOPPER_V2 = 1,
    SILEX_GPU_ATTEST_PROFILE_BLACKWELL_V1 = 2
};

/* Keep the policy and DER slices readable for the call. The runtime
 * snapshots the fields, checks bounds, then copies DER before verification.
 * Confidential sessions permit attestation only until activation succeeds. */
typedef struct {
    uint32_t profile;
    uint32_t flags;                     /* zero */
    const uint8_t *trusted_root_der;
    uint64_t trusted_root_len;          /* 1..4096 bytes */
    const uint8_t *edge_crls_der;       /* Hopper: 1..4 concatenated DER CRLs.
                                          Blackwell: root then intermediate. */
    uint64_t edge_crls_len;             /* 1..262144 or 1..131072 respectively */
    uint64_t min_utc_secs;              /* mandatory clock floor, 1..253402300799 */
    uint8_t required_edge_mask;         /* Hopper: 1..15 including root. Blackwell: 0. */
    uint8_t _pad[7];                    /* zero */
    uint8_t expected_fwid[48];
    uint8_t expected_measurement_record_sha384[48];
} silex_gpu_cc_policy_t;

silex_gpu_status_t silex_gpu_session_activate_confidential(
    silex_gpu_session_t session, const silex_gpu_cc_policy_t *policy);
silex_gpu_status_t silex_gpu_session_close(silex_gpu_session_t session);
silex_gpu_status_t silex_gpu_stream_create(silex_gpu_session_t session,
                                          silex_gpu_stream_t *out_stream);
silex_gpu_status_t silex_gpu_stream_destroy(silex_gpu_session_t session,
                                           silex_gpu_stream_t stream);
silex_gpu_status_t silex_gpu_buffer_alloc(silex_gpu_session_t session, uint64_t byte_len,
                                         uint32_t protection, silex_gpu_buffer_t *out_buf);
silex_gpu_status_t silex_gpu_buffer_free(silex_gpu_session_t session, silex_gpu_buffer_t buf);
silex_gpu_status_t silex_gpu_transfer(
    silex_gpu_session_t session, silex_gpu_stream_t stream, silex_gpu_buffer_t buf,
    uint64_t buf_offset, void *host_ptr, uint64_t host_len, uint64_t byte_len,
    uint32_t direction, uint32_t host_protection, uint64_t *out_bytes_transferred);

typedef struct { uint32_t id, generation; } silex_gpu_module_t;
typedef struct { uint32_t id, generation; } silex_gpu_kernel_t;
enum { SILEX_GPU_MODULE_PTX = 1, SILEX_GPU_MODULE_SPIRV = 2 };
enum { SILEX_GPU_ARG_SLICE_RO = 1, SILEX_GPU_ARG_SLICE_RW = 2, SILEX_GPU_ARG_SCALAR_U64 = 3 };

typedef struct {
    uint32_t kind, protection;
    silex_gpu_buffer_t buffer;
    uint64_t byte_offset, elem_count;
    uint32_t elem_bytes, _pad;
    uint64_t scalar_u64;
} silex_gpu_arg_t;

/* Only x varies. Set y and z to one, flags and dynamic shared memory to zero. */
typedef struct {
    uint32_t grid_x, grid_y, grid_z;
    uint32_t block_x, block_y, block_z;
    uint32_t shared_mem_bytes, flags;
} silex_gpu_launch_desc_t;

/* Supply PTX without a trailing NUL (1 byte to 16 MiB). Unload invalidates kernels.
 * Entry names are ASCII identifiers of 1 to 256 bytes. Each entry follows
 * // silex.abi.v2 NAME block=REQUIRED:MAX:WARP TOKENS
 * on the next line. REQUIRED=0 permits any valid size. WARP=1 requires
 * complete warps of 32 threads. Use comma-separated tokens or none.
 * A roW/rwW slice occupies pointer and count words, W in {1,2,4,8,16,32}.
 * Use distinct buffers of uniform protection and W-aligned offsets.
 * A u64 scalar occupies one word. Zero all unused fields, including _pad. */
silex_gpu_status_t silex_gpu_module_load(silex_gpu_session_t session, uint32_t format,
    const uint8_t *bytes, uint64_t byte_len, silex_gpu_module_t *out_module);
silex_gpu_status_t silex_gpu_module_unload(silex_gpu_session_t session, silex_gpu_module_t module);
silex_gpu_status_t silex_gpu_kernel_get(silex_gpu_session_t session, silex_gpu_module_t module,
    const char *entry_name, uint64_t entry_name_len, silex_gpu_kernel_t *out_kernel);
silex_gpu_status_t silex_gpu_launch(silex_gpu_session_t session, silex_gpu_stream_t stream,
    silex_gpu_kernel_t kernel, const silex_gpu_launch_desc_t *desc,
    const silex_gpu_arg_t *args, uint32_t arg_count);
silex_gpu_status_t silex_gpu_stream_sync(silex_gpu_session_t session, silex_gpu_stream_t stream);
silex_gpu_status_t silex_gpu_buffer_wipe(silex_gpu_session_t session, silex_gpu_stream_t stream,
    silex_gpu_buffer_t buf);
silex_gpu_status_t silex_gpu_attest(silex_gpu_session_t session, const uint8_t *nonce,
    uint64_t nonce_len, uint8_t *out_report, uint64_t report_cap, uint64_t *out_report_len);

#ifdef __cplusplus
}
#endif
#endif
