#ifndef SILEX_GPU_RT_H
#define SILEX_GPU_RT_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Provisional, sequential API. Serialize calls and use synthetic data only.
 * Handles are opaque. Close invalidates all resources owned by the session.
 * Host storage must cover host_len and must not overlap the output count. */
#define SILEX_GPU_RT_ABI_VERSION 1u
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
    SILEX_GPU_ERR_NOT_INITIALIZED = 12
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
                                         silex_gpu_session_t *out_session);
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

#ifdef __cplusplus
}
#endif
#endif
