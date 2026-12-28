#![forbid(unsafe_code)]
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::{fs, path::Path, process::Command};

fn run(cmd: &mut Command) {
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{cmd:?}: {output:?}");
}

fn cc(dir: &Path) -> Command {
    let mut cmd = Command::new("cc");
    cmd.current_dir(dir)
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-I"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../include"));
    cmd
}

fn runtime() -> &'static str {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../runtime/silex_gpu_rt_cuda.c"
    )
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../target/m101-{name}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

#[test]
fn requires_pinned_driver() {
    let dir = scratch("path");
    let result = cc(&dir)
        .arg("-fsyntax-only")
        .arg(runtime())
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr)
        .contains("SILEX_CUDA_DRIVER_PATH must be defined as an absolute path to libcuda"));
}

fn compile(dir: &Path, path: &str, name: &str, source: &str) {
    fs::write(dir.join("driver.c"), format!("{LOADER_PROBE}{source}")).unwrap();
    run(cc(dir)
        .arg(format!(r#"-DSILEX_CUDA_DRIVER_PATH="{path}""#))
        .args(["-Ddlopen=probe_open", "-Ddlclose=probe_close", "-c"])
        .arg(runtime())
        .args(["-o", "runtime.o"]));
    run(cc(dir)
        .arg(format!(r#"-DSILEX_CUDA_DRIVER_PATH="{path}""#))
        .args(["runtime.o", "driver.c", "-ldl", "-o", name]));
    run(Command::new(dir.join(name)).current_dir(dir));
}

// A successful dlclose need not unmap a library with thread-local storage.
// Observe the actual loader calls, including failures before the first open.
const LOADER_PROBE: &str = r"
#include <assert.h>
#include <dlfcn.h>
#include <string.h>
static int opens, refs;
void *probe_open(const char *path, int flags) {
    assert(!strcmp(path, SILEX_CUDA_DRIVER_PATH));
    assert(flags == (RTLD_NOW | RTLD_LOCAL) || flags == (RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD));
    ++opens;
    void *handle = dlopen(path, flags);
    if (handle) ++refs;
    return handle;
}
int probe_close(void *handle) {
    assert(refs > 0);
    --refs;
    return dlclose(handle);
}
";

#[test]
fn loader_errors() {
    let dir = scratch("loader");
    for (path, status) in [
        ("libmock_cuda.so", "INVALID_ARG"),
        ("/no/such/libcuda.so", "UNSUPPORTED"),
    ] {
        compile(
            &dir,
            path,
            "loader",
            &format!(
                r#"
#include "silex_gpu_rt.h"
#include <assert.h>
int main(void) {{
    assert(silex_gpu_rt_init(1) == SILEX_GPU_ERR_ABI_MISMATCH);
    assert(!opens);
    assert(silex_gpu_rt_init(2) == SILEX_GPU_ERR_{status});
    assert(opens == (SILEX_CUDA_DRIVER_PATH[0] == '/'));
    silex_gpu_rt_shutdown();
}}"#
            ),
        );
    }
}

fn mock(dir: &Path, missing: Option<&str>) -> String {
    let (flag, file) = if cfg!(target_os = "macos") {
        ("-dynamiclib", "mock.dylib")
    } else {
        ("-shared", "mock.so")
    };
    fs::write(dir.join("mock.c"), MOCK).unwrap();
    fs::write(dir.join("state.h"), STATE).unwrap();
    let mut cmd = cc(dir);
    if let Some(symbol) = missing {
        cmd.arg(format!("-D{symbol}=omitted_symbol"));
    }
    run(cmd.args([flag, "-fPIC", "mock.c", "-o", file]));
    dir.join(file).to_str().unwrap().to_owned()
}

#[test]
fn missing_symbol() {
    let dir = scratch("missing");
    for symbol in [
        "cuInit",
        "cuDeviceGetCount",
        "cuDeviceGet",
        "cuCtxCreate_v2",
        "cuCtxDestroy_v2",
        "cuCtxPushCurrent_v2",
        "cuCtxPopCurrent_v2",
        "cuCtxSynchronize",
        "cuStreamCreate",
        "cuStreamDestroy_v2",
        "cuStreamSynchronize",
        "cuMemAlloc_v2",
        "cuMemFree_v2",
        "cuMemsetD8Async",
        "cuMemcpyHtoD_v2",
        "cuMemcpyDtoH_v2",
        "cuModuleLoadDataEx",
        "cuModuleUnload",
        "cuModuleGetFunction",
        "cuLaunchKernel",
    ] {
        let path = mock(&dir, Some(symbol));
        compile(
            &dir,
            &path,
            "missing",
            r#"
#include "silex_gpu_rt.h"
#include <assert.h>
#include <dlfcn.h>
int main(void) {
    assert(silex_gpu_rt_init(2) == SILEX_GPU_ERR_UNSUPPORTED);
    assert(opens == 1 && !refs);
}"#,
        );
    }
}

#[test]
fn open_pop_quarantine() {
    let dir = scratch("open-pop");
    let path = mock(&dir, None);
    compile(
        &dir,
        &path,
        "open-pop",
        r#"
#include "silex_gpu_rt.h"
#include "state.h"
int main(void) {
    void *lib = dlopen(SILEX_CUDA_DRIVER_PATH, RTLD_NOW | RTLD_LOCAL);
    assert(lib);
    State *(*setup)(void) = (State *(*)(void))dlsym(lib,"setup");
    assert(setup);
    State *m = setup();
    assert(!silex_gpu_rt_init(2));
    m->fail = 'P';
    m->fail_at = m->fail_code = 1;
    silex_gpu_session_t s = {9,9};
    assert(silex_gpu_session_open(0,0,0,&s) == SILEX_GPU_ERR_DEVICE_FAULT);
    assert(!s.id && !s.generation);
    silex_gpu_rt_shutdown();
    assert(!strcmp(m->events,"icgxP") && !m->destroys && refs == 1);
    dlclose(lib);
}
"#,
    );
}

#[test]
fn close_pop_quarantine() {
    let dir = scratch("close-pop");
    let path = mock(&dir, None);
    compile(
        &dir,
        &path,
        "close-pop",
        r#"
#include "silex_gpu_rt.h"
#include "state.h"
int main(void) {
    void *lib = dlopen(SILEX_CUDA_DRIVER_PATH, RTLD_NOW | RTLD_LOCAL);
    assert(lib);
    State *(*setup)(void) = (State *(*)(void))dlsym(lib,"setup");
    assert(setup);
    State *m = setup();
    assert(!silex_gpu_rt_init(2));
    silex_gpu_session_t s = {0};
    assert(!silex_gpu_session_open(0,0,0,&s));
    m->fail = 'P';
    m->fail_at = m->fail_code = 1;
    assert(silex_gpu_session_close(s) == SILEX_GPU_ERR_DEVICE_FAULT);
    silex_gpu_rt_shutdown();
    assert(!m->destroys && refs == 1);
    dlclose(lib);
}
"#,
    );
}

#[test]
fn slot_exhaustion_and_ownership() {
    let dir = scratch("slots");
    let path = mock(&dir, None);
    fs::write(
        dir.join("slots.c"),
        r#"
#include "silex_gpu_rt_cuda.c"
#include "state.h"
int main(void) {
    assert(!silex_gpu_rt_init(2));
    State *(*setup)(void) = (State *(*)(void))dlsym(cu.library,"setup");
    assert(setup && setup());
    resources[1].generation = UINT32_MAX-1;
    silex_gpu_session_t s, other;
    assert(!silex_gpu_session_open(0,0,0,&s) && s.id == 1);
    assert(!silex_gpu_session_close(s));
    assert(resources[1].generation == UINT32_MAX);
    assert(!silex_gpu_session_open(0,0,0,&s) && s.id != 1);
    silex_gpu_stream_t st;
    for (int i=0; i<ResourceLimit-2; ++i)
        assert(!silex_gpu_stream_create(s,&st) && st.id != 1);
    st = (silex_gpu_stream_t){9,9};
    assert(silex_gpu_stream_create(s,&st) == SILEX_GPU_ERR_CAPACITY);
    assert(!st.id && !st.generation);
    assert(!silex_gpu_session_close(s));
    assert(!silex_gpu_session_open(0,0,0,&s) && s.id != 1);
    assert(!silex_gpu_session_open(0,0,0,&other));
    const uint8_t text[] = ".version 8.0\n.target sm_80\n";
    silex_gpu_module_t mod;
    assert(!silex_gpu_module_load(s,1,text,sizeof text-1,&mod));
    // Simulate an old parent id that now names a different session's module.
    uint32_t foreign = reserve(Kernel,other.id);
    uint32_t child = reserve(Kernel,s.id);
    assert(foreign && child);
    resources[foreign].parent = resources[child].parent = mod.id;
    assert(!silex_gpu_module_unload(s,mod));
    assert(!resources[child].live && resources[foreign].live);
    silex_gpu_rt_shutdown();
}
"#,
    )
    .unwrap();
    run(cc(&dir)
        .arg(format!(r#"-DSILEX_CUDA_DRIVER_PATH="{path}""#))
        .arg("-I")
        .arg(Path::new(runtime()).parent().unwrap())
        .args(["slots.c", "-ldl", "-o", "slots"]));
    run(Command::new(dir.join("slots")).current_dir(&dir));
}

#[test]
fn cuda_protocol() {
    let dir = scratch("protocol");
    fs::write(
        dir.join("silex.toml"),
        "[policy]\ncapabilities = [\"Gpu\"]\n",
    )
    .unwrap();
    fs::write(
        dir.join("a.sx"),
        "module a
kernel fn mix(let src:Slice[u32]@gpu,inout dst:MutSlice[u32]@gpu,copy n:u64){}
",
    )
    .unwrap();
    run(Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&dir)
        .args(["build", "a.sx", "--emit=ptx", "--no-cache", "--out", "."]));
    let path = mock(&dir, None);
    compile(&dir, &path, "protocol", DRIVER);
}

const STATE: &str = r"
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long long Ptr;
typedef struct {
    char events[8192];
    int used, fail_at, fail_code, frees, destroys, unloads, stream_destroys, launches;
    char fail;
    Ptr ptrs[256];
    size_t sizes[256];
    int allocations;
    int word_count;
    uint64_t words[64];
} State;
";

const MOCK: &str = r#"
#include "state.h"
#include <stdatomic.h>
#include <sched.h>
static State state;
static _Atomic int in_driver;
static void leave_driver(int *previous) {
    assert(!*previous && atomic_fetch_sub(&in_driver,1) == 1);
}
// Clang and GCC run this cleanup on every return, including injected faults.
#define ENTER_DRIVER() \
    int previous __attribute__((cleanup(leave_driver))) = atomic_fetch_add(&in_driver,1); \
    assert(!previous); \
    sched_yield()
static _Thread_local void *ctx_stack[32];
static _Thread_local int depth, caller;
static int contexts[128], created;
static char stream, module, function;

State *setup(void) {
    ctx_stack[depth++] = &caller;
    return &state;
}
int restored(void) { return depth == 1 && ctx_stack[0] == &caller; }
static int event(char e) {
    if (!strchr("icgpPxd", e))
        assert(depth == 2 && ctx_stack[1] != &caller);
    assert(state.used < (int)sizeof state.events - 1);
    state.events[state.used++] = e;
    state.events[state.used] = 0;
    if (e == state.fail && --state.fail_at == 0) {
        state.fail = 0;
        return state.fail_code;
    }
    return 0;
}
int cuInit(unsigned flags) {
    ENTER_DRIVER();
    assert(!flags); return event('i');
}
int cuDeviceGetCount(int *n) {
    ENTER_DRIVER();
    *n = 1; return event('c');
}
int cuDeviceGet(int *dev, int ordinal) {
    ENTER_DRIVER();
    assert(!ordinal); *dev = 7; return event('g');
}
int cuCtxPushCurrent_v2(void *ctx) {
    ENTER_DRIVER();
    assert(restored() && ctx != &caller);
    int result = event('p');
    if (result) return result;
    ctx_stack[depth++] = ctx;
    return 0;
}
int cuCtxCreate_v2(void **ctx, unsigned flags, int dev) {
    ENTER_DRIVER();
    assert(!flags && dev == 7 && restored());
    int result = event('x');
    if (result) return result;
    assert(created+1 < (int)(sizeof contexts/sizeof *contexts));
    *ctx = ctx_stack[depth++] = &contexts[++created];
    return 0;
}
int cuCtxPopCurrent_v2(void **ctx) {
    ENTER_DRIVER();
    assert(depth == 2);
    *ctx = ctx_stack[--depth];
    if (state.fail == 'Q') { *ctx = &caller; state.fail = 0; }
    return event('P');
}
int cuCtxDestroy_v2(void *ctx) {
    ENTER_DRIVER();
    assert(restored() && ctx != &caller && state.events[state.used-1] == 'P');
    ++state.destroys;
    return event('d');
}
int cuCtxSynchronize(void) {
    ENTER_DRIVER();
    return event('D');
}
int cuStreamCreate(void **st, unsigned flags) {
    ENTER_DRIVER();
    assert(!flags); *st = &stream; return event('C');
}
int cuStreamDestroy_v2(void *st) {
    ENTER_DRIVER();
    assert(st == &stream); ++state.stream_destroys; return event('T');
}
int cuStreamSynchronize(void *st) {
    ENTER_DRIVER();
    assert(st == &stream); return event('s');
}
int cuMemAlloc_v2(Ptr *ptr, size_t n) {
    ENTER_DRIVER();
    int result = event('A');
    if (result) return result;
    assert(n && n <= 1024);
    void *p = malloc(n);
    assert(p);
    memset(p, 0xa5, n);
    *ptr = (uintptr_t)p;
    assert(state.allocations < (int)(sizeof state.ptrs/sizeof *state.ptrs));
    state.ptrs[state.allocations] = *ptr;
    state.sizes[state.allocations++] = n;
    return 0;
}
static size_t size_of(Ptr ptr) {
    for (int i = state.allocations-1; i >= 0; --i)
        if (state.ptrs[i] == ptr) return state.sizes[i];
    abort();
}
int cuMemsetD8Async(Ptr ptr, unsigned char value, size_t n, void *st) {
    ENTER_DRIVER();
    assert(n == size_of(ptr) && !value && (!st || st == &stream));
    int result = event(st ? 'W' : 'Z');
    if (result) return result;
    memset((void *)(uintptr_t)ptr, 0, n);
    return 0;
}
int cuMemFree_v2(Ptr ptr) {
    ENTER_DRIVER();
    assert(state.used >= 3 && !strcmp(state.events + state.used - 3, "DZD"));
    unsigned char *p = (void *)(uintptr_t)ptr;
    for (size_t i = 0; i < size_of(ptr); ++i) assert(!p[i]);
    ++state.frees;
    int result = event('F');
    if (result) return result;
    free(p);
    return 0;
}
int cuMemcpyHtoD_v2(Ptr ptr, const void *host, size_t n) {
    ENTER_DRIVER();
    int result = event('H');
    if (result) return result;
    memcpy((void *)(uintptr_t)ptr, host, n);
    return 0;
}
int cuMemcpyDtoH_v2(void *host, Ptr ptr, size_t n) {
    ENTER_DRIVER();
    int result = event('R');
    if (result) return result;
    memcpy(host, (void *)(uintptr_t)ptr, n);
    return 0;
}
int cuModuleLoadDataEx(void **mod, const void *ptx, unsigned n, int *opts, void **values) {
    ENTER_DRIVER();
    assert(strstr(ptx, ".version ") && !n && !opts && !values);
    *mod = &module;
    return event('M');
}
int cuModuleUnload(void *mod) {
    ENTER_DRIVER();
    assert(mod == &module); ++state.unloads; return event('U');
}
int cuModuleGetFunction(void **fn, void *mod, const char *name) {
    ENTER_DRIVER();
    assert(mod == &module && (!strcmp(name, "mix") || !strcmp(name, "k")));
    *fn = &function;
    return event('K');
}
int cuLaunchKernel(void *fn, unsigned gx, unsigned gy, unsigned gz, unsigned bx,
                   unsigned by, unsigned bz, unsigned shared, void *st, void **args, void **extra) {
    ENTER_DRIVER();
    assert(fn == &function && gx == 3 && bx == 32 && gy == 1 && gz == 1 && by == 1 && bz == 1);
    assert(!shared && st == &stream && !extra);
    ++state.launches;
    state.word_count = 0;
    for (int i = 0; i < 64 && args[i]; ++i) {
        ++state.word_count;
        state.words[i] = *(uint64_t *)args[i];
    }
    return event('L');
}
"#;

const DRIVER: &str = r#"
#include "state.h"
#include "silex_gpu_rt.h"
#include <dlfcn.h>
#include <stdio.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sched.h>

static State *m;
static int (*restored)(void);
static State *(*setup)(void);
static silex_gpu_session_t s;
static silex_gpu_stream_t st;
static silex_gpu_buffer_t a, b;
static silex_gpu_module_t mod;
static silex_gpu_kernel_t k;
static silex_gpu_launch_desc_t d = {3,1,1,32,1,1,0,0};
static silex_gpu_arg_t args[3];
static uint8_t ptx[65536], data[64], nonce[32];
static size_t n;
static uint64_t done;
#define CHECK(call, expected) do { \
    int status_ = (call); \
    if (status_ != (expected)) { \
        fprintf(stderr, "line %d: %s returned %d, expected %d\n", __LINE__, #call, status_, expected); \
        abort(); \
    } \
    assert(restored()); \
} while (0)
#define OK(call) CHECK(call, SILEX_GPU_OK)
#define ERR(call, code) CHECK(call, SILEX_GPU_ERR_##code)
#define ERR_ZERO(h, call, code) do { \
    (h).id = (h).generation = 9; \
    ERR(call, code); \
    assert(!(h).id && !(h).generation); \
} while (0)
#define FAIL_CODE(e, index, code) do { m->fail = (e); m->fail_at = (index); m->fail_code = (code); } while (0)
#define FAIL(e, index) FAIL_CODE(e,index,1)
#define COPY(dir) silex_gpu_transfer(s,st,a,0,data,64,64,dir,0,&done)
#define LAUNCH() silex_gpu_launch(s,st,k,&d,args,3)
#define LOAD(out) silex_gpu_module_load(s,1,ptx,n,out)
#define GET(out) silex_gpu_kernel_get(s,mod,"mix",3,out)
static void reset(void) { m->used = 0; m->events[0] = 0; }
static void trace(const char *want) {
    if (strcmp(m->events, want)) {
        fprintf(stderr, "events '%s', expected '%s'\n", m->events, want);
        abort();
    }
    reset();
}
static void open_session(void) {
    reset();
    OK(silex_gpu_session_open(0,0,0,&s)); trace("cgxP");
    OK(silex_gpu_stream_create(s,&st)); trace("pCP");
}
static void prepare(void) {
    open_session();
    OK(silex_gpu_buffer_alloc(s,64,0,&a)); trace("pAZDP");
    OK(silex_gpu_buffer_alloc(s,64,0,&b)); trace("pAZDP");
    OK(LOAD(&mod)); trace("pMP");
    OK(GET(&k)); trace("pKP");
    args[0] = (silex_gpu_arg_t){.kind=1,.buffer=a,.byte_offset=4,.elem_count=7,.elem_bytes=4};
    args[1] = (silex_gpu_arg_t){.kind=2,.buffer=b,.byte_offset=8,.elem_count=9,.elem_bytes=4};
    args[2] = (silex_gpu_arg_t){.kind=3,.scalar_u64=UINT64_MAX-9};
}
static void policy(void) {
    ERR_ZERO(s, silex_gpu_session_open(1,0,0,&s), UNSUPPORTED);
    ERR(silex_gpu_session_open(2,0,0,&s), INVALID_ARG);
    ERR_ZERO(s, silex_gpu_session_open(0,1,0,&s), ATTESTATION_REQUIRED);
    ERR(silex_gpu_session_open(0,2,0,&s), INVALID_ARG);
    ERR(silex_gpu_session_open(0,0,1,&s), INVALID_ARG);
    ERR(silex_gpu_session_open(0,0,0,NULL), INVALID_ARG);
    int destroyed = m->destroys;
    FAIL('P',1);
    ERR_ZERO(s, silex_gpu_session_open(0,0,0,&s), DEVICE_FAULT);
    FAIL('Q',1);
    ERR_ZERO(s, silex_gpu_session_open(0,0,0,&s), DEVICE_FAULT);
    assert(m->destroys == destroyed);
    open_session();
    done = 99;
    ERR(silex_gpu_attest(s,nonce,32,NULL,0,&done), ATTESTATION_REQUIRED); assert(!done);
    ERR(silex_gpu_attest(s,nonce,32,data,64,&done), ATTESTATION_REQUIRED);
    ERR(silex_gpu_attest(s,NULL,32,data,64,&done), INVALID_ARG);
    ERR(silex_gpu_attest(s,nonce,31,data,64,&done), INVALID_ARG);
    ERR(silex_gpu_attest(s,nonce,32,NULL,1,&done), INVALID_ARG);
    ERR(silex_gpu_attest(s,nonce,32,data,64,NULL), INVALID_ARG);
    done = 99;
    ERR(silex_gpu_attest(s,nonce,32,nonce+1,1,&done), INVALID_ARG); assert(!done);
    uint64_t alias[4] = {99};
    ERR(silex_gpu_attest(s,(uint8_t *)alias,32,NULL,0,alias), INVALID_ARG);
    ERR(silex_gpu_attest(s,nonce,32,(uint8_t *)alias,32,alias), INVALID_ARG);
    assert(alias[0] == 99);
    ERR_ZERO(a, silex_gpu_buffer_alloc(s,0,0,&a), INVALID_ARG);
    ERR(silex_gpu_buffer_alloc(s,1,1,&a), PROTECTION_MISMATCH);
    ERR(silex_gpu_buffer_alloc(s,1,2,&a), INVALID_ARG);
    ERR(silex_gpu_buffer_alloc(s,UINT64_MAX,0,&a), OVERFLOW);
    ERR(silex_gpu_buffer_alloc(s,1,0,NULL), INVALID_ARG);
    ERR(silex_gpu_stream_create(s,NULL), INVALID_ARG);
    FAIL('A',1);
    ERR_ZERO(a, silex_gpu_buffer_alloc(s,1,0,&a), DEVICE_FAULT);
    FAIL_CODE('A',1,2);
    ERR_ZERO(a, silex_gpu_buffer_alloc(s,1,0,&a), CAPACITY);
    OK(silex_gpu_session_close(s));
}

static void transfers(void) {
    memset(data,0x5a,64);
    OK(COPY(2)); trace("pRP"); assert(done == 64);
    for (int i=0; i<64; ++i) assert(!data[i]);
    memset(data,0x5a,64);
    OK(COPY(1)); trace("pHP");
    data[0] = 0;
    OK(silex_gpu_transfer(s,st,a,5,data,1,1,2,1,&done)); assert(data[0] == 0x5a && done == 1);
    OK(silex_gpu_transfer(s,st,a,64,data,0,0,1,0,&done)); assert(!done);
    uint64_t alias = 93;
    ERR(silex_gpu_transfer(s,st,a,0,&alias,8,1,1,0,&alias), INVALID_ARG); assert(alias == 93);
    ERR(silex_gpu_transfer(s,st,a,0,data,64,1,1,0,NULL), INVALID_ARG);
    ERR(silex_gpu_transfer(s,st,a,0,NULL,64,1,1,0,&done), INVALID_ARG);
    ERR(silex_gpu_transfer(s,st,a,0,(void *)(uintptr_t)m->ptrs[0],1,1,1,0,&done), INVALID_ARG);
    ERR(silex_gpu_transfer(s,st,a,0,(void *)(UINTPTR_MAX-2),8,1,1,0,&done), OVERFLOW);
    ERR(silex_gpu_transfer(s,st,a,0,data,1,2,1,0,&done), OUT_OF_RANGE);
    ERR(silex_gpu_transfer(s,st,a,63,data,64,2,1,0,&done), OUT_OF_RANGE);
    ERR(silex_gpu_transfer(s,st,a,UINT64_MAX,data,64,1,1,0,&done), OUT_OF_RANGE);
    ERR(silex_gpu_transfer(s,st,a,0,data,64,1,1,1,&done), PROTECTION_MISMATCH);
    ERR(silex_gpu_transfer(s,st,a,0,data,64,1,1,2,&done), INVALID_ARG);
    ERR(COPY(0), DIRECTION_MISMATCH);
    FAIL('R',1); done = 99;
    ERR(COPY(2), DEVICE_FAULT); assert(!done);
    reset();
    OK(silex_gpu_buffer_wipe(s,st,a)); trace("pDWDP");
    OK(COPY(2));
    for (int i=0; i<64; ++i) assert(!data[i]);
}

#define HEADER ".version 8.0\n.target sm_80\n"
#define SIG "// silex.abi.v2 k block=0:64:1 u64,u64\n"
#define ENTRY ".visible .entry k(.param .u64 arg0, .param .u64 arg1){}\n"
static void modules(void) {
    silex_gpu_module_t tmp = {9,9};
    silex_gpu_kernel_t fn = {9,9};
    ERR_ZERO(tmp, silex_gpu_module_load(s,2,ptx,n,&tmp), UNSUPPORTED);
    ERR(silex_gpu_module_load(s,0,ptx,n,&tmp), INVALID_ARG);
    ERR(silex_gpu_module_load(s,1,NULL,1,&tmp), MODULE_INVALID);
    ERR(silex_gpu_module_load(s,1,ptx,0,&tmp), MODULE_INVALID);
    ERR(silex_gpu_module_load(s,1,ptx,16777217,&tmp), MODULE_INVALID);
    ERR(silex_gpu_module_load(s,1,ptx,n+1,&tmp), MODULE_INVALID);
    ERR(LOAD(NULL), INVALID_ARG);
    tmp.id = 99;
    ERR(silex_gpu_module_load(s,1,(uint8_t *)&tmp,8,&tmp), INVALID_ARG); assert(tmp.id == 99);
    const char *bad[] = {".version 8.0\n", ".target sm_80\n", HEADER "/* decoy */"};
    for (size_t i=0; i<sizeof bad/sizeof *bad; ++i) {
        ERR_ZERO(tmp, silex_gpu_module_load(s,1,(const uint8_t *)bad[i],strlen(bad[i]),&tmp), MODULE_INVALID);
    }
    ERR_ZERO(fn, silex_gpu_kernel_get(s,mod,"mix",257,&fn), INVALID_ARG);
    ERR_ZERO(fn, silex_gpu_kernel_get(s,mod,NULL,1,&fn), INVALID_ARG);
    ERR(silex_gpu_kernel_get(s,mod,"",0,&fn), INVALID_ARG);
    ERR(silex_gpu_kernel_get(s,mod,"1x",2,&fn), INVALID_ARG);
    ERR(silex_gpu_kernel_get(s,mod,"x-",2,&fn), INVALID_ARG);
    ERR(silex_gpu_kernel_get(s,mod,"x\0",2,&fn), INVALID_ARG);
    ERR(silex_gpu_kernel_get(s,mod,"absent",6,&fn), KERNEL_NOT_FOUND);
    ERR(silex_gpu_kernel_get(s,mod,(const char *)&fn,1,&fn), INVALID_ARG);
    ERR(GET(NULL), INVALID_ARG);
#define ABI HEADER "// silex.abi.v2 k block="
#define EMPTY ".visible .entry k(){}\n"
    const char *cases[] = {
        HEADER ENTRY, HEADER SIG, HEADER SIG ENTRY ENTRY,
        HEADER "// silex.abi.v2 other block=0:64:0 none\n" EMPTY,
        ABI "0:64:0 ro0\n" ENTRY, ABI "0:64:0 ro64\n" ENTRY,
        ABI "0:64:0 none junk\n" EMPTY, ABI "0:64:0 none\r\n" EMPTY,
        ABI "0:64:0 u64 junk\n.visible .entry k(.param .u64 arg0){}",
        ABI "0:64:0 rw4,\n" ENTRY,
        ABI "0:0:0 none\n" EMPTY, ABI "00:64:0 none\n" EMPTY,
        ABI "0:64:2 none\n" EMPTY, ABI "33:64:1 none\n" EMPTY,
        ABI "0:16:1 none\n" EMPTY, ABI "0:9999999999999:0 none\n" EMPTY,
        ABI "0:64:0 u64\n" ENTRY, ABI "0:64:0 none\n" ENTRY,
        ABI "0:64:0 u64\n.visible .entry k(.param .u64 foo){}",
        ABI "0:64:0 rw4\n.visible .entry k(.param .u64 arg0){}",
        ABI "0:64:0 rw4\n.visible .entry k(.param .u32 arg0, .param .u64 arg1){}",
        ABI "0:64:0 rw4\n.visible .entry k(.param .u64 arg0, .param .u64 arg0){}",
        HEADER SIG SIG ENTRY, HEADER " " SIG ENTRY, HEADER SIG "\n" ENTRY,
        HEADER SIG ENTRY ".weak .entry\t k(){}", HEADER SIG ENTRY ".entry // tail\n k(){}",
        HEADER SIG ".visible .entry k(.param .u64 arg0,.param .u64 arg1,.param .u64 arg2){}",
        HEADER SIG ".visible .entry k(.param .u64 arg0,.param .u64 arg2){}",
        HEADER "// silex.abi.v2 k block=0:64:0 ro3\n" ENTRY,
        HEADER "// silex.abi.v2 k block=64:32:0 ro4\n" ENTRY,
    };
    for (size_t i=0; i<sizeof cases/sizeof *cases; ++i) {
        OK(silex_gpu_module_load(s,1,(const uint8_t *)cases[i],strlen(cases[i]),&tmp));
        ERR_ZERO(fn, silex_gpu_kernel_get(s,tmp,"k",1,&fn), MODULE_INVALID);
        OK(silex_gpu_module_unload(s,tmp));
    }
    const char k2_only[] = HEADER "// silex.abi.v2 k2 block=0:64:0 none\n.visible .entry k2(){}\n";
    OK(silex_gpu_module_load(s,1,(const uint8_t *)k2_only,sizeof k2_only-1,&tmp));
    ERR_ZERO(fn, silex_gpu_kernel_get(s,tmp,"k",1,&fn), KERNEL_NOT_FOUND);
    OK(silex_gpu_module_unload(s,tmp));
    const char k2_and_k[] = HEADER "// silex.abi.v2 k2 block=0:64:0 none\n.visible .entry k2(){}\n" SIG ENTRY;
    OK(silex_gpu_module_load(s,1,(const uint8_t *)k2_and_k,sizeof k2_and_k-1,&tmp));
    OK(silex_gpu_kernel_get(s,tmp,"k",1,&fn));
    OK(silex_gpu_module_unload(s,tmp));
    const char text[] = HEADER SIG ENTRY;
    OK(silex_gpu_module_load(s,1,(const uint8_t *)text,sizeof text-1,&tmp));
    OK(silex_gpu_kernel_get(s,tmp,"k",1,&fn));
    silex_gpu_arg_t scalars[] = {{.kind=3,.scalar_u64=11},{.kind=3,.scalar_u64=12}};
    OK(silex_gpu_launch(s,st,fn,&d,scalars,2));
    assert(m->word_count == 2);
    assert(m->words[0]==11 && m->words[1]==12);
    d.block_x = 16;
    ERR(silex_gpu_launch(s,st,fn,&d,scalars,2), LAUNCH_INVALID);
    d.block_x = 96;
    ERR(silex_gpu_launch(s,st,fn,&d,scalars,2), LAUNCH_INVALID);
    d.block_x = 32;
    OK(silex_gpu_module_unload(s,tmp));
    const char slice[] = HEADER "// silex.abi.v2 k block=64:128:0 ro4\n" ENTRY;
    OK(silex_gpu_module_load(s,1,(const uint8_t *)slice,sizeof slice-1,&tmp));
    OK(silex_gpu_kernel_get(s,tmp,"k",1,&fn));
    ERR(silex_gpu_launch(s,st,fn,&d,args,1), LAUNCH_INVALID);
    d.block_x = 64;
    ERR(silex_gpu_launch(s,st,fn,&d,scalars,2), LAUNCH_INVALID);
    d.block_x = 32;
    OK(silex_gpu_module_unload(s,tmp));
}

static void parameter_limit(void) {
    for (int variant=0; variant<3; ++variant) {
        int count = variant ? 65 : 64;
        int scalars = variant == 2 ? 63 : count;
        char text[4096] = HEADER "// silex.abi.v2 k block=0:1024:0 ";
        for (int i=0; i<scalars; ++i) strcat(text, i ? ",u64" : "u64");
        if (variant == 2) strcat(text,",ro4");
        strcat(text, "\n.visible .entry k(");
        for (int i=0; i<count; ++i) {
            char param[32];
            snprintf(param,sizeof param,"%s.param .u64 arg%d",i ? "," : "",i);
            strcat(text,param);
        }
        strcat(text,"){}");
        silex_gpu_module_t tmp;
        silex_gpu_kernel_t fn;
        OK(silex_gpu_module_load(s,1,(const uint8_t *)text,strlen(text),&tmp));
        if (count == 64) {
            OK(silex_gpu_kernel_get(s,tmp,"k",1,&fn));
            silex_gpu_arg_t values[64] = {0};
            for (int i=0; i<count; ++i) {
                values[i].kind = SILEX_GPU_ARG_SCALAR_U64;
                values[i].scalar_u64 = UINT64_MAX-i;
            }
            OK(silex_gpu_launch(s,st,fn,&d,values,64));
            assert(m->word_count == 64);
            for (int i=0; i<64; ++i) assert(m->words[i] == UINT64_MAX-i);
        } else {
            ERR_ZERO(fn, silex_gpu_kernel_get(s,tmp,"k",1,&fn), MODULE_INVALID);
        }
        OK(silex_gpu_module_unload(s,tmp));
    }
}

static void launches(void) {
    reset();
    OK(LAUNCH()); trace("pLsP");
    assert(m->word_count == 5);
    assert(m->words[0] == m->ptrs[0]+4 && m->words[1] == 7);
    assert(m->words[2] == m->ptrs[1]+8 && m->words[3] == 9);
    assert(m->words[4] == UINT64_MAX-9);
    int before = m->launches;
#define BAD(field, value) do { \
    silex_gpu_launch_desc_t saved = d; \
    d.field = (value); ERR(LAUNCH(), LAUNCH_INVALID); d = saved; \
} while (0)
    BAD(grid_x,0); BAD(grid_x,524289); BAD(grid_y,2); BAD(grid_z,0);
    BAD(block_x,0); BAD(block_x,1025); BAD(block_y,0); BAD(block_z,2);
    BAD(shared_mem_bytes,1); BAD(flags,1);
    ERR(silex_gpu_launch(s,st,k,NULL,args,3), INVALID_ARG);
    ERR(silex_gpu_launch(s,st,k,&d,NULL,3), INVALID_ARG);
    ERR(silex_gpu_launch(s,st,k,&d,args,2), LAUNCH_INVALID);
#define BAD_ARG(i, field, value, code) do { \
    silex_gpu_arg_t saved = args[i]; \
    args[i].field = (value); ERR(LAUNCH(), code); args[i] = saved; \
} while (0)
    BAD_ARG(0,kind,2,LAUNCH_INVALID);
    BAD_ARG(0,elem_bytes,1,LAUNCH_INVALID);
    BAD_ARG(0,byte_offset,1,LAUNCH_INVALID);
    BAD_ARG(0,elem_count,UINT64_MAX,LAUNCH_INVALID);
    BAD_ARG(0,elem_count,16,LAUNCH_INVALID);
    BAD_ARG(0,protection,1,PROTECTION_MISMATCH);
    BAD_ARG(0,scalar_u64,1,LAUNCH_INVALID);
    BAD_ARG(1,buffer,a,LAUNCH_INVALID);
    BAD_ARG(2,buffer,a,LAUNCH_INVALID);
    BAD_ARG(2,protection,1,LAUNCH_INVALID);
    BAD_ARG(2,byte_offset,1,LAUNCH_INVALID);
    BAD_ARG(2,elem_count,1,LAUNCH_INVALID);
    BAD_ARG(2,elem_bytes,1,LAUNCH_INVALID);
    BAD_ARG(2,_pad,1,LAUNCH_INVALID);
    assert(m->launches == before);
    FAIL('L',1);
    ERR(LAUNCH(), DEVICE_FAULT);
    OK(silex_gpu_stream_sync(s,st));
}

enum { Workers = 4, Iterations = 16 };
static _Atomic int ready;
static void *driver_thread(void *unused) {
    (void)unused;
    assert(setup() == m);
    atomic_fetch_add(&ready,1);
    while (atomic_load(&ready) < Workers) sched_yield();
    for (int i=0; i<Iterations; ++i) {
        silex_gpu_buffer_t buf;
        silex_gpu_module_t module;
        silex_gpu_kernel_t fn;
        uint64_t copied;
        uint8_t local[64] = {1};
        OK(silex_gpu_buffer_alloc(s,64,0,&buf));
        OK(silex_gpu_transfer(s,st,buf,0,local,64,64,1,0,&copied));
        assert(copied == 64);
        OK(LOAD(&module));
        OK(silex_gpu_kernel_get(s,module,"mix",3,&fn));
        silex_gpu_arg_t params[3];
        memcpy(params,args,sizeof params);
        params[0].buffer = buf;
        OK(silex_gpu_launch(s,st,fn,&d,params,3));
        OK(silex_gpu_stream_sync(s,st));
        OK(silex_gpu_module_unload(s,module));
        OK(silex_gpu_buffer_free(s,buf));
    }
    return NULL;
}

static void concurrent_calls(void) {
    pthread_t threads[Workers];
    reset();
    for (int i=0; i<Workers; ++i) assert(!pthread_create(&threads[i],NULL,driver_thread,NULL));
    for (int i=0; i<Workers; ++i) assert(!pthread_join(threads[i],NULL));
    // Calls may interleave only between complete push/pop pairs.
    int calls = 0;
    for (const char *p=m->events; *p; ++calls) {
        assert(*p++ == 'p');
        size_t len = strcspn(p,"pP");
        assert(len && p[len] == 'P');
        p += len+1;
    }
    assert(calls == Workers*Iterations*8);
    assert(restored());
    reset();
}

static void healthy(void) {
    silex_gpu_session_t other;
    OK(silex_gpu_session_open(0,0,0,&other));
    prepare();
    concurrent_calls();
    transfers();
    modules();
    parameter_limit();
    launches();
    silex_gpu_stream_t foreign_stream;
    silex_gpu_buffer_t foreign_buffer;
    OK(silex_gpu_stream_create(other,&foreign_stream));
    OK(silex_gpu_buffer_alloc(other,8,0,&foreign_buffer));
    ERR(silex_gpu_launch(other,foreign_stream,k,&d,args,3), FOREIGN_HANDLE);
    BAD_ARG(0,buffer,foreign_buffer,FOREIGN_HANDLE);
    ERR(silex_gpu_transfer(s,st,foreign_buffer,0,data,1,1,1,0,&done), FOREIGN_HANDLE);
    ERR(silex_gpu_stream_sync(other,st), FOREIGN_HANDLE);
    ERR(silex_gpu_buffer_free(other,a), FOREIGN_HANDLE);
    ERR(silex_gpu_module_unload(other,mod), FOREIGN_HANDLE);
    ERR(silex_gpu_transfer(other,st,a,0,data,1,1,1,0,&done), FOREIGN_HANDLE);
    ERR(silex_gpu_stream_sync(s,((silex_gpu_stream_t){0})), INVALID_HANDLE);
    OK(silex_gpu_module_unload(s,mod));
    ERR(LAUNCH(), STALE_HANDLE);
    ERR_ZERO(k, GET(&k), STALE_HANDLE);
    memset(data,0x5a,64);
    OK(COPY(1));
    reset();
    OK(silex_gpu_buffer_free(s,a)); trace("pDZDFP");
    ERR(silex_gpu_buffer_free(s,a), STALE_HANDLE);
    OK(silex_gpu_transfer(s,st,b,0,data,64,64,1,0,&done));
    OK(silex_gpu_stream_destroy(s,st));
    ERR(silex_gpu_stream_sync(s,st), STALE_HANDLE);
    reset();
    OK(silex_gpu_session_close(s)); trace("pDZDFPd");
    ERR(silex_gpu_session_close(s), STALE_HANDLE);
    ERR(silex_gpu_buffer_free(other,b), STALE_HANDLE);
    OK(silex_gpu_session_close(other));
    prepare();
    OK(COPY(1));
    reset();
    silex_gpu_rt_shutdown(); trace("pDZDFDZDFUTPd");
    assert(restored() && !refs);
    ERR(COPY(1), NOT_INITIALIZED); assert(!done);
    OK(silex_gpu_rt_init(2));
    ERR(silex_gpu_stream_sync(s,st), STALE_HANDLE);
}

static void poisoned(void) {
    silex_gpu_stream_t stream = st;
    silex_gpu_buffer_t buf = a;
    silex_gpu_module_t module = mod;
    silex_gpu_kernel_t kernel = k;
    reset();
    ERR_ZERO(stream, silex_gpu_stream_create(s,&stream), SESSION_POISONED);
    ERR(silex_gpu_stream_destroy(s,st), SESSION_POISONED);
    ERR_ZERO(buf, silex_gpu_buffer_alloc(s,64,0,&buf), SESSION_POISONED);
    ERR(silex_gpu_buffer_free(s,a), SESSION_POISONED);
    ERR(silex_gpu_buffer_wipe(s,st,a), SESSION_POISONED);
    done = 99;
    ERR(COPY(1), SESSION_POISONED); assert(!done);
    ERR_ZERO(module, LOAD(&module), SESSION_POISONED);
    ERR(silex_gpu_module_unload(s,mod), SESSION_POISONED);
    ERR_ZERO(kernel, GET(&kernel), SESSION_POISONED);
    ERR(LAUNCH(), SESSION_POISONED);
    ERR(silex_gpu_stream_sync(s,st), SESSION_POISONED);
    done = 99;
    ERR(silex_gpu_attest(s,nonce,32,NULL,0,&done), SESSION_POISONED); assert(!done);
    trace("");
}

static void faults(void) {
    enum Action { Launch, Sync };
    // Code 1 is nonfatal on launch, but every failed drain must poison.
    const struct { enum Action op; char event; int code; } failures[] = {
        {Launch,'s',1}, {Launch,'s',715}, {Launch,'s',719},
        {Sync,'s',1}, {Sync,'s',715}, {Sync,'s',719},
        {Launch,'L',700}, {Launch,'L',714}, {Launch,'L',715}, {Launch,'L',716},
        {Launch,'L',717}, {Launch,'L',718}, {Launch,'L',719},
    };
    for (size_t i=0; i<sizeof failures/sizeof *failures; ++i) {
        prepare();
        reset();
        FAIL_CODE(failures[i].event,1,failures[i].code);
        if (failures[i].op == Sync) {
            ERR(silex_gpu_stream_sync(s,st), DEVICE_FAULT); trace("psP");
        } else {
            ERR(LAUNCH(), DEVICE_FAULT);
            trace(failures[i].event == 'L' ? "pLP" : "pLsP");
        }
        assert(!m->fail);
        poisoned();
        OK(silex_gpu_session_close(s)); trace("");
    }
    int frees = m->frees, destroys = m->destroys;
    int unloads = m->unloads, streams = m->stream_destroys;
    enum Operation { Alloc, Transfer, Wipe, Free, Close, Create, Load, Get };
    const struct { enum Operation op; char event; int occurrence; } cases[] = {
        {Alloc,'Z',1}, {Alloc,'D',1}, {Alloc,'P',1},
        {Transfer,'P',1}, {Transfer,'Q',1}, {Transfer,'p',1},
        {Wipe,'D',1}, {Wipe,'W',1}, {Wipe,'D',2},
        {Free,'D',1}, {Free,'Z',1}, {Free,'D',2}, {Free,'F',1},
        {Close,'D',1}, {Close,'Z',1}, {Close,'D',2},
        {Create,'P',1}, {Load,'P',1}, {Get,'P',1},
    };
    for (size_t i=0; i<sizeof cases/sizeof *cases; ++i) {
        prepare();
        reset();
        FAIL(cases[i].event, cases[i].occurrence);
        switch (cases[i].op) {
        case Alloc: {
            silex_gpu_buffer_t tmp = a;
            ERR_ZERO(tmp, silex_gpu_buffer_alloc(s,64,0,&tmp), DEVICE_FAULT);
            break;
        }
        case Transfer:
            done = 99;
            ERR(COPY(2), DEVICE_FAULT); assert(!done);
            break;
        case Wipe:
            ERR(silex_gpu_buffer_wipe(s,st,a), DEVICE_FAULT);
            break;
        case Close:
            ERR(silex_gpu_session_close(s), DEVICE_FAULT);
            break;
        case Free:
            ERR(silex_gpu_buffer_free(s,a), DEVICE_FAULT);
            if (cases[i].event == 'F') ++frees;
            break;
        case Create: {
            silex_gpu_stream_t tmp = st;
            ERR_ZERO(tmp, silex_gpu_stream_create(s,&tmp), DEVICE_FAULT);
            break;
        }
        case Load: {
            silex_gpu_module_t tmp = mod;
            ERR_ZERO(tmp, LOAD(&tmp), DEVICE_FAULT);
            break;
        }
        case Get: {
            silex_gpu_kernel_t tmp = k;
            ERR_ZERO(tmp, GET(&tmp), DEVICE_FAULT);
            break;
        }
        }
        assert(!m->fail);
        poisoned();
        if (i%2) OK(silex_gpu_session_close(s));
        silex_gpu_rt_shutdown(); trace("");
        assert(m->frees == frees && m->destroys == destroys);
        assert(m->unloads == unloads && m->stream_destroys == streams);
        OK(silex_gpu_rt_init(2));
        ERR(silex_gpu_session_close(s), STALE_HANDLE);
    }
    // A failure during shutdown itself must also stop all driver cleanup.
    prepare();
    reset();
    FAIL('D',2);
    silex_gpu_rt_shutdown(); trace("pDZDP");
    assert(restored() && m->frees == frees && m->destroys == destroys);
    assert(m->unloads == unloads && m->stream_destroys == streams);
}

static void teardown_faults(void) {
    const struct { char event; const char *trace; } cases[] = {
        {'F',"pDZDFP"}, {'U',"pDZDFDZDFUP"}, {'T',"pDZDFDZDFUTP"},
        {'P',"pDZDFDZDFUTP"}, {'Q',"pDZDFDZDFUTP"}, {'d',"pDZDFDZDFUTPd"},
    };
    for (size_t i=0; i<sizeof cases/sizeof *cases; ++i) {
        OK(silex_gpu_rt_init(2));
        prepare();
        reset();
        int destroys = m->destroys;
        FAIL(cases[i].event,1);
        ERR(silex_gpu_session_close(s), DEVICE_FAULT);
        trace(cases[i].trace);
        assert(!m->fail && m->destroys == destroys + (cases[i].event == 'd'));
        poisoned();
        OK(silex_gpu_session_close(s));
        silex_gpu_rt_shutdown(); trace("");
        assert(refs == 1);
    }
    OK(silex_gpu_rt_init(2));
    prepare();
    reset();
    int destroys = m->destroys;
    FAIL('P',1);
    silex_gpu_rt_shutdown(); trace("pDZDFDZDFUTP");
    assert(restored() && !m->fail && m->destroys == destroys && refs == 1);
}

int main(void) {
    FILE *file = fopen("a.ptx","rb");
    assert(file);
    n = fread(ptx,1,sizeof ptx,file);
    assert(n && n < sizeof ptx && feof(file));
    fclose(file);
    void *lib = dlopen(SILEX_CUDA_DRIVER_PATH, RTLD_NOW | RTLD_LOCAL);
    assert(lib);
    setup = (State *(*)(void))dlsym(lib,"setup");
    restored = (int (*)(void))dlsym(lib,"restored");
    assert(setup && restored);
    m = setup();
    ERR(silex_gpu_session_open(0,0,0,&s), NOT_INITIALIZED);
    ERR(silex_gpu_rt_init(1), ABI_MISMATCH); trace("");
    FAIL('i',1);
    ERR(silex_gpu_rt_init(2), DEVICE_FAULT);
    assert(!refs);
    OK(silex_gpu_rt_init(2));
    silex_gpu_rt_shutdown();
    assert(!refs);
    reset();
    OK(silex_gpu_rt_init(2)); OK(silex_gpu_rt_init(2)); trace("i");
    healthy();
    policy();
    faults();
    teardown_faults();
    silex_gpu_rt_shutdown();
    assert(refs == 1);
    dlclose(lib);
    lib = dlopen(SILEX_CUDA_DRIVER_PATH, RTLD_NOW | RTLD_NOLOAD);
    assert(lib);
    dlclose(lib);
}
"#;
