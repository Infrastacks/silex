#![forbid(unsafe_code)]
use std::{fs, path::Path, process::Command};

fn run(cmd: &mut Command) {
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{cmd:?}: {output:?}");
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../target/m106-{name}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

#[test]
fn metadata() {
    let dir = scratch("metadata");
    fs::write(
        dir.join("silex.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[policy]\ncapabilities = [\"Gpu\"]\n",
    )
    .unwrap();
    fs::write(
        dir.join("a.sx"),
        r"module a
kernel fn mixed(let x:Slice[u16]@gpu,copy n:u64,inout y:MutSlice[u32]@gpu){}
kernel fn fixed(){}
fn launch(let g:cap Gpu){gpu_launch(fixed,1,128,g);}
",
    )
    .unwrap();
    let build = |emit: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_silexc"));
        cmd.current_dir(&dir)
            .args(["build", "a.sx", "--no-cache", "--diag=json", "--out", "."])
            .arg(format!("--emit={emit}"));
        cmd
    };
    run(&mut build("spv"));
    let metadata = dir.join("a.spv.gpu.json");
    let first = fs::read(&metadata).unwrap();
    assert!(!dir.join("a.gpu.json").exists());
    fs::remove_file(&metadata).unwrap();
    run(&mut build("ptx,spv"));
    assert_eq!(first, fs::read(metadata).unwrap());
    run(Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&dir)
        .args([
            "build",
            ".",
            "--emit=ptx,spv",
            "--no-cache",
            "--out",
            "package",
        ]));
    run(Command::new("python3").current_dir(&dir).args(["-c",r#"
import json, hashlib, pathlib, re
def read(ext): return pathlib.Path('a.'+ext).read_bytes()
mlir = read('spv.mlir')
doc = json.loads(read('spv.gpu.json'))
args = [('slice_ro','gpu',2), ('slice_len','host',8), ('scalar_u64','host',0),
        ('slice_rw','gpu',4), ('slice_len','host',8)]
bindings = [dict(binding=i,kind=k,space=s,elem_bytes=w) for i,(k,s,w) in enumerate(args)]
def kernel(name,size,bindings):
    assert f'@{name} "LocalSize", {size}, 1, 1' in mlir.decode()
    return dict(name=name,local_size_x=size,storage_stride_bytes=8,bindings=bindings)
assert doc == dict(schema_version=2,format='spirv-mlir',mlir_sha256=hashlib.sha256(mlir).hexdigest(),
                   kernels=[kernel('mixed',64,bindings),kernel('fixed',128,[])]),doc
assert re.findall(r'@(\w+) bind\(0, (\d+)\).*stride=8',mlir.decode()) == [
    ('mixed_arg'+str(i),str(i)) for i in range(5)]
ptx = json.loads(read('gpu.json'))
assert ptx['schema_version'] == 2
assert [k['entry'] for k in ptx['kernels']] == ['mixed','fixed']
assert ptx['ptx_sha256'] == hashlib.sha256(read('ptx')).hexdigest()
def package(ext): return pathlib.Path('package/a.'+ext).read_bytes()
for ext, expected, key, artifact in [('gpu.json',ptx,'ptx_sha256','ptx'),
                                     ('spv.gpu.json',doc,'mlir_sha256','spv.mlir')]:
    actual = json.loads(package(ext))
    assert actual == expected, actual
    assert actual[key] == hashlib.sha256(package(artifact)).hexdigest()
"#]));
    for size in [1025_u64, 4_294_967_297] {
        fs::write(
            dir.join("a.sx"),
            format!("module a kernel fn k(){{}} fn f(let g:cap Gpu){{gpu_launch(k,1,{size},g);}}"),
        )
        .unwrap();
        for emit in ["ptx", "spv"] {
            let output = build(emit).output().unwrap();
            let diag = String::from_utf8_lossy(&output.stdout);
            assert!(
                !output.status.success()
                    && diag.contains("E0605_CODEGEN_ERROR")
                    && diag.contains(&format!("PTX block_x {size} exceeds the maximum of 1024")),
                "{output:?}"
            );
        }
    }
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn confidential_bridge() {
    let dir = scratch("runtime");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cc = || {
        let mut c = Command::new("cc");
        c.current_dir(&dir)
            .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-I"])
            .arg(root.join("include"));
        c
    };
    let shared = if cfg!(target_os = "macos") {
        "-dynamiclib"
    } else {
        "-shared"
    };
    for (name, code) in [("cuda", CUDA), ("nvml", NVML)] {
        let src = format!("{name}.c");
        fs::write(dir.join(&src), code).unwrap();
        run(cc().args([shared, "-fPIC", &src, "-o", &format!("{name}.so")]));
    }
    run(cc().args([shared, "-fPIC", "-DNO_PCI", "cuda.c", "-o", "no_pci.so"]));
    run(cc().args([shared, "-fPIC", "-DNO_MIG", "nvml.c", "-o", "missing.so"]));
    fs::write(dir.join("check.c"), HARNESS).unwrap();
    for (mode, driver, path) in [
        ("DEFAULT", "cuda.so", None),
        ("RELATIVE", "cuda.so", Some("./nvml.so".into())),
        ("MISSING", "cuda.so", Some(dir.join("missing.so"))),
        ("NO_PCI", "no_pci.so", Some(dir.join("nvml.so"))),
        ("BRIDGE", "cuda.so", Some(dir.join("nvml.so"))),
    ] {
        let mut defs = vec![
            format!(r#"-DSILEX_CUDA_DRIVER_PATH="{}/{driver}""#, dir.display()),
            format!("-D{mode}"),
        ];
        if let Some(path) = path {
            defs.push(format!(r#"-DSILEX_NVML_PATH="{}""#, path.display()));
        }
        run(cc()
            .args(&defs)
            .args(["-Ddlopen=probe_open", "-Ddlclose=probe_close", "-c"])
            .arg(root.join("runtime/silex_gpu_rt_cuda.c"))
            .args(["-o", "runtime.o"]));
        run(cc()
            .args(&defs)
            .args(["runtime.o", "check.c", "-ldl", "-o", "check"]));
        run(Command::new(dir.join("check")).current_dir(&dir));
    }
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const CUDA: &str = r#"
#include <assert.h>
#include <string.h>
int calls, contexts, bad_pci, fail_pop;
int cuInit(unsigned flags) { ++calls; return flags != 0; }
int cuDeviceGetCount(int *count) { ++calls; *count=4; return 0; }
int cuDeviceGet(int *dev,int ordinal) { ++calls; *dev=ordinal+42; return 0; }
#ifndef NO_PCI
int cuDeviceGetPCIBusId(char *s,int n,int dev) {
    ++calls;
    assert(n>=13 && (dev==42 || dev==45));
    if(bad_pci==1) { s[0]=0; return 0; }
    if(bad_pci==2) { memset(s,'X',n); return 0; }
    strcpy(s,dev==42 ? "0000:65:00.0" : "0000:66:00.0");
    return 0;
}
#endif
static int ctx;
int cuCtxCreate_v2(void **out,unsigned flags,int dev) {
    ++calls; ++contexts; *out=&ctx; return flags || dev!=42;
}
int cuCtxPopCurrent_v2(void **out) { ++calls; *out=&ctx; return fail_pop; }
int cuCtxPushCurrent_v2(void *p) { ++calls; return p==NULL; }
int cuCtxDestroy_v2(void *p) { ++calls; return p!=&ctx; }
#define UNUSED_API(fn) int fn(void) { ++calls; return 1; }
UNUSED_API(cuCtxSynchronize)
UNUSED_API(cuStreamCreate)
UNUSED_API(cuStreamDestroy_v2)
UNUSED_API(cuStreamSynchronize)
UNUSED_API(cuMemAlloc_v2)
UNUSED_API(cuMemFree_v2)
UNUSED_API(cuMemsetD8Async)
UNUSED_API(cuMemcpyHtoD_v2)
UNUSED_API(cuMemcpyDtoH_v2)
UNUSED_API(cuModuleLoadDataEx)
UNUSED_API(cuModuleUnload)
UNUSED_API(cuModuleGetFunction)
UNUSED_API(cuLaunchKernel)
"#;

#[cfg(any(target_os = "linux", target_os = "macos"))]
const NVML: &str = r#"
#include <assert.h>
#include <string.h>
int mode, active, ordinal;
unsigned char *caller_nonce;
int nvmlInit_v2(void) { assert(!active); if(mode==1) return 1; active=1; return 0; }
int nvmlShutdown(void) { assert(active); active=0; return 0; }
int nvmlSystemGetConfComputeState(unsigned *state) {
    assert(active);
    state[0]=mode==2 ? 1 : 2; state[1]=mode!=3; state[2]=mode==4;
    return mode==5;
}
int nvmlDeviceGetHandleByPciBusId_v2(const char *pci,void **device) {
    assert(!strcmp(pci,ordinal ? "0000:66:00.0" : "0000:65:00.0"));
    *device=&active; return mode==6;
}
#ifndef NO_MIG
int nvmlDeviceGetMigMode(void *device,unsigned *cur,unsigned *pending) {
    assert(device==&active); *cur=mode==7; *pending=mode==8; return mode==9 ? 3 : 0;
}
#endif
// Use independent byte offsets to catch swapped fields or the wrong chain.
int nvmlDeviceGetConfComputeGpuAttestationReport(void *device,unsigned char *r) {
    unsigned char expected_nonce[32];
    for(int i=0;i<32;i++) expected_nonce[i]=i+1;
    assert(device==&active && !memcmp(r+12,expected_nonce,32));
    if(caller_nonce) caller_nonce[0]^=1;
    unsigned n=mode==10 ? 0 : mode==11 ? 8193 : mode==16 ? 8192 : 32;
    memcpy(r+4,&n,4); memcpy(r+44,r+12,32); return mode==12;
}
int nvmlDeviceGetConfComputeGpuCertificate(void *device,unsigned char *c) {
    assert(device==&active);
    unsigned n=mode==13 ? 0 : mode==14 ? 5121 : mode==16 ? 5120 : 3;
    memcpy(c+4,&n,4); memcpy(c+4104,"abc",3); return mode==15;
}
"#;

#[cfg(any(target_os = "linux", target_os = "macos"))]
const HARNESS: &str = r#"
#include "silex_gpu_rt.h"
#include <assert.h>
#include <dlfcn.h>
#include <string.h>
#define REQUIRED SILEX_GPU_ERR_ATTESTATION_REQUIRED
#define FAULT SILEX_GPU_ERR_DEVICE_FAULT
#define INVALID SILEX_GPU_ERR_INVALID_ARG
#define OPEN() silex_gpu_session_open(SILEX_GPU_MODE_REAL,SILEX_GPU_PROT_CONFIDENTIAL,0,&s)
#define ATTEST() silex_gpu_attest(s,nonce,32,out,sizeof(out),&len)
// Only the runtime is compiled with loader redirects.
static int refs;
#ifdef SILEX_NVML_PATH
static int nvml_opens;
#endif
void *probe_open(const char *path, int flags) {
#ifdef SILEX_NVML_PATH
    if (!strcmp(path,SILEX_NVML_PATH)) ++nvml_opens;
    else
#endif
        assert(!strcmp(path,SILEX_CUDA_DRIVER_PATH));
    void *handle=dlopen(path,flags);
    if (handle) ++refs;
    return handle;
}
int probe_close(void *handle) {
    assert(refs>0);
    int result=dlclose(handle);
    if (!result) --refs;
    return result;
}
int main(void) {
#if defined(RELATIVE) || defined(MISSING) || defined(NO_PCI)
    assert(silex_gpu_rt_init(2)==FAULT && refs==0);
#ifdef MISSING
    assert(nvml_opens==1);
#elif defined(RELATIVE)
    assert(nvml_opens==0);
#endif
#else
    silex_gpu_session_t s={0};
    unsigned char nonce[32],out[13364];
    for(int i=0;i<32;i++) nonce[i]=i+1;
    uint64_t len=99;
#ifdef DEFAULT
    assert(!silex_gpu_rt_init(2));
    assert(OPEN()==REQUIRED);
    assert(!silex_gpu_session_open(0,0,0,&s));
    assert(ATTEST()==REQUIRED && !len);
    assert(!silex_gpu_session_close(s));
    silex_gpu_rt_shutdown();
    assert(refs==0);
#else
    void *cu=dlopen(SILEX_CUDA_DRIVER_PATH,RTLD_NOW|RTLD_LOCAL);
    void *nv=dlopen(SILEX_NVML_PATH,RTLD_NOW|RTLD_LOCAL);
    assert(cu && nv);
    int *calls=dlsym(cu,"calls"), *contexts=dlsym(cu,"contexts");
    int *mode=dlsym(nv,"mode"), *active=dlsym(nv,"active"), *ordinal=dlsym(nv,"ordinal");
    int *bad_pci=dlsym(cu,"bad_pci"), *fail_pop=dlsym(cu,"fail_pop");
    assert(calls && contexts && mode && active && ordinal && bad_pci && fail_pop);
    _Static_assert(SILEX_GPU_ATTEST_MAX_ENVELOPE_BYTES==sizeof(out),"SXGA limit");
    *mode=1;
    assert(silex_gpu_rt_init(2)==FAULT && !*active && refs==0);
    assert(ATTEST()==SILEX_GPU_ERR_NOT_INITIALIZED && !len);
    *mode=0;
    assert(!silex_gpu_rt_init(2) && *active);
    for(*mode=2;*mode<=9;(*mode)++) {
        int status=OPEN();
        assert(!s.id);
        assert(status==((*mode==5 || *mode==6 || *mode==9) ? FAULT : REQUIRED));
    }
    *mode=0;
    *bad_pci=1;
    assert(OPEN()==FAULT && !s.id);
    *bad_pci=2;
    assert(OPEN()==FAULT && !s.id);
    *bad_pci=0;
    assert(!OPEN());
    int before=*calls;
    assert(!*contexts);
    silex_gpu_buffer_t b={99,99};
    silex_gpu_stream_t t={99,99};
    silex_gpu_module_t m={99,99};
    silex_gpu_kernel_t k={99,99};
#define BLOCKED(expr) assert((expr)==REQUIRED && *calls==before)
    BLOCKED(silex_gpu_buffer_alloc(s,1,1,&b));
    assert(!b.id && !b.generation);
    BLOCKED(silex_gpu_buffer_free(s,b));
    len=99;
    BLOCKED(silex_gpu_transfer(s,t,b,0,&len,8,8,1,1,&len));
    assert(len==99);
    BLOCKED(silex_gpu_transfer(s,t,b,0,out,1,1,1,1,&len));
    assert(!len);
    BLOCKED(silex_gpu_stream_create(s,&t));
    assert(!t.id && !t.generation);
    BLOCKED(silex_gpu_stream_destroy(s,t));
    BLOCKED(silex_gpu_stream_sync(s,t));
    BLOCKED(silex_gpu_module_load(s,2,NULL,0,NULL));
    BLOCKED(silex_gpu_module_load(s,2,(const uint8_t *)&m,sizeof(m),&m));
    assert(m.id==99 && m.generation==99);
    BLOCKED(silex_gpu_module_load(s,2,nonce,32,&m));
    assert(!m.id && !m.generation);
    BLOCKED(silex_gpu_module_unload(s,m));
    BLOCKED(silex_gpu_kernel_get(s,m,NULL,0,NULL));
    BLOCKED(silex_gpu_kernel_get(s,m,(const char *)&k,sizeof(k),&k));
    assert(k.id==99 && k.generation==99);
    BLOCKED(silex_gpu_kernel_get(s,m,"k",1,&k));
    assert(!k.id && !k.generation);
    BLOCKED(silex_gpu_launch(s,t,k,NULL,NULL,0));
    BLOCKED(silex_gpu_buffer_wipe(s,t,b));
    unsigned char expected[87]={'S','X','G','A',1,[44]=32,[48]=3};
    memcpy(expected+12,nonce,32); memcpy(expected+52,nonce,32); memcpy(expected+84,"abc",3);
    // Change caller memory during the NVML call, after it received the nonce.
    unsigned char **caller_nonce=dlsym(nv,"caller_nonce");
    assert(caller_nonce);
    *caller_nonce=nonce;
    assert(!ATTEST() && len==sizeof(expected) && !memcmp(out,expected,len));
    assert(nonce[0]==0);
    *caller_nonce=NULL;
    nonce[0]=1;
    assert(*calls==before);
    unsigned char zero[sizeof(out)]={0};
    memset(out,0xcc,sizeof(out));
    assert(silex_gpu_attest(s,nonce,32,out,86,&len)==SILEX_GPU_ERR_CAPACITY);
    assert(!len && !memcmp(out,zero,86) && out[86]==0xcc);
    assert(silex_gpu_attest(s,nonce,32,NULL,0,&len)==SILEX_GPU_ERR_CAPACITY && !len);
    memset(out,0xcc,sizeof(out));
    assert(silex_gpu_attest(s,nonce,32,out,32,NULL)==INVALID && out[0]==0xcc);
    assert(silex_gpu_attest(s,nonce,31,out,32,&len)==INVALID && !len);
    assert(!memcmp(out,zero,32) && out[32]==0xcc);
    assert(silex_gpu_attest(s,nonce,32,NULL,1,&len)==INVALID && !len);
    memset(out,0xcc,sizeof(out)); len=99;
    assert(silex_gpu_attest(s,NULL,32,out,sizeof(out),&len)==INVALID);
    assert(!len && !memcmp(out,zero,sizeof(out)));
    uint64_t alias[5]={99};
    assert(silex_gpu_attest(s,nonce,32,(unsigned char *)alias,32,alias)==INVALID && *alias==99);
    assert(silex_gpu_attest(s,(unsigned char *)alias,32,out,32,alias)==INVALID && *alias==99);
    assert(silex_gpu_attest(s,nonce,32,nonce+1,31,&len)==INVALID && !len);
    assert(!memcmp(nonce,expected+12,32));
    for(*mode=2;*mode<=15;(*mode)++) {
        if(*mode==6) continue; // PCI lookup runs only at open.
        memset(out,0xcc,sizeof(out)); len=99;
        assert(ATTEST()==((*mode<=4 || *mode==7 || *mode==8) ? REQUIRED : FAULT));
        assert(!len && !memcmp(out,zero,sizeof(out)));
    }
    *mode=16;
    assert(!ATTEST() && len==sizeof(out));
    assert(out[44]==0 && out[45]==32 && out[48]==0 && out[49]==20);
    assert(!silex_gpu_session_close(s) && *calls==before);
    assert(ATTEST()==SILEX_GPU_ERR_INVALID_HANDLE && !len && *calls==before);
    *mode=0; *ordinal=3;
    assert(!silex_gpu_session_open(0,1,3,&s));
    before=*calls;
    expected[8]=3;
    assert(!ATTEST() && len==87 && !memcmp(out,expected,87));
    silex_gpu_rt_shutdown();
    assert(!*active && *calls==before && refs==0);
    // A failed ordinary context pop quarantines both loaded libraries.
    assert(!silex_gpu_rt_init(2) && *active);
    *ordinal=0;
    assert(!OPEN());
    silex_gpu_session_t ordinary;
    assert(!silex_gpu_session_open(0,0,0,&ordinary));
    before=*calls;
    memset(out,0xcc,sizeof(out)); len=99;
    assert(silex_gpu_attest(ordinary,nonce,32,out,sizeof(out),&len)==REQUIRED);
    assert(!len && !memcmp(out,zero,sizeof(out)) && *calls==before);
    *fail_pop=1;
    assert(silex_gpu_session_close(ordinary)==FAULT);
    before=*calls;
    assert(ATTEST()==SILEX_GPU_ERR_SESSION_POISONED && !len);
    assert(!memcmp(out,zero,sizeof(out)));
    silex_gpu_rt_shutdown();
    assert(*active && *calls==before && refs==2);
    dlclose(nv); dlclose(cu);
#endif
#endif
    return 0;
}
"#;
