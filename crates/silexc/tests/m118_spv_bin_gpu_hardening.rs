#![forbid(unsafe_code)]
#![cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

fn fixture() -> wasi::Temp {
    let d = wasi::temp();
    d.grant(r#""Gpu","Unsafe""#);
    d.source(
        "kernel fn mixed(let x:Slice[u16]@gpu,copy n:u64,inout y:MutSlice[u32]@gpu){let i=gpu_block_id_x()*gpu_block_dim_x()+gpu_thread_id_x();if i<y.len(){y[i]=(x[i] as u32)^(n as u32);}}
              kernel fn fixed(){var t:[f32;4]@gpu_shared; gpu_barrier(); let v=t[0];}
              fn launch(let g:cap Gpu){gpu_launch(fixed,1,128,g);}",
    );
    fs::create_dir(d.0.join("out")).unwrap();
    d
}

fn build(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_silexc"));
    c.current_dir(dir)
        .args([
            "build",
            "m.sx",
            "--release",
            "--emit=spv-bin",
            "--diag=json",
            "--out",
            "out",
        ])
        .env("PATH", dir.canonicalize().unwrap());
    c
}

fn fails_with(c: &mut Command, code: &str) {
    let o = c.output().unwrap();
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stdout).contains(code),
        "{o:?}"
    );
}

fn reject(c: &mut Command, code: &str) {
    fails_with(c, code);
    assert_eq!(
        fs::read_dir(c.get_current_dir().unwrap().join("out"))
            .unwrap()
            .count(),
        0
    );
}

fn tool(dir: &Path, name: &str, body: &str) {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

const TRANSLATE: &str = r#"
[ "$#" = 5 ] && [ "$1" = --no-implicit-module ] && [ "$2" = --serialize-spirv ] && [ -s "$3" ] && [ "$4" = -o ] || exit 20
/bin/cp "$FIXTURE" "$5"
"#;
const VALIDATE: &str = r#"
[ "$#" = 3 ] && [ "$1" = --target-env ] && [ "$2" = vulkan1.2 ] && [ -s "$3" ] || exit 21
"#;
fn header() -> Vec<u8> {
    [0x0723_0203_u32, 0x0001_0500, 0, 1, 0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect()
}
fn signed(mut bytes: Vec<u8>) -> Vec<u8> {
    for record in [
        "silex.spv.abi.v2 mixed local_size_x=64 shared_bytes=0 args=ro2@gpu,u64@host,rw4@gpu",
        "silex.spv.abi.v2 fixed local_size_x=128 shared_bytes=16 args=none",
    ] {
        let words = 1 + (record.len() + 1).div_ceil(4);
        bytes.extend(330_u16.to_le_bytes());
        bytes.extend(u16::try_from(words).unwrap().to_le_bytes());
        bytes.extend(record.as_bytes());
        bytes.push(0);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
    }
    bytes
}
fn mock(dir: &Path) -> Command {
    let path = dir.join("fixture");
    fs::write(&path, header()).unwrap();
    let mut c = build(dir);
    c.env("FIXTURE", path);
    c
}
const ERROR: &str = "E0605_CODEGEN_ERROR";

#[test]
fn missing_tools() {
    let d = fixture();
    let mut c = mock(&d.0);
    c.arg("--no-cache");
    reject(c.env("PATH", ""), ERROR);
    tool(&d.0, "mlir-translate", TRANSLATE);
    reject(c.env("PATH", &d.0), ERROR);
    fs::remove_file(d.0.join("mlir-translate")).unwrap();
    tool(&d.0, "spirv-val", VALIDATE);
    reject(&mut c, ERROR);
}

fn run(c: &mut Command) {
    let o = c.output().unwrap();
    assert!(o.status.success(), "{c:?}: {o:?}");
}

fn verify(dir: &Path) {
    fs::write(dir.join("expected"), signed(header())).unwrap();
    run(Command::new("python3").current_dir(dir.join("out")).args([
        "-c",
        r"
import hashlib, json, pathlib, struct
p = pathlib.Path
assert sorted(x.name for x in p('.').iterdir()) == ['m.spv','m.spv.bin.gpu.json']
data = p('m.spv').read_bytes()
assert len(data) >= 20 and len(data)%4 == 0
assert struct.unpack_from('<II',data) == (0x07230203,0x00010500)
pos = 20
records = []
while pos < len(data):
    op, wc = struct.unpack_from('<HH',data,pos)
    assert wc and pos+4*wc <= len(data)
    if op == 330:
        records.append(data[pos:pos+4*wc])
    pos += 4*wc
assert b''.join(records) == p('../expected').read_bytes()[20:]
doc = json.loads(p('m.spv.bin.gpu.json').read_bytes())
args = [('slice_ro','gpu',2),('slice_len','host',8),('scalar_u64','host',0),
        ('slice_rw','gpu',4),('slice_len','host',8)]
bindings = [dict(binding=i,kind=k,space=s,elem_bytes=w) for i,(k,s,w) in enumerate(args)]
assert doc == dict(schema_version=2,format='spirv-binary',spirv_version='1.5',
    spirv_sha256=hashlib.sha256(data).hexdigest(),required_vulkan_version='1.2',
    required_features=['shaderInt8','shaderInt16','shaderInt64','shaderFloat64'],
    kernels=[dict(name='mixed',local_size_x=64,storage_stride_bytes=8,bindings=bindings),
             dict(name='fixed',local_size_x=128,storage_stride_bytes=8,bindings=[])]),doc
",
    ]));
}

#[test]
fn binary_metadata_and_cache() {
    let d = fixture();
    tool(&d.0, "mlir-translate", TRANSLATE);
    tool(&d.0, "spirv-val", VALIDATE);
    run(mock(&d.0).args(["--no-cache", "--require-gpu-tools"]));
    verify(&d.0);
    let bin = d.0.join("out/m.spv");
    let meta = d.0.join("out/m.spv.bin.gpu.json");
    assert_eq!(fs::read(&bin).unwrap(), signed(header()));
    let first = fs::read(&meta).unwrap();
    let mut cached = mock(&d.0);
    cached.args(["--cache-dir", "cache"]);
    run(&mut cached);
    assert_eq!(fs::read(&meta).unwrap(), first);
    let mut changed = header();
    changed[8] = 42;
    fs::write(d.0.join("fixture"), &changed).unwrap();
    run(&mut cached);
    assert_eq!(fs::read(&bin).unwrap(), signed(changed.clone()));
    verify(&d.0);
    let validated = fs::read(&meta).unwrap();
    fs::write(d.0.join("fixture"), header()).unwrap();
    tool(&d.0, "spirv-val", "exit 1");
    fails_with(&mut cached, ERROR);
    assert_eq!(fs::read(&bin).unwrap(), signed(changed.clone()));
    assert_eq!(fs::read(&meta).unwrap(), validated);
    fs::remove_file(bin).unwrap();
    fs::remove_file(meta).unwrap();
    reject(&mut cached, ERROR);
}

#[test]
fn package_binary() {
    let d = fixture();
    tool(&d.0, "mlir-translate", TRANSLATE);
    tool(&d.0, "spirv-val", VALIDATE);
    fs::write(d.0.join("fixture"), header()).unwrap();
    fs::write(d.0.join("host.sx"), "module host fn helper(){}").unwrap();
    let mut package = Command::new(env!("CARGO_BIN_EXE_silexc"));
    package
        .current_dir(&d.0)
        .env("PATH", &d.0)
        .env("FIXTURE", d.0.join("fixture"))
        .args([
            "build",
            ".",
            "--release",
            "--emit=spv-bin",
            "--no-cache",
            "--diag=json",
            "--out",
            "out",
        ]);
    run(&mut package);
    verify(&d.0);
    fs::remove_file(d.0.join("out/m.spv")).unwrap();
    fs::remove_file(d.0.join("out/m.spv.bin.gpu.json")).unwrap();
    fs::write(d.0.join("second.sx"), "module second kernel fn another(){}").unwrap();
    let marker = d.0.join("validated");
    package.env("MARKER", &marker);
    tool(
        &d.0,
        "spirv-val",
        &format!("{VALIDATE}\n[ ! -f \"$MARKER\" ] || exit 1\n: > \"$MARKER\""),
    );
    reject(&mut package, ERROR);
    assert!(marker.exists());
}

#[test]
fn corrupt_or_unvalidated_binary() {
    let d = fixture();
    tool(&d.0, "mlir-translate", TRANSLATE);
    tool(&d.0, "spirv-val", VALIDATE);
    let mut c = mock(&d.0);
    c.arg("--no-cache");
    let mut magic = header();
    magic[0] = 4;
    let mut version = header();
    version[5] = 3;
    for bytes in [
        magic,
        version,
        [header(), vec![0; 2]].concat(),
        [header(), vec![0; 4]].concat(),
        [header(), vec![71, 0, 4, 0]].concat(),
        header()[..16].to_vec(),
    ] {
        fs::write(d.0.join("fixture"), bytes).unwrap();
        reject(&mut c, ERROR);
    }
    fs::write(d.0.join("fixture"), header()).unwrap();
    tool(&d.0, "spirv-val", "exit 1");
    reject(&mut c, ERROR);
    tool(&d.0, "spirv-val", VALIDATE);
    tool(&d.0, "mlir-translate", &format!("{TRANSLATE}\nexit 1"));
    reject(&mut c, ERROR);
}

#[test]
fn gpu_limits_and_cpu_intrinsics() {
    let d = fixture();
    tool(&d.0, "mlir-translate", TRANSLATE);
    tool(&d.0, "spirv-val", VALIDATE);
    let mut c = mock(&d.0);
    c.arg("--no-cache");
    d.source("kernel fn k(){} fn f(let g:cap Gpu){gpu_launch(k,1,1025,g);}");
    reject(&mut c, ERROR);
    for op in ["pio_in_u8(1u16)", "tee_vmgexit(1u64)"] {
        d.source(&format!(
            r#"kernel fn k(){{}} export "C" fn f(let u:cap Unsafe){{{op};}}"#
        ));
        reject(
            mock(&d.0).args([
                "--no-cache",
                "--freestanding",
                "--target=x86_64-unknown-none-elf",
            ]),
            "E0604_UNSUPPORTED_TARGET",
        );
    }
}

#[test]
fn real_spirv_tools() {
    for tool in ["mlir-translate", "spirv-val"] {
        if let Err(e) = Command::new(tool).arg("--version").output() {
            assert!(
                e.kind() == std::io::ErrorKind::NotFound
                    && std::env::var("SILEX_REQUIRE_SPIRV_TOOLS").as_deref() != Ok("1"),
                "{tool}: {e}"
            );
            eprintln!("skipping real SPIR-V test: {tool} missing");
            return;
        }
    }
    let d = fixture();
    run(build(&d.0)
        .env("PATH", std::env::var_os("PATH").unwrap())
        .arg("--no-cache"));
    verify(&d.0);
    run(Command::new("spirv-val").current_dir(&d.0).args([
        "--target-env",
        "vulkan1.2",
        "out/m.spv",
    ]));
}

#[test]
fn cuda_abi_v2() {
    let d = wasi::temp();
    let dir = d.0.canonicalize().unwrap();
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
    for (name, source) in [("cuda", CUDA), ("nvml", NVML)] {
        let file = format!("{name}.c");
        fs::write(dir.join(&file), source).unwrap();
        run(cc().args([shared, "-fPIC", &file, "-o", &format!("{name}.so")]));
    }
    fs::write(dir.join("check.c"), HARNESS).unwrap();
    run(cc()
        .arg(format!(
            r#"-DSILEX_CUDA_DRIVER_PATH="{}/cuda.so""#,
            dir.display()
        ))
        .arg(format!(r#"-DSILEX_NVML_PATH="{}/nvml.so""#, dir.display()))
        .arg(root.join("runtime/silex_gpu_rt_cuda.c"))
        .args(["check.c", "-ldl", "-o", "check"]));
    // Quarantine persists for the lifetime of the process.
    for case in ["attest", "labels", "enqueue", "completion", "stream"] {
        run(Command::new(dir.join("check")).current_dir(&dir).arg(case));
    }
}

const CUDA: &str = r#"
#include <assert.h>
#include <string.h>
typedef unsigned long long Ptr;
int calls, frees, destroys, fault, enqueued, injected;
static int ctx, stream;
int cuInit(unsigned flags) { ++calls; return flags != 0; }
int cuDeviceGetCount(int *n) { ++calls; *n=1; return 0; }
int cuDeviceGet(int *d,int ordinal) { ++calls; *d=42; return ordinal; }
int cuDeviceGetPCIBusId(char *p,int n,int d) {
    ++calls; assert(n>=13 && d==42); strcpy(p,"0000:65:00.0"); return 0;
}
int cuCtxCreate_v2(void **p,unsigned flags,int d) { ++calls; *p=&ctx; return flags || d!=42; }
int cuCtxPopCurrent_v2(void **p) { ++calls; *p=&ctx; return 0; }
int cuCtxPushCurrent_v2(void *p) { ++calls; return p!=&ctx; }
int cuCtxDestroy_v2(void *p) { ++calls; ++destroys; return p!=&ctx; }
int cuCtxSynchronize(void) {
    ++calls;
    if(fault==2 && enqueued) return ++injected;
    return 0;
}
int cuStreamCreate(void **p,unsigned flags) { ++calls; *p=&stream; return flags!=0; }
int cuStreamDestroy_v2(void *p) { ++calls; return p!=&stream; }
int cuStreamSynchronize(void *p) {
    ++calls; assert(p==&stream);
    return fault==3 ? ++injected : 0;
}
int cuMemAlloc_v2(Ptr *p,size_t n) { ++calls; *p=4096; return n!=8; }
int cuMemFree_v2(Ptr p) { ++calls; ++frees; return p!=4096; }
int cuMemsetD8Async(Ptr p,unsigned char v,size_t n,void *s) {
    ++calls; assert(p==4096 && !v && n==8);
    if(s) { assert(s==&stream); ++enqueued; }
    return fault==1 ? ++injected : 0;
}
#define UNUSED_API(fn) int fn(void) { ++calls; return 1; }
UNUSED_API(cuMemcpyHtoD_v2)
UNUSED_API(cuMemcpyDtoH_v2)
UNUSED_API(cuModuleLoadDataEx)
UNUSED_API(cuModuleUnload)
UNUSED_API(cuModuleGetFunction)
UNUSED_API(cuLaunchKernel)
"#;

const NVML: &str = r#"
#include <assert.h>
#include <string.h>
static int device;
int nvmlInit_v2(void) { return 0; }
int nvmlShutdown(void) { return 0; }
int nvmlSystemGetConfComputeState(unsigned *s) { s[0]=2; s[1]=1; s[2]=0; return 0; }
int nvmlDeviceGetHandleByPciBusId_v2(const char *pci,void **d) {
    *d=&device; return strcmp(pci,"0000:65:00.0");
}
int nvmlDeviceGetMigMode(void *d,unsigned *a,unsigned *b) {
    *a=*b=0; return d!=&device;
}
int nvmlDeviceGetConfComputeGpuAttestationReport(void *d,unsigned char *r) {
    assert(d==&device);
    unsigned n=32; memcpy(r+4,&n,4); memcpy(r+44,r+12,n); return 0;
}
int nvmlDeviceGetConfComputeGpuCertificate(void *d,unsigned char *c) {
    assert(d==&device);
    unsigned n=3; memcpy(c+4,&n,4); memcpy(c+4104,"abc",n); return 0;
}
"#;

const HARNESS: &str = r#"
#include "silex_gpu_rt.h"
#include <assert.h>
#include <dlfcn.h>
#include <string.h>
_Static_assert(SILEX_GPU_RT_ABI_VERSION==2u,"ABI v2");
#define OK(expr) assert((expr)==SILEX_GPU_OK)
#define BLOCKED(expr) assert((expr)==SILEX_GPU_ERR_ATTESTATION_REQUIRED && *calls==before)
#define COUNTER(name) int *name=dlsym(driver,#name); assert(name)
int main(int argc,char **argv) {
    assert(argc==2);
    OK(silex_gpu_rt_init(2u));
    void *driver=dlopen(SILEX_CUDA_DRIVER_PATH,RTLD_NOW|RTLD_LOCAL);
    assert(driver);
    COUNTER(calls); COUNTER(frees); COUNTER(destroys); COUNTER(fault);
    COUNTER(enqueued); COUNTER(injected);
    silex_gpu_session_t s;
    silex_gpu_stream_t t={0};
    silex_gpu_buffer_t b={0};
    uint64_t n=0, host=42;
    if(!strcmp(argv[1],"attest")) {
        OK(silex_gpu_session_open(SILEX_GPU_MODE_REAL,SILEX_GPU_PROT_CONFIDENTIAL,0,&s));
        uint8_t nonce[32]={1}, out[SILEX_GPU_ATTEST_MAX_ENVELOPE_BYTES];
        OK(silex_gpu_attest(s,nonce,32,out,sizeof out,&n));
        assert(n==87 && !memcmp(out,"SXGA",4) && !memcmp(out+52,nonce,32) && !memcmp(out+84,"abc",3));
        int before=*calls;
        silex_gpu_module_t m={0};
        silex_gpu_kernel_t k={0};
        BLOCKED(silex_gpu_buffer_alloc(s,8,1,&b));
        BLOCKED(silex_gpu_buffer_free(s,b));
        BLOCKED(silex_gpu_transfer(s,t,b,0,&host,8,8,SILEX_GPU_DIR_H2D,1,&n));
        BLOCKED(silex_gpu_transfer(s,t,b,0,&host,8,8,SILEX_GPU_DIR_D2H,1,&n));
        BLOCKED(silex_gpu_buffer_wipe(s,t,b));
        BLOCKED(silex_gpu_stream_create(s,&t));
        BLOCKED(silex_gpu_stream_destroy(s,t));
        BLOCKED(silex_gpu_stream_sync(s,t));
        BLOCKED(silex_gpu_module_load(s,SILEX_GPU_MODULE_PTX,nonce,32,&m));
        BLOCKED(silex_gpu_module_unload(s,m));
        BLOCKED(silex_gpu_kernel_get(s,m,"k",1,&k));
        BLOCKED(silex_gpu_launch(s,t,k,NULL,NULL,0));
    } else {
        OK(silex_gpu_session_open(SILEX_GPU_MODE_REAL,SILEX_GPU_PROT_ORDINARY,0,&s));
        OK(silex_gpu_stream_create(s,&t));
        int before=*calls;
        assert(silex_gpu_buffer_alloc(s,8,SILEX_GPU_PROT_CONFIDENTIAL,&b)==SILEX_GPU_ERR_PROTECTION_MISMATCH);
        assert(!b.id && *calls==before);
        OK(silex_gpu_buffer_alloc(s,8,SILEX_GPU_PROT_ORDINARY,&b));
        before=*calls;
        n=99;
        assert(silex_gpu_transfer(s,t,b,0,&host,8,8,SILEX_GPU_DIR_H2D,
            SILEX_GPU_PROT_CONFIDENTIAL,&n)==SILEX_GPU_ERR_PROTECTION_MISMATCH);
        assert(!n && *calls==before);
        if(strcmp(argv[1],"labels")) {
            *fault=!strcmp(argv[1],"enqueue") ? 1 : !strcmp(argv[1],"completion") ? 2 : 3;
            // Wipe drains the context before enqueue and again for completion.
            // Stream synchronization has a separate failure path.
            int status=*fault==3 ? silex_gpu_stream_sync(s,t) : silex_gpu_buffer_wipe(s,t,b);
            assert(status==SILEX_GPU_ERR_DEVICE_FAULT && *injected==1);
            assert(*enqueued==(*fault!=3));
            assert(silex_gpu_buffer_free(s,b)==SILEX_GPU_ERR_SESSION_POISONED);
            assert(silex_gpu_stream_sync(s,t)==SILEX_GPU_ERR_SESSION_POISONED);
        }
    }
    OK(silex_gpu_session_close(s));
    silex_gpu_rt_shutdown();
    int healthy=!strcmp(argv[1],"labels");
    assert(*frees==healthy && *destroys==healthy);
    dlclose(driver);
    return 0;
}
"#;
