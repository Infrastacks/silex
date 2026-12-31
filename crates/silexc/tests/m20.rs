#![forbid(unsafe_code)]
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

const BIN: &str = env!("CARGO_BIN_EXE_silexc");
struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn dir() -> TempDir {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("silex-m20-{}-{id}", std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => return TempDir(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => panic!("{e}"),
        }
    }
}
fn run(c: &mut Command, success: bool) -> String {
    let Output {
        status,
        stdout,
        stderr,
    } = c.output().unwrap();
    let msg = format!(
        "{}{}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    assert_eq!(status.success(), success, "{c:?} {status} {msg}");
    msg
}
fn reject(src: &str, code: &str, rv: bool) {
    let p = &dir().0;
    fs::write(p.join("m.sx"), format!("module m {src}")).unwrap();
    let mut c = Command::new(BIN);
    c.current_dir(p).args(["check", "m.sx", "--diag=json"]);
    if rv {
        c.args(["--target", "riscv32imac-unknown-none-elf"]);
    }
    let msg = run(&mut c, false);
    assert!(msg.contains(code), "{src} {msg}");
    assert!(
        msg.contains(r#""compiler_version":"2.20.0""#) && msg.contains(r#""schema_version":1"#)
    );
}

#[test]
fn runtime_symbols() {
    for name in ["silex_gpu_rt_init", "silex_sim_fail"] {
        for src in [
            format!(r#"export "C" fn {name}(){{}}"#),
            format!(r#"extern "C" {{fn {name}();}}"#),
            format!("repr(C) struct {name} {{x:u8}}"),
        ] {
            let code = "E0505_FFI_SYMBOL_COLLISION";
            reject(&src, code, false);
            let p = &dir().0;
            fs::write(p.join("m.sx"), format!("module m {src}")).unwrap();
            let msg = run(
                Command::new(BIN)
                    .current_dir(p)
                    .args(["test", "m.sx", "--gpu=sim", "--diag=json"]),
                false,
            );
            assert!(msg.contains(code), "{msg}");
        }
    }
}

#[test]
fn dma_types_and_aliases() {
    for ty in ["u32", "u64"] {
        reject(
            &format!("fn f(let b:Slice[u8]@dma_shared){{dma_write_{ty}(inout b,0,1{ty});}}"),
            "E0202_TYPE_MISMATCH",
            false,
        );
        reject(
            &format!("fn f(let b:Slice[u32]@dma_shared)->{ty}{{dma_read_{ty}(b,0)}}"),
            "E0202_TYPE_MISMATCH",
            false,
        );
        reject(
            &format!(
                "fn f(inout b:MutSlice[u8]@dma_shared){{dma_write_{ty}(inout b,0,dma_read_{ty}(b,0));}}"
            ),
            "E0203_ALIAS_CONFLICT",
            false,
        );
    }
}

#[test]
fn dma_mutable_window() {
    let p = &dir().0;
    let roundtrip = r#"module m
export "C" fn roundtrip(inout ring:MutSlice[u8]@dma_shared)->u32{
    dma_write_u32(inout ring,0,42u32);
    dma_fence();
    dma_read_u32(ring,0)
}"#;
    fs::write(p.join("m.sx"), roundtrip).unwrap();
    let rv_object = Command::new("clang")
        .args([
            "--target=riscv32-unknown-none-elf",
            "-march=rv32imac",
            "-ffreestanding",
            "-c",
            "-x",
            "c",
            "/dev/null",
            "-o",
            "/dev/null",
        ])
        .output()
        .unwrap()
        .status
        .success();
    let emit = if rv_object {
        "--emit=llvm-ir,obj"
    } else {
        "--emit=llvm-ir"
    };
    run(
        Command::new(BIN).current_dir(p).args([
            "build",
            "m.sx",
            "--target",
            "riscv32imac-unknown-none-elf",
            "--release",
            "--freestanding",
            emit,
            "--out",
            ".",
        ]),
        true,
    );
    if rv_object {
        assert!(p.join("m.o").is_file());
    }
    let ir = fs::read_to_string(p.join("m.ll")).unwrap();
    for op in [
        "riscv32",
        "load volatile i32",
        "store volatile i32",
        "fence iorw, iorw",
    ] {
        assert!(ir.contains(op), "{ir}");
    }
    fs::write(
        p.join("m.sx"),
        format!(
            r#"{roundtrip}
export "C" fn fetch(inout ring:MutSlice[u8]@dma_shared,inout d:MutSlice[u8])->u64{{
    copy_from_dma(ring,inout d);
    dma_read_u64(ring,0)
}}"#
        ),
    )
    .unwrap();
    fs::write(
        p.join("main.c"),
        r#"#include "m.h"
int main(void){
    uint64_t ring=0,d=0;
    if(roundtrip((uint8_t*)&ring,8)!=42) return 1;
    uint64_t value=fetch((uint8_t*)&ring,8,(uint8_t*)&d,8);
    return value!=ring || d!=ring;
}"#,
    )
    .unwrap();
    for profile in ["--dev", "--release"] {
        run(
            Command::new(BIN).current_dir(p).args([
                "build",
                "m.sx",
                profile,
                "--emit=obj,header",
                "--out",
                ".",
            ]),
            true,
        );
        run(
            Command::new("cc")
                .current_dir(p)
                .args(["main.c", "m.o", "-o", "probe"]),
            true,
        );
        run(&mut Command::new(p.join("probe")), true);
    }
}

#[test]
fn version() {
    assert_eq!(
        run(Command::new(BIN).arg("--version"), true).trim(),
        "silexc 2.20.0"
    );
    reject("fn f(){unknown();}", "E0208_UNKNOWN_IDENT", false);
}

#[test]
fn dma_flow_and_target() {
    for ty in ["u32", "u64"] {
        let read = format!("dma_read_{ty}(b,o)");
        let write = format!("dma_write_{ty}(inout b,o,v);");
        for (space, off, value, code) in [
            ("dma_shared", "@enclave", "", "E0412_SPACE_LEAK"),
            ("dma_shared", "", "@enclave", "E0412_SPACE_LEAK"),
            ("enclave", "", "", "E0401_SPACE_MISMATCH"),
            ("host", "", "", "E0401_SPACE_MISMATCH"),
            ("gpu", "", "", "E0401_SPACE_MISMATCH"),
            ("dma_shared", "", "", "E0604_UNSUPPORTED_TARGET"),
        ] {
            let rv = code.starts_with("E06");
            if rv && ty == "u32" {
                continue;
            }
            if value.is_empty() {
                reject(
                    &format!("fn f(let b:Slice[u8]@{space},let o:usize{off})->{ty}{{{read}}}"),
                    code,
                    rv,
                );
            }
            reject(
                &format!(
                    "fn f(inout b:MutSlice[u8]@{space},let o:usize{off},let v:{ty}{value}){{{write}}}"
                ),
                code,
                rv,
            );
        }
    }
}

#[test]
fn forbidden_effects() {
    reject(
        "fn f(let x:bool@enclave){if x {dma_fence();}}",
        "E0412_SPACE_LEAK",
        false,
    );
    reject(
        "fn f(inout b:MutSlice[u8]@dma_shared){dma_write_u32(b,0,1u32);}",
        "E0112_INVALID_CALL_ARG_MODE",
        false,
    );
    for space in ["dma_shared", "enclave"] {
        for op in [
            "atomic_fetch_add(a,1u32,SeqCst)",
            "atomic_cas(a,1u32,2u32,SeqCst,Acquire)",
        ] {
            reject(
                &format!("fn f(let a:AtomicU32@{space})->u32{{{op}}}"),
                if space == "enclave" && op.starts_with("atomic_fetch_add") {
                    "E0412_SPACE_LEAK"
                } else {
                    "E0401_SPACE_MISMATCH"
                },
                false,
            );
        }
    }
    for (kind, code) in [
        ("kernel", "E0416_KERNEL_FORBIDDEN_OP"),
        ("comptime", "E0802_COMPTIME_FORBIDDEN_OP"),
    ] {
        reject(&format!("{kind} fn f(){{dma_fence();}}"), code, false);
        for body in [
            "dma_fence();",
            "let x=dma_read_u32(b,0);",
            "let x=dma_read_u64(b,0);",
            "dma_write_u32(inout d,0,1u32);",
            "dma_write_u64(inout d,0,1u64);",
        ] {
            reject(
                &format!(
                    "{kind} fn f(let b:Slice[u8]@dma_shared,inout d:MutSlice[u8]@dma_shared){{{body}}}"
                ),
                code,
                false,
            );
        }
    }
}

#[test]
fn volatile_access_and_traps() {
    let p = &dir().0;
    fs::write(p.join("m.sx"),r#"module m
export "C" fn r32(let b:Slice[u8]@dma_shared,let o:usize)->u32{dma_read_u32(b,o)}
export "C" fn r64(let b:Slice[u8]@dma_shared,let o:usize)->u64{dma_read_u64(b,o)}
export "C" fn w32(inout b:MutSlice[u8]@dma_shared,let o:usize,let v:u32){dma_write_u32(inout b,o,v);dma_fence();}
export "C" fn w64(inout b:MutSlice[u8]@dma_shared,let o:usize,let v:u64){dma_write_u64(inout b,o,v);dma_fence();}
"#).unwrap();
    fs::write(
        p.join("main.c"),
        r#"
#include "m.h"
#include <stdlib.h>
#include <signal.h>
static void trapped(int sig) { (void)sig; _Exit(77); }
int main(int argc, char **argv) {
    uint64_t cells[3]={0};
    uint8_t *b=(uint8_t*)cells;
    if(argc==1){
        w32(b,16,4,0xfedcba98u);
        w64(b,16,8,0xabcdef0123456789ULL);
        return r32(b,16,4)!=0xfedcba98u || r64(b,16,8)!=0xabcdef0123456789ULL
            || cells[1]!=0xabcdef0123456789ULL || b[0]!=0;
    }
    signal(SIGILL,trapped);
    signal(SIGTRAP,trapped);
    signal(SIGABRT,trapped);
    size_t offsets[]={1,SIZE_MAX,16,14,0,0,8,1};
    int k=atoi(argv[2]);
    if(k==4) b++;
    if(k==5) b=NULL;
    if(k==7) b+=atoi(argv[1])%2 ? 7 : 3;
    size_t n=k==6 ? 10 : 16, o=offsets[k];
    switch(atoi(argv[1])){
        case 0: return (int)r32(b,n,o);
        case 1: return (int)r64(b,n,o);
        case 2: w32(b,n,o,1); break;
        case 3: w64(b,n,o,1); break;
    }
    return 0;
}
"#,
    )
    .unwrap();
    for profile in ["--dev", "--release"] {
        let emit = if profile == "--dev" {
            "--emit=obj,header"
        } else {
            "--emit=obj,header,llvm-ir,mlir"
        };
        run(
            Command::new(BIN)
                .current_dir(p)
                .args(["build", "m.sx", profile, emit, "--out", "."]),
            true,
        );
        if profile == "--release" {
            let mlir = fs::read_to_string(p.join("m.mlir")).unwrap();
            for op in [
                "llvm.load volatile",
                "llvm.store volatile",
                "llvm.inline_asm has_side_effects",
            ] {
                assert_eq!(mlir.matches(op).count(), 2, "{op}");
            }
            let ll = fs::read_to_string(p.join("m.ll")).unwrap();
            for op in [
                "load volatile i32",
                "load volatile i64",
                "store volatile i32",
                "store volatile i64",
                if cfg!(target_arch = "aarch64") {
                    r#"asm sideeffect "dsb sy", "~{memory}""#
                } else {
                    r#"asm sideeffect "mfence", "~{memory}""#
                },
            ] {
                assert!(ll.contains(op), "{op}");
            }
        }
        run(
            Command::new("cc").current_dir(p).args([
                "-Wall", "-Wextra", "-Werror", "main.c", "m.o", "-o", "probe",
            ]),
            true,
        );
        run(&mut Command::new(p.join("probe")), true);
        for op in 0..4 {
            for case in 0..8 {
                let result = Command::new(p.join("probe"))
                    .args([op.to_string(), case.to_string()])
                    .status()
                    .unwrap();
                assert_eq!(result.code(), Some(77), "{profile} {op} {case} {result}");
            }
        }
    }
}

#[test]
fn gpu_protocol() {
    let p = &dir().0;
    fs::write(
        p.join("gpu.c"),
        r#"
#include "silex_gpu_rt.h"
#include <assert.h>
#include <string.h>
void silex_sim_teardown(void);

static unsigned char data[4]={1,2,3,4};
static void check(silex_gpu_session_t s, silex_gpu_stream_t t, silex_gpu_buffer_t b,
                  uint64_t offset, uint32_t dir, uint32_t prot, int32_t expected) {
    uint64_t count=99;
    unsigned char before[4];
    memcpy(before,data,4);
    assert(silex_gpu_transfer(s,t,b,offset,data,4,4,dir,prot,&count)==expected);
    assert(count==(expected ? 0 : 4));
    if(expected) assert(!memcmp(before,data,4));
}
int main(void) {
    silex_gpu_session_t s={7,8},other;
    silex_gpu_stream_t t,u;
    silex_gpu_buffer_t b,c;
    assert(silex_gpu_rt_init(1)==SILEX_GPU_ERR_ABI_MISMATCH);
    assert(silex_gpu_rt_init(99)==SILEX_GPU_ERR_ABI_MISMATCH);
    assert(silex_gpu_session_open(1,1,0,&s)==SILEX_GPU_ERR_NOT_INITIALIZED);
    assert(!s.id && !s.generation);
    assert(!silex_gpu_rt_init(SILEX_GPU_RT_ABI_VERSION));
    assert(silex_gpu_session_close((silex_gpu_session_t){500,1})==SILEX_GPU_ERR_INVALID_HANDLE);
    t=(silex_gpu_stream_t){7,8};
    assert(silex_gpu_stream_create(s,&t)==SILEX_GPU_ERR_INVALID_HANDLE);
    assert(!t.id && !t.generation);
    for(uint32_t prot=0;prot<=1;prot++){
        assert(silex_gpu_session_open(SILEX_GPU_MODE_REAL,prot,0,&s)==SILEX_GPU_ERR_UNSUPPORTED);
        assert(!s.id && !s.generation);
        assert(!silex_gpu_session_open(SILEX_GPU_MODE_SIM,prot,0,&s));
        assert(!silex_gpu_stream_create(s,&t));
        b=(silex_gpu_buffer_t){7,8};
        assert(silex_gpu_buffer_alloc(s,SIZE_MAX/2+1,prot,&b)==SILEX_GPU_ERR_OVERFLOW);
        assert(!b.id && !b.generation);
        assert(!silex_gpu_buffer_alloc(s,8,prot,&b));
        assert(silex_gpu_session_close((silex_gpu_session_t){1,999})==SILEX_GPU_ERR_INVALID_HANDLE);
        check(s,t,(silex_gpu_buffer_t){t.id,t.generation},0,1,prot,SILEX_GPU_ERR_INVALID_HANDLE);
        uint64_t count=99;
        assert(silex_gpu_transfer(s,t,b,0,data,4,0,1,2,&count)==SILEX_GPU_ERR_INVALID_ARG && !count);
        assert(silex_gpu_transfer(s,t,b,0,data,4,0,1,prot,NULL)==SILEX_GPU_ERR_INVALID_ARG);
        check(s,t,b,0,SILEX_GPU_DIR_D2H,prot,SILEX_GPU_OK);
        check(s,t,b,0,SILEX_GPU_DIR_H2D,prot,SILEX_GPU_OK);
        if(!prot) check(s,t,b,0,SILEX_GPU_DIR_H2D,1,SILEX_GPU_ERR_PROTECTION_MISMATCH);
        check(s,t,b,5,1,prot,SILEX_GPU_ERR_OUT_OF_RANGE);
        check(s,t,b,0,3,prot,SILEX_GPU_ERR_DIRECTION_MISMATCH);
        assert(!silex_gpu_session_close(s));
    }
    assert(!silex_gpu_session_open(SILEX_GPU_MODE_SIM,SILEX_GPU_PROT_CONFIDENTIAL,0,&s));
    assert(!silex_gpu_stream_create(s,&t));
    for(uint32_t device=0;device<=1;device++){
        assert(!silex_gpu_buffer_alloc(s,8,device,&b));
        for(uint32_t host=0;host<=1;host++){
            check(s,t,b,0,SILEX_GPU_DIR_H2D,host,host>device ? SILEX_GPU_ERR_PROTECTION_MISMATCH : 0);
            check(s,t,b,0,SILEX_GPU_DIR_D2H,host,device>host ? SILEX_GPU_ERR_PROTECTION_MISMATCH : 0);
        }
        assert(!silex_gpu_buffer_free(s,b));
    }
    assert(!silex_gpu_stream_destroy(s,t));
    memcpy(data,"\1\2\3\4",4);
    assert(!silex_gpu_session_open(1,0,0,&other));
    assert(!silex_gpu_stream_create(s,&t));
    assert(!silex_gpu_stream_create(other,&u));
    assert(silex_gpu_buffer_alloc(other,8,1,&c)==SILEX_GPU_ERR_PROTECTION_MISMATCH);
    assert(!silex_gpu_buffer_alloc(other,8,0,&c));
    assert(!silex_gpu_buffer_alloc(s,8,1,&b));
    check(s,t,b,4,1,1,0);
    check(other,u,c,0,1,1,SILEX_GPU_ERR_PROTECTION_MISMATCH);
    check(other,u,c,0,2,0,0);
    assert(!memcmp(data,"\0\0\0\0",4));
    check(s,t,b,4,2,0,SILEX_GPU_ERR_PROTECTION_MISMATCH);
    check(s,u,b,4,2,1,SILEX_GPU_ERR_FOREIGN_HANDLE);
    check(s,t,c,0,2,1,SILEX_GPU_ERR_FOREIGN_HANDLE);
    check(s,t,b,5,2,1,SILEX_GPU_ERR_OUT_OF_RANGE);
    check(s,t,b,UINT64_MAX,2,1,SILEX_GPU_ERR_OUT_OF_RANGE);
    check(s,t,b,4,99,1,SILEX_GPU_ERR_DIRECTION_MISMATCH);
    uint64_t n=99;
    assert(silex_gpu_transfer(s,t,b,0,NULL,0,0,2,1,&n)==SILEX_GPU_ERR_INVALID_ARG && !n);
    silex_gpu_buffer_t forged={500,1};
    assert(silex_gpu_transfer(s,t,forged,0,data,0,0,2,1,&n)==SILEX_GPU_ERR_INVALID_HANDLE);
    assert(silex_gpu_transfer(s,t,b,9,data,0,0,2,1,&n)==SILEX_GPU_ERR_OUT_OF_RANGE);
    assert(silex_gpu_transfer(s,t,b,8,data,0,0,2,0,&n)==SILEX_GPU_ERR_PROTECTION_MISMATCH);
    n=99;
    assert(!silex_gpu_transfer(s,t,b,8,data,0,0,2,1,&n) && !n);
    uint64_t overflow[2]={99,42};
    assert(silex_gpu_transfer(s,t,b,0,&overflow[1],UINT64_MAX,1,2,1,&overflow[0])
           ==SILEX_GPU_ERR_OVERFLOW && !overflow[0] && overflow[1]==42);
    uint64_t words[2]={11,22};
    assert(silex_gpu_transfer(s,t,b,0,words,9,1,2,1,&words[1])==SILEX_GPU_ERR_INVALID_ARG);
    assert(silex_gpu_transfer(s,t,b,0,(unsigned char*)words+7,1,1,2,1,words)==SILEX_GPU_ERR_INVALID_ARG);
    assert(silex_gpu_transfer(s,t,b,0,words,UINT64_MAX,1,2,1,words)==SILEX_GPU_ERR_INVALID_ARG);
    assert(words[0]==11 && words[1]==22);
    n=99;
    assert(silex_gpu_transfer(s,t,b,4,data,3,4,2,1,&n)==SILEX_GPU_ERR_OUT_OF_RANGE && !n);
    n=99;
    assert(silex_gpu_transfer(s,t,b,4,NULL,4,4,2,1,&n)==SILEX_GPU_ERR_INVALID_ARG && !n);
    check(s,t,b,4,2,1,0);
    assert(!memcmp(data,"\1\2\3\4",4));
    assert(!silex_gpu_buffer_free(s,b));
    assert(silex_gpu_buffer_free(s,b)==SILEX_GPU_ERR_STALE_HANDLE);
    silex_gpu_buffer_t newer;
    assert(!silex_gpu_buffer_alloc(s,8,1,&newer));
    check(s,t,b,0,2,1,SILEX_GPU_ERR_STALE_HANDLE);
    assert(!silex_gpu_stream_destroy(s,t));
    assert(silex_gpu_stream_destroy(s,t)==SILEX_GPU_ERR_STALE_HANDLE);
    check(s,t,newer,0,2,1,SILEX_GPU_ERR_STALE_HANDLE);
    assert(!silex_gpu_session_close(s));
    assert(silex_gpu_session_close(s)==SILEX_GPU_ERR_STALE_HANDLE);
    check(s,t,newer,0,2,1,SILEX_GPU_ERR_STALE_HANDLE);
    silex_sim_teardown();
    check(other,u,c,0,2,0,SILEX_GPU_ERR_NOT_INITIALIZED);
    assert(!silex_gpu_rt_init(2));
    check(other,u,c,0,2,0,SILEX_GPU_ERR_STALE_HANDLE);
    silex_gpu_rt_shutdown();
}
"#,
    )
    .unwrap();
    run(
        Command::new("cc")
            .args([
                "-std=c99",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-O3",
                "-I../../include",
                "src/sim.c",
            ])
            .arg(p.join("gpu.c"))
            .arg("-o")
            .arg(p.join("gpu")),
        true,
    );
    run(&mut Command::new(p.join("gpu")), true);
}

#[test]
fn confidential_storage_is_wiped_before_free() {
    let p = &dir().0;
    let src = [
        include_str!("../../../include/silex_gpu_rt.h"),
        r"
#include <stdlib.h>
#include <assert.h>
static int retired;
static void inspect_free(void *base) {
    volatile unsigned char *bytes=base;
    for(int i=0;i<8;i++) assert(bytes[i]==0);
    retired++;
    free(base);
}
#define free inspect_free
",
        include_str!("../src/sim.c"),
        r"
int main(void) {
    assert(!silex_gpu_rt_init(2));
    for(int i=0;i<3;i++){
        silex_gpu_session_t s;
        silex_gpu_stream_t t;
        silex_gpu_buffer_t b;
        uint64_t secret=UINT64_MAX,count=0;
        assert(!silex_gpu_session_open(1,1,0,&s));
        assert(!silex_gpu_stream_create(s,&t));
        assert(!silex_gpu_buffer_alloc(s,8,1,&b));
        assert(!silex_gpu_transfer(s,t,b,0,&secret,8,8,1,1,&count) && count==8);
        assert(silex_gpu_transfer(s,t,b,0,resources[b.id].storage.base+7,1,1,1,1,&count)
               ==SILEX_GPU_ERR_INVALID_ARG && !count);
        if(i==0) assert(!silex_gpu_buffer_free(s,b));
        if(i==1) assert(!silex_gpu_session_close(s));
        if(i==2) silex_sim_teardown();
        assert(retired==i+1);
    }
}
",
    ]
    .concat();
    fs::write(p.join("wipe.c"), src).unwrap();
    run(
        Command::new("cc").current_dir(p).args([
            "-std=c99", "-Wall", "-Wextra", "-Werror", "-O3", "wipe.c", "-o", "wipe",
        ]),
        true,
    );
    run(&mut Command::new(p.join("wipe")), true);
}
