use std::fmt::Write;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("silex-m14-{name}-{}", std::process::id()));
    fs::create_dir_all(&p).unwrap();
    p
}
fn build(p: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(p)
        .args(["build", "sample.sx"])
        .args(args)
        .output()
        .unwrap()
}
fn source() -> String {
    let mut s = String::from("module sample\n");
    for w in [32, 64] {
        write!(
            s,
            r#"
export "C" fn counter{w}(let x:u{w})->u{w} {{
 let a=atomic_u{w}_new(x);
 atomic_store(a,2u{w},Release);
 let old=atomic_fetch_add(a,3u{w},AcqRel);
 let ok=atomic_cas(a,5u{w},9u{w},SeqCst,Acquire);
 let fail=atomic_cas(a,5u{w},99u{w},Acquire,Relaxed);
 atomic_load(a,Acquire)+old+ok+fail
}}
export "C" fn wrap{w}()->u{w} {{
 let a=atomic_u{w}_new({max}u{w});
 let old=atomic_fetch_add(a,1u{w},Relaxed);
 atomic_load(a,Relaxed)
}}
export "C" fn io{w}(let base:u64,let len:u64,let off:u64,let u:cap Unsafe)->u{w} {{
 let r=mmio_region(base,len,ReadWrite,u32|u64);
 mmio_write_u{w}(r,off,42u{w});mmio_fence();mmio_read_u{w}(r,off)
}}
"#,
            max = if w == 32 {
                u64::from(u32::MAX)
            } else {
                u64::MAX
            }
        )
        .unwrap();
    }
    for (name, perm, widths, op) in [
        (
            "readonly",
            "ReadOnly",
            "u64",
            "mmio_write_u64(r,0u64,1u64);",
        ),
        (
            "writeonly",
            "WriteOnly",
            "u64",
            "let x=mmio_read_u64(r,0u64);",
        ),
        (
            "width64",
            "ReadWrite",
            "u32",
            "let x=mmio_read_u64(r,0u64);",
        ),
        (
            "width32",
            "ReadWrite",
            "u64",
            "let x=mmio_read_u32(r,0u64);",
        ),
    ] {
        writeln!(s,
            "export \"C\" fn {name}(let b:u64,let u:cap Unsafe){{let r=mmio_region(b,8u64,{perm},{widths});{op}}}"
        ).unwrap();
    }
    s
}
const DRIVER: &str = r"
#include <stdint.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
extern uint32_t counter32(uint32_t),wrap32(void),io32(uint64_t,uint64_t,uint64_t);
extern uint64_t counter64(uint64_t),wrap64(void),io64(uint64_t,uint64_t,uint64_t);
extern void readonly(uint64_t),writeonly(uint64_t),width64(uint64_t),width32(uint64_t);
static int negative(int n){
 pid_t p=fork();if(p<0)return 1;
 if(p==0){
  struct rlimit limit={0,0};setrlimit(RLIMIT_CORE,&limit);
  uint64_t cells[2]={0,0};uint64_t b=(uintptr_t)cells;
  switch(n){
   case 0:io64(0,8,0);break;
   case 1:io64(b,0,0);break;
   case 2:io64(b+1,8,0);break;
   case 3:io64(UINT64_MAX-7,16,0);break;
   case 4:io64(b,8,1);break;
   case 5:io64(b,8,8);break;
   case 6:io64(b,8,UINT64_MAX-7);break;
   case 7:io64(b,7,0);break;
   case 8:readonly(8);break;
   case 9:writeonly(8);break;
   case 10:width64(8);break;
   case 11:width32(8);break;
   case 12:io32(b,8,2);break;
   case 13:io32(b,8,8);break;
   case 14:io32(b,8,UINT64_MAX-3);break;
  }
  _exit(0);
 }
 int status;if(waitpid(p,&status,0)!=p)return 2;
 /* A bad memory transaction produces SIGSEGV/SIGBUS, which must fail. */
 return !WIFSIGNALED(status)||(WTERMSIG(status)!=SIGILL&&WTERMSIG(status)!=SIGTRAP&&WTERMSIG(status)!=SIGABRT);
}
int main(void){
 if(counter32(4)!=25||counter64(4)!=25||wrap32()!=0||wrap64()!=0)return 1;
 uint64_t cells[2]={0,0};uint64_t b=(uintptr_t)cells;
 if(io64(b,16,8)!=42||cells[0]!=0||cells[1]!=42)return 2;
 if(io32(b,16,4)!=42||((uint32_t*)cells)[1]!=42||((uint32_t*)cells)[0]!=0)return 3;
 for(int i=0;i<15;i++)if(negative(i))return 10+i;
 return 0;
}
";
fn assembly(p: &Path) -> String {
    [
        "llvm-objdump",
        "llvm-objdump-18",
        "llvm-objdump-19",
        "llvm-objdump-17",
        "objdump",
    ]
    .iter()
    .find_map(|name| {
        Command::new(name)
            .current_dir(p)
            .args(["-dr", "sample.o"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8(o.stdout).unwrap())
    })
    .expect("a cross-target llvm-objdump is required")
}
#[test]
fn native_mmio_traps_atomics_and_target_fences() {
    let p = dir("native");
    fs::write(
        p.join("silex.toml"),
        r#"[policy]
capabilities = ["Unsafe"]
"#,
    )
    .unwrap();
    fs::write(p.join("sample.sx"), source()).unwrap();
    fs::write(p.join("main.c"), DRIVER).unwrap();
    for profile in ["--dev", "--release"] {
        let o = build(
            &p,
            &[
                profile,
                if profile == "--dev" {
                    "--emit=obj"
                } else {
                    "--emit=obj,llvm-ir,mlir"
                },
            ],
        );
        assert!(o.status.success(), "{o:?}");
        if profile == "--release" {
            let llvm = fs::read_to_string(p.join("sample.ll")).unwrap();
            for pattern in [
                "load atomic i32",
                "load atomic i64",
                "store atomic",
                "atomicrmw add",
                "cmpxchg",
                "load volatile i32",
                "load volatile i64",
                "store volatile",
                "seq_cst acquire",
                "acquire monotonic",
                "acq_rel",
                "monotonic",
                "release",
            ] {
                assert!(llvm.contains(pattern), "missing {pattern}: {llvm}");
            }
            let mlir = fs::read_to_string(p.join("sample.mlir")).unwrap();
            for pattern in [
                "llvm.atomicrmw",
                "llvm.cmpxchg",
                "llvm.load volatile",
                "llvm.store volatile",
                "llvm.inline_asm",
            ] {
                assert!(mlir.contains(pattern), "missing {pattern}: {mlir}");
            }
        }
        let cc = Command::new("cc")
            .current_dir(&p)
            .args(["-std=c11", "main.c", "sample.o", "-o", "app"])
            .output()
            .unwrap();
        assert!(cc.status.success(), "{cc:?}");
        let run = Command::new(p.join("app")).output().unwrap();
        assert!(run.status.success(), "{profile}: {run:?}");
        for target in [
            "aarch64-apple-darwin",
            "aarch64-unknown-linux-gnu",
            "x86_64-unknown-linux-gnu",
        ] {
            let o = build(&p, &[profile, "--emit=obj", &format!("--target={target}")]);
            assert!(o.status.success(), "{target}: {o:?}");
            let asm = assembly(&p);
            assert!(
                !asm.contains("__atomic") && !asm.contains("__aarch64_"),
                "{target} {asm}"
            );
            if target.starts_with("aarch64") {
                assert!(
                    (asm.contains("ldaxr") && asm.contains("stlxr"))
                        || (asm.contains("ldadd") && asm.contains("casal")),
                    "{asm}"
                );
                assert!(
                    asm.lines().any(|l| l
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .windows(2)
                        .any(|w| w == ["dsb", "sy"])),
                    "{target}: {asm}"
                );
            } else {
                assert!(
                    asm.contains("mfence") && asm.contains("xadd") && asm.contains("cmpxchg"),
                    "{asm}"
                );
            }
        }
    }
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn full_atomic_ordering_matrix() {
    let p = dir("orders");
    let orders = ["Relaxed", "Acquire", "Release", "AcqRel", "SeqCst"];
    for width in [32, 64] {
        for (index, order) in orders.iter().enumerate() {
            for (op, valid, args) in [
                ("load", matches!(index, 0 | 1 | 4), format!("a,{order}")),
                (
                    "store",
                    matches!(index, 0 | 2 | 4),
                    format!("a,1u{width},{order}"),
                ),
                ("fetch_add", true, format!("a,1u{width},{order}")),
            ] {
                fs::write(p.join("sample.sx"),format!("module sample fn test(){{let a=atomic_u{width}_new(0u{width});atomic_{op}({args});}}" )).unwrap();
                let o = build(&p, &["--dev", "--emit=ir", "--diag=json"]);
                if !valid {
                    assert!(
                        String::from_utf8_lossy(&o.stdout).contains("E0808_INVALID_ATOMIC_ORDER"),
                        "{o:?}"
                    );
                }
                assert_eq!(o.status.success(), valid, "{width} {op} {order}: {o:?}");
            }
            for (failure_index, failure) in orders.iter().enumerate() {
                let valid = match failure_index {
                    0 => true,
                    1 => matches!(index, 1 | 3 | 4),
                    4 => index == 4,
                    _ => false,
                };
                fs::write(p.join("sample.sx"),format!("module sample fn test(){{let a=atomic_u{width}_new(0u{width});atomic_cas(a,0u{width},1u{width},{order},{failure});}}" )).unwrap();
                let o = build(&p, &["--dev", "--emit=ir", "--diag=json"]);
                if !valid {
                    assert!(
                        String::from_utf8_lossy(&o.stdout).contains("E0808_INVALID_ATOMIC_ORDER"),
                        "{o:?}"
                    );
                }
                assert_eq!(
                    o.status.success(),
                    valid,
                    "{width} {order}/{failure}: {o:?}"
                );
            }
        }
    }
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn atomic_copy_and_authority_are_rejected() {
    let p = dir("reject");
    for body in [
        "fn f(copy a:AtomicU64){}",
        "fn f(copy a:AtomicU32){}",
        "fn f(){let r=mmio_region(8u64,8u64,ReadWrite,u64);}",
        "fn f(){mmio_fence();}",
        "fn take(copy a:AtomicU64){} fn f(){let a=atomic_u64_new(0u64);take(a);}",
    ] {
        fs::write(p.join("sample.sx"), format!("module sample {body}")).unwrap();
        let o = build(&p, &["--dev", "--emit=ir", "--diag=json"]);
        assert!(!o.status.success(), "accepted {body}");
        let errors = String::from_utf8_lossy(&o.stdout);
        assert!(
            errors.contains("E0"),
            "expected structured compiler diagnostic: {o:?}"
        );
    }
    fs::remove_dir_all(p).unwrap();
}

#[test]
fn systems_and_attestation() {
    let p = dir("systems");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks");
    // Isolate measurement matching from the signature provider. The benchmark
    // parity suite additionally exercises its real benchmark callback.
    fs::write(p.join("main.c"),r"
#include <stdint.h>
#include <string.h>
extern uint64_t ring_sample(uint32_t);
extern uint32_t sensor_register(uint64_t,uint64_t,uint32_t);
extern uint8_t verify_block(const uint8_t*,uint64_t,const uint8_t*,uint64_t,uint32_t);
extern uint8_t peer_verify_snp_report(const uint8_t*,uint64_t,const uint8_t*,uint64_t,const uint8_t*,uint64_t,uint8_t*,uint64_t);
_Bool silex_verify_p384_raw(const uint8_t*k,uint64_t kl,const uint8_t*m,uint64_t ml,const uint8_t*s,uint64_t sl){
 return kl==1 && ml==0x2a0 && sl==96;
}
int main(void){
 uint64_t registers=0;
 if(ring_sample(9)!=42 || sensor_register((uintptr_t)&registers,8,123)!=123 || registers!=(123ULL<<32))return 1;
 uint8_t bytes[41]={0},*h=bytes+1,digest[32]={1};
 h[0]=87;h[1]=65;h[2]=76;h[3]=49;h[4]=3;h[7]=1;h[8]=1;
 if(verify_block(h,40,digest,32,0x01000003)!=1)return 2;
 if(verify_block(h,39,digest,32,0x01000003)||verify_block(h,40,digest,31,0x01000003)||verify_block(h,40,digest,32,3))return 3;
 digest[31]=1;
 if(verify_block(h,40,digest,32,0x01000003))return 4;
 uint8_t report[1184]={2},allowed[48]={7},key[1]={1},out[64]={0};
 report[0x34]=1;report[0x90]=7;report[0x50]=9;
 if(peer_verify_snp_report(report,1184,allowed,48,key,1,out,64)!=0||out[0]!=9)return 5;
 uint8_t many[144]={0};
 many[96]=7;
 if(peer_verify_snp_report(report,1184,many,144,key,1,out,64)!=0)return 7;
 many[0]=7;
 if(peer_verify_snp_report(report,1184,many,144,key,1,out,64)!=0)return 8;
 allowed[47]=1;
 if(peer_verify_snp_report(report,1184,allowed,48,key,1,out,64)!=9)return 6;
 return 0;
}
").unwrap();
    for profile in ["--dev", "--release"] {
        for (path, name) in [
            ("systems", "systems"),
            ("dynamo-confidential/silex", "dynamo_confidential"),
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_silexc"))
                .args(["build", profile, "--emit=lib", "--name", name, "--out"])
                .arg(&p)
                .arg(root.join(path))
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
        }
        let symbols = Command::new("nm")
            .current_dir(&p)
            .args(["-u", "libdynamo_confidential.a"])
            .output()
            .unwrap();
        assert!(symbols.status.success());
        let imports = String::from_utf8(symbols.stdout).unwrap();
        assert!(
            imports.contains("silex_verify_p384_raw") && !imports.contains("silex_ct_eq_bytes"),
            "{imports}"
        );
        let cc = Command::new("clang")
            .current_dir(&p)
            .args([
                "main.c",
                "libsystems.a",
                "libdynamo_confidential.a",
                "-o",
                "run",
            ])
            .output()
            .unwrap();
        assert!(cc.status.success(), "{cc:?}");
        let result = Command::new(p.join("run")).output().unwrap();
        assert!(result.status.success(), "{profile} {result:?}");
    }
    fs::remove_dir_all(p).unwrap();
}

#[test]
fn invalid_layout_attributes_and_generic_ffi() {
    let p = dir("layout");
    for (body, code) in [
        ("@align(64) linear enum Token { Live(u64), Used }", "E0807"),
        ("@repr(C) linear enum E { A, B }", "E0807"),
        ("@align(0) struct S { a:u8 }", "E0807"),
        ("@align(3) struct S { a:u8 }", "E0807"),
        ("@align(8192) struct S { a:u8 }", "E0807"),
        ("@align(no) struct S { a:u8 }", "E0807"),
        ("@align() struct S { a:u8 }", "E0807"),
        ("@align(4) @align(8) struct S { a:u8 }", "E0807"),
        ("@repr(Rust) struct S { a:u8 }", "E0807"),
        ("@repr(C) @repr(C) struct S { a:u8 }", "E0807"),
        ("export \"C\" fn f[T](let v:T){}", "E0806"),
        ("extern \"C\" {fn f[const N:usize]();}", "E0806"),
    ] {
        fs::write(p.join("sample.sx"), format!("module sample {body}")).unwrap();
        let result = build(&p, &["--diag=json"]);
        assert!(
            !result.status.success() && String::from_utf8_lossy(&result.stdout).contains(code),
            "{body}: {result:?}"
        );
    }
    fs::remove_dir_all(p).unwrap();
}

#[test]
fn audit_cli_layout_and_sim() {
    let p = dir("audit");
    let file = p.join("sample.sx");
    fs::write(&file, "module sample @repr(C) struct S{pub a:u64}").unwrap();
    let ast = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&p)
        .args(["parse", "sample.sx", "--ast=json"])
        .output()
        .unwrap();
    assert!(ast.status.success());
    let json = String::from_utf8(ast.stdout).unwrap().replace(' ', "");
    assert!(
        !json.contains("\"alignment\":") || json.contains("\"alignment\":null"),
        "{json}"
    );
    fs::write(&file, "module sample fn sim_test_bad[const N:usize](){}").unwrap();
    let sim = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&p)
        .args(["test", "sample.sx", "--gpu=sim"])
        .output()
        .unwrap();
    assert!(
        !sim.status.success()
            && String::from_utf8_lossy(&sim.stderr).contains("sim_test_ cannot be generic"),
        "{sim:?}"
    );
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn audit_const_header() {
    let p = dir("audit-header");
    for extra in [
        "",
        "struct Other[const N:usize]{x:[u8;N]} fn g(let x:Other[3]){}",
    ] {
        fs::write(
            p.join("sample.sx"),
            format!(
                r#"module sample {extra}
        @repr(C) pub struct _packet[const N:usize]{{pub data:[u8;N]}}
        export "C" fn read_packet(let p:_packet[16])->u8{{p.data[0]}}"#
            ),
        )
        .unwrap();
        let o = build(&p, &["--emit=header", "--out", "."]);
        assert!(o.status.success(), "{o:?}");
        let h = fs::read_to_string(p.join("sample.h")).unwrap();
        assert!(h.contains("silex_const_n16_5f7061636b6574"), "{h}");
        assert!(
            Command::new("clang")
                .current_dir(&p)
                .args(["-fsyntax-only", "-std=c11", "sample.h"])
                .status()
                .unwrap()
                .success()
        );
    }
    fs::remove_dir_all(p).unwrap();
}

#[test]
fn audit_c_padding_is_initialized() {
    let p = dir("padding");
    fs::write(
        p.join("sample.sx"),
        r#"module sample
        @repr(C) @align(32) pub struct Record {pub tag:u8,pub word:u64}
        export "C" fn fill_record(inout r:Record){r=Record{tag:3u8,word:7u64};}"#,
    )
    .unwrap();
    fs::write(
        p.join("main.c"),
        r#"#include "sample.h"
#include <string.h>
int main(void){
    Record r;
    memset(&r, 0xa5, sizeof r);
    fill_record(&r);
    if (sizeof r != 32 || r.tag != 3 || r.word != 7) return 1;
    const unsigned char *bytes = (const unsigned char *)&r;
    for (int i=1; i<32; i++)
        if ((i<8 || i>=16) && bytes[i]) return 2;
    return 0;
}"#,
    )
    .unwrap();
    for profile in ["--dev", "--release"] {
        let o = build(&p, &[profile, "--emit=lib,header", "--out", "."]);
        assert!(o.status.success(), "{o:?}");
        let cc = Command::new("clang")
            .current_dir(&p)
            .args(["-std=c11", "main.c", "libsample.a", "-o", "run"])
            .output()
            .unwrap();
        assert!(cc.status.success(), "{cc:?}");
        assert!(Command::new(p.join("run")).status().unwrap().success());
    }
    fs::remove_dir_all(p).unwrap();
}
