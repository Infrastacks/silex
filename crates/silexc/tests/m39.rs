#![forbid(unsafe_code)]
use std::{fmt::Write, fs, path::PathBuf, process::Command};

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "silex-m39-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn compile(&self, src: &str, args: &[&str], err: Option<&str>) {
        fs::write(self.0.join("m.sx"), src).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&self.0)
            .args(args)
            .args(["m.sx", "--diag=json"])
            .output()
            .unwrap();
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.success(), err.is_none(), "{args:?} {src} {msg}");
        if let Some(code) = err {
            assert!(msg.contains(code), "{code} {src} {msg}");
        }
    }
}
const OPS: &str = r#"module m
export "C" fn add32(inout d:MutSlice[u8]@dma_shared,let off:usize)->u32{
 dma_atomic_fetch_add_u32(inout d,off,2u32,AcqRel)
}
export "C" fn cas32(inout d:MutSlice[u8]@dma_shared,let off:usize)->u32{
 dma_atomic_cas_u32(inout d,off,1u32,7u32,Release,Relaxed)
}
"#;
const WIDE: &str = r#"
export "C" fn add64(inout d:MutSlice[u8]@dma_shared,let off:usize)->u64{
 dma_atomic_fetch_add_u64(inout d,off,2u64,SeqCst)
}
export "C" fn cas64(inout d:MutSlice[u8]@dma_shared,let off:usize)->u64{
 dma_atomic_cas_u64(inout d,off,1u64,7u64,AcqRel,Acquire)
}
"#;
#[test]
fn orders() {
    let f = Fixture::new();
    let mut src = String::from("module m\n");
    let add_orders = [
        ("Relaxed", "monotonic"),
        ("Acquire", "acquire"),
        ("Release", "release"),
        ("AcqRel", "acq_rel"),
        ("SeqCst", "seq_cst"),
    ];
    for (idx, (sx, _)) in add_orders.iter().enumerate() {
        for bits in [32, 64] {
            let _ = writeln!(
                src,
                "export \"C\" fn add_{bits}_{idx}(inout d:MutSlice[u8]@dma_shared)->u{bits}{{dma_atomic_fetch_add_u{bits}(inout d,0,1u{bits},{sx})}}"
            );
        }
    }
    let cas_pairs = [
        ("Relaxed", "Relaxed", "monotonic monotonic"),
        ("Acquire", "Relaxed", "acquire monotonic"),
        ("Acquire", "Acquire", "acquire acquire"),
        ("Release", "Relaxed", "release monotonic"),
        ("AcqRel", "Relaxed", "acq_rel monotonic"),
        ("AcqRel", "Acquire", "acq_rel acquire"),
        ("SeqCst", "Relaxed", "seq_cst monotonic"),
        ("SeqCst", "Acquire", "seq_cst acquire"),
        ("SeqCst", "SeqCst", "seq_cst seq_cst"),
    ];
    for (idx, (succ, fail, _)) in cas_pairs.iter().enumerate() {
        for bits in [32, 64] {
            let _ = writeln!(
                src,
                "export \"C\" fn cas_{bits}_{idx}(inout d:MutSlice[u8]@dma_shared)->u{bits}{{dma_atomic_cas_u{bits}(inout d,0,1u{bits},2u{bits},{succ},{fail})}}"
            );
        }
    }
    f.compile(&src, &["build", "--release", "--emit=llvm-ir"], None);
    let ir = fs::read_to_string(f.0.join("m.ll")).unwrap();
    for (_, ll) in add_orders {
        for bits in [32, 64] {
            assert!(
                ir.lines().any(|l| l.contains(" = atomicrmw volatile add ptr %")
                    && l.contains(&format!(", i{bits} %"))
                    && l.ends_with(&format!(" {ll}, align {}", bits / 8))),
                "missing add i{bits} {ll}"
            );
        }
    }
    for (_, _, ll) in cas_pairs {
        for bits in [32, 64] {
            assert!(
                ir.lines().any(|l| l.contains(" = cmpxchg volatile ptr %")
                    && l.matches(&format!(", i{bits} %")).count() == 2
                    && l.ends_with(&format!(" {ll}, align {}", bits / 8))),
                "missing cas i{bits} {ll}"
            );
        }
    }
}
const RING: &str = r#"module m
import core.dma_ring { dma_ring64_init_header,dma_ring64_producer_init,dma_ring64_consumer_init,DMA_RING_ERR_INVALID,DMA_RING_ERR_CORRUPT_PEER }
@repr(C) @align(128) pub struct Wide { pub data:[u32;32] }
export "C" fn init(inout d:MutSlice[u8]@dma_shared)->u32{
 match dma_ring64_init_header(inout d,4294967295u32){Result::Ok(_)=>0u32,Result::Err(e)=>e}
}
export "C" fn pinit(let d:Slice[u8]@dma_shared)->u32{
 let r=dma_ring64_producer_init[u32,2](d,0u32);
 match sink r{Result::Ok(p)=>{(sink p).close();0u32},Result::Err(e)=>e}
}
export "C" fn cinit(let d:Slice[u8]@dma_shared)->u32{
 let r=dma_ring64_consumer_init[u32,2](d,0u32);
 match sink r{Result::Ok(c)=>{(sink c).close();0u32},Result::Err(e)=>e}
}
export "C" fn run(inout d:MutSlice[u8]@dma_shared)->u32{
 let start=4294967295u32;
 let bad=dma_ring64_producer_init[Wide,2](d,start);
 match sink bad{Result::Ok(x)=>{(sink x).close();trap();},Result::Err(e)=>{if e!=DMA_RING_ERR_INVALID {trap();}}};
 let invalid=dma_ring64_consumer_init[u32,3](d,start);
 match sink invalid{Result::Ok(x)=>{(sink x).close();trap();},Result::Err(e)=>{if e!=DMA_RING_ERR_INVALID {trap();}}};
 let rp=dma_ring64_producer_init[u32,2](d,start);
 var p=match sink rp{Result::Ok(x)=>sink x,Result::Err(e)=>return e};
 let rc=dma_ring64_consumer_init[u32,2](d,start);
 var c=match sink rc{Result::Ok(x)=>sink x,Result::Err(e)=>trap()};
 var i=11u32;
 while i<17u32 {
  match (inout c).pop(inout d){Result::Ok(o)=>match o{Option::Some(x)=>trap(),Option::None=>()},Result::Err(e)=>trap()};
  var j=i;
  while j<i+2u32 {
   match (inout p).push(inout d,j){Result::Ok(b)=>{if !b {trap();}},Result::Err(e)=>trap()};
   j=j+1u32;
  }
  match (inout p).push(inout d,99u32){Result::Ok(b)=>{if b {trap();}},Result::Err(e)=>trap()};
  while i<j {
   match (inout c).pop(inout d){Result::Ok(o)=>match o{Option::Some(x)=>{if x!=i {trap();}},Option::None=>trap()},Result::Err(e)=>trap()};
   i=i+1u32;
  }
 }
 dma_atomic_store_u32(inout d,64,1u32,Release);
 match (inout p).push(inout d,99u32){Result::Ok(b)=>trap(),Result::Err(e)=>{if e!=DMA_RING_ERR_CORRUPT_PEER {trap();}}};
 dma_atomic_store_u32(inout d,0,8u32,Release);
 match (inout c).pop(inout d){Result::Ok(o)=>trap(),Result::Err(e)=>{if e!=DMA_RING_ERR_CORRUPT_PEER {trap();}}};
 (sink p).close();
 (sink c).close();
 0u32
}
"#;
const PROBE: &str = r"#include <stdint.h>
#include <stddef.h>
extern uint32_t init(void*,size_t),pinit(void*,size_t),cinit(void*,size_t),run(void*,size_t);
extern uint32_t add32(void*,size_t,size_t),cas32(void*,size_t,size_t);
extern uint64_t add64(void*,size_t,size_t),cas64(void*,size_t,size_t);
int main(int argc,char **argv){
 _Alignas(128) uint32_t d[128]={0};
 size_t n=sizeof d;
 if(argc>1){
  switch(argv[1][0]){
   case 'i':init(d+1,n-4);break;
   case 'I':init(d+8,n-32);break;
   case 'p':pinit(d+1,n-4);break;
   case 'P':pinit(d+8,n-32);break;
   case 'c':cinit(d+1,n-4);break;
   case 'C':cinit(d+8,n-32);break;
   case 'b':add64(d+1,n-4,0);break;
   case 'o':cas32(d,n,1);break;
   case 'w':add32(d,n,SIZE_MAX-3);break;
   case 's':cas64(d,7,0);break;
   case 'n':add32(NULL,0,0);break;
  }
  return 0;
 }
 uint32_t x[2]={0,UINT32_MAX};
 uint64_t y[2]={0,UINT64_MAX};
 if(add32(x,8,4)!=UINT32_MAX||cas32(x,8,4)!=1||cas32(x,8,4)!=7||x[1]!=7)return 1;
 if(add64(y,16,8)!=UINT64_MAX||cas64(y,16,8)!=1||cas64(y,16,8)!=7||y[1]!=7)return 2;
 if(init(d,127)!=1||init(d,n)||d[0]!=UINT32_MAX||d[16]!=UINT32_MAX)return 3;
 if(run(d,135)!=1||run(d,n)||d[0]!=8||d[16]!=1||d[32]!=16||d[33]!=15)return 4;
 return 0;
}
";
#[test]
fn runtime() {
    use std::os::unix::process::ExitStatusExt;
    let f = Fixture::new();
    let src = RING.to_owned() + OPS.trim_start_matches("module m") + WIDE;
    fs::write(f.0.join("test.c"), PROBE).unwrap();
    for mode in ["--dev", "--release"] {
        f.compile(&src, &["build", mode, "--emit=obj,lib"], None);
        assert!(
            Command::new("cc")
                .current_dir(&f.0)
                .args(["test.c", "m.o", "-o", "probe"])
                .status()
                .unwrap()
                .success()
        );
        let probe = f.0.join("probe");
        let status = Command::new(&probe).status().unwrap();
        assert!(status.success(), "{mode} {status}");
        for case in [
            "init4", "Init32", "pinit4", "Pinit32", "cinit4", "Cinit32", "base", "offset", "wrap",
            "short", "null",
        ] {
            let status = Command::new(&probe).arg(case).status().unwrap();
            assert!(
                matches!(status.signal(), Some(4..=6)),
                "{case} {mode} {status}"
            );
        }
    }
}
#[test]
fn rejects_invalid_operations() {
    let f = Fixture::new();
    for bits in [32, 64] {
        for call in [
            format!("dma_atomic_fetch_add_u{bits}(inout d,0,1u{bits},Relaxed)"),
            format!("dma_atomic_cas_u{bits}(inout d,0,1u{bits},2u{bits},Acquire,Acquire)"),
        ] {
            let src = format!(
                "module m\nfn f(inout d:MutSlice[u8]@dma_shared)->u{bits}{{let old={call};old}}"
            );
            f.compile(&src.replace("(inout d,", "(d,"), &["check"], Some("E0112"));
            for space in ["host", "gpu", "enclave"] {
                f.compile(&src.replace("dma_shared", space), &["check"], Some("E0401"));
            }
            f.compile(
                &src.replace("{let old", "@enclave{let old"),
                &["check"],
                Some("E0401"),
            );
            for target in silex_ast::TargetLayout::TARGETS {
                if target.starts_with("wasm")
                    || (bits == 64 && (target.starts_with("riscv") || target.starts_with("thumb")))
                {
                    f.compile(&src, &["check", "--target", target], Some("E0604"));
                }
            }
        }
    }
    for pair in [
        "SeqCst,Release",
        "SeqCst,AcqRel",
        "Release,Acquire",
        "Acquire,SeqCst",
        "Relaxed,Acquire",
    ] {
        f.compile(
            &OPS.replace("Release,Relaxed", pair),
            &["check"],
            Some("E0808"),
        );
    }
}
#[test]
fn ring_publication() {
    let f = Fixture::new();
    f.compile(RING, &["build", "--release", "--emit=llvm-ir"], None);
    let ir = fs::read_to_string(f.0.join("m.ll")).unwrap();
    for transfer in ["store volatile i32 ", "load volatile i32,"] {
        let mut methods = ir.split("define ").filter(|body| {
            body.contains(transfer)
                && body.contains("store atomic volatile i32 ")
                && body.contains("load atomic volatile i32, ptr ")
        });
        let body = methods.next().unwrap();
        assert!(methods.next().is_none());
        let (_, after) = body.split_once(" acquire, align 4").unwrap();
        let (_, after) = after.split_once("asm sideeffect").unwrap();
        let (_, after) = after.split_once(transfer).unwrap();
        let (_, after) = after.split_once("asm sideeffect").unwrap();
        let (_, after) = after.split_once("store atomic volatile i32 ").unwrap();
        assert!(after.lines().next().unwrap().ends_with(" release, align 4"));
    }
}
#[test]
fn targets() {
    let f = Fixture::new();
    for target in silex_ast::TargetLayout::TARGETS {
        if target.starts_with("wasm") {
            continue;
        }
        let small = target.starts_with("riscv") || target.starts_with("thumb");
        let src = OPS.to_owned() + if small { "" } else { WIDE };
        // Apple Clang does not always include the RISC-V backend.
        let object = !target.starts_with("riscv")
            || Command::new("clang")
                .args([
                    "--target=riscv32-unknown-none-elf",
                    "-march=rv32imac",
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
        f.compile(
            &src,
            &[
                "build",
                "--release",
                "--freestanding",
                "--target",
                target,
                if object {
                    "--emit=obj,lib,llvm-ir,mlir"
                } else {
                    "--emit=llvm-ir,mlir"
                },
            ],
            None,
        );
        let ir = fs::read_to_string(f.0.join("m.ll")).unwrap();
        if !object {
            // Clang can still assemble IR. Use rust-lld's LTO backend for RV32.
            assert!(
                Command::new("clang")
                    .current_dir(&f.0)
                    .args([
                        "--target=riscv32-unknown-none-elf",
                        "-march=rv32imac",
                        "-emit-llvm",
                        "-c",
                        "-x",
                        "ir",
                        "m.ll",
                        "-o",
                        "m.bc"
                    ])
                    .status()
                    .unwrap()
                    .success()
            );
            let libdir = Command::new("rustc")
                .args(["--print", "target-libdir"])
                .output()
                .unwrap();
            let libdir = PathBuf::from(String::from_utf8(libdir.stdout).unwrap().trim());
            let lld = libdir.parent().unwrap().join("bin/rust-lld");
            assert!(
                Command::new(lld)
                    .current_dir(&f.0)
                    .args(["-flavor", "gnu", "-r", "m.bc", "-o", "m.o"])
                    .status()
                    .unwrap()
                    .success()
            );
            let elf = fs::read(f.0.join("m.o")).unwrap();
            assert_eq!(&elf[..5], b"\x7fELF\x01");
            assert_eq!(&elf[18..20], &[243, 0]); // EM_RISCV
        }
        let mlir = fs::read_to_string(f.0.join("m.mlir")).unwrap();
        for (bits, add, cas) in [
            (32, "acq_rel", "release monotonic"),
            (64, "seq_cst", "acq_rel acquire"),
        ] {
            if small && bits == 64 {
                continue;
            }
            for (op, order, count) in [
                ("atomicrmw volatile add", add, 1),
                ("cmpxchg volatile", cas, 2),
            ] {
                assert!(
                    ir.lines().any(|l| l.contains(&format!(" = {op} ptr %"))
                        && l.matches(&format!(", i{bits} %")).count() == count
                        && l.ends_with(&format!(" {order}, align {}", bits / 8))),
                    "{target} {bits} {op}"
                );
                assert!(mlir.lines().any(|l| l.contains(&format!("llvm.{op} "))
                    && l.ends_with(&format!(
                        " {order} {{alignment = {} : i64}} : !llvm.ptr, i{bits}",
                        bits / 8
                    ))));
            }
            assert!(
                ir.lines()
                    .any(|l| l.contains(&format!("extractvalue {{ i{bits}, i1 }}"))
                        && l.ends_with("pair, 0"))
            );
        }
    }
}
