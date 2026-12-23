#![forbid(unsafe_code)]
use std::{fs, path::PathBuf, process::Command};

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "silex-m35-{}-{:?}",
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
const SOURCE: &str = r#"module m
import core.dma_ring { DmaRingProducer,DmaRingConsumer,dma_ring_init_header,dma_ring_producer_init,dma_ring_consumer_init,DMA_RING_ERR_INVALID,DMA_RING_ERR_CORRUPT_PEER }
@repr(C) struct Desc { pub x:u32, pub y:[u16;2] }
export "C" fn pod(inout d:MutSlice[u8]@dma_shared,let o:usize)->u32{
 dma_write_pod[Desc](inout d,o,Desc{x:17u32,y:[5u16,6u16]});
 let v=dma_read_pod[Desc](d,o);
 dma_write_pod[[u16;2]](inout d,o,v.y);
 let a=dma_read_pod[[u16;2]](d,o);
 dma_write_pod[[u8;2]](inout d,o,[1u8,2u8]);
 let b=dma_read_pod[[u8;2]](d,o);
 dma_write_pod[u64](inout d,8,42u64);
 v.x+(a[1] as u32)+(b[1] as u32)+(dma_read_pod[u64](d,8) as u32)
}
fn push(inout p:DmaRingProducer[u32,2],inout d:MutSlice[u8]@dma_shared,copy x:u32)->u32{
 match (inout p).push(inout d,x){Result::Ok(b)=>if b{1u32}else{0u32},Result::Err(e)=>e}
}
fn pop(inout c:DmaRingConsumer[u32,2],inout d:MutSlice[u8]@dma_shared)->u32{
 match (inout c).pop(inout d){Result::Ok(o)=>match o{Option::Some(x)=>x,Option::None=>0u32},Result::Err(e)=>e}
}
export "C" fn run(inout d:MutSlice[u8]@dma_shared,inout h:MutSlice[u8]@dma_shared)->u32{
 let start=4294967293u32;
 let short=dma_ring_init_header(inout h, start);
 let small=dma_ring_producer_init[u32,2](h,start);
 match sink small{Result::Ok(x)=>{(sink x).close();trap();},Result::Err(e)=>{if e!=DMA_RING_ERR_INVALID {trap();}}};
 let r=dma_ring_init_header(inout d,start);
 let wrong=dma_ring_consumer_init[u32,2](d,0u32);
 match sink wrong{Result::Ok(x)=>{(sink x).close();trap();},Result::Err(e)=>{if e!=DMA_RING_ERR_INVALID {trap();}}};
 let rp=dma_ring_producer_init[u32,2](d,start);
 var p=match sink rp{Result::Ok(x)=>sink x,Result::Err(e)=>return e};
 let rc=dma_ring_consumer_init[u32,2](d,start);
 var c=match sink rc{Result::Ok(x)=>sink x,Result::Err(e)=>trap()};
 // The second window contains only the header. Any slot access traps.
 dma_atomic_store_u32(inout h,0,71u32,Release);
 if pop(inout c,inout h)!=0u32 || dma_atomic_load_u32(h,0,Acquire)!=71u32 {trap();}
 dma_atomic_store_u32(inout h,0,start,Release);
 if push(inout p,inout d,11u32)!=1u32 || push(inout p,inout d,12u32)!=1u32 {trap();}
 if push(inout p,inout h,99u32)!=0u32 {trap();}
 if dma_atomic_load_u32(h,0,Acquire)!=start || dma_atomic_load_u32(h,4,Acquire)!=start {trap();}
 if pop(inout c,inout d)!=11u32 || pop(inout c,inout d)!=12u32 {trap();}
 if push(inout p,inout d,13u32)!=1u32 || pop(inout c,inout d)!=13u32 {trap();}
 if push(inout p,inout h,14u32)!=DMA_RING_ERR_CORRUPT_PEER || pop(inout c,inout h)!=DMA_RING_ERR_CORRUPT_PEER {trap();}
 if push(inout p,inout d,15u32)!=1u32 || pop(inout c,inout d)!=15u32 {trap();}
 (sink p).close();
 (sink c).close();
 0u32
}
"#;
const PROBE: &str = r"#include <stdint.h>
#include <stddef.h>
extern uint32_t aligned_slot(void*,size_t);
extern uint32_t capacity(void*,size_t);
extern uint32_t run(void*,size_t,void*,size_t);
extern void limits(void*,size_t);
extern uint32_t pod(void*,size_t,size_t);
int main(int argc,char **argv){
 uint64_t d[2]={0};uint32_t h[2]={UINT32_MAX-2,UINT32_MAX-2};
 if(argc>1){
 switch(argv[1][0]){
 case 's':{uint64_t buf[4]={0};aligned_slot((char*)buf+4,24);break;}
 case 'c':capacity(d,16);break;
 case 'a':pod((char*)d+1,16,0);break;
 case 'b':pod(d,7,0);break;
 case 'n':pod(NULL,0,0);break;
 case 'o':pod(d,16,SIZE_MAX-3);break;
 case 'e':pod(d,16,16);break;
 }
 return 0;}
 if(pod(d,16,0)!=67)return 1;
 static uint64_t big[16385];
 limits(big,sizeof big);
 if(run(d,16,h,8)||d[0]!=0x100000001ULL||h[0]!=UINT32_MAX-2||h[1]!=h[0])return 2;
 return 0;
}
";

#[test]
fn runtime() {
    use std::os::unix::process::ExitStatusExt;
    let f = Fixture::new();
    fs::write(f.0.join("test.c"), PROBE).unwrap();
    for mode in ["--dev", "--release"] {
        // This tests overflow of N * sizeof(T) without allocating the array.
        let src = String::from(SOURCE)
            + r#"export "C" fn limits(inout big:MutSlice[u8]@dma_shared){
 let start=0u32;
 dma_ring_init_header(inout big,start);
 let bad=dma_ring_consumer_init[u16,3](big,start);
 match sink bad{Result::Ok(x)=>{(sink x).close();trap();},Result::Err(e)=>{if e!=DMA_RING_ERR_INVALID {trap();}}};
 let tiny=dma_ring_consumer_init[u32,1](big,start);
 match sink tiny{Result::Ok(x)=>{(sink x).close();trap();},Result::Err(e)=>{if e!=DMA_RING_ERR_INVALID {trap();}}};
 let large=dma_ring_consumer_init[u8,131072](big,start);
 match sink large{Result::Ok(x)=>{(sink x).close();trap();},Result::Err(e)=>{if e!=DMA_RING_ERR_INVALID {trap();}}};
}
export "C" fn aligned_slot(let d:Slice[u8]@dma_shared)->u32{
 let rp=dma_ring_producer_init[u64,2](d,0u32);
 match sink rp{Result::Ok(x)=>{(sink x).close();0u32},Result::Err(e)=>e}
}
export "C" fn capacity(let d:Slice[u8]@dma_shared)->u32{
 let rp=dma_ring_producer_init[[[u64;16777216];16777216],65536](d,0u32);
 match sink rp{Result::Ok(x)=>{(sink x).close();0u32},Result::Err(e)=>e}
}
"#;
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
        assert!(Command::new(&probe).status().unwrap().success(), "{mode}");
        for case in [
            "address", "bounds", "null", "overflow", "end", "slot", "capacity",
        ] {
            let status = Command::new(&probe).arg(case).status().unwrap();
            assert!(
                matches!(status.signal(), Some(4..=6)),
                "{case} {mode} {status}"
            );
        }
    }
}

// The ABI rejects wrapping windows before the POD access. Check both
// unsigned wrap branches in the first descriptor transfer itself.
fn assert_wrap_guards(ir: &str, word: &str) {
    let pod = ir
        .split_once(" @pod(")
        .unwrap()
        .1
        .split_once("store volatile")
        .unwrap()
        .0;
    let lines: Vec<_> = pod.lines().map(str::trim).collect();
    let mut guards = vec![];
    for group in lines.windows(5) {
        let Some((sum, operands)) = group[0].split_once(&format!(" = add {word} ")) else {
            continue;
        };
        let (base, delta) = operands.split_once(", ").unwrap();
        if group[1].ends_with(&format!(" = icmp ult {word} {sum}, {base}")) {
            assert!(group[4].contains(", label %trap,"));
            guards.push((sum, base, delta));
        }
    }
    assert_eq!(guards.len(), 2, "{pod}");
    assert_eq!(guards[1].1, guards[0].0);
    assert!(pod.contains(&format!("{} = add {word} 0, 7\n", guards[1].2)));
}

#[test]
fn targets() {
    let f = Fixture::new();
    for target in silex_ast::TargetLayout::TARGETS {
        if target.starts_with("wasm") {
            continue;
        }
        let rv = target.starts_with("riscv");
        let native = !rv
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
            SOURCE,
            &[
                "build",
                "--release",
                "--freestanding",
                "--target",
                target,
                if native {
                    "--emit=obj,lib,llvm-ir,mlir"
                } else {
                    "--emit=llvm-ir,mlir"
                },
            ],
            None,
        );
        let ir = fs::read_to_string(f.0.join("m.ll")).unwrap();
        let small = rv || target.starts_with("thumb");
        assert_wrap_guards(&ir, if small { "i32" } else { "i64" });
        for bits in [8, 16, 32, 64] {
            for op in ["load", "store"] {
                assert_eq!(
                    ir.contains(&format!("{op} volatile i{bits}")),
                    bits != 64 || !small,
                    "{target} {bits}"
                );
            }
        }
        let (barrier, load, store) = if rv {
            ("fence", "lhu", "sh")
        } else if target.starts_with("x86") {
            ("mfence", "movzwl", "movw")
        } else {
            ("dsb", "ldrh", "strh")
        };
        for op in ["load volatile i32", "store volatile i32"] {
            let body = ir
                .split("define ")
                .find(|s| s.contains(op) && s.contains("load atomic volatile i32"))
                .unwrap();
            let (before, after) = body.split_once(op).unwrap();
            assert!(
                before.matches("load atomic volatile").count() == 1
                    && before
                        .split_once(" acquire,")
                        .is_some_and(|(_, s)| s.contains(barrier))
                    && after.split_once(barrier).is_some_and(|(_, s)| s
                        .contains("store atomic volatile")
                        && s.contains(" release,")),
                "{target} {body}"
            );
        }
        if !native {
            assert!(
                cfg!(target_os = "macos") && std::env::var("CI").is_err(),
                "clang lacks object support for {target}"
            );
            eprintln!("clang lacks object support for {target}");
            continue;
        }
        let sibling = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .find_map(|dir| dir.join("clang").canonicalize().ok())
            .map(|clang| clang.with_file_name("llvm-objdump"));
        let asm = [
            "llvm-objdump",
            "llvm-objdump-20",
            "llvm-objdump-19",
            "llvm-objdump-18",
        ]
        .into_iter()
        .map(PathBuf::from)
        .chain(sibling)
        .chain([PathBuf::from("objdump")])
        .find_map(|tool| {
            Command::new(tool)
                .current_dir(&f.0)
                .args(["-d", "m.o"])
                .output()
                .ok()
                .filter(|o| o.status.success())
        })
        .unwrap_or_else(|| panic!("no working disassembler for {target}"));
        let text = String::from_utf8(asm.stdout).unwrap();
        // The slot access must occur between two full peer barriers.
        // Check the last word transfer in each such interval to exclude
        // the earlier load of the private cursor.
        let mut reads = false;
        let mut writes = false;
        for function in text.split("\n\n") {
            let mut fenced = false;
            let mut transfer = None;
            for line in function.lines() {
                let mut words = line.split_whitespace();
                if words.clone().any(|w| w == barrier) {
                    if fenced {
                        reads |= transfer == Some(false);
                        writes |= transfer == Some(true);
                    }
                    fenced = true;
                    transfer = None;
                } else if fenced {
                    while let Some(op) = words.next() {
                        match op {
                            "movl" => {
                                transfer = Some(words.next().is_some_and(|w| w.starts_with('%')));
                                break;
                            }
                            "lw" | "ldr" | "ldr.w" => {
                                transfer = Some(false);
                                break;
                            }
                            "sw" | "str" | "str.w" => {
                                transfer = Some(true);
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        assert!(
            reads && writes,
            "missing fenced slot transfers for {target}"
        );
        for op in [barrier, load, store] {
            assert!(
                text.split_whitespace()
                    .any(|w| w == op || w.strip_suffix(".w") == Some(op)),
                "{target} {op}\n{text}"
            );
        }
    }
}

#[test]
fn invalid_descriptors() {
    let f = Fixture::new();
    for (decl, ty, code) in [
        ("@repr(C) linear struct X{pub v:u32}", "X", "E0602"),
        ("@scoped struct X{buf:MutSlice[u8]}", "X", "E0602"),
        ("", "cap Net", "E0602"),
        ("@repr(C) @align(8) struct X{pub v:u32}", "X", "E0602"),
        ("type R=u32 where self>0u32;", "[R;2]", "E0703"),
        ("", "usize", "E0602"),
        ("", "isize", "E0602"),
        ("", "bool", "E0602"),
        ("", "Option[u32]", "E0602"),
        ("", "Result[u32,u32]", "E0602"),
        ("", "[u8;0]", "E0602"),
        ("", "AtomicU32", "E0602"),
        ("", "MmioRegion", "E0602"),
        ("", "Slice[u8]", "E0602"),
        ("@repr(C) struct X{}", "X", "E0602"),
        ("enum X{A,B}", "X", "E0602"),
        ("struct X{pub v:u32}", "X", "E0602"),
        ("@repr(C) struct X{pub a:u8,pub b:u32}", "X", "E0602"),
        ("@repr(C) struct X{pub a:u32,pub b:u8}", "X", "E0602"),
        (
            "@repr(C) struct X[T]{pub a:T,pub b:u32}",
            "[X[u8];2]",
            "E0602",
        ),
        ("@repr(C) struct X{pub a:u32@enclave}", "X", "E0401"),
        ("@repr(C) struct X{pub a:u32@dma_shared}", "X", "E0401"),
        (
            "type R=u32 where self>0u32; @repr(C) struct X{pub a:R}",
            "X",
            "E0703",
        ),
        ("type R=u32 where self>0u32;", "R", "E0703"),
    ] {
        f.compile(
            &format!(
                "module m {decl} fn f(let d:Slice[u8]@dma_shared){{let x=dma_read_pod[{ty}](d,0);}}"
            ),
            &["check"],
            Some(code),
        );
    }
}

#[test]
fn isolation() {
    let f = Fixture::new();
    for val in [
        "dma_read_pod[u32](d,0)",
        "{let o:Option[u32]=Option::Some(dma_read_pod[u32](d,0));match o{Option::Some(x)=>x,Option::None=>0u32}}",
        "{let r:Result[u32,u32]=Result::Ok(dma_read_pod[u32](d,0));match r{Result::Ok(x)=>x,Result::Err(e)=>0u32}}",
        "dma_read_u32(d,0)",
        "dma_read_u64(d,0) as u32",
        "{let a=dma_read_pod[X](d,0);let b=a; b.v}",
    ] {
        f.compile(&format!("module m @repr(C) struct X{{pub v:u32}} fn f(let d:Slice[u8]@dma_shared)->u32@enclave{{{val}}}"),&["check"],Some("E0401"));
    }
    f.compile(
        &SOURCE.split("export \"C\" fn run").next().unwrap().replace(
            "Consumer[u32,2],inout d:MutSlice[u8]@dma_shared)->u32",
            "Consumer[u32,2],inout d:MutSlice[u8]@dma_shared)->u32@enclave",
        ),
        &["check"],
        Some("E0401"),
    );
    for (src, code) in [
        (
            "fn f(inout d:MutSlice[u8]@dma_shared,let v:u32@enclave){dma_write_pod[u32](inout d,0,v);}",
            "E0401",
        ),
        (
            "fn read[T](let d:Slice[u8]@dma_shared)->T{dma_read_pod[T](d,0)} fn f(let d:Slice[u8]@dma_shared){let v=read[bool](d);}",
            "E0602",
        ),
        (
            "@repr(C) struct X[T]{pub a:T} type R=u32 where self>0u32; fn f(let d:Slice[u8]@dma_shared){let v=dma_read_pod[X[R]](d,0);}",
            "E0703",
        ),
        (
            "fn f(inout d:MutSlice[u8]@dma_shared){dma_write_pod[bool](inout d,0,true);}",
            "E0602",
        ),
        ("fn f(let d:Slice[u8]){dma_read_pod[u32](d,0);}", "E0401"),
        (
            "fn f(let d:Slice[u8]@dma_shared)->Slice[u8]@dma_shared{d}",
            "E0414",
        ),
        ("fn f(let d:Slice[u8]@dma_shared){let e=d;}", "E0414"),
        (
            "fn f(let d:Slice[u8]@dma_shared){let e=Option::Some(d);}",
            "E0414",
        ),
        (
            "fn g(let s:Slice[u8]@dma_shared){} fn f(let d:Slice[u8]@dma_shared){g({d});}",
            "E0414",
        ),
        (
            "fn g(let s:Slice[u8]@dma_shared){} fn f(let d:Slice[u8]@dma_shared,let b:bool){g(if b{d}else{d});}",
            "E0414",
        ),
        (
            "fn g(inout a:MutSlice[u8]@dma_shared,let b:Slice[u8]@dma_shared){} fn f(inout d:MutSlice[u8]@dma_shared){g(inout d,d);}",
            "E0203",
        ),
        (
            "fn fill(inout x:u32,let d:Slice[u8]@dma_shared){x=dma_read_pod[u32](d,0);} fn f(let d:Slice[u8]@dma_shared)->u32@enclave{var x=0u32;fill(inout x,d);x}",
            "E0401",
        ),
        (
            "fn f(let d:Slice[u8]@dma_shared)->Result[u32,u32]@enclave{let r:Result[u32,u32]=Result::Ok(dma_read_pod[u32](d,0));let v=r?;Result::Ok(v)}",
            "E0401",
        ),
        (
            "import core.dma_ring {DmaRingProducer} fn f(inout p:DmaRingProducer[u32,2],inout d:MutSlice[u8]@dma_shared,let x:u32@enclave){(inout p).push(inout d,x);}",
            "E0401",
        ),
        ("fn f(let d:Slice[u8]@dma_shared){d[0];}", "E0414"),
        ("fn f(let d:Slice[u8]@dma_shared){d[0..1];}", "E0414"),
        (
            "struct X{v:Slice[u8]@dma_shared} fn f(let d:Slice[u8]@dma_shared){let x=X{v:d};}",
            "E0414",
        ),
    ] {
        f.compile(&format!("module m {src}"), &["check"], Some(code));
    }
    for (close, code) in [
        ("", "E0301"),
        ("(sink p).close();(sink p).close();", "E0302"),
    ] {
        f.compile(
            &SOURCE.replace("(sink p).close();", close),
            &["check"],
            Some(code),
        );
    }
    for target in ["wasm32-unknown-unknown", "wasm32-wasip1"] {
        for op in [
            "dma_read_pod[u32](d,0)",
            "dma_write_pod[u32](inout d,0,1u32)",
        ] {
            f.compile(
                &format!("module m fn f(inout d:MutSlice[u8]@dma_shared){{{op};}}"),
                &["check", "--target", target],
                Some("E0604"),
            );
        }
    }
}

#[test]
fn declared_dma_space() {
    let f = Fixture::new();
    for space in ["@host", "@enclave"] {
        for (mode, ty, arg) in [("let", "Slice", "d"), ("inout", "MutSlice", "inout d")] {
            f.compile(&format!("module m fn g[T]({mode} s:{ty}[T]{space}){{}} fn f({mode} d:{ty}[u8]@dma_shared){{g({arg});}}"), &["check"], Some("E0414_DMA_DIRECT_ACCESS"));
        }
    }
}

#[test]
fn init_requires_pod() {
    Fixture::new().compile("module m import core.dma_ring {dma_ring_producer_init} fn f(let d:Slice[u8]@dma_shared){let r=dma_ring_producer_init[bool,2](d,0u32);match sink r{Result::Ok(p)=>(sink p).close(),Result::Err(e)=>{}};}", &["check"], Some("E0602_REPR_C_PADDING"));
}

#[test]
fn discarded_descriptor_keeps_volatile_read_without_stack_copy() {
    let f = Fixture::new();
    f.compile(
        r#"module m export "C" fn discard(let d:Slice[u8]@dma_shared){dma_read_pod[[u32;1024]](d,0);}"#,
        &["build", "--release", "--emit=llvm-ir"],
        None,
    );
    let ir = fs::read_to_string(f.0.join("m.ll")).unwrap();
    let body = ir
        .split_once(" @discard(")
        .unwrap()
        .1
        .split_once("\n}")
        .unwrap()
        .0;
    assert!(body.contains("load volatile i32"), "{body}");
    assert!(
        !body
            .lines()
            .any(|line| line.contains("alloca") && line.contains("4096")),
        "{body}"
    );
}
