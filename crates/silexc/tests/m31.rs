#![forbid(unsafe_code)]
use std::{fs, process::Command};
const HOST: &str = silex_ir::HOST;
fn run(src: &str, target: &str, args: &[&str], err: Option<&str>) -> String {
    let dir = std::env::temp_dir().join(format!(
        "m31-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("m.sx"), format!("module m {src}")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_silexc"));
    cmd.current_dir(&dir)
        .args([args[0], "m.sx", "--diag=json"])
        .args(&args[1..]);
    if args[0] != "test" {
        cmd.args(["--target", target]);
    }
    let out = cmd.output().unwrap();
    let msg = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.success(), err.is_none(), "{src} {msg}");
    if let Some(code) = err {
        assert!(msg.contains(code), "{src} {msg}");
    }
    if args.iter().any(|s| s.contains("llvm-ir")) && err.is_none() {
        let mlir = fs::read_to_string(dir.join("m.mlir")).unwrap();
        assert!(
            mlir.contains("llvm.load volatile")
                && mlir.contains("llvm.store volatile")
                && mlir.contains(" atomic acquire")
                && mlir.contains(" atomic release")
        );
    }
    if args.iter().any(|s| s.contains("obj")) && target == HOST {
        fs::write(dir.join("probe.c"),r"#include <stdint.h>
 #include <stddef.h>
 extern uint32_t window32(uint8_t*,size_t,size_t,uint32_t);
 extern uint64_t window64(uint8_t*,size_t,size_t,uint64_t);
 int main(int argc,char **argv){
    uint64_t data[2]={0,0};
    uint8_t *b=(uint8_t*)data;
    if(argc>1){
        switch(argv[1][0]){
        case 'n': window32(NULL,16,0,1);break;
        case 'a': window64(b+1,15,0,1);break;
        case 'o': window32(b,16,1,1);break;
        case 'b': window64(b,15,8,1);break;
        }
        return 0;
    }
    return window32(b,16,4,73)!=73 || window64(b,16,8,UINT64_MAX)!=UINT64_MAX || data[1]!=UINT64_MAX;
 }").unwrap();
        assert!(
            Command::new("cc")
                .current_dir(&dir)
                .args(["probe.c", "m.o", "-o", "probe"])
                .status()
                .unwrap()
                .success()
        );
        let probe = dir.join("probe");
        assert!(Command::new(&probe).status().unwrap().success());
        for case in ["null", "address", "offset", "bounds"] {
            assert!(!Command::new(&probe).arg(case).status().unwrap().success());
        }
    }
    let ll = fs::read_to_string(dir.join("m.ll")).unwrap_or_default();
    fs::remove_dir_all(dir).unwrap();
    ll
}
const NEW: &str = "var c=spsc_channel_new[u32,2](0u32);var s=spsc_split(inout c);";
const QUEUE: &str = r#"
fn take(inout c:SpscConsumer[u32,2])->u32{
 match spsc_pop(inout c){Option::Some(v)=>v,Option::None=>0u32}
}
fn step(inout p:SpscProducer[u32,2],inout c:SpscConsumer[u32,2])->u32{
 if !spsc_push(inout p,9u32){return 99u32;}
 take(inout c)
}
export "C" fn exercise()->u32{
 var q=spsc_channel_new[u32,2](0u32);
 var s=spsc_split(inout q);
 if take(inout s.consumer)!=0u32{return 1u32;}
 if !spsc_push(inout s.producer,1u32)||!spsc_push(inout s.producer,2u32){return 2u32;}
 if spsc_push(inout s.producer,3u32){return 3u32;}
 if take(inout s.consumer)!=1u32{return 4u32;}
 if step(inout s.producer,inout s.consumer)!=2u32{return 5u32;}
 var moved=sink s;
 if take(inout moved.consumer)!=9u32{return 6u32;}
 var again=spsc_split(inout q);
 step(inout again.producer,inout again.consumer)
}"#;
#[test]
fn runtime() {
    let src = format!(
        r#"{QUEUE}
 test "queue"{{
 if exercise()!=9u32{{trap();}}
 let a=atomic_u32_new(2u32);
 if atomic_cas(a,2u32,4u32,SeqCst,Acquire)!=2u32 || atomic_cas(a,2u32,8u32,Acquire,Relaxed)!=4u32 || atomic_load(a,Relaxed)!=4u32{{trap();}}
 }}"#
    );
    run(&src, HOST, &["test"], None);
    run(&src, HOST, &["test", "--release"], None);
}
fn dma(w: u32) -> String {
    format!(
        r#"export "C" fn window{w}(inout b:MutSlice[u8]@dma_shared,let o:usize,let x:u{w})->u{w}{{
 dma_atomic_store_u{w}(inout b,o,x,Release);dma_atomic_load_u{w}(b,o,Acquire)
}}"#
    )
}
#[test]
fn native() {
    for target in silex_ast::TargetLayout::TARGETS {
        let layout = silex_ast::TargetLayout::from_triple(Some(target)).unwrap();
        if layout.is_wasm() {
            continue;
        }
        let mut src = format!("{QUEUE} {}", dma(32));
        if !layout.is_32bit() {
            src.push_str(&dma(64));
        }
        let rv = target.starts_with("riscv");
        let obj = !rv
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
        let ll = run(
            &src,
            target,
            &[
                "build",
                "--release",
                "--freestanding",
                if obj {
                    "--emit=obj,lib,llvm-ir,mlir"
                } else {
                    "--emit=llvm-ir,mlir"
                },
            ],
            None,
        );
        for w in if layout.is_32bit() {
            &[32][..]
        } else {
            &[32, 64]
        } {
            for op in ["load", "store"] {
                assert!(ll.contains(&format!("{op} atomic volatile i{w}")), "{ll}");
            }
        }
        // Internal symbols use declaration order. QUEUE declares take, then step.
        let step = ll
            .lines()
            .find(|l| l.starts_with("define ") && l.contains(" @sx.1("))
            .expect("missing step definition");
        assert!(
            step.contains("(ptr %arg0, ptr %arg1)") && !step.contains("noalias"),
            "{step}"
        );
        assert!(ll.contains(" acquire,") && ll.contains(" release,"));
        if target == HOST {
            run(&src, target, &["build", "--dev", "--emit=obj,lib"], None);
        }
    }
}
fn bad(src: &str, code: &str) {
    run(src, HOST, &["check"], Some(code));
}
#[test]
fn ownership() {
    for (body, code) in [
        ("let a=s.producer;let b=s.producer;", "E0311"),
        ("let a=sink s.consumer;", "E0311"),
        ("let a=sink s;spsc_pop(inout s.consumer);", "E0302"),
        ("both(inout s.producer,inout s.producer);", "E0203"),
        ("c;spsc_pop(inout s.consumer);", "E0204"),
        (
            "let b=spsc_split(inout c);spsc_pop(inout s.consumer);",
            "E0204",
        ),
        (
            "var a=sink s;let b=spsc_split(inout c);spsc_pop(inout a.consumer);",
            "E0204",
        ),
    ] {
        bad(
            &format!(
                "fn both(inout x:SpscProducer[u32,2],inout y:SpscProducer[u32,2]){{}} fn f(){{{NEW}{body}}}"
            ),
            code,
        );
    }
    for chan in ["a", "b"] {
        bad(
            &format!(
                "fn f(let cond:bool){{var a=spsc_channel_new[u32,2](0u32);var b=spsc_channel_new[u32,2](0u32);var s=if cond{{spsc_split(inout a)}}else{{spsc_split(inout b)}};let x=spsc_split(inout {chan});spsc_pop(inout s.consumer);}}"
            ),
            "E0204",
        );
    }
}
#[test]
fn restrictions() {
    for endpoint in ["SpscProducer[u32,2]", "SpscConsumer[u32,2]"] {
        for src in [
            format!("struct X{{p:{endpoint}}}"),
            format!("fn f(inout x:[{endpoint};2]){{}}"),
            format!("fn f(inout x:Option[{endpoint}]){{}}"),
        ] {
            bad(&src, "E0201");
        }
    }
    for (src, code) in [
        (
            "linear struct X{} fn f(inout c:SpscChannel[X,2]){}",
            "E0807",
        ),
        ("fn f(inout c:SpscChannel[cap Net,2]){}", "E0201"),
        (
            "@scoped struct X{b:MutSlice[u8]} fn f(inout c:SpscChannel[X,2]){}",
            "E0201",
        ),
        ("fn f()->SpscProducer[u32,2]{loop{}}", "E0201"),
        ("export \"C\" fn f(inout x:SpscConsumer[u32,2]){}", "E0601"),
        ("fn f(inout x:SpscChannel[u32,2]@dma_shared){}", "E0401"),
        ("fn f(inout x:SpscChannel[u32,2]@enclave){}", "E0401"),
        ("fn f(inout x:AtomicU32@dma_shared){}", "E0401"),
        ("fn f(inout x:SpscChannel[AtomicU32,2]){}", "E0807"),
        ("fn f(inout x:SpscChannel[MmioRegion,2]){}", "E0807"),
        (
            "struct X{v:u32@enclave} fn f(inout x:SpscChannel[X,2]){}",
            "E0807",
        ),
        ("fn f(inout x:SpscChannel[u32,3]){}", "E0202"),
        (
            "fn f(inout x:SpscChannel[[u64;2147483648],2147483648]){}",
            "E0807",
        ),
        (
            "fn f(let b:Slice[u8]@dma_shared){dma_atomic_load_u32(b,0,Release);}",
            "E0808",
        ),
        (
            "fn f(inout b:MutSlice[u8]@dma_shared){dma_atomic_store_u32(inout b,0,0u32,Acquire);}",
            "E0808",
        ),
        (
            "fn f(inout b:MutSlice[u8]@dma_shared,let v:u32@enclave){dma_atomic_store_u32(inout b,0,v,Release);}",
            "E0412",
        ),
        (
            "fn f(inout b:MutSlice[u8]@dma_shared,let o:usize@enclave){dma_atomic_store_u32(inout b,o,1u32,Release);}",
            "E0412",
        ),
        (
            "fn f(let v:u32@enclave){var x=spsc_channel_new[u32,2](v);}",
            "E0412",
        ),
        (
            "fn f(inout p:SpscProducer[u32,2],let v:u32@enclave){spsc_push(inout p,v);}",
            "E0412",
        ),
    ] {
        bad(src, code);
    }
    run(
        "fn f(){var c=spsc_channel_new[u32,4096](0u32);}",
        HOST,
        &["check", "--max-stack-bytes=1024"],
        Some("E0606"),
    );
}
#[test]
fn targets() {
    for t in silex_ast::TargetLayout::TARGETS {
        let l = silex_ast::TargetLayout::from_triple(Some(t)).unwrap();
        if l.is_wasm() {
            for src in [QUEUE, "fn f(inout c:SpscChannel[u32,2]){}", &dma(32)] {
                run(src, t, &["check"], Some("E0604"));
            }
        }
        if l.is_32bit() {
            run(&dma(64), t, &["check"], Some("E0604"));
        }
    }
}
#[test]
fn backing_and_provenance() {
    bad(
        "fn f(){var a=[spsc_channel_new[u32,2](0u32),spsc_channel_new[u32,2](0u32)];let b:MutSlice[SpscChannel[u32,2]]=a[..];var s=spsc_split(inout b[0]);let x=spsc_split(inout a[0]);spsc_pop(inout s.consumer);}",
        "E0204",
    );
    bad(
        "fn f(){let x=size_of[SpscChannel[AtomicU32,2]]();}",
        "E0807",
    );
    for value in [
        "dma_atomic_load_u32(b,0,Relaxed)",
        "{let x=dma_atomic_load_u32(b,0,Acquire);x}",
        "identity(dma_atomic_load_u32(b,0,Relaxed))",
        "{var x=0u32;for i in (dma_atomic_load_u32(b,0,Relaxed) as usize)..10usize{x=i as u32;}x}",
        "{var a=[0u32,0u32];a[(dma_atomic_load_u32(b,0,Relaxed) % 2u32) as usize]=1u32;a[0]}",
        "{let a=[0u32,1u32];a[dma_atomic_load_u32(b,0,Relaxed) as usize]}",
    ] {
        bad(
            &format!(
                "fn identity(let x:u32)->u32{{x}} fn f(let b:Slice[u8]@dma_shared)->u32@enclave{{{value}}}"
            ),
            "E0401",
        );
    }
}

#[test]
fn dma_control_gates() {
    run(
        "fn f(let d:Slice[u8]@dma_shared,inout o:MutSlice[u8]@enclave){if dma_atomic_load_u32(d,0usize,Acquire)==1u32{copy_from_dma(d,inout o);}}",
        HOST,
        &["check"],
        None,
    );
    for value in [
        "if dma_atomic_load_u32(b,0,Relaxed)==0u32 {0u32}else{1u32}",
        "match dma_atomic_load_u32(b,0,Relaxed){0u32=>0u32,_=>1u32}",
        "{var x=0u32;if dma_atomic_load_u32(b,0,Relaxed)==0u32{x=1u32;}x}",
        "{if dma_atomic_load_u32(b,0,Relaxed)==0u32{return 0u32;}1u32}",
    ] {
        run(
            &format!("fn f(let b:Slice[u8]@dma_shared)->u32@enclave{{{value}}}"),
            HOST,
            &["check"],
            None,
        );
    }
}

#[test]
fn dma_view_writes() {
    for (prefix, body) in [
        (
            "",
            "let v:MutSlice[u32]=a[..];v[0]=dma_atomic_load_u32(d,0,Relaxed);",
        ),
        (
            "@scoped struct V{b:MutSlice[u32]}",
            "var v=V{b:a[..]};v.b[0]=dma_atomic_load_u32(d,0,Relaxed);",
        ),
        (
            "fn write(let x:u32,inout v:MutSlice[u32]){v[0]=x;}",
            "let v:MutSlice[u32]=a[..];write(dma_atomic_load_u32(d,0,Relaxed),inout v);",
        ),
    ] {
        bad(
            &format!(
                "{prefix} fn f(let d:Slice[u8]@dma_shared)->u32@enclave{{var a=[0u32,0u32];{body}a[0]}}"
            ),
            "E0401",
        );
    }
}

#[test]
fn dma_borrow_flag() {
    bad(
        "fn f(let d:Slice[u8]@dma_shared)->bool@enclave{var o=false;let z=overflowing_sub_u64(0u64,dma_atomic_load_u64(d,0,Relaxed),inout o);o}",
        "E0401",
    );
}

#[test]
fn dma_projected_channels() {
    for (init, channel) in [
        ("var q=Q{c:spsc_channel_new[u32,2](0u32)};", "q.c"),
        (
            "var c=[spsc_channel_new[u32,2](0u32),spsc_channel_new[u32,2](0u32)];",
            "c[0]",
        ),
    ] {
        bad(
            &format!(
                "struct Q{{c:SpscChannel[u32,2]}} fn f(let d:Slice[u8]@dma_shared)->u32@enclave{{
            {init}
            var s=spsc_split(inout {channel});
            spsc_push(inout s.producer,dma_atomic_load_u32(d,0,Relaxed));
            var t=spsc_split(inout {channel});
            match spsc_pop(inout t.consumer){{Option::Some(v)=>v,Option::None=>0u32}}
        }}"
            ),
            "E0401",
        );
    }
}

#[test]
fn dma_try_atomic_and_extern_flow() {
    // H1a: `?` on Result carrying DMA-loaded error payload must not reach @enclave.
    let try_base = "fn check(let s:u32)->Result[u32,u32]{if s==1u32{Result::Ok(0u32)}else{Result::Err(s)}}
        fn validate(let s:u32)->Result[u32,u32]{let _=check(s)?;Result::Ok(0u32)}";
    bad(
        &format!(
            "{try_base} fn f(let d:Slice[u8]@dma_shared)->u32@enclave{{
                match validate(dma_atomic_load_u32(d,0,Acquire)){{Result::Ok(v)=>v,Result::Err(e)=>e}}
            }}"
        ),
        "E0401",
    );
    run(
        &format!(
            "{try_base} fn f(let d:Slice[u8]@dma_shared)->u32@enclave{{
                let _=dma_atomic_load_u32(d,0,Acquire);
                match validate(7u32){{Result::Ok(v)=>v,Result::Err(e)=>e}}
            }}"
        ),
        HOST,
        &["check"],
        None,
    );

    // H1b: helper writing through `let` AtomicU32 (and struct containing AtomicU32).
    bad(
        "fn put(let a:AtomicU32,let x:u32){atomic_store(a,x,Relaxed);}
        fn f(let d:Slice[u8]@dma_shared)->u32@enclave{
            let a=atomic_u32_new(0u32);
            put(a,dma_atomic_load_u32(d,0,Relaxed));
            atomic_load(a,Relaxed)
        }",
        "E0401",
    );
    run(
        "fn put(let a:AtomicU32,let x:u32){atomic_store(a,x,Relaxed);}
        fn f(let d:Slice[u8]@dma_shared)->u32@enclave{
            let _=dma_atomic_load_u32(d,0,Relaxed);
            let a=atomic_u32_new(0u32);
            put(a,9u32);
            atomic_load(a,Relaxed)
        }",
        HOST,
        &["check"],
        None,
    );
    bad(
        "struct BoxA{a:AtomicU32}
        fn put_box(let b:BoxA,let x:u32){atomic_store(b.a,x,Relaxed);}
        fn f(let d:Slice[u8]@dma_shared)->u32@enclave{
            let b=BoxA{a:atomic_u32_new(0u32)};
            put_box(b,dma_atomic_load_u32(d,0,Relaxed));
            atomic_load(b.a,Relaxed)
        }",
        "E0401",
    );

    // M1: extern "C" inout output tainted by DMA-loaded argument.
    let ffi_dir = std::env::temp_dir().join(format!("m31-ffi-{}", std::process::id()));
    let _ = fs::remove_dir_all(&ffi_dir);
    fs::create_dir_all(&ffi_dir).unwrap();
    fs::write(
        ffi_dir.join("silex.toml"),
        "[package]\nname = \"m\"\nversion = \"0.1.0\"\n\n[policy]\ncapabilities = [\"Unsafe\"]\ntrusted_ffi_files = [\"m.sx\"]\n\n[[ffi_imports]]\nsymbol = \"ext_copy\"\ncaps = [\"Unsafe\"]\nparams = [\"let u32@host\", \"inout u32@host\"]\n",
    )
    .unwrap();
    fs::write(
        ffi_dir.join("m.sx"),
        "module m\nextern \"C\" cap(Unsafe) { fn ext_copy(let x:u32, inout o:u32); }\nfn f(let d:Slice[u8]@dma_shared, let c:cap Unsafe)->u32@enclave{\n    var o=0u32;\n    ext_copy(dma_atomic_load_u32(d,0,Relaxed), inout o);\n    o\n}\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&ffi_dir)
        .args(["check", "m.sx", "--diag=json", "--target", HOST])
        .output()
        .unwrap();
    let msg = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success() && msg.contains("E0401"), "{msg}");
    let _ = fs::remove_dir_all(&ffi_dir);
}
