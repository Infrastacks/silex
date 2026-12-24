#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fs, process::Command};
use wasi::{Temp, temp};

fn run_images(d: &Temp, check: impl Fn(&[u8])) {
    for release in [false, true] {
        let mut args = vec!["build", "m.sx", "--emit=exe", "--out", "out", "--no-cache"];
        if release {
            args.push("--release");
        }
        d.run(&args, "", None);
        check(&fs::read(d.0.join("out/m")).unwrap());
        assert_eq!(
            Command::new(d.0.join("out/m")).status().unwrap().code(),
            Some(0)
        );
    }
}
fn run(d: &Temp) {
    run_images(d, |_| {});
}
#[test]
fn parallel() {
    let d = temp();
    d.grant("\"Thread\"");
    d.source("fn add(let a:u32,let b:u32)->u32{a+b} fn byte(let b:u8)->u8{b} fn empty(let x:()){} fn main(sink root:RootCap)->i32{
 let t:cap Thread=cap_thread(root);
 let a:ThreadHandle[u32]=thread_spawn(t,add,1u32,2u32);
 let b=thread_spawn(t,byte,42u8);
 let c=thread_spawn(t,empty,());
 let d=thread_spawn(t,add,7u32,9u32);
 let x=thread_join(sink a);let y=thread_join(sink b);thread_join(sink c);let z=thread_join(sink d);
 if x==3u32&&y==42u8&&z==16u32{0i32}else{1i32}}");
    run(&d);
}
#[test]
fn isolation() {
    let d = temp();
    d.source("fn main(sink root:RootCap){}");
    run_images(&d, |bytes| {
        assert!(!bytes.windows(8).any(|w| w == b"pthread_"));
    });
}

#[test]
fn channel() {
    let d = temp();
    d.grant("\"Thread\"");
    d.source("fn send(sink p:SpscProducer[u64,16]){
 var i=16u64;while i<4096u64{if spsc_push(inout p,i){i=i+1u64;}}
 }
 fn main(sink root:RootCap)->i32{
 let t:Cap[Thread]=cap_thread(root);
 var ch=spsc_channel_new[u64,16](0u64);
 let SpscSplit{producer,consumer}=spsc_split(inout ch);
 match spsc_pop(inout consumer){Option::Some(x)=>return 1i32,Option::None=>()};
 var i=0u64;while i<16u64{if !spsc_push(inout producer,i){return 2i32;}i=i+1u64;}
 if spsc_push(inout producer,16u64){return 3i32;}
 let h=thread_spawn(t,send,sink producer);
 var j=0u64;var bad=false;
 while j<4096u64{match spsc_pop(inout consumer){Option::Some(x)=>{if x!=j{bad=true;} j=j+1u64;},Option::None=>()};}
 thread_join(sink h);
 let again=spsc_split(inout ch);
 if bad{4i32}else{0i32}
 }");
    run(&d);
}
#[test]
fn enclave() {
    let d = temp();
    d.grant("\"Declassify\"");
    d.source(
        "fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);
 let a:AtomicU64@enclave=atomic_u64_new(0u64);
 atomic_store(a,3u64,Release);
 let old:u64@enclave=atomic_fetch_add(a,4u64,AcqRel);
 let x:u64@enclave=atomic_load(a,Acquire);
 if declassify(old,d)==3u64 && declassify(x,d)==7u64{0i32}else{1i32}
 }",
    );
    run(&d);
}
fn reject(src: &str, code: &str) {
    let d = temp();
    d.grant("\"Thread\"");
    d.source(src);
    d.run(&["check", "m.sx"], "", Some(code));
}
#[test]
fn ownership() {
    for (body, code) in [
        ("let h=thread_spawn(t,w);", "E0301"),
        (
            "let h=thread_spawn(t,w);thread_join(sink h);thread_join(sink h);",
            "E0302",
        ),
        (
            "let h=thread_spawn(t,w);if b{thread_join(sink h);}",
            "E0304",
        ),
    ] {
        reject(
            &format!("fn w(){{}} fn f(let t:cap Thread,let b:bool){{{body}}}"),
            code,
        );
    }
    reject(
        "fn w(){} fn f(let t:cap Thread)->ThreadHandle[()]{thread_spawn(t,w)}",
        "E0201",
    );
    reject("fn f()->Result[ThreadHandle[u32],i32]{loop{}}", "E0201");
    reject(
        "fn w(){} fn f(let t:cap Thread,let b:bool@enclave){if b{let h=thread_spawn(t,w);thread_join(sink h);}}",
        "E0412",
    );
}
#[test]
fn loan_on_divergent_path() {
    reject(
        "fn w(sink p:SpscProducer[u64,16]){} fn f(let t:cap Thread){var ch=spsc_channel_new[u64,16](0u64);let SpscSplit{producer,consumer}=spsc_split(inout ch);let h=thread_spawn(t,w,sink producer);loop{let other=spsc_split(inout ch);}}",
        "E0204",
    );
}
#[test]
fn workers() {
    for w in [
        "fn w(let x:P){}",
        "fn w(let x:u32)->P{1u32}",
        "fn w(inout x:u32){}",
        "fn w(copy x:u32){}",
        "export \"C\" fn w(let x:u32){}",
        "fn w(let x:u32) requires x>0u32 {}",
        "fn w(let x:u32@enclave){}",
        "fn w[T](let x:T){}",
    ] {
        reject(
            &format!(
                "type P=u32 where self>0u32; {w} fn f(let t:cap Thread){{let h=thread_spawn(t,w,1u32);thread_join(sink h);}}"
            ),
            "E0202",
        );
    }
}
#[test]
fn spaces() {
    reject(
        "fn f(let a:AtomicU64@enclave){} fn g(){let a=atomic_u64_new(0u64);f(a);}",
        "E0401",
    );
    reject(
        "fn f(let a:AtomicU64@enclave){atomic_cas(a,0u64,1u64,SeqCst,Relaxed);}",
        "E0401",
    );
    reject(
        "fn f(let a:AtomicU64@enclave)->u64{atomic_load(a,Acquire)}",
        "E0412",
    );
    let source = "fn w(sink p:SpscProducer[u32,2],let x:u32){spsc_push(inout p,x);}
    fn f(let t:cap Thread,let d:Slice[u8]@dma_shared)->u32@enclave{
      var ch=spsc_channel_new[u32,2](0u32);
      let SpscSplit{producer,consumer}=spsc_split(inout ch);
      let h=thread_spawn(t,w,ENDPOINT,dma_atomic_load_u32(d,0,Acquire));
      thread_join(sink h);
      match spsc_pop(inout consumer){Option::Some(x)=>x,Option::None=>0u32}
    }";
    for endpoint in ["sink producer", "{sink producer}"] {
        reject(&source.replace("ENDPOINT", endpoint), "E0401");
    }
}
#[test]
fn policy() {
    let d = temp();
    d.grant("");
    d.source("fn main(sink root:RootCap){let t=cap_thread(root);}");
    d.run(&["check", "m.sx"], "", Some("E0503"));
    d.grant("\"Thread\"");
    d.run(&["check", "m.sx"], "", None);
    d.run(&["inspect", "--json", "m.sx"], "", None);
    for cmd in [
        &["build", "m.sx", "--emit=obj"][..],
        &["build", "m.sx", "--emit=lib"],
        &["test", "m.sx"],
        &["build", "m.sx", "--freestanding"],
    ] {
        d.run(cmd, "", Some("E0604"));
    }
    d.run(
        &["build", "m.sx", "--release", "--emit=wasm"],
        "wasm32-wasip1",
        Some("E0604"),
    );
}

#[test]
fn sandbox_and_aggregate_transfer() {
    let d = temp();
    d.grant("\"Thread\",\"Sandbox\"");
    d.source(
        "struct Pair{a:u8,b:u64}
    fn swap(sink p:Pair,let x:u8)->Pair{Pair{a:x,b:p.b}}
    fn main(sink root:RootCap)->i32{
      let t=cap_thread(root);let p=Pair{a:1u8,b:37u64};
      let h=thread_spawn(t,swap,sink p,9u8);
      let q=thread_join(sink h);
      if q.a==9u8&&q.b==37u64{0i32}else{1i32}
    }",
    );
    run(&d);
}
#[test]
fn other_boundaries() {
    reject(
        "fn w(let x:u32)->u32{x} fn f(let t:cap Thread,let d:Slice[u8]@dma_shared)->u32@enclave{let h=thread_spawn(t,w,dma_atomic_load_u32(d,0,Acquire));thread_join(sink h)}",
        "E0401",
    );
    reject("fn f(sink p:SpscProducer[u32,2]){}", "E0112");
    reject(
        "export \"C\" fn f(sink h:ThreadHandle[u32]){thread_join(sink h);}",
        "E0601",
    );
    reject("fn f(inout h:ThreadHandle[u32]@enclave){}", "E0401");
    reject(
        "fn f(let a:Slice[AtomicU32]@enclave){} fn g(let a:Slice[AtomicU32]){f(a);}",
        "E0401",
    );
    reject(
        "struct A{a:AtomicU32} fn f(let a:A@enclave){} fn g(let a:A){f(a);}",
        "E0401",
    );
    reject(
        "type P=u32 where self>0u32; struct S{x:P} fn w(sink s:S)->u32{s.x} fn f(let t:cap Thread){let s=S{x:1u32};let h=thread_spawn(t,w,sink s);let _=thread_join(sink h);}",
        "E0202",
    );
    reject("export \"C\" fn pthread_create(){}", "E0505");
}

#[test]
fn spsc_consumer_in_worker() {
    let d = temp();
    d.grant("\"Thread\"");
    d.source(
        "fn recv(sink rx:SpscConsumer[u64,16])->u64{
 var i=0u64;var sum=0u64;
 while i<64u64{match spsc_pop(inout rx){Option::Some(v)=>{if v!=i{return 1u64;} sum=sum+v;i=i+1u64;},Option::None=>()};}
 sum}
 fn main(sink root:RootCap)->i32{
 let t:Cap[Thread]=cap_thread(root);
 var ch=spsc_channel_new[u64,16](0u64);
 let SpscSplit{producer,consumer}=spsc_split(inout ch);
 let h=thread_spawn(t,recv,sink consumer);
 var i=0u64;while i<64u64{if spsc_push(inout producer,i){i=i+1u64;}}
 let got=thread_join(sink h);
 if got==2016u64{0i32}else{1i32}}",
    );
    run(&d);
}
#[test]
fn forged_thread_ir() {
    use silex_codegen_mlir::native_verify::{authorized_expected, sandbox_descriptor};
    use silex_diag::{DiagBag, FileId};
    use silex_ir::IrInst;
    let mut d = DiagBag::new();
    let module=silex_parser::parse_module(FileId(0),"module m fn w(let x:u32)->u32{x} fn f(let t:cap Thread)->u32{let h=thread_spawn(t,w,3u32);thread_join(sink h)}",&mut d).unwrap();
    let policy = silex_typeck::BuildPolicy::parse(
        "[policy]\ncapabilities=[\"Thread\",\"Sandbox\"]",
        FileId(1),
        &mut d,
    )
    .unwrap();
    let mut p = silex_typeck::check_package_for_target(
        &[("m.sx".into(), module)],
        policy,
        false,
        silex_ast::TargetLayout::default(),
        &mut d,
    )
    .unwrap()
    .pop()
    .unwrap();
    p.executable = true;
    let ir = silex_ir::lower_program(&p, &mut d).unwrap();
    assert_eq!(sandbox_descriptor([&p]).unwrap(), [1, 1, 0, 0]);
    assert!(authorized_expected(&p, &ir).is_ok());
    for change in 0..11 {
        let mut forged = ir.clone();
        for i in forged
            .functions
            .iter_mut()
            .flat_map(|f| &mut f.blocks)
            .flat_map(|b| &mut b.insts)
        {
            match &mut i.kind {
                IrInst::ThreadSpawn {
                    arg_ptr,
                    trampoline_idx,
                    worker_idx,
                    arg_size,
                    arg_align,
                    ret_size,
                    ret_align,
                    ..
                } => match change {
                    0 => *trampoline_idx = *worker_idx,
                    1 => *arg_size += 1,
                    2 => *arg_align += 1,
                    3 => *ret_size += 1,
                    4 => *ret_align += 1,
                    7 => i.span = silex_diag::Span::dummy(),
                    8 => arg_ptr.id = usize::MAX,
                    _ => {}
                },
                IrInst::Call(id, _) if change == 5 => *id += 1,
                IrInst::ThreadJoin { ret_align, .. } if change == 6 => *ret_align += 1,
                IrInst::ThreadJoin { .. } if change == 9 => i.span = silex_diag::Span::dummy(),
                IrInst::ThreadJoin { ret_ptr, .. } if change == 10 => ret_ptr.id = usize::MAX,
                _ => {}
            }
        }
        assert!(authorized_expected(&p, &forged).is_err(), "{change}");
    }
    p.package_policies
        .get_mut(&silex_typeck::PackageId::Root)
        .unwrap()
        .capabilities
        .clear();
    assert!(authorized_expected(&p, &ir).is_err());
}

#[test]
fn runtime_fails_closed() {
    let d = temp();
    let src = d.0.join("probe.c");
    let exe = d.0.join("probe");
    fs::write(
        &src,
        format!(
            "{}\n{}",
            silex_codegen_mlir::THREAD_RUNTIME,
            r"
static void copy_byte(uintptr_t src, uintptr_t dst) {
    if (dst) *(uint8_t *)dst = *(uint8_t *)src;
}
int main(int argc,char **argv) {
    if (argc != 2) return 2;
    uint8_t a=73,b=0;
    int n=atoi(argv[1]);
    if (n==1) __silex_thread_spawn(copy_byte,(uintptr_t)&a,65537,1,0,1);
    if (n==2) __silex_thread_spawn(copy_byte,0,0,1,0,3);
    if (n==3) __silex_thread_join(UINT64_MAX,0,0,1);
    if (n==4) for(int i=0;i<65;i++) __silex_thread_spawn(copy_byte,0,0,1,0,1);
    if (n==5) slots[0].generation=UINT32_MAX-1;
    uint64_t h=__silex_thread_spawn(copy_byte,(uintptr_t)&a,1,1,1,1);
    __silex_thread_join(h,(uintptr_t)&b,1,n==6?2:1);
    if (b!=73) return 3;
    if (n==5 && slots[0].state!=RETIRED) return 4;
    if (n==7) {
        __silex_thread_spawn(copy_byte,(uintptr_t)&a,1,1,1,1);
        __silex_thread_join(h,(uintptr_t)&b,1,1);
    }
    return 0;
}"
        ),
    )
    .unwrap();
    let mut cc = silex_codegen_mlir::clang_driver(None).unwrap();
    cc.args(["-pthread", "-std=c11", "-D_POSIX_C_SOURCE=200809L", "-O2"])
        .arg(src)
        .arg("-o")
        .arg(&exe);
    assert!(cc.status().unwrap().success());
    for n in 0..8 {
        let status = Command::new(&exe).arg(n.to_string()).status().unwrap();
        assert_eq!(
            status.code(),
            Some(if n == 0 || n == 5 { 0 } else { 125 }),
            "{n}"
        );
    }
}
