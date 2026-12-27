#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::fmt::Write as _;
use wasi::temp;
#[test]
fn chunks() {
    let d = temp();
    d.grant("\"Thread\"");
    d.source(
        r"fn w(copy i:usize,inout a:MutSlice[usize]){a[0]=i*10usize+a.len;}
 fn empty(let i:usize,inout a:MutSlice[usize]){trap()}
 fn main(sink root:RootCap)->i32{
 let t=cap_thread(root);
 let counts=[1usize,2usize,4usize,8usize];
 for j in 0..4usize {
 var a=[0usize;5];
 let s:MutSlice[usize]=a[..];
 match par_for_chunks(t,counts[j],2usize,w,inout s){Ok(_)=>{},Err(e)=>return e};
 if s[0]!=2usize || s[2]!=12usize || s[4]!=21usize {return 1i32;}
 }
 var dest=[0usize;1];
 match par_for_chunks(t,4,2,empty,inout dest[0..0]){Ok(_)=>{},Err(e)=>return e};
 let bad=[0usize,65usize,2usize];
 let lengths=[1usize,1usize,0usize];
 for j in 0..3usize {
 match par_for_chunks(t,bad[j],lengths[j],empty,inout dest[..]){Ok(_)=>return 2i32,Err(e)=>{if e!=22i32{return 3i32;}}};
 }
 0i32
 }",
    );
    both(&d);
}
fn both(d: &wasi::Temp) {
    for backend in ["--dev", "--release"] {
        d.run(
            &[
                "build",
                "m.sx",
                backend,
                "--emit=exe",
                "--out",
                "out",
                "--no-cache",
            ],
            "",
            None,
        );
        let o = std::process::Command::new(d.0.join("out/m"))
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(0), "{o:?}");
    }
}

const WORKER: &str = "fn w(let i:usize,inout a:MutSlice[u8]){}";
const CALLER: &str =
    "fn f(let t:cap Thread,inout a:MutSlice[u8]){let _=par_for_chunks(t,4usize,1usize,w,inout a);}";
fn reject(src: &str, code: &str) {
    let d = temp();
    d.grant(r#""Thread","Fs[ReadOnly, Root(\"/\")]""#);
    d.source(src);
    d.run(&["check", "m.sx"], "", Some(code));
}
#[test]
fn authority_and_targets() {
    let d = temp();
    d.source(&format!("{WORKER} {CALLER}"));
    d.grant("");
    d.run(&["check", "m.sx"], "", Some("E0503"));
    d.grant("\"Thread\"");
    d.run(&["check", "m.sx", "--freestanding"], "", Some("E0604"));
    for target in ["wasm32-wasip1", "aarch64-unknown-none-elf"] {
        d.run(&["check", "m.sx"], target, Some("E0604"));
    }
    reject(&format!("{WORKER} kernel {CALLER}"), "E0604");
    reject(
        &format!(
            "{WORKER} fn f(let t:cap Thread,inout a:MutSlice[u8],let secret:bool@enclave){{if secret{{let _=par_for_chunks(t,1,1,w,inout a);}}}}"
        ),
        "E0412",
    );
}
#[test]
fn worker_contracts() {
    for worker in [
        "fn w(let i:usize,inout a:MutSlice[u8]) requires i>0 {}",
        "fn w(let i:usize,inout a:MutSlice[u8])->() where true {}",
        "type Pos=usize where self>0; fn w(let i:Pos,inout a:MutSlice[u8]){}",
        "fn w[T](let i:usize,inout a:MutSlice[T]){}",
        "export \"C\" fn w(let i:usize,inout a:MutSlice[u8]){}",
        "kernel fn w(let i:usize,inout a:MutSlice[u8]@gpu){}",
        "fn w(let i:usize,inout a:MutSlice[u8]@enclave){}",
        "fn w(let i:usize@dma_shared,inout a:MutSlice[u8]){}",
    ] {
        reject(&format!("{worker} {CALLER}"), "E0202");
    }
    for ty in [
        "Slice[u8]@dma_shared",
        "Slice[u8]@enclave",
        "u32@enclave",
        "u32@dma_shared",
        "cap Thread",
        "FileHandle[ReadOnly,Root(\"/\")]",
        "MmapRo[Root(\"/\")]",
        "[u8;257]",
        "AtomicU32",
    ] {
        reject(
            &format!(
                "fn w(let i:usize,inout a:MutSlice[u8],let x:{ty}){{}} fn f(let t:cap Thread,inout a:MutSlice[u8],let x:{ty}){{let _=par_for_chunks(t,4,1,w,inout a,x);}}"
            ),
            "E0202",
        );
    }
    let mut params = String::new();
    for i in 0..9 {
        write!(params, ",let x{i}:u8").unwrap();
    }
    reject(
        &format!(
            "fn w(let i:usize,inout a:MutSlice[u8]{params}){{}} {}",
            CALLER.replace("inout a);", "inout a,1,2,3,4,5,6,7,8,9);")
        ),
        "E0202",
    );
    reject(
        &format!("struct Empty{{}} {WORKER} {CALLER}").replace("[u8]", "[Empty]"),
        "E0202",
    );
}
#[test]
fn disjoint_and_scoped() {
    reject(
        "fn w(let i:usize,inout a:MutSlice[u8],let s:Slice[u8]){} fn f(let t:cap Thread){var a=[1u8;8];let _=par_for_chunks(t,2,1,w,inout a[..],a[..]);}",
        "E0203",
    );
    reject(
        r#"fn w(let i:usize,inout a:MutSlice[u8],let s:Slice[u8],let b:usize){}
 fn f(let t:cap Thread,inout a:MutSlice[u8],sink m:MmapRo[Root("/")]){
 let _=par_for_chunks(t,2,1,w,inout a,mmap_as_slice(m),{let _=mmap_close(sink m);0usize});}"#,
        "E0203",
    );
}
#[test]
fn hard_stack_limits() {
    for body in ["w(i,inout a);", "let large=[0u8;1572865];"] {
        reject(
            &format!("{} {CALLER}", WORKER.replace("{}", &format!("{{{body}}}"))),
            "E0606",
        );
    }
    let worker = WORKER.replace("{}", "{let local=[0u8;900000];}");
    let call = "var a=[0u8;4];let _=par_for_chunks(t,2,1,w,inout a[..]);";
    reject(
        &format!(
            "{worker} fn task(let t:cap Thread){{let local=[0u8;800000];{call}}} fn main(sink root:RootCap){{let t=cap_thread(root);let h=thread_spawn(t,task,t);thread_join(sink h);}}"
        ),
        "E0606",
    );
    reject(
        &format!(
            "{worker} fn helper(let t:cap Thread){{{call}}} fn main(sink root:RootCap){{let t=cap_thread(root);let local=[0u8;5500000];helper(t);}}"
        ),
        "E0606",
    );
}
#[test]
fn mapped_matmul() {
    let d = temp();
    let root = d.0.canonicalize().unwrap();
    let root = root.to_str().unwrap();
    let grant = format!(r#"Fs[ReadOnly, Root("{root}")]"#);
    d.grant(&format!(r#""Thread","Sandbox",{grant:?}"#));
    let weights: Vec<_> = (0..64u8).map(|i| i.wrapping_mul(37)).collect();
    std::fs::write(d.0.join("weights"), &weights).unwrap();
    let oracle = weights
        .chunks_exact(8)
        .flat_map(|row| {
            [2, -3].map(|x| {
                row.iter()
                    .map(|b| (i32::from(b & 15) + i32::from(b >> 4) - 16) * x)
                    .sum::<i32>()
            })
        })
        .map(|n| format!("{n}i32"))
        .collect::<Vec<_>>()
        .join(",");
    d.source(&r#"fn row(copy i:usize,inout y:MutSlice[i32],let w:Slice[u8],let x:Slice[i8],copy stride:usize){
 for j in 0..2usize {y[j]=simd_dot_q4x16(w,i*stride,simd_load_i8x16(x,j*16usize),0i32);}
 }
 fn main(sink root:RootCap)->i32{
 let t=cap_thread(root);
 let fs:cap Fs[ReadOnly,Root("ROOT")]=cap_fs(root);
 let path=b"weights";
 let r=fs_open(fs,path[..],FS_OPEN_READ);
 let h=match sink r{Ok(x)=>sink x,Err(e)=>return e};
 let mapped=fs_mmap_ro(sink h,64usize);
 let m=match sink mapped{Ok(x)=>sink x,Err(e)=>return e};
 var x=[2i8;32];
 for j in 16usize..32usize {x[j]= -3i8;}
 var out=[0i32;16];
 let result=par_for_chunks(t,4usize,2usize,row,inout out[..],mmap_as_slice(m),x[..],8usize);
 let closed=mmap_close(sink m);
 match closed{Ok(_)=>{},Err(e)=>return e};
 match result{Ok(_)=>{},Err(e)=>return e};
 let expected=[ORACLE];
 for k in 0..16usize {if out[k]!=expected[k]{return 99i32;}}
 0i32
 }"#.replace("ROOT",root).replace("ORACLE",&oracle));
    both(&d);
}

#[test]
fn test_entry_budget() {
    let d = temp();
    d.grant("\"Thread\"");
    d.source(&format!(r#"{WORKER} test "budget"(let root:RootCap){{let t=cap_thread(root);let local=[0u8;6291457];var out=[0u8;4];let _=par_for_chunks(t,2,1,w,inout out[..]);}}"#));
    d.run(
        &["test", "m.sx", "--dev", "--allow-caps=Thread"],
        "",
        Some("E0606"),
    );
}

#[test]
fn runtime_edges() {
    use std::process::Command;
    let d = temp();
    std::fs::write(
        d.0.join("rt.c"),
        include_str!("../../silex-codegen-mlir/src/silex_rt_thread.c"),
    )
    .unwrap();
    std::fs::write(
        d.0.join("test.c"),
        r#"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <unistd.h>
#define SILEX_PAR_TEST_HOOKS
static atomic_int created, joined, joining, running, finished, proceed;
static int partial, cancel_test, fail_join;
static pthread_t parent;
static int par_create(pthread_t *id, const pthread_attr_t *attr, void *(*fn)(void *), void *arg) {
    int old;
    assert(!pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old) && old==PTHREAD_CANCEL_DISABLE);
    if (partial && created==2) return EAGAIN;
    int err=pthread_create(id,attr,fn,arg);
    if (!err) ++created;
    return err;
}
static int par_join(pthread_t id,void **out) {
    if (fail_join) return EINVAL;
    joining=1;
    int err=pthread_join(id,out);
    if (!err) ++joined;
    return err;
}
#include "rt.c"
static unsigned char data[257];
static void fill(size_t i,void *p,size_t n,const void *ctx) {
    assert(n==1 && p==data+i && ctx==data);
    int old;
    assert(!pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&old) && old==PTHREAD_CANCEL_DISABLE);
    if (cancel_test) {
        if (pthread_equal(pthread_self(),parent)) {
            while (!running) sched_yield();
        } else {
            running=1;
            while (!proceed) sched_yield();
            finished=1;
        }
    }
    ++*(unsigned char *)p;
}
static int run(size_t threads) {
    return __silex_par_for_chunks(fill,threads,1,(uintptr_t)data,sizeof data,(uintptr_t)data,1);
}
static void *cancel_parent(void *unused) {
    (void)unused;
    parent=pthread_self();
    assert(!run(2));
    assert(finished && joined==1 && !par_busy);
    pthread_testcancel();
    return NULL;
}
static struct silex_par_state near_end;
static atomic_int seen[3];
static void *claim(void *unused) {
    (void)unused;
    for (;;) {
        size_t i=par_claim(&near_end);
        if (i==SIZE_MAX) return NULL;
        assert(i>=SIZE_MAX-3);
        ++seen[i-(SIZE_MAX-3)];
    }
}
int main(int argc,char **argv) {
    (void)argv;
    alarm(15);
    if (argc>1) {fail_join=1;run(2);return 1;}
    assert(__silex_par_for_chunks(NULL,1,1,0,0,0,1)==EINVAL);
    assert(__silex_par_for_chunks(fill,1,1,0,1,0,1)==EINVAL);
    assert(__silex_par_for_chunks(fill,1,1,1,SIZE_MAX,0,2)==EINVAL);
    assert(__silex_par_for_chunks(fill,1,1,0,0,0,0)==EINVAL);
    assert(!__silex_par_for_chunks(fill,64,1,0,0,0,1) && !created);
    partial=1;
    assert(!run(8) && created==2 && joined==2 && !par_busy);
    for(size_t i=0;i<sizeof data;i++) assert(data[i]==1);
    partial=0;
    assert(par_reserve(64)==64);
    assert(!run(64) && created==2 && joined==2 && par_busy==64);
    for(size_t i=0;i<sizeof data;i++) assert(data[i]==2);
    for(int i=0;i<64;i++) assert(slots[i].state==FREE && !slots[i].generation);
    par_busy=0;
    pthread_t a,b;
    near_end.num_chunks=SIZE_MAX;
    near_end.next_chunk=SIZE_MAX-3;
    assert(!pthread_create(&a,NULL,claim,NULL) && !pthread_create(&b,NULL,claim,NULL));
    assert(!pthread_join(a,NULL) && !pthread_join(b,NULL));
    assert(near_end.next_chunk==SIZE_MAX && seen[0]==1 && seen[1]==1 && seen[2]==1);
    created=joined=joining=0;
    cancel_test=1;
    assert(!pthread_create(&a,NULL,cancel_parent,NULL));
    while (!running || !joining) sched_yield();
    assert(!pthread_cancel(a));
    assert(!finished && !joined && par_busy==1);
    proceed=1;
    void *result=NULL;
    assert(!pthread_join(a,&result));
    assert(result==PTHREAD_CANCELED && finished && joined==1 && !par_busy);
    return 0;
}
"#,
    )
    .unwrap();
    let o = Command::new("clang")
        .current_dir(&d.0)
        .env("TMPDIR", &d.0)
        .args([
            "-std=gnu11",
            "-pthread",
            "-Wall",
            "-Wextra",
            "-Werror",
            "test.c",
            "-o",
            "test",
        ])
        .output()
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    for (args, code) in [(vec![], 0), (vec!["fail-join"], 126)] {
        let o = Command::new(d.0.join("test")).args(args).output().unwrap();
        assert_eq!(o.status.code(), Some(code), "{o:?}");
    }
}

#[test]
fn copy_context_and_spawned_caller() {
    let d = temp();
    d.grant("\"Thread\"");
    d.source(
        r"fn w(let i:usize,inout a:MutSlice[u32],copy p:[u8;256],let bias:u32,copy n:usize){
 a[0]=(p[i] as u32)+bias+(n as u32);
 }
 fn task(let t:cap Thread)->i32{
 var out=[0u32;128];
 let p=[3u8;256];
 for step in 0..8usize {
 match par_for_chunks(t,8,1,w,inout out[..],p,4u32,step){Ok(_)=>{},Err(e)=>return e};
 for i in 0..128usize {if out[i]!=7u32+(step as u32){return 3i32;}}
 }
 0i32
 }
 fn main(sink root:RootCap)->i32{
 let t=cap_thread(root);
 let h=thread_spawn(t,task,t);
 thread_join(sink h)
 }",
    );
    both(&d);
}

#[test]
fn verify_origin() {
    use silex_codegen_mlir::native_verify::authorized_expected;
    use silex_diag::{DiagBag, FileId};
    use silex_ir::IrInst;
    let mut d = DiagBag::new();
    let module =
        silex_parser::parse_module(FileId(0), &format!("module m {WORKER} {CALLER}"), &mut d)
            .unwrap();
    let policy =
        silex_typeck::BuildPolicy::parse("[policy]\ncapabilities=[\"Thread\"]", FileId(1), &mut d)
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
    let ir = silex_ir::lower_program(&p, &mut d).unwrap();
    assert!(
        authorized_expected(&p, &ir)
            .unwrap()
            .externs
            .contains("__silex_par_for_chunks")
    );
    for fault in 0..4 {
        let mut forged = ir.clone();
        let (idx, size, args) = forged
            .functions
            .iter_mut()
            .flat_map(|f| &mut f.blocks)
            .flat_map(|b| &mut b.insts)
            .find_map(|i| match &mut i.kind {
                IrInst::ParForChunks {
                    trampoline_idx,
                    elem_size,
                    args,
                    ..
                } => Some((*trampoline_idx, elem_size, args)),
                _ => None,
            })
            .unwrap();
        match fault {
            0 => *size = 2,
            1 => args[4] = args[2],
            2 => forged.functions[idx].name.push('0'),
            _ => forged.functions[idx].blocks.clear(),
        }
        assert!(authorized_expected(&p, &forged).is_err());
    }
    p.package_policies
        .get_mut(&silex_typeck::PackageId::Root)
        .unwrap()
        .capabilities
        .clear();
    assert!(authorized_expected(&p, &ir).is_err());
}

#[test]
fn copy_thread_argument() {
    let d = temp();
    d.grant("\"Thread\"");
    d.source(&format!("{WORKER} {}", CALLER.replace("let t:", "copy t:")));
    d.run(&["check", "m.sx"], "", None);
}
#[test]
fn dma_tainted_chunk_len_rejected() {
    reject(
        "fn w(let i:usize,inout a:MutSlice[usize]){a[0]=a.len;let _=i;}\n\
         fn f(let t:cap Thread,let dma:Slice[u8]@dma_shared)->usize@enclave{\n\
         let n=dma_read_u64(dma,0usize) as usize;\n\
         var out=[0usize;8];\n\
         let _=par_for_chunks(t,1usize,n,w,inout out[..]);\n\
         out[0]}",
        "E0401",
    );
}
#[test]
fn worker_body_and_nested_authority() {
    reject(
        &format!(
            "fn positive(let n:usize) requires n>0 {{}} {} {CALLER}",
            WORKER.replace("{}", "{positive(i);}")
        ),
        "E0702",
    );
    reject(
        &format!(
            "{WORKER} fn outer(let i:usize,inout a:MutSlice[u8],let t:cap Thread){{let _=par_for_chunks(t,2,1,w,inout a);}} {}",
            CALLER.replace("w,inout a);", "outer,inout a,t);")
        ),
        "E0202",
    );
    reject(
        "fn w(let i:usize,inout a:MutSlice[u8],let x:usize){} fn f(let t:cap Thread,inout a:MutSlice[u8],let s:usize@enclave){let _=par_for_chunks(t,2,1,w,inout a,s);}",
        "E0401",
    );
}
