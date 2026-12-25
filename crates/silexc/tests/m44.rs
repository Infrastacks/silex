#![forbid(unsafe_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fs, path::PathBuf};
use wasi::*;

const WASI: &str = TARGETS[1];
const OPEN: &str = r#"export "C" fn open(let fs:cap Fs[ReadOnly,Root("/")],let b:Slice[u8])->u32{
 let r:Result[WasiFd[Root("/")],u32]=wasi_path_open_ro(fs,3u32,b);
 match sink r {Ok(fd)=>match wasi_fd_close(fs,sink fd){Ok(_)=>0u32,Err(e)=>e},Err(e)=>e}
 }"#;

#[test]
fn preopens() {
    if !wasm_tools(true) {
        return;
    }
    let d = temp();
    let package = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks/wasi_fs");
    for file in ["wasi_file_io.sx", "silex.toml"] {
        fs::write(
            d.0.join(file),
            fs::read_to_string(package.join(file))
                .unwrap()
                .replace("Root(\"/", "Root(\"/sandbox")
                .replace(r#"Root(\"/"#, r#"Root(\"/sandbox"#),
        )
        .unwrap();
    }
    let reserved = OPEN
        .replace('/', "/sandbox")
        .replace("fn open(", "fn reserved(")
        .replace("fs,3u32", "fs,2u32");
    fs::write(
        d.0.join("m.sx"),
        format!(
            "module wasi_fs.m\nimport wasi_fs.wasi_file_io {{read_file_into,write_file_all}};\n{}\n{reserved}",
            API.replace('/', "/sandbox")
        ),
    )
    .unwrap();
    d.run(
        &["build", ".", "--name", "wasi_fs", "--emit=wasm"],
        WASI,
        None,
    );
    fs::create_dir(d.0.join("sub")).unwrap();
    node(
        &d,
        r"
const {WASI}=require('node:wasi'),fs=require('fs'),assert=require('node:assert/strict');
const mod=new WebAssembly.Module(fs.readFileSync('wasi_fs.wasm'));
for(const name of ['/','/other','sandbox','/sandboX','/sandbox']){
 const wasi=new WASI({version:'preview1',preopens:{[name]:process.cwd()}});
 const instance=new WebAssembly.Instance(mod,{wasi_snapshot_preview1:wasi.wasiImport});
 wasi.initialize(instance);
 assert.equal(instance.exports.roundtrip(),name==='/sandbox'?0:76,name);
 assert.equal(fs.existsSync('sub/f.a'),name==='/sandbox');
}
for(const fault of ['get','missing','tag','length','name','partial','wrong','valid']){
 let calls=0,names=0,mem;
 const host={
 fd_prestat_get(fd,p){
   assert.equal(fd,3);
   assert(mem.slice(p,p+8).every(b=>b===255));
   if(fault==='missing')return 0;
   mem[p]=fault==='tag'?1:0;
   new DataView(mem.buffer).setUint32(p+4,fault==='length'?7:8,true);
   return fault==='get'?1:0;
 },
 fd_prestat_dir_name(fd,p,n){
   names++;
   assert.equal(n,8);
   assert(mem.slice(p,p+n).every(b=>b===255));
   mem.set(Buffer.from(fault==='partial'?'/sandbo':fault==='wrong'?'/sandboy':'/sandbox'),p);
   return fault==='name'?1:0;
 },
 path_open(){calls++;return 55},fd_close(){throw Error()},fd_read(){throw Error()},fd_write(){throw Error()}
 };
 const e=new WebAssembly.Instance(mod,{wasi_snapshot_preview1:host}).exports;
 mem=new Uint8Array(e.memory.buffer);
 assert.equal(e.reserved(0,0),8);
 assert.equal(e.roundtrip(),fault==='valid'?55:76,fault);
 assert.equal(calls,fault==='valid'?1:0);
 assert.equal(names,['get','missing','tag','length'].includes(fault)?0:1);
}
",
    );
    assert_eq!(fs::read(d.0.join("sub/f.a")).unwrap(), [42, 43]);
}

#[test]
fn roots() {
    let d = temp();
    let args = ["check", "m.sx"];
    let narrow = RW.replace('/', "/sandbox");
    for bad in [
        "../escape",
        r"/a\b",
        "/a//b",
        "/a/",
        "/a/..",
        &format!("/{}", "a".repeat(256)),
    ] {
        d.grant(RW);
        d.source(&OPEN.replace('/', &bad.escape_default().to_string()));
        d.run(&args, WASI, Some("E0509"));
        d.source("fn f(){}");
        d.grant(
            &RW.replace(
                '/',
                &bad.escape_default()
                    .to_string()
                    .escape_default()
                    .to_string(),
            ),
        );
        d.run(&args, WASI, Some("E0503"));
    }
    fs::write(d.0.join("silex.toml"),format!(
        "[package]\nname=\"m\"\nversion=\"0.1.0\"\n[dependencies]\nb={{path=\"vendor/b\",capabilities=[{}]}}",
        RW.replace('/',"/a//b")
    )).unwrap();
    d.run(&args, WASI, Some("E0503"));
    d.source(&OPEN.replace('/', "/sandbox"));
    d.grant(RW);
    d.run(&args, WASI, Some("E0503"));
    d.grant(&format!(
        "{RW},{narrow},{}",
        RW.replace('/', "/sandbox/sub")
    ));
    for (to, from) in [
        ("/sandbox", "/"),
        ("/", "/sandbox"),
        ("/sandbox", "/sandbox"),
        ("/sandbox", "/sandbox/sub"),
        ("/sandbox/sub", "/sandbox"),
    ] {
        d.source(&format!(
            r#"fn use_fs(let x:cap Fs[ReadOnly,Root("{to}")]){{}}
 fn caller(let x:cap Fs[ReadWrite,Root("{from}")]){{use_fs(x);}}"#
        ));
        d.run(&args, WASI, (to != from).then_some("E0202"));
    }
    d.grant(&narrow);
    for (op, mode, buf, pass) in [
        ("read", "inout", "MutSlice", "inout "),
        ("write", "let", "Slice", ""),
    ] {
        d.source(&format!(r#"fn f(let x:cap Fs[ReadWrite,Root("/sandbox")],{mode} b:{buf}[u8])->Result[usize,u32]{{wasi_fd_{op}(x,0u32,{pass}b)}}"#));
        d.run(&args, WASI, Some("E0507"));
    }
}

#[test]
fn stack() {
    let d = temp();
    // The pad now occupies one slot. Leave less than one aligned
    // preopen buffer free after the frame and live SSA spills.
    let src = OPEN.replace("let r:", "var pad=[0u8;3440];pad[0]=1u8;let r:");
    for root in ["/", &format!("/{}", "a".repeat(255))] {
        d.grant(&RW.replace('/', root));
        d.source(&src.replace('/', root));
        d.run(&["check", "m.sx"], WASI, (root != "/").then_some("E0606"));
    }
}

const BENCH: &str = include_str!("../../../benchmarks/systems/dma_mpsc64.sx");
const WRAPPERS: &str = r#"
@repr(C) struct Identity { pub id: u64, }
export "C" fn setup(inout d:MutSlice[u8]@dma_shared,let capacity:u64,let start:u64)->u32{
 let r=init[u64](inout d,capacity,7u64,start);
 match sink r {Ok(c)=>{(sink c).close();0u32},Err(e)=>e}
}
export "C" fn put_one(inout d:MutSlice[u8]@dma_shared,let id:u64,let x:u64,let spins:u64)->u32{
 let r=producer_init[u64](2u64,id);
 var p=match sink r{Ok(y)=>sink y,Err(e)=>return e};
 let result=try_push[u64](inout p,inout d,x,spins);
 (sink p).close();
 match result{Ok(b)=>{if b{return 0u32;}4u32},Err(e)=>e}
}
export "C" fn take_one(inout d:MutSlice[u8]@dma_shared,let id:u64,let head:u64)->u64{
 let r=consumer_init[u64](2u64,id,head);
 var c=match sink r{Ok(y)=>sink y,Err(_)=>trap()};
 let result=try_pop[u64](inout c,inout d);
 (sink c).close();
 match result{Ok(o)=>match o{Option::Some(x)=>x,Option::None=>0u64},Err(e)=>e as u64}
}
"#;
const HARNESS: &str = r"
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdatomic.h>
#include <signal.h>
#include <unistd.h>
extern uint32_t loopback_mpsc(void*,size_t,uint64_t);
extern uint32_t setup(void*,size_t,uint64_t,uint64_t);
extern uint32_t put_one(void*,size_t,uint64_t,uint64_t,uint64_t);
extern uint64_t take_one(void*,size_t,uint64_t,uint64_t);
static _Alignas(64) uint64_t d[33];
enum { N=5000 };
static atomic_int ready;
static void *produce(void *arg){
 uintptr_t id=(uintptr_t)arg;
 atomic_fetch_add(&ready,1);
 while(atomic_load(&ready)<2){}
 for(unsigned i=0;i<N;i++){
   unsigned r;
   do {r=put_one(d,256,7,10+2*i+id,1);assert(r==0||r==3||r==4);} while(r);
 }
 return NULL;
}
static void trapped(int sig){_exit(*(volatile uint64_t*)&d[9]==123?0:1);}
int main(int argc,char **argv){
 alarm(30);
 if(argc>1){
   assert(!setup(d,256,2,123));
   for(int i=31;i>=0;i--)d[i+1]=d[i];
   signal(SIGILL,trapped);signal(SIGTRAP,trapped);signal(SIGABRT,trapped);
   put_one(d+1,256,7,55,1);
   return 2;
 }
 assert(!loopback_mpsc(d,256,UINT64_MAX));
 assert(!loopback_mpsc(d,256,0));
 for(unsigned i=0;i<4;i++)assert(setup(d,256,(uint64_t[]){0,1,3,1ULL<<63}[i],0)==1);
 assert(setup(d,255,2,0)==1);
 assert(!setup(d,256,2,0));
 assert(d[0]==7 && d[1]==2 && d[2]==64);
 for(int i=3;i<8;i++)assert(!d[i]);
 assert(put_one(d,255,7,10,1)==1 && put_one(d,256,8,10,1)==1);
 assert(put_one(d,256,7,10,0)==3 && d[8]==0);
 d[16]=2;
 assert(put_one(d,256,7,10,2)==3 && take_one(d,256,7,0)==2 && d[8]==0);
 d[16]=0;
 assert(!put_one(d,256,7,11,1));
 assert(take_one(d,256,8,0)==1 && take_one(d,255,7,0)==1);
 assert(take_one(d,256,7,0)==11);
 assert(!setup(d,256,2,0));
 // Producer zero reserved the head and stopped. Producer one published.
 assert(__sync_bool_compare_and_swap(&d[8],0,1));
 assert(!put_one(d,256,7,12,1));
 assert(take_one(d,256,7,0)==0);
 d[17]=11;__atomic_store_n(&d[16],1,__ATOMIC_RELEASE);
 assert(take_one(d,256,7,0)==11 && take_one(d,256,7,1)==12);
 assert(!setup(d,256,2,UINT64_MAX));
 pthread_t a,b;
 assert(!pthread_create(&a,NULL,produce,(void*)0));
 assert(!pthread_create(&b,NULL,produce,(void*)1));
 unsigned next[2]={0};
 for(uint64_t i=0;i<2*N;i++){
   uint64_t x;
   do {x=take_one(d,256,7,UINT64_MAX+i);} while(!x);
   assert(x>=10 && (x-10)/2==next[x%2]++);
 }
 assert(!pthread_join(a,NULL)&&!pthread_join(b,NULL));
 assert(next[0]==N && next[1]==N);
}
";

#[test]
fn ring() {
    use std::process::Command;
    let d = temp();
    fs::write(
        d.0.join("m.sx"),
        BENCH
            .replace("systems.dma_mpsc64", "m")
            .replace("producer_init,", "producer_init,consumer_init,")
            + WRAPPERS,
    )
    .unwrap();
    fs::write(d.0.join("probe.c"), HARNESS).unwrap();
    d.run(&["check", "m.sx"], "", None);
    for mode in ["--dev", "--release"] {
        d.run(&["build", "m.sx", mode, "--emit=obj"], "", None);
        assert!(
            Command::new("cc")
                .current_dir(&d.0)
                .args(["-pthread", "probe.c", "m.o", "-o", "probe"])
                .status()
                .unwrap()
                .success()
        );
        for args in [vec![], vec!["misaligned"]] {
            let result = Command::new(d.0.join("probe"))
                .current_dir(&d.0)
                .args(&args)
                .status()
                .unwrap();
            assert!(result.success(), "{mode} {args:?} {result}");
        }
    }
    d.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--debug-info",
            "--emit=llvm-ir",
        ],
        "",
        None,
    );
    let ir = fs::read_to_string(d.0.join("m.ll")).unwrap();
    for name in ["try_push", "try_pop"] {
        // Resolve the numbered LLVM symbol from its source name.
        let marker = format!(r#"DISubprogram(name: "{name}", linkageName: ""#);
        let symbol = ir.split_once(&marker).unwrap().1.split_once('"').unwrap().0;
        let body = ir
            .split("\ndefine ")
            .find(|f| f.lines().next().unwrap().contains(&format!("@{symbol}(")))
            .unwrap()
            .split_once("\n}")
            .unwrap()
            .0;
        let check = |start: &str, end: &str| {
            assert!(
                body.lines().any(|l| l.contains(start) && l.contains(end)),
                "{name}: {start} {end}"
            );
        };
        check("load atomic volatile i64", " acquire");
        check("store atomic volatile i64", " release");
        check("asm sideeffect", "memory");
        if name == "try_push" {
            check("cmpxchg volatile", "monotonic monotonic");
        }
    }
}

#[test]
fn targets() {
    let d = temp();
    for target in ["riscv32imac-unknown-none-elf", "thumbv7em-none-eabihf"] {
        fs::write(
            d.0.join("m.sx"),
            include_str!("../../../benchmarks/systems/dma_ring64.sx"),
        )
        .unwrap();
        d.run(&["check", "m.sx"], target, None);
        fs::write(d.0.join("m.sx"), BENCH).unwrap();
        d.run(&["check", "m.sx"], target, Some("E0604"));
    }
    fs::write(d.0.join("m.sx"),r"module m
import core.dma_mpsc {DmaMpsc64Consumer,try_pop};
fn leak(inout c:DmaMpsc64Consumer[u64],inout d:MutSlice[u8]@dma_shared)->u64@enclave {
 match try_pop[u64](inout c,inout d){Ok(o)=>match o {Option::Some(x)=>x,Option::None=>trap()},Err(_)=>trap()}
}").unwrap();
    d.run(&["check", "m.sx"], "", Some("E0401"));
}

#[test]
fn enclave_item_cannot_enter_dma_ring() {
    let d = temp();
    d.source(r"import core.dma_mpsc {DmaMpsc64Producer,try_push};
fn leak(inout p:DmaMpsc64Producer[u64],inout d:MutSlice[u8]@dma_shared,let x:u64@enclave)->Result[bool,u32] {
 try_push[u64](inout p,inout d,x,1u64)
}");
    d.run(&["check", "m.sx"], "", Some("E0412"));
}
