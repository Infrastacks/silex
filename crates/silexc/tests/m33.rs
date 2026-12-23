#![forbid(unsafe_code)]
use silex_diag::{DiagBag, FileId};
use std::{fs, path::PathBuf, process::Command};

fn check(sources: &[&str], error: Option<&str>) {
    let mut d = DiagBag::new();
    let modules: Vec<_> = sources
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            let m = silex_parser::parse_module(FileId(i.try_into().unwrap()), s, &mut d)?;
            Some((format!("{}.sx", m.path[0].name), m))
        })
        .collect();
    let ok = !d.has_errors()
        && silex_typeck::check_package_with_policy(
            &modules,
            silex_typeck::BuildPolicy::default(),
            false,
            &mut d,
        )
        .is_some_and(|ps| {
            ps.iter()
                .all(|p| silex_refine::verify_program(p, &mut d).is_some())
        });
    assert_eq!(ok, error.is_none(), "{sources:?}: {:?}", d.items());
    if let Some(code) = error {
        assert!(
            d.items()
                .iter()
                .any(|x| format!("{:?}", x.code).starts_with(code)),
            "{sources:?}: {:?}",
            d.items()
        );
    }
}
const METHODS: &str = r#"module m
struct Box[T]{x:T}
impl[T] Box[T]{
 fn new(let x:T)->Self{Self{x:x}}
 fn len(let self)->T{self.x}
 fn set(inout self,let v:T){self.x=v;}
 fn take(sink self)->T{self.x}
 fn get(copy self)->T{self.x}
}
enum E{A,B}
impl E{fn one(let self)->u32{1u32} fn make()->E{E::A}}
trait Size{const N:usize;}
fn length[T:Size](let a:[u8;T::N])->usize{a.len()}
fn run()->u32{
var c=Box[u32]::new(7u32);
(inout c).set(cast_value());
let n=Box[u32]::len(c)+c.len()+c.get()+E::make().one();
n+(sink c).take()
}
fn cast_value()->u32{3u32}
fn next(inout i:u32)->Box[u32]{i=i+1;Box[u32]::new(i)}
test "modes"{if run()!=13u32{trap();} var i=0u32;let n=next(inout i).len();if n!=1u32||i!=1u32{trap();}}
"#;
#[test]
fn modes_and_format() {
    let formatted = silex_fmt::format_source(METHODS, FileId(0)).unwrap();
    assert_eq!(
        formatted,
        silex_fmt::format_source(&formatted, FileId(0)).unwrap()
    );
    check(&[&formatted], None);
    let dir = temp("modes");
    fs::write(dir.join("m.sx"), formatted).unwrap();
    for profile in [None, Some("--release")] {
        run(Command::new(BIN)
            .current_dir(&dir)
            .args(["test", "m.sx"])
            .args(profile));
    }
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn traits() {
    check(
        &[
            "module m struct C{pub off:usize} trait A{fn step(inout self) ensures self.off==old(self.off)+1;} impl A for C{fn step(inout self) ensures self.off==old(self.off)+1 {self.off=self.off+1;}} fn f(inout c:C) ensures c.off==old(c.off)+1 {(inout c).step();}",
        ],
        None,
    );

    check(
        &["module m struct C{n:u32}
 trait A{fn a(let self);fn b(copy self);fn c(inout self);fn d(sink self);}
 impl A for C{fn a(let self){}fn b(copy self){}fn c(inout self){}fn d(sink self){}}
 trait B{fn a(let self);}
 impl B for C{fn a(let self){}}
 fn bounded[T:A](let x:T){x.a();}
 fn run(){var x=C{n:1u32};bounded(x);x.b();(inout x).c();(sink x).d();}"],
        None,
    );
    check(
        &[
            "module m struct X{} trait A{fn a(let self);} trait B{fn a(let self);} impl A for X{fn a(let self){}} impl B for X{fn a(let self){}} fn f(let x:X){x.a();}",
        ],
        Some("E0228"),
    );
}
#[test]
fn declarations() {
    check(&["module m struct C{} impl C{fn m[T](let self){}}"], None);
    check(&["module m struct C{} trait A{fn m[T](let self){}}"], None);
    for (bad, code) in [
        ("impl C{fn m(self){}}", "E0102"),
        ("impl C{fn m(let self:C){}}", "E0102"),
        ("impl C{fn m(let n:u32,let self){}}", "E0102"),
        ("fn m(let self){}", "E0102"),
        (
            "trait A{fn m(let self);} impl A for C{fn m[T](let self){}}",
            "E0228",
        ),
        ("impl C{fn m(let self)->u32 where self>0{1u32}}", "E0703"),
        ("trait A{fn m(let self)->u32 where self>0;}", "E0703"),
        ("impl C{fn m(){}} impl C{fn m(){}}", "E0228"),
        ("enum E{M} impl E{fn M(){}}", "E0228"),
        ("impl u32{}", "E0226"),
        ("impl[C] C{}", "E0226"),
        ("impl[T] C{}", "E0228"),
        ("impl Slice[u8]{}", "E0226"),
        ("fn f(inout x:C){let y=(inout x);}", "E0112"),
        ("fn m(let x:C){} fn f(let x:C){x.m();}", "E0228"),
        ("fn f(let x:C){x.trap();}", "E0228"),
        ("impl C{fn m(let x:C){}} fn f(let x:C){x.m();}", "E0228"),
    ] {
        check(&[&format!("module m struct C{{}} {bad}")], Some(code));
    }
    let a = "impl C{fn m(let self){}}";
    let b = "trait A{fn m(let self);} impl A for C{fn m(let self){}}";
    for pair in [format!("{a}{b}"), format!("{b}{a}")] {
        check(&[&format!("module m struct C{{}} {pair}")], Some("E0228"));
    }
}
#[test]
fn visibility() {
    let a = "module a pub struct C{} impl C{fn hidden(let self){} pub fn visible(let self){self.hidden();}}";
    check(
        &[
            a,
            "module b import a {C}; fn f(let c:C){c.visible();C::visible(c);}",
        ],
        None,
    );
    for call in ["c.hidden()", "C::hidden(c)"] {
        check(
            &[
                a,
                &format!("module b import a {{C}}; fn f(let c:C){{{call};}}"),
            ],
            Some("E0228"),
        );
    }
    for head in ["impl C{}", "type D=C; impl D{}"] {
        check(
            &[a, &format!("module b import a {{C}}; {head}")],
            Some("E0226"),
        );
    }
}
#[test]
fn ownership() {
    for (mode, call, code) in [
        ("inout", "c.m()", "E0112"),
        ("sink", "c.m()", "E0112"),
        ("sink", "C::m(c)", "E0112"),
        ("let", "(inout c).m()", "E0112"),
        ("copy", "(inout c).m()", "E0112"),
        ("sink", "(inout c).m()", "E0112"),
        ("let", "(sink c).m()", "E0112"),
        ("copy", "(sink c).m()", "E0112"),
        ("inout", "(sink c).m()", "E0112"),
        ("sink", "(sink c).m();c.n", "E0201"),
    ] {
        check(
            &[&format!(
                "module m struct C{{n:u32}} impl C{{fn m({mode} self){{}}}} fn f(){{var c=C{{n:0u32}};{call};}}"
            )],
            Some(code),
        );
    }
    for (mode, arg) in [("let", "c"), ("inout", "inout c")] {
        check(
            &[&format!(
                "module m struct C{{}} impl C{{fn m(inout self,{mode} other:C){{}}}} fn f(inout c:C){{(inout c).m({arg});}}"
            )],
            Some("E0203"),
        );
    }
}
const BIN: &str = env!("CARGO_BIN_EXE_silexc");
fn temp(name: &str) -> PathBuf {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../target/m33-{name}-{}", std::process::id()));
    fs::create_dir_all(&p).unwrap();
    p
}
fn run(cmd: &mut Command) {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{cmd:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
#[test]
fn native() {
    let dir = temp("native");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks/systems");
    fs::write(
        dir.join("main.c"),
        r"#include <stdint.h>
#include <stddef.h>
extern uint32_t verified_frame_cursor(const uint8_t*,size_t);
extern uint32_t spsc_host_pipeline(uint8_t*,size_t,uint32_t);
int main(void){
 uint32_t status=0;
 uint8_t b[8]={0,0,0,0,1,2,3,4};
 if(verified_frame_cursor(b,7)||verified_frame_cursor(b,8)!=0x01020304)return 1;
 b[4]=b[5]=b[6]=b[7]=0;
 if(verified_frame_cursor(b,8))return 2;
 return spsc_host_pipeline((uint8_t*)&status,4,73)!=73||status!=73;
}",
    )
    .unwrap();
    for profile in ["--dev", "--release"] {
        for name in ["verified_frame_cursor", "spsc_host_pipeline"] {
            run(Command::new(BIN)
                .arg("build")
                .arg(root.join(format!("{name}.sx")))
                .args([profile, "--emit=obj", "--out"])
                .arg(&dir));
        }
        run(Command::new("cc").current_dir(&dir).args([
            "main.c",
            "verified_frame_cursor.o",
            "spsc_host_pipeline.o",
            "-o",
            "probe",
        ]));
        run(&mut Command::new(dir.join("probe")));
    }
    let src = fs::read_to_string(root.join("verified_frame_cursor.sx")).unwrap();
    check(
        &[&src.replace(
            "let valid = check_word(word)?;",
            "self.off = 0usize; let valid = check_word(word)?;",
        )],
        Some("E0702"),
    );
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn stream() {
    if std::env::var("SILEX_REQUIRE_WASM_TOOLS").as_deref() != Ok("1") {
        return;
    }
    let dir = temp("stream");
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../benchmarks/wasi_fs/wasi_stream_hash.sx");
    run(Command::new(BIN)
        .arg("build")
        .arg(src)
        .args([
            "--release",
            "--target",
            "wasm32-wasip1",
            "--emit=wasm",
            "--require-wasm-tools",
            "--out",
        ])
        .arg(&dir));
    run(Command::new("node").current_dir(&dir).args(["-e",r"
const assert=require('node:assert/strict'), crypto=require('node:crypto');
const mod=new WebAssembly.Module(require('fs').readFileSync('wasi_stream_hash.wasm'));
assert.deepEqual(WebAssembly.Module.imports(mod).map(x=>[x.module,x.name]).sort(),['fd_read','fd_write'].map(n=>['wasi_snapshot_preview1',n]));
for(const [size,mode,expected] of [[0,'ok',0],[1025,'ok',0],[5,'zero',61],[5,'bad',61],[5,'error',29]]){
 let input=Buffer.alloc(size,97),offset=0,output=[],calls=0;
 const io=read=>(fd,i,num,s)=>{
 assert.ok(++calls<1000);assert.equal(num,1);assert.equal(fd,read?0:1);
 const v=new DataView(x.memory.buffer),len=v.getUint32(i+4,true);
 const b=new Uint8Array(x.memory.buffer,v.getUint32(i,true),len);
 let n=Math.min(len,read?Math.min(size-offset,7):3);
 if(read){b.set(input.subarray(offset,offset+n));offset+=n;}
 else if(mode==='zero')n=0;
 else if(mode==='bad')n=len+1;
 else if(mode==='error')return 29;
 else output.push(...b.slice(0,n));
 v.setUint32(s,n,true);return 0;
 };
 const {exports:x}=new WebAssembly.Instance(mod,{wasi_snapshot_preview1:{fd_read:io(true),fd_write:io(false)}});
 assert.equal(x.wasi_stream_hash(),expected);
 if(!expected)assert.deepEqual(Buffer.from(output),crypto.createHash('sha256').update(input).digest());
}"]));
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn audit_regressions() {
    // H-1: inherent impl on built-in tuple types must fail closed with E0226 (1-module & 2-module).
    check(
        &[
            "module m\nimpl[A, B] (A, B) { pub fn sw(let self) -> u32 { 1u32 } }\nfn g() -> u32 { let t = (1u32, 2u32); t.sw() }",
        ],
        Some("E0226"),
    );
    check(
        &[
            "module a\npub struct S { v: u32 }\nimpl[A, B] (A, B) { pub fn sw(let self) -> u32 { 1u32 } }",
            "module b\nimport a { S }\nimpl[A, B] (A, B) { pub fn sw(let self) -> u32 { 2u32 } }\nfn g(let s: S) -> u32 { let t = (s.v, 2u32); t.sw() }",
        ],
        Some("E0226"),
    );
    // M-1: pub kernel fn / pub comptime fn in inherent impl must be rejected at parse time.
    check(
        &["module m\nstruct C { n: u32 }\nimpl C { pub kernel fn k(let x: u32) {} }"],
        Some("E0102"),
    );
    check(
        &["module m\nstruct C { n: u32 }\nimpl C { pub comptime fn k() -> u32 { 1u32 } }"],
        Some("E0102"),
    );
    // M-2: trait and impl must agree on whether param 0 is a `self` receiver (E0228).
    check(
        &[
            "module m\nstruct C { n: u32 }\ntrait A { fn a(sink self) -> u32; }\nimpl A for C { fn a(sink c: C) -> u32 { c.n } }",
        ],
        Some("E0228"),
    );
    check(
        &[
            "module m\nstruct C { n: u32 }\ntrait A { fn a(let self) -> u32; }\nimpl A for C { fn a(let c: C) -> u32 { c.n } }",
        ],
        Some("E0228"),
    );
    check(
        &[
            "module m\nstruct C { n: u32 }\ntrait A { fn a(sink x: Self) -> u32; }\nimpl A for C { fn a(sink self) -> u32 { self.n } }",
        ],
        Some("E0228"),
    );
    // M-3: `(inout x).m()` and `(sink x).m()` immediately after `if`/`while` blocks parse as statements.
    check(
        &[r"
module m
struct C { n: u32 }
impl C {
    pub fn set(inout self, copy v: u32) { self.n = v; }
    pub fn take(sink self) -> u32 { self.n }
}
fn run_after_blocks(copy b: bool) -> u32 {
    var x = C { n: 0u32 };
    if b { x.n = 1u32; }
    (inout x).set(2u32);
    while false { break; }
    (sink x).take()
}
"],
        None,
    );
    // L-5: `pub fn` inside inherent impl survives formatter round-trip.
    let src = "module m\nstruct C{n:u32}\nimpl C{pub fn set(inout self,copy v:u32){self.n=v;}pub fn get(let self)->u32{self.n}}\nfn f()->u32{var c=C{n:1u32};if true{c.n=2u32;}(inout c).set(3u32);c.get()}\n";
    let formatted = silex_fmt::format_source(src, FileId(0)).unwrap();
    assert_eq!(
        formatted,
        silex_fmt::format_source(&formatted, FileId(0)).unwrap()
    );
    check(&[&formatted], None);
}
