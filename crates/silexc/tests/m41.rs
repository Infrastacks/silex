#![forbid(unsafe_code)]
use std::{fmt::Write, fs, path::PathBuf, process::Command};
const BIN: &str = env!("CARGO_BIN_EXE_silexc");
struct Case(PathBuf);
impl Drop for Case {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Case {
    fn new(name: &str, src: &str) -> Self {
        let path = std::env::temp_dir().join(format!("m41-{name}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::write(path.join("m.sx"), src).unwrap();
        Self(path)
    }
    fn run(&self, args: &[&str], err: Option<&str>) -> String {
        let o = Command::new(BIN)
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap();
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(o.status.success(), err.is_none(), "{args:?} {msg}");
        if let Some(e) = err {
            assert!(msg.contains(e), "{args:?} {e}: {msg}");
        }
        msg
    }
}
const GENERIC: &str = r#"module m
trait Apply {
 fn id[T](let self,copy x:T)->T;
 fn repeat[const N:usize](let self,copy x:u8,let limit:usize)->[u8;N] requires limit>N;
}
struct C{}
impl Apply for C{
 fn id[U](let self,copy x:U)->U{x}
 fn repeat[const K:usize](let self,copy x:u8,let limit:usize)->[u8;K] requires limit>K{[x;K]}
}
fn via[T:Apply](let x:T)->u32{x.id[u32](42u32)}
test "specialize" {
 let c=C{};
 let a=c.repeat[3](7u8,4usize);
 if a[2]!=7u8 || via[C](c)!=42u32 || c.id[u8](1u8)!=1u8 {trap();}
}
"#;
#[test]
fn generic_methods() {
    let src = silex_fmt::format_source(GENERIC, silex_diag::FileId(0)).unwrap();
    let c = Case::new("positive", &src);
    c.run(&["fmt", "--check", "m.sx"], None);
    let ast = c.run(&["parse", "m.sx", "--ast=json"], None);
    assert!(ast.contains(r#""name":"N","const_type":"usize""#));
    let inspect = c.run(&["inspect", "m.sx", "--json"], None);
    assert!(
        inspect.contains(r#""method_generics":{"id":[{"name":"T","bounds":[]}],"repeat":[{"name":"N","const_type":"usize","bounds":[]}]}"#),
        "{inspect}"
    );
    c.run(&["test", "m.sx"], None);
    c.run(&["test", "m.sx", "--release"], None);
}
#[test]
fn invalid_methods() {
    let c = Case::new("invalid", "");
    for (code, src) in [
        (
            "E0228",
            r#"trait A{fn f[T](let self,let fs:cap Fs[ReadOnly,Root("/")]);}
struct C{}
impl A for C{fn f[T](let self,let fs:cap Fs[ReadWrite,Root("/")]){}}"#,
        ),
        (
            "E0228",
            "trait A{fn f[T](let self,let x:T);} struct C{} impl A for C{fn f[T](let self){}}",
        ),
        (
            "E0228",
            "trait A{fn f[T](let self,let x:u32@host);} struct C{} impl A for C{fn f[T](let self,let x:u32@enclave){}}",
        ),
        (
            "E0228",
            "trait A{fn f[T](let self,let x:u32)->u32 ensures result==x;} struct C{} impl A for C{fn f[T](let self,let x:u32)->u32 ensures result!=x{x}}",
        ),
        (
            "E0228",
            "trait A{fn f[const N:usize](let self,let v:usize)->usize requires v>N;} struct C{} impl A for C{fn f[const K:usize](let self,let v:usize)->usize requires v>2usize{v}}",
        ),
        ("E0228", "trait A[T]{fn f[T](let self);}"),
        (
            "E0228",
            "trait A{fn f[T](let self);} struct C[T]{} impl[T] A for C[T]{fn f[T](let self){}}",
        ),
        (
            "E0228",
            "trait A{fn f[T](let self);} struct C{} impl A for C{fn f[const N:usize](let self){}}",
        ),
        (
            "E0108",
            "trait A{fn f[const N:usize](let self);} struct C{} impl A for C{fn f[const M:u32](let self){}}",
        ),
        (
            "E0228",
            "trait A{fn f[T](let self);} struct C{} impl A for C{fn f[T,U](let self){}}",
        ),
        (
            "E0228",
            "trait M{} trait A{fn f[T:M](let self);} struct C{} impl A for C{fn f[T](let self){}}",
        ),
        (
            "E0228",
            "trait M{} trait A{fn f[T:M](let self);} struct C{} impl A for C{fn f[T:M](let self){}} fn g(let c:C){c.f[C]();}",
        ),
        (
            "E0228",
            "trait A{fn f[const N:usize](let self);} fn g[T:A](let c:T){c.f[2]();}",
        ),
        (
            "E0228",
            "trait A{fn f[T](let self);} struct C{} impl A for C{fn f[T](inout self){}}",
        ),
        (
            "E0228",
            "trait A{fn f[T](let self,copy x:T);} struct C{} impl A for C{fn f[T](let self,let x:T){}}",
        ),
        (
            "E0228",
            "trait A{fn f[T](let self)->u32;} struct C{} impl A for C{fn f[T](let self)->u32@enclave{0u32}}",
        ),
        (
            "E0228",
            "trait A{fn f[T](let self,let x:u32) requires x>0u32;} struct C{} impl A for C{fn f[T](let self,let x:u32) requires x>1u32{}}",
        ),
        (
            "E0202",
            "trait A{fn f[T](let self);} struct C{} impl A for C{fn f[T](let self){}} fn g(let c:C){c.f[u8,u32]();}",
        ),
    ] {
        fs::write(c.0.join("m.sx"), format!("module m {src}")).unwrap();
        let msg = c.run(&["check", "m.sx", "--diag=json"], Some(code));
        assert!(!msg.contains("panicked"), "{src}");
    }
}
#[test]
fn budget() {
    let c = Case::new(
        "recursive",
        "module m trait A{fn f[T](let self);} struct C{} impl A for C{fn f[T](let self){self.f[Option[T]]();}} fn g(let c:C){c.f[u8]();}",
    );
    c.run(&["check", "m.sx"], Some("E0805"));
}
#[test]
fn bounded_budget() {
    let c = Case::new(
        "bounded-budget",
        "module m trait A{fn f[T](let self);} struct C{} impl A for C{fn f[T](let self){self.f[Option[T]]();}} fn via[T:A](let c:T){c.f[u8]();} fn g(let c:C){via[C](c);}",
    );
    c.run(&["check", "m.sx"], Some("E0805"));
}
#[test]
fn grants() {
    check_grants(
        "grant",
        r#"fn use_it(let c:C,let fs:cap Fs[ReadOnly,Root("/")]){c.save[u8](fs);}"#,
    );
    check_grants(
        "bounded-grant",
        r#"fn via[T:Save](let c:T,let fs:cap Fs[ReadOnly,Root("/")]){c.save[u8](fs);} fn use_it(let c:C,let fs:cap Fs[ReadOnly,Root("/")]){via[C](c,fs);}"#,
    );
}
fn check_grants(name: &str, body: &str) {
    let c = Case::new(name, &format!("module m import b.lib {{C,Save}}; {body}"));
    fs::create_dir_all(c.0.join("vendor/b")).unwrap();
    fs::write(
        c.0.join("vendor/b/lib.sx"),
        r#"module b.lib
pub struct C{}
pub trait Save{fn save[T](let self,let fs:cap Fs[ReadOnly,Root("/")]);}
impl Save for C{fn save[T](let self,let fs:cap Fs[ReadOnly,Root("/")]){}}
"#,
    )
    .unwrap();
    let grant = r#""Fs[ReadWrite, Root(\"/\")]""#;
    for (own, edge) in [("", grant), (grant, ""), (grant, grant)] {
        fs::write(
            c.0.join("vendor/b/silex.toml"),
            format!("[policy]\ncapabilities=[{own}]"),
        )
        .unwrap();
        fs::write(c.0.join("silex.toml"),format!("[policy]\ncapabilities=[{grant}]\n[dependencies]\nb={{path=\"vendor/b\",capabilities=[{edge}]}}")).unwrap();
        c.run(&["lock", "."], None);
        c.run(
            &["check", "--locked", "."],
            (own.is_empty() || edge.is_empty()).then_some("E0503"),
        );
    }
}
#[test]
fn debug_gate() {
    let c = Case::new("gate", "module m");
    for args in [
        &["check", "-g"][..],
        &["test", "--release", "-g"],
        &["build", "--dev", "--debug-info", "--emit=llvm-ir"],
        &[
            "build",
            "--release",
            "--emit=llvm-ir",
            "--target=wasm32-wasip1",
            "-g",
        ],
        &["build", "--release", "--emit=ptx", "-g"],
    ] {
        c.run(&[args, &["m.sx", "--diag=json"]].concat(), Some("E0605"));
    }
}
fn word(bytes: &[u8], at: usize, n: usize) -> usize {
    bytes[at..at + n]
        .iter()
        .rev()
        .fold(0, |v, b| (v << 8) | usize::from(*b))
}
fn sections(obj: &[u8]) {
    let mut names = Vec::new();
    if obj.starts_with(b"\x7fELF") {
        let wide = obj[4] == 2;
        let w = if wide { 8 } else { 4 };
        let header = word(obj, if wide { 40 } else { 32 }, w);
        let i = if wide { 58 } else { 46 };
        let stride = word(obj, i, 2);
        let count = word(obj, i + 2, 2);
        let table = header + word(obj, i + 4, 2) * stride;
        let strings = word(obj, table + 8 + 2 * w, w);
        for j in 0..count {
            let at = header + j * stride;
            if word(obj, at + 8 + 3 * w, w) > 0 {
                let start = strings + word(obj, at, 4);
                names.push(obj[start..].split(|b| *b == 0).next().unwrap());
            }
        }
        for n in [".debug_info", ".debug_line"] {
            assert!(names.contains(&n.as_bytes()), "{n}");
        }
    } else {
        assert_eq!(&obj[..4], b"\xcf\xfa\xed\xfe");
        let mut at = 32;
        for _ in 0..word(obj, 16, 4) {
            if word(obj, at, 4) == 0x19 {
                for j in 0..word(obj, at + 64, 4) {
                    let s = at + 72 + j * 80;
                    if obj[s + 16..].starts_with(b"__DWARF\0") && word(obj, s + 40, 8) > 0 {
                        names.push(obj[s..s + 16].split(|b| *b == 0).next().unwrap());
                    }
                }
            }
            at += word(obj, at + 4, 4);
        }
        for n in ["__debug_info", "__debug_line"] {
            assert!(names.contains(&n.as_bytes()), "{n}");
        }
    }
}
#[test]
fn portable_debug() {
    let src = "module m\nfn plus(let a:u32)->u32{\n a+1u32\n}\nexport \"C\" fn inc(let x:u32)->u32{\n plus(x)\n}\n";
    let cases = [Case::new("root-one", src), Case::new("root-two", src)];
    for c in &cases {
        for t in [
            "aarch64-apple-darwin",
            "x86_64-unknown-none-elf",
            "aarch64-unknown-none-elf",
            "riscv32imac-unknown-none-elf",
            "thumbv7em-none-eabihf",
        ] {
            // Apple Clang can assemble RV32 bitcode even when it lacks the machine backend.
            let lto = t.starts_with("riscv")
                && !Command::new("clang")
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
            c.run(
                &[
                    "build",
                    "m.sx",
                    "--release",
                    "--freestanding",
                    "-g",
                    if lto {
                        "--emit=llvm-ir"
                    } else {
                        "--emit=obj,lib,llvm-ir"
                    },
                    "--target",
                    t,
                ],
                None,
            );
            if lto {
                let lib = Command::new("rustc")
                    .args(["--print", "target-libdir"])
                    .output()
                    .unwrap();
                let lib = PathBuf::from(String::from_utf8(lib.stdout).unwrap().trim());
                let mut clang = Command::new("clang");
                clang.args([
                    "--target=riscv32-unknown-none-elf",
                    "-march=rv32imac",
                    "-emit-llvm",
                    "-c",
                    "-x",
                    "ir",
                    "m.ll",
                    "-o",
                    "m.bc",
                ]);
                let mut lld = Command::new(lib.parent().unwrap().join("bin/rust-lld"));
                lld.args([
                    "-flavor",
                    "gnu",
                    "-r",
                    "-mllvm",
                    "-mattr=+m,+a,+c",
                    "m.bc",
                    "-o",
                    "m.o",
                ]);
                for mut cmd in [clang, lld] {
                    let out = cmd.current_dir(&c.0).output().unwrap();
                    assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
                }
            }
            let obj = fs::read(c.0.join("m.o")).unwrap();
            let ir = fs::read_to_string(c.0.join("m.ll")).unwrap();
            sections(&obj);
            if lto {
                use silex_codegen_mlir::native_verify::{NativeExpected, verify_native_object};
                verify_native_object(
                    &obj,
                    t,
                    &NativeExpected {
                        exports: ["inc".to_owned()].into(),
                        ..Default::default()
                    },
                )
                .unwrap();
            }
            for other in &cases {
                let path = other.0.file_name().unwrap().as_encoded_bytes();
                for data in [&obj[..], ir.as_bytes()] {
                    assert!(!data.windows(path.len()).any(|b| b == path));
                }
            }
            for marker in [
                "!llvm.dbg.cu",
                "FullDebug",
                "/silex",
                "silexc 2.17.0",
                "!DILocation(line: 3,",
                "!DILocation(line: 6,",
            ] {
                assert!(ir.contains(marker), "{marker} {ir}");
            }
            for def in ir.split("\ndefine ").skip(1) {
                let (header, body) = def.split_once("{\n").unwrap();
                assert!(header.contains("!dbg !"));
                for line in body.split_once("\n}").unwrap().0.lines() {
                    if !line.ends_with(':') && !line.is_empty() {
                        assert!(line.contains(", !dbg !"), "{line}");
                    }
                }
            }
        }
    }
}
#[test]
fn systems() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks/systems");
    for name in ["dma_ring64.sx", "verified_ring_codec.sx"] {
        for args in [&["check"][..], &["test"], &["fmt", "--check"]] {
            assert!(
                Command::new(BIN)
                    .current_dir(&dir)
                    .args(args)
                    .arg(name)
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
}

#[test]
fn enclosing_method_bounds() {
    for (name, source) in [
        (
            "alias",
            r#"module m
struct Data[const N:usize]{v:[u8;N]}
type Alias[const N:usize]=Data[N]; trait A{fn f[const N:usize](let self,let x:Alias[N],let i:usize)->usize requires i<N;}
struct C{}
impl A for C{fn f[const K:usize](let self,let x:Data[K],let i:usize)->usize requires i<K{x.v.len}}
test "nominal"{let c=C{};if c.f[2](Data[2]{v:[0u8;2]},0usize)!=2usize{trap();}}
"#,
        ),
        (
            "nominal",
            r#"module m
struct Data[const N:usize]{v:[u8;N]}
trait A{fn f[const N:usize](let self,let x:Data[N],let i:usize)->usize requires i<N;}
struct C{}
impl A for C{fn f[const K:usize](let self,let x:Data[K],let i:usize)->usize requires i<K{x.v.len}}
test "nominal"{let c=C{};if c.f[2](Data[2]{v:[0u8;2]},0usize)!=2usize{trap();}}
"#,
        ),
        (
            "projection_array",
            r#"module m
trait Limit{const MAX:usize;}
trait A{fn f[U:Limit](let self,let x:[u8;U::MAX])->usize;}
struct C{}
impl Limit for C{const MAX:usize=2usize;}
impl A for C{fn f[V:Limit](let self,let x:[u8;V::MAX])->usize{x.len}}
test "projection"{let c=C{};if c.f[C]([0u8;2])!=2usize{trap();}}
"#,
        ),
        (
            "projection",
            r#"module m
trait Limit{const MAX:usize;}
trait A{fn f[U:Limit,const N:usize](let self,let x:usize)->usize requires x>U::MAX;}
struct C{}
impl Limit for C{const MAX:usize=2usize;}
impl A for C{fn f[V:Limit,const K:usize](let self,let x:usize)->usize requires x>V::MAX{x}}
test "projection"{let c=C{};c.f[C,1](3usize);}
"#,
        ),
        (
            "outer",
            r#"module m
trait A[const X:usize]{fn f[const N:usize](let self,let v:usize)->usize requires v>X && v>N;}
struct C{}
impl A[2] for C{fn f[const K:usize](let self,let v:usize)->usize requires v>2usize && v>K{v}}
test "outer"{let c=C{};c.f[3](4usize);}
"#,
        ),
        (
            "type",
            r#"module m
trait Mark[X]{}
trait A[X]{fn f[U:Mark[X]](let self,copy u:U);}
struct C{}
impl Mark[u32] for C{}
impl A[u32] for C{fn f[V:Mark[u32]](let self,copy u:V){}}
fn g[T:A[u32]](let x:T){x.f[C](C{});}
test "bounded"{g[C](C{}); let x=C{}; x.f[C](C{});}
"#,
        ),
        (
            "bound",
            r#"module m
trait Mark[const X:usize]{}
trait A[const X:usize]{fn f[U:Mark[X]](let self,copy u:U);}
struct C{}
impl Mark[2] for C{}
impl A[2] for C{fn f[V:Mark[2]](let self,copy u:V){}}
fn g[T:A[2]](let x:T){x.f[C](C{});}
test "bounded"{g[C](C{}); let x=C{}; x.f[C](C{});}
"#,
        ),
    ] {
        let c = Case::new(name, source);
        c.run(&["test", "m.sx"], None);
    }
}

#[test]
fn package_debug_paths() {
    let c = Case::new(
        "package",
        r#"module m
import b.lib {word};
export "C" fn get(let bytes:Slice[u8])->u32{word(bytes)}
"#,
    );
    fs::create_dir_all(c.0.join("vendor/b")).unwrap();
    fs::write(c.0.join("silex.toml"), "[dependencies]\nb=\"vendor/b\"").unwrap();
    fs::write(c.0.join("vendor/b/silex.toml"), "").unwrap();
    fs::write(c.0.join("vendor/b/lib.sx"),"module b.lib import core.bytes {read_le_u32}; pub fn word(let data:Slice[u8])->u32{match read_le_u32(data,0usize){Option::Some(x)=>x,Option::None=>0u32}}").unwrap();
    c.run(&["lock", "."], None);
    c.run(
        &[
            "build",
            ".",
            "--locked",
            "--release",
            "--debug-info",
            "--emit=obj,llvm-ir",
            "--out",
            "out",
        ],
        None,
    );
    let ir = fs::read_to_string(c.0.join("out/m.ll")).unwrap();
    for name in ["m.sx", "vendor/b/lib.sx", "core/bytes.sx"] {
        assert_eq!(
            ir.matches(&format!(
                "!DIFile(filename: \"{name}\", directory: \"/silex\")"
            ))
            .count(),
            1,
            "{ir}"
        );
    }
    for file in fs::read_dir(c.0.join("out")).unwrap() {
        let data = fs::read(file.unwrap().path()).unwrap();
        let root = c.0.file_name().unwrap().as_encoded_bytes();
        assert!(!data.windows(root.len()).any(|w| w == root));
    }
}
#[test]
fn aligned_loopback() {
    let source = include_str!("../../../benchmarks/systems/dma_ring64.sx");
    let c = Case::new("dma", source);
    fs::write(
        c.0.join("run.c"),
        r"#include <stdint.h>
#include <stddef.h>
extern uint64_t loopback64(void *,size_t,uint32_t);
int main(void){
 _Alignas(64) uint32_t data[35]={0};
 if(loopback64(data,139,1)!=UINT64_C(4294967296)) return 2;
 for(uint32_t n=0;n<20;n++){
  if(loopback64(data,sizeof data,n)!=n || data[0]!=n || data[16]!=n || data[34]!=0) return 1;
 }
 return 0;
}
",
    )
    .unwrap();
    for args in [&["--dev"][..], &["--release", "-g"]] {
        c.run(&[&["build", "m.sx", "--emit=obj"][..], args].concat(), None);
        assert!(
            Command::new("cc")
                .current_dir(&c.0)
                .args(["run.c", "m.o", "-o", "probe"])
                .status()
                .unwrap()
                .success()
        );
        assert!(Command::new(c.0.join("probe")).status().unwrap().success());
    }
}
#[test]
fn clang_diagnostic_fails_debug_build() {
    use std::os::unix::fs::PermissionsExt;
    let c = Case::new("clang", r#"module m export "C" fn run()->u32{1u32}"#);
    let driver = c.0.join("clang");
    fs::write(
        &driver,
        r#"#!/bin/sh
PATH=${PATH#*:}
case " $* " in *" -c "*) echo "test warning" >&2;; esac
exec clang "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(driver, fs::Permissions::from_mode(0o700)).unwrap();
    let out = Command::new(BIN)
        .current_dir(&c.0)
        .env(
            "PATH",
            format!("{}:{}", c.0.display(), std::env::var("PATH").unwrap()),
        )
        .args([
            "build",
            "m.sx",
            "--release",
            "-g",
            "--emit=obj",
            "--diag=json",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success() && !c.0.join("m.o").exists());
    let msg =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(
        msg.contains("test warning") && msg.contains("E0603"),
        "{msg}"
    );
}

#[test]
fn dependency_signature_expands_in_its_own_module() {
    let c = Case::new(
        "imported-alias",
        r#"module m
import b.lib {A,Data};
struct C{}
impl A for C{fn f[const K:usize](let self,let x:Data[K],let i:usize)->usize requires i<K{x.v.len}}
test "nominal"{let c=C{};if c.f[2](Data[2]{v:[0u8;2]},0usize)!=2usize{trap();}}
"#,
    );
    fs::create_dir_all(c.0.join("vendor/b")).unwrap();
    fs::write(c.0.join("silex.toml"), "[dependencies]\nb=\"vendor/b\"").unwrap();
    fs::write(c.0.join("vendor/b/silex.toml"), "").unwrap();
    fs::write(
        c.0.join("vendor/b/lib.sx"),
        r"module b.lib
pub struct Data[const N:usize]{pub v:[u8;N]}
pub type Alias[const N:usize]=Data[N];
pub trait A{fn f[const N:usize](let self,let x:Alias[N],let i:usize)->usize requires i<N;}
",
    )
    .unwrap();
    c.run(&["lock", "."], None);
    c.run(&["test", ".", "--locked"], None);
}

#[test]
fn bare_stack() {
    let c = Case::new("bare-stack", "");
    // Exceed the IR frame limit before the call graph budget check runs.
    let mut huge = String::from("fn f(){");
    for i in 0..17 {
        write!(huge, "var x{i}:Arena[16777216]=Arena::new();").unwrap();
    }
    huge.push('}');
    for target in ["x86_64-unknown-none-elf", "aarch64-unknown-none-elf"] {
        for src in [
            "fn f(){f();}",
            "fn f(){var x:Arena[16385]=Arena::new();}",
            &huge,
        ] {
            fs::write(c.0.join("m.sx"), format!("module m {src}")).unwrap();
            c.run(
                &["check", "m.sx", "--target", target, "--diag=json"],
                Some("E0606_STACK_BUDGET_EXCEEDED"),
            );
        }
    }
}

#[test]
fn bare_attributes() {
    let c = Case::new(
        "attrs",
        r#"module m export "C" fn eq(let a:u64,let b:u64)->u8{ct_eq_u64(a,b)}"#,
    );
    for target in ["x86_64-unknown-none-elf", "aarch64-unknown-none-elf"] {
        c.run(
            &[
                "build",
                "m.sx",
                "--release",
                "--freestanding",
                "--emit=llvm-ir,mlir",
                "--target",
                target,
            ],
            None,
        );
        let ir = fs::read_to_string(c.0.join("m.ll")).unwrap();
        let mlir = fs::read_to_string(c.0.join("m.mlir")).unwrap();
        assert!(!ir.contains("probe-stack") && !mlir.contains("probe-stack"));
        assert_eq!(mlir.contains("noredzone"), target.starts_with("x86_64"));
        for name in [
            "@eq(",
            "@sx.dma(",
            "@__silex_ct_eq_u64(",
            "@__silex_ct_select_u64(",
            "@__silex_ct_eq_bytes(",
        ] {
            assert!(
                ir.lines()
                    .any(|l| l.starts_with("define ") && l.contains(name)),
                "{name}"
            );
        }
        for def in ir.split("\ndefine ").skip(1) {
            let header = def.split_once("{\n").unwrap().0;
            assert_eq!(
                header.contains("noredzone"),
                target.starts_with("x86_64"),
                "{header}"
            );
        }
    }
}

#[test]
fn contract_scope() {
    let src = "module m trait Limit{const MAX:usize;} trait A{fn f[U:Limit](let self,let x:usize) requires x>U::MAX;} struct Box[U]{} impl[U:Limit] A for Box[U]{fn f[V:Limit](let self,let x:usize) requires x>V::MAX{}}";
    let c = Case::new("scope", src);
    c.run(&["check", "m.sx"], None);
    fs::write(c.0.join("m.sx"), src.replace("V::MAX", "U::MAX")).unwrap();
    c.run(&["check", "m.sx"], Some("E0228"));
}
#[test]
fn bound_identity() {
    let c = Case::new(
        "identity",
        "module m trait M1{} trait M2{} trait A{fn f[M1:M1](let self);} struct C{} impl A for C{fn f[M2:M2](let self){}}",
    );
    c.run(&["check", "m.sx"], Some("E0228"));
}
#[test]
fn debug_entry() {
    let c = Case::new("entry", r#"module m export "C" fn get()->u32{1u32}"#);
    fs::write(c.0.join("a.sx"), "module a fn other(){}").unwrap();
    fs::write(c.0.join("silex.toml"), "").unwrap();
    c.run(
        &[
            "build",
            ".",
            "--release",
            "-g",
            "--emit=llvm-ir",
            "--out",
            "out",
        ],
        None,
    );
    let ir = fs::read_to_string(c.0.join("out/m.ll")).unwrap();
    let id = ir
        .lines()
        .find(|l| l.contains("!DIFile(filename: \"m.sx\""))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert!(
        ir.lines()
            .any(|l| l.contains("!DICompileUnit(") && l.contains(&format!("file: {id},"))),
        "{ir}"
    );
}
