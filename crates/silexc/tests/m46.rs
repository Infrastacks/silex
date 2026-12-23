#![forbid(unsafe_code)]
use std::{fs, path::PathBuf, process::Command};
const BIN: &str = env!("CARGO_BIN_EXE_silexc");
struct Case(PathBuf);
impl Drop for Case {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Case {
    fn new(name: &str, src: &str) -> Self {
        let path = std::env::temp_dir().join(format!("m46-{name}-{}", std::process::id()));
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
fn check(src: &str, err: Option<&str>) {
    let c = Case::new(
        std::thread::current().name().unwrap(),
        &format!("module m {src}"),
    );
    c.run(&["check", "m.sx", "--diag=json"], err);
}
#[test]
fn equality() {
    let src = r#"module m
trait Source{type Item; fn read(let self)->Self::Item;}
trait Reset{}
trait Consumer{fn take[S:Source[Item=u64]](let self,let s:S);}
trait Pair{type First;type Second;}
trait Map[A]{type Item;}
struct C{}
impl Source for C{type Item=u64;fn read(let self)->u64{42u64}}
impl Reset for C{}
impl Pair for C{type First=u32;type Second=u64;}
impl Map[u32] for C{type Item=u64;}
struct Box[T]{value:T}
fn plain[T:Source](let c:T)->T::Item{c.read()}
fn get[T:Source[Item=u64]](let c:T)->u64{let x:T::Item=c.read();x}
fn both[T:Source[Item=u64]+Reset](let c:T)->Box[T::Item]{let a:u64=plain[T](c);Box[T::Item]{value:a+get[T](c)}}
fn pair[T:Pair[First=u32,Second=u64]](let x:T::Second)->u64{x}
fn map[T:Map[u32,Item=U],U](copy x:T::Item)->U{x}
test "equality"{let b=both[C](C{});if map[C,u64](pair[C](b.value))!=84u64{trap();}}
"#;
    let fmt = silex_fmt::format_source(src, silex_diag::FileId(0)).unwrap();
    assert_eq!(
        fmt,
        silex_fmt::format_source(&fmt, silex_diag::FileId(0)).unwrap()
    );
    let c = Case::new("run", &fmt);
    c.run(&["fmt", "--check", "m.sx"], None);
    c.run(&["test", "m.sx"], None);
    c.run(&["test", "m.sx", "--release"], None);
    let inspect = || c.run(&["inspect", "--json", "m.sx"], None);
    let report = inspect();
    assert_eq!(report, inspect());
    assert!(
        report.contains(r#""bounds":["Source[Item = u64]"]"#),
        "{report}"
    );
}
#[test]
fn conflicts() {
    check(
        "trait A{type X;} fn f[T:A[X=u32]+A[X=u64]](){}",
        Some("E0234"),
    );
}
#[test]
fn diagnostics() {
    for (code, body) in [
        ("E0234", "fn f[T:A[X=u32,X=u64]](){}"),
        ("E0230", "fn f[T:A[Y=u32]](){}"),
        ("E0234", "fn f[T:A[X=u32]](){} fn g(){f[C]();}"),
        ("E0234", "fn f[T:A[X=u64]](){} fn g[T:A[X=u32]](){f[T]();}"),
        ("E0232", "trait B{type X;} fn f[T:A[X=u64]+B](let x:T::X){}"),
        ("E0805", "fn f[T:A[X=T::X]](){}"),
        ("E0805", "fn f[T:A[X=U::X],U:A[X=T::X]](){}"),
        ("E0406", "fn f[T:A[X=u64@enclave]](){}"),
        ("E0201", "fn f[T:A[X=Slice[u8]]](){}"),
        ("E0102", "fn f[T:A[X=u64,u32]](){}"),
        ("E0233", "struct D[T]{} fn g(let x:D[X=u64]){}"),
        ("E0233", "struct D{} impl A[X=u64] for D{}"),
        (
            "E0227",
            "struct D[T]{} trait B{} impl[T:A[X=u32]] B for D[T]{} impl[T:A[X=u64]] B for D[T]{}",
        ),
        ("E0234", "struct D[T:A[X=u32]]{v:T} fn g(let x:D[C]){}"),
        ("E0234", "enum D[T:A[X=u32]]{V(T)} fn g(let x:D[C]){}"),
        ("E0102", "fn f[T](){} fn g(){f[X=u64]();}"),
        ("E0230", "trait B{fn f[T:A[Y=u64]](let self,let x:T);}"),
        (
            "E0228",
            "trait B{fn f[T:A[X=u64]](let self,let x:T);} impl B for C{fn f[T:A[X=u32]](let self,let x:T){}}",
        ),
        (
            "E0234",
            "fn good[T:A[X=u64]](){} fn bad[T:A[X=u32]](){} fn g(){good[C]();bad[C]();}",
        ),
        ("E0202", "fn f[T:A[X=U],U](let x:T){} fn g(){f(C{});}"),
    ] {
        check(
            &format!("trait A{{type X;}} struct C{{}} impl A for C{{type X=u64;}} {body}"),
            Some(code),
        );
    }
}
#[test]
fn spaces() {
    let src = "trait A{type X;} struct C{} impl A for C{type X=u64;} struct Wrapper[T]{v:T} impl[T:A[X=u64]] Wrapper[T]{fn get(let self)->T::X{42u64}} fn read(let c:Wrapper[C]@enclave)->u64@enclave{c.get()}";
    check(src, None);
    check(&src.replace("->u64@enclave", "->u64@host"), Some("E0412"));
    let secret = "struct Secret{v:u32@enclave} trait A{type X;} struct C{} impl A for C{type X=Secret;} fn via[T:A[X=Secret]](let x:T::X)->T::X{x} fn read(let x:Secret@enclave)->Secret@host{via[C](x)}";
    check(secret, Some("E0401"));
}
#[test]
fn linear() {
    for (body, err) in [
        (
            "fn drop[T:A[X=WasiFd]](sink x:T::X){} fn f(sink x:WasiFd){drop[C](sink x);}",
            "E0301",
        ),
        (
            "fn twice[T:A[X=WasiFd]](sink x:T::X)->WasiFd{let y=sink x;sink x} fn f(sink x:WasiFd)->WasiFd{twice[C](sink x)}",
            "E0302",
        ),
    ] {
        let c = Case::new(
            "linear",
            &format!(
                "module m trait A{{type X;}} struct C{{}} impl A for C{{type X=WasiFd;}} {body}"
            ),
        );
        c.run(
            &["check", "m.sx", "--target=wasm32-wasip1", "--diag=json"],
            Some(err),
        );
    }
}

#[test]
fn methods_and_substitutions() {
    for src in [
        "trait A[const N:usize]{type X;} struct C{} impl A[1] for C{type X=u64;} fn via[T:A[1,X=u64]](let x:T::X)->u64{x} fn f()->u64{via[C](1u64)}",
        "trait A{type X;fn set(let self,let x:Self::X);} fn via[T:A[X=u64]](let c:T){c.set(1u64);}",
        "trait A{type X;} fn f[T:A[X=U],U](let x:T::X)->U{x} fn g[T:A[X=V],V](let x:T::X)->V{f[T,V](x)}",
        "trait A{type X;} struct C{} impl A for C{type X=u64;} struct Box[T]{v:T} impl[T:A] A for Box[T]{type X=T::X;} fn f[T:A[X=u64]](let x:T::X)->u64{x} fn g()->u64{f[Box[C]](42u64)}",
    ] {
        check(src, None);
    }
}

#[test]
fn method_scope() {
    check(
        "trait Source{type Item;} trait Sink{type In; fn drain[S:Source[Item=Self::In]](let self,let s:S);} struct C{} impl Sink for C{type In=u64;fn drain[S:Source[Item=Self::In]](let self,let s:S){}} fn run[T:Sink,S:Source[Item=T::In]](let t:T,let s:S){t.drain[S](s);}",
        None,
    );
    check(
        "trait Source{type Item;} trait Sink{fn drain[S:Source[Item=Self]](let self,let s:S);} struct C{} impl Sink for C{fn drain[S:Source[Item=Self]](let self,let s:S){}}",
        None,
    );
}
#[test]
fn inherited() {
    check(
        "trait Source{type Item;} trait Ops[U]{fn go[T:Source[Item=U]](let self,let x:T){}} struct C{} impl Ops[u64] for C{} impl Source for C{type Item=u64;} fn run(let c:C){c.go[C](c);}",
        None,
    );
}
#[test]
fn lengths() {
    let src = "const N:usize=4; trait A{type X;} struct C{} impl A for C{type X=[u8;4];} fn f[T:A[X=[u8;N]]+A[X=[u8;4]]](){} fn g(){f[C]();}";
    check(src, None);
    check(&src.replace("usize=4", "usize=5"), Some("E0234"));
}
#[test]
fn candidates() {
    check(
        "trait A{type X;} struct C{} impl A for C{type X=u64;} struct W[T]{v:T} trait P{fn go(let self)->u32;} trait Q{fn go(let self)->u64;} impl[T:A[X=u32]] P for W[T]{fn go(let self)->u32{1u32}} impl[T:A[X=u64]] Q for W[T]{fn go(let self)->u64{2u64}} fn run(let w:W[C])->u64{w.go()}",
        None,
    );
}
#[test]
fn forwarding() {
    check(
        "trait A{type X;} fn f[T:A[X=U],U](){} fn g[T:A](){f[T,T::X]();}",
        None,
    );
}
#[test]
fn substituted_conflict() {
    check(
        "trait A[B]{type X;} struct C{} impl A[u64] for C{type X=u32;} fn f[U,V,T:A[U,X=u32]+A[V,X=u64]](){} fn g(){f[u64,u64,C]();}",
        Some("E0234"),
    );
}
#[test]
fn leaks() {
    check(
        "trait A{type X;} struct C{} impl A for C{type X=u64;} fn via[T:A[X=u64]](let x:T::X)->T::X{x} fn r(let x:u64@enclave)->u64@host{via[C](x)}",
        Some("E0412"),
    );
    check(
        "trait A{type Item;} struct C{} impl A for C{type Item=u64;} struct Box[V]{v:V} fn r[T:A[Item=u64]](let x:Box[T::Item]@enclave)->u64@host{x.v} fn g(let x:Box[u64]@enclave)->u64@host{r[C](x)}",
        Some("E0412"),
    );
    let c = Case::new(
        "aggregate",
        "module m trait A{type Item;} struct C{} impl A for C{type Item=WasiFd;} struct Box[V]{v:V} fn drop[T:A[Item=WasiFd]](sink x:Box[T::Item]){} fn g(sink x:Box[WasiFd]){drop[C](sink x);}",
    );
    c.run(
        &["check", "m.sx", "--target=wasm32-wasip1", "--diag=json"],
        Some("E0301"),
    );
}
