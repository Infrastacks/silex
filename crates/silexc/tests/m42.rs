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
        let path = std::env::temp_dir().join(format!("m42-{name}-{}", std::process::id()));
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
fn decoder() {
    let src = r#"module m
 trait Decoder{type Output; fn decode(let self)->Self::Output;}
 struct C{}
 impl Decoder for C{type Output=u32;fn decode(let self)->u32{42u32}}
 struct Wrap[T]{inner:T}
 impl[T:Decoder] Decoder for Wrap[T]{type Output=T::Output; fn decode(let self)->Self::Output{self.inner.decode()}}
 fn via[T:Decoder](let x:T)->T::Output{let y:T::Output=x.decode();y}
 test "decode"{let x=Wrap[C]{inner:C{}};if via[Wrap[C]](x)!=42u32{trap();}}
 "#;
    let fmt = silex_fmt::format_source(src, silex_diag::FileId(0)).unwrap();
    let c = Case::new("decoder", &fmt);
    c.run(&["fmt", "--check", "m.sx"], None);
    assert!(
        c.run(&["parse", "m.sx", "--ast=json"], None)
            .contains("Output")
    );
    c.run(&["test", "m.sx"], None);
    c.run(&["test", "m.sx", "--release"], None);
}
#[test]
fn defaults() {
    let c = Case::new(
        "defaults",
        r#"module m
 const MIN:u32=1u32+1u32;
 trait A{fn id[T](let self,copy x:T)->T{x}
 fn repeat[const N:usize](let self,copy x:u8)->[u8;N]{[x;N]}
 fn f[T](let self,let x:u32)->u32 requires x>MIN ensures result==x{x}}
 struct C{} impl A for C{}
 struct D{} impl A for D{fn f[U](let self,let y:u32)->u32 requires y>MIN ensures result==y{y}}
 test "use"{let c=C{};let d=D{};let a=c.repeat[3](7u8); if c.id[u8](a[2])!=7u8 || c.f[u8](4u32)!=d.f[u8](4u32){trap();}}
 "#,
    );
    c.run(&["test", "m.sx"], None);
}
#[test]
fn diagnostics() {
    for (code, src) in [
        ("E0229", "trait A{type X;} struct C{} impl A for C{}"),
        ("E0230", "trait A{} struct C{} impl A for C{type X=u8;}"),
        ("E0231", "trait A{type X;type X;}"),
        (
            "E0231",
            "trait A{type X;} struct C{} impl A for C{type X=u8;type X=u8;}",
        ),
        (
            "E0232",
            "trait A{type X;} trait B{type X;} fn f[T:A+B](let x:T::X){}",
        ),
        ("E0233", "trait A{type X;} struct C[T]{x:T::X}"),
        ("E0233", "enum E[T]{X(T::X)}"),
        ("E0233", "type Bad[T]=T::X;"),
        (
            "E0233",
            "trait A[T]{} struct C[T]{} impl[T] A[T::X] for C[T]{}",
        ),
        ("E0233", "fn f[T:A[T::X]](){}"),
        ("E0233", "trait A{type X;} fn f[T:A](let x:T::X::Y){}"),
        (
            "E0406",
            "trait A{type X;} struct C{} impl A for C{type X=u8@host;}",
        ),
        ("E0406", "trait A{type X;} fn f[T:A](let x:T::X@host){}"),
        (
            "E0805",
            "trait A{type X;} struct C{} impl A for C{type X=Self::X;}",
        ),
        (
            "E0228",
            "trait A{fn f[T](let self,let x:u32)->u32 ensures result==x{x}} struct C{} impl A for C{fn f[U](let self,let y:u32)->u32{y}}",
        ),
        (
            "E0228",
            "trait A{fn f[T](let self,let x:u32){}} struct C{} impl A for C{fn f[U](let self,let y:u32) requires y>0u32{}}",
        ),
    ] {
        check(src, Some(code));
    }
    for (ty, code) in [
        ("Slice[u8]", "E0201"),
        ("cap Clock", "E0201"),
        ("Small", "E0703"),
    ] {
        check(
            &format!(
                "type Small=u32 where self>0; trait A{{type X;}} struct C{{}} impl A for C{{type X={ty};}} struct W[T]{{}} impl[T:A] A for W[T]{{type X=T::X;}}"
            ),
            Some(code),
        );
    }
    let mut decl = String::new();
    let mut defs = String::new();
    for i in 0..22 {
        writeln!(decl, "type A{i};").unwrap();
        writeln!(defs, "type A{i}=Pair[Self::A{},Self::A{}];", i + 1, i + 1).unwrap();
    }
    check(
        &format!(
            "struct Pair[T,U]{{a:T,b:U}} trait A{{{decl}type A22;}} struct C{{}} impl A for C{{{defs}type A22=u8;}}"
        ),
        Some("E0805"),
    );
}
#[test]
fn linear() {
    for (body, err) in [
        (
            "fn take[T:A](sink x:T::X)->T::X{sink x} fn f(sink x:WasiFd)->WasiFd{take[C](sink x)}",
            None,
        ),
        (
            "fn drop[T:A](sink x:T::X){} fn f(sink x:WasiFd){drop[C](sink x);}",
            Some("E0301"),
        ),
        (
            "fn f(let c:C,sink x:WasiFd){c.discard[u8](sink x);}",
            Some("E0301"),
        ),
    ] {
        let method = if body.contains("discard") {
            "fn discard[T](let self,sink x:Self::X){}"
        } else {
            ""
        };
        let c = Case::new(
            "linear",
            &format!(
                "module m trait A{{type X;{method}}} struct C{{}} impl A for C{{type X=WasiFd;}} {body}"
            ),
        );
        c.run(&["check", "m.sx", "--target=wasm32-wasip1"], err);
    }
}

#[test]
fn capability_edges() {
    let c = Case::new(
        "caps",
        "module m fn helper(let root:RootCap){let n=cap_net(root);} trait A{fn f[T](let self,let root:RootCap){helper(root);}} struct C{} impl A for C{} fn run(let c:C,let r:RootCap){c.f[u8](r);}",
    );
    fs::write(c.0.join("silex.toml"), "[policy]\ncapabilities=[\"Net\"]\n").unwrap();
    c.run(&["check", "m.sx"], Some("E0502"));
}
#[test]
fn spaces() {
    let src = "struct Secret{v:u32@enclave} trait A{type X;} struct C{} impl A for C{type X=Secret;} fn via[T:A](let x:T::X)->T::X{x} fn read(let x:Secret@enclave)->Secret@enclave{via[C](x)}";
    check(src, None);
    check(
        &src.replace("->Secret@enclave", "->Secret@host"),
        Some("E0401"),
    );
}
#[test]
fn unused_defaults() {
    for src in [
        "trait A{fn f[T](let self){missing();}}",
        "trait A{fn f[T](let self){var x:u32=x;}}",
        "trait A{fn f[T](let self){for i in 0usize..1usize{} let x=i;}}",
        "trait A{fn f[T](let self,let v:Option[u32])->u32{match v{Option::Some(x)=>x,Option::None=>x}}}",
        "trait A{fn f[const N:usize](let self)->usize{missing}}",
        "trait A{fn f[T](let self){missing();}} struct C{} impl A for C{fn f[U](let self){}}",
    ] {
        check(src, Some("E0208"));
    }
}
#[test]
fn projected_contract() {
    check(
        "trait A{type X;} struct C{} impl A for C{type X=u32;} fn id[T:A](let x:T::X)->T::X ensures result==x{x} fn f(let x:u32)->u32{id[C](x)}",
        None,
    );
}
#[test]
fn default_dependencies() {
    check(
        "struct Data[const N:usize]{v:[u8;N]} trait A{fn len[const N:usize](let self,let x:Data[N])->usize{x.v.len}} struct C{} impl A for C{} fn f(let c:C,let x:Data[3])->usize{c.len[3](x)}",
        None,
    );
    check(
        "fn helper[const N:usize](let x:u8)->[u8;N]{[x;N]} trait A{fn repeat[const N:usize](let self,let x:u8)->[u8;N]{helper[N](x)}} struct C{} impl A for C{} fn f(let c:C)->[u8;3]{c.repeat[3](1u8)}",
        None,
    );
}
#[test]
fn binding_dependencies() {
    check(
        "trait A{type X;type Y;fn f(let self)->Self::X;} struct C{} impl A for C{type X=Self::Y;type Y=u8;fn f(let self)->u8{1u8}}",
        None,
    );
    check("trait A{fn f(let self)->Self::Missing;}", Some("E0230"));
    check(
        "@scoped struct V{a:Slice[u8]} trait A{type X;} struct C{} impl A for C{type X=V;}",
        Some("E0201"),
    );
}
#[test]
fn computed_constants() {
    for (ty, value) in [
        ("bool", "1u32==1u32"),
        ("i32", "2i32-1i32"),
        ("u32", "1u32+1u32"),
    ] {
        let src = format!(
            "const MIN:{ty}={value}; const OTHER:{ty}={value}; trait A{{fn f[T](let self,let x:{ty}) requires x==MIN;}} struct C{{}} impl A for C{{fn f[U](let self,let y:{ty}) requires y==MIN{{}}}}"
        );
        check(&src, None);
        check(&src.replace("y==MIN", "y==OTHER"), Some("E0228"));
    }
}
#[test]
fn projected_owner_leak() {
    let c = Case::new(
        "owner",
        "module m trait A{type X;} struct C{} impl A for C{type X=u8;} struct W[T]{} impl[T] W[T]{fn leak(sink fd:WasiFd){}} fn via[T:A](sink fd:WasiFd){W[T::X]::leak(sink fd);} fn run(sink fd:WasiFd){via[C](sink fd);}",
    );
    c.run(&["check", "m.sx", "--target=wasm32-wasip1"], Some("E0301"));
}
#[test]
fn specialized_projections() {
    check(
        "trait A[const N:usize]{type X;fn get(let self)->Self::X;} struct C{} impl A[1] for C{type X=u8;fn get(let self)->u8{1u8}} impl A[2] for C{type X=u32;fn get(let self)->u32{2u32}} fn via[T:A[N],const N:usize](let x:T::X)->T::X{x} fn f(){let a:u8=via[C,1](1u8);let b:u32=via[C,2](2u32);}",
        None,
    );
}
#[test]
fn conditional_default() {
    check(
        "trait D{} struct C{} impl D for C{} trait Tr{fn a(let self)->u32;fn b(let self)->u32{self.a()}} struct W[T]{x:T} impl[T:D] Tr for W[T]{fn a(let self)->u32{1u32}} fn f(let w:W[C])->u32{w.b()}",
        None,
    );
}
#[test]
fn static_capability() {
    let c = Case::new(
        "static",
        "module m fn helper(let root:RootCap){let n=cap_net(root);} trait A{fn f(let root:RootCap);} struct C{} impl A for C{fn f(let root:RootCap){helper(root);}}",
    );
    fs::write(c.0.join("silex.toml"), "[policy]\ncapabilities=[\"Net\"]\n").unwrap();
    c.run(&["check", "m.sx"], Some("E0502"));
}
const PROJECT: &str = "trait A{type X;} struct C{} impl A for C{type X=u32;}";
#[test]
fn projected_alias() {
    check(
        &format!(
            "{PROJECT} type Dup[U]=Option[U]; fn f[T:A](let x:Dup[T::X])->Option[T::X]{{x}} fn g(let x:Option[u32])->Option[u32]{{f[C](x)}}"
        ),
        None,
    );
}
#[test]
fn projected_refinement() {
    let c = Case::new(
        "refined",
        &format!(
            "module m {PROJECT} type Small[U]=usize where self<size_of[U](); fn f[T:A](let x:Small[T::X])->usize{{x}} test \"size\"{{if f[C](3usize)!=3usize{{trap();}}}}"
        ),
    );
    c.run(&["test", "m.sx"], None);
    let file = c.0.join("m.sx");
    let src = fs::read_to_string(&file).unwrap();
    fs::write(file, src.replace("3usize", "4usize")).unwrap();
    c.run(&["test", "m.sx"], Some("E0702"));
}
#[test]
fn default_layout() {
    check(
        "trait A{type X;fn size[T](let self)->usize{size_of[Self::X]()}} struct C{} impl A for C{type X=u32;} fn f(let c:C)->usize{c.size[u8]()}",
        None,
    );
}
#[test]
fn literal_contracts() {
    for (ty, val) in [("i32", "-1"), ("bool", "true")] {
        check(
            &format!(
                "const V:{ty}={val}; trait A{{fn f[T](let self,let x:{ty}) requires x==V;}} struct C{{}} impl A for C{{fn f[U](let self,let y:{ty}) requires y==V{{}}}}"
            ),
            None,
        );
    }
}
#[test]
fn projected_arena() {
    check(
        &format!(
            "{PROJECT} fn f[T:A](){{var a:Arena[32]=Arena::new();arena_alloc_slice[T::X](inout a,1);}} fn g(){{f[C]();}}"
        ),
        None,
    );
}
#[test]
fn projected_inference() {
    let src = format!(
        "{PROJECT} fn f[T:A](let v:T::X,let x:T)->T::X{{v}} fn g(let c:C)->u32{{f(1u32,c)}}"
    );
    check(&src, None);
    check(&src.replace("1u32", "1u8"), Some("E0202"));
}
#[test]
fn cross_module_projections() {
    let mut d = silex_diag::DiagBag::new();
    let sources = [
        "module a pub trait A{type X;fn get(let self)->Self::X;fn size[T:A](let self,let x:T)->usize{size_of[T::X]()}} pub fn read[T:A](let x:T)->T::X{x.get()}",
        "module b import a {A,read}; struct C{} impl A for C{type X=u32;fn get(let self)->u32{1u32}} fn f(let c:C)->u32{let n=c.size[C](c);read[C](c)}",
    ];
    let modules: Vec<_> = sources
        .iter()
        .enumerate()
        .map(|(index, s)| {
            let m = silex_parser::parse_module(
                silex_diag::FileId(index.try_into().unwrap()),
                s,
                &mut d,
            )
            .unwrap();
            (format!("{}.sx", m.path[0].name), m)
        })
        .collect();
    let program = silex_typeck::check_package_with_policy(
        &modules,
        silex_typeck::BuildPolicy::default(),
        false,
        &mut d,
    );
    assert!(program.is_some() && !d.has_errors(), "{:?}", d.items());
}

#[test]
fn specialized_associated_constants() {
    for (first, second) in [(1, 2), (2, 1)] {
        let src = format!(
            r#"module m
 trait A[const I:usize]{{const N:usize;}}
 struct K{{}}
 impl A[1] for K{{const N:usize=3usize;}}
 impl A[2] for K{{const N:usize=5usize;}}
 fn f[T:A[I],const I:usize]()->usize{{T::N}}
 test "values"{{
 let a=f[K,{first}]();
 let b=f[K,{second}]();
 if a!={a}usize || b!={b}usize{{trap();}}
 }}"#,
            a = 2 * first + 1,
            b = 2 * second + 1
        );
        Case::new("specialized-values", &src).run(&["test", "m.sx"], None);
    }
}

#[test]
fn specialized_self_constants() {
    let c = Case::new(
        "specialized-self",
        "module m
 trait A[const I:usize]{const N:usize;fn get(let x:Self)->[u8;Self::N];}
 struct K{}
 impl A[1] for K{const N:usize=3usize;fn get(let x:Self)->[u8;3]{[0u8;3]}}
 impl A[2] for K{const N:usize=5usize;fn get(let x:Self)->[u8;5]{[0u8;5]}}",
    );
    for _ in 0..8 {
        c.run(&["check", "m.sx", "--diag=json"], None);
    }
}

#[test]
fn substituted_field_expansion_is_bounded() {
    let nest = |base: &str| format!("{}{base}{}", "Duo[".repeat(12), "]".repeat(12));
    for decl in ["struct Duo[T]{a:T,b:T}", "enum Duo[T]{A(T),B(T)}"] {
        check(
            &format!(
                "{decl} fn f[T]()->Option[{}]{{Option::None}} fn g(){{let x=f[{}]();}}",
                nest("T"),
                nest("u8")
            ),
            Some("E0805"),
        );
    }
}

#[test]
fn associated_constant_in_impl_target() {
    check(
        "trait A{const N:usize;} struct Wrap[T,U]{x:T,y:U} trait B{const M:usize;} impl[T:A] B for Wrap[T,[u8;T::N]]{const M:usize=1usize;}",
        None,
    );
}
