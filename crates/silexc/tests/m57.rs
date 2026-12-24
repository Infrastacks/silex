#![forbid(unsafe_code)]

use std::{fs, path::PathBuf, process::Command};

struct Case(PathBuf);
impl Case {
    fn new() -> Self {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../target/m57-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn run(&self, src: &str, args: &str, code: &str) -> String {
        fs::write(self.0.join("m.sx"), format!("module m\n{src}")).unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&self.0)
            .env("SILEX_CACHE_DIR", "")
            .args(args.split_whitespace())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(
            o.status.success() == code.is_empty() && text.contains(code),
            "{args}: {text}"
        );
        text
    }
    fn execute(&self, src: &str) {
        self.run(src, "check --no-cache m.sx", "");
        for args in ["test m.sx --no-cache", "test --release m.sx --no-cache"] {
            self.run(src, args, "");
        }
    }
}
impl Drop for Case {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn chain() {
    Case::new().execute(
        r#"trait Read{fn read(let self)->u32;}
trait Link{type A:Link+Read;}
struct S{}
impl Read for S{fn read(let self)->u32{42u32}}
impl Link for S{type A=S;}
fn get[T:Link](let x:T::A,let y:T::A::A,let z:T::A::A::A)->u32{x.read()+y.read()+z.read()}
test "chain"{if get[S](S{},S{},S{})!=126u32{trap();}}"#,
    );
}
#[test]
fn marker() {
    Case::new().execute(
        r#"fn dup[T:Copy](copy x:T)->T{let y=x;x}
test "copy"{if dup[u32](42u32)!=42u32{trap();}}"#,
    );
}
#[test]
fn dispatch() {
    Case::new().execute(
        r#"trait Read{fn read(let self)->u32;}
struct A{} struct B{}
impl Read for A{fn read(let self)->u32{1u32}}
impl Read for B{fn read(let self)->u32{2u32}}
test "dispatch"{let d:dyn Read[A,B]=B{};if d.read()!=2u32{trap();}}"#,
    );
}

impl Case {
    fn reject(&self, src: &str, code: &str) {
        let args = "check --no-cache --diag=json m.sx";
        let first = self.run(src, args, code);
        assert_eq!(first, self.run(src, args, code));
    }
}
#[test]
fn dispatch_modes() {
    Case::new().execute(r#"trait Counter{fn read(let self)->u32;fn inc(inout self,copy by:u32);fn value(copy self)->u32;}
struct A{n:u32} struct B{n:u32}
impl Counter for A{fn read(let self)->u32{self.n} fn inc(inout self,copy by:u32){self.n=self.n+by;} fn value(copy self)->u32{self.n}}
impl Counter for B{fn read(let self)->u32{self.n} fn inc(inout self,copy by:u32){self.n=self.n+by+1u32;} fn value(copy self)->u32{self.n}}
fn dup[T:Copy](copy x:T)->T{x}
fn run(inout d:dyn Counter[A,B])->u32{(inout d).inc(2u32);d.read()}
test "both"{var d:dyn Counter[A,B]=B{n:4u32};if run(inout d)!=7u32{trap();}let b=dup[dyn Counter[A,B]](d);if b.value()!=7u32{trap();} var a:dyn Counter[A,B]=A{n:1u32};if run(inout a)!=3u32{trap();}}"#);
}
const LINEAR: &str = r"trait Close{fn read(let self)->u32;fn close(sink self)->u32;}
linear struct Owned{n:u32} struct Empty{}
impl Close for Owned{fn read(let self)->u32{self.n} fn close(sink self)->u32{let Owned{n}=sink self;n}}
impl Close for Empty{fn read(let self)->u32{0u32} fn close(sink self)->u32{0u32}}";
#[test]
fn linear_dispatch() {
    let c = Case::new();
    c.execute(&format!(r#"{LINEAR} test "close"{{let x=Owned{{n:9u32}};let d:dyn Close[Empty,Owned]=sink x;if d.read()!=9u32{{trap();}}if (sink d).close()!=9u32{{trap();}}}}"#));
    for body in ["", "if flag{(sink d).close();}"] {
        c.reject(
            &format!(
                "{LINEAR} fn f(let flag:bool){{let d:dyn Close[Empty,Owned]=Empty{{}};{body}}}"
            ),
            "E0301",
        );
    }
    c.reject(
        &format!("{LINEAR} fn need[T:Copy](){{}} fn f(){{need[dyn Close[Empty,Owned]]();}}"),
        "E0228",
    );
    c.reject(
        &format!(
            "{LINEAR} fn f(sink d:dyn Close[Empty,Owned]){{(sink d).close();(sink d).close();}}"
        ),
        "E0302",
    );
}
#[test]
fn invalid_dispatch() {
    let c = Case::new();
    let src = "trait V{} struct A{} struct B{} impl V for A{}";
    c.reject(
        &format!(r#"{src} extern "C" cap(Crypto){{fn f(let d:dyn V[A]);}}"#),
        "E0601",
    );
    c.reject(
        &format!("{src} type Alias=A; fn f(let d:dyn V[A,Alias]){{}}"),
        "E0236",
    );
    for types in ["", "A,A", "A,B", "B", &vec!["A"; 65].join(",")] {
        c.reject(&format!("{src} fn f(let d:dyn V[{types}]){{}}"), "E0236");
    }
    for sig in [
        "fn bad(let self)->Self",
        "fn bad[T](let self,let x:T)",
        "fn bad(let self,let x:Self)",
    ] {
        let body = if sig.ends_with("->Self") { "A{}" } else { "" };
        c.reject(&format!("trait V{{{sig};}} struct A{{}} impl V for A{{{sig}{{{body}}}}} fn f(let d:dyn V[A]){{}}"),"E0236");
    }
    c.reject(
        &format!(r#"{src} export "C" fn f(let d:dyn V[A]){{}}"#),
        "E0601",
    );
    c.reject("trait V{type X;fn get(let self)->Self::X;} struct A{} struct B{} impl V for A{type X=u32;fn get(let self)->u32{1u32}} impl V for B{type X=u64;fn get(let self)->u64{1u64}} fn f(let d:dyn V[A,B]){}","E0236");
}
#[test]
fn dispatch_boundaries() {
    let c = Case::new();
    c.reject("trait V{} struct Secret{n:u32@enclave} struct A{} impl V for A{} impl V for Secret{} fn leak(let s:Secret@enclave)->dyn V[A,Secret]@host{s}","E0412");
    fs::write(
        c.0.join("silex.toml"),
        "[policy]\ncapabilities=[\"Crypto\"]\n",
    )
    .unwrap();
    c.reject("trait V{fn run(let self,let r:RootCap);} struct A{} struct B{} impl V for A{fn run(let self,let r:RootCap){}} impl V for B{fn run(let self,let r:RootCap){let c=cap_crypto(r);}} fn run(let d:dyn V[A,B],let r:RootCap){d.run(r);}","E0502");
}
#[test]
fn bad_chains() {
    let c = Case::new();
    c.reject("trait A{type X;} fn f[T:A](let x:T@host::X){}", "E0233");
    for decl in [
        "trait B{} trait A{type X:B;}",
        "trait B{type Y;} trait C{type Y;} trait A{type X:B+C;}",
    ] {
        c.reject(&format!("{decl} fn f[T:A](let x:T::X::Y){{}}"), "E0233");
    }
    c.reject(
        &format!(
            "trait A{{type X:A;}} fn f[T:A](let x:T{}){{}}",
            "::X".repeat(17)
        ),
        "E0113",
    );
    c.reject("trait A{type X:B+C;} trait B{fn v(let self);} trait C{fn v(let self);} fn f[T:A](let x:T::X){x.v();}","E0228");
}
#[test]
fn copy_evidence() {
    Case::new().execute(r#"trait Boxed{type Item:Copy;}
struct S{x:u32} enum E{V(S)} impl Boxed for S{type Item=E;}
fn twice[T:Copy](copy x:T)->T{let a=x;x}
fn forward[T:Copy](let x:T)->T{twice[T](x)}
fn via[T:Boxed](copy x:T::Item)->T::Item{forward[T::Item](x)}
test "copy"{let e=E::V(S{x:4u32});let a=via[S](e);let b=forward[E](e);let s=forward[S](S{x:2u32});if s.x!=2u32{trap();}}"#);
}
#[test]
fn reject_copy() {
    let c = Case::new();
    c.reject(
        "struct Needs[T:Copy]{v:T} struct Holder{a:Needs[N]} struct N{x:AtomicU32}",
        "E0228",
    );
    c.reject("trait V{} struct W[T]{x:T} impl[T:Copy] V for W[T]{} struct H{d:dyn V[W[N]]} struct N{x:AtomicU32}","E0236");
    for src in ["trait Copy{}", "struct A{} impl Copy for A{}"] {
        c.reject(src, "E0235");
    }
    for ty in [
        "L",
        "Option[L]",
        "AtomicU32",
        "MmioRegion",
        "SpscChannel[u32,2]",
        "Aggregate",
    ] {
        c.reject(&format!("linear struct L{{}} struct Aggregate{{x:AtomicU32}} fn need[T:Copy](){{}} fn f(){{need[{ty}]();}}"),"E0228");
    }
    for ty in [
        "V",
        "MutSlice[u8]",
        "Slice[u8]",
        "cap Crypto",
        "RootCap",
        "Arena[8]",
    ] {
        c.reject(
            &format!(
                "@scoped struct V{{buf:Slice[u8]}} fn need[T:Copy](){{}} fn f(){{need[{ty}]();}}"
            ),
            "E0201",
        );
    }
    c.reject(
        "trait Boxed{type Item:Copy;} linear struct L{} struct A{} impl Boxed for A{type Item=L;}",
        "E0228",
    );
    c.reject("trait Boxed{type Item:Copy;} struct N{x:AtomicU32} struct A{} impl Boxed for A{type Item=N;}","E0228");
    c.reject("fn need[T:Copy](){} fn f[T](){need[T]();}", "E0228");
}
#[test]
fn equality_and_generic_dispatch() {
    Case::new().execute(r#"trait Outer{type A;} trait Inner{type B;fn get(let self)->Self::B;}
struct S{} struct X{} impl Outer for S{type A=X;} impl Inner for X{type B=u32;fn get(let self)->u32{9u32}}
fn projected[T:Outer[A=X]](let x:T::A)->T::A::B{x.get()}
trait Add[T]{fn add(let self,copy a:T)->T;}
impl Add[u32] for S{fn add(let self,copy a:u32)->u32{a+1u32}}
impl Add[u32] for X{fn add(let self,copy a:u32)->u32{a+2u32}}
fn plus(let d:dyn Add[u32][S,X])->u32{d.add(2u32)}
test "equality"{if projected[S](X{})!=9u32{trap();} if plus(X{})!=4u32{trap();}}"#);
}
#[test]
fn structural_copy() {
    Case::new().execute(
        r#"struct Pair[T]{a:T,b:T} trait Boxed{type X:Copy;}
impl[T:Copy] Boxed for Pair[T]{type X=Option[T];}
fn take[T:Copy](copy x:T)->T{x}
fn pair[T:Copy](let x:Pair[T])->Pair[T]{take[Pair[T]](x)}
test "pair"{let p=pair[u32](Pair[u32]{a:1u32,b:2u32});if p.b!=2u32{trap();}}"#,
    );
}
#[test]
fn dispatch_is_not_recursion() {
    Case::new().execute(
        r#"trait Read{fn read(let self)->u32;} struct A{}
impl Read for A{fn read(let self)->u32{3u32}}
fn get(let d:dyn Read[A],let n:u64)->u32 decreases(n){d.read()}
test "wrapper"{if get(A{},2u64)!=3u32{trap();}}"#,
    );
}
#[test]
fn dispatch_requires_runtime() {
    Case::new().reject("trait Read{fn read(let self)->u32;} struct A{} impl Read for A{fn read(let self)->u32{3u32}} const N:u32={let d:dyn Read[A]=A{};d.read()};","E0802");
}
#[test]
fn projection_modes() {
    let c = Case::new();
    let src = r"trait Ops{fn inc(inout self);fn finish(sink self)->u32;}
trait Boxed{type Item:Ops;}
linear struct L{n:u32} struct B{}
impl Ops for L{fn inc(inout self){self.n=self.n+1u32;}fn finish(sink self)->u32{let L{n}=sink self;n}}
impl Boxed for B{type Item=L;}";
    c.execute(&format!(
        r#"{src}
fn run[T:Boxed](sink x:T::Item)->u32{{var y=sink x;(inout y).inc();(sink y).finish()}}
test "modes"{{if run[B](L{{n:2u32}})!=3u32{{trap();}}}}"#
    ));
    c.reject(
        &format!("{src} fn f[T:Boxed](let x:T::Item){{x.inc();}}"),
        "E0112",
    );
    c.reject(
        &format!("{src} fn f[T:Boxed](sink x:T::Item){{x.finish();}}"),
        "E0112",
    );
}
#[test]
fn inclusive_limits() {
    use std::fmt::Write;
    let c = Case::new();
    let names = (0..64).map(|i| format!("S{i}")).collect::<Vec<_>>();
    let mut src = "trait V{fn read(let self)->u32;}".to_owned();
    for (i, name) in names.iter().enumerate() {
        write!(
            src,
            "struct {name}{{}} impl V for {name}{{fn read(let self)->u32{{{i}u32}}}}"
        )
        .unwrap();
    }
    write!(
        src,
        r#" test "last"{{let d:dyn V[{}]=S63{{}};if d.read()!=63u32{{trap();}}}}"#,
        names.join(",")
    )
    .unwrap();
    c.execute(&src);
    c.execute(&format!(r#"trait A{{type X:A;}} struct S{{}} impl A for S{{type X=S;}} fn f[T:A](let x:T{}){{}} test "limit"{{f[S](S{{}});}}"#,"::X".repeat(16)));
}

#[test]
fn storage_and_borrows() {
    let c = Case::new();
    c.reject("trait V{fn both(inout self,inout other:dyn V[A]);} struct A{} impl V for A{fn both(inout self,inout other:dyn V[A]){}} fn f(inout d:dyn V[A]){(inout d).both(inout d);}","E0203");
    c.reject("trait A{type X;} linear struct L{} impl A for L{type X=L;} fn f[T:A](copy x:T::X){} fn fail(sink x:L){f[L](x);}","E0213");
    let wasm = "check --no-cache --diag=json --target wasm32-wasip1 m.sx";
    c.run("fn need[T:Copy](){} fn f(){need[WasiFd]();}", wasm, "E0228");
    c.run(
        "trait V{} struct L{a:[u8;5000]} impl V for L{} fn f(let l:L){let d:dyn V[L]=l;}",
        wasm,
        "E0606",
    );
}

#[test]
fn common_associated_result() {
    Case::new().execute(
        r#"trait Read{type X;fn read(let self)->Self::X;}
enum E{One}
impl Read for E{type X=u32;fn read(let self)->u32{1u32}}
impl Read for u32{type X=u32;fn read(let self)->u32{self}}
fn get(let d:dyn Read[E,u32])->u32{d.read()}
test "uniform"{if get(E::One)!=1u32 || get(12u32)!=12u32{trap();}}"#,
    );
}

#[test]
fn copy_method_bound() {
    let c = Case::new();
    let src = r#"trait Pick{fn pick[T:Copy](let self,copy x:T)->T;}
struct A{} impl Pick for A{fn pick[U:Copy](let self,copy x:U)->U{x}}
test "pick"{let a=A{};if a.pick[u32](7u32)!=7u32{trap();}}"#;
    c.execute(src);
    c.reject(&src.replace("U:Copy", "U"), "E0228");
}

#[test]
fn imported_dispatch_signature() {
    for (import, valid) in [
        ("import a {W,A,Pass};", true),
        ("import a {A,Pass}; trait W{} impl W for A{}", false),
    ] {
        let client = format!(
            "module b {import} struct B{{}} impl Pass for B{{fn pass(let self,let x:dyn W[A])->dyn W[A]{{x}}}}"
        );
        let mut d = silex_diag::DiagBag::new();
        let library = "module a pub trait W{} pub struct A{} impl W for A{}
            pub trait Pass{fn pass(let self,let x:dyn W[A])->dyn W[A];}";
        let modules: Vec<_> = [library, &client]
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let m = silex_parser::parse_module(
                    silex_diag::FileId(i.try_into().unwrap()),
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
        assert_eq!(
            program.is_some() && !d.has_errors(),
            valid,
            "{:?}",
            d.items()
        );
        if !valid {
            assert!(
                d.items()
                    .iter()
                    .any(|e| e.code == silex_diag::ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH)
            );
        }
    }
}

#[test]
fn dispatch_contract() {
    let c = Case::new();
    let src = r#"trait Get{fn get(let self,copy i:u32)->u32 requires i<4u32 ensures result==i;}
struct A{} impl Get for A{fn get(let self,copy j:u32)->u32 requires j<4u32 ensures result==j{j}}
struct B{} impl Get for B{fn get(let self,copy k:u32)->u32 requires k<4u32 ensures result==k{k}}
fn run()->u32 ensures result==3u32{let d:dyn Get[A,B]=B{};d.get(3u32)}
test "get"{if run()!=3u32{trap();}}"#;
    c.execute(src);
    c.reject(
        &src.replace("d.get(3u32)", "d.get(4u32)")
            .replace(" ensures result==3u32", ""),
        "E0702",
    );
}

#[test]
fn default_copy_self() {
    Case::new().execute(
        r#"fn need_copy[T:Copy](){}
trait Check{fn check(let self){need_copy[Self]();}}
struct Wrap[T]{x:T} impl[T:Copy] Check for Wrap[T]{}
test "check"{let x=Wrap[u32]{x:1u32};x.check();}"#,
    );
}

#[test]
fn dispatch_slice_abi() {
    Case::new().reject(
        r#"trait W{} struct A{} impl W for A{} export "C" fn f(let x:Slice[dyn W[A]]){}"#,
        "E0601",
    );
}

#[test]
fn linear_dispatch_update_then_consume() {
    Case::new().execute(r#"trait Ops{fn inc(inout self);fn finish(sink self)->u32;}
linear struct L{n:u32}
impl Ops for L{fn inc(inout self){self.n=self.n+1u32;}fn finish(sink self)->u32{let L{n}=sink self;n}}
test "update"{let x=L{n:4u32};var d:dyn Ops[L]=sink x;(inout d).inc();if (sink d).finish()!=5u32{trap();}}"#);
}

#[test]
fn dispatch_refinements() {
    let c = Case::new();
    let src = r#"type Small=u32 where self<4u32;
trait Get{fn get(let self,copy i:Small)->Small;}
struct A{} impl Get for A{fn get(let self,copy i:Small)->Small{i}}
fn run()->Small{let d:dyn Get[A]=A{};d.get(3u32)}
test "small"{if run()!=3u32{trap();}}"#;
    c.execute(src);
    c.reject(&src.replace("d.get(3u32)", "d.get(4u32)"), "E0702");
    c.reject("trait Get{fn get(let self)->u32 requires self.n<4u32;} struct A{pub n:u32} impl Get for A{fn get(let self)->u32 requires self.n<4u32{self.n}} fn run()->u32{let d:dyn Get[A]=A{n:1u32};d.get()}", "E0236");
}

#[test]
fn default_copy_method_slots() {
    let c = Case::new();
    let src = r#"fn need[T:Copy](){}
trait Check{fn check[U:Copy](let self){need[Self]();need[U]();}}
struct A{} impl Check for A{}
struct Wrap[T]{x:T} impl[T:Copy] Check for Wrap[T]{}
test "slots"{let a=A{};a.check[u32]();let w=Wrap[u32]{x:1u32};w.check[u32]();}"#;
    c.execute(src);
    c.reject(&src.replace("U:Copy", "U"), "E0228");
    c.reject(&src.replace("impl[T:Copy]", "impl[T]"), "E0228");
}
