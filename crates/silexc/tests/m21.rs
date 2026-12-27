#![forbid(unsafe_code)]
use silex_diag::{DiagBag, FileId};

fn check(sources: &[&str], error: Option<&str>) {
    let mut d = DiagBag::new();
    let modules: Vec<_> = sources
        .iter()
        .enumerate()
        .map(|(index, s)| {
            let m = silex_parser::parse_module(FileId(index.try_into().unwrap()), s, &mut d)
                .unwrap_or_else(|| panic!("{s}: {:?}", d.items()));
            (format!("{}.sx", m.path[0].name), m)
        })
        .collect();
    let program = silex_typeck::check_package_with_policy(
        &modules,
        silex_typeck::BuildPolicy::default(),
        false,
        &mut d,
    );
    if let Some(code) = error {
        assert!(
            program.is_none()
                && d.items()
                    .iter()
                    .any(|x| format!("{:?}", x.code).starts_with(code)),
            "{sources:?}: {:?}",
            d.items()
        );
    } else {
        assert!(
            program.is_some() && !d.has_errors(),
            "{sources:?}: {:?}",
            d.items()
        );
    }
}
#[test]
fn bounds() {
    for use_site in [
        "struct F{x:B[u8]}",
        "type F=B[u8];",
        "fn f(){let x=B{v:1u8};}",
        "fn f(){let x=E::V(1u8);}",
    ] {
        check(
            &[&format!(
                "module m trait A{{}} struct B[T:A]{{v:T}} enum E[T:A]{{V(T)}} {use_site}"
            )],
            Some("E0228"),
        );
    }
}
#[test]
fn defaults() {
    check(
        &[
            "module a fn helper()->u32{7u32} pub trait A{fn f(let x:Self)->u32{Self::g(x)+helper()} fn g(let x:Self)->u32;}",
            "module b import a {A}; struct B{} fn helper()->bool{true} impl A for B{fn g(let x:Self)->u32{4u32}} fn testit()->u32{B::f(B{})}",
        ],
        None,
    );
}
const PROGRAM: &str = r"module m
trait A{const N:usize;fn get(let x:Self)->[u8;Self::N]{[1u8;Self::N]} fn number(let x:Self)->usize{Self::N}}
struct X{}
impl A for X{const N:usize=2usize+2usize;}
struct B[T:A]{v:T,bytes:[u8;T::N]}
enum E[T:A]{V(T,[u8;T::N])}
fn testit[T:A](let x:T)->[u8;T::N]{let n=T::N; T::get(x)}
const K:usize=X::N;
fn use_it()->[u8;4]{let b=B{v:X{},bytes:testit(X{})}; b.bytes}
";
#[test]
fn projections() {
    check(&[PROGRAM], None);
    let formatted = silex_fmt::format_source(PROGRAM, FileId(0)).unwrap();
    check(&[&formatted], None);
}
#[test]
fn constants() {
    for (body, code) in [
        ("", "E0228"),
        ("const N:u32=1u32;", "E0228"),
        ("const N:usize=Self::N;", "E0804"),
        ("const N:usize=-1;", "E0214"),
    ] {
        check(
            &[&format!(
                "module m trait A{{const N:usize;}} struct X{{}} impl A for X{{{body}}}"
            )],
            Some(code),
        );
    }
    check(
        &[
            "module m trait A{const N:usize;} trait B{const N:usize;} fn f[T:A+B](let x:T)->usize{T::N}",
        ],
        Some("E0228"),
    );
}
#[test]
fn nested_bounds() {
    for source in [
        "fn f[T](let x:Option[B[T]]){}",
        "struct F[T]{a:B[T]}",
        "enum F[T]{V(B[T])}",
        "trait R{} impl[T] R for B[T]{}",
        "fn f[T](let x:T)->B[T]{loop{}}",
    ] {
        check(
            &[&format!(
                "module m trait A{{}} struct B[T:A]{{v:T}} {source}"
            )],
            Some("E0228"),
        );
    }
    for source in ["const K:usize=Y::N;", "type Arr=[u8;Y::N];"] {
        check(
            &[&format!(
                "module m trait Bound{{}} trait A{{const N:usize;}} struct X[T]{{v:T}} impl[T:Bound] A for X[T]{{const N:usize=4usize;}} type Y=X[u8]; {source}"
            )],
            Some("E0228"),
        );
    }
}
#[test]
fn downstream_impl() {
    check(
        &[
            "module a pub trait A{const N:usize;} pub fn make[T:A](let x:T)->[u8;T::N]{[1u8;T::N]}",
            "module b import a {A,make}; struct X{} impl A for X{const N:usize=4usize;} fn run()->[u8;4]{make(X{})}",
        ],
        None,
    );
}
#[test]
fn collisions() {
    for (decl, body) in [
        ("fn V(let x:Self){}", ""),
        ("const V:usize;", "const V:usize=2;"),
    ] {
        check(
            &[&format!(
                "module m enum E{{V}} trait A{{{decl}}} impl A for E{{{body}}}"
            )],
            Some("E0228"),
        );
    }
    check(
        &[
            "module a pub trait A{} pub struct X{} impl A for X{}",
            "module b import a {A,X}; type Y=X; impl A for Y{}",
        ],
        Some("E0227"),
    );
    check(
        &[
            "module m trait A{fn leak(let x:Self,let secret:u32@enclave)->u32{secret}} struct X{} impl A for X{}",
        ],
        Some("E0412"),
    );
}

#[test]
fn package_firewall() {
    use silex_ast::CapKind;
    use silex_typeck::{BuildPolicy, DepSource, DependencySpec, PackageId};
    let mut d = DiagBag::new();
    let inputs = [
        (
            "vendor/c/lib.sx",
            "module c.lib pub trait A{
            fn hook(let x:Self,let n:cap Net)->u32;
            fn run(let x:Self,let n:cap Net)->u32{Self::hook(x,n)}
        }",
        ),
        (
            "vendor/b/lib.sx",
            "module b.lib import c.lib {A}; pub struct X{}
            impl A for X{fn hook(let x:Self,let n:cap Net)->u32{42}}",
        ),
        (
            "app.sx",
            "module app import b.lib {X};
            fn invoke(let x:X,let n:cap Net)->u32{X::run(x,n)}",
        ),
    ];
    let modules = inputs
        .into_iter()
        .enumerate()
        .map(|(i, (path, s))| {
            let module =
                silex_parser::parse_module(FileId(i.try_into().unwrap()), s, &mut d).unwrap();
            (path.to_string(), module)
        })
        .collect::<Vec<_>>();
    for deny in ["c", "b", "app", ""] {
        let policy = |key: &str| {
            let mut p = BuildPolicy::default();
            if key != deny {
                p.capabilities.insert(CapKind::Net);
            }
            p
        };
        let mut root = policy("app");
        for key in ["c", "b"] {
            let mut dep = policy(key);
            if key == "b" {
                dep.dependencies
                    .insert("c".into(), root.dependencies["c"].clone());
            }
            root.dependencies.insert(
                key.into(),
                DependencySpec {
                    aliases: std::collections::BTreeSet::new(),
                    source: DepSource::Vendor(format!("vendor/{key}")),
                    capabilities: [CapKind::Net].into(),
                },
            );
            root.loaded_dependencies
                .insert(key.into(), (key.into(), dep));
        }
        let mut d = DiagBag::new();
        let programs = silex_typeck::check_package_with_policy(&modules, root, false, &mut d);
        if deny.is_empty() {
            let programs = programs.unwrap_or_else(|| panic!("{:?}", d.items()));
            let fns = &programs.last().unwrap().mono_fns;
            assert!(fns.iter().any(|f|matches!((&f.defining_package,&f.impl_package),(PackageId::Dep{key:c,..},Some(PackageId::Dep{key:b,..})) if c=="c" && b=="b")));
            assert!(fns.iter().any(
                |f| matches!(&f.defining_package,PackageId::Dep{key,..} if key=="b")
                    && f.impl_package.is_none()
            ));
        } else {
            assert!(
                programs.is_none()
                    && d.items()
                        .iter()
                        .any(|x| x.code == silex_diag::ErrorCode::E0503_MANIFEST_CAP_DENIED),
                "{deny}: {:?}",
                d.items()
            );
        }
    }
}
#[test]
fn target_and_scope() {
    for target in [None, Some("riscv32imac-unknown-none-elf")] {
        let layout = silex_ast::TargetLayout::from_triple(target).unwrap();
        for (src, valid) in [
            (PROGRAM, true),
            (
                "module m trait A{const N:usize;} struct X{} impl A for X{const N:usize=4294967296usize;}",
                !layout.is_32bit(),
            ),
            (
                "module m trait A{const N:usize;} struct X{} impl A for X{const N:usize=18446744073709551615usize;} type Large=[u8;X::N];",
                false,
            ),
        ] {
            let mut d = DiagBag::new();
            let m = silex_parser::parse_module(FileId(0), src, &mut d).unwrap();
            let result = silex_typeck::check_package_for_target(
                &[("m.sx".into(), m)],
                silex_typeck::BuildPolicy::default(),
                false,
                layout,
                &mut d,
            );
            assert_eq!(result.is_some(), valid, "{:?}", d.items());
            if !valid {
                assert!(
                    d.items()
                        .iter()
                        .any(|x| x.code == silex_diag::ErrorCode::E0214_INVALID_CONST),
                    "{:?}",
                    d.items()
                );
            }
        }
    }
    // The parser cannot distinguish a type projection from an associated
    // constant until the template parameter kind is known.
    check(
        &[
            "module m trait A{const N:usize;} struct FixedVec[T,const N:usize]{v:[T;N]} fn f[T:A](let x:FixedVec[u8,T::N]){}",
        ],
        Some("E0214"),
    );
    {
        let ty = "Arena[T::N]";
        let mut d = DiagBag::new();
        let _ = silex_parser::parse_module(
            FileId(0),
            &format!("module m trait A{{const N:usize;}} fn f[T:A](let x:{ty}){{}}"),
            &mut d,
        );
        assert!(
            d.items()
                .iter()
                .any(|x| x.code == silex_diag::ErrorCode::E0214_INVALID_CONST)
        );
    }
}
#[test]
fn execute_defaults() {
    use std::{fs, process::Command};
    let dir = std::env::temp_dir().join(format!("silex-m21-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let source=format!(r#"{PROGRAM}
 const CAP:usize=Sha256::DIGEST_LEN;
 struct DigestBuf[const N:usize]{{bytes:[u8;N]}}
 fn digest_size()->usize{{size_of[DigestBuf[CAP]]()}}
 trait R{{fn hook(let x:Self)->usize{{1usize}} fn run(let x:Self)->usize{{Self::hook(x)+1usize}}}}
 impl R for X{{fn hook(let x:Self)->usize{{9usize}}}}
 struct Y{{}} impl R for Y{{}}
 struct Z{{}} impl R for Z{{fn run(let x:Self)->usize{{3usize}}}}
 test "defaults"{{if X::run(X{{}})!=10usize || Y::run(Y{{}})!=2usize || Z::run(Z{{}})!=3usize || K!=4usize || use_it()[3]!=1u8 || digest_size()!=32usize || Sha256::DIGEST_LEN!=32usize{{trap();}}}}
 "#).replace("module m","module m import core.hash {Sha256};");
    fs::write(dir.join("m.sx"), source).unwrap();
    for flags in [&[][..], &["--release"][..]] {
        let output = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&dir)
            .args(["test", "m.sx"])
            .args(flags)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn computed_contract() {
    for (len, error) in [(4, None), (5, Some("E0228"))] {
        check(
            &[&format!(
                "module m trait A{{const N:usize;fn f(let x:Self)->[u8;Self::N];}} struct X{{}} impl A for X{{const N:usize=2usize+2usize;fn f(let x:Self)->[u8;{len}]{{[1u8;{len}]}}}}"
            )],
            error,
        );
    }
}
#[test]
fn budget() {
    let body = "let _=1u8;".repeat(100);
    let mut src = format!("module m trait A{{fn f(let x:Self){{{body}}}}}");
    for n in 0..250 {
        use std::fmt::Write;
        write!(src, "struct X{n}{{}} impl A for X{n}{{}}").unwrap();
    }
    check(&[&src], Some("E0805"));
}
#[test]
fn core_default_firewall() {
    for body in ["let c:cap Net=loop{};", "if true{let n=cap_net(x);}"] {
        let mut d = DiagBag::new();
        let core = silex_parser::parse_module(
            FileId(0),
            &format!("module core.extra pub trait A{{fn run(let x:Self){{{body}}}}}"),
            &mut d,
        )
        .unwrap();
        let user = silex_parser::parse_module(FileId(1), "module app", &mut d).unwrap();
        let result = silex_typeck::check_package_with_core(
            &[("app.sx".into(), user)],
            &[core],
            silex_typeck::BuildPolicy::default(),
            false,
            silex_ast::TargetLayout::host(),
            &mut d,
        );
        assert!(result.is_none() && d.has_errors());
    }
}
#[test]
fn locked_coherence_and_hygiene() {
    use std::{fs, process::Command};
    let dir = std::env::temp_dir().join(format!("silex-m21-locked-{}", std::process::id()));
    fs::create_dir_all(dir.join("vendor/b")).unwrap();
    fs::create_dir_all(dir.join("vendor/c")).unwrap();
    fs::write(
        dir.join("silex.toml"),
        "[dependencies]\nb=\"vendor/b\"\nc=\"vendor/c\"",
    )
    .unwrap();
    fs::write(
        dir.join("vendor/b/silex.toml"),
        "[dependencies]\nc=\"vendor/c\"",
    )
    .unwrap();
    fs::write(dir.join("vendor/c/silex.toml"), "").unwrap();
    fs::write(dir.join("vendor/c/lib.sx"),"module c.lib fn private()->u32{7} pub trait A{fn f(let x:Self)->u32{private()+Self::g(x)} fn g(let x:Self)->u32{0}}").unwrap();
    fs::write(dir.join("vendor/b/lib.sx"),"module b.lib import c.lib {A}; pub struct X{} fn private()->u32{90} impl A for X{fn g(let x:Self)->u32{2}}").unwrap();
    fs::write(
        dir.join("app.sx"),
        r#"module app import b.lib {X}; test "lexical" {if X::f(X{})!=9u32{trap();}}"#,
    )
    .unwrap();
    for args in [
        &["lock", "."][..],
        &["test", "--locked", "."],
        &["test", "--locked", "--release", "."],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    fs::write(
        dir.join("app.sx"),
        "module app import b.lib {X}; import c.lib {A}; type Alias=X; impl A for Alias{}",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&dir)
        .args(["check", "--locked", ".", "--diag=json"])
        .output()
        .unwrap();
    assert!(
        !output.status.success() && String::from_utf8_lossy(&output.stdout).contains("E0227"),
        "{output:?}"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn linear_array_rejections() {
    check(
        &[
            "module m linear struct Token{} trait Count{const N:usize;} struct X{} impl Count for X{const N:usize=0;} linear struct Bag[E,C:Count]{a:[E;C::N]} fn f(let b:Bag[Token,X]){}",
        ],
        Some("E0310"),
    );
    for item in [
        "linear struct Smuggler[C:Count]{items:[cap Net;C::N]}",
        "linear struct S{items:Option[[cap Net;0]]}",
        "linear struct S[E]{items:[E;0]} fn f(let s:S[cap Net]){}",
        "linear enum E[T]{V([T;0])} fn f(let s:E[cap Net]){}",
        "fn f(){let a:[cap Net;0]=[];}",
    ] {
        check(
            &[&format!("module m trait Count{{const N:usize;}} {item}")],
            Some("E0310"),
        );
    }
}
#[test]
fn inherited_projection() {
    check(
        &[
            "module a pub trait Len{const N:usize;} pub trait UseBuf[B]{fn get(let s:Self)->B{let bad:B=true;bad}} pub struct Wrap[U]{pub u:U} impl[U:Len] UseBuf[[u8;U::N]] for Wrap[U]{}",
            "module b import a {Len,Wrap}; struct X{} impl Len for X{const N:usize=4;} fn run()->[u8;4]{Wrap[X]::get(Wrap{u:X{}})}",
        ],
        Some("E0202"),
    );
    for (value, code) in [("true", Some("E0202")), ("x", None)] {
        check(
            &[
                &format!(
                    "module a pub trait Len{{const N:usize;}} pub trait UseBuf[B]{{fn use_it(let s:Self,let x:B)->B{{let bad:B={value};bad}}}} pub struct Wrap[U]{{pub u:U}} impl[U:Len] UseBuf[[u8;U::N]] for Wrap[U]{{}}"
                ),
                "module b import a {Len,Wrap}; struct Four{} impl Len for Four{const N:usize=4;} fn run()->[u8;4]{Wrap[Four]::use_it(Wrap{u:Four{}},[1u8;4])}",
            ],
            code,
        );
    }
}
#[test]
fn length_overlap() {
    for heads in [
        "impl Process[[u8;4]] for Engine{} impl Process[[u8;Four::N]] for Engine{}",
        "type Alias=Four; impl Process[[u8;4]] for Engine{} impl Process[[u8;Alias::N]] for Engine{}",
        "impl[T:Len] Process[[u8;T::N]] for Box[T]{} impl Process[[u8;4]] for Box[Four]{}",
        "impl[T:Len] Process[[u8;T::N]] for Box[T]{} impl[U:Len] Process[[u8;U::N]] for Box[U]{}",
    ] {
        check(
            &[&format!(
                "module m trait Len{{const N:usize;}} struct Four{{}} impl Len for Four{{const N:usize=4;}} trait Process[B]{{}} struct Engine{{}} struct Box[T]{{x:T}} {heads}"
            )],
            Some("E0227"),
        );
    }
}
#[test]
fn all_bound_sites() {
    for item in [
        "impl Marker[B[u8]] for Good{}",
        "struct Outer[Y:Marker[B[u8]]]{y:Y}",
        "enum Outer[Y:Marker[B[u8]]]{V(Y)}",
        "fn f[Y:Marker[B[u8]]](let y:Y){}",
        "type Alias[T]=B[T];",
        "impl[Y:Marker[B[u8]]] A for Box[Y]{}",
    ] {
        check(
            &[&format!(
                "module m trait A{{}} struct B[T:A]{{x:T}} trait Marker[T]{{}} struct Good{{}} struct Box[T]{{x:T}} {item}"
            )],
            Some("E0228"),
        );
    }
}
#[test]
fn default_scope() {
    check(
        &[
            "module a pub trait A{fn f(let x:Self)->u32{1}}",
            "module b import a {A}; trait Local[T]{} struct X{} impl Local[X] for X{} struct Box[T]{x:T} impl[T:Local[T]] A for Box[T]{} fn run()->u32{Box[X]::f(Box{x:X{}})}",
        ],
        None,
    );
    check(
        &[
            "module a struct Helper{x:u32} pub trait A{fn f(let x:Self)->u32{let h:Helper=Helper{x:2};h.x}}",
            "module b import a {A}; struct Box[T]{x:T} impl[Helper] A for Box[Helper]{} fn run()->u32{Box[bool]::f(Box{x:true})}",
        ],
        None,
    );
    check(
        &[
            "module a pub trait A[B]{fn f(let x:Self,let y:B)->B{y}}",
            "module b import a {A}; trait L{const N:usize;} struct X{} impl L for X{const N:usize=2;} impl A[[u8;X::N]] for X{} fn run()->[u8;2]{X::f(X{},[0u8;2])}",
        ],
        None,
    );
}
#[test]
fn lifted_constants() {
    check(
        &[
            "module m trait A{const N:usize;} struct T{} impl A for T{const N:usize=1;} struct Wrapper[U]{x:U} impl[T:A] A for Wrapper[T]{const N:usize=T::N;}",
        ],
        Some("E0214"),
    );
}
#[test]
fn staged_constants() {
    check(
        &[
            "module m trait A{const MIN:i32;} struct X{} impl A for X{const MIN:i32=-1i32;} type Invalid=[u8;X::MIN];",
        ],
        Some("E0214"),
    );
    check(
        &[
            "module a pub trait L{const N:usize;} pub struct Buffer[T:L]{bytes:[u8;T::N]}",
            "module b import a {L,Buffer}; struct X{} impl L for X{const N:usize=4;} const SIZE:usize=size_of[Buffer[X]](); fn run()->[u8;4]{[0u8;SIZE]}",
        ],
        None,
    );
    check(
        &[
            "module a pub trait A{const MIN:i32;}",
            "module b import a {A}; struct X{} impl A for X{const MIN:i32=-1i32;}",
        ],
        None,
    );
    check(
        &[
            "module m enum E{V} trait A{const N:usize;} impl A for E{const N:usize=match Self::V{Self::V=>4usize,};}",
        ],
        None,
    );
    check(
        &[
            "module a pub trait L{const N:usize;} pub struct X{} impl L for X{const N:usize=4;}",
            "module b import a {X}; const CAP:usize=X::N; struct Buf[const N:usize]{x:[u8;N]} fn run(let b:Buf[CAP])->[u8;4]{b.x}",
        ],
        None,
    );
    check(
        &["module m trait A{const MIN:i32;} struct X{} impl A for X{const MIN:i32=-1i32;}"],
        None,
    );
    check(
        &[
            "module m trait A{const N:usize;const M:usize;} struct X{x:u32} impl A for X{const N:usize=size_of[Self]();const M:usize=size_of[[u8;Self::N]]();}",
        ],
        None,
    );
}
#[test]
fn bounded_alias_dag() {
    let mut s = String::from("module m type A0=u8;");
    for i in 0..28 {
        use std::fmt::Write;
        write!(s, "type A{}=Result[A{i},A{i}];", i + 1).unwrap();
    }
    check(&[&s], Some("E0805"));
}

#[test]
fn bounded_generic_array_walk() {
    let ty = format!("{}u8{}", "Pair[".repeat(28), "]".repeat(28));
    check(
        &[&format!(
            "module m struct Pair[T]{{a:T,b:T}} fn f(let x:{ty}){{}}"
        )],
        Some("E0805"),
    );
}

#[test]
fn constant_providers_are_order_independent() {
    let a = "impl A[[u8;X::N]] for Y{const K:usize=1;}";
    let l = "impl L for X{const N:usize=4;}";
    let target = "impl A for Box[[u8;X::N]]{const K:usize=1;}";
    for (first, second) in [(target, l), (l, target)] {
        check(
            &[&format!(
                "module m trait L{{const N:usize;}} trait A{{const K:usize;}} struct X{{}} struct Box[T]{{x:T}} {first} {second}"
            )],
            None,
        );
    }
    for (first, second) in [(a, l), (l, a)] {
        check(
            &[&format!(
                "module m trait L{{const N:usize;}} trait A[B]{{const K:usize;}} struct X{{}} struct Y{{}} {first} {second} const K:usize=Y::K;"
            )],
            None,
        );
    }
}

#[test]
fn stray_dependency_subdirectory_is_not_root_code() {
    let mut d = DiagBag::new();
    let policy =
        silex_typeck::BuildPolicy::parse("[dependencies]\nb=\"vendor/b\"", FileId(0), &mut d)
            .unwrap();
    let module = silex_parser::parse_module(FileId(1), "module app", &mut d).unwrap();
    let modules = [("vendor/b/sub/x.sx".to_owned(), module)];
    silex_typeck::check_package_with_policy(&modules, policy, false, &mut d);
    assert!(
        d.items()
            .iter()
            .any(|e| e.code == silex_diag::ErrorCode::E0506_INVALID_MANIFEST)
    );
}
