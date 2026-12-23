#![forbid(unsafe_code)]
use silex_diag::{DiagBag, FileId};
use std::{fmt::Write, fs, process::Command};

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
fn syntax() {
    for bad in [
        "trait A{fn a(self);}",
        "trait A{fn a();}",
        "trait A{fn a(let self:Self);}",
        "type S[T:A]=T;",
        "trait S[T:A]{}",
    ] {
        let mut d = DiagBag::new();
        assert!(
            silex_parser::parse_module(FileId(0), &format!("module m {bad}"), &mut d).is_none(),
            "{bad}"
        );
    }
}
#[test]
fn contracts() {
    for body in [
        "",
        "fn f(let x:X)->u32{0} fn g(let x:X){}",
        "fn f(inout x:X)->u32{0}",
        "fn f(let x:X)->u64{0}",
        "fn f(let x:X@enclave)->u32{0}",
        "fn f(let x:X,let c:cap Net)->u32{0}",
    ] {
        check(
            &[&format!(
                "module m struct X{{}} trait A{{fn f(let x:Self)->u32;}} impl A for X{{{body}}}"
            )],
            Some("E0228"),
        );
    }
    for (input, output) in [("Large", "Small"), ("Small", "Large")] {
        check(
            &[&format!(
                "module m type Small=u32 where self<10; type Large=u32 where self<11; trait A{{fn f(let x:Self,let y:Small)->Small;}} impl A for u32{{fn f(let x:u32,let y:{input})->{output}{{y}}}}"
            )],
            Some("E0228"),
        );
    }
    check(
        &["module m trait A{} fn f[T:A](let x:T){} fn use_it(){f(1u32);}"],
        Some("E0228"),
    );
}
#[test]
fn coherence() {
    let a = "module a pub trait A{}";
    let b = "module b pub struct B{}";
    check(
        &[a, "module b import a {A}; struct B{} impl A for B{}"],
        None,
    );
    check(
        &[b, "module a import b {B}; trait A{} impl A for B{}"],
        None,
    );
    check(
        &[a, b, "module c import a {A}; import b {B}; impl A for B{}"],
        Some("E0226"),
    );
    for head in ["[u8;4]", "T", "Slice[u8]", "(u32,u32)"] {
        check(
            &[&format!("module m trait A{{}} impl[T] A for {head}{{}}")],
            Some("E0226"),
        );
    }
}
#[test]
fn overlap() {
    let prefix = "module m trait A[T,const N:usize]{} struct S[T]{v:T} type Alias[T]=S[T];";
    let generic = "impl[T,const N:usize] A[T,N] for Alias[T]{}";
    let concrete = "impl A[u8,4] for S[u8]{}";
    for (left, right) in [(generic, concrete), (concrete, generic)] {
        check(&[&format!("{prefix}{left}{right}")], Some("E0227"));
    }
    check(
        &[&format!("{prefix}{generic} impl A[u32,4] for S[u8]{{}}")],
        None,
    );
    check(
        &[&format!("{prefix}{concrete} impl A[u8,5] for S[u8]{{}}")],
        None,
    );
}
#[test]
fn spaces() {
    let src = "module m trait Id{fn id(let x:Self)->Self;} struct Wrap[T]{v:T} impl[T] Id for Wrap[T]{fn id(let x:Self)->Self{x}} fn pass[H:Id](let x:H)->H{H::id(x)} fn get(let x:Wrap[u32]@enclave)->Wrap[u32]@enclave{pass(x)}";
    check(&[src], None);
    check(
        &[&src.replace("->Wrap[u32]@enclave", "->Wrap[u32]")],
        Some("E0412"),
    );
}
const PROGRAM: &str = r#"module sample
pub trait Hasher{fn hash(let x:Self)->u32;}
trait Block[const N:usize]{fn size(let x:Self)->usize;}
struct Data[const N:usize]{v:[u8;N]}
impl[const N:usize] Block[N] for Data[N]{fn size(let x:Self)->usize{N}}
impl Hasher for Data[4]{fn hash(let x:Self)->u32{42u32}}
fn hash_all[H:Hasher+Block[4]](let x:H)->u32{H::hash(x)}
fn read[H:Block[N],const N:usize](let x:H)->usize{H::size(x)}
export "C" fn answer()->u32{let x=Data[4]{v:[1u8;4]};hash_all(x)+read[Data[4],4](x) as u32}
"#;
#[test]
fn dispatch() {
    let formatted = silex_fmt::format_source(PROGRAM, FileId(0)).unwrap();
    assert_eq!(
        formatted,
        silex_fmt::format_source(&formatted, FileId(1)).unwrap()
    );
    let ast = silex_parser::parse_module(FileId(0), &formatted, &mut DiagBag::new()).unwrap();
    let json = silex_ast::to_json(&ast);
    for key in [
        "\"schema_version\":1",
        "\"Trait\"",
        "\"Impl\"",
        "\"bounds\"",
    ] {
        assert!(json.contains(key));
    }
    let dir = std::env::temp_dir().join(format!("silex-m16-dispatch-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("sample.sx"), formatted).unwrap();
    fs::write(
        dir.join("main.c"),
        "extern unsigned answer(void); int main(void){return answer()!=46;}",
    )
    .unwrap();
    for (cmd, args) in [
        (
            env!("CARGO_BIN_EXE_silexc"),
            &["build", "sample.sx", "--emit=obj"][..],
        ),
        ("cc", &["main.c", "sample.o", "-o", "run"]),
        ("./run", &[]),
    ] {
        let out = Command::new(cmd)
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn depth() {
    let dir = std::env::temp_dir().join(format!("silex-m16-depth-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    for n in [128, 129] {
        for expr in [
            format!("{}1{}", "(".repeat(n), ")".repeat(n)),
            format!("{}1{}", "{".repeat(n), "}".repeat(n)),
            format!("{}true", "!".repeat(n)),
            format!("1{}", "+1".repeat(n)),
            format!("a{}", ".b".repeat(n)),
            format!("a{}", "[0]".repeat(n)),
            format!("{}1{}", "[".repeat(n), "]".repeat(n)),
            if n == 129 {
                "(".repeat(10000)
            } else {
                "1".into()
            },
        ] {
            for command in ["parse", "fmt"] {
                fs::write(
                    dir.join("sample.sx"),
                    format!("module sample fn f(){{{expr}}}"),
                )
                .unwrap();
                let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
                    .current_dir(&dir)
                    .args([command, "sample.sx"])
                    .output()
                    .unwrap();
                assert!(
                    out.status.code().is_some() && out.status.success() == (n == 128),
                    "{command} {n} {out:?}"
                );
                if n == 129 {
                    assert!(
                        String::from_utf8_lossy(&out.stderr)
                            .contains("E0113_NESTING_LIMIT_EXCEEDED"),
                        "{out:?}"
                    );
                }
            }
        }
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn computed_const_overlap() {
    let prefix = "module m const N:usize=2usize+2usize; trait A[const N:usize]{}";
    let a = "impl A[N] for u32{}";
    let b = "impl A[4] for u32{}";
    for (x, y) in [(a, b), (b, a)] {
        check(&[&format!("{prefix}{x}{y}")], Some("E0227"));
    }
    check(
        &["module m trait A{fn a(let x:Self);} impl A for u8{fn a(let x:u8)->(){}}"],
        None,
    );
}
#[test]
fn malformed_type() {
    let source = format!("module m type Bad={}u32;", "Slice ".repeat(10000));
    let mut diags = DiagBag::new();
    assert!(silex_parser::parse_module(FileId(0), &source, &mut diags).is_none());
    assert!(
        diags
            .items()
            .iter()
            .any(|x| x.code == silex_diag::ErrorCode::E0113_NESTING_LIMIT_EXCEEDED)
    );
    assert_eq!(
        silex_fmt::format_source(&source, FileId(0)),
        Err(silex_fmt::FmtError::NestingLimitExceeded)
    );
}

#[test]
fn computed_const_must_be_available() {
    check(
        &[
            "module m struct Buf[const N:usize]{b:[u8;N]} const N:usize=size_of[Buf[4]](); trait A[const N:usize]{} impl A[N] for u32{} impl A[4] for u32{}",
        ],
        Some("E0228"),
    );
}

#[test]
fn construction_budget() {
    let wide = format!("({})", vec!["u32"; 256].join(","));
    let mut src = format!(
        "module m trait A[const N:usize]{{fn a(let x:Self)->{wide};}} impl[const N:usize] A[N] for u32{{fn a(let x:Self)->{wide}{{loop{{}}}}}}"
    );
    for n in 0..260 {
        write!(src, "fn request{n}[T:A[{n}]](let x:T){{}}").unwrap();
    }
    check(&[&src], Some("E0805"));
}
#[test]
fn recursive_impl_bounds() {
    let src = "module m trait Val{fn val(let x:Self)->u32;} struct Inner{v:u32} impl Val for Inner{fn val(let x:Self)->u32{x.v}} struct Wrap[T]{v:T} impl[T:Val] Val for Wrap[T]{fn val(let x:Self)->u32{T::val(x.v)}} fn get[H:Val](let x:H)->u32{H::val(x)} fn run()->u32{get(Wrap{v:Inner{v:42u32}})}";
    check(&[src], None);
    check(&[&src.replace("Inner{v:42u32}", "42u32")], Some("E0228"));
    check(
        &["module m trait A{} fn f[T:A](let x:T){T::absent(x);}"],
        Some("E0228"),
    );
    check(
        &["module m trait A[const N:usize]{} impl A[u8] for u8{}"],
        Some("E0228"),
    );
}
#[test]
fn imported_dispatch() {
    check(
        &[
            "module base pub trait Read{fn read(let x:Self)->u32;} pub fn apply[T:Read](let x:T)->u32{T::read(x)}",
            "module local import base {Read,apply}; struct X{v:u32} impl Read for X{fn read(let x:Self)->u32{x.v}} fn run()->u32{apply(X{v:7u32})+X::read(X{v:1u32})}",
        ],
        None,
    );
}

#[test]
fn trait_type_arguments() {
    let src = "module m trait Pull[T]{fn get(let x:Self)->T;} struct Holder[T]{v:T} impl[T] Pull[T] for Holder[T]{fn get(let x:Self)->T{x.v}} fn read[U,H:Pull[U]](let x:H)->U{H::get(x)} fn run()->u32{read[u32,Holder[u32]](Holder{v:7u32})}";
    check(&[src], None);
    check(&[&src.replace("Pull[U]", "Pull[u64]")], Some("E0228"));
}

#[test]
fn tuple_heads_across_modules() {
    check(
        &[
            "module a pub trait A{}",
            "module b import a {A}; pub struct B{} impl A for (u32,u32){}",
            "module c import a {A}; import b {B}; impl A for (u32,u32){}",
        ],
        Some("E0226"),
    );
}

#[test]
fn refinement_arguments() {
    for (input, output) in [(10, 10), (11, 10), (10, 11)] {
        check(
            &[&format!(
                "module m type Lt[const N:usize]=usize where self<N; trait A{{fn f(let x:Self,let y:Lt[10])->Lt[10];}} impl A for u8{{fn f(let x:u8,let y:Lt[{input}])->Lt[{output}]{{y}}}}"
            )],
            (input != 10 || output != 10).then_some("E0228"),
        );
    }
}
#[test]
fn refinement_owner() {
    check(
        &[
            "module a const LIMIT:usize=10usize; type Lt=usize where self<LIMIT; pub trait A{fn f(let x:Self,let y:Lt)->Lt;}",
            "module b import a {A}; const LIMIT:usize=11usize; type Lt=usize where self<LIMIT; struct X{} impl A for X{fn f(let x:X,let y:Lt)->Lt{y}}",
        ],
        Some("E0228"),
    );
}
#[test]
fn disjoint_heads() {
    let mut s = String::from("module m trait A{}");
    for i in 0..300 {
        write!(s, "struct S{i}{{}} impl A for S{i}{{}}").unwrap();
    }
    check(&[&s], None);
}
#[test]
fn repeated_selection() {
    let mut s = String::from("module m trait A{fn a(let x:Self);}");
    for i in 0..40 {
        write!(s, "struct S{i}{{}} impl A for S{i}{{fn a(let x:Self){{}}}}").unwrap();
    }
    write!(s, "fn run(){{{}}}", "S0::a(S0{});".repeat(1500)).unwrap();
    check(&[&s], None);
}
#[test]
fn template_signature() {
    for (expr, code) in [
        ("T::a(x,true)", None),
        ("T::a(x,undefined_name)", Some("E0208")),
        ("T::a(x,3u8)", Some("E0202")),
        ("T::a(x,undefined_name,3u8)", Some("E0215")),
        ("T::b(x)", Some("E0202")),
    ] {
        check(
            &[&format!(
                "module m pub trait A{{fn a(let x:Self,let y:bool)->bool; fn b(let x:Self)->u32;}} pub fn f[T:A](let x:T)->bool{{let y:bool={expr};y}}"
            )],
            code,
        );
    }
}
#[test]
fn template_bounds() {
    let s = "module m trait A{} trait B{} fn inner[T:A](let x:T)->u32{0u32} fn outer[T:B](let x:T)->u32{inner(x)}";
    check(&[s], Some("E0228"));
    check(
        &[&format!(
            "{s} impl A for u8{{}} impl B for u8{{}} fn run()->u32{{outer(1u8)}}"
        )],
        Some("E0228"),
    );
    check(&[&s.replace("T:B", "T:B+A")], None);
}
#[test]
fn wrapper_bounds() {
    let s = "module m pub trait Val{fn val(let x:Self)->u32;} pub struct Wrap[T]{v:T} impl[T:Val] Val for Wrap[T]{fn val(let x:Self)->u32{T::val(x.v)}} pub fn get[T:Val](let w:Wrap[T])->u32{Wrap[T]::val(w)}";
    check(&[s], None);
    check(&[&s.replace("get[T:Val]", "get[T]")], Some("E0228"));
}
#[test]
fn enum_method_collision() {
    let s = "module m enum E{m(u32)} trait A{fn m(let x:Self);} impl A for E{fn m(let x:Self){}}";
    check(&[s], Some("E0228"));
    check(&[&s.replace("m(u32)", "Other(u32)")], None);
}
#[test]
fn invalid_declarations() {
    for decl in [
        "struct Self{}",
        "enum Self{X}",
        "type Self=u8;",
        "trait A{} impl[T] A for u8{}",
    ] {
        check(&[&format!("module m {decl}")], Some("E0228"));
    }
    check(&["module m trait A[T]{} impl[T] A[T] for u8{}"], None);
}
#[test]
fn overlap_after_contract_error() {
    let s = "module m trait A{fn f(let x:Self);} impl A for u8{} impl A for u8{fn f(let x:Self){}}";
    for code in ["E0228", "E0227"] {
        check(&[s], Some(code));
    }
}

#[test]
fn one_expansion_limit() {
    let mut s = String::from("module m struct Pair[T,U]{a:T,b:U} type X0=u8;");
    for n in 1..20 {
        write!(s, "type X{n}=Pair[X{},X{}];", n - 1, n - 1).unwrap();
    }
    s += "trait A{} impl A for X19{}";
    assert_one_limit(&s);
}

#[test]
fn one_search_depth_limit() {
    assert_one_limit(
        "module m struct X{} trait A[U]{} impl[T:A[T]] A[T] for X{} fn require[T:A[X]](let x:T){} fn run(){require(X{});require(X{});}",
    );
}

fn assert_one_limit(s: &str) {
    let mut d = DiagBag::new();
    let m = silex_parser::parse_module(FileId(0), s, &mut d).unwrap();
    assert!(
        silex_typeck::check_package_with_policy(
            &[("m.sx".into(), m)],
            silex_typeck::BuildPolicy::default(),
            false,
            &mut d
        )
        .is_none()
    );
    assert_eq!(
        d.items()
            .iter()
            .filter(|x| x.code == silex_diag::ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT)
            .count(),
        1
    );
}

#[test]
fn template_trait_arguments() {
    let s = "module m trait A[U,const N:usize]{fn f(let x:Self,let y:[U;N])->U;} fn get[T:A[u8,4]](let x:T,let y:[u8;4])->u8{T::f(x,y)}";
    check(&[s], None);
    check(&[&s.replace("[u8;4]", "[u8;5]")], Some("E0202"));
    let s = "module m type Lt[const N:usize]=usize where self<N; trait A{fn f(let x:Self,let y:Lt[10])->Lt[10];} fn get[T:A](let x:T,let y:Lt[10])->Lt[10]{T::f(x,y)}";
    check(&[s], None);
}

#[test]
fn trait_only_const_instance() {
    let base = "module m pub struct Buf[const N:usize]{b:[u8;N]} pub trait A[const N:usize]{fn f(let x:Self)->Buf[N];}";
    let consumer = "fn get[T:A[4]](let x:T){let y=T::f(x);}";
    check(&[&format!("{base} {consumer}")], None);
    check(
        &[base, &format!("module other import m {{A}}; {consumer}")],
        None,
    );
}

#[test]
fn shared_root_ground_impls_scale() {
    use std::fmt::Write as _;
    // 250 ground impls sharing root `u32` via trait arg: `impl A[S_i] for u32`
    let mut s1 = String::from("module m trait A[T] { fn a(let x: Self) -> u32; }\n");
    for i in 0..250 {
        let _ = writeln!(
            s1,
            "struct S{i} {{}} impl A[S{i}] for u32 {{ fn a(let x: u32) -> u32 {{ x }} }}"
        );
    }
    check(&[&s1], None);

    // 250 ground impls sharing wrapper root `W[S_i]` + 150 distinct selections
    let mut s2 = String::from(
        "module m struct W[T] { v: u32 } trait A { fn a(let x: Self) -> u32; }\n",
    );
    for i in 0..250 {
        let _ = writeln!(
            s2,
            "struct S{i} {{}} impl A for W[S{i}] {{ fn a(let x: W[S{i}]) -> u32 {{ x.v }} }}"
        );
    }
    s2.push_str("fn run() -> u32 { let mut acc: u32 = 0;\n");
    for i in 0..150 {
        let _ = writeln!(
            s2,
            "acc = acc + W[S{i}]::a(W[S{i}] {{ v: {i}u32 }});"
        );
    }
    s2.push_str("acc }\n");
    check(&[&s2], None);
}
