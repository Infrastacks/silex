use silex_ast::{CapKind, Module};
use silex_diag::{
    DiagBag,
    ErrorCode::{self, *},
    SourceMap,
};
use silex_typeck::{
    BuildPolicy, TypedProgram, check_module, check_module_with_tests, check_package_with_policy,
    manifest::FfiImportPolicy,
};

fn parse(sm: &mut SourceMap, file: &str, src: &str) -> Module {
    let mut d = DiagBag::new();
    silex_parser::parse_module(sm.add_file(file, src), src, &mut d)
        .unwrap_or_else(|| panic!("{}", d.render_human(sm)))
}

fn package(
    src: &[&str],
    policy: BuildPolicy,
    tests: bool,
    error: Option<ErrorCode>,
) -> Vec<TypedProgram> {
    let mut sm = SourceMap::new();
    let files: Vec<_> = src
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let file = format!("m{i}.sx");
            let module = parse(&mut sm, &file, s);
            (file, module)
        })
        .collect();
    let mut d = DiagBag::new();
    let result = check_package_with_policy(&files, policy, tests, &mut d);
    assert!(
        match error {
            None => result.is_some() && !d.has_errors(),
            Some(code) => result.is_none() && d.items().iter().any(|item| item.code == code),
        },
        "{src:?} expected {error:?}\n{}",
        d.render_human(&sm)
    );
    if let Some(code) = error {
        let json = d.render_json(&sm);
        assert!(json.contains(r#""schema_version":1"#));
        assert!(json.contains(code.as_str()));
    }
    result.unwrap_or_default()
}
fn bad(src: &[&str], error: ErrorCode) {
    package(src, BuildPolicy::default(), true, Some(error));
}

#[test]
fn test_exports_are_opt_in() {
    let m = parse(
        &mut SourceMap::new(),
        "a.sx",
        r#"module a fn test()->bool{true} test "works" { if !test() { trap(); } }"#,
    );
    let mut d = DiagBag::new();
    let p = check_module(&m, &mut d).unwrap();
    assert!(p.test_exports.is_empty());
    assert_eq!(p.mono_fns.len(), 1);
    let p = check_module_with_tests(&m, &mut d).unwrap();
    assert_eq!(p.test_exports, [("works".into(), "silex_test_0".into())]);
    assert!(p.mono_fns.iter().any(|f| f.name == "silex_test_0"
        && f.is_export_c
        && f.params.is_empty()
        && f.ret.ty == silex_typeck::types::Ty::Unit));
    for src in [
        r#"module a test "x" {} test "x" {}"#,
        r#"module a test "x" { true }"#,
        r#"module a test "x" {return true;}"#,
    ] {
        bad(&[src], E0224_TEST_SIGNATURE);
    }
    bad(
        &[r#"module a export "C" fn silex_test_0() {}"#],
        E0505_FFI_SYMBOL_COLLISION,
    );
}

#[test]
fn graph_and_visibility() {
    for src in [
        vec!["module a import b {b}", "module b import a {a}"],
        vec!["module a import a {a}"],
        vec!["module a", "module a"],
    ] {
        bad(&src, E0220_IMPORT_CYCLE);
    }
    bad(&["module a import missing {x}"], E0222_UNKNOWN_MODULE);
    bad(
        &["module a import b {x}", "module b"],
        E0223_UNKNOWN_IMPORT_SYMBOL,
    );
    for def in [
        "fn x(){}",
        "struct x {v:u8}",
        "const x:u8=1;",
        "enum x {A}",
        "type x=u8;",
        r#"extern "C" {fn x();}"#,
    ] {
        bad(
            &["module a import b {x}", &format!("module b {def}")],
            E0221_PRIVATE_ITEM,
        );
    }
    for src in ["module a import b {x,x}", "module a import b {x} fn x(){}"] {
        bad(&[src, "module b pub fn x(){}"], E0202_TYPE_MISMATCH);
    }
    bad(
        &[
            "module a import b {x} fn f(){hidden();}",
            "module b pub fn x(){} fn hidden(){}",
        ],
        E0208_UNKNOWN_IDENT,
    );
}

#[test]
fn transitive_scopes_and_unique_exports() {
    let src = [
        r#"module app import mid {run} fn helper(){} test "t" {run();}"#,
        "module z",
        r#"module lib.data
        pub const N:u8=3;
        pub struct S {pub v:u8}
        pub linear struct L {pub v:u8}
        pub enum E { A, B }
        pub type Alias=S;
        fn helper()->u8{N}
        pub fn read(let s:S)->u8{s.v+helper()}
        export "C" fn api()->u8{helper()}
        test "t" {api();}"#,
        "module mid import lib.data {N,S,L,E,Alias,read,api};
        fn helper(){}
        pub fn run(){let s:Alias=S {v:N}; read(s); let e:E=E::A; api();}
        pub fn take(sink l:L){let L {v}=sink l;}",
    ];
    let p = package(&src, BuildPolicy::default(), true, None);
    assert_eq!(
        p.iter()
            .map(|x| x.module_path.join("."))
            .collect::<Vec<_>>(),
        ["lib.data", "mid", "app", "z"]
    );
    assert_eq!(p[2].test_exports[0].1, "silex_test_1");
    for (i, m) in p.iter().take(3).enumerate() {
        assert!(
            m.mono_fns
                .iter()
                .any(|f| f.name == "api" && f.is_export_c == (i == 0))
        );
        assert!(m.structs.iter().any(|s| s.name == "L" && s.is_linear));
    }
    let p = package(&src, BuildPolicy::default(), false, None);
    assert!(p.iter().all(|m| {
        m.test_exports.is_empty()
            && m.mono_fns
                .iter()
                .all(|f| !f.name.starts_with("silex_test_"))
    }));
}

#[test]
fn soundness_crosses_imports() {
    bad(
        &[
            "module a import b {secret} fn leak(let x:u8@enclave)->u8{secret(x)}",
            "module b pub fn secret(let x:u8@enclave)->u8@enclave{x}",
        ],
        E0412_SPACE_LEAK,
    );
    bad(
        &[
            "module a import b {L} fn drop(sink l:L){}",
            "module b pub linear struct L {pub v:u8}",
        ],
        E0301_LINEAR_NOT_CONSUMED,
    );
    bad(
        &[
            r#"module a import b {L} test "drop"{let l=L {v:1u8};}"#,
            "module b pub linear struct L {pub v:u8}",
        ],
        E0301_LINEAR_NOT_CONSUMED,
    );
    bad(
        &[
            "module a import b {update} fn f(inout x:u8){update(inout x,x);}",
            "module b pub fn update(inout x:u8,let y:u8){}",
        ],
        E0203_ALIAS_CONFLICT,
    );
}

#[test]
fn authority_uses_root_policy_and_declaring_file() {
    let src = [
        r#"module ffi extern "C" cap(Crypto){pub fn hash();}"#,
        "module mid import ffi {hash} pub fn run(let c:cap Crypto){hash();}",
        "module app import mid {run} fn f(let c:cap Crypto){run(c);}",
    ];
    let mut policy = BuildPolicy::default();
    policy.ffi_imports.push(FfiImportPolicy {
        symbol: "hash".into(),
        caps: vec![CapKind::Crypto],
        params: vec![],
        ret: None,
    });
    policy.trusted_ffi_files.insert("m0.sx".into());
    package(&src, policy.clone(), true, Some(E0503_MANIFEST_CAP_DENIED));
    policy.capabilities.insert(CapKind::Crypto);
    package(&src, policy.clone(), true, None);
    package(
        &[
            src[0],
            r#"module a import ffi {hash} test "no cap" {hash();}"#,
        ],
        policy.clone(),
        true,
        Some(E0502_MISSING_CAP),
    );
    policy.trusted_ffi_files.clear();
    policy.trusted_ffi_files.insert("m1.sx".into());
    package(&src, policy, true, Some(E0504_UNTRUSTED_FFI));
}

#[test]
fn imported_alias_and_fields_keep_the_defining_scope() {
    let library = "module lib struct Hidden {v:u8} pub type Handle=Hidden; pub fn make()->Handle{Hidden {v:1u8}} pub fn read(let h:Handle)->u8{h.v}";
    package(
        &[
            "module app import lib {Handle,make,read} struct Hidden {v:bool} fn f()->u8{let h:Handle=make();read(h)}",
            library,
        ],
        BuildPolicy::default(),
        false,
        None,
    );
    bad(
        &[
            "module app import lib {Handle,make} fn f()->u8{let h:Handle=make();h.v}",
            library,
        ],
        E0308_PRIVATE_FIELD,
    );
}

#[test]
fn c_namespace_is_package_wide() {
    bad(
        &[
            "module a pub repr(C) struct Packet { pub x:u8 }",
            "module b import a {Packet} pub repr(C) struct Outer { pub p:Packet }",
            "module c pub repr(C) struct Packet { pub words:[u64;8] }",
        ],
        E0505_FFI_SYMBOL_COLLISION,
    );
    for other in [
        "repr(u8) enum E {B}",
        "repr(C) struct E_A {x:u8}",
        r#"export "C" fn E_A(){}"#,
        r#"extern "C" {fn E();}"#,
    ] {
        bad(
            &["module a repr(u8) enum E {A}", &format!("module b {other}")],
            E0505_FFI_SYMBOL_COLLISION,
        );
    }
}

#[test]
fn single_module_checks_imports_and_test_bodies() {
    for (body, code) in [
        ("import a {x}", E0220_IMPORT_CYCLE),
        ("import missing {x}", E0222_UNKNOWN_MODULE),
        (r#"test "x" {unknown();}"#, E0208_UNKNOWN_IDENT),
        (r#"test "x" {} test "x" {}"#, E0224_TEST_SIGNATURE),
        (
            r#"linear struct L {v:u8} test "x" {let l=L {v:1u8};}"#,
            E0301_LINEAR_NOT_CONSUMED,
        ),
        ("fn f(){trap(1u8);}", E0215_ARG_COUNT_MISMATCH),
    ] {
        let mut sm = SourceMap::new();
        let m = parse(&mut sm, "a.sx", &format!("module a {body}"));
        let mut d = DiagBag::new();
        assert!(
            check_module(&m, &mut d).is_none() && d.items().iter().any(|i| i.code == code),
            "{body} {}",
            d.render_human(&sm)
        );
    }
}

fn hash_policy() -> BuildPolicy {
    let mut policy = BuildPolicy::default();
    policy.capabilities.insert(CapKind::Crypto);
    policy
        .trusted_ffi_files
        .extend(["m0.sx".into(), "m1.sx".into()]);
    policy.ffi_imports.push(FfiImportPolicy {
        symbol: "hash".into(),
        caps: vec![CapKind::Crypto],
        params: vec![],
        ret: None,
    });
    policy
}

#[test]
fn shared_imports_and_abi_duplicates() {
    let a = r#"module a extern "C" cap(Crypto){fn hash();}"#;
    package(
        &[a, r#"module b extern "C" cap(Crypto){fn hash();}"#],
        hash_policy(),
        false,
        None,
    );
    for files in [
        vec![r#"module a export "C" fn f() {} fn f() {}"#],
        vec![a, r#"module b export "C" fn hash(){}"#],
        vec![
            r#"module a export "C" fn f(){}"#,
            "module b import a {f} fn f(){}",
        ],
        vec![
            r#"module a export "C" fn f(){}"#,
            r#"module b export "C" fn f(){}"#,
        ],
    ] {
        bad(&files, E0505_FFI_SYMBOL_COLLISION);
    }
}

#[test]
fn dependency_reachability_and_test_only_calls() {
    let files = [
        r#"module ffi pub const N:u8=1; extern "C" cap(Crypto){fn unused();fn hash();} pub fn run(let c:cap Crypto){hash();} pub fn helper(){}"#,
        r#"module app import ffi {N,helper} fn f()->u8{N} test "t"{helper();}"#,
        "module consumer import ffi {run} fn f(let c:cap Crypto){run(c);}",
        "module pure_parser import ffi {N} fn read()->u8{N}",
    ];
    for tests in [false, true] {
        let mut policy = hash_policy();
        let mut unused = policy.ffi_imports[0].clone();
        unused.symbol = "unused".into();
        policy.ffi_imports.push(unused);
        let p = package(&files, policy, tests, None);
        assert_eq!(p[0].extern_fns.len(), 2);
        assert_eq!(p[3].mono_fns.len(), 1);
        assert_eq!(p[3].mono_fns[0].name, "read");
        assert!(p[3].extern_fns.is_empty());
        assert_eq!(p[1].mono_fns.len(), if tests { 3 } else { 1 });
        assert!(p[1].extern_fns.is_empty());
        assert_eq!(p[2].extern_fns.len(), 1);
        assert_eq!(p[2].extern_fns[0].name, "hash");
        assert_eq!(p[2].extern_fns[0].id.0, 0);
        assert_eq!(p[2].mono_fns.len(), 2);
    }
}

#[test]
fn reserved_declarations_and_duplicate_files() {
    for decl in [
        "fn silex_test_1(){}",
        "const __silex_test_x:u8=1;",
        "repr(u8) enum __silex_test {X}",
    ] {
        bad(&[&format!("module a {decl}")], E0505_FFI_SYMBOL_COLLISION);
    }
    let mut sm = SourceMap::new();
    let files = ["module a", "module b"].map(|s| ("same.sx".into(), parse(&mut sm, "same.sx", s)));
    let mut d = DiagBag::new();
    assert!(check_package_with_policy(&files, BuildPolicy::default(), false, &mut d).is_none());
    assert!(d.items().iter().any(|i| i.code == E0220_IMPORT_CYCLE));
}

#[test]
fn alloc_across_imports() {
    let src = [
        "module base pub fn use_alloc(let c:cap Alloc){}",
        "module mid import base {use_alloc} pub fn run(let c:cap Alloc){use_alloc(c);}",
        "module app import mid {run} fn f(let root:RootCap){run(cap_alloc(root));}",
    ];
    let mut policy = BuildPolicy::default();
    package(&src, policy.clone(), true, Some(E0508_CAP_UNAUTHORIZED));
    policy.capabilities.insert(CapKind::Alloc);
    package(&src, policy, true, None);
}

#[test]
fn conflicting_import_authority_or_signature() {
    let a = r#"module a extern "C" cap(Crypto){fn hash();}"#;
    package(
        &[a, r#"module b extern "C" cap(Net){fn hash();}"#],
        hash_policy(),
        false,
        Some(E0505_FFI_SYMBOL_COLLISION),
    );
    package(
        &[a, r#"module b extern "C" cap(Crypto){fn hash()->u8;}"#],
        hash_policy(),
        false,
        Some(E0504_UNTRUSTED_FFI),
    );
}

#[test]
fn shared_comptime_budget() {
    let modules: Vec<_> = (0..12)
        .map(|i|format!("module item{i} comptime fn work()->u8{{for j in 0..90000 {{}} 1}} const N:u8=work();"))
        .collect();
    let sources: Vec<_> = modules.iter().map(String::as_str).collect();
    package(&sources[..10], BuildPolicy::default(), false, None);
    bad(&sources, E0801_COMPTIME_FUEL_EXCEEDED);
}

#[test]
fn imported_comptime_function_reads_its_module_constant() {
    let programs = package(
        &[
            "module base pub const K:u8=4; pub comptime fn plus(let x:u8)->u8{x+K}",
            "module app import base {K,plus} const V:u8=plus(K);",
        ],
        BuildPolicy::default(),
        false,
        None,
    );
    assert!(
        programs
            .iter()
            .flat_map(|p| &p.consts)
            .any(|c| c.name == "V"
                && matches!(c.value, silex_typeck::types::ConstVal::Int { bits: 8, .. }))
    );
}
#[test]
fn shared_comptime_byte_budget() {
    let modules: Vec<_> = (0..3)
        .map(|i| format!("module item{i} const V:[[u8;1024];6000]=[[0u8;1024];6000];"))
        .collect();
    let src: Vec<_> = modules.iter().map(String::as_str).collect();
    package(&src[..2], BuildPolicy::default(), false, None);
    bad(&src, E0801_COMPTIME_FUEL_EXCEEDED);
}
#[test]
fn reserved_ct_symbols() {
    for name in [
        "ct_eq_u64",
        "ct_eq_bytes",
        "ct_select_u64",
        "__silex_ct_fake",
    ] {
        bad(
            &[&format!("module sample fn {name}(){{}}")],
            E0505_FFI_SYMBOL_COLLISION,
        );
    }
}

#[test]
fn imported_constant_specializations_keep_owner_scope() {
    package(
        &[
            "module a fn private()->usize{7usize} pub struct Block[T,const N:usize]{pub data:[T;N]} pub fn width[T,const N:usize](let x:[T;N])->usize{N+private()}",
            "module b import a {Block,width} fn private()->bool{false} fn f()->usize{let a=[0u64;4];let b=Block[u64,4]{data:a};width(a)+width[u64,4](b.data)}",
        ],
        BuildPolicy::default(),
        false,
        None,
    );
}

#[test]
fn audit_specialization_imports() {
    package(
        &[
            "module app import a {BoxN,make4,CAP} fn f()->BoxN[CAP]{make4()}",
            "module a comptime fn four()->usize{4usize} pub const CAP:usize=four(); pub struct BoxN[const N:usize]{pub data:[u8;N]} pub fn make4()->BoxN[4]{BoxN[4]{data:[0u8;4]}}",
        ],
        BuildPolicy::default(),
        false,
        None,
    );
}
