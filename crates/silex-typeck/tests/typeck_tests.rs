//! Milestone 2 integration tests: type checking, match exhaustiveness, intrinsics,
//! `const` evaluation, `silex.toml` policy parsing, and depth-bounded monomorphization.
#![allow(clippy::needless_raw_string_hashes)]

use silex_diag::{DiagBag, ErrorCode, SourceMap};
use silex_parser::parse_module;
use silex_typeck::{BuildPolicy, TypedProgram, check_module};

fn check_ok(src: &str) -> TypedProgram {
    check_policy(src, BuildPolicy::default())
}
fn check_policy(src: &str, policy: BuildPolicy) -> TypedProgram {
    let mut sources = SourceMap::new();
    let fid = sources.add_file("test.sx", src);
    let mut diags = DiagBag::new();
    let module = parse_module(fid, src, &mut diags)
        .unwrap_or_else(|| panic!("parse failed:\n{}", diags.render_human(&sources)));
    assert!(
        !diags.has_errors(),
        "unexpected parse errors:\n{}",
        diags.render_human(&sources)
    );
    let prog = silex_typeck::check_module_with_policy(&module, None, policy, &mut diags)
        .unwrap_or_else(|| panic!("typeck failed:\n{}", diags.render_human(&sources)));
    assert!(
        !diags.has_errors(),
        "unexpected typeck errors:\n{}",
        diags.render_human(&sources)
    );
    prog
}

fn check_err(src: &str, expected_code: ErrorCode) {
    let mut sources = SourceMap::new();
    let fid = sources.add_file("test.sx", src);
    let mut diags = DiagBag::new();
    let module = parse_module(fid, src, &mut diags)
        .unwrap_or_else(|| panic!("parse failed:\n{}", diags.render_human(&sources)));
    assert!(
        !diags.has_errors(),
        "unexpected parse errors:\n{}",
        diags.render_human(&sources)
    );
    let _ = check_module(&module, &mut diags);
    assert!(
        diags.items().iter().any(|d| d.code == expected_code),
        "expected error {expected_code}, got:\n{}",
        diags.render_human(&sources)
    );
}

#[test]
fn typechecks_primitives_arrays_slices_and_loops() {
    let src = r#"
module demo.core

const MAGIC: [u8; 4] = b"SILX";
const LIMIT: usize = 16 + 16;

pub fn sum_slice(let data: Slice[u8]) -> u64 {
    var acc: u64 = 0;
    for i in 0..data.len {
        let b: u8 = data[i];
        acc = acc + (b as u64);
    }
    acc
}

pub fn mutate_buf() -> u8 {
    var buf: [u8; 4] = [0u8; 4];
    let m: MutSlice[u8] = buf[0..4];
    m[0] = MAGIC[0];
    let s: Slice[u8] = buf[..];
    let _total: u64 = sum_slice(s);
    buf[0]
}
"#;
    let prog = check_ok(src);
    assert_eq!(prog.consts.len(), 2);
    assert_eq!(prog.mono_fns.len(), 2);
}

#[test]
fn typechecks_option_result_try_and_match() {
    let src = r#"
module demo.option_result

enum ParseErr {
    Empty,
    Overflow(u64),
}

fn first_byte(let data: Slice[u8]) -> Option[u8] {
    if data.len == 0 {
        return Option::None;
    }
    Option::Some(data[0])
}

fn parse_pair(let data: Slice[u8]) -> Result[u16, ParseErr] {
    let b0: u8 = match first_byte(data) {
        Option::Some(v) => v,
        Option::None => { return Result::Err(ParseErr::Empty); },
    };
    let shifted: u16 = (b0 as u16) << 8;
    Result::Ok(shifted)
}

fn caller(let data: Slice[u8]) -> Result[u16, ParseErr] {
    let x: u16 = parse_pair(data)?;
    Result::Ok(x)
}

fn bool_match(copy flag: bool) -> i32 {
    match flag {
        true => 1,
        false => -1,
    }
}
"#;
    let prog = check_ok(src);
    assert_eq!(prog.mono_fns.len(), 4);
}

#[test]
fn typechecks_intrinsics_arithmetic_byte_order_and_caps() {
    let src = r#"
module demo.intrinsics

fn arithmetic(copy a: u64, copy b: u64) -> Option[u64] {
    let s: u64 = checked_add_u64(a, b)?;
    let w: u64 = wrapping_sub_u64(s, 1);
    var borrow: bool = false;
    let diff: u64 = overflowing_sub_u64(w, b, inout borrow);
    let as_i64: i64 = bitcast_u64_to_i64(diff);
    let back: u64 = bitcast_i64_to_u64(as_i64);
    let bytes: [u8; 8] = to_be_bytes_u64(back);
    let roundtrip: u64 = from_be_bytes_u64(bytes);
    let _c: u32 = wrapping_cast_u64_to_u32(roundtrip);
    let _p: usize = div_ceil_usize(100, 16);
    Option::Some(roundtrip)
}

fn entry(let root: RootCap, let secret: u64@enclave) -> u64@host {
    let d: cap Declassify = cap_declassify(root);
    declassify(secret, d)
}
"#;
    let mut policy = BuildPolicy::default();
    policy.capabilities.insert(silex_ast::CapKind::Declassify);
    let prog = check_policy(src, policy);
    assert_eq!(prog.mono_fns.len(), 2);
}

#[test]
fn monomorphizes_generic_structs_enums_and_functions() {
    let src = r#"
module demo.generics

struct Pair[A, B] {
    pub first: A,
    pub second: B,
}

type BytePair = Pair[u8, u16];

fn identity[T](copy x: T) -> T {
    x
}

fn make_pair[A, B](copy a: A, copy b: B) -> Pair[A, B] {
    Pair { first: a, second: b }
}

fn recurse_same_type[T](copy x: T, copy n: u32) -> T {
    if n == 0 {
        return x;
    }
    recurse_same_type(x, n - 1)
}

pub fn run() -> BytePair {
    let a: u8 = identity(7u8);
    let b: u16 = identity(42u16);
    let c: u8 = recurse_same_type(a, 5u32);
    make_pair(c, b)
}
"#;
    let prog = check_ok(src);
    // run + identity[u8] + identity[u16] + recurse_same_type[u8] + make_pair[u8, u16] = 5
    assert_eq!(prog.mono_fns.len(), 5);
}

#[test]
fn rejects_polymorphic_recursion_exceeding_depth_32() {
    let src = r#"
module demo.poly_rec

struct Wrap[T] {
    pub inner: T,
}

fn explode[T](copy x: T) {
    let w: Wrap[T] = Wrap { inner: x };
    explode(w);
}

pub fn trigger() {
    explode(1u8);
}
"#;
    check_err(src, ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT);
}

#[test]
fn rejects_non_exhaustive_match() {
    let src = r#"
module demo.match_err

enum Color {
    Red,
    Green,
    Blue,
}

fn code(copy c: Color) -> u8 {
    match c {
        Color::Red => 1,
        Color::Green => 2,
    }
}
"#;
    check_err(src, ErrorCode::E0210_NON_EXHAUSTIVE_MATCH);
}

#[test]
fn rejects_second_class_in_forbidden_positions() {
    // 1. Return type
    check_err(
        r#"
module demo.sc1
fn bad(let s: Slice[u8]) -> Slice[u8] { s }
"#,
        ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
    );

    // 2. var local
    check_err(
        r#"
module demo.sc2
fn bad(let s: Slice[u8]) {
    var x: Slice[u8] = s;
}
"#,
        ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
    );

    // 3. Struct field
    check_err(
        r#"
module demo.sc3
struct Bad {
    pub s: Slice[u8],
}
"#,
        ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
    );

    // 4. Generic type argument
    check_err(
        r#"
module demo.sc4
fn bad(let s: Slice[u8]) {
    let _o: Option[Slice[u8]] = Option::Some(s);
}
"#,
        ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
    );
}

#[test]
fn rejects_mut_slice_from_immutable_and_second_class_reassign() {
    check_err(
        r#"
module demo.mut_immut
fn bad(let a: [u8; 4]) {
    let _m: MutSlice[u8] = a[0..2];
}
"#,
        ErrorCode::E0205_MUT_SLICE_FROM_IMMUT,
    );

    check_err(
        r#"
module demo.sc_assign
fn bad(inout m1: MutSlice[u8], inout m2: MutSlice[u8]) {
    m1 = m2;
}
"#,
        ErrorCode::E0206_SECOND_CLASS_ASSIGN,
    );
}

#[test]
fn rejects_invalid_try_context_and_mode_mismatches() {
    check_err(
        r#"
module demo.try_err
fn bad(copy o: Option[u8]) -> u8 {
    let v: u8 = o?;
    v
}
"#,
        ErrorCode::E0216_INVALID_TRY_CONTEXT,
    );

    check_err(
        r#"
module demo.mode_err
fn inc(inout x: u32) {
    x = x + 1;
}
fn caller() {
    var v: u32 = 0;
    inc(v);
}
"#,
        ErrorCode::E0112_INVALID_CALL_ARG_MODE,
    );
}

#[test]
fn rejects_linear_contagion_linear_array_and_space_on_type_param() {
    check_err(
        r#"
module demo.lin1
linear struct Nonce {
    pub id: u64,
}
struct BadWrapper {
    pub n: Nonce,
}
"#,
        ErrorCode::E0307_LINEAR_IN_NON_LINEAR,
    );

    check_err(
        r#"
module demo.lin2
linear struct Nonce {
    pub id: u64,
}
fn bad() {
    let _a: [Nonce; 2] = [Nonce { id: 1 }, Nonce { id: 2 }];
}
"#,
        ErrorCode::E0310_LINEAR_ARRAY_UNSUPPORTED,
    );

    check_err(
        r#"
module demo.space_tp
fn bad[T](let _x: T@enclave) {}
"#,
        ErrorCode::E0406_SPACE_ON_TYPE_PARAM,
    );
}

#[test]
fn rejects_invalid_const_and_not_copy_param() {
    check_err(
        r#"
module demo.const_err
const BAD: u8 = 300;
"#,
        ErrorCode::E0214_INVALID_CONST,
    );

    check_err(
        r#"
module demo.copy_err
linear struct Token {
    pub id: u64,
}
fn bad(copy _t: Token) {}
"#,
        ErrorCode::E0213_NOT_COPY,
    );
}

#[test]
fn policy_rejects_unknown_capability_and_missing_symbol() {
    let mut diags = DiagBag::new();
    let bad_cap = r#"
[policy]
capabilities = ["Telepathy"]
"#;
    assert!(BuildPolicy::parse(bad_cap, silex_diag::FileId(0), &mut diags).is_none());
    assert_eq!(diags.items()[0].code, ErrorCode::E0506_INVALID_MANIFEST);

    let mut diags2 = DiagBag::new();
    let missing_sym = r#"
[[ffi_imports]]
caps = ["Crypto"]
"#;
    assert!(BuildPolicy::parse(missing_sym, silex_diag::FileId(0), &mut diags2).is_none());
    assert_eq!(diags2.items()[0].code, ErrorCode::E0506_INVALID_MANIFEST);
}

#[test]
fn refinement_predicates_are_preserved() {
    let program = check_ok(
        "module test\n type Small = u64 where self < 10; fn f(let x: Small) -> Small { let y: Small = x; y }",
    );
    let f = &program.mono_fns[0];
    assert!(f.refinement.is_some());
    assert!(f.locals.iter().filter(|l| l.refinement.is_some()).count() >= 2);
}

#[test]
fn invalid_refinement_predicates_fail_closed() {
    for predicate in ["self * self > 0", "self / 0 > 0", "self", "unknown(self)"] {
        check_err(
            &format!("module test\n type Bad = u64 where {predicate};"),
            ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
        );
    }
    check_err(
        "module test\n type Small = u64 where self < 10; fn f() { let _: Small = 12; }",
        ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
    );
}

#[test]
fn staged_constants() {
    check_ok(
        "module demo.stage
    const N: usize = twice(2);
    pub comptime fn twice(copy x: usize) -> usize { x + x }
    fn table() -> [u8; N] { [0u8; N] }",
    );
}

#[test]
fn comptime_limits_and_traps() {
    use ErrorCode::{
        E0801_COMPTIME_FUEL_EXCEEDED as Fuel, E0802_COMPTIME_FORBIDDEN_OP as Forbidden,
        E0803_COMPTIME_TRAP as Trap, E0804_COMPTIME_CYCLE as Cycle,
    };
    for (code, src) in [
        (
            Fuel,
            "comptime fn spin()->u8{while true {} 0} const A:u8=spin();",
        ),
        (Fuel, "comptime fn rec()->u8{rec()} const A:u8=rec();"),
        (Fuel, "const A:[u8;4294967296]=[0u8;4294967296];"),
        (Cycle, "const A:u8=A;"),
        (Cycle, "const A:u8=B; const B:u8=A;"),
        (Cycle, "const A:u8=f(); comptime fn f()->u8{A}"),
        (Trap, "const A:u8=255u8+1u8;"),
        (Trap, "const A:u8=0u8-1u8;"),
        (Trap, "const A:u8=1u8/0u8;"),
        (Trap, "const A:i8=-128i8 % -1i8;"),
        (Trap, "const A:i8=-128i8 / -1i8;"),
        (Trap, "const A:u8=1u8<<8u8;"),
        (Trap, "const A:u8=[1u8;1][2];"),
        (
            Forbidden,
            "fn normal()->u8{1} comptime fn a()->u8{normal()} const A:u8=a();",
        ),
        (Forbidden, "comptime fn f(let x:cap Crypto){}"),
        (Forbidden, "comptime fn f(let x:RootCap){}"),
        (Forbidden, "comptime fn f(let x:u8@dma_shared){}"),
        (Forbidden, "comptime fn f(let x:u8@gpu){}"),
        (Forbidden, "comptime fn f(let x:Arena[64]){}"),
        (
            Forbidden,
            "comptime fn f(let d:cap Declassify,let x:u8@enclave)->u8{declassify(x,d)}",
        ),
        (
            Forbidden,
            r#"extern "C" {fn foreign()->u8;} const A:u8=foreign();"#,
        ),
    ] {
        check_err(&format!("module sample\n{src}"), code);
    }
    let mut src = String::from("module sample\ncomptime fn work()->u8{for i in 0..90000 {} 1}");
    for i in 0..12 {
        use std::fmt::Write;
        write!(src, "const N{i}:u8=work();").unwrap();
    }
    check_err(&src, Fuel);
}

#[test]
fn ct_spaces() {
    check_ok("module sample fn f(let x:u8@enclave)->u64@enclave{ct_select_u64(x,1,2)}");
    for body in [
        "fn f(let x:u8@enclave)->u64{ct_select_u64(x,1,2)}",
        "fn f(let x:u64@enclave)->u8{ct_eq_u64(1,x)}",
        "fn f(let x:Slice[u8]@enclave,let y:Slice[u8])->u8{ct_eq_bytes(x,y)}",
    ] {
        check_err(
            &format!("module sample {body}"),
            ErrorCode::E0412_SPACE_LEAK,
        );
    }
    check_err(
        "module sample fn f(let x:u64@dma_shared)->u8{ct_eq_u64(x,0)}",
        ErrorCode::E0414_DMA_DIRECT_ACCESS,
    );
    check_err(
        "module sample fn f(let x:u64@gpu)->u8{ct_eq_u64(x,0)}",
        ErrorCode::E0415_GPU_HOST_DEREF,
    );
    check_err(
        "module sample kernel fn k(){let x=ct_eq_u64(1,2);}",
        ErrorCode::E0415_GPU_HOST_DEREF,
    );
}

#[test]
fn compound_comptime_values() {
    check_ok(
        "module sample
    enum E { A(u8), B }
    comptime fn make(let x:u8)->(E,isize){(E::A(x),3isize)}
    const PAIR:(E,isize)=make(5);
    comptime fn value()->u8{match PAIR.0 { E::A(x)=>x, E::B=>0u8 }}
    const VALUE:u8=value();",
    );
}

#[test]
fn comptime_depth_boundary_and_value_semantics() {
    let source = "module sample
        comptime fn rec(let n:usize)->usize{if n==0usize {0usize} else {rec(n-1usize)+1usize}}
        const N:usize=rec(63);
        const X:[u8;N]=[3u8;N];
        comptime fn update()->u8{
            let mut x=X;
            x[0]=!x[0];
            (x[0]^X[0])+(false as u8)
        }
        const RESULT:u8=update();";
    let p = check_ok(source);
    assert!(matches!(
        p.consts[2].value,
        silex_typeck::types::ConstVal::Int { bits: 255, .. }
    ));
    check_err(
        &source.replace("rec(63)", "rec(64)"),
        ErrorCode::E0801_COMPTIME_FUEL_EXCEEDED,
    );
}

#[test]
fn audited_lengths() {
    check_ok(
        "module sample const M:usize=3; const D:[u8;M]=[7u8;M]; const N:usize=D[0] as usize; const A:[u8;N]=[0u8;N];",
    );
    check_ok(
        "module sample const M:usize=3; comptime fn total(let x:[u8;M])->usize{x.len()} const N:usize=total([0u8;M]); const A:[u8;N]=[0u8;N];",
    );
    for src in [
        "comptime fn make()->[u8;N]{[]} const N:usize=A.len(); const A:[u8;N]=make();",
        "const A:[u8;A]=[0u8;1];",
        "struct S{x:[u8;N]} const A:S=S{x:[]}; const N:usize=A.x.len();",
    ] {
        check_err(
            &format!("module sample {src}"),
            ErrorCode::E0804_COMPTIME_CYCLE,
        );
    }
}

#[test]
fn audited_budgets() {
    check_ok("module sample const A:[u8;600000]=[0u8;600000];");
    for src in [
        "const A:[u8;100000000]=[0u8;100000000];",
        "const A:[[u8;1024];100000]=[[0u8;1024];100000];",
        "comptime fn f()->u8{let d=[0u8;100000]; for i in 0..10000 {let a=[d;1];} 1} const A:u8=f();",
    ] {
        check_err(
            &format!("module sample {src}"),
            ErrorCode::E0801_COMPTIME_FUEL_EXCEEDED,
        );
    }
    for decls in [
        "const A:u8=work()+B; const B:u8=work();",
        "const B:u8=work(); const A:u8=work()+B;",
    ] {
        check_ok(&format!(
            "module sample comptime fn work()->u8{{for i in 0..60000 {{}} 1}} {decls}"
        ));
    }
}

#[test]
fn audited_spaces() {
    for arg in ["x,1", "1,x"] {
        check_err(
            &format!("module sample fn f(let x:u64@enclave)->u64{{ct_select_u64(1,{arg})}}"),
            ErrorCode::E0412_SPACE_LEAK,
        );
    }
    for src in [
        "fn f(let x:Slice[u8]@dma_shared,let y:Slice[u8])->u8{ct_eq_bytes(x,y)}",
        "fn f(let x:u8@dma_shared)->u64{ct_select_u64(x,1,2)}",
    ] {
        check_err(
            &format!("module sample {src}"),
            ErrorCode::E0414_DMA_DIRECT_ACCESS,
        );
    }
}

#[test]
fn range_bindings_keep_the_declared_type() {
    for t in [
        "u8", "i8", "u16", "i16", "u32", "i32", "u64", "i64", "usize", "isize",
    ] {
        let p = check_ok(&format!(
            "module sample comptime fn f()->{t}{{for i in 1{t}..3{t} {{return i;}} 0{t}}} const V:{t}=f();"
        ));
        assert!(
            matches!(p.consts[0].value,silex_typeck::types::ConstVal::Int{ty,bits:1,..} if Some(ty)==p.consts[0].ty.as_int())
        );
    }
}

#[test]
fn comptime_limit_diagnostics_identify_the_resource() {
    let mut build = String::from("comptime fn work()->u8{for j in 0..95000 {} 1}");
    for i in 0..11 {
        use std::fmt::Write;
        write!(build, "const V{i}:u8=work();").unwrap();
    }
    for (body, reason) in [
        ("const V:[u8;100000000]=[0u8;100000000];", "byte budget"),
        ("comptime fn f()->u8{f()} const V:u8=f();", "call depth"),
        (
            "comptime fn f()->u8{while true {} 1} const V:u8=f();",
            "per-constant operation",
        ),
        (build.as_str(), "build-wide operation"),
    ] {
        let src = format!("module sample {body}");
        let mut d = DiagBag::new();
        let m = parse_module(silex_diag::FileId(0), &src, &mut d).unwrap();
        assert!(check_module(&m, &mut d).is_none());
        assert!(
            d.items()
                .iter()
                .any(|item| item.code == ErrorCode::E0801_COMPTIME_FUEL_EXCEEDED
                    && item.message.contains(reason)),
            "{reason}: {:?}",
            d.items()
        );
    }
}

#[test]
fn explicit_generic_arguments_and_inference_share_instances() {
    let program = check_ok(
        "module explicit
fn id[T](copy x: T) -> T { x }
fn run() -> u8 { let x: u8 = id[u8](1); id(x) }",
    );
    assert_eq!(program.mono_fns.len(), 2);
}

#[test]
fn explicit_generic_argument_must_match_value() {
    check_err(
        "module explicit_bad
fn id[T](copy x: T) -> T { x }
fn run() { id[u8](1u64); }",
        ErrorCode::E0202_TYPE_MISMATCH,
    );
}

#[test]
fn explicit_generic_argument_count_is_checked() {
    check_err(
        "module explicit_count
fn id[T](copy x: T) -> T { x }
fn run() { id[u8, u16](1u8); }",
        ErrorCode::E0202_TYPE_MISMATCH,
    );
}

#[test]
fn m14_checked_layout_and_queries() {
    use silex_typeck::{layout::layout, types::Ty};
    let p = check_ok(
        r#"module test
        @repr(C) @align(64) pub struct Inner[T] { pub x: u8, pub y: T }
        @repr(C) @align(64) pub struct Outer { pub tag: u8, pub inner: Inner[u64], pub tail: u8 }
        comptime fn width() -> usize { size_of[Outer]() }
        const WIDTH: usize = width();
        fn query() -> usize { size_of[Outer]() + align_of[Outer]() }
        type Small = usize where self < size_of[Outer]();
    "#,
    );
    let outer = p.structs.iter().find(|s| s.name == "Outer").unwrap();
    let l = layout(
        &p,
        &Ty::Struct {
            id: outer.id,
            args: vec![],
        },
    )
    .unwrap();
    assert_eq!((l.size, l.align), (192, 64));
    assert_eq!(l.fields, [0, 64, 128]);
    assert!(layout(&p, &Ty::Arena { capacity: u64::MAX }).is_err());
    assert!(
        layout(
            &p,
            &Ty::Array {
                elem: Box::new(Ty::Prim(silex_ast::PrimType::Int(silex_ast::IntPrim::U64))),
                len: u64::MAX
            }
        )
        .is_err()
    );
    // clang evaluates each target ABI without requiring a target sysroot or linker.
    let c = format!(
        r#"
        struct Inner {{ _Alignas(64) unsigned char x; unsigned long long y; }};
        struct Outer {{ unsigned char tag; struct Inner inner; unsigned char tail; }};
        _Static_assert(sizeof(struct Outer) == {}, "size");
        _Static_assert(_Alignof(struct Outer) == {}, "align");
        _Static_assert(__builtin_offsetof(struct Outer, inner) == {}, "inner offset");
        _Static_assert(__builtin_offsetof(struct Outer, tail) == {}, "tail offset");
    "#,
        l.size, l.align, l.fields[1], l.fields[2]
    );
    for target in [
        "aarch64-apple-darwin",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
    ] {
        use std::io::Write;
        let mut child = std::process::Command::new("clang")
            .args([
                "-target",
                target,
                "-x",
                "c",
                "-std=c11",
                "-fsyntax-only",
                "-",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("clang is required for target layout conformance");
        child.stdin.take().unwrap().write_all(c.as_bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{target}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn explicit_aggregate_arguments_select_concrete_types() {
    check_ok("module aggregate_explicit
struct Boxed[T] { value: T }
enum Choice[T] { Empty, Value(T) }
fn run() -> u8 { let x: Boxed[u8] = Boxed[u8] { value: 7 }; let y: Choice[u8] = Choice[u8]::Value(x.value); match y { Choice::Value(v) => v, Choice::Empty => 0u8 } }");
}

#[test]
fn explicit_aggregate_arguments_reject_mismatched_fields() {
    check_err(
        "module aggregate_bad
struct Boxed[T] { value: T }
fn run() { let x: Boxed[u8] = Boxed[u8] { value: 7u64 }; }",
        ErrorCode::E0202_TYPE_MISMATCH,
    );
}

#[test]
fn atomic_storage_is_borrowed_only() {
    for body in [
        "fn f(let a:AtomicU64){let b=a;}",
        "fn f(inout a:AtomicU64){a=atomic_u64_new(0u64);}",
        "fn f(let a:S){let b=a;}",
        "fn f(let a:S){let b=a.cell;}",
        "fn f(inout a:S){a.cell=atomic_u64_new(0u64);}",
        "fn f(sink a:S){let b=sink a;}",
    ] {
        check_err(
            &format!("module sample struct S{{cell:AtomicU64,x:u64}} {body}"),
            ErrorCode::E0202_TYPE_MISMATCH,
        );
    }
    for space in ["gpu", "dma_shared", "enclave"] {
        for ty in ["AtomicU64", "[AtomicU32;4]", "Cell[AtomicU64]"] {
            check_err(
                &format!("module sample struct Cell[T]{{v:T}} fn f(let x:{ty}@{space}){{}}"),
                ErrorCode::E0401_SPACE_MISMATCH,
            );
        }
    }
    check_ok(
        "module sample struct S{cell:AtomicU64,x:u64} fn f(let a:S)->u64{atomic_load(a.cell,Relaxed)+a.x}",
    );
}

#[test]
fn concrete_c_layout_checks_nested_fields() {
    check_ok(
        r#"module sample @repr(C) @align(8) struct Pair[T]{pub tag:u8,pub value:T} export "C" fn f(let x:Pair[u64])->u64{x.value}"#,
    );
    for field in ["AtomicU64", "Secret", "Token"] {
        let src = format!(
            r#"module sample
        @repr(C) struct Secret{{pub v:u64@enclave}}
        @repr(C) linear struct Token{{pub v:u64}}
        @repr(C) struct Pair[T]{{pub v:T}}
        @repr(C) struct Outer{{pub pair:Pair[{field}]}}
        export "C" fn f(let x:Outer){{}}"#
        );
        let mut d = DiagBag::new();
        let m = parse_module(silex_diag::FileId(0), &src, &mut d).unwrap();
        assert!(check_module(&m, &mut d).is_none(), "{src}");
    }
}

#[test]
fn const_parameters_preserve_concrete_layout_and_type_checks() {
    check_ok(
        "module sample
    @repr(C) @align(8) struct Block[T,const N:usize]{pub count:u8,pub data:[T;N]}
    enum Message[T,const N:usize]{Data([T;N]),Empty}
    fn copy_n[T,const N:usize](copy a:[T;N])->[T;N]{a}
    fn run()->usize{
        let a=copy_n[u64,4]([3u64;4]);
        let b=Block[u64,4]{count:4u8,data:a};
        let m=Message[u64,4]::Data(b.data);
        size_of[Block[u64,4]]()
    }",
    );
    check_err(
        "module sample fn copy_n[T,const N:usize](copy a:[T;N])->[T;N]{a} fn f(){copy_n[u8,3]([1u8;2]);}",
        ErrorCode::E0202_TYPE_MISMATCH,
    );
}

#[test]
fn generic_instance_and_node_limits() {
    use std::fmt::Write;
    let mut src = String::from("module sample fn g[T](){} fn f(){");
    for n in 1..=4097 {
        write!(src, "g[[u8;{n}]]();").unwrap();
    }
    src.push('}');
    check_err(&src, ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT);
    // Repeatedly duplicate the preceding argument tree. This must fail well
    // before the depth limit, without allocating a depth-32 binary tree.
    check_err(
        "module sample struct Pair[A,B]{a:A,b:B} fn g[T](){g[Pair[T,T]]();} fn f(){g[u8]();}",
        ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
    );
}

#[test]
fn m14_inferred_const_constructors_and_recursion() {
    check_ok(
        "module sample
    struct Block[T,const N:usize]{data:[T;N]}
    enum Packet[T,const N:usize]{Word([T;N]),End}
    fn first[T,const N:usize](let a:[T;N])->T{a[0]}
    fn recursive[T](let a:T){recursive[T](a);}
    fn get[T,const N:usize](let block:Block[T,N])->usize{N}
    fn run()->u8{
        let b=Block{data:[5u8;4]};
        let count=get(b);
        let end:Packet[u8,4]=Packet::End;
        let p=Packet::Word([1u8;4]);
        match p {Packet::Word(v)=>v[0], Packet::End=>first([2u8;4])}
    }
    fn root(){recursive(1u32);}",
    );
    for bad in [
        "struct Bad[T]{v:Bad[T]}",
        "struct A[T]{b:B[T]} struct B[T]{a:A[T]}",
    ] {
        check_err(
            &format!("module sample {bad}"),
            ErrorCode::E0601_ABI_FORBIDDEN_TYPE,
        );
    }
    check_err(
        "module sample struct Huge{data:[u64;18446744073709551615]}",
        ErrorCode::E0807_INVALID_LAYOUT_ATTR,
    );
    check_err(
        "module sample struct Duo[T]{a:T,b:T} fn run(let d:Duo[Duo[Duo[Duo[Duo[Duo[Duo[Duo[Duo[Duo[Duo[Duo[Duo[Duo[Duo[Duo[u8]]]]]]]]]]]]]]]]){}",
        ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
    );
}

#[test]
fn nested_const_patterns_follow_the_subject_type() {
    check_ok("module sample
    const LEN:usize=3;
    enum Message[T,const N:usize]{Data([T;N]),End}
    enum Wrapper[T]{Some(T),None}
    fn read(let m:Wrapper[Message[u64,LEN]])->u64{
        match m {Wrapper::Some(Message::Data(a))=>a[0],Wrapper::Some(Message::End)=>0u64,Wrapper::None=>1u64}
    }");
}

#[test]
fn audit_staged_layout() {
    let p = check_ok(
        "module sample comptime fn calc_len()->usize{32usize}
    const N:usize=calc_len(); struct Frame{hdr:u64,data:[u8;N]}
    const FRAME_BYTES:usize=size_of[Frame](); struct Packet{raw:[u8;FRAME_BYTES]}
    const TOTAL:usize=size_of[Packet]();",
    );
    for c in &p.consts[1..] {
        assert!(matches!(
            c.value,
            silex_typeck::types::ConstVal::Int { bits: 40, .. }
        ));
    }
}
#[test]
fn audit_layout_cycle() {
    for query in ["size_of", "align_of"] {
        check_err(
            &format!(
                "module sample struct S{{tag:u64,buf:[u8;BAD_SIZE]}} const BAD_SIZE:usize={query}[S]();"
            ),
            ErrorCode::E0804_COMPTIME_CYCLE,
        );
    }
}
#[test]
fn audit_alias_budget() {
    use std::fmt::Write;
    let mut src = "module sample type T0=u8;".to_owned();
    for i in 0..31 {
        write!(src, "type T{}=Result[T{i},T{i}];", i + 1).unwrap();
    }
    check_err(&src, ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT);
    src.push_str("fn f(let x:T31){}");
    check_err(&src, ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT);
}
#[test]
fn audit_refinement_layout() {
    for ty in ["Slice[u8]", "cap Unsafe", "Arena[64]"] {
        check_err(
            &format!("module sample type Weird=usize where self==size_of[{ty}]();"),
            ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
        );
    }
    check_ok(
        "module sample type Offset[T]=usize where self<size_of[T](); fn id[T](let x:Offset[T])->Offset[T]{let y:Offset[T]=x;y} fn f()->Offset[u64]{id[u64](7usize)}",
    );
}
#[test]
fn audit_computed_argument() {
    check_ok(
        "module sample comptime fn cap_len()->usize{2usize+2usize} const CAP:usize=cap_len(); struct Buf[const N:usize]{data:[u8;N]} struct Holder{b:Buf[4]} struct Outer{h:Holder} const WIDTH:usize=size_of[Outer](); fn f(let b:Buf[CAP])->[u8;4]{b.data}",
    );
}
