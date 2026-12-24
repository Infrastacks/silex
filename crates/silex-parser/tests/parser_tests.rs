//! Comprehensive unit & integration tests for `silex-parser` (Milestone 1).

use silex_ast::{
    BaseTypeKind, BinOp, CapKind, ElseBranch, Expr, ExprKind, IntPrim, Literal, MemorySpace,
    Module, ParamMode, PatternKind, StmtKind, TopItem, UnOp, to_json,
};
use silex_diag::{DiagBag, ErrorCode, FileId, SourceMap};
use silex_parser::parse_module;

fn parse_ok(src: &str) -> Module {
    let mut sm = SourceMap::new();
    let fid = sm.add_file("test.sx", src);
    let mut diags = DiagBag::new();
    let module = parse_module(fid, src, &mut diags);
    assert!(
        !diags.has_errors(),
        "expected clean parse, got errors:\n{}",
        diags.render_human(&sm)
    );
    module.expect("parse_module returned None with no errors")
}

fn parse_err_codes(src: &str) -> Vec<ErrorCode> {
    let mut sm = SourceMap::new();
    let fid = sm.add_file("test.sx", src);
    let mut diags = DiagBag::new();
    let res = parse_module(fid, src, &mut diags);
    assert!(
        res.is_none(),
        "expected parse failure, but parse_module returned Some"
    );
    assert!(diags.has_errors(), "expected at least one error diagnostic");
    diags.items().iter().map(|d| d.code).collect()
}

fn lex_only_codes(src: &str) -> Vec<ErrorCode> {
    let mut diags = DiagBag::new();
    let _ = silex_parser::lexer::lex(FileId(0), src, &mut diags);
    diags.items().iter().map(|d| d.code).collect()
}

// ------------------------------------------------------------------
// Positive grammar coverage
// ------------------------------------------------------------------

#[test]
fn parses_full_module_declarations() {
    let src = r#"
module dynamo.confidential.receipts

import silex.core { Option, Result, }
import dynamo.crypto { sha256, ct_eq_bytes }

pub repr(C) struct Header {
    pub magic: [u8; 4],
    pub version: u16,
    secret_tag: u64@enclave,
    dma_len: usize@dma_shared,
}

linear struct PeerNonce {
    bytes: [u8; 32],
}

pub struct Wrapper[T] {
    pub inner: T,
}

pub repr(u8) enum Status {
    Ok,
    ErrInvalid,
}

linear enum NonceOpt {
    Some(PeerNonce),
    None,
}

pub type Digest = [u8; 32];
pub type Pair[A, B] = Result[A, B];

pub const MAGIC: [u8; 4] = b"\x89PNG";
const MASK: u64 = 0xdead_beef_u64;

extern "C" cap(Crypto, Rng) {
    pub fn ct_eq_bytes(let a: Slice[u8]@enclave, let b: Slice[u8]@enclave) -> bool;
    fn random_fill(inout dst: MutSlice[u8]);
}

extern "C" {
    fn raw_hook(let x: u64) -> ();
}

export "C" fn verify_receipt(
    let buf: Slice[u8]@host,
    inout out_len: usize@host,
    let c: cap Crypto,
) -> bool {
    out_len = buf.len;
    true
}

pub fn entry(sink root: RootCap, copy flags: u32, let s: Slice[u8]) -> u64@enclave {
    let h: u64@host = 1_000u64;
    h
}
"#;

    let m = parse_ok(src);
    assert_eq!(m.path.len(), 3);
    assert_eq!(m.path[0].name, "dynamo");
    assert_eq!(m.path[1].name, "confidential");
    assert_eq!(m.path[2].name, "receipts");
    assert_eq!(m.imports.len(), 2);
    assert_eq!(m.imports[0].names.len(), 2);
    assert_eq!(m.items.len(), 13);

    match &m.items[0] {
        TopItem::Struct(s) => {
            assert!(s.is_pub);
            assert!(s.is_repr_c);
            assert!(!s.is_linear);
            assert_eq!(s.name.name, "Header");
            assert_eq!(s.fields.len(), 4);
            assert_eq!(s.fields[2].ty.space, Some(MemorySpace::Enclave));
            assert_eq!(s.fields[3].ty.space, Some(MemorySpace::DmaShared));
        }
        other => panic!("expected Header struct, got {other:?}"),
    }

    match &m.items[1] {
        TopItem::Struct(s) => assert!(s.is_linear),
        other => panic!("expected linear struct, got {other:?}"),
    }

    match &m.items[3] {
        TopItem::Enum(e) => {
            assert_eq!(e.repr_int, Some(IntPrim::U8));
            assert_eq!(e.variants.len(), 2);
        }
        other => panic!("expected Status enum, got {other:?}"),
    }

    match &m.items[4] {
        TopItem::Enum(e) => {
            assert!(e.is_linear);
            assert_eq!(e.variants[0].fields.len(), 1);
        }
        other => panic!("expected NonceOpt enum, got {other:?}"),
    }

    match &m.items[9] {
        TopItem::ExternBlock(eb) => {
            assert_eq!(eb.caps, vec![CapKind::Crypto, CapKind::Rng]);
            assert_eq!(eb.fns.len(), 2);
            assert!(eb.fns[0].is_pub);
            assert!(!eb.fns[1].is_pub);
        }
        other => panic!("expected ExternBlock, got {other:?}"),
    }

    match &m.items[11] {
        TopItem::ExportFn(ef) => {
            assert_eq!(ef.name.name, "verify_receipt");
            assert_eq!(ef.params.len(), 3);
            assert_eq!(ef.params[1].mode, ParamMode::Inout);
            assert!(matches!(
                ef.params[2].ty.base.kind,
                BaseTypeKind::Cap(CapKind::Crypto)
            ));
        }
        other => panic!("expected ExportFn, got {other:?}"),
    }

    match &m.items[12] {
        TopItem::Fn(f) => {
            assert!(matches!(f.params[0].ty.base.kind, BaseTypeKind::RootCap));
            assert_eq!(f.params[0].mode, ParamMode::Sink);
            assert_eq!(f.params[1].mode, ParamMode::Copy);
            assert_eq!(
                f.ret.as_ref().and_then(|t| t.space),
                Some(MemorySpace::Enclave)
            );
        }
        other => panic!("expected Fn, got {other:?}"),
    }
}

#[test]
fn parses_realistic_low_s_and_linear_nonce_destructuring() {
    let src = r"
module confidential.core

struct Foo {
    a: u64,
    b: u64,
}

fn is_low_s(let s: Slice[u8]) -> bool {
    let half_n: u64 = 0x7fff_ffff_ffff_ffffu64;
    let hi: u64 = s[0usize] as u64;
    let lo: u64 = s[1usize] as u64;
    let val: u64 = (hi << 8u64) | lo;
    (val != 0u64) && (val <= half_n)
}

fn consume_foo(sink x: Foo) -> u64 {
    let Foo { a, b } = sink x;
    a + b
}

fn match_sink_opt(sink opt: Option[Foo]) -> u64 {
    match sink opt {
        Option::Some(Foo { a, b: y }) => a + y,
        Option::None => 0u64,
    }
}

fn control_flow_and_slices(let buf: Slice[u8], let start: usize, let end: usize) -> u64 {
    let z = [0u8; 32];
    let arr = [1u8, 2u8, 3u8,];
    let s1 = buf[start..end];
    let s2 = buf[start..];
    let s3 = buf[..end];
    let s4 = buf[..];
    var total: u64 = 0u64;
    for i in 0usize..arr.len {
        total = total + (arr[i] as u64);
    }
    while total < 10u64 {
        total = total + 1u64;
        if total == 5u64 {
            continue;
        } else if total == 9u64 {
            break;
        } else {
            total = total + 0u64;
        }
    }
    loop {
        break;
    }
    if s1.len == s2.len { 1u64 } else { 2u64 } + 1u64;
    let _ = z;
    let _ = s3;
    let _ = s4;
    total
}
";

    let m = parse_ok(src);
    assert_eq!(m.items.len(), 5);

    // Verify `let Foo { a, b } = sink x;`
    let TopItem::Fn(consume_fn) = &m.items[2] else {
        panic!("expected Fn");
    };
    match &consume_fn.body.stmts[0].kind {
        StmtKind::Let { pattern, init, .. } => {
            assert!(matches!(pattern.kind, PatternKind::Struct { .. }));
            assert!(matches!(init.kind, ExprKind::Sink(_)));
        }
        other => panic!("expected Let destructuring, got {other:?}"),
    }

    // Verify `if s1.len == s2.len { 1u64 } else { 2u64 } + 1u64;`
    let TopItem::Fn(cf_fn) = &m.items[4] else {
        panic!("expected Fn");
    };
    let has_block_headed_add = cf_fn.body.stmts.iter().any(|st| {
        matches!(
            &st.kind,
            StmtKind::Expr(Expr {
                kind: ExprKind::Binary {
                    op: BinOp::Add,
                    lhs,
                    ..
                },
                ..
            }) if matches!(lhs.kind, ExprKind::If { else_branch: Some(ElseBranch::Block(_)), .. })
        )
    });
    assert!(
        has_block_headed_add,
        "expected block-headed `if ... + 1u64;` statement"
    );
}

#[test]
fn folds_unary_minus_onto_i64_and_i32_min_literals() {
    let src = r"
module neg
fn mins() -> i64 {
    let a: i64 = -9_223_372_036_854_775_808i64;
    let b: i32 = -2_147_483_648i32;
    let c: i64 = -(a + 1i64);
    let _ = b;
    let _ = c;
    a
}
";
    let m = parse_ok(src);
    let TopItem::Fn(f) = &m.items[0] else {
        panic!("expected Fn");
    };

    match &f.body.stmts[0].kind {
        StmtKind::Let { init, .. } => assert_eq!(
            init.kind,
            ExprKind::Literal(Literal::Int {
                value: 9_223_372_036_854_775_808,
                negative: true,
                suffix: Some(IntPrim::I64),
            })
        ),
        other => panic!("expected folded i64 MIN literal, got {other:?}"),
    }

    match &f.body.stmts[1].kind {
        StmtKind::Let { init, .. } => assert_eq!(
            init.kind,
            ExprKind::Literal(Literal::Int {
                value: 2_147_483_648,
                negative: true,
                suffix: Some(IntPrim::I32),
            })
        ),
        other => panic!("expected folded i32 MIN literal, got {other:?}"),
    }

    match &f.body.stmts[2].kind {
        StmtKind::Let { init, .. } => assert!(matches!(
            init.kind,
            ExprKind::Unary { op: UnOp::Neg, .. }
        )),
        other => panic!("expected unary Neg node, got {other:?}"),
    }
}

#[test]
fn verifies_exact_nine_level_pratt_precedence() {
    fn expect_bin(e: &Expr, expected: BinOp) -> (&Expr, &Expr) {
        match &e.kind {
            ExprKind::Binary { op, lhs, rhs } => {
                assert_eq!(*op, expected, "unexpected operator precedence");
                (lhs, rhs)
            }
            other => panic!("expected Binary({expected:?}), got {other:?}"),
        }
    }

    // 1 || 2 && 3 == 4 | 5 ^ 6 & 7 << 8 + 9 * 10
    let src = r"
module prec
fn check() -> bool {
    a || b && c == d | e ^ f & g << h + i * j
}
";
    let m = parse_ok(src);
    let TopItem::Fn(f) = &m.items[0] else {
        panic!("expected Fn");
    };
    let tail = f.body.tail.as_deref().expect("tail expr");

    let (_, r) = expect_bin(tail, BinOp::Or);
    let (_, r) = expect_bin(r, BinOp::And);
    let (_, r) = expect_bin(r, BinOp::Eq);
    let (_, r) = expect_bin(r, BinOp::BitOr);
    let (_, r) = expect_bin(r, BinOp::BitXor);
    let (_, r) = expect_bin(r, BinOp::BitAnd);
    let (_, r) = expect_bin(r, BinOp::Shl);
    let (_, r) = expect_bin(r, BinOp::Add);
    let (_, _) = expect_bin(r, BinOp::Mul);
}

#[test]
fn parses_nested_block_comments_and_byte_escapes() {
    let src = r#"
module comments
/* outer /* nested */ comment */
// line comment
fn escapes() -> u8 {
    let b1: u8 = b'\n';
    let b2: u8 = b'\r';
    let b3: u8 = b'\t';
    let b4: u8 = b'\\';
    let b5: u8 = b'\'';
    let b6: u8 = b'\0';
    let b7: u8 = b'\x7f';
    let bs = b"\"\\\n\r\t\0\xffPNG";
    let _ = bs;
    b1 + b2 + b3 + b4 + b5 + b6 + b7
}
"#;
    let m = parse_ok(src);
    let TopItem::Fn(f) = &m.items[0] else {
        panic!("expected Fn");
    };
    match &f.body.stmts[7].kind {
        StmtKind::Let { init, .. } => assert_eq!(
            init.kind,
            ExprKind::Literal(Literal::ByteStr(b"\"\\\n\r\t\0\xffPNG".to_vec()))
        ),
        other => panic!("expected byte string literal, got {other:?}"),
    }
}

#[test]
fn parses_parenthesized_comparison_and_inout_call_and_try_and_match_neg_pat() {
    let src = r"
module misc
fn run(inout s: Buf) -> Result[u64, Err] {
    let ok: bool = (1u64 < 2u64) == true;
    let v: u64 = parse(inout s.data[0usize], sink s.token)?;
    let _ = ok;
    match v {
        -1 => Result::Err(Err::Bad),
        _ => { return Result::Ok(v); },
    }
}
";
    let m = parse_ok(src);
    assert_eq!(m.items.len(), 1);
}

#[test]
fn parses_unit_and_struct_lit_and_enum_path_and_const_bytes() {
    let src = r#"
module extra
const HEAD: [u8; 2] = b"ok";
fn f(let x: u64) -> () {
    let y = Point { x: x, y: 2u64, };
    let z = Color::Red;
    let _ = y;
    let _ = z;
    ()
}
"#;
    let m = parse_ok(src);
    assert_eq!(m.items.len(), 2);
}

// ------------------------------------------------------------------
// Negative lexer & parser tests
// ------------------------------------------------------------------

#[test]
fn rejects_utf8_bom() {
    let src = "\u{FEFF}module bom\nfn f() {}\n";
    let codes = parse_err_codes(src);
    assert_eq!(codes, vec![ErrorCode::E0101_INVALID_UTF8_BOM]);
}

#[test]
fn rejects_unterminated_literals_and_block_comments() {
    assert_eq!(
        lex_only_codes("/* unclosed /* nested */"),
        vec![ErrorCode::E0103_UNTERMINATED_LITERAL]
    );
    assert_eq!(
        lex_only_codes("b'a"),
        vec![ErrorCode::E0103_UNTERMINATED_LITERAL]
    );
    assert_eq!(
        lex_only_codes("b\"hello"),
        vec![ErrorCode::E0103_UNTERMINATED_LITERAL]
    );
    assert_eq!(
        lex_only_codes("\"C"),
        vec![ErrorCode::E0103_UNTERMINATED_LITERAL]
    );
}

#[test]
fn rejects_invalid_escapes_and_non_ascii_bytes() {
    assert_eq!(
        lex_only_codes(r"b'\q'"),
        vec![ErrorCode::E0104_INVALID_ESCAPE]
    );
    assert_eq!(
        lex_only_codes(r"b'\x1'"),
        vec![ErrorCode::E0104_INVALID_ESCAPE]
    );
    assert_eq!(
        lex_only_codes(r#"b"\xZZ""#),
        vec![ErrorCode::E0104_INVALID_ESCAPE]
    );
    assert_eq!(
        lex_only_codes("b\"café\""),
        vec![ErrorCode::E0104_INVALID_ESCAPE]
    );
    assert_eq!(
        lex_only_codes(r"b'\''"),
        vec![] // valid in byte literal
    );
    assert_eq!(
        lex_only_codes(r#"b"\'""#),
        vec![ErrorCode::E0104_INVALID_ESCAPE]
    );
    assert_eq!(
        lex_only_codes(r#"b'\"'"#),
        vec![ErrorCode::E0104_INVALID_ESCAPE]
    );
}

#[test]
fn rejects_invalid_int_literals() {
    assert_eq!(
        lex_only_codes("0x"),
        vec![ErrorCode::E0105_INVALID_INT_LITERAL]
    );
    assert_eq!(
        lex_only_codes("0x1g"),
        vec![ErrorCode::E0105_INVALID_INT_LITERAL]
    );
    assert_eq!(
        lex_only_codes("123abc"),
        vec![ErrorCode::E0105_INVALID_INT_LITERAL]
    );
    assert_eq!(
        lex_only_codes("256u8"),
        vec![ErrorCode::E0105_INVALID_INT_LITERAL]
    );
    assert_eq!(
        lex_only_codes("99u128"),
        vec![ErrorCode::E0105_INVALID_INT_LITERAL]
    );
    assert_eq!(
        lex_only_codes("999999999999999999999999999999999999999999"),
        vec![ErrorCode::E0105_INVALID_INT_LITERAL]
    );

    // Positive overflow of signed MAX rejected by parser (only negative MIN folds).
    let pos_i64_overflow = "module m\nfn f() { let x: i64 = 9_223_372_036_854_775_808i64; }\n";
    assert_eq!(
        parse_err_codes(pos_i64_overflow),
        vec![ErrorCode::E0105_INVALID_INT_LITERAL]
    );
    let pos_i32_overflow = "module m\nfn f() { let x: i32 = 2_147_483_648i32; }\n";
    assert_eq!(
        parse_err_codes(pos_i32_overflow),
        vec![ErrorCode::E0105_INVALID_INT_LITERAL]
    );
}

#[test]
fn gpu_declarations() {
    let decl = parse_ok("module m\nfn f(let x: u8@gpu) -> u8@gpu { x }");
    let TopItem::Fn(function) = &decl.items[0] else { panic!() };
    assert_eq!(function.params[0].ty.space, Some(MemorySpace::Gpu));
    assert_eq!(function.ret.as_ref().unwrap().space, Some(MemorySpace::Gpu));
    assert!(parse_err_codes("module m\nfn f(let x: Slice[u8@gpu]) {}")
        .contains(&ErrorCode::E0110_NESTED_MEMORY_SPACE));
    let m = parse_ok(
        "module m\npub kernel fn k(let x: Slice[u8]@gpu) {} fn f(let g: cap Gpu[Confidential]) {}",
    );
    let TopItem::Fn(k) = &m.items[0] else {
        panic!()
    };
    assert!(k.is_kernel && k.is_pub);
    assert_eq!(k.params[0].ty.space, Some(MemorySpace::Gpu));
    let TopItem::Fn(f) = &m.items[1] else {
        panic!()
    };
    assert!(matches!(
        f.params[0].ty.base.kind,
        BaseTypeKind::Cap(CapKind::GpuConfidential)
    ));
    for abi in ["export", "extern"] {
        let codes = parse_err_codes(&format!("module m\n{abi} \"C\" kernel fn k() {{}}"));
        assert!(codes.contains(&ErrorCode::E0416_KERNEL_FORBIDDEN_OP));
    }
}

#[test]
fn rejects_nested_memory_spaces() {
    let cases = [
        "module m\nfn f(let x: Slice[u8@enclave]) {}\n",
        "module m\nfn f(inout x: MutSlice[u8@host]) {}\n",
        "module m\nfn f(let x: [u8@enclave; 8]) {}\n",
        "module m\nfn f(let x: Option[u8@enclave]) {}\n",
        "module m\ntype T = u8@enclave;\n",
        "module m\nconst X: u8@host = 1u8;\n",
        "module m\nenum E { A(u8@enclave) }\n",
        "module m\nfn f(let x: u8@host@enclave) {}\n",
    ];
    for src in cases {
        let codes = parse_err_codes(src);
        assert!(
            codes.contains(&ErrorCode::E0110_NESTED_MEMORY_SPACE),
            "expected E0110_NESTED_MEMORY_SPACE for `{src}`, got {codes:?}"
        );
    }
}

#[test]
fn rejects_copy_and_let_at_call_site() {
    let src_copy = "module m\nfn f() { g(copy x); }\n";
    assert_eq!(
        parse_err_codes(src_copy),
        vec![ErrorCode::E0112_INVALID_CALL_ARG_MODE]
    );

    let src_let = "module m\nfn f() { g(let x); }\n";
    assert_eq!(
        parse_err_codes(src_let),
        vec![ErrorCode::E0112_INVALID_CALL_ARG_MODE]
    );
}

#[test]
fn rejects_chained_non_associative_comparisons() {
    let src1 = "module m\nfn f(let a: u64, let b: u64, let c: u64) -> bool { a < b < c }\n";
    assert_eq!(
        parse_err_codes(src1),
        vec![ErrorCode::E0102_UNEXPECTED_TOKEN]
    );

    let src2 = "module m\nfn f(let a: u64, let b: u64, let c: u64) -> bool { a < b == c }\n";
    assert_eq!(
        parse_err_codes(src2),
        vec![ErrorCode::E0102_UNEXPECTED_TOKEN]
    );
}

#[test]
fn rejects_struct_literal_in_if_condition_head() {
    let src = "module m\nfn f() -> u64 { if Foo { a: 1 } { 1u64 } else { 2u64 } }\n";
    let codes = parse_err_codes(src);
    assert!(
        codes.contains(&ErrorCode::E0102_UNEXPECTED_TOKEN),
        "expected E0102_UNEXPECTED_TOKEN for struct literal in if head, got {codes:?}"
    );
}

#[test]
fn recovers_and_reports_multiple_errors_in_one_pass() {
    let src = r"
module broken

fn first(let x: u8@gpu) {
    let a = copy_bad(copy x);
    let b: Slice[u8@enclave] = x;
    let c = 1 < 2 < 3;
}

garbage_top_level_token

fn second() {
    let d: u8 = b'\q';
    let e: u8 = 0x;
}
";
    let codes = parse_err_codes(src);
    assert!(!codes.contains(&ErrorCode::E0109_RESERVED_GPU_SPACE));
    assert!(codes.contains(&ErrorCode::E0112_INVALID_CALL_ARG_MODE));
    assert!(codes.contains(&ErrorCode::E0110_NESTED_MEMORY_SPACE));
    assert!(codes.contains(&ErrorCode::E0106_EXPECTED_ITEM));
    assert!(codes.contains(&ErrorCode::E0104_INVALID_ESCAPE));
    assert!(codes.contains(&ErrorCode::E0105_INVALID_INT_LITERAL));
    assert!(
        codes.len() >= 5,
        "expected at least 5 distinct errors, got {codes:?}"
    );
}

// ------------------------------------------------------------------
// Deterministic --ast=json golden test
// ------------------------------------------------------------------

#[test]
fn ast_json_is_deterministic_and_matches_golden() {
    let src = r"module demo.low_s
pub fn check(let x: u64@host) -> bool {
    let y: u64 = x + 1u64;
    y <= 10u64
}
";

    let m1 = parse_ok(src);
    let m2 = parse_ok(src);
    let j1 = to_json(&m1);
    let j2 = to_json(&m2);
    assert_eq!(j1, j2, "--ast=json must be strictly deterministic");

    let expected = concat!(
        r#"{"schema_version":1,"kind":"Module","id":11,"path":["demo","low_s"],"imports":[],"items":["#,
        r#"{"kind":"Fn","name":"check","pub":true,"type_params":[],"params":["#,
        r#"{"mode":"let","name":"x","ty":{"base":{"kind":"Prim","name":"u64"},"space":"host"}}],"#,
        r#""ret":{"base":{"kind":"Prim","name":"bool"},"space":null},"#,
        r#""body":{"kind":"Block","stmts":["#,
        r#"{"kind":"Let","pattern":{"kind":"Ident","name":"y"},"#,
        r#""ty":{"base":{"kind":"Prim","name":"u64"},"space":null},"#,
        r#""init":{"kind":"Binary","op":"+","lhs":{"kind":"Ident","name":"x"},"#,
        r#""rhs":{"kind":"Literal","value":{"kind":"Int","value":1,"negative":false,"suffix":"u64"}}}}],"#,
        r#""tail":{"kind":"Binary","op":"<=","lhs":{"kind":"Ident","name":"y"},"#,
        r#""rhs":{"kind":"Literal","value":{"kind":"Int","value":10,"negative":false,"suffix":"u64"}}}}}]}"#,
    );
    assert_eq!(j1, expected);
}

#[test]
fn contextual_test_item() {
    let module = parse_ok(
        r#"module demo
        import util { check };
        fn test() { let test = true; }
        test "name with spaces" { test(); }"#,
    );
    assert!(to_json(&module).contains(r#""kind":"Test","name":"name with spaces""#));
}

#[test]
fn arena_syntax() {
    let m = parse_ok(
        "module test.core\nfn f(let c:cap Alloc){var a:Arena[4096]@enclave=Arena::new(); let r:Result[MutSlice[u8]@enclave, AllocErr]=arena_alloc(inout a,1);}",
    );
    let json = to_json(&m);
    for s in [
        r#""kind":"Arena","capacity":4096"#,
        "enclave",
        "EnumVariantPath",
        "new",
        "AllocErr",
        "Alloc",
    ] {
        assert!(json.contains(s), "{json}");
    }
}

#[test]
fn comptime_modifiers() {
    let m = parse_ok("module m pub comptime fn f() {}");
    assert!(to_json(&m).contains(r#""is_comptime":true"#));
    for prefix in ["comptime kernel", "kernel comptime", r#"export "C" comptime"#, r#"extern "C" comptime"#] {
        parse_err_codes(&format!("module m {prefix} fn f() {{}}"));
    }
}

#[test]
fn associated_types_and_default_generic_methods() {
    parse_ok("module test fn f[T: Trait](let x: T::A::B) {}");
    parse_ok("module test fn f[T: Trait[Item = u8]]() {}");
    parse_ok(
        "module test
 trait Decoder { type Output; fn decode[T](let self, let x: T) -> Self::Output { return self.value; } } impl Decoder for Frame { type Output = u8; }",
    );
    for src in [
        "struct S { value: T::Item }",
        "enum E { V(T::Item) }",
        "type A = T::Item;",
        "impl Trait[T::Item] for S {}",
        "impl Trait[Item = u8] for S {}",
        "fn f[T: Trait[T::Item]]() {}",
        "fn f(let x: T::A::) {}",
    ] {
        assert!(
            parse_err_codes(&format!(
                "module test
 {src}"
            ))
            .contains(&ErrorCode::E0233_UNSUPPORTED_ASSOC_PROJECTION),
            "{src}"
        );
    }
    for src in [
        "fn f(let x: T::A@host) {}",
        "impl Trait for S { type A = u8@host; }",
    ] {
        assert!(
            parse_err_codes(&format!(
                "module test
 {src}"
            ))
            .contains(&ErrorCode::E0406_SPACE_ON_TYPE_PARAM),
            "{src}"
        );
    }
}
