use silex_ast::CapKind;
use silex_diag::{
    DiagBag,
    ErrorCode::{self, *},
    SourceMap,
};
use silex_typeck::{BuildPolicy, check_module_with_policy, manifest::FfiImportPolicy};

fn check(src: &str, policy: BuildPolicy, want: Option<ErrorCode>) {
    let src = format!("module test.core\n{src}");
    let mut sm = SourceMap::new();
    let id = sm.add_file("test.sx", &src);
    let mut d = DiagBag::new();
    let m = silex_parser::parse_module(id, &src, &mut d);
    assert!(!d.has_errors(), "{src}\n{}", d.render_human(&sm));
    let p = check_module_with_policy(&m.unwrap(), Some("test.sx".into()), policy, &mut d);
    assert!(
        match want {
            Some(code) => p.is_none() && d.items().iter().any(|x| x.code == code),
            None => p.is_some() && !d.has_errors(),
        },
        "{src}\nexpected {want:?}\n{}",
        d.render_human(&sm)
    );
}
fn bad(src: &str, c: ErrorCode) {
    check(src, BuildPolicy::default(), Some(c));
}
fn ok(src: &str) {
    check(src, BuildPolicy::default(), None);
}
#[test]
fn aliases() {
    for call in ["a(inout x,x)", "b(x,inout x)"] {
        bad(
            &format!(
                "fn a(inout v:u8,let y:u8){{}} fn b(copy y:u8,inout v:u8){{}} fn f(inout x:u8){{{call};}}"
            ),
            E0203_ALIAS_CONFLICT,
        );
    }
    ok(
        "struct S {a:u8,b:u8} fn g(inout x:u8,inout y:u8){} fn f(inout s:S){g(inout s.a,inout s.b);}",
    );
}
#[test]
fn loans() {
    for body in [
        "let s=a[..]; a[0]=1; s.len;",
        "let m:MutSlice[u8]=a[..]; a[0]; m.len;",
        "let m:MutSlice[u8]=a[..]; let s=m[..]; m.len; s.len;",
        "let m:MutSlice[u8]=a[..]; let s:MutSlice[u8]=m[..]; a[0]=1; s.len;",
        "let s=a[..]; let t=s[..]; while true {t.len; a[0]=1;}",
    ] {
        bad(
            &format!("fn f(inout a:[u8;8]){{{body}}}"),
            E0204_BORROWED_MUTATION,
        );
    }
    bad(
        "fn f(){let s={var a=[0u8;8]; a[..]}; s.len;}",
        E0207_BORROW_OUTLIVES_ROOT,
    );
    bad(
        "fn f(inout m:MutSlice[u8]){let n=sink m; m.len;}",
        E0302_LINEAR_USE_AFTER_MOVE,
    );
    bad(
        "fn f(let a:[u8;8]){let m:MutSlice[u8]=a[..];}",
        E0205_MUT_SLICE_FROM_IMMUT,
    );
    bad("fn f(inout s:Slice[u8]){}", E0206_SECOND_CLASS_ASSIGN);
    ok("fn f(inout a:[u8;8]){let m:MutSlice[u8]=a[..]; let s=m[..]; s.len; m[0]=1; a[0]=2;}");
}
const N: &str = "linear struct N {v:u8} fn eat(sink x:N){let N {v}=sink x;}";
fn linear(body: &str, c: ErrorCode) {
    bad(&format!("{N} fn f(sink n:N,copy flag:bool){{{body}}}"), c);
}
#[test]
fn consumption() {
    for body in ["", "return;", "let _=sink n;", "let N {}=sink n;"] {
        linear(body, E0301_LINEAR_NOT_CONSUMED);
    }
    linear("eat(sink n); n.v;", E0302_LINEAR_USE_AFTER_MOVE);
    linear("var x=sink n; x=N {v:1};", E0303_LINEAR_OVERWRITE);
    linear("let n=1u8;", E0306_LINEAR_SHADOW);
    linear("N {v:1};", E0309_LINEAR_UNUSED_EXPR);
    bad(
        &format!("{N} linear struct W {{n:N}} fn f(inout w:W,sink n2:N){{w.n=sink n2;}}"),
        E0303_LINEAR_OVERWRITE,
    );
    bad(
        &format!("{N} linear struct W {{n:N}} fn f(sink w:W){{eat(sink w.n);}}"),
        E0311_LINEAR_PARTIAL_MOVE,
    );
    bad(
        &format!(
            "{N} fn f(sink x:Option[N]){{match x {{Option::Some(n)=>eat(sink n), Option::None=>{{}},}}}}"
        ),
        E0311_LINEAR_PARTIAL_MOVE,
    );
    ok(&format!(
        "{N} fn f(sink x:Option[N]){{match sink x {{Option::Some(n)=>eat(sink n), Option::None=>{{}},}}}}"
    ));
}
#[test]
fn joins() {
    for body in [
        "if flag {eat(sink n);}",
        "match flag {true=>eat(sink n),false=>{},};",
        "flag && {eat(sink n); true};",
        "flag || {eat(sink n); false};",
        "while flag {eat(sink n);}",
        "while flag {eat(sink n); break;}",
        "loop {if flag {break;} eat(sink n); break;}",
        "for i in 0..2 {eat(sink n);}",
    ] {
        linear(body, E0304_LINEAR_BRANCH_MISMATCH);
    }
}
#[test]
fn pending_argument() {
    bad(
        &format!(
            "{N} fn admit(sink x:N,copy b:u8){{eat(sink x);}} fn f(sink n:N,let buf:Option[u8])->Option[u8]{{admit(sink n,buf?); Option::Some(1u8)}}"
        ),
        E0301_LINEAR_NOT_CONSUMED,
    );
}
#[test]
fn spaces() {
    for src in [
        "fn f(let s:Slice[u8]@enclave)->usize{s.len}",
        "fn f(let x:u8@enclave)->u8{x}",
        "fn f(inout a:[u8;8],let i:usize@enclave){a[i]=1;}",
        "fn f(let s:Slice[u8]@enclave,inout d:MutSlice[u8]@dma_shared){copy_to_dma(s,inout d);}",
    ] {
        bad(src, E0412_SPACE_LEAK);
    }
    bad(
        "fn f(let s:Slice[u8]@dma_shared){s[0];}",
        E0414_DMA_DIRECT_ACCESS,
    );
    bad(
        "fn g(inout x:u8@enclave){} fn f(inout a:u8){g(inout a);}",
        E0401_SPACE_MISMATCH,
    );
    bad(
        "fn f(inout a:[u8;8]){let m:MutSlice[u8]@enclave=a[..];}",
        E0401_SPACE_MISMATCH,
    );
    ok(
        "fn f(let s:Slice[u8]@dma_shared,inout d:MutSlice[u8]@enclave){copy_from_dma(s,inout d);} fn g(let s:Slice[u8],inout d:MutSlice[u8]@dma_shared){copy_to_dma(s,inout d);}",
    );
}
#[test]
fn declassify() {
    let mut p = BuildPolicy::default();
    p.capabilities.insert(CapKind::Declassify);
    check(
        "fn f(let d:cap Declassify,let x:[u8;32]@enclave)->[u8;32]{declassify(x,d)}",
        p.clone(),
        None,
    );
    check(
        "struct S {a:u8} fn f(let d:cap Declassify,let x:S@enclave)->S{declassify(x,d)}",
        p,
        Some(E0412_SPACE_LEAK),
    );
}
#[test]
fn imports() {
    let src = r#"extern "C" cap(Crypto) {fn hash(let x:u8@enclave)->u8;}"#;
    bad(src, E0503_MANIFEST_CAP_DENIED);
    let mut p = BuildPolicy::default();
    p.capabilities.insert(CapKind::Crypto);
    p.ffi_imports.push(FfiImportPolicy {
        symbol: "hash".into(),
        caps: vec![CapKind::Crypto],
        params: vec!["let u8@enclave".into()],
        ret: Some("u8@host".into()),
    });
    check(src, p.clone(), Some(E0504_UNTRUSTED_FFI));
    p.trusted_ffi_files.insert("test.sx".into());
    check(src, p.clone(), None);
    check(
        &format!(
            "{src} fn f(let root:RootCap,let x:u8@enclave)->u8{{let c=cap_crypto(root);hash(x)}}"
        ),
        p.clone(),
        None,
    );
    check(
        &format!("{src} fn f(let root:RootCap){{{{let c=cap_crypto(root);}} hash(1u8);}}"),
        p.clone(),
        Some(E0502_MISSING_CAP),
    );
    for mismatch in [
        src.replace("hash", "other"),
        src.replace("->u8", "->u16"),
        src.replace("let x", "inout x"),
        src.replace("u8@", "u64@"),
        src.replace("Crypto", "Crypto,Net"),
    ] {
        check(&mismatch, p.clone(), Some(E0504_UNTRUSTED_FFI));
    }
    check(
        r#"export "C" fn hash(){}"#,
        p.clone(),
        Some(E0505_FFI_SYMBOL_COLLISION),
    );
    check(
        &format!("{src} fn f(){{hash(1u8);}}"),
        p.clone(),
        Some(E0502_MISSING_CAP),
    );
    check(
        &src.replace("enclave", "host"),
        p.clone(),
        Some(E0504_UNTRUSTED_FFI),
    );
    p.capabilities.insert(CapKind::Net);
    p.ffi_imports[0].caps = vec![CapKind::Net];
    check(&src.replace("Crypto", "Net"), p, Some(E0504_UNTRUSTED_FFI));
    bad(
        &format!("{src} export \"C\" fn hash(){{}}"),
        E0505_FFI_SYMBOL_COLLISION,
    );
}
#[test]
fn abi() {
    for sig in [
        "(let s:Slice[bool]){}",
        "(sink x:u8){}",
        "(let x:S){}",
        "(inout x:u8@enclave){}",
        "(inout m:MutSlice[u8]@enclave){}",
        "()->u8@enclave{1u8}",
        "(let e:E){}",
    ] {
        bad(
            &format!("repr(C) struct S {{a:u8}} enum E {{A(u8)}} export \"C\" fn f{sig}"),
            E0601_ABI_FORBIDDEN_TYPE,
        );
    }
    bad(
        r#"repr(C) struct Padded {pub a:u8,pub b:u64} export "C" fn f(let x:Padded){}"#,
        E0602_REPR_C_PADDING,
    );
    ok(
        r#"repr(C) struct S {pub a:u64,pub b:[u8;8]} export "C" fn f(inout x:S,let y:Slice[S])->bool{true}"#,
    );
}

#[test]
fn escaping_arguments_and_moved_views() {
    bad(
        "fn g(let s:Slice[u8]){} fn f(){g({var a=[0u8;8];a[..]});}",
        E0207_BORROW_OUTLIVES_ROOT,
    );
    bad(
        "fn f(inout m:MutSlice[u8]){let v=m; m[0]=1;}",
        E0302_LINEAR_USE_AFTER_MOVE,
    );
    bad("fn f(let m:MutSlice[u8]){}", E0112_INVALID_CALL_ARG_MODE);
    bad("fn f(copy m:MutSlice[u8]){}", E0112_INVALID_CALL_ARG_MODE);
    bad(
        "fn f(inout a:[u8;8]){let m:MutSlice[u8]=a[..]; let v=m; a[0]; v.len;}",
        E0204_BORROWED_MUTATION,
    );
    ok(
        "fn g(inout m:MutSlice[u8]){m[0]=1;} fn f(inout a:[u8;8]){let m:MutSlice[u8]=a[..];g(inout m);m.len;}",
    );
}
#[test]
fn concrete_ownership() {
    bad(
        &format!("{N} fn drop_it[T](sink t:T){{}} fn f(sink x:N){{drop_it(sink x);}}"),
        E0301_LINEAR_NOT_CONSUMED,
    );
    bad(
        &format!("{N} fn f(inout x:N){{eat(sink x);}}"),
        E0301_LINEAR_NOT_CONSUMED,
    );
    ok(&format!("{N} fn f(inout x:N){{eat(sink x); x=N {{v:1}};}}"));
    bad(
        &format!("{N} fn f(let a:Slice[N])->N{{a[0]}}"),
        E0311_LINEAR_PARTIAL_MOVE,
    );
    bad(
        &format!("{N} fn f(sink n:N){{while {{eat(sink n); true}} {{continue;}}}}"),
        E0304_LINEAR_BRANCH_MISMATCH,
    );
    bad(
        &format!(
            "{N} fn f(sink n:N){{let x:Option[N]=Option::Some(sink n); match sink x {{Option::Some(_)=>{{}},Option::None=>{{}},}}}}"
        ),
        E0301_LINEAR_NOT_CONSUMED,
    );
}
#[test]
fn write_selection() {
    bad(
        "fn f(inout a:[u8;8],let i:usize@enclave){let m:MutSlice[u8]=a[i..];}",
        E0412_SPACE_LEAK,
    );
    bad(
        "fn g(inout x:u8){} fn f(inout a:[u8;8],let i:usize@enclave){g(inout a[i]);}",
        E0412_SPACE_LEAK,
    );
    bad(
        "struct S {x:u8@enclave} fn f(let x:S@host){}",
        E0401_SPACE_MISMATCH,
    );
    bad(
        "fn f(inout m:MutSlice[u8]@dma_shared){m[0]=1;}",
        E0414_DMA_DIRECT_ACCESS,
    );
    ok("fn f(let s:Slice[u8]@dma_shared)->usize{s.len}");
    ok("fn f(let x:u8)->u8@enclave{x}");
}
#[test]
fn authority_sources() {
    bad(
        "fn f(let root:RootCap){cap_net(root);}",
        E0503_MANIFEST_CAP_DENIED,
    );
    bad("fn f(let x:u8){cap_net(x);}", E0501_CAP_FORGE);
    bad(r#"extern "C" {}"#, E0504_UNTRUSTED_FFI);
    bad(
        r#"export "C" fn f(let c:cap Net){}"#,
        E0503_MANIFEST_CAP_DENIED,
    );
}
#[test]
fn nested_abi() {
    bad(
        r#"repr(C) struct A { pub x:u64,pub y:u8 } repr(C) struct B {pub a:A} export "C" fn f(let b:Slice[B]){}"#,
        E0602_REPR_C_PADDING,
    );
    bad(
        r#"repr(C) struct B {pub a:[u8;0]} export "C" fn f(let b:B){}"#,
        E0601_ABI_FORBIDDEN_TYPE,
    );
    bad(
        r#"repr(C) struct B {pub a:bool} export "C" fn f(let b:B){}"#,
        E0601_ABI_FORBIDDEN_TYPE,
    );
    bad(
        r#"repr(C) struct B {pub a:B} export "C" fn f(let b:B){}"#,
        E0601_ABI_FORBIDDEN_TYPE,
    );
    ok(r#"repr(u8) enum E { A,B } export "C" fn f(let x:E)->E{x}"#);
}
#[test]
fn mutable_view_parameter_requires_inout() {
    bad(
        "fn f(sink m:MutSlice[u8]){m[0]=1;}",
        E0112_INVALID_CALL_ARG_MODE,
    );
}

#[test]
fn transient_ownership_and_loans() {
    bad(
        "fn f(){let x={var a=[0u8;4];a[..]}.len;}",
        E0207_BORROW_OUTLIVES_ROOT,
    );
    bad(
        "fn f(inout a:[u8;4]){let m:MutSlice[u8]=a[..];let s=m[..];let t=s[..];m[0]=1;t.len;}",
        E0204_BORROWED_MUTATION,
    );
    bad(
        "fn f(inout a:[u8;4]){let s=a[..];let t=s[..];a[0]=1;t.len;}",
        E0204_BORROWED_MUTATION,
    );
    bad(
        "fn f(inout a:[u8;4]){let s=a[..];let t=s[..];sink s;t.len;}",
        E0204_BORROWED_MUTATION,
    );
    bad(
        "fn f(inout a:[u8;4]){let m:MutSlice[u8]=a[..];let n:MutSlice[u8]=m[..];m.len;n.len;}",
        E0204_BORROWED_MUTATION,
    );
    ok("fn f(inout a:[u8;4], copy x:bool){let s=a[..];if x {s.len;} else {a[0]=1;}}");
}
#[test]
fn strict_calls() {
    bad(
        "fn g(inout x:u8,inout y:u8){} fn f(inout a:[u8;8]){g(inout a[0],inout a[1]);}",
        E0203_ALIAS_CONFLICT,
    );
    bad(
        "fn g(sink x:u8,let y:u8){} fn f(inout a:u8){g(sink a,a);}",
        E0203_ALIAS_CONFLICT,
    );
    bad(
        "fn g(let x:Slice[u8],inout y:u8){} fn f(inout a:[u8;8]){let s=a[..];g(s,inout a[0]);}",
        E0203_ALIAS_CONFLICT,
    );
    bad(
        "fn g(inout x:MutSlice[u8],let y:u8){} fn f(inout a:[u8;8]){let m:MutSlice[u8]=a[..];g(inout m,a[0]);}",
        E0203_ALIAS_CONFLICT,
    );
}

#[test]
fn invariant_view_join() {
    bad(
        "fn f(inout a:[u8;4],inout b:[u8;4]@enclave,copy flag:bool,let secret:u8@enclave){let m:MutSlice[u8]@enclave=if flag {a[..]} else {b[..]};m[0]=secret;}",
        E0401_SPACE_MISMATCH,
    );
}
#[test]
fn private_fields_checked_before_writes() {
    // Simulate an imported definition. The bootstrap parser accepts one module per file.
    for body in [
        "s.x=1;",
        "g(inout s.x);",
        "s.x;",
        "let S {x}=s;",
        "let t=S {x:1};",
    ] {
        let src = format!(
            "module client\nstruct S {{x:u8}} fn g(inout x:u8){{}} fn f(inout s:S){{{body}}}"
        );
        let mut d = DiagBag::new();
        let module = silex_parser::parse_module(silex_diag::FileId(0), &src, &mut d).unwrap();
        let mut resolved = silex_typeck::resolve::resolve_module(&module, &mut d);
        assert!(!d.has_errors());
        resolved.structs[0].module_path = vec!["sealed".into()];
        silex_typeck::check::check_and_monomorphize(
            &resolved,
            None,
            BuildPolicy::default(),
            &mut d,
        );
        assert_eq!(d.items()[0].code, E0308_PRIVATE_FIELD);
    }
}

#[test]
fn terminating_loop_cannot_produce_a_view() {
    for body in [
        "let x={break; 1u8};",
        "var x={break; 1u8};",
        "1u8+{break; 1u8};",
        "while {break; true} {}",
    ] {
        bad(
            &format!("fn f(){{let s:Slice[u8]=loop {{{body}}};s.len;}}"),
            E0202_TYPE_MISMATCH,
        );
    }
}
#[test]
fn non_place_linear_projection() {
    bad(
        &format!("{N} fn f(let s:Slice[N])->N{{({{s}})[0]}}"),
        E0311_LINEAR_PARTIAL_MOVE,
    );
    bad(
        &format!("{N} fn see(let x:N){{}} fn f(let s:Slice[N]){{see(({{s}})[0]);}}"),
        E0309_LINEAR_UNUSED_EXPR,
    );
}
#[test]
fn temporary_view_survives_bounds() {
    for base in ["a[..]", "({a[..]})"] {
        for index in [
            "clobber(inout a)",
            "..clobber(inout a)",
            "clobber(inout a)..",
        ] {
            bad(
                &format!(
                    "fn clobber(inout a:[u8;4])->usize{{a[0]=1;0}} fn f(inout a:[u8;4]){{{base}[{index}];}}"
                ),
                E0204_BORROWED_MUTATION,
            );
        }
    }
}
#[test]
fn while_condition_exits_outer_loop() {
    linear(
        "loop {while {break;true} {} eat(sink n);return;}",
        E0301_LINEAR_NOT_CONSUMED,
    );
    linear(
        "loop {eat(sink n);while {continue;true} {} return;}",
        E0304_LINEAR_BRANCH_MISMATCH,
    );
}
#[test]
fn moved_authority() {
    let mut p = BuildPolicy::default();
    p.capabilities.insert(CapKind::Crypto);
    check(
        "fn f(sink root:RootCap){let r=sink root;cap_crypto(root);}",
        p.clone(),
        Some(E0302_LINEAR_USE_AFTER_MOVE),
    );
    check(
        "fn f(sink c:cap Crypto){let r=sink c;c;}",
        p.clone(),
        Some(E0302_LINEAR_USE_AFTER_MOVE),
    );
    p.trusted_ffi_files.insert("test.sx".into());
    p.ffi_imports.push(FfiImportPolicy {
        symbol: "hash".into(),
        caps: vec![CapKind::Crypto],
        params: vec![],
        ret: None,
    });
    check(
        r#"extern "C" cap(Crypto){fn hash();} fn f(sink c:cap Crypto,copy b:bool){if b {let _=sink c;}hash();}"#,
        p.clone(),
        Some(E0502_MISSING_CAP),
    );
    check(
        r#"extern "C" cap(Crypto){fn hash();} fn f(sink c:cap Crypto){let replacement=sink c;hash();}"#,
        p.clone(),
        None,
    );
    check(
        r#"extern "C" cap(Crypto){fn hash();} fn f(sink c:cap Crypto){let _=sink c;hash();}"#,
        p,
        Some(E0502_MISSING_CAP),
    );
}
#[test]
fn borrowed_view_binding_and_temporary_store() {
    bad(
        "fn f(inout m:MutSlice[u8]){match m {n=>{n[0]=1;},}}",
        E0311_LINEAR_PARTIAL_MOVE,
    );
    bad(
        "fn f(inout m:MutSlice[u8]){({m})[0]=1;}",
        E0211_INVALID_PLACE,
    );
}
#[test]
fn explicit_moves() {
    linear("let x=n;eat(sink x);", E0112_INVALID_CALL_ARG_MODE);
    linear("eat(n);", E0112_INVALID_CALL_ARG_MODE);
    bad(
        "fn f(inout m:MutSlice[u8]){let n=m;n.len;}",
        E0112_INVALID_CALL_ARG_MODE,
    );
}
#[test]
fn substituted_field_space() {
    bad(
        "struct Secret {s:u8@enclave} struct Box[T]{v:Option[T]@host} fn f(let x:Box[Secret]@enclave){}",
        E0401_SPACE_MISMATCH,
    );
    bad(
        "struct Secret {s:u8@enclave} struct Box[T]{v:T} fn f(let x:Box[Secret]@enclave){}",
        E0401_SPACE_MISMATCH,
    );
}
#[test]
fn enclave_constructors_and_generic_instances() {
    ok("struct S {v:u8} fn f(let x:u8@enclave)->S@enclave{S {v:x}}");
    ok("enum E {V(u8)} fn f(let x:u8@enclave)->E@enclave{E::V(x)}");
    ok(
        "fn id[T](copy x:T)->T{x} fn f(copy x:usize@enclave)->usize@enclave{let y:usize=id(1usize);id(x)}",
    );
    bad(
        "fn id[T](copy x:T)->T{x} fn f(copy x:usize@enclave)->usize{id(x)}",
        E0412_SPACE_LEAK,
    );
}
#[test]
fn reborrow_and_optional_move() {
    ok("fn f(inout m:MutSlice[u8]){let s=m[..];let t=s[..];s.len;t.len;}");
    ok("fn f(inout m:MutSlice[u8],copy b:bool){if b {let n=sink m;n.len;}}");
    bad(
        "fn f(inout m:MutSlice[u8],copy b:bool){if b {let n=sink m;}m.len;}",
        E0302_LINEAR_USE_AFTER_MOVE,
    );
}
#[test]
fn constant_projection_and_sibling_aliases() {
    ok("const A:[[u8;2];2]=[[1u8,2u8],[3u8,4u8]]; fn f(){let s=A[0][..];s.len;}");
    bad(
        "fn g(inout x:MutSlice[u8],let y:Slice[u8]){} fn f(inout a:[u8;4]){let m:MutSlice[u8]=a[..];let s=a[..];g(inout m,s);}",
        E0203_ALIAS_CONFLICT,
    );
}
#[test]
fn standalone_layout() {
    bad(
        "repr(C) struct S {pub x:u8,pub y:u64}",
        E0602_REPR_C_PADDING,
    );
    bad("repr(C) struct S {pub x:bool}", E0601_ABI_FORBIDDEN_TYPE);
}
#[test]
fn ffi_order_and_enum_bound() {
    bad(
        r#"export "C" fn f(){} fn f(){}"#,
        E0505_FFI_SYMBOL_COLLISION,
    );
    bad(
        r#"extern "C" {fn f();} fn f(){}"#,
        E0505_FFI_SYMBOL_COLLISION,
    );
    let variants = (0..256)
        .map(|i| format!("V{i}"))
        .collect::<Vec<_>>()
        .join(",");
    ok(&format!("repr(u8) enum E {{{variants}}}"));
    bad(
        &format!("repr(u8) enum E {{{variants},Extra}}"),
        E0601_ABI_FORBIDDEN_TYPE,
    );
}

#[test]
fn sink_cannot_discard_ownership_in_a_borrow() {
    bad(
        &format!("{N} fn see(let x:N){{}} fn f(sink n:N){{see(sink n);}}"),
        E0309_LINEAR_UNUSED_EXPR,
    );
}

#[test]
fn view_lasts_through_match_and_reslicing() {
    ok("fn f(inout m:MutSlice[u8]){m[..].len;}");
    bad(
        "fn f(inout a:[u8;4]){match a[..] {_=>{a[0]=1;},}}",
        E0204_BORROWED_MUTATION,
    );
    ok("fn f(inout a:[u8;4]){let s=({a[..]})[1..];s.len;a[0]=1;}");
    bad(
        "fn f(inout a:[u8;4]){let s=({a[..]})[1..];a[0]=1;s.len;}",
        E0204_BORROWED_MUTATION,
    );
}

#[test]
fn leak_obligation() {
    let src = "module test.core\nfn f(let x:u8@enclave)->u8{x}";
    let mut d = DiagBag::new();
    let m = silex_parser::parse_module(silex_diag::FileId(0), src, &mut d).unwrap();
    assert!(check_module_with_policy(&m, None, BuildPolicy::default(), &mut d).is_none());
    let obligation = &d
        .items()
        .iter()
        .find(|x| x.code == E0412_SPACE_LEAK)
        .unwrap()
        .obligation;
    assert_eq!(obligation.expected.as_deref(), Some("@host"));
    assert_eq!(obligation.actual.as_deref(), Some("@enclave"));
    assert_eq!(
        obligation.required_capability.as_deref(),
        Some("Crypto | Declassify")
    );
}

#[test]
fn arena_storage() {
    for n in [0, 16_777_217] {
        bad(
            &format!("fn f(inout a:Arena[{n}]){{}}"),
            E0225_INVALID_ARENA_CAPACITY,
        );
    }
    bad(
        "fn f(let a:Arena[64]@dma_shared){}",
        E0414_DMA_DIRECT_ACCESS,
    );
    for src in [
        "fn f()->Arena[64]{Arena::new()}",
        "struct S {a:Arena[64]}",
        "enum E {A(Arena[64])}",
        "fn f(let a:[Arena[64];1]){}",
        "fn f(let a:Slice[Arena[64]]){}",
        "fn f(copy a:Arena[64]){}",
        "fn f(sink a:Arena[64]){}",
        "fn f(let a:Arena[64]){let b=a;}",
        "fn f(inout a:Arena[64]){var b:Arena[64]=a;}",
        "fn f(inout a:Arena[64])->Result[MutSlice[u8],AllocErr]{arena_alloc(inout a,1)}",
        "struct S {r:Option[Result[Slice[u8],AllocErr]]}",
    ] {
        bad(src, E0201_SECOND_CLASS_FORBIDDEN);
    }
    for src in [
        r#"export "C" fn f(inout a:Arena[64]){}"#,
        r#"extern "C" cap(Alloc){fn f(let a:Arena[64]);}"#,
        "repr(C) struct S {pub a:Arena[64]}",
    ] {
        bad(src, E0601_ABI_FORBIDDEN_TYPE);
    }
    bad("fn f(){let x=Arena::new();}", E0217_TYPE_MISMATCH);
    bad(
        "fn f(){var x:Arena[2]=Arena::new(1);}",
        E0215_ARG_COUNT_MISMATCH,
    );
    bad("enum AllocErr { Fake }", E0202_TYPE_MISMATCH);
}
#[test]
fn arena_loans() {
    bad(
        "fn f(){var a:Arena[64]=Arena::new();a=Arena::new();}",
        E0206_SECOND_CLASS_ASSIGN,
    );
    ok(
        "fn g(inout a:Arena[4096]@enclave){arena_reset(inout a);} fn f(){var a:Arena[4096]@enclave=Arena::new();let r:Result[MutSlice[u64]@enclave,AllocErr]=arena_alloc(inout a,1);match r {Ok(b)=>{b[0]=42;let s=b[..];s.len;},Err(_)=>{},} arena_alloc(inout a,1);g(inout a);arena_used(a);arena_remaining(a);arena_reset(inout a);}",
    );
    for op in [
        "arena_reset(inout a)",
        "arena_alloc(inout a,1)",
        "arena_remaining(a)",
        "g(inout a)",
    ] {
        for body in [
            "let r=arena_alloc(inout a,1);OP;r;",
            "let r=arena_alloc(inout a,1);match r {Ok(b)=>{OP;b.len;},Err(_)=>{},}",
            "let buf=match arena_alloc(inout a,1){Ok(b)=>b,Err(_)=>return 1u32};OP;buf.len;",
        ] {
            bad(
                &format!(
                    "fn g(inout a:Arena[64]){{}} fn f()->u32{{var a:Arena[64]=Arena::new();{} 0u32}}",
                    body.replace("OP", op)
                ),
                E0204_BORROWED_MUTATION,
            );
        }
    }
    for root in ["a", "b"] {
        for branch in [
            "if flag {arena_alloc(inout a,1)}else{arena_alloc(inout b,1)}",
            "match flag {true=>arena_alloc(inout a,1),false=>arena_alloc(inout b,1),}",
        ] {
            bad(
                &format!(
                    "fn f(let flag:bool){{var a:Arena[64]=Arena::new();var b:Arena[64]=Arena::new();let r={branch};arena_reset(inout {root});r;}}"
                ),
                E0204_BORROWED_MUTATION,
            );
        }
    }
    bad(
        "fn f()->Result[u8,AllocErr]{var a:Arena[64]=Arena::new();let b=arena_alloc(inout a,1)?;arena_reset(inout a);Result::Ok(b[0])}",
        E0204_BORROWED_MUTATION,
    );
    for value in [
        "arena_alloc(inout a,1)",
        "match arena_alloc(inout a,1){Ok(b)=>b,Err(_)=>return 1u32}",
    ] {
        bad(
            &format!("fn f()->u32{{let b={{var a:Arena[64]=Arena::new();{value}}};0u32}}"),
            E0207_BORROW_OUTLIVES_ROOT,
        );
    }
}
#[test]
fn arena_spaces_and_caps() {
    for src in [
        "fn f(let n:usize@enclave,inout a:Arena[64]){arena_alloc(inout a,n);}",
        "fn f(let a:Arena[64]@enclave)->usize{arena_used(a)}",
        "fn f(inout a:Arena[64]@enclave){let r:Result[MutSlice[u8],AllocErr]=arena_alloc(inout a,1);}",
        "fn f(inout a:Arena[64]@enclave)->bool{match arena_alloc(inout a,1){Ok(_)=>true,Err(_)=>false,}}",
        "fn g(inout b:MutSlice[u8]){} fn f(inout a:Arena[64]@enclave){match arena_alloc(inout a,1){Ok(b)=>g(inout b),Err(_)=>{},}}",
    ] {
        bad(src, E0412_SPACE_LEAK);
    }
    bad("fn f(){let c:cap Alloc=0u8;}", E0501_CAP_FORGE);
    bad("fn f(let x:u8){cap_alloc(x);}", E0501_CAP_FORGE);
    let src = "fn g(let c:cap Alloc){} fn f(let root:RootCap){g(cap_alloc(root));}";
    bad(src, E0508_CAP_UNAUTHORIZED);
    let mut p = BuildPolicy::default();
    p.capabilities.insert(CapKind::Alloc);
    check(src, p, None);
}

#[test]
fn arena_status_control() {
    for src in [
        "fn fail()->Result[u8,AllocErr]{Result::Err(AllocErr::OutOfMemory)} fn f(inout a:Arena[64]@enclave)->Result[u8,AllocErr]{match arena_alloc(inout a,1){Ok(_)=>{fail()?;},Err(_)=>{},}Result::Ok(0u8)}",
        "fn f(inout a:Arena[64]@enclave)->bool{var flag:bool=false;match arena_alloc(inout a,1){Ok(_)=>{flag=true;},Err(_)=>{},}flag}",
        "fn f(inout a:Arena[64]@enclave)->bool{match arena_alloc(inout a,1){Ok(_)=>return true,Err(_)=>{},}false}",
        "fn f(inout a:Arena[64]@enclave)->bool{if arena_used(a)==0 {true}else{false}}",
        "fn f(inout a:Arena[64]@enclave,inout b:Arena[64]){match arena_alloc(inout a,1){Ok(_)=>{arena_reset(inout b);},Err(_)=>{},}}",
    ] {
        bad(src, E0412_SPACE_LEAK);
    }
}

#[test]
fn arena_branch_payloads() {
    for root in ["a", "b"] {
        for branch in [
            "if flag {arena_alloc(inout a,1)?}else{arena_alloc(inout b,1)?}",
            "match flag {true=>arena_alloc(inout a,1)?,false=>arena_alloc(inout b,1)?,}",
        ] {
            bad(
                &format!(
                    "fn f(let flag:bool)->Result[u8,AllocErr]{{var a:Arena[64]=Arena::new();var b:Arena[64]=Arena::new();let buf={branch};arena_reset(inout {root});Result::Ok(buf[0])}}"
                ),
                E0204_BORROWED_MUTATION,
            );
        }
    }
    ok(
        "fn f()->Result[u64,AllocErr]{var a:Arena[64]=Arena::new();let b:MutSlice[u64]=arena_alloc(inout a,1)?;b[0]=42;let x=b[0];arena_reset(inout a);Result::Ok(x)}",
    );
    ok(
        "fn f()->u32{var a:Arena[64]=Arena::new();let r=arena_alloc(inout a,1);match r {Ok(b)=>{b[0]=1;arena_reset(inout a);},Err(_)=>return 1u32}0u32}",
    );
}
#[test]
fn c_input_lengths_are_private_for_internal_calls() {
    let guard =
        r#"export "C" fn guard(let s:Slice[u8]@enclave)->bool{if s.len==0{return true;}false}"#;
    ok(guard);
    bad(
        &format!("{guard} fn f(let s:Slice[u8]@enclave)->bool{{guard(s)}}"),
        E0412_SPACE_LEAK,
    );
}

#[test]
fn arena_outer_binding_and_merged_locals() {
    bad(
        "fn f(){var a:Arena[8]=Arena::new();let r=arena_alloc(inout a,1);{var inner:Arena[8]=Arena::new();r=arena_alloc(inout inner,1);}}",
        E0207_BORROW_OUTLIVES_ROOT,
    );
    for root in ["a", "b"] {
        bad(
            &format!(
                "fn f(let flag:bool)->Result[u8,AllocErr]{{var a:Arena[8]=Arena::new();var b:Arena[8]=Arena::new();let x=arena_alloc(inout a,1)?;let y=arena_alloc(inout b,1)?;let z=if flag{{x}}else{{y}};arena_reset(inout {root});Result::Ok(z[0])}}"
            ),
            E0204_BORROWED_MUTATION,
        );
    }
}

#[test]
fn arena_status_cannot_select_external_effects() {
    let mut policy = BuildPolicy::default();
    policy.capabilities.insert(CapKind::Alloc);
    policy.trusted_ffi_files.insert("test.sx".into());
    policy.ffi_imports.push(FfiImportPolicy {
        symbol: "notify".into(),
        caps: vec![CapKind::Alloc],
        params: vec![],
        ret: None,
    });
    let src = r#"extern "C" cap(Alloc){fn notify();}
 fn signal(let c:cap Alloc){notify();}
 fn indirect(let c:cap Alloc){signal(c);}
 fn f(let c:cap Alloc,inout a:Arena[8]@enclave){match arena_alloc(inout a,1){Ok(_)=>indirect(c),Err(_)=>{},}}"#;
    check(&src.replace("@enclave", ""), policy.clone(), None);
    check(src, policy.clone(), Some(E0412_SPACE_LEAK));
    let early = r#"extern "C" cap(Alloc){fn notify();}
 fn f(let c:cap Alloc,let s:u64@enclave)->u64@enclave{
   if s==0u64{return 0u64;} notify(); 1u64
 }"#;
    check(early, policy, Some(E0412_SPACE_LEAK));
}

#[test]
fn enclave_try_controls_host_write() {
    bad("fn f(inout a:Arena[8]@enclave,let n:usize@enclave,inout leaked:u64)->Result[u8,AllocErr]@enclave{
        let b=arena_alloc(inout a,n)?; leaked=1u64; Result::Ok(0u8)
    }", E0412_SPACE_LEAK);
}

#[test]
fn enclave_match_return_controls_host_write() {
    bad(
        "fn f(inout a:Arena[8]@enclave,let n:usize@enclave,inout leaked:u64)->u8@enclave{
        match arena_alloc(inout a,n){Ok(_)=>{},Err(_)=>return 0u8,}
        leaked=1u64; 1u8
    }",
        E0412_SPACE_LEAK,
    );
}

#[test]
fn enclave_if_return_controls_host_write() {
    bad(
        "fn f(let s:u64@enclave,inout leaked:u64)->u64@enclave{
        if s==0u64{return 0u64;} leaked=1u64; 1u64
    }",
        E0412_SPACE_LEAK,
    );
}

#[test]
fn enclave_return_controls_prior_loop_write() {
    bad(
        "fn f(let s:u64@enclave,inout leaked:u64)->u64@enclave{
        loop {leaked=leaked+1u64; if s==0u64{return 0u64;}}
    }",
        E0412_SPACE_LEAK,
    );
}

#[test]
fn enclave_branch_controls_host_try_and_later_write() {
    bad(
        "fn fail()->Result[u8,AllocErr]{Result::Err(AllocErr::OutOfMemory)}
    fn f(let s:bool@enclave,inout leaked:u64)->Result[u8,AllocErr]@enclave{
        if s {fail()?;} leaked=1u64; Result::Ok(0u8)
    }",
        E0412_SPACE_LEAK,
    );
}

#[test]
fn enclave_while_condition_side_effects_and_try() {
    bad(
        "fn bump(inout n:u64)->Result[bool,AllocErr]{n=n+1u64;Result::Ok(true)}
    fn f(let s:bool@enclave,inout n:u64,inout leaked:u64)->Result[u8,AllocErr]@enclave{
        while bump(inout n)? && s {}
        leaked=1u64; Result::Ok(0u8)
    }",
        E0412_SPACE_LEAK,
    );
    bad(
        "fn touch(inout n:u64)->bool{n=n+1u64;true}
    fn f(let s:bool@enclave,inout n:u64){
        var t:bool@enclave=s;
        while touch(inout n) && t {t=false;}
    }",
        E0412_SPACE_LEAK,
    );
    bad(
        "fn f(let s:bool@enclave,inout n:u64){
        var t:bool@enclave=s;
        while {n=n+1u64;t} {t=false;}
    }",
        E0412_SPACE_LEAK,
    );
    let mut policy = BuildPolicy::default();
    policy.capabilities.insert(CapKind::Alloc);
    policy.trusted_ffi_files.insert("test.sx".into());
    policy.ffi_imports.push(FfiImportPolicy {
        symbol: "ping".into(),
        caps: vec![CapKind::Alloc],
        params: vec![],
        ret: Some("bool@host".into()),
    });
    let extern_while = r#"extern "C" cap(Alloc){fn ping()->bool;}
    fn f(let c:cap Alloc,let s:bool@enclave){
        var t:bool@enclave=s;
        while ping() && t {t=false;}
    }"#;
    check(extern_while, policy, Some(E0412_SPACE_LEAK));
}

#[test]
fn narrow_extraction_and_attenuation() {
    let mut p = BuildPolicy::default();
    p.capabilities.insert(CapKind::Net);
    check(
        r#"fn f(let root:RootCap){let n=cap_net(root);let a:cap Net[AllowHost("a.example.com")]=attenuate(n);}"#,
        p,
        None,
    );
}

fn grants(names: &[&str]) -> BuildPolicy {
    let mut p = BuildPolicy::default();
    p.capabilities
        .extend(names.iter().map(|s| CapKind::parse(s).unwrap()));
    p
}

#[test]
fn attenuation_product_order_and_move() {
    let p = grants(&[
        r#"Fs[ReadWrite, Root("/")]"#,
        "Net",
        "Gpu",
        "Gpu[Confidential]",
    ]);
    let rw = r#"Fs[ReadWrite, Root("/data")]"#;
    let ro = r#"Fs[ReadOnly, Root("/data/sub")]"#;
    for (from, to, ok) in [
        (rw, ro, true),
        (rw, rw, true),
        (ro, rw, false),
        (ro, r#"Fs[ReadWrite, Root("/data/sub")]"#, false),
        (rw, r#"Fs[ReadOnly, Root("/data_evil")]"#, false),
        (rw, r#"Fs[ReadOnly, Root("/")]"#, false),
        ("Gpu", "Gpu[Confidential]", false),
        ("Gpu[Confidential]", "Gpu", false),
        (r#"Net[AllowHost("a")]"#, "Net", false),
        (r#"Net[AllowHost("a")]"#, r#"Net[AllowHost("b")]"#, false),
    ] {
        check(
            &format!("fn f(sink c:cap {from}){{let d:cap {to}=attenuate(c);}}"),
            p.clone(),
            (!ok).then_some(E0507_CAP_ESCALATION),
        );
    }
    check(
        "fn f(sink c:cap Net){let d:cap Net=attenuate(c);c;}",
        p.clone(),
        Some(E0302_LINEAR_USE_AFTER_MOVE),
    );
    for stmt in [
        "let d=attenuate(c);",
        "let d:u8=attenuate(c);",
        "let d=cap_fs(r);",
        "let d:cap Net=cap_fs(r);",
        "let d:cap Net=attenuate(1u8);",
    ] {
        check(
            &format!("fn f(let r:RootCap,sink c:cap Net){{{stmt}}}"),
            p.clone(),
            Some(E0509_INVALID_CAP_POLICY),
        );
    }
}

#[test]
fn single_grant_and_directed_extraction() {
    let p = grants(&[
        r#"Fs[ReadOnly, Root("/data")]"#,
        r#"Fs[ReadWrite, Root("/tmp")]"#,
        r#"Net[AllowHost("a:443")]"#,
    ]);
    check(
        r#"fn f(let r:RootCap){let a:cap Net[AllowHost("a:443")]=cap_net(r);let b:cap Fs[ReadOnly,Root("/data/sub")]=cap_fs(r);}"#,
        p.clone(),
        None,
    );
    for stmt in [
        r#"let d:cap Fs[ReadWrite,Root("/data")]=cap_fs(r);"#,
        r#"let d:cap Net[AllowHost("b")]=cap_net(r);"#,
        "cap_net(r);",
    ] {
        check(
            &format!("fn f(let r:RootCap){{{stmt}}}"),
            p.clone(),
            Some(E0503_MANIFEST_CAP_DENIED),
        );
    }
}

#[test]
fn exact_sink_policies() {
    let mut p = grants(&["Net", "Clock"]);
    p.trusted_ffi_files.insert("test.sx".into());
    p.ffi_imports.push(FfiImportPolicy {
        symbol: "send".into(),
        caps: vec![CapKind::Net],
        params: vec![],
        ret: None,
    });
    let src = r#"extern "C" [caps(Net)] {fn send();} fn f(let n:cap Net[AllowHost("a.example.com")]){send();}"#;
    check(src, p.clone(), Some(E0502_MISSING_CAP));
    p.ffi_imports[0].caps.push(CapKind::Clock);
    check(src, p.clone(), Some(E0504_UNTRUSTED_FFI));
    p.ffi_imports[0].caps = vec![CapKind::NetAllowHost("a.example.com".into())];
    check(
        &src.replace("caps(Net)", r#"caps(Net[AllowHost("a.example.com")])"#),
        p,
        None,
    );
}

#[test]
fn malformed_source_and_manifest_policies() {
    for name in [
        "Fs",
        "Fs[ReadOnly]",
        r#"Fs[Root("/a")]"#,
        r#"Fs[ReadOnly, ReadWrite, Root("/a")]"#,
        r#"Fs[ReadOnly, Other("/a")]"#,
        r#"Net[AllowHost("EXAMPLE.com")]"#,
        r#"Fs[ReadOnly, Root("/../a")]"#,
    ] {
        let mut d = DiagBag::new();
        let src = format!("module m fn f(let n:cap {name}){{}}");
        assert!(silex_parser::parse_module(silex_diag::FileId(0), &src, &mut d).is_none());
        assert!(
            d.items().iter().any(|e| e.code == E0509_INVALID_CAP_POLICY),
            "{name}"
        );
        for prefix in [
            "[policy]\ncapabilities",
            "[[ffi_imports]]\nsymbol=\"f\"\ncaps",
        ] {
            let mut d = DiagBag::new();
            assert!(
                BuildPolicy::parse(
                    &format!("{prefix}=[{name:?}]"),
                    silex_diag::FileId(0),
                    &mut d
                )
                .is_none()
            );
            assert_eq!(
                d.items()[0].code,
                if name.contains("/../a") {
                    E0503_MANIFEST_CAP_DENIED
                } else {
                    E0509_INVALID_CAP_POLICY
                }
            );
        }
    }
    let mut d = DiagBag::new();
    assert!(
        BuildPolicy::parse(
            &"[[ffi_imports]]\nsymbol=\"f\"\n".repeat(2),
            silex_diag::FileId(0),
            &mut d
        )
        .is_none()
    );
    assert_eq!(d.items()[0].code, E0505_FFI_SYMBOL_COLLISION);
}

#[test]
fn unused_import_must_have_a_grant() {
    let manifest = r#"[policy]
capabilities=["Net[AllowHost(\"a\")]"]
[[ffi_imports]]
symbol="send"
caps=["Net"]
"#;
    let mut d = DiagBag::new();
    assert!(BuildPolicy::parse(manifest, silex_diag::FileId(0), &mut d).is_none());
    assert_eq!(d.items()[0].code, E0503_MANIFEST_CAP_DENIED);
    let mut d = DiagBag::new();
    let narrow = manifest.replace(r#"caps=["Net"]"#, r#"caps=["Net[AllowHost(\"a\")]"]"#);
    assert!(BuildPolicy::parse(&narrow, silex_diag::FileId(0), &mut d).is_some());
}

#[test]
fn attenuation_consumes_its_input() {
    check(
        r#"fn f(let c:cap Net){let d:cap Net[AllowHost("a")]=attenuate(c);}"#,
        grants(&["Net"]),
        Some(E0311_LINEAR_PARTIAL_MOVE),
    );
}

#[test]
fn exported_parameter_requires_manifest_grant() {
    check(
        r#"export "C" fn f(let c:cap Net[AllowHost("b")]){}"#,
        grants(&[r#"Net[AllowHost("a")]"#]),
        Some(E0503_MANIFEST_CAP_DENIED),
    );
}

#[test]
fn fs_sink_requires_exact_root() {
    let wide = r#"Fs[ReadOnly, Root("/data")]"#;
    let mut p = grants(&[wide]);
    p.trusted_ffi_files.insert("test.sx".into());
    p.ffi_imports.push(FfiImportPolicy {
        symbol: "read_data".into(),
        caps: vec![CapKind::parse(wide).unwrap()],
        params: vec![],
        ret: None,
    });
    let src = r#"extern "C" [caps(Fs[ReadOnly, Root("/data")])] {fn read_data();}
        fn f(let c:cap Fs[ReadOnly, Root("/data/sub")]){read_data();}"#;
    check(src, p.clone(), Some(E0502_MISSING_CAP));
    check(&src.replace("/data/sub", "/data"), p, None);
}

#[test]
fn root_rejects_zero_width_space() {
    let mut d = DiagBag::new();
    let id = silex_diag::FileId(0);
    let src = "module m fn f(let c:cap Fs[ReadOnly, Root(\"/a\u{200b}b\")]){}";
    assert!(silex_parser::parse_module(id, src, &mut d).is_none());
    assert!(d.items().iter().any(|e| e.code == E0509_INVALID_CAP_POLICY));
    let mut d = DiagBag::new();
    let manifest = "[policy]\ncapabilities=[\"Fs[ReadOnly, Root(\\\"/a\u{200b}b\\\")]\"]";
    assert!(BuildPolicy::parse(manifest, id, &mut d).is_none());
    assert_eq!(d.items()[0].code, E0503_MANIFEST_CAP_DENIED);
}

#[test]
fn reject_misplaced_and_duplicate_manifest_fields() {
    for manifest in [
        "capabilities=[\"Net\"]",
        "trusted_ffi_files=[]",
        "[policy]\n[policy]",
        "[package]\n[package]",
        "[package]\nname=\"a\"\nname=\"b\"",
        "[policy]\ncapabilities=[]\ncapabilities=[]",
        "[[ffi_imports]]\nsymbol=\"f\"\ncaps=[]\ncaps=[]",
    ] {
        let mut d = DiagBag::new();
        assert!(
            BuildPolicy::parse(manifest, silex_diag::FileId(0), &mut d).is_none(),
            "{manifest}"
        );
        assert_eq!(d.items()[0].code, E0506_INVALID_MANIFEST);
    }
}

#[test]
fn audit_mmio() {
    bad("fn f(let r:MmioRegion){let a=[r;2];}", E0213_NOT_COPY);
    for space in ["gpu", "dma_shared", "enclave"] {
        for ty in [
            "MmioRegion",
            "Wrap[MmioRegion]",
            "[MmioRegion;2]",
            "Option[MmioRegion]",
        ] {
            bad(
                &format!("struct Wrap[T]{{r:T}} fn f(let r:{ty}@{space}){{}}"),
                E0401_SPACE_MISMATCH,
            );
        }
    }
    bad(
        "fn f(let u:cap Unsafe){let r=mmio_region(0u64,8u64,ReadWrite,u64);let a=r;let b=r;}",
        E0302_LINEAR_USE_AFTER_MOVE,
    );
}
#[test]
fn audit_dead_capability() {
    bad("fn f(){return;mmio_fence();}", E0502_MISSING_CAP);
}
#[test]
fn audit_repr() {
    for code in [E0601_ABI_FORBIDDEN_TYPE, E0602_REPR_C_PADDING] {
        bad(
            r#"@repr(C) pub struct Padded{tag:u8,value:u64} extern "C" {fn send(let x:Padded);}"#,
            code,
        );
    }
    bad("@repr(C) struct Bad{a:AtomicU64}", E0601_ABI_FORBIDDEN_TYPE);
    bad(
        r#"@repr(C) @align(8) struct Bad{a:u64} export "C" fn f(let x:Bad){}"#,
        E0601_ABI_FORBIDDEN_TYPE,
    );
}
#[test]
fn audit_manifest_spelling() {
    let mut diagnostics = DiagBag::new();
    let p = BuildPolicy::parse(
        r#"
[policy]
capabilities = ["Crypto"]
trusted_ffi_files = ["test.sx"]
[[ffi_imports]]
symbol = "send"
caps = ["Crypto"]
params = ["let Packet[u8, 16]@host"]
"#,
        silex_diag::FileId(0),
        &mut diagnostics,
    )
    .unwrap();
    assert!(!diagnostics.has_errors());
    check(
        r#"@repr(C) pub struct Packet[T,const N:usize]{pub data:[T;N]} extern "C" cap(Crypto) {fn send(let x:Packet[u8,16]);}"#,
        p,
        None,
    );
}
