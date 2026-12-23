use silex_diag::{DiagBag, ErrorCode, FileId};
use silex_refine::{verify_program, verify_program_with_budget};
use silex_typeck::TypedProgram;

fn checked(src: &str, d: &mut DiagBag) -> Option<TypedProgram> {
    let m = silex_parser::parse_module(FileId(0), &format!("module refine\n{src}"), d)?;
    silex_typeck::check_module(&m, d)
}
fn program(src: &str) -> TypedProgram {
    let mut d = DiagBag::new();
    let p = checked(src, &mut d);
    assert!(!d.has_errors(), "{:?}", d.items());
    p.unwrap()
}
fn accept(src: &str) -> usize {
    let p = program(src);
    let mut d = DiagBag::new();
    let proofs = verify_program(&p, &mut d);
    assert!(!d.has_errors(), "{:?}", d.items());
    proofs.unwrap().count()
}
fn reject(src: &str) -> Vec<(String, String)> {
    let mut d = DiagBag::new();
    let p = program(src);
    assert!(verify_program(&p, &mut d).is_none(), "{src}");
    let diag = &d.items()[0];
    assert_eq!(diag.code, ErrorCode::E0702_REFINEMENT_UNPROVEN, "{diag:?}");
    diag.obligation
        .counterexample
        .as_ref()
        .unwrap()
        .iter()
        .map(|v| (v.name.clone(), v.value.clone()))
        .collect()
}
#[test]
fn established_contracts() {
    accept(
        r"
 type SafeInt = u64 where self <= 9_007_199_254_740_991;
 type NonZeroUsize = usize where self > 0;
 type SnpReport = Slice[u8] where self.len == 1184;
 type Byte = u64 where self <= 255u64;
 type Small = u64 where self <= 300u64;
 struct Count { n: NonZeroUsize }
 fn consume(let n:NonZeroUsize)->NonZeroUsize{n}
 fn read(let r:SnpReport)->usize{r.len}
 fn field(let c:Count)->NonZeroUsize{c.n}
 fn extract(let x:usize,let s:Slice[u8])->usize{
 if s.len==1184 {read(s);}
 if x>0 {consume(x);}
 if x==0 {return 0;}
 let c=Count {n:x};
 consume(c.n)
 }
 fn mask(let x:u64)->Byte{x & 255u64}
 fn high(let x:u64)->Byte{x >> 56u64}
 fn add(let a:u64,let b:u64)->Small{
 if a<=100u64 && b<=200u64 {return a+b;}
 let x:SafeInt=4u64;
 x
 }
 fn order(let a:u64,let b:u64,let c:u64)->Small{
 if a<=b && b<=c && c<=300u64{return a;} 0u64
 }
 ",
    );
}
#[test]
fn witnesses() {
    let vals =
        reject("type N=u64 where self<=10; fn f(let a:u64,let b:u64)->N{if a+b<=10{return a;} 0}");
    let get = |s: &str| {
        vals.iter()
            .find(|x| x.0 == s)
            .unwrap()
            .1
            .parse::<u64>()
            .unwrap()
    };
    assert!(get("a") > 10 && get("a").wrapping_add(get("b")) <= 10);
    let vals =
        reject("type N=i32 where self>0; fn f(let x:i32)->N{if x>0i32{return x+1i32;} 1i32}");
    assert_eq!(vals[0].1, i32::MAX.to_string());
    reject("type N=u8 where self>0; fn f(let x:u64)->N{if x==256u64{return x as u8;} 1u8}");
    reject("type N=u64 where self>0; fn f()->N{var x:u64=5; if x>0{x=0;return x;} 1}");
    reject(
        "type N=u64 where self>0; fn set(inout x:u64){x=0;} fn f()->N{var x:u64=5;set(inout x);x}",
    );
    reject(
        "type N=u64 where self>0; fn need(let x:N){} fn f(let b:bool){var x:u64=5;while b{need(x);x=0;}}",
    );
    reject("type N=u64 where self>0; fn f(inout x:N){x=0;}");
    reject("type N=u64 where self>0; struct S{x:N} fn f()->S{S{x:0}}");
    reject("type N=u64 where self>0; fn f(){let x:N=0;}");
}
#[test]
fn invalid() {
    for (src, code) in [
        (
            r#"type N=usize where self>0; extern "C" { fn foreign(let x:N); }"#,
            ErrorCode::E0601_ABI_FORBIDDEN_TYPE,
        ),
        (
            r#"type N=u64 where self>0; pub repr(C) struct S{pub n:N} export "C" fn f(let s:S){}"#,
            ErrorCode::E0601_ABI_FORBIDDEN_TYPE,
        ),
        (
            "type N=u64 where self>1.5;",
            ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
        ),
        (
            "type N=bool where true;",
            ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
        ),
        (
            "type N=u64 where self.len>1;",
            ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
        ),
        (
            "type N=u64 where {true};",
            ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
        ),
        (
            r#"type N=usize where self>0; export "C" fn f(let x:N){}"#,
            ErrorCode::E0601_ABI_FORBIDDEN_TYPE,
        ),
        (
            "type N=u64 where self*self>0;",
            ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
        ),
        (
            "type N=u64 where g(self); fn g(let x:u64)->bool{true}",
            ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
        ),
        (
            "type N=u64 where self%0==0;",
            ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
        ),
    ] {
        let mut d = DiagBag::new();
        checked(src, &mut d);
        assert!(
            d.items().iter().any(|x| x.code == code),
            "{src} {:?}",
            d.items()
        );
    }
}
#[test]
fn limits_and_elision() {
    let p = program("type N=usize where self>0; fn f()->N{1}");
    let mut d = DiagBag::new();
    assert!(verify_program_with_budget(&p, &mut d, 0).is_none());
    assert_eq!(d.items()[0].code, ErrorCode::E0701_REFINEMENT_TIMEOUT);
    let src = "fn f(let s:Slice[u8],let i:usize)->u8{if i<s.len{return s[i];} 0u8}";
    let p = program(src);
    let mut d = DiagBag::new();
    assert_eq!(
        verify_program_with_budget(&p, &mut d, 0).unwrap().count(),
        0
    );
    assert_eq!(accept(src), 1);
    assert_eq!(
        accept("fn f(let s:Slice[u8],let i:usize)->u8{if i<s.len{return s[i+1];} s[i]}"),
        0
    );
    assert_eq!(
        accept(
            "fn f(let s:Slice[u8],let a:usize,let b:usize)->u8{if a+b<=s.len{for i in 0..b{return s[a+i];}} 0u8}"
        ),
        0
    );
    assert_eq!(
        accept(
            "fn f(let s:Slice[u8],let i:usize)->u8{var j:usize=i;if j<s.len{while j>0{let v=s[j];j=j+1;}} 0u8}"
        ),
        0
    );
}
#[test]
fn erased_contracts_must_be_rejected() {
    for decl in [
        "enum E { V(N) } fn f()->E { E::V(0) }",
        "fn f()->Option[N]{Option::Some(0u64)}",
        "const X:N=0u64;",
    ] {
        let mut d = DiagBag::new();
        checked(&format!("type N=u64 where self>0; {decl}"), &mut d);
        assert!(
            d.items()
                .iter()
                .any(|x| x.code == ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE),
            "{decl}: {:?}",
            d.items()
        );
    }
}
#[test]
fn length_fields_and_signed_domains() {
    assert_eq!(
        accept(
            "
 type A=[u8;4] where self.len==4;
 type P=i8 where self>0i8;
 type B=i16 where self<0i16;
 type L=u64 where self<=LIMIT;
 struct Record {x:L}
 const LIMIT:u64=7;
 fn a(let x:A)->u8{x[3]}
 fn p()->P{1i8}
 fn b()->B{-1i16}
 fn l(let r:Record)->L{r.x}
 "
        ),
        1
    );
}
#[test]
fn shifts_and_constant_divisors() {
    accept("type Even=u8 where self % (1+1)==0; fn f()->Even{6u8}");
    accept("type Bits=u8 where (~self & 3u8)==0u8; fn f()->Bits{3u8}");
    for src in [
        "type N=u64 where self>0; fn f()->N{1u64<<64u64}",
        "type N=i32 where self>0; fn f()->N{1i32 >> -1i32}",
    ] {
        let p = program(src);
        let mut d = DiagBag::new();
        assert!(verify_program(&p, &mut d).is_none());
        assert_eq!(d.items()[0].code, ErrorCode::E0702_REFINEMENT_UNPROVEN);
        assert!(d.items()[0].obligation.counterexample.is_some());
    }
}
#[test]
fn updates_and_snapshots() {
    accept(
        "type N=u64 where self>0; fn bump(inout x:N){x=2;} fn f()->N{var x:N=1;bump(inout x);x}",
    );
    reject(
        "type N=u64 where self>0; fn clear(inout x:u64){x=0;} fn f(){var x:N=1;clear(inout x);}",
    );
    reject(
        "type N=u64 where self>0; fn need(let a:N){} fn f(let c:bool){var x:u64=1;while c{x=0;break;}need(x);}",
    );
    assert_eq!(
        accept("fn f(let s:Slice[u8]){var n:usize=s.len;for i in 0..n{n=0;let x=s[i];}}"),
        1
    );
    assert_eq!(
        accept("fn f(inout s:MutSlice[u8]){for i in 0..s.len{s[i]=42u8;}}"),
        1
    );
    assert_eq!(
        accept("fn f(let s:Slice[u8],let i:usize){if i<=s.len{let part=s[0..i];}}"),
        1
    );
}
#[test]
fn guarded_offset_is_proved_only_with_nonwrapping_difference() {
    for (guard, expected) in [
        ("pos<=s.len && n<=s.len-pos", 1),
        ("n<=s.len-pos", 0),
        ("pos+n<=s.len", 0),
    ] {
        let src = format!(
            "fn f(let s:Slice[u8],let pos:usize,let n:usize){{if {guard} {{for i in 0..n{{let x=s[pos+i];}}}}}}"
        );
        assert_eq!(accept(&src), expected, "{src}");
    }
}

#[test]
fn guarded_shifts() {
    accept("type N=u8 where self>0u8; fn f(let k:u8)->N{if k<8u8 {(1u8<<k)|1u8} else {1u8}}");
    accept("type HighOrMask=u8 where self>=8u8 || (1u8<<self)==4u8; fn ok()->HighOrMask{10u8}");
    accept("type N=u8 where self>0u8; fn f(let k:u8)->N{if k>=8u8 {1u8} else {1u8<<k}}");
    accept("type N=u8 where !(self<8u8 && (1u8<<self)==0u8); fn f()->N{10u8}");
    let model =
        reject("type N=u8 where self>0u8; fn f(let k:u8)->N{if k<=8u8 {1u8<<k} else {1u8}}");
    assert!(model.contains(&("k".into(), "8".into())));
}

#[test]
fn malformed_hir_cannot_supply_proofs() {
    use silex_typeck::{hir::HirExprKind, types::Ty};
    for error_kind in [true, false] {
        let mut p = program("fn f()->u64{1}");
        let tail = p.mono_fns[0].body.tail.as_mut().unwrap();
        if error_kind {
            tail.kind = HirExprKind::Error;
        } else {
            tail.ty.ty = Ty::Error;
        }
        assert!(verify_program(&p, &mut DiagBag::new()).is_none());
    }
    for (ty, invalid) in [("u8", 256), ("i8", 128), ("u64", u128::MAX)] {
        let mut p = program(&format!("fn f()->{ty}{{1}}"));
        let tail = p.mono_fns[0].body.tail.as_mut().unwrap();
        let HirExprKind::IntLit { value, .. } = &mut tail.kind else {
            panic!()
        };
        *value = invalid;
        assert!(verify_program(&p, &mut DiagBag::new()).is_none(), "{ty}");
    }
}
#[test]
fn prior_errors_skip_verification() {
    let p = program("type N=u8 where self>0; fn f()->N{0u8}");
    let mut d = DiagBag::new();
    verify_program(&p, &mut d);
    assert_eq!(d.items().len(), 1);
    assert!(verify_program(&p, &mut d).is_none());
    assert_eq!(d.items().len(), 1);
}

#[test]
fn computed_limits_and_initializer_contracts() {
    let declarations = "comptime fn double(let n:u64)->u64{n+n} const LIMIT:u64=double(5); type Small=u64 where self<LIMIT; struct S{x:Small}";
    accept(&format!("{declarations} const GOOD:S=S{{x:9}};"));
    reject(&format!("{declarations} const BAD:S=S{{x:10}};"));
    reject(&format!("{declarations} fn bad()->Small{{10}}"));
}

#[test]
fn function_contracts() {
    assert_eq!(
        accept("fn read(let buf:Slice[u8],let i:usize)->u8 requires i<buf.len {buf[i]}"),
        1
    );
}
#[test]
fn contract_fuel_is_independent() {
    let p = program(
        "fn check() requires true {} fn f(let s:Slice[u8],let i:usize) requires i<s.len {check();check();check();s[i];}",
    );
    let mut d = DiagBag::new();
    assert!(verify_program_with_budget(&p, &mut d, 0).is_none());
    assert_eq!(d.items()[0].code, ErrorCode::E0701_REFINEMENT_TIMEOUT);
    let mut d = DiagBag::new();
    let proofs = verify_program_with_budget(&p, &mut d, 100).unwrap();
    assert_eq!(proofs.count(), 1);
}

#[test]
fn concrete_contract_domains() {
    accept("fn id[T](let x:T)->T ensures result==x {x} fn f()->u8 ensures result==42 {id(42u8)}");
    accept("fn wrap(let x:i8)->i8 requires x==127 ensures result == -128i8 { x+1i8 }");
    accept("fn wrap(let x:u8)->u8 requires x==255 ensures result == 0 { x+1u8 }");
    accept("fn array()->[u8;4] ensures result.len==4 {[0u8;4]}");
    accept(
        "trait A{const OK:bool;fn f(let x:Self)->bool ensures result==Self::OK {Self::OK}} struct X{} impl A for X{const OK:bool=true;} fn g()->bool ensures result {X::f(X{})}",
    );
}

#[test]
fn constant_contract_witness() {
    assert!(reject("fn f() ensures false {}").is_empty());
    assert!(reject("fn g(let x:usize) requires x>0 {} fn f(){g(0usize);}").is_empty());
    assert_eq!(
        reject("type N=usize where self>0; fn f()->N{0}"),
        [("self".into(), "0".into())]
    );
}

#[test]
fn inout_expiry() {
    for body in [
        "while b {change(inout i);}",
        "if b {change(inout i);}",
        "match b {true=>{change(inout i);},false=>{},};",
        "generic(1u8,inout i);",
        "X::set(X{},inout i);",
    ] {
        let src=format!("fn change(inout i:usize){{i=99;}}
        fn generic[T](let x:T,inout i:usize){{i=99;}}
        trait A{{fn set(let x:Self,inout i:usize);}} struct X{{}} impl A for X{{fn set(let x:Self,inout i:usize){{i=99;}}}}
        fn f(let b:bool,let s:Slice[u8],inout i:usize) requires i<s.len {{{body} s[i];}}");
        assert_eq!(accept(&src), 0, "{body}");
    }
}

#[test]
fn argument_snapshots() {
    let src = "fn bump(inout i:usize)->usize {i=9;0}
    fn f(let x:usize,let y:usize) requires x==1 {}
    fn run(){var i:usize=1;f(i,bump(inout i));}";
    let mut d = DiagBag::new();
    assert!(checked(src, &mut d).is_none());
    assert!(
        d.items()
            .iter()
            .any(|e| e.code == ErrorCode::E0203_ALIAS_CONFLICT)
    );
    let snapshot = src.replace("f(i,bump", "let before=i;f(before,bump");
    accept(&snapshot);
    reject(&snapshot.replace("x==1", "x==9"));
}

#[test]
fn usize_contracts_on_32_bit_targets() {
    for triple in ["riscv32imac-unknown-none-elf", "wasm32-unknown-unknown"] {
        let mut d = DiagBag::new();
        let m = silex_parser::parse_module(
            FileId(0),
            "module m fn f(let x:usize)->usize requires x==4294967295 ensures result==0 {x+1}",
            &mut d,
        )
        .unwrap();
        let layout = silex_ast::TargetLayout::from_triple(Some(triple)).unwrap();
        let p = silex_typeck::check_module_for_target(&m, layout, &mut d).unwrap();
        assert!(
            verify_program(&p, &mut d).is_some(),
            "{triple}: {:?}",
            d.items()
        );
    }
}
