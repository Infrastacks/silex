#![forbid(unsafe_code)]
use silex_diag::{
    DiagBag,
    ErrorCode::{self, *},
    FileId,
};
use silex_typeck::TypedProgram;
use std::{fs, process::Command};

fn typed(src: &str, d: &mut DiagBag) -> Option<TypedProgram> {
    let m = silex_parser::parse_module(FileId(0), &format!("module m {src}"), d)?;
    silex_typeck::check_module(&m, d)
}
fn reject(src: &str, code: ErrorCode) {
    let mut d = DiagBag::new();
    if let Some(p) = typed(src, &mut d) {
        assert!(silex_refine::verify_program(&p, &mut d).is_none(), "{src}");
    }
    assert!(
        d.items().iter().any(|e| e.code == code),
        "{src}: {:?}",
        d.items()
    );
}
fn llvm(src: &str, count: usize) {
    let mut d = DiagBag::new();
    let p = typed(src, &mut d).unwrap_or_else(|| panic!("{src}: {:?}", d.items()));
    let proofs = silex_refine::verify_program(&p, &mut d)
        .unwrap_or_else(|| panic!("{src}: {:?}", d.items()));
    assert_eq!(proofs.count(), count, "{src}");
    let emit = |proofs| {
        let ir = silex_ir::lower_program_with_proofs(&p, proofs).unwrap();
        silex_codegen_mlir::emit_llvm_ir(&ir, None).unwrap()
    };
    let raw = emit(None);
    let optimized = emit(Some(&proofs));
    let checks = |s: &str| s.matches("label %trap").count();
    assert!(checks(&raw) > 0, "{raw}");
    if count == 0 {
        assert_eq!(optimized, raw);
    } else {
        assert!(checks(&optimized) < checks(&raw), "{optimized}");
    }
}
fn accept(src: &str) {
    let mut d = DiagBag::new();
    let p = typed(src, &mut d).unwrap_or_else(|| panic!("{src}: {:?}", d.items()));
    assert!(
        silex_refine::verify_program(&p, &mut d).is_some(),
        "{src}: {:?}",
        d.items()
    );
}
const CURSOR: &str = "struct C{pub off:usize}
fn advance(inout c:C,let buf:Slice[u8])
requires c.off<=buf.len requires 4usize<buf.len-c.off
ensures c.off==old(c.off)+4 ensures c.off>=old(c.off) ensures c.off<buf.len
{c.off=c.off+4;}";
#[test]
fn cursor() {
    llvm(
        &format!(
            "{CURSOR} fn read(inout c:C,let buf:Slice[u8]) requires c.off<=buf.len requires 4usize<buf.len-c.off {{advance(inout c,buf);buf[c.off];}}"
        ),
        1,
    );
    accept(
        "struct V{len:usize,cap:usize} fn f(let v:V)->V requires v.len<=v.cap ensures result.len<=result.cap {v}",
    );
    accept("struct V{n:u8,m:u8} fn f(inout v:V) ensures v.n==old(v.n) {v.m=0;}");
    accept(
        "struct V{n:u8,valid:bool} fn f()->V ensures result.n==3 && result.valid {V{n:3u8,valid:true}}",
    );
    accept(
        "fn old(let i:u8)->u8 ensures result==i {i} fn f(inout i:u8) ensures i==old(i) {i=old(i);}",
    );
    accept("fn f(inout buf:MutSlice[u8]) requires buf.len>0 ensures buf.len>0 {buf[0]=1u8;}");
    accept(
        "@scoped struct V{buf:MutSlice[u8],len:usize} fn touch(inout v:V){v.len=0;} fn f(inout v:V) requires v.buf.len>0 ensures v.buf.len>0 {touch(inout v);}",
    );
    accept("fn f(inout i:u8) requires i==255 ensures i==old(i)+1 ensures i==0 {i=i+1;}");
    reject(
        "fn f(inout i:usize) ensures i==0 {}",
        E0702_REFINEMENT_UNPROVEN,
    );
}
#[test]
fn exits() {
    let g = "fn g()->Result[u8,AllocErr]{Result::Ok(1u8)}";
    accept(&format!(
        "{g} fn f(inout n:usize)->Result[u8,AllocErr] ensures n==old(n) {{let x=g()?;Result::Ok(x)}}"
    ));
    reject(
        &format!(
            "{g} fn f(inout n:usize)->Result[u8,AllocErr] ensures n==1 {{let x=g()?;n=1;Result::Ok(x)}}"
        ),
        E0702_REFINEMENT_UNPROVEN,
    );
    reject(
        "fn g(inout n:usize)->Option[u8] ensures n==0 {n=0;Option::None} fn f(inout n:usize)->Option[u8] requires n==1 ensures n==1 {let x=g(inout n)?;n=1;Option::Some(x)}",
        E0702_REFINEMENT_UNPROVEN,
    );
}
#[test]
fn invalid() {
    for src in [
        "fn f(inout n:usize) requires old(n)==0 {}",
        "fn f(inout n:usize) ensures old(old(n))==0 {}",
        "fn f()->usize ensures old(result)==0 {0}",
        "fn f(inout buf:MutSlice[u8]) ensures old(buf.len)==0 {}",
        "fn f(let n:usize) ensures old(n)==0 {}",
        "fn f(copy n:usize) ensures old(n)==0 {}",
        "fn f(sink n:usize) ensures old(n)==0 {}",
        "struct V{n:usize} pub fn f(let v:V) requires v.n==0 {}",
        "struct V{n:usize} struct W{v:V} struct X{w:W} fn f(let x:X) requires x.w.v.n==0 {}",
        "enum E{A(usize)} fn f(let v:E) requires v.A==0 {}",
        "fn f(let v:Option[usize]) requires v.Some==0 {}",
        "fn f(let v:Result[usize,AllocErr]) requires v.Ok==0 {}",
        "fn f(let v:AtomicU32) requires v.n==0 {}",
        "fn f(let v:AtomicU64) requires v.n==0 {}",
        "fn f(let v:MmioRegion) requires v.len==0 {}",
    ] {
        reject(src, E0703_REFINEMENT_INVALID_PREDICATE);
    }
    for space in ["enclave", "dma_shared"] {
        for src in [
            format!(
                "struct V[T]{{n:usize,x:T}} fn g[T](let v:V[T]) requires v.n==0 {{}} fn f(let v:V[u8]@{space}){{g(v);}}"
            ),
            format!("struct V{{n:usize}} fn f(let v:V@{space}) requires v.n==0 {{}}"),
            format!("struct V{{n:usize@{space}}} fn f(let v:V) requires v.n==0 {{}}"),
            format!(
                "struct V{{n:usize}} struct W{{v:V@{space}}} fn f(let w:W) requires w.v.n==0 {{}}"
            ),
            format!("fn f(let buf:Slice[u8]@{space}) requires buf.len==0 {{}}"),
        ] {
            reject(&src, E0703_REFINEMENT_INVALID_PREDICATE);
        }
    }
    reject(
        "@scoped struct V{buf:MutSlice[u8]} fn f(){var b:[u8;2]=[0u8;2];var v=V{buf:b[..]};v.buf=b[..];}",
        E0206_SECOND_CLASS_ASSIGN,
    );
    reject(
        "@scoped struct V{buf:MutSlice[u8]} fn f(){var b:[u8;2]=[0u8;2];var v=V{buf:b[..]};v=V{buf:b[..]};}",
        E0206_SECOND_CLASS_ASSIGN,
    );
    reject(
        "struct C{off:usize} fn f(inout c:C) ensures c.off==old(c.off)+1 { if c.off==0 { return; } c.off=c.off+1; }",
        E0702_REFINEMENT_UNPROVEN,
    );
    reject(
        "fn step(let x:usize)->Result[usize,u32]{Result::Ok(x)} fn f(let b:bool,inout x:usize)->Result[usize,u32] ensures x==old(x) { while b { x=x+1; let _=step(x)?; x=old_reset(x); } Result::Ok(0) } fn old_reset(let n:usize)->usize{n}",
        E0702_REFINEMENT_UNPROVEN,
    );
    reject(
        "fn step(let x:usize)->Result[bool,u32]{Result::Ok(x==0)} fn bump(inout x:usize)->bool{x=x+1;true} fn f(inout x:usize)->Result[bool,u32] ensures x==old(x) { let _=bump(inout x) && step(x)?; Result::Ok(true) }",
        E0702_REFINEMENT_UNPROVEN,
    );
    reject(
        "fn step()->Result[usize,u32]{Result::Ok(1)} fn f()->Result[usize,u32] where self==Result::Ok(1) { let _=step()?; Result::Ok(1) }",
        E0704_CONTRACT_BOUNDARY_FORBIDDEN,
    );
}
#[test]
fn writes() {
    llvm(
        "struct C{off:usize} struct W{inner:C} fn f(let b:bool,inout c:W,let s:Slice[u8]) requires c.inner.off<s.len { s[c.inner.off]; }",
        1,
    );
    for body in [
        "if b {c.inner.off=s.len;}",
        "while b {c.inner.off=s.len;}",
        "match b {true=>{c.inner.off=s.len;},false=>{},};",
        "b && set(inout c.inner.off);",
        "b || set(inout c.inner.off);",
        "change(inout c.inner);",
        "set(inout c.inner.off);",
        "c=W{inner:C{off:s.len}};",
        "generic(1u8,inout c);",
    ] {
        llvm(
            &format!(
                "struct C{{off:usize}} struct W{{inner:C}} fn set(inout n:usize)->bool{{n=99;true}} fn change(inout v:C){{v.off=99;}} fn generic[T](let t:T,inout w:W){{w.inner.off=99;}} fn f(let b:bool,inout c:W,let s:Slice[u8]) requires c.inner.off<s.len {{{body} s[c.inner.off];}}"
            ),
            0,
        );
    }
    llvm(
        "fn bump(inout off:usize) ensures off==old(off)+4 {off=off+4;} fn f(inout off:usize,let s:Slice[u8]) {let before=off;bump(inout off);if off<s.len {s[before];}}",
        0,
    );
}
#[test]
fn coherence() {
    let src = "struct C{pub off:usize} trait A{fn step(inout x:Self) ensures x.off==old(x.off)+1;} impl A for C{fn step(inout y:Self) ensures y.off==old(y.off)+1 {y.off=y.off+1;}} fn f(inout c:C) ensures c.off==old(c.off)+1 {C::step(inout c);}";
    accept(src);
    reject(
        &src.replace("old(y.off)", "y.off"),
        E0228_TRAIT_CONTRACT_MISMATCH,
    );
}
#[test]
fn fmt() {
    let dir = std::env::temp_dir().join(format!("silex-m30-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("m.sx"), format!("module m {CURSOR}")).unwrap();
    for args in [&["fmt", "m.sx"][..], &["fmt", "--check", "m.sx"]] {
        let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
    }
    assert!(
        fs::read_to_string(dir.join("m.sx"))
            .unwrap()
            .contains("old(c.off)")
    );
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn fuel() {
    let mut d = DiagBag::new();
    let p = typed(CURSOR, &mut d).unwrap();
    assert!(silex_refine::verify_program_with_budget(&p, &mut d, 5).is_none());
    assert_eq!(d.items()[0].code, E0701_REFINEMENT_TIMEOUT);
}
#[test]
fn trait_field_types() {
    accept(
        "struct Inner{pub n:u8} struct C{pub inner:Inner,pub ready:bool} trait A{fn step(inout x:Self) ensures x.ready ensures x.inner.n==old(x.inner.n)+1u8;} impl A for C{fn step(inout y:Self) ensures y.ready ensures y.inner.n==old(y.inner.n)+1u8 {y.ready=true;y.inner.n=y.inner.n+1;}}",
    );
    reject(
        "struct C{off:usize} trait A{fn f(let c:C) requires c.off>0;}",
        E0703_REFINEMENT_INVALID_PREDICATE,
    );
}
#[test]
fn signed_addition_is_not_monotone() {
    reject(
        "fn f(inout a:i8) requires a<=100i8 ensures a>=old(a) {a=a+1i8;}",
        E0702_REFINEMENT_UNPROVEN,
    );
    reject(
        "fn f(inout a:i8) ensures a>=old(a) {a=a+ -1i8;}",
        E0702_REFINEMENT_UNPROVEN,
    );
}

#[test]
fn old_uses_target_width() {
    for target in ["wasm32-unknown-unknown", "riscv32imac-unknown-none-elf"] {
        let mut d = DiagBag::new();
        let module=silex_parser::parse_module(FileId(0),"module m struct C{off:usize} fn f(inout c:C) requires c.off==4294967295 ensures c.off==old(c.off)+4 ensures c.off==3 {c.off=c.off+4;}", &mut d).unwrap();
        let layout = silex_ast::TargetLayout::from_triple(Some(target)).unwrap();
        let p = silex_typeck::check_module_for_target(&module, layout, &mut d).unwrap();
        assert!(
            silex_refine::verify_program(&p, &mut d).is_some(),
            "{target}: {:?}",
            d.items()
        );
    }
}

#[test]
fn only_referenced_fields_cost_fuel() {
    use std::fmt::Write;
    let mut src = String::from("struct C{off:usize,");
    for i in 0..256 {
        write!(src, "unused{i}:usize,").unwrap();
    }
    src.push_str("} fn f(inout c:C) ensures c.off==old(c.off) {}");
    let mut d = DiagBag::new();
    let p = typed(&src, &mut d).unwrap();
    assert!(
        silex_refine::verify_program_with_budget(&p, &mut d, 32).is_some(),
        "{:?}",
        d.items()
    );
}
