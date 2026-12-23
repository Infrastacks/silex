#![forbid(unsafe_code)]
use silex_diag::{
    DiagBag,
    ErrorCode::{self, *},
    FileId,
};
use silex_typeck::TypedProgram;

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
#[test]
fn induction() {
    accept("fn f(let hi:u8){var i:u8=0;while i<hi invariant (i<=hi){i=i+1;}}");
    accept(
        "fn f(inout i:usize,let n:usize) requires i<=n ensures i==n {while i<n invariant (i<=n) {i=i+1;}}",
    );
}
#[test]
fn predicates() {
    reject(
        "fn f(){while true invariant (result) {break;}}",
        E0703_REFINEMENT_INVALID_PREDICATE,
    );
    llvm(
        "fn f(let buf:Slice[u8],let n:usize) requires n<=buf.len {var i:usize=0;while i<n invariant (i<=n) {buf[i];i=i+1;}}",
        1,
    );
}
#[test]
fn projections_and_ranges() {
    llvm(
        "struct C{off:usize} fn f(inout c:C,let buf:Slice[u8]) requires c.off<=buf.len ensures c.off<=buf.len {while c.off<buf.len invariant (c.off<=buf.len) {buf[c.off];c.off=c.off+1;}}",
        1,
    );
    llvm(
        "fn f(let buf:Slice[u8]){for i in 0..buf.len invariant (i<=buf.len) {buf[i];continue;}}",
        1,
    );
    accept(
        "fn f(inout acc:usize,let limit:usize) requires acc<=limit ensures acc<=limit {for i in 0..limit invariant (acc<=limit) invariant (i<=limit) {if acc<limit {acc=acc+1;continue;}}}",
    );
    accept(
        "fn f(let n:usize){var i:usize=0;while i<n invariant (i<=n) {i=i+1;let i=42usize;continue;}}",
    );
}
#[test]
fn entry_and_back_edges() {
    for src in [
        "fn f(){while false invariant (false) {}}",
        "fn f(){for i in 1..1 invariant (i==0) {}}",
    ] {
        reject(src, E0705_LOOP_INVARIANT_ENTRY);
    }
    for src in [
        "fn f(){var x:usize=0;while true invariant (x==0){x=1;}}",
        "fn f(){var x:usize=0;while true invariant (x==0){x=1;continue;}}",
        "fn f(){for i in 0..1 invariant (i<1) {continue;}}",
        "fn f(){var x:u8=255;while true invariant (x>0){x=x+1;}}",
        "fn f(){var x:usize=0;while true invariant (x==0){x=1;while {continue;true} {break;}}}",
        "fn f(){var x:usize=0;while true invariant (x==0){x=1;for j in 0..{continue;2usize} {break;}}}",
    ] {
        reject(src, E0706_LOOP_INVARIANT_PRESERVATION);
    }
}
#[test]
fn exits() {
    accept(
        "fn f(inout i:usize,let n:usize) requires i<=n ensures i<=n {while i<n invariant (i<=n){if i==0 {break;} i=i+1; if i==n {break;}}}",
    );
    accept(
        "fn f(){var x:usize=0;while true invariant (x==0){x=1;while false {continue;} loop {break;} x=0;}}",
    );
    for post in ["i>=n", "i<=n"] {
        let value = if post == "i>=n" { "0" } else { "9" };
        reject(
            &format!(
                "fn f(inout i:usize,let n:usize) requires i<=n ensures {post} {{while i<n invariant (i<=n){{i={value};break;}}}}"
            ),
            E0702_REFINEMENT_UNPROVEN,
        );
    }
    accept(
        "fn g()->Result[u8,u32]{Result::Ok(1u8)} fn f(inout x:usize)->Result[u8,u32] requires x==0 ensures x==0 {while true invariant (x==0){let a=g()?;return Result::Ok(a);} Result::Ok(0u8)}",
    );
    reject(
        "fn g()->Result[u8,u32]{Result::Ok(1u8)} fn f(inout x:usize)->Result[u8,u32] requires x==0 ensures x==0 {while true invariant (x==0){x=1;let a=g()?;x=0;} Result::Ok(0u8)}",
        E0702_REFINEMENT_UNPROVEN,
    );
}
#[test]
fn frozen_bounds() {
    accept(
        "fn f(inout x:usize) ensures x==2 {for i in {x=1;4usize}..{x=x+1;3usize} invariant (false) {x=9;}}",
    );
    accept("fn f(inout x:usize) ensures x==3 {x=3;for i in 2..2 invariant (x==3) {x=3;}}");
    accept(
        "fn f(let buf:Slice[u8]) {var n=buf.len;for i in 0..n invariant (i<=buf.len) {n=0;buf[i];}}",
    );
}
#[test]
fn closed_fragment() {
    for src in [
        "fn f(inout x:usize){while true invariant (old(x)==x){break;}}",
        "fn f[T](let x:T){while true invariant (result){break;}}",
        "comptime fn f(){while true invariant (result){break;}}",
        "fn g()->bool{true} fn f(){while g() invariant (true){break;}}",
        "fn f(){var x:usize=0;while {x=1;true} invariant (true){break;}}",
        "fn f(let x:usize@enclave){while true invariant (x==x){break;}}",
        "fn f(let x:usize@dma_shared){while true invariant (x==x){break;}}",
        "fn f(let x:Slice[u8]@enclave){while true invariant (x.len==0){break;}}",
        "fn f(let x:Slice[u8]@dma_shared){while true invariant (x.len==0){break;}}",
        "struct C{x:usize} fn f(let c:C@enclave){while true invariant (c.x==0){break;}}",
        "struct C{x:usize@enclave} fn f(let c:C){while true invariant (c.x==0){break;}}",
        "fn f(let x:Option[u8]){while true invariant (x.v==0){break;}}",
        "fn f(){var x=1usize;let y=sink x;while true invariant (x==1){break;}}",
    ] {
        reject(src, E0703_REFINEMENT_INVALID_PREDICATE);
    }
    reject(
        "kernel fn k(){while true invariant (true){break;}}",
        E0704_CONTRACT_BOUNDARY_FORBIDDEN,
    );
}
#[test]
fn contextual() {
    let src = "fn invariant(let x:bool)->bool{x} fn f(){let invariant=invariant(false);while invariant invariant(true) invariant (true) {break;} for i in 0..1 invariant(i<=1) {}}";
    accept(src);
    let formatted = silex_fmt::format_source(&format!("module m {src}"), FileId(0)).unwrap();
    assert!(
        formatted.contains("invariant (true) invariant (true)"),
        "{formatted}"
    );
    let mut d = DiagBag::new();
    assert!(
        silex_parser::parse_module(
            FileId(0),
            "module m fn f(){loop invariant (true) {}}",
            &mut d
        )
        .is_none()
    );
}
#[test]
fn fuel() {
    let mut d = DiagBag::new();
    let p = typed("fn f(){while true invariant (true) {continue;}}", &mut d).unwrap();
    assert!(silex_refine::verify_program_with_budget(&p, &mut d, 0).is_none());
    assert!(d.items().iter().any(|x| x.code == E0701_REFINEMENT_TIMEOUT));
}

#[test]
fn last_continue_both_backends_and_json() {
    use std::{fs, process::Command};
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("m34-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let src = r#"export "C" fn count(let hi:u8)->u8{var n:u8=0;for i in 253u8..hi invariant (i<=hi) {n=n+1;continue;} n}"#;
    fs::write(dir.join("m.sx"), format!("module m {src}")).unwrap();
    for args in [
        ["parse", "--emit=ast-json", "m.sx"],
        ["inspect", "--json", "m.sx"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let json = String::from_utf8(output.stdout).unwrap();
        assert!(json.trim().starts_with('{'));
        if args[0] == "parse" {
            assert!(json.contains("\"invariants\""));
        }
    }
    let mut d = DiagBag::new();
    let p = typed(src, &mut d).unwrap();
    let proofs = silex_refine::verify_program(&p, &mut d).unwrap();
    let ir = silex_ir::lower_program_with_proofs(&p, Some(&proofs)).unwrap();
    fs::write(
        dir.join("m.ll"),
        silex_codegen_mlir::emit_llvm_ir(&ir, None).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("m.o"),
        silex_codegen_cranelift::emit_object(&p, &mut d).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("main.c"),
        "extern unsigned char count(unsigned char); int main(void){return count(255)!=2;}",
    )
    .unwrap();
    for input in ["m.o", "m.ll"] {
        let out = Command::new("clang")
            .current_dir(&dir)
            .args(["main.c", input, "-o", "run"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(Command::new(dir.join("run")).status().unwrap().success());
    }
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn condition_spaces_and_nested_places() {
    for src in [
        "fn f(let x:usize@enclave){for i in x..4 invariant (true) {}}",
        "fn f(let x:usize@dma_shared){for i in 0..x invariant (true) {}}",
        "fn f(let b:bool@enclave){while b invariant (true){break;}}",
        "fn f(let s:Slice[u8]@dma_shared){while s.len>0 invariant (true){break;}}",
        "struct A{x:usize} struct B{a:A@enclave} fn f(let b:B){while true invariant (b.a.x==1){break;}}",
        "fn f(let a:AtomicU32){while true invariant (a.value==1){break;}}",
        "fn f(let a:MmioRegion){while true invariant (a.value==1){break;}}",
        "fn f(let a:Result[u8,u8]){while true invariant (a.value==1){break;}}",
    ] {
        reject(src, E0703_REFINEMENT_INVALID_PREDICATE);
    }
}
#[test]
fn nested_header_and_fallthrough() {
    accept(
        "fn f(let b:bool){var x:usize=0;while b invariant (x==0){while {if b {continue;} false} {break;} x=0;}}",
    );
    reject(
        "fn g()->Result[u8,u32]{Result::Ok(1u8)} fn f()->Result[u8,u32]{var x:usize=0;while true invariant (x==0){let a=g()?;x=1;} Result::Ok(0u8)}",
        E0706_LOOP_INVARIANT_PRESERVATION,
    );
    reject(
        "fn f(inout x:usize) requires x==0 ensures x==0 {for i in 0..2 invariant (x==0){x=1;break;}}",
        E0702_REFINEMENT_UNPROVEN,
    );
    reject(
        "struct A{x:usize} struct B{a:A} fn change(inout a:A){a.x=2;} fn f(inout b:B) requires b.a.x==0 {while true invariant (b.a.x==0){change(inout b.a);}}",
        E0706_LOOP_INVARIANT_PRESERVATION,
    );
}
#[test]
fn invariant_reads_obey_loans_and_back_edge_moves() {
    reject(
        "fn f(inout a:[u8;8]){let m:MutSlice[u8]=a[..];while true invariant (a.len==8){break;} m.len;}",
        E0204_BORROWED_MUTATION,
    );
    reject(
        "fn f(){var x=1usize;while true invariant (x==1){let y=sink x;continue;}}",
        E0703_REFINEMENT_INVALID_PREDICATE,
    );
}

#[test]
fn exhausted_for_exits_still_check_postconditions() {
    for src in [
        "fn f() -> usize ensures result == 1 { for i in 0..1 {} 2 }",
        "fn f(let n:usize) -> usize ensures result == 1 { var x:usize=2; for i in 0..n {x=3;} x }",
        "struct A{x:usize} struct B{a:A} fn f(inout b:B,let n:usize) ensures b.a.x==0 {for i in 0..n {b.a.x=2;}}",
    ] {
        let p = typed(src, &mut DiagBag::new()).unwrap();
        for budget in 0..=256 {
            let mut d = DiagBag::new();
            assert!(
                silex_refine::verify_program_with_budget(&p, &mut d, budget).is_none(),
                "{budget}: {src}"
            );
            assert!(
                d.items().iter().any(|x| matches!(
                    x.code,
                    E0701_REFINEMENT_TIMEOUT | E0702_REFINEMENT_UNPROVEN
                ))
            );
        }
    }
}

#[test]
fn repeated_choices() {
    accept(
        "type Small=usize where self>=1 && self<=3; fn f(let c:bool)->Small {var x:Small=1; if c {x=3;} x}",
    );

    let updates = "if c { x = x + 1; }".repeat(20);
    accept(&format!(
        "type Small=usize where self<=20; fn f(let c:bool)->Small {{var x:usize=0; {updates} x}}"
    ));

    // Merged shift values must not trigger exponential shift-guard walks or false E0702.
    accept(
        "type Small=usize where self<=20; fn f(let a:usize, let k:usize, let c:bool)->Small {var x:usize=0; if c {x=a>>k;} if x<=20 {return x;} 0}",
    );
    let shift_updates = "if c { x = x + 1; }".repeat(12);
    accept(&format!(
        "type Small=usize where self<=20; fn f(let a:usize, let c:bool)->Small {{var x:usize=a>>3; {shift_updates} if x<=20 {{return x;}} 0}}"
    ));
    // Refinement re-assumption on merged local when shift forces a fresh variable.
    accept(
        "type Small=usize where self<=20; fn f(let a:usize, let c:bool)->Small {var x:Small=0; if c {let s:usize=a>>3; if s<=20 {x=s;}} x}",
    );
}
#[test]
fn staged_invariant() {
    accept(
        "const LIMIT:usize=4; comptime fn f(){var i:usize=0;while i<LIMIT invariant (i<=LIMIT){i=i+1;}}",
    );
}
#[test]
fn invariant_call_after_block() {
    let formatted = silex_fmt::format_source(
        "module m fn f(let x:bool){if x {} invariant(x);}",
        FileId(0),
    )
    .unwrap();
    assert!(formatted.contains("invariant(x)"), "{formatted}");
}
