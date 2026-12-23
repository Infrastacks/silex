#![forbid(unsafe_code)]
use std::{fs, process::Command};
fn run(name: &str, source: &str, args: &[&str], error: &str) -> String {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../target/m38-{name}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("m.sx"), format!("module m\n{source}")).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&dir)
        .env("SILEX_CACHE_DIR", "cache")
        .args(args)
        .arg("m.sx")
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        o.status.success() == error.is_empty() && text.contains(error),
        "{source} {text}"
    );
    let text = match args[0] {
        "build" => fs::read_to_string(dir.join("m.ll")).unwrap(),
        "fmt" => fs::read_to_string(dir.join("m.sx")).unwrap(),
        _ => text,
    };
    fs::remove_dir_all(dir).unwrap();
    text
}
#[test]
fn descent() {
    run(
        "down",
        "fn f(inout x:u64){while x > 0 decreases (x) {x = x - 1;}}",
        &["check"],
        "",
    );
}
use silex_diag::{DiagBag, ErrorCode::*, FileId};
fn verify(src: &str, expected: Option<silex_diag::ErrorCode>, fuel: usize) {
    let mut d = DiagBag::new();
    let m = silex_parser::parse_module(FileId(0), &format!("module m {src}"), &mut d);
    let p = m
        .as_ref()
        .and_then(|m| silex_typeck::check_module(m, &mut d));
    let proof = p
        .as_ref()
        .and_then(|p| silex_refine::verify_program_with_budget(p, &mut d, fuel));
    if let Some(code) = expected {
        if code == E0701_REFINEMENT_TIMEOUT {
            assert!(d.items().iter().all(|e| e.code != E0707_DECREASES_DESCENT));
        }
        assert!(
            proof.is_none() && d.items().iter().any(|e| e.code == code),
            "{src}: {:?}",
            d.items()
        );
    } else {
        assert!(proof.is_some(), "{src}: {:?}", d.items());
    }
}
#[test]
fn branches_and_endpoints() {
    for src in [
        "fn f(inout x:u64){while x>0 decreases(x){if x>1{x=x-2;}else{x=x-1;}}}",
        "fn f(inout x:u64){while x>0 decreases(x){x=if x>1{x-2}else{x-1};}}",
        "fn f(inout x:u64,let b:bool){while x>1 decreases(x){if b{x=x-1;}else{x=x-2;}}}",
        "fn f(inout x:u16,let b:bool,let c:bool){while x>0 decreases(x){if b{x=x-1;continue;}if c{break;}x=x-1;}}",
        "fn f(inout x:u32,let b:bool){while x>0 decreases(x){if b{return;}else{x=x-1;}}}",
        "fn count[const N:usize](){var i:usize=0;while i<N decreases(N-i){i=i+1;}} fn f(){count[8]();}",
        "fn f(let n:usize){var i:usize=0;while i<n invariant(i<=n) invariant(true) decreases(n-i){i=i+1;}}",
        "fn f(let b:Slice[u8]){var i:usize=0;while i<b.len decreases(b.len-i){i=i+1;}}",
        "fn f(inout h:u64,inout l:u64,let b:bool){while l<h decreases(h-l){if b{l=l+1;}else{h=h-1;}}}",
        "struct C{x:u8} fn f(inout c:C){while c.x>0 decreases(c.x){c.x=c.x-1;}}",
        "const N:usize=9; comptime fn f(){var i:usize=0;while i<N decreases(N-i){i=i+1;}}",
    ] {
        verify(src, None, 200_000);
    }
}
#[test]
fn nested_choice_guards_stay_on_their_own_edges() {
    for (last, expected) in [
        ("x-1", None),
        ("x-2", Some(E0707_DECREASES_DESCENT)),
        ("x", Some(E0707_DECREASES_DESCENT)),
    ] {
        verify(
            &format!(
                "fn f(inout x:u64){{while x>0 decreases(x){{if x>1{{if x>2{{x=x-3;}}else{{x=x-2;}}}}else{{x={last};}}}}}}"
            ),
            expected,
            200_000,
        );
    }
}
#[test]
fn unproved_edges() {
    for src in [
        "fn f(inout x:u64){while x>0 decreases(x){if x>1{x=x-1;}else{x=x-2;}}}",
        "fn f(){while true decreases(3u32){}}",
        "fn f(inout x:u64){while true decreases(x){x=x+1;}}",
        "fn f(){var x=4u64;while true decreases(x){x=x-1;}}",
        "fn f(inout x:u64){while x>0 decreases(x){x=0u64-1;}}",
        "fn f(inout i:u8){while true decreases(255u8-i){i=i+1;}}",
        "fn f(inout i:u8,let n:u8){while true decreases(n-i){i=i+1;}}",
        "fn f(inout i:u8,let n:u8){while i<n decreases(n-i){i=i+2;}}",
        "fn f(inout x:u64,let b:bool){while x>0 decreases(x){if b{continue;}x=x-1;}}",
        "fn f(inout x:u64,let b:bool){while x>0 decreases(x){if b{x=x-1;}}}",
        "fn f(inout x:u8){while x>0 decreases(x){x=256u64 as u8 + x;}}",
        "fn update(inout x:u64){x=1;} fn f(inout x:u64){while x>0 decreases(x){update(inout x);}}",
        "fn f(){while true decreases(0u64-1){break;}}",
    ] {
        verify(src, Some(E0707_DECREASES_DESCENT), 200_000);
    }
    verify(
        "fn f(inout x:u64){while x>0 decreases(x){x=x-1;}}",
        Some(E0701_REFINEMENT_TIMEOUT),
        1,
    );
    verify(
        "fn f(inout i:usize,let n:usize){while i<n decreases(n-i){break;}}",
        Some(E0701_REFINEMENT_TIMEOUT),
        1,
    );
    run(
        "json",
        "fn f(){while true decreases(0){}}",
        &["check", "--diag=json"],
        "E0707_DECREASES_DESCENT",
    );
}
#[test]
fn closed_measures() {
    for ty in [
        "i32",
        "i64",
        "bool",
        "Slice[u8]",
        "u32@enclave",
        "u32@dma_shared",
        "u32@gpu",
    ] {
        verify(
            &format!("fn f(let x:{ty}){{while true decreases(x){{break;}}}}"),
            Some(E0703_REFINEMENT_INVALID_PREDICATE),
            200_000,
        );
    }
    for src in [
        "fn step(inout x:u8)->bool{x=x-1;true} fn f(inout x:u8){while step(inout x) decreases(x){break;}}",
        "fn f(inout x:u8){while {return;true} decreases(x){x=x-1;}}",
        "fn f(let x:bool@enclave){while x decreases(1){break;}}",
        "fn g()->u8{1u8} fn f(){while true decreases(g()){break;}}",
        "fn f(inout x:u8){while true decreases(x+1){break;}}",
        "fn f(inout x:u8){while true decreases(x*2){break;}}",
        "fn f(inout x:u8){while true decreases(x-(x-1)){break;}}",
        "fn f(){var x=1usize;let y=sink x;while true decreases(x){break;}}",
        "fn f(){var x=1usize;while true decreases(x){let y=sink x;continue;}}",
    ] {
        verify(src, Some(E0703_REFINEMENT_INVALID_PREDICATE), 200_000);
    }
    verify(
        "kernel fn k(){while true decreases(1){break;}}",
        Some(E0704_CONTRACT_BOUNDARY_FORBIDDEN),
        200_000,
    );
    verify(
        "fn f(inout a:[u8;8]){let m:MutSlice[u8]=a[..];while true decreases(a.len){break;}m.len;}",
        Some(E0204_BORROWED_MUTATION),
        200_000,
    );
}
#[test]
fn invalid_clauses() {
    for src in [
        "fn f(){loop decreases(1){break;}}",
        "fn f(){for i in 0..2 decreases(i){}}",
        "fn f(){while true decreases(1) decreases(2){break;}}",
    ] {
        verify(src, Some(E0102_UNEXPECTED_TOKEN), 200_000);
    }
}
#[test]
fn format_and_inspect() {
    let src = "fn f(inout x:u64){while x>0 invariant(true) decreases(x){x=x-1;}for i in 0..3{}}";
    let formatted = run("fmt", src, &["fmt"], "");
    assert!(
        formatted.contains("invariant (true) decreases (x)"),
        "{formatted}"
    );
    assert_eq!(
        formatted,
        silex_fmt::format_source(&formatted, FileId(0)).unwrap()
    );
    let json = run("inspect", src, &["inspect", "--json"], "");
    for s in [
        r#""schema_version":1"#,
        r#""loop_proofs":["#,
        r#""kind":"descent_proven""#,
        r#""kind":"bounded_range""#,
    ] {
        assert!(json.contains(s), "{json}");
    }
    assert!(!json.contains("termination"));
}
#[test]
fn codec_and_unrelated_index() {
    let build = ["build", "--release", "--emit=llvm-ir"];
    let codec = run(
        "codec",
        r"import core.codec {Reader,Writer};
fn read(inout r:Reader)->Result[[u8;8],u32]{(inout r).read_exact[8]()}
fn write(inout w:Writer,let b:[u8;8])->Result[(),u32]{(inout w).write_exact[8](b)}",
        &build,
        "",
    );
    // Arithmetic overflow checks also branch to the shared trap block.
    // Bounds checks use an unsigned index >= length comparison.
    let copies: Vec<_> = codec
        .split("define ")
        .filter(|f| f.contains("load i8,") && f.contains("store i8 "))
        .collect();
    assert_eq!(copies.len(), 2);
    for f in copies {
        assert!(!f.contains("icmp uge") && !f.contains("panic"), "{f}");
        let lines: Vec<_> = f.lines().collect();
        for (line, branch) in lines.iter().enumerate() {
            if branch.contains("br i1") && branch.contains("label %trap") {
                assert!(
                    lines[..line]
                        .iter()
                        .rev()
                        .take(6)
                        .any(|s| s.contains(".with.overflow.")),
                    "{branch}"
                );
            }
        }
    }
    let raw = run(
        "raw",
        "fn f(let buf:Slice[u8],let i:usize,inout x:u64){while x>0 decreases(x){buf[i];x=x-1;}}",
        &build,
        "",
    );
    assert!(
        raw.contains("icmp uge") && raw.contains("label %trap"),
        "{raw}"
    );
}

#[test]
fn relational_strides() {
    for src in [
        "fn f(let n:usize){var i:usize=0;while n-i>=8 invariant(i<=n) decreases(n-i){i=i+8;}}",
        "fn f(inout x:u64,let k:u64){while k>=1 && x>=k decreases(x){x=x-k;}}",
    ] {
        verify(src, None, 200_000);
    }
}
#[test]
fn unsafe_strides_and_back_edges() {
    for src in [
        "fn f(let n:usize){var i:usize=0;while i<n invariant(i<=n) decreases(n-i){i=i+8;}}",
        "fn f(inout x:u64,let k:u64){while x>=k decreases(x){x=x-k;}}",
        "fn f(inout x:u64,let k:u64){while k>=1 decreases(x){x=x-k;}}",
        "fn f(inout x:u64){while x>0 decreases(x){x=x-1;while true{x=x+1;break;}}}",
        "fn f(inout x:u64,let b:bool){while x>0 decreases(x){match b{true=>{continue;},false=>{x=x-1;},};}}",
        "struct C{x:u8} fn reset(inout v:u8){v=255;} fn f(inout c:C){while c.x>0 decreases(c.x){c.x=c.x-1;reset(inout c.x);}}",
    ] {
        verify(src, Some(E0707_DECREASES_DESCENT), 200_000);
    }
}
#[test]
fn usize32_descent() {
    let args = ["check", "--target", "riscv32imac-unknown-none-elf"];
    run(
        "fits32",
        "fn f(inout i:usize){while i<=4294967287 decreases(4294967295usize-i){i=i+8;}}",
        &args,
        "",
    );
    run(
        "overflow32",
        "fn f(inout i:usize){while i<=4294967288 decreases(4294967295usize-i){i=i+8;}}",
        &args,
        "E0707_DECREASES_DESCENT",
    );
    run(
        "underflow32",
        "fn f(inout x:usize){while x>0 decreases(x){x=x-8;}}",
        &args,
        "E0707_DECREASES_DESCENT",
    );
}
