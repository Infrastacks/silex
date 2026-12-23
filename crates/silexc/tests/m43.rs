#![forbid(unsafe_code)]
use std::{fs, process::Command};
fn run(name: &str, source: &str, args: &[&str], error: &str) -> String {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../target/m43-{name}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("m.sx"), format!("module m\n{source}")).unwrap();
    if name == "callback" {
        fs::write(
            dir.join("silex.toml"),
            r#"[package]
name = "m"
version = "0.1.0"
[policy]
capabilities = ["Unsafe"]
trusted_ffi_files = ["m.sx"]
[[ffi_imports]]
symbol = "host_cb"
caps = ["Unsafe"]
params = ["let u64@host"]
"#,
        )
        .unwrap();
    }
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
fn gcd() {
    run(
        "gcd",
        "fn gcd(let a:u64,let b:u64)->u64 decreases(b){if b==0u64{return a;} return gcd(b,a%b);}",
        &["check"],
        "",
    );
}

#[test]
fn algorithms_and_inspection() {
    let src = "fn bits(let x:u64)->u64 decreases(x){if x==0{return 0;}return 1+bits(x>>1);}
 fn digits(let x:u64)->u64 decreases(x){if x<10{return 1;}return 1+digits(x/10);}
 fn search(let b:Slice[u8],let key:u8,let lo:usize,let hi:usize)->bool decreases(hi-lo){
 if lo>=hi{return false;} let mid=lo+(hi-lo)/2;

 if b[mid]==key{return true;} if b[mid]>key{return search(b,key,lo,mid);}
 return search(b,key,mid+1,hi);}
 fn plain(){} fn idle(let n:u64) decreases(n){}";
    let json = run("inspect", src, &["inspect", "--json"], "");
    assert_eq!(
        json.matches("\"recursion_descent_proven\":true").count(),
        3,
        "{json}"
    );
    let idle = run(
        "idle",
        "fn plain(){} fn idle(let n:u64) decreases(n){} fn unmeasured(){unmeasured();}",
        &["inspect", "--json"],
        "",
    );
    assert!(!idle.contains("recursion_descent_proven"));
}
#[test]
fn paths() {
    for src in [
        "fn f(let x:u64,let k:u64) decreases(x) requires k>=2 {if x>0 {f(x/k,k);}}",
        "fn f(let x:u64,let k:u64) requires k>=1 requires k<64 decreases(x) {if x>0 {f(x>>k,k);}}",
        "fn f(let x:u64) decreases(x){if x>1 {if x==0 {f(x);}}}",
        "struct C{x:u8} impl C{fn f(let self) decreases(self.x){if self.x>0 {C{x:self.x-1}.f();}}}",
        "trait A{fn go(let self,let n:u64);} struct C{} impl A for C{fn go(let self,let n:u64) decreases(n){if n>0{self.go(n-1);}}}",
    ] {
        run("paths", src, &["check"], "");
    }
}
#[test]
fn descent_failures() {
    for src in [
        "fn f(let n:u64) decreases(n){f(n);}",
        "fn f(let n:u64)->u64 ensures result!=result decreases(n){f(n)}",
        "fn f(let n:u64) decreases(n){f(0u64-1u64);}",
        "fn f(let n:u64) decreases(n){f(n/2);}",
        "fn f(let lo:u64,let hi:u64) decreases(hi-lo){if hi>lo{f(hi,lo);}}",
        "fn f(let lo:u64,let hi:u64) decreases(hi-lo){f(lo,lo);}",
        "fn f(let n:u64) decreases(n){while n>0 {f(n);break;}}",
        "fn id(let x:u64)->u64{x} fn f(let n:u64)->u64 decreases(n){return id(f(n));}",
        "fn f(let n:u64,let b:bool) decreases(n){match b{true=>{f(n,b);},false=>{},};}",
        "fn f(let n:u64,let k:u64) decreases(n){if n>0{f(n/k,k);}}",
    ] {
        run(
            "fail",
            src,
            &["check", "--diag=json"],
            "E0707_DECREASES_DESCENT",
        );
    }
}
#[test]
fn unsupported() {
    for src in [
        "fn f(let n:u64) decreases(n){g(n);} fn g(let n:u64){h(n);} fn h(let n:u64){f(n);}",
        "fn f(let n:u64) decreases(n){g[u64](n);} fn g[T](let n:u64){f(n);}",
        "fn f(let n:u64) decreases(n){g(n);} fn g(let n:u64){f(n);}",
        "fn f[T](let n:u64) decreases(n){if n>0 {f[u8](n-1);}} fn g(){f[u32](5);}",
        "fn f[const N:usize](let n:u64) decreases(n){if n>0 {f[2](n-1);}} fn g(){f[3](5);}",
        "fn f[T](let n:u64,let v:T,let w:T) decreases(n){if n>0{f(n-1,w,w);}} fn g(let x:u64@enclave){f(5,x,0u64);}",
        "trait A{fn f(let self,let n:u64) decreases(n);}",
        r#"extern "C"{fn f(let n:u64) decreases(n);}"#,
        "kernel fn f(let n:u64) decreases(n){}",
    ] {
        run(
            "unsupported",
            src,
            &["check", "--diag=json"],
            "E0708_UNSUPPORTED_RECURSION_DESCENT",
        );
    }
}
#[test]
fn invalid_measures() {
    for src in [
        "fn f(let n:i64) decreases(n){}",
        "fn f(let n:u64@enclave) decreases(n){}",
        "fn f(let n:u64@dma_shared) decreases(n){}",
        "fn f(let n:u64@gpu) decreases(n){}",
        "fn f(copy n:u64) decreases(n){}",
        "fn f(let n:bool) decreases(n){}",
        "fn f(inout n:u64) decreases(n){}",
        "fn f(sink n:u64) decreases(n){}",
        "struct C{x:u64} fn f(inout n:C) decreases(n.x){}",
        "fn f(let n:u64) decreases(n-1){}",
        "fn f(let n:u64) decreases(n+1){}",
        "fn f() decreases(1u64){}",
        "const N:u64=1; fn f() decreases(N){}",
        "fn g()->u64{0} fn f() decreases(g()){}",
    ] {
        run(
            "invalid",
            src,
            &["check"],
            "E0703_REFINEMENT_INVALID_PREDICATE",
        );
    }
    for between in ["", "requires n>0"] {
        run(
            "duplicate",
            &format!("fn f(let n:u64) decreases(n) {between} decreases(n){{}}"),
            &["check", "--diag=json"],
            "E0102_UNEXPECTED_TOKEN",
        );
    }
}
#[test]
fn target_limits() {
    // On 32-bit targets hi+2 wraps to one, so the child upper bound is zero.
    let src = "fn f(let lo:usize,let hi:usize) decreases(hi-lo){if lo==1usize && hi==4294967295usize {f(lo,(hi+2usize)/2usize);}}";
    run("width", src, &["check"], "");
    run(
        "width32",
        src,
        &["check", "--target", "riscv32imac-unknown-none-elf"],
        "E0707_DECREASES_DESCENT",
    );
    for target in [
        "thumbv7em-none-eabihf",
        "aarch64-unknown-none-elf",
        "x86_64-unknown-none-elf",
        "riscv32imac-unknown-none-elf",
        "wasm32-unknown-unknown",
        "wasm32-wasip1",
    ] {
        run(
            "stack",
            "fn f(let n:u64) decreases(n){if n>0{f(n-1);}}",
            &["check", "--target", target],
            "E0606_STACK_BUDGET_EXCEEDED",
        );
    }
}
#[test]
fn formatting_and_traps() {
    let src =
        "fn f(let b:Slice[u8],let i:usize,let n:u64) decreases(n){b[i];if n>0{f(b,i+1,n-1);}}";
    let formatted = run("format", src, &["fmt"], "");
    assert!(formatted.contains("decreases (n)"), "{formatted}");
    assert_eq!(
        formatted,
        silex_fmt::format_source(&formatted, silex_diag::FileId(0)).unwrap()
    );
    let ir = run("traps", src, &["build", "--release", "--emit=llvm-ir"], "");
    let body = ir
        .split_once("define internal fastcc void @sx.0(")
        .unwrap()
        .1
        .split_once("\n}")
        .unwrap()
        .0;
    for check in [
        "icmp uge",
        "call { i64, i1 } @llvm.uadd.with.overflow.",
        "call { i64, i1 } @llvm.usub.with.overflow.",
    ] {
        let block = body
            .split_once(check)
            .unwrap_or_else(|| panic!("missing {check} in {body}"))
            .1;
        let branch = block
            .lines()
            .find(|line| line.trim_start().starts_with("br "))
            .unwrap();
        assert!(branch.contains(", label %trap,"), "{check}: {branch}");
    }
    assert_eq!(body.matches(", label %trap,").count(), 3, "{body}");
}

#[test]
fn ast_and_exhausted_budget() {
    let mut d = silex_diag::DiagBag::new();
    let module = silex_parser::parse_module(
        silex_diag::FileId(0),
        r#"module m
 export "C" fn idle(let n:u64) decreases(n){}
 fn f(let n:u64) decreases(n){if n>0{f(n-1);}}"#,
        &mut d,
    )
    .unwrap();
    let json = silex_ast::json::module_to_json(&module);
    assert_eq!(json.matches("\"decreases\":").count(), 2, "{json}");
    let p = silex_typeck::check_module(&module, &mut d).unwrap();
    assert!(silex_refine::verify_program_with_budget(&p, &mut d, 0).is_none());
    assert!(
        d.items()
            .iter()
            .any(|diag| diag.code == silex_diag::ErrorCode::E0701_REFINEMENT_TIMEOUT),
        "{:?}",
        d.items()
    );
}

#[test]
fn callback_reentry() {
    for body in [
        r#"export "C" fn f(let n:u64,let c:cap Unsafe) decreases(n){host_cb(n);}"#,
        r#"fn f(let n:u64,let c:cap Unsafe) decreases(n){host_cb(n);if n>0{f(n-1,c);}}
        export "C" fn entry(let n:u64,let c:cap Unsafe){f(n,c);}"#,
        "fn f(let n:u64,let c:cap Unsafe) decreases(n){g(n,c);} fn g(let n:u64,let c:cap Unsafe){host_cb(n);}",
    ] {
        let src = format!(r#"extern "C" cap(Unsafe){{fn host_cb(let n:u64);}} {body}"#);
        for args in [["check", "--diag=json"], ["inspect", "--json"]] {
            let output = run(
                "callback",
                &src,
                &args,
                "E0708_UNSUPPORTED_RECURSION_DESCENT",
            );
            assert!(!output.contains("recursion_descent_proven"), "{output}");
        }
    }
}

#[test]
fn measure_budget() {
    // A byte string exceeds the 65,536-node budget without deep parsing.
    let src = format!(
        r#"fn f[const N:usize](let n:u64) decreases(b"{}"){{}} fn g(){{f[1](5);}}"#,
        "a".repeat(65536)
    );
    run(
        "measure-budget",
        &src,
        &["check", "--diag=json"],
        "E0805_GENERIC_INSTANTIATION_LIMIT",
    );
}

#[test]
fn unreachable_recursion() {
    for body in [
        "return; f(n);",
        "if false {f(n);}",
        "if n>0 {if n==0 {f(n);}}",
    ] {
        let src = format!("fn f(let n:u64) decreases(n){{{body}}}");
        let json = run("dead", &src, &["inspect", "--json"], "");
        assert!(!json.contains("recursion_descent_proven"), "{src} {json}");
    }
}

#[test]
fn nested_recursion() {
    for expr in ["n>0 && f(n-1)", "n==0 || f(n-1)", "n==0 || id(f(n-1))"] {
        let src = format!(
            "fn id(let b:bool)->bool{{b}} fn f(let n:u64)->bool decreases(n){{return {expr};}}"
        );
        let json = run("nested", &src, &["inspect", "--json"], "");
        assert!(json.contains("\"recursion_descent_proven\":true"), "{json}");
    }
}
