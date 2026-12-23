#![forbid(unsafe_code)]
use silex_diag::{
    DiagBag,
    ErrorCode::{self, *},
    FileId,
};
use silex_typeck::{BuildPolicy, TypedProgram, manifest::FfiImportPolicy};
use std::{fs, process::Command};

fn typed(src: &str, d: &mut DiagBag) -> Option<TypedProgram> {
    let m = silex_parser::parse_module(FileId(0), &format!("module m {src}"), d)?;
    let mut policy = BuildPolicy::default();
    if src.contains("extern") {
        let cap = silex_ast::CapKind::Crypto;
        policy.capabilities.insert(cap.clone());
        policy.trusted_ffi_files.insert("m.sx".into());
        policy.ffi_imports.push(FfiImportPolicy {
            symbol: "change".into(),
            caps: vec![cap],
            params: vec!["inout usize@host".into()],
            ret: None,
        });
    }
    silex_typeck::check_module_with_policy(&m, Some("m.sx".into()), policy, d)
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
#[test]
fn cross_parameter_bounds() {
    llvm(
        "fn read(let buf:Slice[u8],let i:usize)->u8 requires i<buf.len {buf[i]}",
        1,
    );
    for (guard, n) in [("off<=buf.len && 4<=buf.len-off", 1), ("off+4<=buf.len", 0)] {
        llvm(
            &format!(
                "fn read(let buf:Slice[u8],let off:usize) requires {guard} {{let part=buf[off..off+4];}}"
            ),
            n,
        );
    }
    llvm(
        "const WIDTH:usize=4usize; fn read(let buf:Slice[u8],let off:usize) requires off<=buf.len requires WIDTH<=buf.len-off {buf[off];buf[off+1];buf[off+2];buf[off+3];}",
        4,
    );
    llvm(
        "fn size(let buf:Slice[u8])->usize ensures result<=buf.len {buf.len} fn read(let buf:Slice[u8]){let end=size(buf);let part=buf[0..end];}",
        1,
    );
}
#[test]
fn mutations() {
    llvm(
        "fn f(let buf:Slice[u8],inout i:usize) requires i<buf.len {i=buf.len;buf[i];}",
        0,
    );
    llvm(
        "fn change(inout i:usize){i=99;} fn f(let buf:Slice[u8],inout i:usize) requires i<buf.len {change(inout i);buf[i];}",
        0,
    );
    llvm(
        r#"extern "C" cap(Crypto){fn change(inout i:usize) requires i<10;} fn f(let c:cap Crypto,let buf:Slice[u8],inout i:usize) requires i<buf.len requires i<10 {change(inout i);buf[i];}"#,
        0,
    );
    llvm(
        "fn touch(inout buf:MutSlice[u8]){} fn f(inout buf:MutSlice[u8],let i:usize) requires i<buf.len {touch(inout buf);buf[i]=0u8;}",
        1,
    );
}
#[test]
fn invalid_predicates() {
    for src in [
        "fn f(let result:usize) ensures true {}",
        "trait A{fn f(let x:Self,let result:usize) ensures true;}",
        "fn f(sink i:usize) requires i==0 {}",
        "fn f(sink i:usize) ensures i==0 {}",
        "fn f() ensures result==0 {}",
        "fn f(let i:usize) requires i {}",
        "fn f(let i:usize) requires i*i>0 {}",
        "fn f(let i:usize) requires i/2>0 {}",
        "fn f() requires result==0 {}",
    ] {
        reject(src, E0703_REFINEMENT_INVALID_PREDICATE);
    }
}
#[test]
fn boundaries() {
    for src in [
        r#"export "C" fn f() requires true {}"#,
        r#"extern "C" {fn f() ensures true;}"#,
        "kernel fn k() requires true {}",
        "kernel fn k() ensures true {}",
        "fn f()->! ensures true {loop{}}",
    ] {
        reject(src, E0704_CONTRACT_BOUNDARY_FORBIDDEN);
    }
    for src in [
        r#"extern "C"{fn f()->usize where self>0;}"#,
        "type N=usize where self>0;type A=N;kernel fn k(let i:A){}",
        r#"type N=usize where self>0;type A=N;extern "C"{fn f()->A;}"#,
    ] {
        reject(src, E0601_ABI_FORBIDDEN_TYPE);
    }
}
#[test]
fn obligations() {
    for src in [
        "fn g(let x:usize) requires x>0 {} fn f(){g(0usize);}",
        "fn g[T](let x:T,let i:usize) requires i>0 {} fn f(){g(1u8,0usize);}",
        "fn f()->usize ensures result>0 {0}",
        "fn f()->usize where self>0 ensures true {0}",
        "fn f(let x:bool)->usize ensures result>0 {if x{0usize}else{1usize}}",
        "fn f(let b:bool)->usize ensures result>0 {if b{return 0;} 1}",
        "fn f() ensures false {return;}",
        r#"export "C" fn f()->u8 ensures result==0 {1u8}"#,
        r#"extern "C" cap(Crypto){fn change(inout i:usize) requires i<10;} fn f(let c:cap Crypto){var i:usize=10;change(inout i);}"#,
        "trait A{fn f(let x:Self)->usize ensures result>0 {0}} struct X{} impl A for X{}",
    ] {
        reject(src, E0702_REFINEMENT_UNPROVEN);
    }
}
const TRAIT: &str = "trait A{const N:usize;fn f(let x:Self,let i:usize)->usize requires i<Self::N ensures result==i {i}} struct X{} impl A for X{const N:usize=4usize;}";
#[test]
fn traits() {
    reject(
        &format!("{TRAIT} fn bad(){{X::f(X{{}},4usize);}}"),
        E0702_REFINEMENT_UNPROVEN,
    );
    for (op, ok) in [("<", true), ("<=", false)] {
        let src=TRAIT.replace("4usize;}",&format!("4usize; fn f(let y:Self,let j:usize)->usize requires j{op}4usize ensures result==j {{j}}}}"));
        if ok {
            let mut d = DiagBag::new();
            assert!(typed(&src, &mut d).is_some(), "{:?}", d.items());
        } else {
            reject(&src, E0228_TRAIT_CONTRACT_MISMATCH);
        }
    }
}
#[test]
fn execute_and_format() {
    let dir = std::env::temp_dir().join(format!("silex-m27-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let src = format!(
        r#"module m {TRAIT}
 fn a(let n:usize)->usize where self==0 requires n<=5 ensures result==0 {{if n==0{{0usize}}else{{b(n-1)}}}}
 fn b(let n:usize)->usize requires n<=5 ensures result==0 {{if n==0{{return 0;}} a(n-1)}}
 fn requires(let ensures:bool)->bool ensures result==ensures {{let requires=ensures;requires}}
 test "contract"{{if a(4usize)!=0 || X::f(X{{}},3usize)!=3 || !requires(true){{trap();}}}}"#
    );
    fs::write(dir.join("m.sx"), src).unwrap();
    for args in [
        &["fmt", "m.sx"][..],
        &["fmt", "--check", "m.sx"],
        &["test", "m.sx"],
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_recursive_group_publishes_nothing() {
    let dir = std::env::temp_dir().join(format!("silex-m27-fail-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("m.sx"),
        r#"module m
 fn a(let stop:bool)->usize ensures result==0 {b(stop)}
 fn b(let stop:bool)->usize ensures result==0 {if stop{return 1;} a(true)}
 export "C" fn run()->usize {a(true)}"#,
    )
    .unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&dir)
        .args(["build", "m.sx", "--diag=json"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("E0702_REFINEMENT_UNPROVEN")
            || String::from_utf8_lossy(&o.stderr).contains("E0702_REFINEMENT_UNPROVEN"),
        "{o:?}"
    );
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn generic_impl_contracts() {
    let mut d = DiagBag::new();
    let src = "trait Get[T]{fn get(let b:Self,let x:T)->T ensures result==x;}
    struct B[T]{v:T} impl[T] Get[T] for B[T]{fn get(let b:Self,let y:T)->T ensures result==y {y}}
    fn run()->u8 ensures result==2 {B[u8]::get(B{v:1u8},2u8)}";
    let p = typed(src, &mut d).unwrap_or_else(|| panic!("{:?}", d.items()));
    assert!(
        silex_refine::verify_program(&p, &mut d).is_some(),
        "{:?}",
        d.items()
    );
}

#[test]
fn generic_associated_contracts() {
    let src = "trait Limits{const N:usize;const M:usize;}
    trait Get[T]{fn get(let b:Self,let i:usize) requires i<0;}
    struct B[T]{v:T} impl[T:Limits] Get[T] for B[T]{fn get(let b:Self,let j:usize) requires j<T::N {}}";
    reject(src, E0228_TRAIT_CONTRACT_MISMATCH);
    reject(
        &src.replace("j<T::N", "j<T::M"),
        E0228_TRAIT_CONTRACT_MISMATCH,
    );
}

#[test]
fn nested_try_boundary() {
    for body in ["{let x=g()?;}", "while b {let x=g()?;}"] {
        let src = format!(
            "fn g()->Result[u8,AllocErr]{{Result::Ok(1u8)}} fn f(let b:bool)->Result[u8,AllocErr] ensures true {{{body};Result::Ok(1u8)}}"
        );
        let mut d = DiagBag::new();
        let p = typed(&src, &mut d).unwrap();
        assert!(
            silex_refine::verify_program(&p, &mut d).is_some(),
            "{:?}",
            d.items()
        );
    }
}

#[test]
fn contract_spacing() {
    let out = silex_fmt::format_source(
        "module m fn f(let n:i32) requires -1 < n ensures (n> -2) {requires(n);ensures(n);}",
        FileId(0),
    )
    .unwrap();
    for part in [
        "requires -1 < n",
        "ensures (n > -2)",
        "requires(n)",
        "ensures(n)",
    ] {
        assert!(out.contains(part), "{out}");
    }
}
