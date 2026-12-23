#![forbid(unsafe_code)]
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

const BIN: &str = env!("CARGO_BIN_EXE_silexc");
const TARGETS: [&str; 2] = ["wasm32-unknown-unknown", "wasm32-wasip1"];
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn temp() -> Temp {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!(
            "silex-m23-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
    fs::create_dir_all(&p).unwrap();
    Temp(p)
}
use silex_codegen_mlir::wasm_verify::{Exports, verify_wasm_module};
const PURE: &str = r#"export "C" fn compute(let x:u32)->u32{x+1u32}"#;
fn build(src: &str, args: &[&str], path: Option<&std::path::Path>, error: Option<&str>) -> Temp {
    let d = temp();
    fs::write(d.0.join("m.sx"), format!("module m {src}")).unwrap();
    let mut cmd = Command::new(BIN);
    cmd.current_dir(&d.0)
        .env("TMPDIR", &d.0)
        .args(["build", "m.sx", "--diag=json"])
        .args(args);
    if let Some(p) = path {
        cmd.env("PATH", p);
    }
    let out = cmd.output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.status.success(),
        error.is_none(),
        "{src} {args:?} {text}"
    );
    if let Some(code) = error {
        assert!(text.contains(code), "{src} {text}");
        assert!(!d.0.join("m.wasm").exists());
    }
    d
}
#[test]
fn llvm_ir_wasm_profiles_and_core_imports() {
    let core = r#"import core.hash {Sha256,sha256_new};
import core.collections {SliceVec,slice_vec_push};
export "C" fn compute(let x:u32)->u32{
 let state:Sha256=sha256_new();
 var buf:[u32;2]=[0u32;2];var v=SliceVec[u32]{buf:buf[..],len:0usize};slice_vec_push[u32](inout v,x);
 x+1u32
}"#;
    for target in TARGETS {
        let layout = silex_ast::TargetLayout::from_triple(Some(target)).unwrap();
        assert!(
            layout.is_wasm()
                && layout.is_32bit()
                && !layout.is_bare_metal()
                && !layout.supports_atomic_u64()
        );
        assert_eq!(layout.default_max_stack_bytes(), Some(4096));
        for src in [
            PURE,
            core,
            r#"import core.hash {sha256}; export "C" fn compute(let s:Slice[u8])->u8{sha256(s)[0]}"#,
        ] {
            let d = build(
                src,
                &["--target", target, "--release", "--emit=llvm-ir"],
                None,
                None,
            );
            let ll = fs::read_to_string(d.0.join("m.ll")).unwrap();
            for item in [
                target,
                "e-m:e-p:32:32-p10:8:8-p20:8:8-i64:64-n32:64-S128-ni:1:10:20",
                r#""wasm-export-name"="compute""#,
                r#""target-cpu"="mvp" "target-features"="+bulk-memory""#,
            ] {
                assert!(ll.contains(item), "{item}");
            }
            assert!(!ll.contains("mfence") && !ll.contains("probe-stack"));
        }
    }
}
const UNSUPPORTED: &str = "E0604_UNSUPPORTED_TARGET";
const STACK: &str = "E0606_STACK_BUDGET_EXCEEDED";
#[test]
fn target_guards() {
    for target in TARGETS {
        for src in [
            "type Hidden = AtomicU32;",
            "struct Hidden{x:u8@dma_shared}",
            "enum Hidden{V(MmioRegion)}",
            "fn f(let x:u8@enclave){}",
            "fn f(let x:u8@dma_shared){}",
            "fn f(let x:u8@gpu){}",
            "kernel fn k(){}",
            "fn f(let r:MmioRegion){}",
            "fn f(){mmio_fence();}",
            "fn f(){dma_fence();}",
            "fn f(){dma_load_u32();}",
            "fn f(){dma_store_u32();}",
            "fn f(){atomic_load();}",
            "fn f(let x:AtomicU32){}",
            "fn f(let x:AtomicU64){}",
            "fn f(){let x=atomic_u32_new(0u32);}",
            "extern \"C\" {fn f();}",
            "fn f(let x:cap Net){}",
            "fn generic[T](let x:T){dma_fence();}",
            "trait A{fn f(let x:Self){mmio_fence();}}",
            "import core.sync {ring_new}; fn f(){let r=ring_new[u32,4](0u32);}",
            "import core.hash {sha256_enclave}; fn f(let b:Slice[u8]){sha256_enclave(b);}",
        ] {
            build(
                src,
                &["--target", target, "--emit=llvm-ir"],
                None,
                Some(UNSUPPORTED),
            );
        }
    }
    for arg in ["--emit=obj", "--emit=lib", "--dev"] {
        build(
            PURE,
            &["--target", TARGETS[1], arg],
            None,
            Some(UNSUPPORTED),
        );
    }
    build(PURE, &["--emit=wasm"], None, Some(UNSUPPORTED));
}
#[test]
fn stack_boundary_and_cycle() {
    for (src, limit, error) in [
        (PURE, "96", None),
        (PURE, "268435456", None),
        (PURE, "268435457", Some(STACK)),
        (PURE, "95", Some(STACK)),
        ("fn f(){f();}", "4096", Some(STACK)),
    ] {
        build(
            src,
            &[
                "--target",
                TARGETS[0],
                "--emit=llvm-ir",
                "--max-stack-bytes",
                limit,
            ],
            None,
            error,
        );
    }
}
#[test]
fn tool_gate_and_link() {
    let empty = temp();
    for target in TARGETS {
        build(
            PURE,
            &["--target", target, "--emit=llvm-ir", "--require-wasm-tools"],
            Some(&empty.0),
            Some(UNSUPPORTED),
        );
        build(
            PURE,
            &["--target", target],
            Some(&empty.0),
            Some(UNSUPPORTED),
        );
        if wasm_tools() {
            let d = build(
                PURE,
                &["--target", target, "--release", "--require-wasm-tools"],
                None,
                None,
            );
            assert!(
                d.0.join("m.h").exists()
                    && d.0.join("m.caps.json").exists()
                    && !d.0.join("m.o").exists()
            );
            verify_wasm_module(
                &fs::read(d.0.join("m.wasm")).unwrap(),
                &Exports::from([("compute".into(), (vec![127], vec![127]))]),
            )
            .unwrap();
            #[cfg(unix)]
            {
                let dest = d.0.join("m.wasm");
                fs::remove_file(&dest).unwrap();
                fs::write(d.0.join("sentinel"), "original").unwrap();
                std::os::unix::fs::symlink("sentinel", &dest).unwrap();
                let status = Command::new(BIN)
                    .current_dir(&d.0)
                    .args(["build", "m.sx", "--target", target])
                    .status()
                    .unwrap();
                assert!(status.success() && !dest.is_symlink());
                assert_eq!(
                    fs::read_to_string(d.0.join("sentinel")).unwrap(),
                    "original"
                );
                assert!(fs::read(dest).unwrap().starts_with(HEADER));
            }
            build(
                "fn f(){}",
                &["--target", target, "--emit=wasm"],
                None,
                Some(UNSUPPORTED),
            );
        }
    }
}
#[cfg(unix)]
#[test]
fn unverified_linker_bytes_are_never_published() {
    use std::os::unix::fs::PermissionsExt;
    let tools = temp();
    let imported_wasm = module(&[
        (1, &[1, 96, 1, 127, 1, 127]),
        (2, b"\x01\x03env\x01g\0\0"),
        (3, &[1, 0]),
        (7, b"\x01\x03add\0\x01"),
    ]);
    let mut octal = String::new();
    for b in imported_wasm {
        use std::fmt::Write;
        write!(octal, "\\{b:03o}").unwrap();
    }
    for (name, script) in [
        (
            "clang",
            "while IFS= read -r line || [ -n \"$line\" ]; do :; done\nprintf 'object'".to_string(),
        ),
        (
            "wasm-ld",
            format!("while [ \"$1\" != \"-o\" ]; do shift; done\nprintf '{octal}' > \"$2\""),
        ),
    ] {
        let p = tools.0.join(name);
        fs::write(&p, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    for (input, target) in [("m.sx", TARGETS[0]), (".", TARGETS[1])] {
        let d = temp();
        fs::write(d.0.join("m.sx"), format!("module m {PURE}")).unwrap();
        let run = |reason: &str| {
            let mut cmd = Command::new(BIN);
            cmd.current_dir(&d.0)
                .env("TMPDIR", &d.0)
                .env("PATH", &tools.0)
                .args([
                    "build",
                    input,
                    "--target",
                    target,
                    "--diag=json",
                    "--emit=header,caps,wasm",
                ]);
            if input == "." {
                cmd.args(["--name", "m"]);
            }
            let out = cmd.output().unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                !out.status.success() && text.contains(UNSUPPORTED) && text.contains(reason),
                "{text}"
            );
        };
        run("WASM imports are forbidden");
        assert_eq!(fs::read_dir(&d.0).unwrap().count(), 1);
        let files = ["m.h", "m.caps.json", "m.wasm"];
        for name in files {
            fs::write(d.0.join(name), name).unwrap();
        }
        run("WASM imports are forbidden");
        for name in files {
            assert_eq!(fs::read_to_string(d.0.join(name)).unwrap(), name);
        }
        assert_eq!(fs::read_dir(&d.0).unwrap().count(), 4);
        if input == "." {
            for name in files {
                fs::remove_file(d.0.join(name)).unwrap();
            }
            fs::write(
                tools.0.join("wasm-ld"),
                "#!/bin/sh\necho link-failure >&2\nexit 1\n",
            )
            .unwrap();
            run("link-failure");
            assert_eq!(fs::read_dir(&d.0).unwrap().count(), 1);
        }
    }
}

const HEADER: &[u8] = b"\0asm\x01\0\0\0";
fn module(sections: &[(u8, &[u8])]) -> Vec<u8> {
    let mut bytes = HEADER.to_vec();
    for &(id, payload) in sections {
        bytes.extend([id, u8::try_from(payload.len()).unwrap()]);
        bytes.extend(payload);
    }
    bytes
}
const TYPES: &[u8] = &[1, 96, 1, 127, 1, 126];
const FUNCS: &[u8] = &[1, 0];
const NAMES: &[u8] = b"\x02\x01f\0\0\x06memory\x02\0";
fn expected() -> Exports {
    Exports::from([("f".into(), (vec![127], vec![126]))])
}
#[test]
fn verifier_framing_and_order() {
    let sections: [(u8, &[u8]); 9] = [
        (1, TYPES),
        (2, &[0]),
        (3, FUNCS),
        (5, &[1, 0, 1]),
        (7, NAMES),
        (0, b"\x04noteabc"),
        (12, &[0]),
        (10, &[1, 4, 0, 66, 0, 11]),
        (11, &[0]),
    ];
    let valid = module(&sections);
    verify_wasm_module(&valid, &expected()).unwrap();
    let reject = |bytes: &[u8], reason: &str| {
        assert_eq!(verify_wasm_module(bytes, &expected()).unwrap_err(), reason);
    };
    for (suffix, reason) in [
        (&[0][..], "truncated WASM"),
        (&[13, 0], "unknown WASM section"),
        (&[0, 128, 128, 128, 128, 128, 0], "invalid u32 LEB128"),
        (&[0, 129, 128, 128, 128, 16, 0], "invalid u32 LEB128"),
        (&[0, 8, 7], "truncated WASM"),
        (&[0, 1, 2], "truncated WASM"),
        (&[0, 2, 1, 255], "invalid UTF-8 name"),
        (b"\0\x08\x07linking", "relocatable WASM object"),
        (b"\0\x0b\x0areloc.CODE", "relocatable WASM object"),
    ] {
        reject(&[valid.as_slice(), suffix].concat(), reason);
    }
    let mut start = sections.to_vec();
    start.insert(5, (8, &[0]));
    start.insert(6, (9, &[0]));
    reject(&module(&start), "WASM start section forbidden");
    for (pos, id, payload) in [(1, 2, &[0][..]), (2, 1, TYPES), (8, 12, &[0])] {
        let mut s = sections.to_vec();
        s.insert(pos, (id, payload));
        reject(&module(&s), "duplicate or unordered section");
    }
    for (index, payload, reason) in [
        (0, &[1, 96, 1, 128, 1, 126][..], "invalid value type"),
        (1, &[1], "WASM imports are forbidden"),
        (1, &[0, 0], "trailing section bytes"),
        (2, &[1, 1], "invalid type index"),
        (2, &[1, 0, 0], "trailing section bytes"),
        (3, &[1, 0, 129, 128, 4], "invalid WASM limits"),
        (3, &[1, 1, 1, 129, 128, 4], "invalid WASM limits"),
        (3, &[1, 1, 2, 1], "invalid WASM limits"),
        (4, b"\x01\x01f\0\x01", "invalid function index"),
        (4, b"\x01\x01f\x02\0", "unexpected non-function export"),
        (4, b"\x01\x01\xff\0\0", "invalid UTF-8 name"),
        (4, b"\x02\x01f\0\0\x01f\0\0", "duplicate export"),
        (6, &[1], "inconsistent code or data count"),
        (7, &[0], "inconsistent code or data count"),
        (7, &[1, 1, 0], "unterminated function body"),
        (8, &[1], "truncated WASM"),
    ] {
        let mut s = sections;
        s[index].1 = payload;
        reject(&module(&s), reason);
    }
    let mut ceiling = sections;
    ceiling[3].1 = &[1, 1, 128, 128, 4, 128, 128, 4];
    verify_wasm_module(&module(&ceiling), &expected()).unwrap();
    for index in [3, 6, 7, 8] {
        let mut bad = sections;
        bad[index].1 = &[128, 128, 128, 128, 16];
        reject(&module(&bad), "invalid u32 LEB128");
    }
    reject(&module(&sections[..6]), "inconsistent code or data count");
    let mut swapped = sections;
    swapped.swap(6, 7);
    reject(&module(&swapped), "duplicate or unordered section");
    reject(&valid[..valid.len() - 1], "truncated WASM");
}
#[test]
fn verifier_requires_declared_abi() {
    let bytes = module(&[
        (1, TYPES),
        (3, FUNCS),
        (5, &[1, 0, 1]),
        (7, NAMES),
        (10, &[1, 4, 0, 66, 0, 11]),
    ]);
    verify_wasm_module(&bytes, &expected()).unwrap();
    assert_eq!(
        verify_wasm_module(HEADER, &Exports::new()).unwrap_err(),
        "WASM requires an export C function"
    );
    assert_eq!(
        verify_wasm_module(HEADER, &expected()).unwrap_err(),
        "missing function export"
    );
    for (name, reason) in [
        ("missing", "missing function export"),
        ("memory", "unexpected non-function export"),
        ("f", "unexpected export or signature mismatch"),
    ] {
        let mut abi = expected();
        abi.insert(name.into(), (vec![], vec![]));
        assert_eq!(verify_wasm_module(&bytes, &abi).unwrap_err(), reason);
    }
}

#[test]
fn lowered_ir_and_dev_backend_guards() {
    use silex_diag::{DiagBag, ErrorCode, FileId};
    use silex_ir::{IrInst, Linkage, MemorySpace, verify_ir, verify_stack_budget};
    let mut d = DiagBag::new();
    let module =
        silex_parser::parse_module(FileId(0), &format!("module m {PURE}"), &mut d).unwrap();
    let layout = silex_ast::TargetLayout::from_triple(Some(TARGETS[0])).unwrap();
    let p = silex_typeck::check_module_for_target(&module, layout, &mut d).unwrap();
    let ir = silex_ir::lower_program(&p, &mut d).unwrap();
    assert!(silex_ir::check_target(&p, Some(layout.triple), true, &mut d).is_none());
    assert_eq!(d.items()[0].code, ErrorCode::E0604_UNSUPPORTED_TARGET);
    let reject = |ir: &silex_ir::IrProgram| {
        assert!(verify_ir(ir).unwrap_err().join("").contains(UNSUPPORTED));
    };
    let unbounded = |ir: &silex_ir::IrProgram| {
        let mut errors = DiagBag::new();
        assert!(verify_stack_budget(ir, None, &mut errors).is_none());
        assert_eq!(
            errors.items()[0].code,
            ErrorCode::E0606_STACK_BUDGET_EXCEEDED
        );
    };
    let mut external = ir.clone();
    external.functions[0].linkage = Linkage::ExternC;
    reject(&external);
    unbounded(&external);
    let mut bad = ir.clone();
    bad.functions[0].params[0].space = MemorySpace::Enclave;
    reject(&bad);
    let mut bad = ir;
    let inst = &mut bad.functions[0].blocks[0].insts[0];
    inst.kind = IrInst::MmioFence;
    reject(&bad);
    bad.functions[0].blocks[0].insts[0].kind = IrInst::Call(usize::MAX, vec![]);
    unbounded(&bad);
}

#[test]
fn package_checks_dependencies_and_combines_exports() {
    let d = temp();
    let helper = d.0.join("a.sx");
    fs::write(
        &helper,
        "module a pub fn helper(let x:u64)->u64{x} fn hidden(){dma_fence();}",
    )
    .unwrap();
    fs::write(
        d.0.join("b.sx"),
        r#"module b import a {helper}; export "C" fn answer(let x:u64)->u64{helper(x)}"#,
    )
    .unwrap();
    fs::write(
        d.0.join("c.sx"),
        r#"module c export "C" fn narrow(let x:u8)->u8{x}"#,
    )
    .unwrap();
    let run = |emit: &str| {
        Command::new(BIN)
            .current_dir(&d.0)
            .env("TMPDIR", &d.0)
            .args(["build", ".", "--target", TARGETS[1], "--name", "demo", emit])
            .output()
            .unwrap()
    };
    let bad = run("--emit=llvm-ir");
    assert!(!bad.status.success() && String::from_utf8_lossy(&bad.stderr).contains(UNSUPPORTED));
    fs::write(helper, "module a pub fn helper(let x:u64)->u64{x}").unwrap();
    assert!(run("--emit=llvm-ir").status.success());
    if wasm_tools() {
        let out = run("--emit=wasm");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let abi = Exports::from([
            ("answer".into(), (vec![126], vec![126])),
            ("narrow".into(), (vec![127], vec![127])),
        ]);
        verify_wasm_module(&fs::read(d.0.join("demo.wasm")).unwrap(), &abi).unwrap();
    }
}

fn wasm_tools() -> bool {
    let required = std::env::var("SILEX_REQUIRE_WASM_TOOLS").as_deref() == Ok("1");
    for tool in ["clang", "wasm-ld"] {
        if !Command::new(tool)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            assert!(!required, "SILEX_REQUIRE_WASM_TOOLS=1 requires {tool}");
            return false;
        }
    }
    true
}

#[test]
fn checked_products() {
    let src = r#"export "C" fn unsigned_product(let a:u64,let b:u64)->u64{a*b}
    export "C" fn signed_product(let a:i64,let b:i64)->i64{a*b}
    export "C" fn const_u64(let n:u64)->u64{10u64*n}
    export "C" fn const_i64(let n:i64)->i64{10i64*n}
    export "C" fn guarded_u64(let a:u64,let b:u64)->u64{if a!=0u64{a*b}else{0u64}}
    export "C" fn guarded_i64(let a:i64,let b:i64)->i64{if a>0i64{a*b}else{0i64}}"#;
    for target in TARGETS {
        let link = wasm_tools();
        let emit = if link {
            "--emit=wasm,llvm-ir"
        } else {
            "--emit=llvm-ir"
        };
        let d = build(
            src,
            &["--target", target, emit, "--max-stack-bytes", "70001"],
            None,
            None,
        );
        let ll = fs::read_to_string(d.0.join("m.ll")).unwrap();
        for bad in [
            "@llvm.umul.with.overflow.i64",
            "@llvm.smul.with.overflow.i64",
            "__multi3",
        ] {
            assert!(!ll.contains(bad), "{bad}");
        }
        // Verify clang -O3 lowers all shapes (including constant-first and guarded-non-zero)
        // to WASM assembly with zero __multi3 libcalls even on hosts without wasm-ld.
        let asm = Command::new("clang")
            .args([
                "-target",
                target,
                "-O3",
                "-ffreestanding",
                "-mcpu=mvp",
                "-mbulk-memory",
                "-S",
                "-o",
                "-",
            ])
            .arg(d.0.join("m.ll"))
            .output()
            .unwrap();
        assert!(
            asm.status.success(),
            "clang -O3 -S failed: {}",
            String::from_utf8_lossy(&asm.stderr)
        );
        let asm_text = String::from_utf8_lossy(&asm.stdout);
        assert!(
            !asm_text.contains("__multi3"),
            "clang -O3 synthesized __multi3:\n{asm_text}"
        );
        if link
            && Command::new("node")
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        {
            let status = Command::new("node").current_dir(&d.0).args(["-e",r"
const mod = new WebAssembly.Module(require('fs').readFileSync('m.wasm'));
const {unsigned_product:u,signed_product:s,const_u64:cu,const_i64:ci,guarded_u64:gu,guarded_i64:gi} = new WebAssembly.Instance(mod).exports;
const min = -(1n<<63n), max = -min-1n;
if (cu(7n) !== 70n || ci(-7n) !== -70n || gu(6n, 7n) !== 42n || gi(6n, -7n) !== -42n) throw Error('shapes');
for (const a of [min,min+1n,-3n,-2n,-1n,0n,1n,2n,3n,max])
for (const b of [min,-3n,-2n,-1n,0n,1n,2n,3n,max])
for (const fn of [u,s]) {
    const product = fn===s ? a*b : BigInt.asUintN(64,a)*BigInt.asUintN(64,b);
    const fits = (fn===s ? BigInt.asIntN : BigInt.asUintN)(64,product)===product;
    let value;
    try { value=fn(a,b); } catch(e) {
        if (fits || !(e instanceof WebAssembly.RuntimeError) || !/unreachable/.test(e.message)) throw e;
        continue;
    }
    if (!fits || value!==BigInt.asIntN(64,product)) throw Error([a,b,value,product]);
}" ]).status().unwrap();
            assert!(status.success());
        }
    }
}

#[test]
fn wasm_names_and_types() {
    for target in TARGETS {
        let args = ["--target", target, "--emit=llvm-ir"];
        for name in ["_start", "_initialize", "memory"] {
            build(
                &format!(r#"export "C" fn {name}(){{}}"#),
                &args,
                None,
                Some(UNSUPPORTED),
            );
        }
        build(
            r#"struct DmaStats{count:u32}
        fn declassify(let x:u32)->u32{x}
        export "C" fn compute(let x:u32)->u32{let mmio_read_count=DmaStats{count:x};declassify(mmio_read_count.count)}"#,
            &args,
            None,
            None,
        );
    }
}

#[test]
fn wasm_diagnostics_point_to_restricted_nodes() {
    use silex_diag::{DiagBag, ErrorCode, FileId};
    let layout = silex_ast::TargetLayout::from_triple(Some(TARGETS[1])).unwrap();
    for (src, node) in [
        ("module m fn f[T](){dma_fence();}", "dma_fence"),
        ("module m struct S{x:AtomicU32}", "AtomicU32"),
        (r#"module m export "C" fn memory(){}"#, "memory"),
    ] {
        let mut d = DiagBag::new();
        let module = silex_parser::parse_module(FileId(0), src, &mut d).unwrap();
        assert!(silex_typeck::check_module_for_target(&module, layout, &mut d).is_none());
        let diag = &d.items()[0];
        assert_eq!(diag.code, ErrorCode::E0604_UNSUPPORTED_TARGET);
        assert_eq!(&src[diag.span.start as usize..diag.span.end as usize], node);
    }
}
