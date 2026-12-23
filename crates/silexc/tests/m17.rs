#![forbid(unsafe_code)]
use std::{fs, io::Write, process::Command};
const ARM: &str = "thumbv7em-none-eabihf";
const RV: &str = "riscv32imac-unknown-none-elf";
fn run(src: &str, cmd: &str, target: &str, args: &[&str], error: Option<&str>) {
    let dir = std::env::temp_dir().join(format!(
        "m17-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    fs::create_dir_all(&dir).unwrap();
    if src.contains("cap Unsafe") {
        fs::write(
            dir.join("silex.toml"),
            "[policy]\ncapabilities=[\"Unsafe\"]\n",
        )
        .unwrap();
    }
    fs::write(dir.join("m.sx"), format!("module m {src}")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&dir)
        .args([cmd, "m.sx", "--diag=json", "--target", target])
        .args(args)
        .output()
        .unwrap();
    let msg = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.success(), error.is_none(), "{src}: {msg}");
    if let Some(e) = error {
        assert!(msg.contains(e), "{msg}");
    }
    if error.is_none() && cmd == "build" {
        let ll = fs::read_to_string(dir.join("m.ll")).unwrap();
        let ml = fs::read_to_string(dir.join("m.mlir")).unwrap();
        if target == HOST {
            assert!(ll.contains("\"probe-stack\"=\"inline-asm\"") && ml.contains("probe-stack"));
        } else if src.contains("ct_select") {
            assert!(ll.contains(r#"target triple = "riscv32-unknown-none-elf""#));
            assert!(ll.contains(r#"!"target-abi", !"ilp32""#));
            for line in ll.lines().filter(|l| l.starts_with("define ")) {
                assert!(line.contains(r#""target-features"="+m,+a,+c""#), "{line}");
            }
        } else {
            for text in [&ll, &ml] {
                assert!(
                    text.contains(if target == RV {
                        "riscv32-unknown-none-elf"
                    } else {
                        target
                    }) && text.contains("p:32:32")
                        && !text.contains("__atomic_")
                        && !text.contains("probe-stack"),
                    "{text}"
                );
            }
            assert!(
                ll.contains("inttoptr i32")
                    && ll.contains("ptrtoint ptr")
                    && !ll.contains("inttoptr i64")
                    && ll.contains("load atomic i32")
            );
            assert!(ml.contains(" : i32 to !llvm.ptr") && !ml.contains(" : i64 to !llvm.ptr"));
            if args.iter().any(|arg| arg.contains("obj")) {
                let obj = fs::read(dir.join("m.o")).unwrap();
                assert!(obj.starts_with(b"\x7fELF\x01\x01"));
                assert!(!obj.windows(9).any(|s| s == b"__atomic_"));
                let archive = fs::read(dir.join("libm.a")).unwrap();
                assert!(
                    archive.starts_with(b"!<arch>\n")
                        && archive.windows(obj.len()).any(|s| s == obj)
                );
            }
        }
    }
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn targets() {
    for t in [ARM, RV] {
        run("fn f()->usize { 4294967295usize }", "check", t, &[], None);
    }
}
use silex_ast::{IntPrim, PrimType, TargetLayout};
use silex_diag::{DiagBag, ErrorCode, FileId};
use silex_typeck::{
    TypedProgram,
    types::{ConstVal, Ty},
};
const HOST: &str = silex_ir::HOST;
fn typed(src: &str, t: &str) -> TypedProgram {
    let mut d = DiagBag::new();
    let m = silex_parser::parse_module(FileId(0), &format!("module m {src}"), &mut d)
        .unwrap_or_else(|| panic!("{:?}", d.items()));
    silex_typeck::check_module_for_target(&m, TargetLayout::from_triple(Some(t)).unwrap(), &mut d)
        .unwrap_or_else(|| panic!("{:?}", d.items()))
}
#[test]
fn layout_parity() {
    for t in [HOST, ARM, RV] {
        let p = typed(
            "@repr(C) struct R{pub tag:usize,pub n:usize,pub delta:isize}
 @repr(C) @align(16) struct Aligned{pub r:R}
 const A:usize=size_of[R]();const B:usize=align_of[R]();
 const C:usize=size_of[Aligned]();const D:usize=align_of[Aligned]();
 const E:usize=size_of[Slice[u8]]();const F:usize=align_of[MutSlice[u8]]();
 const G:usize=size_of[usize]();const H:usize=size_of[isize]();",
            t,
        );
        let sizes = p
            .consts
            .iter()
            .map(|c| match c.value {
                ConstVal::Int { bits, .. } => bits,
                _ => panic!(),
            })
            .collect::<Vec<_>>();
        let w = if t == HOST { 8 } else { 4 };
        assert_eq!(sizes, [3 * w, w, 4 * w, 16, 2 * w, w, w, w]);
        let layout = p.target_layout;
        let int = |i| silex_typeck::refinement::domain(&Ty::Prim(PrimType::Int(i)), layout);
        let n = 1i128 << (w * 8);
        assert_eq!(int(IntPrim::Isize), (-n / 2, n / 2 - 1));
        assert_eq!(int(IntPrim::Usize), (0, n - 1));
        for (ty, size, align) in [
            (Ty::Arena { capacity: 64 }, 64 + 16, 16),
            (Ty::MmioRegion, 4 * w, w),
        ] {
            let l = silex_ir::layout(&p, &ty).unwrap();
            assert_eq!((u128::from(l.size), u128::from(l.align)), (size, align));
        }
        let c=format!("typedef __SIZE_TYPE__ U;typedef __PTRDIFF_TYPE__ I;
 typedef struct {{U tag;U n;I delta;}} R;
 typedef struct __attribute__((aligned(16))) {{R r;}} A;
 typedef struct {{void *p;U n;}} S;
 _Static_assert(sizeof(R)=={} && _Alignof(R)=={} && sizeof(A)=={} && _Alignof(A)=={} && sizeof(S)=={} && _Alignof(S)=={} && sizeof(U)=={} && sizeof(I)=={},\"layout\");",sizes[0],sizes[1],sizes[2],sizes[3],sizes[4],sizes[5],sizes[6],sizes[7]);
        let mut clang = Command::new("clang");
        if t == RV {
            clang.args(["--target=riscv32-unknown-none-elf", "-march=rv32imac"]);
        } else {
            clang.arg(format!("--target={t}"));
        }
        let mut child = clang
            .args(["-ffreestanding", "-x", "c", "-fsyntax-only", "-"])
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(c.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() || t == RV && err.contains("unknown target triple"),
            "{err}"
        );
    }
}
#[test]
fn bounds_and_codecs() {
    for t in [HOST, ARM, RV] {
        let small = t != HOST;
        run(
            "fn f(let x:isize)->i64{x}",
            "check",
            t,
            &[],
            Some("TYPE_MISMATCH"),
        );
        run(
            "fn f(){let x=to_le_bytes_usize(1usize);}",
            "check",
            t,
            &[],
            Some("E0"),
        );
        run(
            "fn f(){let x=to_le_bytes_u32(1u32);let y=to_le_bytes_u64(1u64);}",
            "check",
            t,
            &[],
            None,
        );
        run(
            "fn f()->isize{-2147483648isize} fn g()->isize{2147483647isize}",
            "check",
            t,
            &[],
            None,
        );
        for src in [
            "fn f()->usize{4294967296usize}",
            "fn f()->isize{2147483648isize}",
            "fn f()->isize{-2147483649isize}",
            "fn n[const N:usize]()->usize{N} fn f()->usize{n[4294967296]()}",
            "const N:usize=4294967295usize+1usize;",
            "const N:usize=1usize<<32usize;",
            "const N:usize=size_of[[u8;2147483648]]();",
        ] {
            run(src, "check", t, &[], small.then_some("E0"));
        }
        run(
            "fn n[const N:usize]()->usize{N} fn f()->usize{n[4294967295]()}",
            "check",
            t,
            &[],
            None,
        );
        for (size, off) in [
            (4_294_967_295_u64, 4_294_967_295_u64),
            (4_294_967_296, 0),
            (8, 4_294_967_296),
        ] {
            let src = format!(
                "fn f(let u:cap Unsafe)->u32{{let r=mmio_region(8u64,{size}u64,ReadOnly,u32);mmio_read_u32(r,{off}u64)}}"
            );
            run(
                &src,
                "check",
                t,
                &[],
                (small && size.max(off) > u64::from(u32::MAX)).then_some("E0202"),
            );
        }
    }
}
const SAMPLE: &str = r#"export "C" fn first(let s:Slice[u8])->u8{s[0]}
export "C" fn count()->u32{let a=atomic_u32_new(1u32);atomic_load(a,Acquire)}
export "C" fn read(let s:Slice[u64])->u64{s[0]}
export "C" fn arena()->u64{
 var a:Arena[32]=Arena::new();
 let r:Result[MutSlice[u64],AllocErr]=arena_alloc(inout a,1);
 match r {Err(_)=>0u64,Ok(b)=>{b[0]=42u64;read(b[..])}}
}"#;
#[test]
fn emission_and_gates() {
    for t in [ARM, RV] {
        run(
            SAMPLE,
            "build",
            t,
            &[
                "--release",
                "--freestanding",
                if t == ARM
                    || Command::new("clang")
                        .args([
                            "--target=riscv32-unknown-none-elf",
                            "-march=rv32imac",
                            "-ffreestanding",
                            "-c",
                            "-x",
                            "c",
                            "/dev/null",
                            "-o",
                            "-",
                        ])
                        .output()
                        .unwrap()
                        .status
                        .success()
                {
                    "--emit=obj,lib,llvm-ir,mlir"
                } else {
                    "--emit=llvm-ir,mlir"
                },
            ],
            None,
        );
        for arg in ["--dev", "--release"] {
            run(
                "fn f(){}",
                "build",
                t,
                &[arg],
                Some("E0604_UNSUPPORTED_TARGET"),
            );
        }
        for src in [
            "fn f(){let a=atomic_u64_new(1u64);}",
            "fn f(let a:AtomicU64){}",
        ] {
            run(src, "check", t, &[], Some("E0604_UNSUPPORTED_TARGET"));
        }
    }
}
#[test]
fn mismatches() {
    let mut d = DiagBag::new();
    let mut p = typed(SAMPLE, ARM);
    let mut ir = silex_ir::lower_program(&p, &mut d).unwrap();
    assert!(
        silex_codegen_mlir::emit_llvm_ir(&ir, Some(RV))
            .unwrap_err()
            .contains("E0604")
    );
    let mut bad = ir.clone();
    let load = bad
        .functions
        .iter_mut()
        .flat_map(|f| &mut f.blocks)
        .flat_map(|b| &mut b.insts)
        .find(|i| matches!(i.kind, silex_ir::IrInst::AtomicLoad(..)))
        .unwrap();
    load.outputs[0].ty = silex_ir::I64;
    assert!(silex_ir::verify_ir(&bad).unwrap_err()[0].contains("E0604"));
    let opts = silex_codegen_cranelift::CodegenOptions {
        target_triple: Some(ARM.into()),
        ..silex_codegen_cranelift::CodegenOptions::default()
    };
    assert!(silex_codegen_cranelift::emit_all(&p, &opts, &mut d).is_none());
    assert_eq!(d.items()[0].code, ErrorCode::E0604_UNSUPPORTED_TARGET);
    let mut d = DiagBag::new();
    ir.target_layout = TargetLayout::from_triple(Some(RV)).unwrap();
    assert!(silex_ir::verify_ir(&ir).unwrap_err()[0].contains("E0604"));
    assert!(
        silex_codegen_mlir::emit_all_release(
            &p,
            &silex_codegen_mlir::ReleaseCodegenOptions::default(),
            &mut d
        )
        .is_none()
    );
    assert_eq!(d.items()[0].code, ErrorCode::E0604_UNSUPPORTED_TARGET);
    let mut d = DiagBag::new();
    p.target_layout = TargetLayout::host();
    assert!(silex_ir::lower_program(&p, &mut d).is_none());
    assert_eq!(d.items()[0].code, ErrorCode::E0604_UNSUPPORTED_TARGET);
}
#[test]
fn stack() {
    let chain = "fn a(){var x:Arena[1600]=Arena::new();b();} fn b(){var y:Arena[1600]=Arena::new();c();} fn c(){var z:Arena[1600]=Arena::new();}";
    for t in [ARM, RV, HOST] {
        let err = Some("E0606_STACK_BUDGET_EXCEEDED");
        let args = if t == HOST {
            &["--max-stack-bytes=4096"][..]
        } else {
            &[]
        };
        for src in [
            "fn f(){f();}",
            "fn a(){b();}fn b(){a();}",
            "fn f(){var a:Arena[4100]=Arena::new();}",
            chain,
        ] {
            run(src, "check", t, args, err);
        }
        run(chain, "check", t, &["--max-stack-bytes", "6000"], None);
        for n in ["0", "abc", "-1", "16"] {
            run("fn f(){}", "check", t, &["--max-stack-bytes", n], err);
        }
    }
}

#[test]
fn external_and_overflow_are_unbounded() {
    let mut d = DiagBag::new();
    let mut ir = silex_ir::lower_program(&typed("fn f(){g();}fn g(){}", ARM), &mut d).unwrap();
    let callee = ir
        .functions
        .iter()
        .position(|f| f.source_name == "g")
        .unwrap();
    ir.functions[callee].linkage = silex_ir::Linkage::ExternC;
    assert!(silex_ir::verify_stack_budget(&ir, None, &mut d).is_none());
    assert!(d.items()[0].message.contains("external"));
    let mut ir = silex_ir::lower_program(&typed(SAMPLE, ARM), &mut DiagBag::new()).unwrap();
    ir.functions
        .iter_mut()
        .flat_map(|f| &mut f.locals)
        .next()
        .unwrap()
        .size = u64::MAX;
    let mut d = DiagBag::new();
    assert!(silex_ir::verify_stack_budget(&ir, Some(u64::MAX), &mut d).is_none());
    assert!(d.items()[0].message.contains("overflow"));
}

#[test]
fn alignment_padding_uses_the_actual_arena_address() {
    use silex_ir::IrInst as Op;
    for t in [ARM, RV] {
        let ir = silex_ir::lower_program(&typed(SAMPLE, t), &mut DiagBag::new()).unwrap();
        let f = ir
            .functions
            .iter()
            .find(|f| f.source_name == "arena")
            .unwrap();
        // Evaluate the straight-line padding calculation at a real and a synthetic base address.
        for base in [4096_i64, 4100] {
            let mut values = std::collections::BTreeMap::new();
            let mut aligned = None;
            for i in &f.blocks[0].insts {
                let v = match i.kind {
                    Op::InitArena(p, _) => {
                        values.insert(p.id, base);
                        continue;
                    }
                    Op::Const(n) => n,
                    Op::Load(p, 0) if values.get(&p.id) == Some(&base) => 0,
                    Op::Binary("add", x, y) => values[&x.id] + values[&y.id],
                    Op::Binary("sub", x, y) => values[&x.id] - values[&y.id],
                    Op::Binary("and", x, y) => values[&x.id] & values[&y.id],
                    Op::Checked("uadd", x, y) => {
                        aligned = Some(values[&x.id] + values[&y.id]);
                        break;
                    }
                    _ => continue,
                };
                values.insert(i.outputs[0].id, v);
            }
            assert_eq!(aligned, Some((-(base + 16)) & 7));
        }
    }
}

#[test]
fn nested_scalar_spills() {
    let params = (0..32)
        .map(|n| format!("let x{n}:u64"))
        .collect::<Vec<_>>()
        .join(",");
    let mut expr = "h(s,i)".to_string();
    for _ in 0..16 {
        expr = format!("g({}{expr})", "h(s,i),".repeat(31));
    }
    let src = format!(
        "fn h(let s:Slice[u64],let i:usize)->u64{{s[i]}} fn g({params})->u64{{x0}} fn top(let s:Slice[u64],let i:usize)->u64{{{expr}}}"
    );
    run(&src, "check", ARM, &[], Some("E0606_STACK_BUDGET_EXCEEDED"));
}
#[test]
fn division_helper() {
    for (op, err) in [("/", Some("E0606_STACK_BUDGET_EXCEEDED")), ("+", None)] {
        run(
            &format!("fn f(let x:u64,let y:u64)->u64{{x{op}y}}"),
            "check",
            ARM,
            &["--max-stack-bytes=240"],
            err,
        );
    }
}
#[test]
fn target_restrictions() {
    let err = Some("E0604_UNSUPPORTED_TARGET");
    run("fn f(){}", "build", HOST, &["--freestanding"], err);
    run("kernel fn k(){}", "check", ARM, &[], err);
    for emit in ["--emit=ptx", "--emit=spv"] {
        run(
            "fn f(){}",
            "build",
            ARM,
            &["--release", "--freestanding", emit],
            err,
        );
    }
    for body in [
        "let r=mmio_region(8u64,8u64,ReadOnly,u32|u64);",
        "let r=mmio_region(8u64,8u64,ReadOnly,u32);let x=mmio_read_u64(r,0u64);",
        "let r=mmio_region(8u64,8u64,WriteOnly,u32);mmio_write_u64(r,0u64,1u64);",
    ] {
        run(
            &format!("fn f(let u:cap Unsafe){{{body}}}"),
            "check",
            ARM,
            &[],
            err,
        );
    }
}
#[test]
fn recursive_member() {
    let mut d = DiagBag::new();
    let ir = silex_ir::lower_program(&typed("fn g(){f();} fn f(){f();}", ARM), &mut d).unwrap();
    assert!(silex_ir::verify_stack_budget(&ir, None, &mut d).is_none());
    assert!(d.items()[0].message.starts_with("f:"));
}
#[test]
fn hosted_probes_and_rv_attributes() {
    let src = r#"export "C" fn pick(let a:u64,let b:u64)->u64{ct_select_u64(ct_eq_u64(a,b),a,b)}"#;
    for t in [HOST, RV] {
        run(
            src,
            "build",
            t,
            &["--release", "--freestanding", "--emit=llvm-ir,mlir"],
            None,
        );
    }
}

#[test]
fn verifier_checks_integer_patterns() {
    use silex_ir::IrInst;
    for bits in [8, 16, 32] {
        let src = format!("fn f()->u{bits}{{42u{bits}}}");
        let mut ir = silex_ir::lower_program(&typed(&src, ARM), &mut DiagBag::new()).unwrap();
        let min = -(1_i64 << (bits - 1));
        let max = (1_i64 << bits) - 1;
        for (n, ok) in [(min, true), (max, true), (min - 1, false), (max + 1, false)] {
            let i = ir.functions[0]
                .blocks
                .iter_mut()
                .flat_map(|b| &mut b.insts)
                .find(|i| matches!(i.kind, IrInst::Const(_)) && i.outputs[0].ty.bits() == bits)
                .unwrap();
            i.kind = IrInst::Const(n);
            assert_eq!(silex_ir::verify_ir(&ir).is_ok(), ok, "i{bits} {n}");
        }
    }
}
#[test]
fn verifier_and_device_emitters_reject_unsupported_ir() {
    let ir =
        silex_ir::lower_program(&typed("fn f()->u64{42u64}", ARM), &mut DiagBag::new()).unwrap();
    for emit in [
        silex_codegen_mlir::emit_ptx,
        silex_codegen_mlir::emit_spirv_mlir,
    ] {
        assert!(emit(&ir).unwrap_err().starts_with("E0604"));
    }
    let mut kernel = ir.clone();
    kernel.functions[0].linkage = silex_ir::Linkage::GpuKernel;
    assert!(silex_ir::verify_ir(&kernel).unwrap_err()[0].starts_with("E0604"));
    let mut region = ir;
    let i = region.functions[0]
        .blocks
        .iter_mut()
        .flat_map(|b| &mut b.insts)
        .find(|i| matches!(i.kind, silex_ir::IrInst::Const(42)))
        .unwrap();
    i.kind = silex_ir::IrInst::MmioWidths(3);
    assert!(silex_ir::verify_ir(&region).unwrap_err()[0].starts_with("E0604"));
}
#[test]
fn reserved_c_typedefs() {
    for name in [
        "intptr_t",
        "ptrdiff_t",
        "uintptr_t",
        "intmax_t",
        "uintmax_t",
        "int_fast32_t",
        "uint_least32_t",
        "max_align_t",
        "wchar_t",
    ] {
        let p = typed(&format!("export \"C\" fn {name}(){{}}"), HOST);
        assert!(silex_codegen_cranelift::render_interface(&p, "m").is_err());
    }
}
#[test]
fn reserved_runtime_libcalls_rejected() {
    for (target, name) in [
        (ARM, "__aeabi_uldivmod"),
        (ARM, "__aeabi_memclr"),
        (RV, "__udivdi3"),
        (RV, "memset"),
        (HOST, "memcpy"),
        (HOST, "memmove"),
        (HOST, "__atomic_load_8"),
    ] {
        let src = format!(
            "export \"C\" fn {name}(let a: u64, let b: u64) -> u64 {{ if b == 0u64 {{ return 0u64; }} a / b }}"
        );
        run(&src, "check", target, &[], Some("E0505_FFI_SYMBOL_COLLISION"));
    }
}
