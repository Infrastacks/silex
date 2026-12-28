#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fmt::Write, path::PathBuf, process::Command};
const LINUX: &str = "x86_64-unknown-linux-gnu";
const TARGET: &str = "x86_64-unknown-none-elf";
const CASES: [&str; 3] = [
    r#"export "C" fn vm(copy a:u64,let u:cap Unsafe)->u64{tee_vmgexit(a)}"#,
    r#"export "C" fn pv(copy a:u64,copy b:bool,copy c:bool,let u:cap Unsafe)->u32{tee_pvalidate(a,b,c)}"#,
    r#"export "C" fn td(copy a:u64,copy b:u64,copy c:u64,copy d:u64,copy e:u64,inout o:MutSlice[u64],let u:cap Unsafe)->u64{tee_tdcall(a,b,c,d,e,inout o)}"#,
];
#[test]
fn object_encodings_and_tdcall_guards() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    let mut source = CASES[..2].join("\n");
    for (name, range) in [
        ("td", ""),
        ("td0", "[..0]"),
        ("td5", "[..5]"),
        ("td6", "[..6]"),
    ] {
        writeln!(source, r#" export "C" fn {name}(inout o:MutSlice[u64],let u:cap Unsafe)->u64{{tee_tdcall(3,11,22,33,44,inout o{range})}}"#).unwrap();
    }
    d.source(&source);
    d.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--no-cache",
            "--freestanding",
            "--emit=obj,llvm-ir,mlir",
        ],
        TARGET,
        None,
    );
    let sibling = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .find_map(|dir| dir.join("clang").canonicalize().ok())
        .map(|clang| clang.with_file_name("llvm-objdump"));
    let asm = [
        "llvm-objdump",
        "llvm-objdump-20",
        "llvm-objdump-19",
        "llvm-objdump-18",
    ]
    .into_iter()
    .map(PathBuf::from)
    .chain(sibling)
    .chain(
        Command::new("xcrun")
            .args(["--find", "llvm-objdump"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| PathBuf::from(String::from_utf8(o.stdout).unwrap().trim())),
    )
    .chain([PathBuf::from("objdump")])
    .find_map(|tool| {
        Command::new(tool)
            .current_dir(&d.0)
            .args(["-d", "m.o"])
            .output()
            .ok()
            .filter(|o| o.status.success())
    })
    .unwrap_or_else(|| panic!("no working disassembler for {TARGET}"));
    let text = String::from_utf8(asm.stdout).unwrap();
    let body = |name: &str| {
        text.split_once(&format!("<{name}>:"))
            .unwrap()
            .1
            .split("\n\n")
            .next()
            .unwrap()
    };
    for name in ["td0", "td5"] {
        let short = body(name);
        assert_eq!(short.matches("66 0f 01 cc").count(), 0, "{short}");
        ordered(short, &["48 c7 c0 ff ff ff ff", "c3 "]);
        // AT&T syntax puts a store's memory destination last. LEA and
        // alignment NOPs can use addressing syntax without touching memory.
        for line in short.lines() {
            let instruction = line.split('#').next().unwrap().trim();
            assert!(
                !instruction.ends_with(')') || instruction.contains("nop"),
                "{line}"
            );
            assert!(!instruction.contains("stos"), "{line}");
        }
    }
    assert_eq!(
        body("td6").matches("66 0f 01 cc").count(),
        1,
        "{}",
        body("td6")
    );
    let vm = body("vm");
    let pv = body("pv");
    let td = body("td");
    ordered(
        vm,
        &[
            "48 89 c2",
            "48 c1 ea 20",
            "b9 30 01 01 c0",
            "0f 30",
            "f3 0f 01 d9",
            "b9 30 01 01 c0",
            "0f 32",
            "48 c1 e2 20",
            "48 09 d0",
        ],
    );
    assert!(
        vm.to_ascii_lowercase().contains("0xc0010130") || vm.contains("3221291312"),
        "{vm}"
    );
    ordered(
        pv,
        &[
            "48 89 f8",
            "f2 0f 01 ff",
            "0f 92 c1",
            "c1 e1 1f",
            "25 ff ff ff 7f",
            "09 c8",
        ],
    );
    assert!(pv.contains("setb") || pv.contains("setc"), "{pv}");
    assert_eq!(td.matches("66 0f 01 cc").count(), 1, "{td}");
    let ll = std::fs::read_to_string(d.0.join("m.ll")).unwrap();
    ordered(
        &ll,
        &[
            r#""={rax},0,~{rcx},~{rdx},~{dirflag},~{fpsr},~{flags},~{memory}"(i64 "#,
            "@pv(i64 %v0, i8 zeroext %v1, i8 zeroext %v2)",
            "%p0_5 = inttoptr i64 %v4 to ptr",
            "store i8 %v1, ptr %p0_5,",
            "%p0_9 = inttoptr i64 %v5 to ptr",
            "store i8 %v2, ptr %p0_9,",
            "%p0_12 = inttoptr i64 %v4 to ptr",
            "%v13 = load i8, ptr %p0_12,",
            "%t0_14 = icmp ne i8 %v13,",
            "%v15 = zext i1 %t0_14 to i8",
            "%p0_15 = inttoptr i64 %v5 to ptr",
            "%v16 = load i8, ptr %p0_15,",
            "%t0_17 = icmp ne i8 %v16,",
            "%v18 = zext i1 %t0_17 to i8",
            r#"asm sideeffect "movzbl $2, %ecx; movzbl $3, %edx; .byte 0xf2, 0x0f, 0x01, 0xff;"#,
            r#""={rax},0,r,r,~{rcx},~{rdx},~{dirflag},~{fpsr},~{flags},~{memory}"(i64 %v12, i8 %v15, i8 %v18)"#,
        ],
    );
    let td = ll
        .split_once("@td(")
        .unwrap()
        .1
        .split("\n}")
        .next()
        .unwrap();
    let key = td
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix('%')?
                .split_once("enough = icmp uge i64 ")
                .map(|x| x.0)
        })
        .unwrap();
    let td = td.replace(key, "td");
    ordered(
        &td,
        &[
            "ptr %arg0, i64 %v1) nounwind",
            "noredzone",
            "%v0 = ptrtoint ptr %arg0 to i64",
            "%p0_1 = inttoptr i64 %v2 to ptr",
            "store i64 %v0, ptr %p0_1,",
            "%p0_2 = inttoptr i64 %v2 to ptr",
            "%p0_2o = getelementptr i8, ptr %p0_2, i64 8",
            "store i64 %v1, ptr %p0_2o,",
            "%v18 = add i64 0, 3\n",
            "%v19 = add i64 0, 11\n",
            "%v20 = add i64 0, 22\n",
            "%v21 = add i64 0, 33\n",
            "%v22 = add i64 0, 44\n",
            "%p0_25 = inttoptr i64 %v2 to ptr",
            "%v23 = load i64, ptr %p0_25,",
            "%p0_26 = inttoptr i64 %v2 to ptr",
            "%p0_26o = getelementptr i8, ptr %p0_26, i64 8",
            "%v24 = load i64, ptr %p0_26o,",
            "%tdenough = icmp uge i64 %v24, 6\n  br i1 %tdenough, label %tdcheck, label %tdshort",
            "tdshort:\n  br label %tddone\ntdcheck:\n  switch i64 %v18, label %tdreject [",
            "tdreject:\n  br label %tdwrite\ntdcall:",
            "asm sideeffect \".byte 0x66, 0x0f, 0x01, 0xcc\"",
            r#""={rax},={rcx},={rdx},={r8},={r9},={r10},={r11},0,1,2,3,4,5,6,~{dirflag},~{fpsr},~{flags},~{memory}"(i64 %v18, i64 %v19, i64 %v20, i64 %v21, i64 %v22, i64 0, i64 0)"#,
            "%tdrax = extractvalue",
            "%tdregs, 0\n  br label %tdwrite",
            "tdwrite:",
            "%tdstatus = phi i64 [ -1, %tdreject ], [ %tdrax, %tdcall ]",
            "%tdvalues = phi ",
            "[ zeroinitializer, %tdreject ], [ %tdregs, %tdcall ]",
            "%tdok = icmp eq i64 %tdstatus, 0",
            "%tdbase = inttoptr i64 %v23 to ptr",
            "br label %tddone\ntddone:",
            "phi i64 [ -1, %tdshort ], [ %tdstatus, %tdwrite ]",
        ],
    );
    let cases = td
        .split_once("label %tdreject [")
        .unwrap()
        .1
        .split_once(']')
        .unwrap()
        .0;
    assert_eq!(
        cases
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>(),
        [
            "i64 1, label %tdcall",
            "i64 3, label %tdcall",
            "i64 4, label %tdcall",
            "i64 6, label %tdcall"
        ]
    );
    let (before, write) = td.split_once("tdwrite:").unwrap();
    assert!(!before.split_once("enough =").unwrap().1.contains("store "));
    assert_eq!(td.matches("asm sideeffect").count(), 1);
    let write = write.split_once("br label %tddone").unwrap().0;
    assert_eq!(write.matches("store i64").count(), 6);
    for n in 0..6 {
        ordered(
            write,
            &[
                &format!("%tdreg{n} = extractvalue"),
                &format!("%tdvalues, {}\n", n + 1),
                &format!("%tdval{n} = select i1 %tdok, i64 %tdreg{n}, i64 0"),
                &format!("%tdptr{n} = getelementptr i64, ptr %tdbase, i64 {n}"),
                &format!("store i64 %tdval{n}, ptr %tdptr{n}, align 8"),
            ],
        );
    }
}

fn ordered(mut body: &str, patterns: &[&str]) {
    for pattern in patterns {
        body = body
            .split_once(pattern)
            .unwrap_or_else(|| panic!("missing {pattern} in {body}"))
            .1;
    }
}
fn checked(src: &str, target: &str) -> silex_typeck::TypedProgram {
    let mut d = silex_diag::DiagBag::new();
    let mut sm = silex_diag::SourceMap::new();
    let mut parse = |name: &str, text: &str| {
        let id = sm.add_file(name.to_owned(), text.to_owned());
        silex_parser::parse_module(id, text, &mut d).unwrap()
    };
    let m = parse("m.sx", &format!("module m {src}"));

    let mut policy = silex_typeck::BuildPolicy::default();
    policy.capabilities.insert(silex_ast::CapKind::Unsafe);
    let layout = silex_ast::TargetLayout::from_triple(Some(target)).unwrap();
    let programs = silex_typeck::check_package_with_core(
        &[("m.sx".into(), m)],
        &[],
        policy,
        false,
        layout,
        &mut d,
    )
    .unwrap_or_else(|| panic!("{}", d.render_human(&sm)));
    programs.into_iter().next().unwrap()
}

fn lower(src: &str) -> silex_ir::IrProgram {
    silex_ir::lower_program(&checked(src, TARGET), &mut silex_diag::DiagBag::new()).unwrap()
}

#[test]
fn cranelift_rejects_tee_during_lowering() {
    use silex_codegen_cranelift::{CodegenOptions, emit_all};
    // A hosted x86 target passes the dev backend's target preflight.
    let opts = CodegenOptions {
        target_triple: Some(LINUX.into()),
        ..Default::default()
    };
    for src in CASES {
        let mut d = silex_diag::DiagBag::new();
        assert!(emit_all(&checked(src, LINUX), &opts, &mut d).is_none());
        assert!(
            d.items().iter().any(|diag| diag.message.contains(
                "E0604_UNSUPPORTED_TARGET: port I/O or TEE operations require freestanding x86_64"
            )),
            "{:?}",
            d.items()
        );
    }
}

#[test]
fn direct_emitters() {
    use silex_codegen_mlir::{
        emit_llvm_ir, emit_llvm_ir_with_mode, try_emit_mlir, try_emit_mlir_with_mode,
    };
    for src in CASES {
        let ir = lower(src);
        let linux =
            silex_ir::lower_program(&checked(src, LINUX), &mut silex_diag::DiagBag::new()).unwrap();
        for res in [
            emit_llvm_ir_with_mode(&linux, Some(LINUX), true),
            try_emit_mlir_with_mode(&linux, true),
            emit_llvm_ir(&ir, None),
            emit_llvm_ir(&ir, Some(TARGET)),
            emit_llvm_ir_with_mode(&ir, None, true),
            try_emit_mlir(&ir),
        ] {
            assert!(res.unwrap_err().contains("E0604_UNSUPPORTED_TARGET"));
        }
        emit_llvm_ir_with_mode(&ir, Some(TARGET), true).unwrap();
        try_emit_mlir_with_mode(&ir, true).unwrap();
    }
}
#[test]
fn rejects_unsupported_modes() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    for src in CASES {
        d.source(src);
        for (mode, target, free, emit) in [
            ("--release", "x86_64-unknown-linux-gnu", false, "--emit=obj"),
            ("--release", "x86_64-unknown-linux-gnu", true, "--emit=obj"),
            ("--dev", "", false, "--emit=obj"),
            ("--dev", TARGET, true, "--emit=obj"),
            ("--release", "aarch64-unknown-none-elf", true, "--emit=obj"),
            ("--release", "thumbv7em-none-eabihf", true, "--emit=obj"),
            (
                "--release",
                "riscv32imac-unknown-none-elf",
                true,
                "--emit=obj",
            ),
            ("--release", "wasm32-unknown-unknown", false, "--emit=wasm"),
            ("--release", TARGET, true, "--emit=ptx"),
            ("--release", TARGET, true, "--emit=spv"),
        ] {
            let mut args = vec!["build", "m.sx", "--no-cache", mode, emit];
            if free {
                args.push("--freestanding");
            }
            d.run(&args, target, Some("E0604_UNSUPPORTED_TARGET"));
        }
        let call = src.split_once('{').unwrap().1.trim_end_matches('}');
        let params = src
            .split_once('(')
            .unwrap()
            .1
            .split_once(",let u:")
            .unwrap()
            .0;
        d.source(&format!(
            "kernel fn k({}){{{call};}}",
            params.replace("MutSlice[u64]", "MutSlice[u64]@gpu")
        ));
        d.run(
            &["check", "m.sx", "--no-cache", "--freestanding"],
            TARGET,
            Some("E0604"),
        );
    }
}
#[test]
fn authority_and_spaces() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    let reject = |src: String, err: &str| {
        d.source(&src.replace("export \"C\" ", ""));
        d.run(
            &["check", "m.sx", "--no-cache", "--freestanding"],
            TARGET,
            Some(err),
        );
    };
    for src in CASES {
        reject(src.replace(",let u:cap Unsafe", ""), "E0502_MISSING_CAP");
        for scalar in src
            .split_once('(')
            .unwrap()
            .1
            .split(',')
            .take_while(|p| p.starts_with("copy "))
        {
            reject(
                src.replace(scalar, &format!("{scalar}@enclave")),
                "E0401_SPACE_MISMATCH",
            );
        }
    }
    for space in ["enclave", "dma_shared", "gpu"] {
        reject(
            CASES[2].replace("MutSlice[u64]", &format!("MutSlice[u64]@{space}")),
            "E0401_SPACE_MISMATCH",
        );
    }
    reject(
        CASES[2].replace("tee_tdcall(a,", "tee_tdcall(o[0],"),
        "E0203",
    );
    reject(
        CASES[2].replace("inout o:MutSlice", "let o:Slice"),
        "E0202_TYPE_MISMATCH",
    );
    reject(CASES[2].replace("inout o)", "o)"), "E0112");
}

#[test]
fn rejects_malformed_ir_and_kernel_ir() {
    use silex_ir::{I8, IrInst as Op, Linkage, MemorySpace, verify_ir};
    for src in CASES {
        let ir = lower(src);
        for fault in 0..4 {
            let mut bad = ir.clone();
            let block = &mut bad.functions[0].blocks[0];
            let (inst, defs) = block.insts.split_last_mut().unwrap();
            let operand = match &mut inst.kind {
                Op::TeeVmgexit(a) | Op::TeePvalidate(a, ..) => a,
                Op::TeeTdcall(args) => &mut args[5],
                _ => unreachable!(),
            };
            match fault {
                0 => operand.space = MemorySpace::Enclave,
                1 => operand.ty = I8,
                2 => inst.outputs[0].space = MemorySpace::DmaShared,
                3 => inst.outputs[0].ty = I8,
                _ => unreachable!(),
            }
            let def = defs
                .iter_mut()
                .flat_map(|i| &mut i.outputs)
                .find(|v| v.id == operand.id)
                .unwrap();
            *def = *operand;
            let Some(silex_ir::IrTerminator::Return(Some(result))) = &mut block.term else {
                panic!("expected direct return")
            };
            assert_eq!(result.id, inst.outputs[0].id);
            *result = inst.outputs[0];
            let expected = match fault {
                0 => "enclave downgrade without declassification",
                2 => "invalid GPU operation or memory space",
                _ => "instruction type mismatch",
            };
            let errors = verify_ir(&bad).unwrap_err();
            assert!(
                errors.iter().any(|e| e.contains(expected)),
                "{src} {fault}: {errors:?}"
            );
        }
        let mut kernel = ir;
        for f in &mut kernel.functions {
            f.linkage = Linkage::GpuKernel;
        }
        for result in [
            silex_codegen_mlir::emit_ptx(&kernel),
            silex_codegen_mlir::emit_spirv_mlir(&kernel),
            silex_codegen_mlir::try_emit_mlir_with_mode(&kernel, true),
        ] {
            assert!(result.unwrap_err().contains("E0604_UNSUPPORTED_TARGET"));
        }
    }
}
