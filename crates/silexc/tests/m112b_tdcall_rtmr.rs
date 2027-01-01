#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
const TARGET: &str = "x86_64-unknown-none-elf";
const SRC: &str = r#"export "C" fn extend(copy i:u64,let d:Slice[u8]@host,let u:cap Unsafe)->u64{tee_tdcall_rtmr_extend(i,d)}"#;

use std::{fmt::Write, fs, path::PathBuf, process::Command};
const TD: &str = "66 0f 01 cc";
fn disassemble(d: &wasi::Temp) -> String {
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
    .find_map(|tool| {
        Command::new(tool)
            .current_dir(&d.0)
            .args(["-d", "--no-print-imm-hex", "m.o"])
            .output()
            .ok()
            .filter(|o| o.status.success())
    })
    .unwrap_or_else(|| panic!("no working llvm-objdump for {TARGET}"));
    String::from_utf8(asm.stdout).unwrap()
}
fn ordered(mut body: &str, patterns: &[&str]) {
    for pattern in patterns {
        body = body
            .split_once(pattern)
            .unwrap_or_else(|| panic!("missing {pattern} in {body}"))
            .1;
    }
}
fn body<'a>(asm: &'a str, name: &str) -> &'a str {
    asm.split_once(&format!("<{name}>:"))
        .unwrap_or_else(|| panic!("{name}: {asm}"))
        .1
        .split("\n\n")
        .next()
        .unwrap()
}

// Single-export ELF64 little-endian object. The relocation occupies the
// first eight bytes of the record, followed by its ULEB128 frame size.
fn measured_frame(elf: &[u8]) -> u64 {
    assert_eq!(&elf[..6], b"\x7fELF\x02\x01");
    let u16_at = |i| u16::from_le_bytes(elf[i..i + 2].try_into().unwrap()) as usize;
    let u64_at =
        |i| usize::try_from(u64::from_le_bytes(elf[i..i + 8].try_into().unwrap())).unwrap();
    let header = |n| u64_at(40) + n * u16_at(58);
    let data = |h| &elf[u64_at(h + 24)..][..u64_at(h + 32)];
    let names = data(header(u16_at(62)));
    let section = (0..u16_at(60))
        .map(header)
        .find(|&h| {
            let off = u32::from_le_bytes(elf[h..h + 4].try_into().unwrap()) as usize;
            names[off..].starts_with(b".stack_sizes\0")
        })
        .expect("missing .stack_sizes");
    let bytes = &data(section)[8..];
    let mut frame = 0;
    for (n, &byte) in bytes.iter().enumerate() {
        frame |= u64::from(byte & 127) << (7 * n);
        if byte < 128 {
            assert_eq!(bytes.len(), n + 1);
            return frame;
        }
    }
    panic!("truncated stack size")
}

#[test]
fn object_contract() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    d.source(SRC);
    let mut build = vec![
        "build",
        "m.sx",
        "--release",
        "--no-cache",
        "--freestanding",
        "--emit=obj,llvm-ir,mlir",
    ];
    d.run(&build, TARGET, None);
    let frame = measured_frame(&fs::read(d.0.join("m.o")).unwrap());
    assert!((112..=1024).contains(&frame), "{frame}");
    let asm = disassemble(&d);
    let code = body(&asm, "extend");
    assert_eq!(code.matches(TD).count(), 1, "{code}");
    let (pre, post) = code.split_once(TD).unwrap();
    let (guard, copy) = pre.split_once("(%rsi)").unwrap();
    let idx_cmp = if guard.contains("$4, %rdi") {
        "$4, %rdi"
    } else {
        "$3, %rdi"
    };
    ordered(
        guard,
        &["subq", "%rsp", idx_cmp, "$48, %rdx", "jne", "$-64, "],
    );
    ordered(guard, &["subq", "%rsp", "$-1, %rax", "jne"]);
    let target = guard
        .rsplit_once("jne")
        .unwrap()
        .1
        .split_whitespace()
        .next()
        .unwrap()
        .trim_start_matches("0x");
    let (wipe, exit) = post
        .split_once(&format!("{target}:"))
        .unwrap_or_else(|| panic!("{code}"));
    assert!(exit.contains("retq"));
    assert!(!wipe.contains("\tj") && !wipe.contains("ret"), "{wipe}");
    for op in [
        "b8 02 00 00 00",
        "%rdi, %rdx",
        "45 31 c0",
        "45 31 c9",
        "45 31 d2",
        "45 31 db",
    ] {
        assert!(copy.contains(op), "{op}: {copy}");
    }
    let base = guard
        .split_once("$-64, ")
        .unwrap()
        .1
        .lines()
        .next()
        .unwrap()
        .trim();
    assert!(copy.contains(&format!("{base}, %rcx")), "{copy}");
    for n in 0..8 {
        let offset = if n == 0 {
            String::new()
        } else {
            (8 * n).to_string()
        };
        assert!(
            wipe.contains(&format!("movq\t$0, {offset}({base})")),
            "{wipe}"
        );
    }
    let ll = fs::read_to_string(d.0.join("m.ll")).unwrap();
    let f = ll
        .split_once("@extend(")
        .unwrap()
        .1
        .split_once("\n}")
        .unwrap()
        .0;
    let key = f
        .lines()
        .find_map(|l| {
            l.trim()
                .split_once("slot = alloca [112 x i8], align 16")
                .map(|x| x.0)
        })
        .unwrap();
    let f = f.replace(key, "%rt");
    ordered(
        &f,
        &[
            "noredzone",
            "b0:\n  %rtslot = alloca",
            "badidx = icmp ugt i64",
            ", 3\n",
            "badlen = icmp ne i64",
            ", 48\n",
            "or i1 %rtbadidx, %rtbadlen",
            "br i1 %rtbad, label %rtreject, label %rtcall",
            "br label %rtdone",
            "%rtround = add i64 %rtbase, 63",
            "and i64 %rtround, -64",
            "%rtsrc = inttoptr",
            "asm sideeffect \".byte 0x66, 0x0f, 0x01, 0xcc\"",
            "={rax},={rcx},={rdx},={r8},={r9},={r10},={r11},0,1,2,3,4,5,6",
            "~{memory}\"(i64 2, i64 %rtaligned, i64 ",
            ", i64 0, i64 0, i64 0, i64 0)",
            "phi i64 [ -1, %rtreject ], [ %rtrax, %rtcall ]",
        ],
    );
    let (before, after) = f.split_once("asm sideeffect").unwrap();
    let wipe = after.split_once("br ").unwrap().0;
    for n in 0..8 {
        assert!(before.contains(&format!(
            "%rtdst{n} = getelementptr i64, ptr %rtbuf, i64 {n}"
        )));
        if n < 6 {
            ordered(
                before,
                &[
                    &format!("%rtp{n} = getelementptr i64, ptr %rtsrc, i64 {n}"),
                    &format!("%rtv{n} = load i64, ptr %rtp{n}, align 1"),
                    &format!("store i64 %rtv{n}, ptr %rtdst{n}"),
                ],
            );
        } else {
            assert!(before.contains(&format!("store i64 0, ptr %rtdst{n}")));
        }
        assert!(wipe.contains(&format!("store volatile i64 0, ptr %rtdst{n}")));
    }
    let mlir = fs::read_to_string(d.0.join("m.mlir")).unwrap();
    ordered(
        &mlir,
        &[
            "llvm.alloca",
            "arith.constant 3 : i64",
            "arith.constant 48 : i64",
            "arith.cmpi ugt,",
            "arith.cmpi ne,",
            "scf.if",
            "arith.constant -1 : i64",
            "arith.constant 2 : i64",
            "arith.constant 63 : i64",
            "arith.constant -64 : i64",
            "llvm.load",
            "llvm.inline_asm has_side_effects",
            "llvm.store volatile",
            "scf.yield",
        ],
    );
    let (mlir_before, mlir_after) = mlir.split_once("llvm.inline_asm has_side_effects").unwrap();
    let mlir_else = mlir_before.split_once("} else {").unwrap().1;
    assert_eq!(mlir_else.matches("llvm.load").count(), 6);
    assert_eq!(mlir_else.matches("llvm.store %rt").count(), 8);
    assert!(mlir_after.contains(".byte 0x66, 0x0f, 0x01, 0xcc"));
    assert_eq!(mlir_after.matches("llvm.store volatile").count(), 8);

    // Object builds report their stack requirement on budget failure.
    build.push("--max-stack-bytes=111");
    let report = d.run(
        &build,
        TARGET,
        Some(r#""code":"E0606_STACK_BUDGET_EXCEEDED""#),
    );
    let estimate = report
        .split_once("extend requires ")
        .unwrap()
        .1
        .split_whitespace()
        .next()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!((112..=1024).contains(&estimate));
    let inspect = d.run(
        &["inspect", "--json", "m.sx", "--freestanding"],
        TARGET,
        None,
    );
    assert!(
        inspect.contains(&format!(
            r#""frame_bytes":{estimate},"max_call_chain_bytes":{estimate}"#
        )),
        "{inspect}"
    );
}

#[test]
fn constant_guards_and_generic_leaf_two() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    let mut src = String::from(
        r#"export "C" fn generic(inout o:MutSlice[u64],let u:cap Unsafe)->u64{tee_tdcall(2u64,0,0,0,0,inout o[..6])}"#,
    );
    let mut cases = vec![("generic".to_owned(), false)];
    for i in [0, 3, 4, u64::MAX] {
        for n in [47, 48, 49] {
            let name = format!("idx{i}len{n}");
            writeln!(src,r#"export "C" fn {name}(let d:Slice[u8],let u:cap Unsafe)->u64{{tee_tdcall_rtmr_extend({i}u64,d[..{n}])}}"#).unwrap();
            cases.push((name, i <= 3 && n == 48));
        }
    }
    d.source(&src);
    d.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--freestanding",
            "--no-cache",
            "--emit=obj",
        ],
        TARGET,
        None,
    );
    let asm = disassemble(&d);
    for (name, valid) in cases {
        let code = body(&asm, &name);
        assert_eq!(
            code.matches(TD).count(),
            usize::from(valid),
            "{name}: {code}"
        );
        if !valid {
            ordered(code, &["$-1, %rax", "retq"]);
            if name != "generic" {
                assert!(!code.contains("(%rdi)"), "{name}: {code}");
            }
        }
    }
}

#[test]
fn authority_spaces_and_targets() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    let check = |src: &str, code: &str| {
        d.source(src);
        d.run(
            &["check", "m.sx", "--no-cache", "--freestanding"],
            TARGET,
            Some(&format!(r#""code":"{code}""#)),
        );
    };
    let local = SRC.replace("export \"C\" ", "");
    check(&local.replace(",let u:cap Unsafe", ""), "E0502_MISSING_CAP");
    check(
        &local.replace("Slice[u8]", "Slice[u64]"),
        "E0202_TYPE_MISMATCH",
    );
    check(
        "kernel fn k(let d:Slice[u8]@gpu){tee_tdcall_rtmr_extend(0,d);}",
        "E0604_UNSUPPORTED_TARGET",
    );
    for (space, code) in [
        ("enclave", "E0412_SPACE_LEAK"),
        ("dma_shared", "E0414_DMA_DIRECT_ACCESS"),
    ] {
        check(
            &local.replace("@host", &format!("@{space}")),
            "E0401_SPACE_MISMATCH",
        );
        for (helper, call) in [
            (&local[..], "extend(0,d,u)"),
            (
                "fn wrap[T](let tag:T,let d:Slice[u8],let u:cap Unsafe)->u64{tee_tdcall_rtmr_extend(0,d)}",
                "wrap[u8](1u8,d,u)",
            ),
        ] {
            check(
                &format!("{helper} fn f(let d:Slice[u8]@{space},let u:cap Unsafe)->u64{{{call}}}"),
                code,
            );
        }
    }
    d.source(SRC);
    for (mode, target, free) in [
        ("--dev", TARGET, true),
        ("--release", TARGET, false),
        ("--release", "x86_64-unknown-linux-gnu", false),
        ("--release", "x86_64-unknown-linux-gnu", true),
        ("--release", "aarch64-unknown-none-elf", true),
    ] {
        let mut args = vec!["build", "m.sx", "--no-cache", mode, "--emit=obj"];
        if free {
            args.push("--freestanding");
        }
        d.run(&args, target, Some(r#""code":"E0604_UNSUPPORTED_TARGET""#));
    }
}

fn checked(target: &str) -> silex_typeck::TypedProgram {
    let mut d = silex_diag::DiagBag::new();
    let mut sm = silex_diag::SourceMap::new();
    let text = format!("module m {SRC}");
    let id = sm.add_file("m.sx", text.clone());
    let m = silex_parser::parse_module(id, &text, &mut d).unwrap();
    let mut policy = silex_typeck::BuildPolicy::default();
    policy.capabilities.insert(silex_ast::CapKind::Unsafe);
    let layout = silex_ast::TargetLayout::from_triple(Some(target)).unwrap();
    silex_typeck::check_package_with_core(&[("m.sx".into(), m)], &[], policy, false, layout, &mut d)
        .unwrap_or_else(|| panic!("{}", d.render_human(&sm)))
        .remove(0)
}

#[test]
fn direct_emitters_and_verifier() {
    use silex_codegen_mlir::{emit_llvm_ir_with_mode, try_emit_mlir_with_mode};
    use silex_ir::{I8, IrInst as Op, MemorySpace, compute_stack_report, verify_ir};
    let mut d = silex_diag::DiagBag::new();
    let ir = silex_ir::lower_program(&checked(TARGET), &mut d).unwrap();
    let linux = "x86_64-unknown-linux-gnu";
    let hosted = checked(linux);
    let linux_ir = silex_ir::lower_program(&hosted, &mut d).unwrap();
    for result in [
        emit_llvm_ir_with_mode(&ir, None, true),
        emit_llvm_ir_with_mode(&ir, Some(TARGET), false),
        emit_llvm_ir_with_mode(&linux_ir, Some(linux), true),
        try_emit_mlir_with_mode(&ir, false),
        try_emit_mlir_with_mode(&linux_ir, true),
    ] {
        assert!(result.unwrap_err().contains("E0604_UNSUPPORTED_TARGET"));
    }
    let opts = silex_codegen_cranelift::CodegenOptions {
        target_triple: Some(linux.into()),
        ..Default::default()
    };
    assert!(silex_codegen_cranelift::emit_all(&hosted, &opts, &mut d).is_none());
    assert!(d.items().iter().any(|e| {
        e.message
            .contains("E0604_UNSUPPORTED_TARGET: port I/O or TEE operations")
    }));

    // Preserve the same live values and TEE register reserve, changing
    // only the extra scratch storage required by the dedicated operation.
    let mut baseline = ir.clone();
    let inst = baseline.functions[0].blocks[0].insts.last_mut().unwrap();
    let Op::TeeTdcallRtmrExtend([idx, ptr, len]) = inst.kind else {
        panic!()
    };
    inst.kind = Op::TeeTdcall([idx, idx, idx, idx, idx, ptr, len]);
    verify_ir(&baseline).unwrap();
    let frame = |p| compute_stack_report(p)[0].frame_bytes.unwrap();
    assert_eq!(frame(&ir), frame(&baseline) + 112);

    for operand in 0..4 {
        for space in [
            MemorySpace::Host,
            MemorySpace::DmaShared,
            MemorySpace::Enclave,
        ] {
            let mut bad = ir.clone();
            let block = &mut bad.functions[0].blocks[0];
            let (inst, defs) = block.insts.split_last_mut().unwrap();
            let Op::TeeTdcallRtmrExtend(args) = &mut inst.kind else {
                panic!()
            };
            let v = if operand == 3 {
                &mut inst.outputs[0]
            } else {
                &mut args[operand]
            };
            if space == MemorySpace::Host {
                v.ty = I8;
            } else {
                v.space = space;
            }
            if operand == 3 {
                block.term = Some(silex_ir::IrTerminator::Return(Some(*v)));
            } else {
                *defs
                    .iter_mut()
                    .flat_map(|i| &mut i.outputs)
                    .find(|def| def.id == v.id)
                    .unwrap() = *v;
            }
            let errors = verify_ir(&bad).unwrap_err();
            let expected = if space == MemorySpace::Host {
                "instruction type mismatch"
            } else if space == MemorySpace::Enclave && operand < 3 {
                "enclave downgrade without declassification"
            } else {
                "invalid GPU operation or memory space"
            };
            assert!(
                errors.iter().any(|e| e.contains(expected)),
                "{operand} {space:?}: {errors:?}"
            );
        }
    }
}
