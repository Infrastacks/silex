#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use silex_ir::{I8, IrInst as Op, IrTerminator as Term, IrType, MemorySpace};
use std::fmt::Write;
use std::process::Command;

fn execute(src: &str, trap: bool) {
    let d = wasi::temp();
    d.grant("");
    d.source(src);
    for mode in ["--dev", "--release"] {
        let build = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .env("SILEX_CACHE_DIR", "")
            .env("TMPDIR", &d.0)
            .args([
                "build",
                "m.sx",
                mode,
                "--no-cache",
                "--emit=exe",
                "--out",
                "out",
            ])
            .output()
            .unwrap();
        assert!(build.status.success(), "{mode} {build:?}");
        let status = Command::new(d.0.join("out/m"))
            .current_dir(&d.0)
            .status()
            .unwrap();
        assert!(
            if trap {
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    matches!(status.signal(), Some(4 | 5))
                }
                #[cfg(not(unix))]
                {
                    panic!("trap signal checks require Unix")
                }
            } else {
                status.success()
            },
            "{mode} {status}"
        );
    }
}
fn program(src: &str) -> silex_typeck::TypedProgram {
    let mut d = silex_diag::DiagBag::new();
    let m = silex_parser::parse_module(silex_diag::FileId(0), &format!("module m {src}"), &mut d)
        .unwrap();
    silex_typeck::check_module_with_policy(
        &m,
        Some("m.sx".into()),
        silex_typeck::BuildPolicy::default(),
        &mut d,
    )
    .unwrap_or_else(|| panic!("{:?}", d.items()))
}
fn ir(src: &str) -> silex_ir::IrProgram {
    let p = program(src);
    let mut d = silex_diag::DiagBag::new();
    let proofs =
        silex_refine::verify_program(&p, &mut d).unwrap_or_else(|| panic!("{:?}", d.items()));
    silex_ir::lower_program_with_proofs(&p, Some(&proofs)).unwrap()
}

#[test]
fn packed_layout() {
    let t = IrType::V8I8;
    assert_eq!(t.bytes(), 8);
    assert_eq!(t.element(), I8);
    assert_eq!(t.memory_align(), 1);
    assert!(t.vector());
    assert_eq!(t.to_string(), "<8 x i8>");
}

const DOT: &str = r"fn dot(let w:Slice[u8],let off:usize,let x:v16i8)->i32 {
    let acc=simd_splat_i32x4(3i32);
    simd_hadd_i32x4(simd_dot_acc_q4x16(w,off,x,acc))
}";

#[test]
fn nibble_order_and_unaligned_windows() {
    let mut src = String::from(
        r"fn main(sink root:RootCap)->i32 {
        let w=[0x99u8,0x10u8,0x32u8,0x54u8,0x76u8,0x98u8,0xbau8,0xdcu8,0xfeu8,0x10u8,0x32u8];
        let a=[-128i8,127i8,1i8,-2i8,3i8,4i8,-5i8,6i8,7i8,-8i8,9i8,10i8,11i8,-12i8,13i8,14i8];
        let x=simd_load_i8x16(a[..],0usize);
        var acc=simd_splat_i32x4(2147483647i32);
        var out=[0i32;4];",
    );
    let mut expected = [i32::MAX; 4];
    for off in [1, 3, 1] {
        writeln!(src,"acc=simd_dot_acc_q4x16(w[..],{off}usize,x,acc); simd_store_i32x4(inout out[..],0usize,acc);").unwrap();
        for (i, x) in [-128, 127, 1, -2, 3, 4, -5, 6, 7, -8, 9, 10, 11, -12, 13, 14]
            .into_iter()
            .enumerate()
        {
            let weight = (i32::try_from(i).unwrap() + 2 * (off - 1)) % 16 - 8;
            expected[i / 4] = expected[i / 4].wrapping_add(x * weight);
        }
        for (j, value) in expected.iter().enumerate() {
            writeln!(src, "if out[{j}]!={value}i32 {{return 1i32;}}").unwrap();
        }
    }
    src.push_str("0i32}");
    execute(&src, false);
}

#[test]
fn trapped_windows_wipe_enclave() {
    let dot = DOT.replace("let acc=", "let secret:[u8;8]@enclave=[1u8;8]; let acc=");
    let p = ir(&dot);
    silex_ir::verify_ir(&p).unwrap();
    let blocks = &p.functions[0].blocks;
    let traps: Vec<_> = blocks
        .iter()
        .filter(|b| matches!(b.term, Some(Term::Trap)))
        .collect();
    assert!(!traps.is_empty());
    assert!(traps.iter().all(|b| {
        b.insts
            .iter()
            .any(|i| matches!(i.kind, Op::VolatileZeroize { len: 8, .. }))
    }));
    for (len, off) in [(7, 0), (8, 1), (11, u64::MAX - 4)] {
        execute(
            &format!(
                r"{dot}
        fn main(sink root:RootCap)->i32 {{
            let w=[0x99u8;{len}]; let a=[1i8;16];
            dot(w[..],{off}usize,simd_load_i8x16(a[..],0usize))
        }}"
            ),
            true,
        );
    }
}

#[test]
fn native_unpack_has_no_extra_slot() {
    let p = ir(DOT);
    let ll = silex_codegen_mlir::emit_llvm_ir(&p, None).unwrap();
    assert!(
        ll.lines()
            .any(|l| l.contains("load <8 x i8>, ptr") && l.ends_with("align 1"))
    );
    for op in [
        "and <8 x i8>",
        "lshr <8 x i8>",
        "shufflevector <8 x i8>",
        "sub <16 x i8>",
    ] {
        assert!(ll.contains(op), "{op}");
    }
    // The activation argument needs one byte-aligned copy. Unpacking needs none.
    assert_eq!(
        ll.matches("alloca i8, i64 16, align 1\n").count(),
        1,
        "{ll}"
    );
    if cfg!(all(target_arch = "aarch64", target_os = "macos")) {
        assert!(ll.contains("call <4 x i32> @llvm.aarch64.neon.sdot.v4i32.v16i8"));
    }
    let mlir = silex_codegen_mlir::emit_mlir(&p);
    for op in [
        "vector<8xi8>",
        "arith.andi",
        "arith.shrui",
        "vector.shuffle",
        "arith.subi",
    ] {
        assert!(mlir.contains(op), "{op}");
    }
}

#[test]
fn reject_packed_escapes() {
    let p = ir(DOT);
    silex_ir::verify_ir(&p).unwrap();
    let f = &p.functions[0];
    let (bid, pos, raw) = f
        .blocks
        .iter()
        .enumerate()
        .find_map(|(bid, b)| {
            b.insts
                .iter()
                .enumerate()
                .find_map(|(pos, i)| match i.kind {
                    Op::Cast(Op::SIMD_UNPACK_Q4X16, raw) => Some((bid, pos, raw)),
                    _ => None,
                })
        })
        .unwrap();
    let unpack = &f.blocks[bid].insts[pos];
    let Op::Load(ptr, _) = f.blocks[bid].insts[pos - 1].kind else {
        panic!()
    };
    let mut bad = p.clone();
    bad.functions[0].params[1].ty = IrType::V8I8;
    assert!(silex_ir::verify_ir(&bad).is_err());
    let mut bad = p.clone();
    bad.functions[0].ret = Some(IrType::V8I8);
    assert!(silex_ir::verify_ir(&bad).is_err());
    // Insert an extra use so the original unpack and its consumers stay valid.
    let cond = silex_ir::Value {
        id: 10000,
        ty: I8,
        ..raw
    };
    for (kind, result) in [
        (Op::Store(raw, ptr, 0), None),
        (Op::Call(0, vec![raw]), Some(silex_ir::I32)),
        (Op::Select(cond, raw, raw), Some(raw.ty)),
        (Op::Binary("add", raw, raw), Some(raw.ty)),
        (Op::Compare("eq", raw, raw), Some(I8)),
        (
            Op::DeclassifyBarrier {
                value: raw,
                ty: raw.ty,
            },
            Some(raw.ty),
        ),
        (Op::Cast("bitcast", raw), Some(silex_ir::I64)),
        (Op::Cast("unknown", raw), Some(IrType::V16I8)),
        (Op::Cast(Op::SIMD_UNPACK_Q4X16, ptr), Some(IrType::V16I8)),
        (Op::Cast(Op::SIMD_UNPACK_Q4X16, raw), Some(IrType::V4I32)),
        (Op::Cast("splat", cond), Some(raw.ty)),
    ] {
        let mut bad = p.clone();
        let insts = &mut bad.functions[0].blocks[bid].insts;
        insts.insert(
            pos,
            silex_ir::Instruction {
                span: unpack.span,
                kind: Op::Const(1),
                outputs: vec![cond],
            },
        );
        let outputs = result
            .into_iter()
            .map(|ty| silex_ir::Value {
                id: 10001,
                ty,
                ..raw
            })
            .collect();
        insts.insert(
            pos + 1,
            silex_ir::Instruction {
                span: unpack.span,
                kind,
                outputs,
            },
        );
        assert!(silex_ir::verify_ir(&bad).is_err());
    }
    let mut bad = p.clone();
    let mut wrong_space = unpack.clone();
    wrong_space.outputs[0].id = 10002;
    wrong_space.outputs[0].space = MemorySpace::Enclave;
    bad.functions[0].blocks[bid].insts.insert(pos, wrong_space);
    assert!(silex_ir::verify_ir(&bad).is_err());
    let mut bad = p.clone();
    let blocks = &mut bad.functions[0].blocks;
    let next = blocks.len();
    let insts = blocks[bid].insts.split_off(pos);
    let term = blocks[bid].term.replace(Term::Jump((next, vec![])));
    blocks.push(silex_ir::IrBlock {
        insts,
        term,
        ..Default::default()
    });
    assert!(
        silex_ir::verify_ir(&bad)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("vector SSA"))
    );
    bad.functions[0].blocks[next].params.push(raw);
    assert!(
        silex_ir::verify_ir(&bad)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("parameter"))
    );
}

#[test]
fn checked_unpack_budget() {
    let mut f = ir(DOT).functions.remove(0);
    f.blocks.retain(|b| {
        b.insts
            .iter()
            .any(|i| matches!(i.kind, Op::Cast(Op::SIMD_UNPACK_Q4X16, _)))
    });
    let insts = &mut f.blocks[0].insts;
    let pos = insts
        .iter()
        .position(|i| matches!(i.kind, Op::Cast(Op::SIMD_UNPACK_Q4X16, _)))
        .unwrap();
    *insts = insts[pos - 1..=pos].to_vec();
    let max = usize::MAX - 43;
    insts[1].outputs[0].id = max;
    let scalar = f.scalar_kernel().unwrap();
    let code = &scalar.blocks[0].insts;
    assert_eq!(code.len(), 43);
    for (j, i) in code.iter().enumerate() {
        assert_eq!(i.outputs[0].id, usize::MAX - j);
        assert_eq!(i.outputs[0].ty, I8);
        if j < 8 {
            assert!(matches!(i.kind,Op::Load(_,o) if o==i32::try_from(j).unwrap()));
        }
    }
    assert_eq!(
        code[8..11]
            .iter()
            .map(|i| i.kind.clone())
            .collect::<Vec<_>>(),
        [Op::Const(15), Op::Const(4), Op::Const(8)]
    );
    f.blocks[0].insts[1].outputs[0].id += 1;
    assert_eq!(f.scalar_kernel().unwrap_err(), "vector ID overflow");
}

#[test]
fn gpu_unpack_uses_only_byte_lanes() {
    let src = r"kernel fn k(let w:Slice[u8]@gpu,let a:Slice[i8]@gpu,inout out:MutSlice[i32]@gpu){
        let x=simd_load_i8x16(a,0usize);
        let acc=simd_splat_i32x4(0i32);
        out[gpu_block_id_x()*gpu_block_dim_x()+gpu_thread_id_x()]=simd_hadd_i32x4(simd_dot_acc_q4x16(w,0usize,x,acc));
    }";
    let p = ir(src);
    let control = ir(&src.replace(
        "simd_dot_acc_q4x16(w,0usize,x,acc)",
        "simd_dot_acc_i8x16(x,x,acc)",
    ));
    let spv = silex_codegen_mlir::emit_spirv_mlir(&p).unwrap();
    let base = silex_codegen_mlir::emit_spirv_mlir(&control).unwrap();
    assert_eq!(
        spv.matches("spirv.Variable").count(),
        base.matches("spirv.Variable").count()
    );
    // The common storage ABI carries each logical byte in an i64 cell.
    assert_eq!(
        spv.matches(" : i64 to i8\n").count(),
        base.matches(" : i64 to i8\n").count() + 8
    );
    for (name, suffix, count) in [
        ("spirv.BitwiseAnd", " : i8", 8),
        ("spirv.ShiftRightLogical", " : i8, i8", 8),
        ("spirv.ISub", " : i8", 16),
    ] {
        assert_eq!(
            spv.lines()
                .filter(|l| l.contains(name) && l.ends_with(suffix))
                .count(),
            count
        );
    }
    let ptx = silex_codegen_mlir::emit_ptx(&p).unwrap();
    let base = silex_codegen_mlir::emit_ptx(&control).unwrap();
    for (op, count) in [("ld.global.u8", 8), ("shr.u64", 8)] {
        assert_eq!(
            ptx.matches(op).count(),
            base.matches(op).count() + count,
            "{op}"
        );
    }
    // Exclude pointer arithmetic. Each biased subtraction wraps to one byte.
    let lines: Vec<_> = ptx.lines().collect();
    assert_eq!(
        lines
            .windows(2)
            .filter(|w| w[0].contains("sub.u64") && w[1].ends_with(", 255;"))
            .count(),
        16
    );
    assert!(silex_codegen_mlir::emit_mlir(&p).contains("vector<8xi8>"));
}

fn bf16_source() -> &'static str {
    include_str!("../../../benchmarks/systems/bf16_matmul.sx")
        .split_once('\n')
        .unwrap()
        .1
}

#[test]
fn verified_bf16_windows() {
    let p = ir(bf16_source());
    let ll = silex_codegen_mlir::emit_llvm_ir(&p, None).unwrap();
    for name in ["dot_bf16_4col", "dot_bf16_1col"] {
        let f = p.functions.iter().find(|f| f.source_name == name).unwrap();
        let body = ll
            .split_once(&format!("@{}(", f.name))
            .unwrap()
            .1
            .split_once("\n}")
            .unwrap()
            .0;
        assert!(!body.contains("label %trap,") && !body.contains("with.overflow"));
        assert!(body.contains("fmul <8 x float>") && body.contains("fadd <8 x float>"));
    }
}

fn bf16_dot(a: &[u16], b: &[u16]) -> u16 {
    let widen = |h: u16| f32::from_bits(u32::from(h) << 16);
    let mut s = [0.0f32; 8];
    for (i, (&x, &y)) in a.iter().zip(b).enumerate() {
        s[i % 8] += widen(x) * widen(y);
    }
    let sum = ((s[0] + s[1]) + (s[2] + s[3])) + ((s[4] + s[5]) + (s[6] + s[7]));
    if sum.is_nan() {
        return 0x7fc0;
    }
    let bits = sum.to_bits();
    u16::try_from(bits.wrapping_add(0x7fff + ((bits >> 16) & 1)) >> 16).unwrap()
}

#[test]
fn bf16_matrix_and_rounding() {
    let mut src = format!("{} fn main(sink root:RootCap)->i32 {{", bf16_source());
    let data = |i: u16| (0x3a00 + (i * 137 % 2048)) | ((i % 2) << 15);
    let mut a: Vec<_> = (0..120).map(data).collect();
    let mut b: Vec<_> = (0..312).map(|i| data(i * 3 / 4)).collect();
    a[..24].fill(0);
    a[..2].fill(0x3f80);
    for (j, pair) in [
        [0x3f80, 0x3b80],
        [0x3f81, 0x3b80],
        [0x7f7f, 0x7f7f],
        [1, 0],
        [0xff81, 0],
    ]
    .iter()
    .enumerate()
    {
        b[j * 24..j * 24 + 2].copy_from_slice(pair);
    }
    for (name, values) in [("a", &a), ("b", &b)] {
        let items = values
            .iter()
            .map(|x| format!("bf16_from_bits({x}u16)"))
            .collect::<Vec<_>>()
            .join(",");
        writeln!(src, "let {name}=[{items}];").unwrap();
    }
    src.push_str(
        "var out=[bf16_from_bits(0u16);65]; bf16_matmul(a[..],b[..],inout out[..],5usize,13usize,3usize);",
    );
    for (i, row) in a.chunks_exact(24).enumerate() {
        for (j, col) in b.chunks_exact(24).enumerate() {
            let want = bf16_dot(row, col);
            if i == 0 && j < 5 {
                assert_eq!(want, [0x3f80, 0x3f82, 0x7f80, 1, 0x7fc0][j]);
            }
            writeln!(
                src,
                "if bf16_to_bits(out[{}])!={want}u16 {{return 1i32;}}",
                i * 13 + j
            )
            .unwrap();
        }
    }
    src.push_str("0i32}");
    execute(&src, false);
}

#[test]
fn bf16_dimension_traps() {
    for args in [
        "1usize,1usize,2305843009213693952usize",
        "18446744073709551615usize,2usize,0usize",
        "2usize,1usize,1usize",
        "1usize,2usize,1usize",
    ] {
        execute(
            &format!(
                "{} fn main(sink root:RootCap)->i32 {{
            let a=[bf16_from_bits(0u16);8];
            var out=[bf16_from_bits(0u16);2];
            bf16_matmul(a[..],a[..],inout out[..],{args});
            0i32
        }}",
                bf16_source()
            ),
            true,
        );
    }
}
