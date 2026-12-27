use silex_codegen_mlir::{emit_mlir, emit_ptx, emit_spirv_mlir};
use silex_ir::{
    I64, Instruction, IrBlock, IrFunction, IrInst as Op, IrProgram, IrTerminator as Term, Linkage,
    MemorySpace, Slot, Value,
};
fn word(id: usize) -> Value {
    Value {
        id,
        ty: I64,
        space: MemorySpace::Gpu,
    }
}
fn program() -> IrProgram {
    let entry = IrBlock {
        term_span: None,
        params: vec![],
        insts: vec![
            Instruction {
                span: silex_diag::Span::dummy(),
                outputs: vec![word(1)],
                kind: Op::Const(8),
            },
            Instruction {
                span: silex_diag::Span::dummy(),
                outputs: vec![word(2)],
                kind: Op::Binary("add", word(0), word(1)),
            },
            Instruction {
                span: silex_diag::Span::dummy(),
                outputs: vec![word(3)],
                kind: Op::Load(word(2), 0),
            },
        ],
        term: Some(Term::Jump((1, vec![word(1), word(3)]))),
    };
    let body = IrBlock {
        term_span: None,
        params: vec![word(4), word(5)],
        insts: vec![],
        term: Some(Term::Branch(
            word(4),
            (1, vec![word(5), word(4)]),
            (2, vec![]),
        )),
    };
    let exit = IrBlock {
        term_span: None,
        term: Some(Term::Return(None)),
        ..Default::default()
    };
    let f = IrFunction {
        debug: silex_ir::FunctionDebug::default(),
        gpu_params: vec![],
        source_name: "kernel".into(),
        name: "swap_loop".into(),
        linkage: Linkage::GpuKernel,
        params: vec![],
        param_signed: vec![],
        ret_signed: false,
        pointers: vec![],
        ret: None,
        ret_space: MemorySpace::Host,
        sret: None,
        locals: vec![Slot {
            shared: false,
            ptr: word(0),
            size: 16,
            align: 8,
            arena: false,
        }],
        blocks: vec![entry, body, exit],
        stack_probe: true,
        span: silex_diag::Span::dummy(),
    };
    IrProgram {
        target_layout: silex_ast::TargetLayout::host(),
        source_triple: silex_ir::HOST,
        rodata: vec![],
        functions: vec![f],
        module_path: vec![],
        source_file: None,
    }
}
#[test]
fn private_addresses_and_parallel_copies() {
    let ir = program();
    let text = emit_ptx(&ir).unwrap();
    assert!(text.contains("cvta.local.u64 %d0") && text.contains("ld.u64 %d3, [%d2+0]"));
    assert!(!text.contains("ld.global"));
    assert!(text.contains("THEN1:\n mov.u64 %edge0, %d5;\n mov.u64 %edge1, %d4;\n mov.u64 %d4, %edge0;\n mov.u64 %d5, %edge1;"));
    assert!(!emit_mlir(&ir).contains("!llvm.ptr<1>"));
}
#[test]
fn empty_module() {
    let mut ir = program();
    ir.functions.clear();
    assert_eq!(
        emit_ptx(&ir).unwrap_err(),
        "no kernel fn found for PTX emission"
    );
    assert!(emit_spirv_mlir(&ir).is_err());
    assert_eq!(emit_mlir(&ir), "module {\n}\n");
}

fn lower(src: &str) -> IrProgram {
    let mut d = silex_diag::DiagBag::new();
    let mut sm = silex_diag::SourceMap::new();
    let id = sm.add_file("vector.sx", src);
    let m = silex_parser::parse_module(id, src, &mut d).unwrap();
    let mut policy = silex_typeck::BuildPolicy::default();
    policy.capabilities.insert(silex_ast::CapKind::Gpu);
    let p = silex_typeck::check_module_with_policy(&m, None, policy, &mut d)
        .unwrap_or_else(|| panic!("{}", d.render_human(&sm)));
    silex_ir::lower_program(&p, &mut d).unwrap_or_else(|| panic!("{}", d.render_human(&sm)))
}
#[test]
fn typed_device_transfers_and_workgroup_size() {
    let src = include_str!("../../silexc/tests/fixtures/vector.sx")
        .replace("@enclave", "@host")
        .replace("[Confidential]", "")
        .replace("64usize", "128usize");
    let ir = lower(&src);
    let mlir = emit_mlir(&ir);
    let copies: Vec<_> = mlir.lines().filter(|l| l.contains("gpu.memcpy")).collect();
    assert_eq!(copies.len(), 2);
    assert!(copies[0].contains(": memref<?xi8, 1>, memref<?xi8> {silex.direction"));
    assert!(copies[1].contains(": memref<?xi8>, memref<?xi8, 1> {silex.direction"));
    let spv = emit_spirv_mlir(&ir).unwrap();
    for pattern in [
        "dense<[128, 1, 1]>",
        "\"LocalSize\", 128, 1, 1",
        "spirv.Select %cmp",
        "spirv.Select %overflow",
        "%one_i8, %zero_i8 : i1, i8",
        "spirv.INotEqual",
    ] {
        assert!(spv.contains(pattern), "{pattern}: {spv}");
    }
    assert!(
        spv.lines()
            .filter(|l| l.contains("BranchConditional"))
            .all(|l| l.contains("BranchConditional %pred"))
    );
}
#[test]
fn uniform_flag_and_default_workgroup() {
    let ir = lower(
        "module vector kernel fn choose(copy flag:bool){let v:u64=if flag {10u64}else{20u64};}",
    );
    let spv = emit_spirv_mlir(&ir).unwrap();
    assert!(spv.contains("dense<[64, 1, 1]>") && spv.contains("\"LocalSize\", 64, 1, 1"));
    assert!(
        spv.lines()
            .any(|l| l.contains("spirv.INotEqual") && l.ends_with(": i8"))
    );
    assert!(spv.contains("BranchConditional %pred"));
    assert!(
        emit_ptx(&ir)
            .unwrap()
            .contains("ld.param.u64 %d0, [arg0];\n and.b64 %d0, %d0, 255;")
    );
}
#[test]
fn signed_offsets_and_unknown_provenance() {
    let mut ir = program();
    let insts = &mut ir.functions[0].blocks[0].insts;
    insts[2].kind = Op::Load(word(2), -8);
    insts.push(Instruction {
        span: silex_diag::Span::dummy(),
        outputs: vec![],
        kind: Op::Store(word(3), word(2), -8),
    });
    let ptx = emit_ptx(&ir).unwrap();
    assert_eq!(ptx.matches("[%d2-8]").count(), 2);
    ir.functions[0].blocks[0].insts[1].kind = Op::Const(8);
    assert!(emit_ptx(&ir).is_err());
    assert!(emit_mlir(&ir).is_empty());
}

#[test]
fn ptx_rejects_oversized_constant_blocks() {
    for (prior, size) in [
        ("", 2048_u64),
        ("gpu_launch(k,1,64,g);", 2048),
        ("", 1 << 32),
    ] {
        let ir = lower(&format!(
            "module vector kernel fn k(){{}} fn run(let g:cap Gpu){{{prior}gpu_launch(k,1,{size},g);}}"
        ));
        for err in [
            emit_ptx(&ir).unwrap_err(),
            silex_codegen_mlir::emit_ptx_with_metadata(&ir).unwrap_err(),
        ] {
            assert!(err.contains("block_x") && err.contains("1024"), "{err}");
        }
    }
}

#[test]
fn ptx_abi_is_independent_of_debug_info() {
    let mut ir = lower(
        "module vector kernel fn k(let x:Slice[u16]@gpu,inout y:MutSlice[u32]@gpu,copy n:u64){}",
    );
    let expected = silex_codegen_mlir::emit_ptx_with_metadata(&ir).unwrap();
    assert!(expected.0.contains("ro2,rw4,u64"));
    for f in &mut ir.functions {
        f.debug = silex_ir::FunctionDebug::default();
    }
    assert_eq!(
        silex_codegen_mlir::emit_ptx_with_metadata(&ir).unwrap(),
        expected
    );
}
