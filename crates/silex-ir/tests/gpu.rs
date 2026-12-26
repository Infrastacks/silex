use silex_diag::{DiagBag, SourceMap};
fn typed_gpu() -> silex_typeck::TypedProgram {
    let src = include_str!("../../silexc/tests/fixtures/vector.sx");
    let mut d = DiagBag::new();
    let mut sm = SourceMap::new();
    let id = sm.add_file("gpu.sx", src);
    let m = silex_parser::parse_module(id, src, &mut d)
        .unwrap_or_else(|| panic!("{}", d.render_human(&sm)));
    let mut policy = silex_typeck::BuildPolicy::default();
    policy
        .capabilities
        .insert(silex_ast::CapKind::GpuConfidential);
    silex_typeck::check_module_with_policy(&m, None, policy, &mut d)
        .unwrap_or_else(|| panic!("{}", d.render_human(&sm)))
}
fn gpu() -> silex_ir::IrProgram {
    silex_ir::lower_program(&typed_gpu(), &mut DiagBag::new()).unwrap()
}
#[test]
fn duplicate_kernels_have_distinct_symbols() {
    let mut p = typed_gpu();
    p.mono_fns[0].name = "vec_add".into();
    let mut second = p.mono_fns[0].clone();
    second.id = silex_typeck::types::MonoFnId(2);
    p.mono_fns.push(second);
    let ir = silex_ir::lower_program(&p, &mut DiagBag::new()).unwrap();
    assert_eq!(ir.functions[0].name, "vec_add");
    assert_ne!(ir.functions[0].name, ir.functions[2].name);
    assert!(ir.to_text().contains("GpuLaunch @vec_add "));
}
#[test]
fn gpu_program() {
    let ir = gpu();
    verify_ir(&ir).unwrap();
    let text = ir.to_text();
    assert!(text.contains("GpuKernel fn add") && text.contains("GpuLaunch"));
    assert_eq!(text.matches("confidential: true").count(), 3);
}
use silex_ir::{Instruction, IrInst as I, IrTerminator, MemorySpace, verify_ir};
#[test]
fn reject_leaky_transfer_and_bad_launch() {
    let mut ir = gpu();
    for i in ir.functions[1].blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let I::GpuCopyTo { confidential, .. } = &mut i.kind {
            *confidential = false;
        }
    }
    assert!(verify_ir(&ir).is_err());
    for n in 0..2 {
        let mut ir = gpu();
        let cmp = ir.functions[1]
            .blocks
            .iter_mut()
            .flat_map(|b| &mut b.insts)
            .filter(|i| matches!(i.kind, I::Compare("eq", _, _)))
            .nth(n)
            .unwrap();
        if let I::Compare(_, x, y) = cmp.kind {
            cmp.kind = I::Compare("ne", x, y);
        }
        assert!(verify_ir(&ir).is_err());
    }
}
#[test]
fn reject_cross_domain_access() {
    let mut ir = gpu();
    let host = &mut ir.functions[1];
    let ptr = host.params[4];
    let mut v = silex_ir::Value {
        space: MemorySpace::Host,
        ..ptr
    };
    v.id = 1000;
    host.blocks[0].insts.insert(
        0,
        Instruction {
            span: silex_diag::Span::dummy(),
            outputs: vec![v],
            kind: I::Load(ptr, 0),
        },
    );
    assert!(verify_ir(&ir).is_err());
    let mut ir = gpu();
    let mut helper = ir.functions[1].clone();
    helper.name = "helper".into();
    helper.params = vec![silex_ir::Value {
        space: MemorySpace::Host,
        ..ptr
    }];
    helper.pointers = vec![true];
    helper.param_signed = vec![false];
    helper.locals.clear();
    helper.blocks = vec![silex_ir::IrBlock {
        term_span: None,
        term: Some(IrTerminator::Return(None)),
        ..Default::default()
    }];
    ir.functions.push(helper);
    verify_ir(&ir).unwrap();
    ir.functions[1].blocks[0].insts.insert(
        0,
        Instruction {
            span: silex_diag::Span::dummy(),
            outputs: vec![],
            kind: I::Call(2, vec![ptr]),
        },
    );
    assert!(verify_ir(&ir).is_err());
    ir.functions[1].blocks[0].insts.remove(0);
    let mut a = ir.functions[0].params[0];
    a.space = MemorySpace::Host;
    a.id = 1001;
    ir.functions[0].blocks[0].insts.extend([
        Instruction {
            span: silex_diag::Span::dummy(),
            outputs: vec![a],
            kind: I::Const(0),
        },
        Instruction {
            span: silex_diag::Span::dummy(),
            outputs: vec![],
            kind: I::Call(2, vec![a]),
        },
    ]);
    assert!(verify_ir(&ir).is_err());
    let mut ir = gpu();
    let kernel = &mut ir.functions[0];
    let mut ptr = kernel.params[0];
    ptr.space = MemorySpace::Enclave;
    ptr.id = 1001;
    kernel.blocks[0].insts.extend([
        Instruction {
            span: silex_diag::Span::dummy(),
            outputs: vec![ptr],
            kind: I::Const(0),
        },
        Instruction {
            span: silex_diag::Span::dummy(),
            outputs: vec![v],
            kind: I::Load(ptr, 0),
        },
    ]);
    assert!(verify_ir(&ir).is_err());
}
#[test]
fn host_cannot_compare_gpu_handles_or_reuse_dma_predicates() {
    let mut ir = gpu();
    let host = &mut ir.functions[1];
    let ptr = host.params[4];
    let zero = silex_ir::Value {
        id: 1000,
        space: MemorySpace::Host,
        ..ptr
    };
    let result = silex_ir::Value {
        id: 1001,
        ty: silex_ir::I8,
        ..zero
    };
    host.blocks[0].insts.splice(
        0..0,
        [
            Instruction {
                span: silex_diag::Span::dummy(),
                outputs: vec![zero],
                kind: I::Const(0),
            },
            Instruction {
                span: silex_diag::Span::dummy(),
                outputs: vec![result],
                kind: I::Compare("ne", ptr, zero),
            },
        ],
    );
    assert!(verify_ir(&ir).is_err());
    let mut ir = gpu();
    let host = &mut ir.functions[1];
    let cond = host.blocks[0].insts.last().unwrap().outputs[0];
    host.blocks[2].insts.insert(
        1,
        Instruction {
            span: silex_diag::Span::dummy(),
            outputs: vec![result],
            kind: I::Binary("or", cond, cond),
        },
    );
    assert!(verify_ir(&ir).is_err());
}

fn rejected(ir: &silex_ir::IrProgram, reason: &str) {
    let errors = verify_ir(ir).unwrap_err();
    assert!(errors.iter().any(|s| s.contains(reason)), "{errors:?}");
}
fn extra_param(f: &mut silex_ir::IrFunction, space: MemorySpace, pointer: bool) -> silex_ir::Value {
    let v = silex_ir::Value {
        id: 1000 + f.params.len(),
        ty: silex_ir::I64,
        space,
    };
    f.params.push(v);
    f.pointers.push(pointer);
    f.param_signed.push(false);
    v
}
#[test]
fn confidential_download_and_launch_are_program_wide() {
    for launch in [false, true] {
        let mut ir = gpu();
        for i in ir.functions[1].blocks.iter_mut().flat_map(|b| &mut b.insts) {
            match &mut i.kind {
                I::GpuLaunch { confidential, .. } if launch => *confidential = false,
                I::GpuCopyFrom { confidential, .. } if !launch => *confidential = false,
                _ => (),
            }
        }
        rejected(&ir, "plain download or launch");
    }
    let mut ir = gpu();
    let f = &mut ir.functions[1];
    let host = extra_param(f, MemorySpace::Host, true);
    for i in f.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let I::GpuCopyFrom { dst_ptr, .. } = &mut i.kind {
            *dst_ptr = host;
        }
    }
    rejected(&ir, "invalid GPU operation");
}
#[test]
fn kernel_abi_and_slot_spaces() {
    for (space, pointer) in [(MemorySpace::Host, true), (MemorySpace::Gpu, false)] {
        let mut ir = gpu();
        extra_param(&mut ir.functions[0], space, pointer);
        rejected(&ir, "invalid kernel parameter");
    }
    for (id, space, arena) in [
        (0, MemorySpace::Host, false),
        (0, MemorySpace::Gpu, true),
        (1, MemorySpace::Gpu, false),
    ] {
        let mut ir = gpu();
        ir.functions[id].locals.push(silex_ir::Slot {
            shared: false,
            ptr: silex_ir::Value {
                id: 1000,
                ty: silex_ir::I64,
                space,
            },
            size: 8,
            align: 8,
            arena,
        });
        rejected(&ir, "slot space");
    }
}
#[test]
fn shared_slot_layout_must_include_padding() {
    let mut ir = gpu();
    for (id, size) in [(1000, 1), (1001, 8)] {
        ir.functions[0].locals.push(silex_ir::Slot {
            shared: true,
            ptr: silex_ir::Value {
                id,
                ty: silex_ir::I64,
                space: MemorySpace::Gpu,
            },
            size,
            align: size,
            arena: false,
        });
    }
    rejected(&ir, "invalid shared slot layout");
}
#[test]
fn forged_kernel_addresses_and_launch_descriptors() {
    for store in [false, true] {
        let mut ir = gpu();
        let f = &mut ir.functions[0];
        let fake = silex_ir::Value {
            id: 1000,
            ..f.params[0]
        };
        let out = silex_ir::Value { id: 1001, ..fake };
        f.blocks[0].insts.extend([
            Instruction {
                span: silex_diag::Span::dummy(),
                outputs: vec![fake],
                kind: I::Const(8),
            },
            Instruction {
                span: silex_diag::Span::dummy(),
                outputs: if store { vec![] } else { vec![out] },
                kind: if store {
                    I::Store(fake, fake, 0)
                } else {
                    I::Load(fake, 0)
                },
            },
        ]);
        rejected(&ir, "unknown kernel address");
    }
    for n in [0, 1] {
        let mut ir = gpu();
        for i in ir.functions[1].blocks.iter_mut().flat_map(|b| &mut b.insts) {
            if let I::GpuLaunch { args, .. } = &mut i.kind {
                args[n] = args[3];
            }
        }
        rejected(&ir, "invalid GPU operation");
    }
}
#[test]
fn split_guard_traps_cannot_write() {
    let mut ir = gpu();
    let f = &mut ir.functions[1];
    let Some(IrTerminator::Branch(_, (fail, _), _)) = f.blocks[0].term else {
        panic!()
    };
    f.blocks[fail].insts.insert(
        0,
        Instruction {
            span: silex_diag::Span::dummy(),
            outputs: vec![],
            kind: I::Store(f.params[1], f.params[0], 0),
        },
    );
    rejected(&ir, "matching length guard");
}
#[test]
fn enclave_values_cannot_be_relabelled() {
    use MemorySpace::{Enclave, Host};
    let mut ir = gpu();
    let f = &mut ir.functions[1];
    let src = f.params[0];
    assert_eq!(src.space, Enclave);
    let dst = extra_param(f, Host, true);
    let out = silex_ir::Value { id: 2000, ..dst };
    verify_ir(&ir).unwrap();
    for kind in [
        I::Load(src, 0),
        I::Binary("add", src, src),
        I::Store(src, dst, 0),
        I::Move(dst, src, dst),
    ] {
        let mut bad = ir.clone();
        let outputs = if matches!(kind, I::Load(..) | I::Binary(..)) {
            vec![out]
        } else {
            vec![]
        };
        bad.functions[1].blocks[0].insts.insert(
            0,
            Instruction {
                span: silex_diag::Span::dummy(),
                outputs,
                kind,
            },
        );
        assert!(verify_ir(&bad).is_err());
    }
    let mut callee = ir.functions[1].clone();
    callee.params = vec![dst];
    callee.pointers = vec![true];
    callee.param_signed = vec![false];
    callee.locals.clear();
    callee.blocks = vec![silex_ir::IrBlock {
        term_span: None,
        term: Some(IrTerminator::Return(None)),
        ..Default::default()
    }];
    ir.functions.push(callee);
    ir.functions[1].blocks[0].insts.insert(
        0,
        Instruction {
            span: silex_diag::Span::dummy(),
            outputs: vec![],
            kind: I::Call(2, vec![src]),
        },
    );
    rejected(&ir, "invalid GPU operation");
    ir.functions[1].blocks[0].insts.remove(0);
    let f = &mut ir.functions[1];
    let Some(IrTerminator::Branch(_, _, (ok, args))) = &mut f.blocks[0].term else {
        panic!()
    };
    args.push(src);
    let ok = *ok;
    f.blocks[ok].params.push(out);
    rejected(&ir, "invalid edge");
}
