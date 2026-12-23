use silex_diag::{DiagBag, FileId};
use silex_ir::{IrInst, IrProgram, MemorySpace, lower_program, verify_ir};
fn lower() -> IrProgram {
    let src = r#"
module sample
fn consume(copy a:[u8;32]@enclave){}
export "C" fn key_at(let d:cap Declassify,let i:usize)->u8{let k:[u8;32]@enclave=[42u8;32];consume(k);declassify(k[i],d)}
fn attempt(let n:usize)->Result[u8,AllocErr]@enclave{
 var a:Arena[8]@enclave=Arena::new();
 let b=arena_alloc(inout a,n)?;
 b[0]=42;
 Result::Ok(b[0])
}
export "C" fn exits(let d:cap Declassify,let n:usize)->u8{
 var outer:Arena[11]@enclave=Arena::new();
 arena_reset(inout outer);
 for i in 0usize..2usize {var inner:Arena[9]@enclave=Arena::new();if i==0{continue;}break;}
 let code=match attempt(n){Ok(x)=>x,Err(_)=>1u8};
 return declassify(code,d);
}
export "C" fn fetch(let s:Slice[u8]@dma_shared,inout d:MutSlice[u8]){copy_from_dma(s,inout d);}
export "C" fn send_bytes(let s:Slice[u8],inout d:MutSlice[u8]@dma_shared){copy_to_dma(s,inout d);}
"#;
    let mut d = DiagBag::new();
    let m = silex_parser::parse_module(FileId(0), src, &mut d).unwrap();
    let mut policy = silex_typeck::BuildPolicy::default();
    policy.capabilities.insert(silex_ast::CapKind::Declassify);
    let p = silex_typeck::check_module_with_policy(&m, None, policy, &mut d).unwrap();
    lower_program(&p, &mut d).unwrap()
}
#[test]
fn security_operations() {
    let ir = lower();
    let text = ir.to_text();
    assert_eq!(text, lower().to_text());
    for name in [
        "@enclave",
        "@dma_shared",
        "@host",
        "DeclassifyBarrier",
        "BoundsCheck",
        "elidable: false",
        "TrapIf",
        "DmaCopyFrom",
        "DmaCopyTo",
    ] {
        assert!(text.contains(name), "{name}");
    }
    for inst in ir
        .functions
        .iter()
        .flat_map(|f| &f.blocks)
        .flat_map(|b| &b.insts)
    {
        match inst.kind {
            IrInst::DmaCopyFrom { src_ptr, .. } => {
                assert_eq!(src_ptr.space, MemorySpace::DmaShared);
            }
            IrInst::DmaCopyTo { dst_ptr, .. } => assert_eq!(dst_ptr.space, MemorySpace::DmaShared),
            _ => {}
        }
    }
}
#[test]
fn reject_missing_cleanup_on_each_reachable_exit() {
    let ir = lower();
    let mut rejected = 0;
    for (fid, f) in ir.functions.iter().enumerate() {
        for (bid, b) in f.blocks.iter().enumerate() {
            for (idx, i) in b.insts.iter().enumerate() {
                if matches!(i.kind, IrInst::VolatileZeroize { .. }) {
                    let mut broken = ir.clone();
                    broken.functions[fid].blocks[bid].insts.remove(idx);
                    if verify_ir(&broken).is_err() {
                        rejected += 1;
                    }
                }
            }
        }
    }
    assert!(
        rejected >= 5,
        "try failure, success, continue, break, return: {rejected}"
    );
}
#[test]
fn malformed_ssa() {
    let mut ir = lower();
    let b = &mut ir.functions[0].blocks[0];
    b.term = None;
    assert!(verify_ir(&ir).is_err());
    let mut ir = lower();
    let f = &mut ir.functions[0];
    f.params[0].ty = silex_ir::I8;
    assert!(verify_ir(&ir).is_err());
}

#[test]
fn reject_unguarded_dma() {
    let mut ir = lower();
    for block in ir.functions.iter_mut().flat_map(|f| &mut f.blocks) {
        block.insts.retain(|i| {
            !matches!(
                i.kind,
                IrInst::TrapIf {
                    reason: silex_ir::TrapReason::DmaLength,
                    ..
                }
            )
        });
    }
    assert!(verify_ir(&ir).is_err());
}

#[test]
fn enclave_local_wiped_on_return_and_bounds_trap() {
    let ir = lower();
    let fid = ir
        .functions
        .iter()
        .position(|f| f.name == "key_at")
        .unwrap();
    let f = &ir.functions[fid];
    let key = f
        .locals
        .iter()
        .find(|s| !s.arena && s.ptr.space == MemorySpace::Enclave && s.size == 32)
        .unwrap();
    let copy = f
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .find_map(|i| match &i.kind {
            IrInst::Call(_, args) => Some(args[0]),
            _ => None,
        })
        .unwrap();
    assert_ne!(copy, key.ptr);
    assert_eq!(copy.space, MemorySpace::Enclave);
    let mut unguarded = ir.clone();
    let bounds = unguarded.functions[fid]
        .blocks
        .iter_mut()
        .find(|b| {
            b.insts
                .iter()
                .any(|i| matches!(i.kind, IrInst::BoundsCheck { .. }))
        })
        .unwrap();
    let Some(silex_ir::IrTerminator::Branch(cond, _, _)) = bounds.term else {
        panic!("expected bounds branch")
    };
    bounds.insts.push(silex_ir::Instruction {
        span: silex_diag::Span::dummy(),
        outputs: vec![],
        kind: IrInst::TrapIf {
            cond,
            reason: silex_ir::TrapReason::Bounds,
        },
    });
    assert!(
        verify_ir(&unguarded)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("unwiped enclave slot at conditional trap"))
    );
    let (mut returned, mut trapped) = (false, false);
    for (bid, b) in f.blocks.iter().enumerate() {
        let trap = matches!(b.term, Some(silex_ir::IrTerminator::Trap));
        if !trap && !matches!(b.term, Some(silex_ir::IrTerminator::Return(_))) {
            continue;
        }
        let mut broken = ir.clone();
        broken.functions[fid].blocks[bid]
            .insts
            .retain(|i| !matches!(i.kind,IrInst::VolatileZeroize{ptr,len:32} if ptr==key.ptr));
        if verify_ir(&broken).is_err() {
            let mut missing_copy = ir.clone();
            missing_copy.functions[fid].blocks[bid]
                .insts
                .retain(|i| !matches!(i.kind,IrInst::VolatileZeroize{ptr,len:32} if ptr==copy));
            assert!(verify_ir(&missing_copy).is_err());
            trapped |= trap;
            returned |= !trap;
        }
    }
    assert!(returned && trapped);
}

#[test]
fn aggregate_return_precedes_cleanup() {
    let ir = lower();
    let mut checked = 0;
    for f in ir.functions.iter().filter(|f| f.sret.is_some()) {
        for b in &f.blocks {
            if matches!(b.term, Some(silex_ir::IrTerminator::Return(_))) {
                let copied = b
                    .insts
                    .iter()
                    .position(|i| matches!(i.kind,IrInst::Move(dst,..) if dst==f.params[0]))
                    .unwrap();
                let wiped = b
                    .insts
                    .iter()
                    .position(|i| matches!(i.kind, IrInst::VolatileZeroize { .. }))
                    .unwrap();
                assert!(copied < wiped);
                checked += 1;
            }
        }
    }
    assert!(checked >= 2);
}

#[test]
fn ct_result_cannot_lose_its_domain() {
    let src = "module ct
        fn pick(let c:u8@enclave)->u64@enclave{ct_select_u64(c,1,2)}
        fn eq(let a:u64@enclave)->u8@enclave{ct_eq_u64(0,a)}
        fn bytes(let a:Slice[u8]@enclave,let b:Slice[u8])->u8@enclave{ct_eq_bytes(a,b)}";
    let mut d = DiagBag::new();
    let module = silex_parser::parse_module(FileId(0), src, &mut d).unwrap();
    let program = silex_typeck::check_module(&module, &mut d).unwrap();
    let mut ir = lower_program(&program, &mut d).unwrap_or_else(|| panic!("{:?}", d.items()));
    assert!(silex_ir::canonical_target(Some("x86_64-apple-darwin")).is_err());
    let mut count = 0;
    for inst in ir
        .functions
        .iter_mut()
        .flat_map(|f| &mut f.blocks)
        .flat_map(|b| &mut b.insts)
    {
        if matches!(
            inst.kind,
            IrInst::CtEq(..) | IrInst::CtSelect(..) | IrInst::CtEqBytes(..)
        ) {
            assert_eq!(inst.outputs[0].space, MemorySpace::Enclave);
            inst.outputs[0].space = MemorySpace::Host;
            count += 1;
        }
    }
    assert_eq!(count, 3);
    assert!(verify_ir(&ir).is_err());
}

#[test]
fn invalid_constant_payloads_fail_closed() {
    use silex_ast::IntPrim;
    use silex_typeck::types::ConstVal;
    let mut d = DiagBag::new();
    let module = silex_parser::parse_module(
        FileId(0),
        "module sample const K:u8=1; fn get()->u8{K}",
        &mut d,
    )
    .unwrap();
    let mut p = silex_typeck::check_module(&module, &mut d).unwrap();
    let mut ir = lower_program(&p, &mut d).unwrap();
    ir.rodata.clear();
    assert!(verify_ir(&ir).is_err());
    for value in [
        ConstVal::Unit,
        ConstVal::Bool(true),
        ConstVal::Int {
            ty: IntPrim::U8,
            bits: 256,
            negative: false,
        },
        ConstVal::Int {
            ty: IntPrim::I8,
            bits: 1,
            negative: false,
        },
    ] {
        p.consts[0].value = value;
        assert!(lower_program(&p, &mut DiagBag::new()).is_none());
    }
}

#[test]
fn forged_atomic_orders_do_not_pass_verification() {
    use silex_ir::AtomicOrdering::{Acquire, Relaxed, Release};
    let mut d = DiagBag::new();
    let m=silex_parser::parse_module(FileId(0),"module atomic fn run(){let a=atomic_u64_new(1u64);atomic_store(a,1u64,Release);atomic_load(a,Acquire);atomic_cas(a,0u64,1u64,Acquire,Relaxed);}",&mut d).unwrap();
    let p = silex_typeck::check_module(&m, &mut d).unwrap();
    let ir = lower_program(&p, &mut d).unwrap();
    verify_ir(&ir).unwrap();
    for n in 0..3 {
        let mut invalid = ir.clone();
        for i in invalid
            .functions
            .iter_mut()
            .flat_map(|f| &mut f.blocks)
            .flat_map(|b| &mut b.insts)
        {
            match (&mut i.kind, n) {
                (IrInst::AtomicLoad(_, order), 0) => *order = Release,
                (IrInst::AtomicStore(_, _, order), 1) => *order = Acquire,
                (IrInst::AtomicCas(_, _, _, success, failure), 2) => {
                    *success = Relaxed;
                    *failure = Acquire;
                }
                _ => {}
            }
        }
        assert!(verify_ir(&invalid).is_err());
    }
}
