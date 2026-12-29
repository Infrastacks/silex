#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
include!("common/tdx_mmio.rs");
#[test]
fn objects() {
    check_objects(&[], |_, _, _| {});
}
#[test]
fn authority_and_targets() {
    check_authority_and_targets();
}
#[test]
fn embedded_firewall() {
    check_embedded_firewall();
}

// Keep the internal helper callable for the interpreter. The source ABI
// correctly forbids exporting a region handle through C.
fn probe(bits: u32, write: bool) -> silex_ir::IrProgram {
    let mut d = silex_diag::DiagBag::new();
    let mut ir = silex_ir::lower_program(&checked(&source(bits, write)), &mut d).unwrap();
    ir.functions[0].linkage = silex_ir::Linkage::ExportC;
    ir.functions[0].name = "probe".into();
    silex_ir::verify_ir(&ir).unwrap();
    ir
}

#[test]
fn link_tdx() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    let build=|body:&str| {
    d.source(&format!(r"fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){{
 let u=cap_unsafe(root);
 let r=mmio_region(0xfeb00000u64,4096u64,ReadWrite,u32);
 var words=[0u64;2];
 let dst:MutSlice[u64]=words[..];
 {body}
 }}"));
    d.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--no-cache",
            "--freestanding",
            "--emit=exe",
            "--boot-format=igvm",
            "--boot-tee=tdx",
            "--boot-mmio=0xfeb00000:4096",
            "--boot-dma-shared=16384",
        ],
        TARGET,
        None,
    );
    let image = fs::read(d.0.join("m")).unwrap();
    assert!(image.starts_with(b"IGVM"));
    image
    };
    let baseline=build("");
    let image=build("let status=tee_tdx_mmio_read_u32(r,0usize,inout dst);
 if status==0u64 {tee_tdx_mmio_write_u32(r,4usize,42u32,inout dst);}");
    let tdcall=[0x66,0xf,1,0xcc];
    let count=|bytes:&[u8]|bytes.windows(4).filter(|b|*b==tdcall).count();
    assert_eq!(count(&image),count(&baseline)+2);
    // Locate the IGVM PAGE_DATA directive for the entry page. The first
    // 1024 bytes are reserved for the boot stub, before linked .text.
    let word=|b:&[u8]|u32::from_le_bytes(b[..4].try_into().unwrap()) as usize;
    let page=image[72..24+word(&image[12..])].chunks_exact(32)
        .find(|h|word(h)==0x302 && h[8..16]==0x10_0000u64.to_le_bytes()).unwrap();
    let offset=word(&page[20..]);
    assert_ne!(offset,0);
    let mut guest=&image[offset+1024..offset+4096];
    assert_eq!(count(guest),2);
    for mask in [0x7c,0xfc] {
        let call=guest.windows(4).position(|b|b==tdcall).unwrap();
        let setup=&guest[call.saturating_sub(64)..call];
        // movl $mask,%ecx and movl $0x30,%r11d before this TDCALL.
        assert!(setup.windows(5).any(|b|b==[0xb9,0,mask,0,0]),"{setup:02x?}");
        assert!(setup.windows(6).any(|b|b==[0x41,0xbb,0x30,0,0,0]),"{setup:02x?}");
        guest=&guest[call+4..];
    }
}

#[test]
fn forged_ir() {
    use silex_ir::{IrInst as Op, MemorySpace, verify_ir};
    for (bits,write) in cases() {
        let prog = checked(&source(bits, write));
        let mut sim_diag = silex_diag::DiagBag::new();
        let proof = silex_refine::verify_program(&prog, &mut sim_diag).unwrap();
        let mut tests = Vec::new();
        let mut budget = silex_ir::DataBudget::default();
        assert!(
            silex_codegen_mlir::sim::test_object(&proof, 0, &mut tests, &mut budget, &mut sim_diag)
                .is_none()
        );
        assert!(
            sim_diag.items().iter().any(|diag| diag.message.contains(
                "E0604_UNSUPPORTED_TARGET: LLVM target does not match IR"
            )),
            "u{bits} write={write}: {:?}",
            sim_diag.items()
        );
        let ir = probe(bits, write);
        for triple in ["x86_64-unknown-linux-gnu", "aarch64-unknown-none-elf"] {
            let mut bad = ir.clone();
            bad.source_triple = triple;
            bad.target_layout = silex_ast::TargetLayout::from_triple(Some(triple)).unwrap();
            assert_eq!(verify_ir(&bad).unwrap_err(),["E0604_UNSUPPORTED_TARGET: TDX MMIO requires x86_64-unknown-none-elf"]);
        }
        for result in [
            silex_codegen_mlir::emit_llvm_ir_with_mode(&ir, Some(TARGET), false),
            silex_codegen_mlir::emit_llvm_ir_with_mode(&ir, None, true),
            silex_codegen_mlir::try_emit_mlir_with_mode(&ir, false),
        ] {
            assert!(result.unwrap_err().contains("E0604_UNSUPPORTED_TARGET"));
        }
        for error in 0..8 {
            let mut bad = ir.clone();
            let f = &mut bad.functions[0];
            let (b_idx, i_idx) = f
                .blocks
                .iter()
                .enumerate()
                .find_map(|(bi, b)| {
                    b.insts
                        .iter()
                        .position(|i| {
                            matches!(
                                i.kind,
                                Op::TeeTdxMmioRead { .. } | Op::TeeTdxMmioWrite { .. }
                            )
                        })
                        .map(|ii| (bi, ii))
                })
                .unwrap();
            let sync_def = |f: &mut silex_ir::IrFunction, updated: silex_ir::Value| {
                for p in &mut f.params {
                    if p.id == updated.id {
                        *p = updated;
                    }
                }
                for l in &mut f.locals {
                    if l.ptr.id == updated.id {
                        l.ptr = updated;
                    }
                }
                for b in &mut f.blocks {
                    for p in &mut b.params {
                        if p.id == updated.id {
                            *p = updated;
                        }
                    }
                    for inst in &mut b.insts {
                        for out in &mut inst.outputs {
                            if out.id == updated.id {
                                *out = updated;
                            }
                        }
                    }
                }
            };
            let inst = &mut f.blocks[b_idx].insts[i_idx];
            let mut updated_operand: Option<silex_ir::Value> = None;
            let mut updated_output: Option<silex_ir::Value> = None;
            let mut cleared_output = false;
            let expected = match error {
                0 => {
                    match &mut inst.kind {
                        Op::TeeTdxMmioRead { width, .. } | Op::TeeTdxMmioWrite { width, .. } => {
                            *width = 3;
                        }
                        _ => unreachable!(),
                    }
                    "instruction type mismatch"
                }
                1 => {
                    // Legal width (1 or 2) that disagrees with write payload type,
                    // or bad length operand type for read.
                    match &mut inst.kind {
                        Op::TeeTdxMmioWrite { width, .. } => {
                            *width = if *width == 1 { 2 } else { 1 };
                        }
                        Op::TeeTdxMmioRead { args, .. } => {
                            args[2].ty = silex_ir::I8;
                            updated_operand = Some(args[2]);
                        }
                        _ => unreachable!(),
                    }
                    "instruction type mismatch"
                }
                2 => {
                    let arg = match &mut inst.kind {
                        Op::TeeTdxMmioRead { args, .. } => &mut args[1],
                        Op::TeeTdxMmioWrite { args, .. } => &mut args[2],
                        _ => unreachable!(),
                    };
                    arg.ty = silex_ir::I8;
                    updated_operand = Some(*arg);
                    "instruction type mismatch"
                }
                3 => {
                    let arg = match &mut inst.kind {
                        Op::TeeTdxMmioRead { args, .. } => &mut args[1],
                        Op::TeeTdxMmioWrite { args, .. } => &mut args[2],
                        _ => unreachable!(),
                    };
                    arg.space = MemorySpace::Enclave;
                    updated_operand = Some(*arg);
                    "enclave downgrade without declassification"
                }
                4 => {
                    inst.outputs.clear();
                    cleared_output = true;
                    "instruction type mismatch"
                }
                5 => {
                    inst.outputs[0].ty = silex_ir::I8;
                    updated_output = Some(inst.outputs[0]);
                    "instruction type mismatch"
                }
                6 => {
                    // The fixed arrays reject wrong operand counts at construction.
                    match &inst.kind {
                        Op::TeeTdxMmioRead { args, .. } => {
                            assert!(<[silex_ir::Value; 3]>::try_from(&args[..2]).is_err());
                        }
                        Op::TeeTdxMmioWrite { args, .. } => {
                            assert!(<[silex_ir::Value; 4]>::try_from(&args[..3]).is_err());
                        }
                        _ => unreachable!(),
                    }
                    inst.outputs[0].space = MemorySpace::DmaShared;
                    updated_output = Some(inst.outputs[0]);
                    "invalid GPU operation or memory space"
                }
                _ => {
                    inst.outputs[0].space = MemorySpace::Gpu;
                    updated_output = Some(inst.outputs[0]);
                    "invalid GPU operation or memory space"
                }
            };
            if let Some(op_val) = updated_operand {
                sync_def(f, op_val);
            }
            if let Some(out_val) = updated_output {
                f.ret = Some(out_val.ty);
                f.ret_space = out_val.space;
                if let Some(silex_ir::IrTerminator::Return(Some(ret))) = &mut f.blocks[b_idx].term {
                    assert_eq!(ret.id, out_val.id);
                    *ret = out_val;
                }
            }
            if cleared_output {
                f.ret = None;
                f.blocks[b_idx].term = Some(silex_ir::IrTerminator::Return(None));
            }
            let errors = verify_ir(&bad).unwrap_err();
            assert!(
                errors.iter().any(|e| e.contains(expected)),
                "u{bits} write={write} error={error}: expected {expected:?}, got {errors:?}"
            );
        }
    }
}

#[test]
fn partial_store() {
    let mut cpu=Cpu::new();
    cpu.r[7]=OUT;
    let code=decode(&[0xc7,7,0,0,0,0,0xc3],"<probe>:\n0: c7 07 00 00 00 00 movl $0, (%rdi)\n6: c3 retq");
    assert!(!cpu.run(&code,false,0,0));
    assert_eq!(cpu.words(),[SENTINEL & 0xffff_ffff_0000_0000,SENTINEL,SENTINEL,SENTINEL]);
}
