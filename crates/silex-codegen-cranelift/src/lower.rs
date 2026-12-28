//! Translate verified Silex SSA to CLIF, preserving the native dev ABI.
use crate::Res;
use cranelift_codegen::{
    ir::{
        AbiParam, InstBuilder, MemFlags, StackSlotData, StackSlotKind, TrapCode, Type, Value,
        condcodes::IntCC as C,
        types::{I8, I32, I64},
    },
    isa::CallConv,
};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};
use cranelift_module::{DataDescription, Linkage, Module};
use cranelift_object::ObjectModule;
use silex_ir::{IrInst as Op, IrProgram, IrTerminator as Term, IrType, Linkage as Abi};
use silex_typeck::intrinsics::FsOp;
use std::collections::HashMap;
const TRAP: TrapCode = TrapCode::unwrap_user(1);
fn ty(t: IrType) -> Type {
    match t {
        IrType::F32 => cranelift_codegen::ir::types::F32,
        IrType::F64 => cranelift_codegen::ir::types::F64,
        _ => Type::int(u16::from(t.bits())).unwrap(),
    }
}
fn param(t: IrType, signed: bool) -> AbiParam {
    let a = AbiParam::new(ty(t));
    if t.bits() >= 32 {
        a
    } else if signed {
        a.sext()
    } else {
        a.uext()
    }
}
pub fn compile(
    program: &IrProgram,
    module: &mut ObjectModule,
    debug: bool,
) -> Res<Vec<crate::dwarf::Code>> {
    let mut code = vec![];
    assert!(
        program
            .functions
            .iter()
            .all(|f| !f.name.starts_with("__silex_ct_"))
    );
    let mut globals = vec![];
    for (index, bytes) in program.rodata.iter().enumerate() {
        let data_id = module.declare_anonymous_data(false, false)?;
        let mut data = DataDescription::new();
        data.set_align(program.data_alignment(index));
        data.define(bytes.clone().into_boxed_slice());
        module.define_data(data_id, &data)?;
        globals.push(data_id);
    }
    let mut mmio = [None; 9];
    let mut ids = vec![];
    let mut helpers = HashMap::new();
    for inst in program
        .functions
        .iter()
        .flat_map(|f| &f.blocks)
        .flat_map(|b| &b.insts)
    {
        if let Some(index) = mmio_index(inst)
            && mmio[index].is_none()
        {
            mmio[index] = Some(mmio_helper(module, index)?);
        }
        if let Some(name) = ct_name(&inst.kind)
            && !helpers.contains_key(name)
        {
            let barrier = if let Some(&id) = helpers.get(BARRIER) {
                id
            } else {
                let id = ct_helper(module, BARRIER, None)?;
                helpers.insert(BARRIER, id);
                id
            };
            helpers.insert(name, ct_helper(module, name, Some(barrier))?);
        }
    }
    let extend = module.isa().triple().to_string() != "aarch64-unknown-linux-gnu";
    for fun in &program.functions {
        let mut sig = module.make_signature();
        if fun.linkage == Abi::InternalFast {
            sig.call_conv = CallConv::Fast;
        }
        if let Some(t) = fun.ret {
            sig.returns.push(if extend {
                param(t, fun.ret_signed)
            } else {
                AbiParam::new(ty(t))
            });
        }
        for (n, arg) in fun.params.iter().enumerate() {
            sig.params.push(
                if !extend || sig.call_conv == CallConv::AppleAarch64 && n >= 8 {
                    AbiParam::new(ty(arg.ty))
                } else {
                    param(arg.ty, fun.param_signed[n])
                },
            );
        }
        if fun.linkage == Abi::GpuKernel {
            ids.push(None);
            continue;
        }
        ids.push(Some(match fun.linkage {
            Abi::GpuKernel => unreachable!(),
            Abi::InternalC | Abi::InternalFast => module.declare_anonymous_function(&sig)?,
            Abi::Entry | Abi::ExportC => {
                module.declare_function(&fun.name, Linkage::Export, &sig)?
            }
            Abi::ExternC => module.declare_function(&fun.name, Linkage::Import, &sig)?,
        }));
    }
    for (index, (fun, &id)) in program.functions.iter().zip(&ids).enumerate() {
        let Some(id) = id else { continue };
        if fun.linkage == Abi::ExternC {
            continue;
        }
        let mut ctx = module.make_context();
        ctx.func.signature = module
            .declarations()
            .get_function_decl(id)
            .signature
            .clone();
        let mut fb = FunctionBuilderContext::new();
        let mut b = FunctionBuilder::new(&mut ctx.func, &mut fb);
        let mut spans = vec![];
        let mut mark = |b: &mut FunctionBuilder<'_>, span| -> Res<()> {
            if debug {
                let n = u32::try_from(spans.len())?
                    .checked_add(1)
                    .ok_or("too many debug spans")?;
                spans.push(span);
                b.set_srcloc(cranelift_codegen::ir::SourceLoc::new(n));
            }
            Ok(())
        };
        let mut slots = vec![];
        let mut values = HashMap::new();
        let blocks: Vec<_> = fun
            .blocks
            .iter()
            .map(|block| {
                let label = b.create_block();
                for arg in &block.params {
                    values.insert(arg.id, b.append_block_param(label, ty(arg.ty)));
                }
                label
            })
            .collect();
        b.append_block_params_for_function_params(blocks[0]);
        for (arg, &v) in fun.params.iter().zip(b.block_params(blocks[0])) {
            values.insert(arg.id, v);
        }
        b.switch_to_block(blocks[0]);
        mark(&mut b, fun.span)?;
        // An indirect parameter has no local slot. Save its address before
        // register allocation can reuse the incoming argument register.
        if debug {
            for var in &fun.debug.variables {
                if fun.pointers.get(var.address.id) == Some(&true) {
                    let ss = b.create_sized_stack_slot(StackSlotData::new(
                        StackSlotKind::ExplicitSlot,
                        8,
                        3,
                    ));
                    b.ins().stack_store(values[&var.address.id], ss, 0);
                    slots.push((var.address.id, 8, ss));
                }
            }
        }
        for slot in &fun.locals {
            let ss = b.create_sized_stack_slot(StackSlotData::new(
                StackSlotKind::ExplicitSlot,
                slot.size
                    .checked_add(slot.align.saturating_sub(16))
                    .ok_or("stack layout overflow")?
                    .try_into()?,
                slot.align.min(16).trailing_zeros().try_into()?,
            ));
            if debug {
                slots.push((slot.ptr.id, slot.align, ss));
            }
            let base = b.ins().stack_addr(I64, ss, 0);
            let ptr = if slot.align > 16 {
                let rounded = b.ins().iadd_imm(base, i64::try_from(slot.align - 1)?);
                b.ins().band_imm(rounded, -i64::try_from(slot.align)?)
            } else {
                base
            };
            values.insert(slot.ptr.id, ptr);
        }
        // Visit dominators first. Unreachable continuations need no machine code.
        let mut todo = vec![0];
        let mut seen = vec![false; blocks.len()];
        while let Some(index) = todo.pop() {
            if std::mem::replace(&mut seen[index], true) {
                continue;
            }
            if index != 0 {
                b.switch_to_block(blocks[index]);
            }
            let block = &fun.blocks[index];
            for inst in silex_ir::scalarize(&block.insts)?.iter() {
                mark(&mut b, inst.span)?;
                let args: Vec<_> = inst.kind.inputs().iter().map(|v| values[&v.id]).collect();
                let dst = || ty(inst.outputs[0].ty);
                let flags = MemFlags::new();
                let mut outputs = vec![];
                let result = match &inst.kind {
                    op @ (Op::CtEq(..) | Op::CtSelect(..) | Op::CtEqBytes(..)) => {
                        let f = module.declare_func_in_func(helpers[ct_name(op).unwrap()], b.func);
                        let call = b.ins().call(f, &args);
                        b.inst_results(call)[0]
                    }
                    // Cranelift atomics are side-effecting and sequentially consistent.
                    Op::DmaAtomicLoad(..) | Op::AtomicLoad(..) => {
                        b.ins().atomic_load(dst(), flags, args[0])
                    }
                    Op::DmaAtomicStore(..) | Op::AtomicStore(..) => {
                        b.ins().atomic_store(flags, args[1], args[0]);
                        continue;
                    }
                    Op::DmaAtomicFetchAdd(..) | Op::AtomicFetchAdd(..) => b.ins().atomic_rmw(
                        dst(),
                        flags,
                        cranelift_codegen::ir::AtomicRmwOp::Add,
                        args[0],
                        args[1],
                    ),
                    Op::DmaAtomicCas(..) | Op::AtomicCas(..) => {
                        b.ins().atomic_cas(flags, args[0], args[1], args[2])
                    }
                    Op::ParForChunks { .. } | Op::ThreadSpawn { .. } | Op::ThreadJoin { .. } => {
                        use silex_typeck::intrinsics::ThreadOp;
                        let mut sig = module.make_signature();
                        let (op, mut inputs, sizes) = match &inst.kind {
                            Op::ParForChunks {
                                trampoline_idx,
                                elem_size,
                                ..
                            } => {
                                let target = module.declare_func_in_func(
                                    ids[*trampoline_idx].ok_or("missing parallel trampoline")?,
                                    b.func,
                                );
                                sig.returns.push(AbiParam::new(I32));
                                let mut inputs = vec![b.ins().func_addr(I64, target)];
                                inputs.extend(args);
                                (ThreadOp::ParForChunks, inputs, vec![elem_size])
                            }
                            Op::ThreadSpawn {
                                trampoline_idx,
                                arg_size,
                                arg_align,
                                ret_size,
                                ret_align,
                                ..
                            } => {
                                let target = module.declare_func_in_func(
                                    ids[*trampoline_idx].ok_or("missing trampoline")?,
                                    b.func,
                                );
                                sig.returns.push(AbiParam::new(I64));
                                (
                                    ThreadOp::Spawn,
                                    vec![b.ins().func_addr(I64, target), args[0]],
                                    vec![arg_size, arg_align, ret_size, ret_align],
                                )
                            }
                            Op::ThreadJoin {
                                ret_size,
                                ret_align,
                                ..
                            } => (ThreadOp::Join, args, vec![ret_size, ret_align]),
                            _ => unreachable!(),
                        };
                        for n in sizes {
                            inputs.push(b.ins().iconst(I64, i64::try_from(*n)?));
                        }
                        sig.params.resize(inputs.len(), AbiParam::new(I64));
                        let id = module.declare_function(op.symbol(), Linkage::Import, &sig)?;
                        let function = module.declare_func_in_func(id, b.func);
                        let call = b.ins().call(function, &inputs);
                        if inst.outputs.is_empty() {
                            continue;
                        }
                        b.inst_results(call)[0]
                    }
                    op @ (Op::Host(..)
                    | Op::Fs(
                        FsOp::MmapRo
                        | FsOp::MmapRoStrict
                        | FsOp::MmapClose
                        | FsOp::Open
                        | FsOp::Read
                        | FsOp::ReadEnclave
                        | FsOp::Write
                        | FsOp::Pread
                        | FsOp::Pwrite
                        | FsOp::Sync
                        | FsOp::Close,
                        ..,
                    )
                    | Op::Proc(..)
                    | Op::Net(..)) => {
                        let (symbol, values) = op.native_call().unwrap();
                        let mut sig = module.make_signature();
                        sig.params
                            .extend(values.iter().map(|v| AbiParam::new(ty(v.ty))));
                        sig.returns.push(AbiParam::new(I32));
                        let id = module.declare_function(symbol, Linkage::Import, &sig)?;
                        let function = module.declare_func_in_func(id, b.func);
                        let call = b.ins().call(function, &args);
                        b.inst_results(call)[0]
                    }
                    Op::WasiClockTimeGet(..)
                    | Op::WasiRandomGet(..)
                    | Op::WasiFdRead(..)
                    | Op::WasiFdWrite(..)
                    | Op::WasiPathOpenRo(..)
                    | Op::WasiPathOpenCreate(..)
                    | Op::WasiFdReadHandle(..)
                    | Op::WasiFdWriteHandle(..)
                    | Op::WasiFdClose(..) => {
                        return Err("WASI requires LLVM wasm32-wasip1".into());
                    }
                    Op::TeeVmgexit(..)
                    | Op::TeePvalidate(..)
                    | Op::TeeTdcall(..)
                    | Op::TeeTdcallRtmrExtend(..)
                    | Op::PioIn(..)
                    | Op::PioOut(..) => {
                        return Err(
                            "E0604_UNSUPPORTED_TARGET: port I/O or TEE operations require freestanding x86_64"
                                .into(),
                        );
                    }
                    Op::MmioRead(_) | Op::MmioWrite(..) | Op::MmioFence => {
                        let id = mmio[mmio_index(inst).unwrap()].unwrap();
                        let f = module.declare_func_in_func(id, b.func);
                        let call = b.ins().call(f, &args);
                        if inst.outputs.is_empty() {
                            continue;
                        }
                        b.inst_results(call)[0]
                    }
                    Op::MmioWidths(n) | Op::Const(n) => {
                        let t = dst();
                        let bits = match t.bits() {
                            8 => n & 0xff,
                            16 => n & 0xffff,
                            32 => n & 0xffff_ffff,
                            _ => *n,
                        };
                        b.ins().iconst(t, bits)
                    }
                    Op::Bytes(index) => {
                        let data_id = globals[*index];
                        let gv = module.declare_data_in_func(data_id, b.func);
                        b.ins().global_value(I64, gv)
                    }
                    Op::Binary(..) if inst.kind.window_width().is_some() => {
                        b.ins().isub(args[0], args[1])
                    }
                    Op::Binary(op, ..) => binary(&mut b, op, args[0], args[1]),
                    Op::Checked(op, ..) => {
                        let (value, flag) = checked(&mut b, op, args[0], args[1]);
                        outputs.push(value);
                        flag
                    }
                    Op::Compare(op, x, _) if x.ty.float() => {
                        use cranelift_codegen::ir::condcodes::FloatCC as F;
                        b.ins().fcmp(
                            match *op {
                                "oeq" => F::Equal,
                                "une" => F::NotEqual,
                                "olt" => F::LessThan,
                                "ole" => F::LessThanOrEqual,
                                "ogt" => F::GreaterThan,
                                "oge" => F::GreaterThanOrEqual,
                                _ => unreachable!(),
                            },
                            args[0],
                            args[1],
                        )
                    }
                    Op::Compare(op, ..) => b.ins().icmp(cond(op), args[0], args[1]),
                    Op::Cast(op, x) => match *op {
                        "bitcast" if ty(x.ty) == dst() => args[0],
                        "bitcast" => b.ins().bitcast(dst(), flags, args[0]),
                        "sitofp" => b.ins().fcvt_from_sint(dst(), args[0]),
                        "uitofp" => b.ins().fcvt_from_uint(dst(), args[0]),
                        "sat" => b.ins().fcvt_to_sint_sat(dst(), args[0]),
                        "fpext" => b.ins().fpromote(dst(), args[0]),
                        "fptrunc" => b.ins().fdemote(dst(), args[0]),
                        "sqrt" => b.ins().sqrt(args[0]),
                        "fneg" => b.ins().fneg(args[0]),
                        "trunc" => b.ins().ireduce(dst(), args[0]),
                        "zext" => b.ins().uextend(dst(), args[0]),
                        "sext" => b.ins().sextend(dst(), args[0]),
                        _ => return Err(format!("unsupported Cranelift cast {op}").into()),
                    },
                    Op::Swap(_) => b.ins().bswap(args[0]),
                    Op::Select(..) => b.ins().select(args[0], args[1], args[2]),
                    Op::Load(_, off) => b.ins().load(dst(), flags, args[0], *off),
                    Op::Store(_, _, off) => {
                        b.ins().store(flags, args[0], args[1], *off);
                        continue;
                    }
                    Op::Move(..) => {
                        b.call_memmove(module.target_config(), args[0], args[1], args[2]);
                        continue;
                    }
                    Op::InitArena(_, len) => {
                        let size = b.ins().iconst(I64, i64::try_from(*len)?);
                        let byte = b.ins().iconst(I8, 0);
                        b.call_memset(module.target_config(), args[0], byte, size);
                        continue;
                    }
                    Op::SecureZero { .. } => {
                        wipe(&mut b, args[0], args[1]);
                        continue;
                    }
                    Op::VolatileZeroize { len, .. } => {
                        let size = b.ins().iconst(I64, i64::try_from(*len)?);
                        wipe(&mut b, args[0], size);
                        continue;
                    }
                    Op::GpuLaunch { .. }
                    | Op::GpuCopyFrom { .. }
                    | Op::GpuCopyTo { .. }
                    | Op::GpuMmaStep(..)
                    | Op::GpuBarrier
                    | Op::GpuWarpShuffleXor(..)
                    | Op::GpuThreadIdX
                    | Op::GpuBlockIdX
                    | Op::GpuBlockDimX
                    | Op::GpuGridDimX => {
                        return Err(
                            "GPU dispatch requires --emit=mlir, --emit=ptx or --emit=spv".into(),
                        );
                    }
                    Op::DmaCopyFrom { .. } | Op::DmaCopyTo { .. } => {
                        dma(&mut b, &args, matches!(inst.kind, Op::DmaCopyFrom { .. }));
                        continue;
                    }
                    Op::DeclassifyBarrier { .. } => {
                        if inst.outputs.is_empty() {
                            continue;
                        }
                        args[0]
                    }
                    Op::TrapIf { .. } => {
                        b.ins().trapnz(args[0], TRAP);
                        continue;
                    }
                    Op::BoundsCheck { .. } | Op::EndArena(_) => continue,
                    Op::Call(callee, _) => {
                        let callee = module.declare_func_in_func(
                            ids[*callee].ok_or("direct kernel call")?,
                            b.func,
                        );
                        let call = b.ins().call(callee, &args);
                        if inst.outputs.is_empty() {
                            continue;
                        }
                        b.inst_results(call)[0]
                    }
                };
                outputs.push(result);
                for (v, out) in inst.outputs.iter().zip(outputs) {
                    values.insert(v.id, out);
                }
            }
            mark(&mut b, block.term_span.unwrap_or(fun.span))?;
            let term = block.term.as_ref().unwrap();
            todo.extend(term.edges().iter().map(|edge| edge.0));
            let args = |a: &[silex_ir::Value]| a.iter().map(|v| values[&v.id]).collect::<Vec<_>>();
            match term {
                Term::Trap => {
                    b.ins().trap(TRAP);
                }
                Term::Return(v) => {
                    b.ins().return_(&args(v.as_slice()));
                }
                Term::Jump((to, a)) => {
                    b.ins().jump(blocks[*to], &args(a));
                }
                Term::Branch(c, (yes, a), (no, d)) => {
                    b.ins()
                        .brif(values[&c.id], blocks[*yes], &args(a), blocks[*no], &args(d));
                }
            }
        }
        b.seal_all_blocks();
        b.finalize();
        module
            .define_function(id, &mut ctx)
            .map_err(|e| format!("{}: {e:?}", fun.name))?;
        if debug {
            let c = ctx.compiled_code().ok_or("missing compiled function")?;
            let mut lines = vec![(0, fun.span)];
            for r in c.buffer.get_srclocs_sorted() {
                if let Some(span) = r
                    .loc
                    .bits()
                    .checked_sub(1)
                    .and_then(|i| spans.get(i as usize))
                {
                    lines.push((r.start, *span));
                }
            }
            let offsets = slots
                .into_iter()
                .map(|(v, a, ss)| {
                    (
                        v,
                        (
                            i64::from(c.sized_stackslot_offsets[ss]) - i64::from(c.frame_size),
                            a,
                        ),
                    )
                })
                .collect();
            code.push(crate::dwarf::Code {
                index,
                id,
                lines,
                offsets,
                size: u32::try_from(c.code_buffer().len())?,
            });
        }
    }
    Ok(code)
}
fn binary(b: &mut FunctionBuilder<'_>, op: &str, x: Value, y: Value) -> Value {
    match op {
        "fadd" => b.ins().fadd(x, y),
        "fsub" => b.ins().fsub(x, y),
        "fmul" => b.ins().fmul(x, y),
        "fdiv" => b.ins().fdiv(x, y),
        "add" => b.ins().iadd(x, y),
        "sub" => b.ins().isub(x, y),
        "mul" => b.ins().imul(x, y),
        "and" => b.ins().band(x, y),
        "or" => b.ins().bor(x, y),
        "xor" => b.ins().bxor(x, y),
        "shl" => b.ins().ishl(x, y),
        "lshr" => b.ins().ushr(x, y),
        "ashr" => b.ins().sshr(x, y),
        "udiv" => b.ins().udiv(x, y),
        "sdiv" => b.ins().sdiv(x, y),
        "urem" => b.ins().urem(x, y),
        "srem" => b.ins().srem(x, y),
        _ => unreachable!(),
    }
}
fn cond(op: &str) -> C {
    match op {
        "uge" => C::UnsignedGreaterThanOrEqual,
        "sge" => C::SignedGreaterThanOrEqual,
        "ule" => C::UnsignedLessThanOrEqual,
        "sle" => C::SignedLessThanOrEqual,
        "ugt" => C::UnsignedGreaterThan,
        "sgt" => C::SignedGreaterThan,
        "ult" => C::UnsignedLessThan,
        "slt" => C::SignedLessThan,
        "ne" => C::NotEqual,
        "eq" => C::Equal,
        _ => unreachable!(),
    }
}
fn checked(b: &mut FunctionBuilder<'_>, op: &str, x: Value, y: Value) -> (Value, Value) {
    let t = b.func.dfg.value_type(x);
    if t.bits() < 32 {
        let extend = |b: &mut FunctionBuilder<'_>, v| {
            if op.starts_with('s') {
                b.ins().sextend(I32, v)
            } else {
                b.ins().uextend(I32, v)
            }
        };
        let left = extend(b, x);
        let right = extend(b, y);
        let wide = binary(b, &op[1..], left, right);
        let value = b.ins().ireduce(t, wide);
        let back = extend(b, value);
        return (value, b.ins().icmp(C::NotEqual, wide, back));
    }
    match op {
        "uadd" => b.ins().uadd_overflow(x, y),
        "usub" => b.ins().usub_overflow(x, y),
        "umul" => b.ins().umul_overflow(x, y),
        "sadd" => b.ins().sadd_overflow(x, y),
        "ssub" => b.ins().ssub_overflow(x, y),
        "smul" => b.ins().smul_overflow(x, y),
        _ => unreachable!(),
    }
}
fn wipe(b: &mut FunctionBuilder<'_>, ptr: Value, len: Value) {
    let body = b.create_block();
    let end = b.create_block();
    let i = b.append_block_param(body, I64);
    let limit = b.ins().iadd(ptr, len);
    let last = b.ins().iadd_imm(limit, -1);
    let byte = b.ins().iconst(I8, 0);
    let empty = b.ins().icmp_imm(C::Equal, len, 0);
    b.ins().brif(empty, end, &[], body, &[last]);
    b.switch_to_block(body);
    b.ins().atomic_store(MemFlags::new(), byte, i);
    let more = b.ins().icmp(C::NotEqual, i, ptr);
    let next = b.ins().iadd_imm(i, -1);
    b.ins().brif(more, body, &[next], end, &[]);
    b.switch_to_block(end);
}

fn dma(b: &mut FunctionBuilder<'_>, input: &[Value], from: bool) {
    let head = b.create_block();
    let body = b.create_block();
    let end = b.create_block();
    let i = b.append_block_param(head, I64);
    let zero = b.ins().iconst(I64, 0);
    b.ins().jump(head, &[zero]);
    b.switch_to_block(head);
    let more = b.ins().icmp(C::UnsignedLessThan, i, input[1]);
    b.ins().brif(more, body, &[], end, &[]);
    b.switch_to_block(body);
    let src = b.ins().iadd(input[0], i);
    let dst = b.ins().iadd(input[2], i);
    let flags = MemFlags::new();
    if from {
        let byte = b.ins().atomic_load(I8, flags, src);
        b.ins().store(flags, byte, dst, 0);
    } else {
        let byte = b.ins().load(I8, flags, src, 0);
        b.ins().atomic_store(flags, byte, dst);
    }
    let next = b.ins().iadd_imm(i, 1);
    b.ins().jump(head, &[next]);
    b.switch_to_block(end);
}

const BARRIER: &str = "__silex_ct_barrier_u64";
const EQ: &str = "__silex_ct_eq_u64";
const SELECT: &str = "__silex_ct_select_u64";
const BYTES: &str = "__silex_ct_eq_bytes";
fn ct_name(op: &Op) -> Option<&'static str> {
    match op {
        Op::CtEq(..) => Some(EQ),
        Op::CtSelect(..) => Some(SELECT),
        Op::CtEqBytes(..) => Some(BYTES),
        _ => None,
    }
}

// Compile each helper separately. The caller cannot inspect the identity function.
fn ct_helper(
    module: &mut ObjectModule,
    name: &str,
    barrier: Option<cranelift_module::FuncId>,
) -> Res<cranelift_module::FuncId> {
    let mut ctx = module.make_context();
    let (params, ret): (&[Type], Type) = match name {
        BARRIER => (&[I64], I64),
        EQ => (&[I64, I64], I8),
        SELECT => (&[I8, I64, I64], I64),
        BYTES => (&[I64; 4], I8),
        _ => unreachable!(),
    };
    ctx.func.signature = module.make_signature();
    ctx.func
        .signature
        .params
        .extend(params.iter().copied().map(AbiParam::new));
    ctx.func.signature.returns.push(AbiParam::new(ret));
    let id = module.declare_function(name, Linkage::Local, &ctx.func.signature)?;
    let mut fb = FunctionBuilderContext::new();
    let mut b = FunctionBuilder::new(&mut ctx.func, &mut fb);
    let entry = b.create_block();
    b.append_block_params_for_function_params(entry);
    b.switch_to_block(entry);
    let args = b.block_params(entry).to_vec();
    let result = if let Some(barrier) = barrier {
        let opaque = module.declare_func_in_func(barrier, b.func);
        let hide = |b: &mut FunctionBuilder<'_>, v| {
            let call = b.ins().call(opaque, &[v]);
            b.inst_results(call)[0]
        };
        let diff = match name {
            EQ => b.ins().bxor(args[0], args[1]),
            SELECT => b.ins().uextend(I64, args[0]),
            BYTES => {
                let mismatch = b.create_block();
                let head = b.create_block();
                let body = b.create_block();
                let end = b.create_block();
                let i = b.append_block_param(head, I64);
                let acc = b.append_block_param(head, I64);
                let zero = b.ins().iconst(I64, 0);
                let same = b.ins().icmp(C::Equal, args[1], args[3]);
                b.ins().brif(same, head, &[zero, zero], mismatch, &[]);
                b.switch_to_block(mismatch);
                let no = b.ins().iconst(I8, 0);
                b.ins().return_(&[no]);
                b.switch_to_block(head);
                let more = b.ins().icmp(C::UnsignedLessThan, i, args[1]);
                b.ins().brif(more, body, &[], end, &[]);
                b.switch_to_block(body);
                let x = b.ins().iadd(args[0], i);
                let y = b.ins().iadd(args[2], i);
                let first = b.ins().load(I8, MemFlags::new(), x, 0);
                let other = b.ins().load(I8, MemFlags::new(), y, 0);
                let byte = b.ins().bxor(first, other);
                let wide = b.ins().uextend(I64, byte);
                let merged = b.ins().bor(acc, wide);
                let merged = hide(&mut b, merged);
                let next = b.ins().iadd_imm(i, 1);
                b.ins().jump(head, &[next, merged]);
                b.switch_to_block(end);
                acc
            }
            _ => unreachable!(),
        };
        let neg = b.ins().ineg(diff);
        let bits = b.ins().bor(diff, neg);
        let nz = b.ins().ushr_imm(bits, 63);
        if name == SELECT {
            let raw = b.ins().ineg(nz);
            let mask = hide(&mut b, raw);
            let inv = b.ins().bnot(mask);
            let inv = hide(&mut b, inv);
            let left = b.ins().band(mask, args[1]);
            let right = b.ins().band(inv, args[2]);
            b.ins().bor(left, right)
        } else {
            let nz = hide(&mut b, nz);
            let eq = b.ins().bxor_imm(nz, 1);
            b.ins().ireduce(I8, eq)
        }
    } else {
        args[0]
    };
    b.ins().return_(&[result]);
    b.seal_all_blocks();
    b.finalize();
    module.define_function(id, &mut ctx)?;
    Ok(id)
}

fn mmio_index(inst: &silex_ir::Instruction) -> Option<usize> {
    match inst.kind {
        Op::MmioRead(_) => Some(match inst.outputs[0].ty.bits() {
            8 => 5,
            16 => 6,
            32 => 0,
            64 => 1,
            _ => unreachable!("verified MMIO width"),
        }),
        Op::MmioWrite(_, v) => Some(match v.ty.bits() {
            8 => 7,
            16 => 8,
            32 => 2,
            64 => 3,
            _ => unreachable!("verified MMIO width"),
        }),
        Op::MmioFence => Some(4),
        _ => None,
    }
}

// Opaque calls prevent removal, duplication and movement of device transactions.
// Each helper contains exactly one naturally aligned register access or I/O fence.
fn mmio_helper(module: &mut ObjectModule, n: usize) -> Res<cranelift_module::FuncId> {
    let arm = module.isa().triple().architecture.to_string() == "aarch64";
    // AAPCS64 x0 = address, w1/x1 = value. SysV x86-64 uses rdi and esi/rsi.
    // In order: 32/64-bit reads, 32/64-bit writes, dsb sy or mfence,
    // then 8/16-bit reads and 8/16-bit writes.
    let arm_words: [u32; 9] = [
        0xb940_0000,
        0xf940_0000,
        0xb900_0001,
        0xf900_0001,
        0xd503_3f9f,
        0x3940_0000,
        0x7940_0000,
        0x3900_0001,
        0x7900_0001,
    ];
    let x86: [&[u8]; 9] = [
        &[0x8b, 0x07, 0xc3],
        &[0x48, 0x8b, 0x07, 0xc3],
        &[0x89, 0x37, 0xc3],
        &[0x48, 0x89, 0x37, 0xc3],
        &[0x0f, 0xae, 0xf0, 0xc3],
        &[0x0f, 0xb6, 0x07, 0xc3],
        &[0x0f, 0xb7, 0x07, 0xc3],
        &[0x40, 0x88, 0x37, 0xc3],
        &[0x66, 0x89, 0x37, 0xc3],
    ];

    let mut sig = module.make_signature();
    if n != 4 {
        sig.params.push(AbiParam::new(I64));
    }
    let word = match n {
        5 | 7 => I8,
        6 | 8 => cranelift_codegen::ir::types::I16,
        0 | 2 => I32,
        1 | 3 | 4 => I64,
        _ => unreachable!("invalid MMIO helper"),
    };
    if matches!(n, 0 | 1 | 5 | 6) {
        sig.returns.push(AbiParam::new(word));
    }
    if matches!(n, 2 | 3 | 7 | 8) {
        sig.params.push(AbiParam::new(word));
    }
    let id = module.declare_anonymous_function(&sig)?;
    let bytes = if arm {
        [arm_words[n].to_le_bytes(), 0xd65f_03c0_u32.to_le_bytes()].concat()
    } else {
        x86[n].to_vec()
    };
    module.define_function_bytes(id, if arm { 4 } else { 1 }, &bytes, &[])?;
    Ok(id)
}

#[test]
fn mmio_helpers_distinguish_width_and_direction() {
    use silex_ir::{I8, I32, I64, Instruction, MemorySpace, Value as V};
    let addr = V {
        id: 0,
        ty: I64,
        space: MemorySpace::Host,
    };
    for (i, ty) in [(5, I8), (6, IrType::Int(16)), (0, I32), (1, I64)] {
        let value = V {
            id: 1,
            ty,
            space: MemorySpace::Host,
        };
        assert_eq!(
            mmio_index(&Instruction {
                span: silex_diag::Span::dummy(),
                kind: Op::MmioRead(addr),
                outputs: vec![value]
            }),
            Some(i)
        );
        assert_eq!(
            mmio_index(&Instruction {
                span: silex_diag::Span::dummy(),
                kind: Op::MmioWrite(addr, value),
                outputs: vec![]
            }),
            Some(i + 2)
        );
    }
    assert_eq!(
        mmio_index(&Instruction {
            span: silex_diag::Span::dummy(),
            kind: Op::MmioFence,
            outputs: vec![]
        }),
        Some(4)
    );
}
