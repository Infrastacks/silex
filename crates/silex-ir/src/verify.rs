use crate::ir::{
    I8, I64, Instruction, IrFunction, IrInst, IrProgram, IrTerminator, IrType, Linkage,
    MemorySpace, TrapReason, Value,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
impl IrInst {
    pub fn inputs(&self) -> Vec<Value> {
        match self {
            Self::TeeTdcallRtmrExtend(args)
            | Self::TeeSnpTakeVmpck(args)
            | Self::TeeTdxMmioRead { args, .. }
            | Self::TeeSnpMmioRead { args, .. } => args.to_vec(),
            Self::TeeTdxMmioWrite { args, .. } | Self::TeeSnpMmioWrite { args, .. } => {
                args.to_vec()
            }
            Self::TeeTdcall(args) => args.to_vec(),
            Self::TeeSnpExtendedGuestRequest(args) => args.to_vec(),
            Self::TeeSnpGuestRequest(args) | Self::TeeTdxGetQuote(args) => args.to_vec(),
            Self::TeeTdxGetReport(args) | Self::TeeSmpRun { args, .. } => args.to_vec(),
            Self::ParForChunks { args, .. } => args.to_vec(),
            Self::ThreadSpawn { arg_ptr, .. } => vec![*arg_ptr],
            Self::ThreadJoin {
                handle, ret_ptr, ..
            } => vec![*handle, *ret_ptr],
            Self::GpuLaunch {
                grid_x,
                block_x,
                args,
                ..
            } => [&[*grid_x, *block_x][..], args].concat(),
            Self::WasiClockTimeGet(a, b) | Self::WasiRandomGet(a, b) => vec![*a, *b],
            Self::DmaAtomicLoad(a, _)
            | Self::AtomicLoad(a, _)
            | Self::TeeVmgexit(a)
            | Self::PioIn(a)
            | Self::MmioRead(a)
            | Self::WasiFdClose(a, _) => vec![*a],
            Self::DmaAtomicStore(a, b, _)
            | Self::AtomicStore(a, b, _)
            | Self::DmaAtomicFetchAdd(a, b, _)
            | Self::AtomicFetchAdd(a, b, _)
            | Self::PioOut(a, b)
            | Self::MmioWrite(a, b) => {
                vec![*a, *b]
            }
            Self::TeePvalidate(a, b, c)
            | Self::GpuMmaStep(a, b, c)
            | Self::DmaAtomicCas(a, b, c, _, _)
            | Self::AtomicCas(a, b, c, _, _) => vec![*a, *b, *c],
            Self::GpuBarrier
            | Self::MmioFence
            | Self::GpuThreadIdX
            | Self::GpuBlockIdX
            | Self::GpuGridDimX
            | Self::GpuBlockDimX
            | Self::MmioWidths(_)
            | Self::Const(_)
            | Self::Bytes(_) => vec![],
            Self::WasiFdRead(a, b, c, d)
            | Self::WasiPathOpenRo(a, b, c, d, _)
            | Self::WasiPathOpenCreate(a, b, c, d, _)
            | Self::WasiFdReadHandle(a, b, c, d, _)
            | Self::WasiFdWriteHandle(a, b, c, d, _)
            | Self::WasiFdWrite(a, b, c, d)
            | Self::CtEqBytes(a, b, c, d) => vec![*a, *b, *c, *d],
            Self::SecureZero {
                ptr: x,
                len_bytes: y,
            }
            | Self::GpuWarpShuffleXor(x, y)
            | Self::CtEq(x, y)
            | Self::Binary(_, x, y)
            | Self::Compare(_, x, y)
            | Self::Checked(_, x, y)
            | Self::Store(x, y, _)
            | Self::BoundsCheck {
                index: x, len: y, ..
            } => vec![*x, *y],
            Self::CtSelect(c, x, y) | Self::Select(c, x, y) | Self::Move(c, x, y) => {
                vec![*c, *x, *y]
            }
            Self::Cast(_, v)
            | Self::Swap(v)
            | Self::Load(v, _)
            | Self::InitArena(v, _)
            | Self::EndArena(v)
            | Self::VolatileZeroize { ptr: v, .. }
            | Self::DeclassifyBarrier { value: v, .. }
            | Self::TrapIf { cond: v, .. } => vec![*v],
            Self::Call(_, args)
            | Self::Proc(_, _, args)
            | Self::Host(_, args)
            | Self::Fs(_, _, args)
            | Self::Net(_, _, _, args) => args.clone(),
            Self::GpuCopyTo {
                src_ptr,
                src_len,
                dst_ptr,
                dst_len,
                ..
            }
            | Self::GpuCopyFrom {
                src_ptr,
                src_len,
                dst_ptr,
                dst_len,
                ..
            }
            | Self::DmaCopyFrom {
                src_ptr,
                src_len,
                dst_ptr,
                dst_len,
            }
            | Self::DmaCopyTo {
                src_ptr,
                src_len,
                dst_ptr,
                dst_len,
            } => vec![*src_ptr, *src_len, *dst_ptr, *dst_len],
        }
    }
}
fn types(v: &[Value]) -> Vec<IrType> {
    v.iter().map(|x| x.ty).collect()
}
fn same_domain(a: &[Value], b: &[Value]) -> bool {
    let gpu = |v: &Value| v.space == MemorySpace::Gpu;
    a.iter().map(gpu).eq(b.iter().map(gpu))
        && a.iter().zip(b).all(|(src, dst)| {
            src.space != MemorySpace::Enclave || dst.space == MemorySpace::Enclave
        })
}
// Recognize both the straight-line guard and the split wipe-on-trap form.
fn launch_guard(
    prefix: &[Instruction],
    preds: &[&crate::IrBlock],
    f: &IrFunction,
    bid: usize,
    grid: Value,
    block: Value,
) -> bool {
    let (seq, cond) = match prefix {
        [
            seq @ ..,
            Instruction {
                kind:
                    IrInst::TrapIf {
                        cond,
                        reason: TrapReason::LaunchDimension,
                    },
                ..
            },
        ] => (seq, *cond),
        [] => {
            let [pred] = preds else { return false };
            let Some(IrTerminator::Branch(c, _, (ok, _))) = &pred.term else {
                return false;
            };
            if *ok != bid || !trap_edge(f, pred, &[*c]) {
                return false;
            }
            (pred.insts.as_slice(), *c)
        }
        _ => return false,
    };
    let [.., z1, c1, z2, c2, or] = seq else {
        return false;
    };
    let zero_check = |z: &Instruction, c: &Instruction, v: Value| {
        matches!(z.kind, IrInst::Const(0))
            && matches!(c.kind,IrInst::Compare("eq",x,y) if x==v&&z.outputs==[y])
    };
    zero_check(z1, c1, grid)
        && zero_check(z2, c2, block)
        && or.outputs == [cond]
        && matches!(or.kind,IrInst::Binary("or",a,b) if c1.outputs==[a]&&c2.outputs==[b])
}
impl IrFunction {
    pub fn shared_addresses(&self) -> BTreeSet<usize> {
        let mut ids: BTreeSet<_> = self
            .locals
            .iter()
            .filter_map(|l| l.shared.then_some(l.ptr.id))
            .collect();
        loop {
            let before = ids.len();
            for i in self.blocks.iter().flat_map(|b| &b.insts) {
                if let IrInst::Binary("add", p, _) = i.kind
                    && ids.contains(&p.id)
                {
                    ids.insert(i.outputs[0].id);
                }
            }
            if before == ids.len() {
                return ids;
            }
        }
    }
    /// Map each known kernel address to its global (true) or local (false) root.
    pub fn kernel_addresses(&self) -> BTreeMap<usize, bool> {
        let mut roots: BTreeMap<_, _> = self
            .params
            .iter()
            .zip(&self.pointers)
            .filter_map(|(v, p)| p.then_some((v.id, true)))
            .collect();
        roots.extend(self.locals.iter().map(|s| (s.ptr.id, false)));
        let mut children: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for i in self.blocks.iter().flat_map(|b| &b.insts) {
            if let IrInst::Binary("add", base, _) = i.kind
                && let [out] = i.outputs.as_slice()
            {
                children.entry(base.id).or_default().push(out.id);
            }
        }
        let mut pending: Vec<_> = roots.keys().copied().collect();
        while let Some(id) = pending.pop() {
            for child in children.remove(&id).unwrap_or_default() {
                roots.insert(child, roots[&id]);
                pending.push(child);
            }
        }
        roots
    }
}
fn descriptor(f: &IrFunction, ptr: Value, len: Value) -> bool {
    ptr.space == MemorySpace::Gpu
        && len.space == MemorySpace::Gpu
        && len.ty == ptr.ty
        && f.params
            .windows(2)
            .zip(f.pointers.windows(2))
            .any(|(pair, flags)| pair == [ptr, len] && flags == [true, false])
}
fn launch_args(caller: &IrFunction, target: &IrFunction, args: &[Value]) -> bool {
    if args.len() != target.params.len() || target.pointers.len() != args.len() {
        return false;
    }
    let mut n = 0;
    while n < args.len() {
        if target.pointers[n] {
            if n + 1 >= args.len()
                || target.pointers[n + 1]
                || target.params[n + 1].ty != target.params[n].ty
                || !descriptor(caller, args[n], args[n + 1])
            {
                return false;
            }
            n += 2;
        } else {
            if args[n].space != MemorySpace::Host || args[n].ty != target.params[n].ty {
                return false;
            }
            n += 1;
        }
    }
    true
}
fn gpu_valid(p: &IrProgram, caller: &IrFunction, kernel: bool, i: &Instruction) -> bool {
    use IrInst as I;
    use MemorySpace::{Enclave, Gpu, Host};
    let cpu = |v: Value, c: bool| v.space == Host || (c && v.space == Enclave);
    if !kernel && i.outputs.iter().any(|v| v.space == Gpu) {
        return false;
    }
    match &i.kind {
        I::GpuBarrier | I::GpuMmaStep(..) | I::GpuWarpShuffleXor(..) => kernel,
        I::GpuThreadIdX | I::GpuBlockIdX | I::GpuBlockDimX | I::GpuGridDimX => {
            kernel && matches!(i.outputs.as_slice(),[v] if v.ty==p.word() && v.space==Gpu)
        }
        I::AtomicLoad(a, _) | I::AtomicFetchAdd(a, ..) | I::AtomicStore(a, ..) => {
            !kernel
                && matches!(a.space, Host | Enclave)
                && i.kind.inputs().iter().all(|v| cpu(*v, a.space == Enclave))
                && i.outputs.iter().all(|v| v.space == a.space)
        }
        I::SecureZero { ptr, len_bytes } => {
            !kernel && matches!(ptr.space, Host | Enclave) && cpu(*len_bytes, ptr.space == Enclave)
        }
        I::Host(silex_typeck::intrinsics::HostOp::RngFillEnclave, args) => {
            !kernel
                && matches!(args.as_slice(),[ptr,len] if ptr.space==Enclave && len.space==Enclave)
                && i.outputs.iter().all(|v| v.space == Host)
        }
        I::Fs(op, _, args) if op.enclave_dst() => {
            !kernel
                && matches!(args.as_slice(),[fd,ptr,len,out] if fd.space==Host && ptr.space==Enclave && len.space==Enclave && out.space==Host)
                && i.outputs.iter().all(|v| v.space == Host)
        }
        I::TeeSnpTakeVmpck([id, ptr, len]) => {
            !kernel
                && id.space == Host
                && ptr.space == Enclave
                && len.space == Enclave
                && i.outputs.iter().all(|v| v.space == Host)
        }
        I::TeeSnpExtendedGuestRequest(args) => {
            !kernel
                && args[..2].iter().all(|v| v.space == MemorySpace::DmaShared)
                && args[2..].iter().chain(&i.outputs).all(|v| v.space == Host)
        }
        I::TeeSnpGuestRequest(args) | I::TeeTdxGetQuote(args) => {
            !kernel
                && args[..2].iter().all(|v| v.space == MemorySpace::DmaShared)
                && args[2..].iter().chain(&i.outputs).all(|v| v.space == Host)
        }
        I::TeeSmpRun { .. }
        | I::ParForChunks { .. }
        | I::ThreadSpawn { .. }
        | I::ThreadJoin { .. }
        | I::Host(..)
        | I::Fs(..)
        | I::Proc(..)
        | I::Net(..)
        | I::WasiClockTimeGet(..)
        | I::WasiRandomGet(..)
        | I::WasiFdRead(..)
        | I::WasiFdWrite(..)
        | I::WasiPathOpenRo(..)
        | I::WasiPathOpenCreate(..)
        | I::WasiFdReadHandle(..)
        | I::WasiFdWriteHandle(..)
        | I::WasiFdClose(..)
        | I::DmaAtomicLoad(..)
        | I::DmaAtomicStore(..)
        | I::DmaAtomicFetchAdd(..)
        | I::DmaAtomicCas(..)
        | I::AtomicCas(..)
        | I::MmioRead(..)
        | I::MmioWrite(..)
        | I::MmioWidths(_)
        | I::TeeTdxMmioRead { .. }
        | I::TeeSnpMmioRead { .. }
        | I::TeeTdxMmioWrite { .. }
        | I::TeeSnpMmioWrite { .. }
        | I::TeeVmgexit(..)
        | I::TeePvalidate(..)
        | I::TeeTdcall(..)
        | I::TeeTdxGetReport(..)
        | I::TeeTdcallRtmrExtend(..)
        | I::PioIn(..)
        | I::PioOut(..)
        | I::MmioFence => {
            !kernel
                && i.kind
                    .inputs()
                    .iter()
                    .chain(&i.outputs)
                    .all(|v| v.space == Host)
        }
        I::Load(a, _) => kernel == (a.space == Gpu),
        I::Store(v, a, _) => {
            if kernel {
                a.space == Gpu
            } else {
                a.space != Gpu && v.space != Gpu && (v.space != Enclave || a.space == Enclave)
            }
        }

        I::Call(id, args) => {
            !kernel
                && p.functions.get(*id).is_some_and(|f| {
                    f.linkage != Linkage::GpuKernel
                        && same_domain(args, &f.params)
                        && i.outputs.first().is_none_or(|v| v.space == f.ret_space)
                })
        }
        I::GpuCopyTo {
            src_ptr,
            dst_ptr,
            confidential,
            ..
        } => !kernel && dst_ptr.space == Gpu && cpu(*src_ptr, *confidential),
        I::GpuCopyFrom {
            src_ptr,
            dst_ptr,
            confidential,
            ..
        } => {
            !kernel
                && src_ptr.space == Gpu
                && dst_ptr.space == if *confidential { Enclave } else { Host }
        }
        I::GpuLaunch {
            kernel: id,
            grid_x,
            block_x,
            args,
            ..
        } => {
            !kernel
                && [grid_x, block_x]
                    .iter()
                    .all(|v| v.ty == p.word() && v.space == Host)
                && p.functions.get(*id).is_some_and(|f| {
                    f.linkage == Linkage::GpuKernel && launch_args(caller, f, args)
                })
        }
        I::CtEq(..) | I::CtSelect(..) | I::CtEqBytes(..) => {
            let args = i.kind.inputs();
            let space = if args.iter().any(|v| v.space == Enclave) {
                Enclave
            } else {
                Host
            };
            !kernel
                && args.iter().all(|v| matches!(v.space, Host | Enclave))
                && matches!(&i.outputs[..],[v] if v.space==space)
        }
        I::Move(dst, src, len) => {
            !kernel
                && [dst, src, len].iter().all(|v| v.space != Gpu)
                && (src.space != Enclave || dst.space == Enclave)
        }
        I::DmaCopyTo { src_ptr, .. } => {
            !kernel && src_ptr.space != Enclave && i.kind.inputs().iter().all(|v| v.space != Gpu)
        }
        I::VolatileZeroize { .. }
        | I::InitArena(..)
        | I::EndArena(_)
        | I::DmaCopyFrom { .. }
        | I::DeclassifyBarrier { .. }
        | I::Bytes(_) => !kernel && i.kind.inputs().iter().all(|v| v.space != Gpu),
        // DMA length guards compare one GPU length against a CPU length.
        I::Compare("ne", a, b) if a.ty == p.word() && (a.space == Gpu) != (b.space == Gpu) => true,
        I::Binary(..)
        | I::Compare(..)
        | I::Checked(..)
        | I::Cast(..)
        | I::Swap(..)
        | I::Select(..)
        | I::Const(..)
        | I::BoundsCheck { .. }
        | I::TrapIf { .. } => kernel || i.kind.inputs().iter().all(|v| v.space != Gpu),
    }
}
fn valid(program: &IrProgram, i: &Instruction) -> bool {
    use crate::AtomicOrdering::{AcqRel, Acquire, Release};
    let results = types(&i.outputs);
    match &i.kind {
        IrInst::MmioWidths(1..=15) => results == [I64],
        IrInst::MmioWidths(_)
        | IrInst::DmaAtomicLoad(_, Release | AcqRel)
        | IrInst::AtomicLoad(_, Release | AcqRel)
        | IrInst::DmaAtomicStore(_, _, Acquire | AcqRel)
        | IrInst::AtomicStore(_, _, Acquire | AcqRel) => false,
        IrInst::DmaAtomicCas(_, _, _, success, failure)
        | IrInst::AtomicCas(_, _, _, success, failure)
            if !success.permits_failure(*failure) =>
        {
            false
        }
        IrInst::GpuMmaStep(a, b, c) => {
            [a, b, c].iter().all(|v| v.ty == IrType::F32) && results == [IrType::F32]
        }
        IrInst::GpuWarpShuffleXor(x, y) => {
            x.ty == IrType::F32 && y.ty == crate::I32 && results == [IrType::F32]
        }
        IrInst::GpuThreadIdX | IrInst::GpuBlockIdX | IrInst::GpuBlockDimX | IrInst::GpuGridDimX => {
            results == [program.word()]
        }
        IrInst::CtEq(..) => types(&i.kind.inputs()) == [I64, I64] && results == [I8],
        IrInst::CtSelect(..) => types(&i.kind.inputs()) == [I8, I64, I64] && results == [I64],
        IrInst::CtEqBytes(..) => types(&i.kind.inputs()) == [program.word(); 4] && results == [I8],
        // SSA integers are signless. Accept either spelling of the bit pattern.
        IrInst::Const(n) => {
            matches!(results.as_slice(), [ty] if !ty.float() && !ty.vector() && (1..=64).contains(&ty.bits())
            && (-(1_i128 << (ty.bits()-1))..(1_i128 << ty.bits())).contains(&i128::from(*n)))
        }
        IrInst::Bytes(id) => *id < program.rodata.len() && results == [program.word()],
        IrInst::Binary(IrInst::SIMD_DOT_ACC_I8X16, a, b) => {
            a.ty == IrType::V16I8 && b.ty == a.ty && results == [IrType::V4I32]
        }
        IrInst::Binary("add", a, b) if a.ty == IrType::V4I32 => b.ty == a.ty && results == [a.ty],
        IrInst::Binary(_, len, index) if i.kind.window_width().is_some() => {
            len.ty == program.word() && index.ty == len.ty && results == [len.ty]
        }
        IrInst::Binary(op, a, b) if a.ty.element().float() => {
            matches!(*op, "fadd" | "fsub" | "fmul" | "fdiv") && a.ty == b.ty && results == [a.ty]
        }
        IrInst::Binary(op, a, b) => {
            matches!(a.ty, IrType::Int(_))
                && matches!(
                    *op,
                    "add"
                        | "sub"
                        | "mul"
                        | "and"
                        | "or"
                        | "xor"
                        | "shl"
                        | "lshr"
                        | "ashr"
                        | "udiv"
                        | "urem"
                        | "sdiv"
                        | "srem"
                )
                && a.ty == b.ty
                && results == [a.ty]
        }
        IrInst::Select(_, a, b) => a.ty == b.ty && results == [a.ty],
        IrInst::Checked(op, a, b) => {
            matches!(a.ty, IrType::Int(_))
                && matches!(*op, "sadd" | "uadd" | "ssub" | "usub" | "smul" | "umul")
                && a.ty == b.ty
                && results == [a.ty, I8]
        }
        IrInst::Compare(op, a, b) if a.ty.float() => {
            matches!(*op, "oeq" | "une" | "olt" | "ole" | "ogt" | "oge")
                && a.ty == b.ty
                && results == [I8]
        }
        IrInst::Compare(op, a, b) => {
            matches!(a.ty, IrType::Int(_))
                && matches!(
                    *op,
                    "eq" | "ne" | "ult" | "ule" | "ugt" | "uge" | "slt" | "sle" | "sgt" | "sge"
                )
                && a.ty == b.ty
                && results == [I8]
        }

        IrInst::Swap(a) => matches!(a.ty, IrType::Int(_)) && results == [a.ty],
        IrInst::Cast(op, a) => {
            use IrType::{Bf16, F16, F32, F64, Int};
            if results.len() != 1 {
                return false;
            }
            let t = results[0];
            match *op {
                IrInst::SIMD_BF16X8_TO_F32X8 => {
                    a.ty == IrType::V8Bf16 && t == IrType::V8F32 && a.space == i.outputs[0].space
                }
                IrInst::SIMD_UNPACK_Q4X16 => {
                    a.ty == IrType::V8I8 && t == IrType::V16I8 && a.space == i.outputs[0].space
                }
                "splat" => t.vector() && t.element() == a.ty,
                "fneg" => t.float() && t == a.ty,
                "sqrt" => t == F32 && a.ty == F32,
                "sat" => t == crate::I32 && a.ty == F32,
                "bitcast" => !t.vector() && !a.ty.vector() && t.bits() == a.ty.bits(),
                "fpext" => a.ty == F32 && t == F64,
                "fptrunc" => a.ty == F64 && t == F32,
                "sitofp" | "uitofp" => matches!(a.ty, Int(32 | 64)) && t.float(),
                "sext" | "zext" => {
                    matches!(a.ty, Int(_) | F16 | Bf16)
                        && matches!(t, Int(_))
                        && a.ty.bits() < t.bits()
                }
                "trunc" => {
                    matches!(a.ty, Int(_))
                        && matches!(t, Int(_) | F16 | Bf16)
                        && a.ty.bits() > t.bits()
                }
                _ => false,
            }
        }

        IrInst::TeeSmpRun { worker_idx, args } => {
            results.is_empty()
                && args.iter().all(|v| v.ty == I64 && v.space == MemorySpace::Host)
                && program.functions.get(*worker_idx).is_some_and(|f| {
                    f.linkage == Linkage::InternalC
                        && f.ret.is_none() && f.sret.is_none()
                        && f.pointers == [false, false, true, false, true, false]
                        && types(&f.params) == [crate::I32, crate::I32, I64, I64, I64, I64]
                        && f.params.iter().all(|v| v.space == MemorySpace::Host)
                })
        }
        IrInst::ParForChunks {
            trampoline_idx,
            worker_idx,
            args,
            elem_size,
        } => {
            crate::TARGETS.contains(&program.target_layout.triple)
                && results == [crate::I32]
                && *elem_size > 0
                && args
                    .iter()
                    .all(|a| a.ty == I64 && a.space == MemorySpace::Host)
                && program.functions.get(*worker_idx).is_some_and(|f| {
                    f.linkage == Linkage::InternalFast && f.ret.is_none() && f.sret.is_none()
                })
                && program.functions.get(*trampoline_idx).is_some_and(|f| {
                    f.linkage == Linkage::InternalC
                        && f.name == format!("__silex_par_trampoline_{worker_idx}")
                        && f.ret.is_none()
                        && f.sret.is_none()
                        && f.blocks.len()==1
                        && matches!(f.blocks[0].insts.last().map(|i|&i.kind),Some(IrInst::Call(id,_)) if id==worker_idx)
                        && f.pointers == [false, true, false, true]
                        && f.params
                            .iter()
                            .all(|a| a.ty == I64 && a.space == MemorySpace::Host)
                })
        }
        IrInst::ThreadSpawn {
            arg_ptr,
            trampoline_idx,
            worker_idx,
            ..
        } => {
            crate::TARGETS.contains(&program.target_layout.triple)
                && results == [I64]
                && arg_ptr.ty == I64
                && program
                    .functions
                    .get(*trampoline_idx)
                    .is_some_and(|f| f.linkage == Linkage::InternalC)
                && program
                    .functions
                    .get(*worker_idx)
                    .is_some_and(|f| f.linkage == Linkage::InternalFast)
        }
        IrInst::ThreadJoin {
            handle, ret_ptr, ..
        } => {
            crate::TARGETS.contains(&program.target_layout.triple)
                && results.is_empty()
                && handle.ty == I64
                && ret_ptr.ty == I64
        }
        IrInst::Proc(op, policy, args) => {
            use crate::I32;
            use silex_typeck::intrinsics::ProcOp::{
                Kill, Pipe, PipeRead, PipeReadClose, PipeReadTimeout, PipeWrite, PipeWriteClose,
                Spawn, SpawnIo, StdinClose, StdinRead, StdioTake, StdoutClose, StdoutWrite, Wait,
                WaitTimeout,
            };
            let abi: &[_] = match op {
                Pipe | StdioTake => &[I64],
                WaitTimeout => &[I64, I32, I64],
                PipeReadTimeout => &[I32, I64, I64, I32, I64],
                Spawn => &[I64, I64, I64, I64],
                SpawnIo => &[I64, I64, I64, I32, I32, I32, I64],
                Wait | Kill => &[I64, I64],
                StdinRead | StdoutWrite | PipeRead | PipeWrite => &[I32, I64, I64, I64],
                StdinClose | StdoutClose | PipeReadClose | PipeWriteClose => &[I32],
            };
            crate::TARGETS.contains(&program.target_layout.triple)
                && results == [I32]
                && args.iter().map(|a| a.ty).eq(abi.iter().copied())
                && if op.stdio() {
                    matches!(policy, silex_ast::CapKind::Stdio)
                } else {
                    matches!(policy,silex_ast::CapKind::ProcExec(path) if silex_ast::valid_exec_path(path))
                }
        }
        IrInst::Net(op, policy, socket, args) => {
            use crate::I32;
            use silex_typeck::intrinsics::NetOp::{
                ListenerClose, ReactorClose, ReactorDeregisterTcpListener,
                ReactorDeregisterTcpStream, ReactorDeregisterUdp, ReactorNew, ReactorPoll,
                ReactorRegisterTcpListener, ReactorRegisterTcpStream, ReactorRegisterUdp,
                TcpAccept, TcpBind, TcpClose, TcpConnect, TcpRead, TcpWrite, UdpBind, UdpClose,
                UdpConnect, UdpRecvFrom, UdpSend,
            };
            let abi: &[_] = match op {
                TcpConnect => &[I32, I64, I64, I64, I64, I32, I32, I64],
                TcpBind | UdpBind | UdpConnect => &[I32, I64, I64, I64, I64, I32, I64],
                TcpAccept => &[I32, I64],
                TcpRead | TcpWrite | UdpSend => &[I32, I64, I64, I64],
                UdpRecvFrom => &[I32, I64, I64, I64, I64],
                ReactorNew => &[I64],
                ReactorRegisterTcpListener | ReactorRegisterTcpStream | ReactorRegisterUdp => {
                    &[I32, I32, I64, I32]
                }
                ReactorDeregisterTcpListener
                | ReactorDeregisterTcpStream
                | ReactorDeregisterUdp => &[I32, I32],
                ReactorPoll => &[I32, I32, I64, I64, I64],
                silex_typeck::intrinsics::NetOp::TcpShutdownWrite
                | TcpClose
                | ListenerClose
                | UdpClose
                | ReactorClose => &[I32],
            };
            crate::TARGETS.contains(&program.target_layout.triple)
                && results == [I32]
                && args.iter().map(|a| a.ty).eq(abi.iter().copied())
                && op.accepts(policy)
                && op.socket().is_some() == socket.is_some()
                && socket.as_ref().is_none_or(|p| p.native_net().is_some())
        }
        IrInst::SecureZero { ptr, len_bytes } => {
            ptr.ty == program.word() && len_bytes.ty == program.word() && results.is_empty()
        }
        IrInst::Host(op, args) => {
            crate::TARGETS.contains(&program.target_layout.triple)
                && results == [crate::I32]
                && args.len()
                    == match op {
                        silex_typeck::intrinsics::HostOp::ArgsCount => 0,
                        silex_typeck::intrinsics::HostOp::ArgsCopy => 4,
                        _ if op.clock() => 1,
                        _ => 2,
                    }
                && args.iter().all(|a| a.ty == I64)
        }
        IrInst::Fs(op, policy, args) => {
            use crate::I32;
            use silex_typeck::intrinsics::FsOp::{
                Close, MmapClose, MmapRo, MmapRoStrict, Open, Pread, Pwrite, Read, ReadEnclave, ReadEnclaveStrict, Sync, Write,
            };
            let abi: &[_] = match op {
                Open => &[I32, I64, I64, I64, I64, I64, I64, I32, I64],
                Read | ReadEnclave | ReadEnclaveStrict | Write | MmapRo | MmapRoStrict => {
                    &[I32, I64, I64, I64]
                }
                Pread | Pwrite => &[I32, I64, I64, I64, I64],
                MmapClose => &[I64, I64],
                Sync | Close => &[I32],
            };
            crate::TARGETS.contains(&program.target_layout.triple)
                && results == [I32]
                && args.iter().map(|a| a.ty).eq(abi.iter().copied())
                && program.target_layout.pointer_bytes == 8
                && matches!(policy, silex_ast::CapKind::Fs {mode,root}
                    if silex_ast::valid_fs_root(root) && op.allows_mode(*mode))
        }
        IrInst::WasiFdClose(fd, root) => {
            silex_ast::valid_fs_root(root) && fd.ty == crate::I32 && results == [crate::I32]
        }
        IrInst::WasiFdReadHandle(fd, ptr, len, dst, root)
        | IrInst::WasiPathOpenRo(fd, ptr, len, dst, root)
        | IrInst::WasiFdWriteHandle(fd, ptr, len, dst, root)
        | IrInst::WasiPathOpenCreate(fd, ptr, len, dst, root) => {
            [fd, ptr, len, dst].iter().all(|v| v.ty == crate::I32)
                && results == [crate::I32]
                && silex_ast::valid_fs_root(root)
        }
        IrInst::WasiFdRead(fd, ptr, len, dst) | IrInst::WasiFdWrite(fd, ptr, len, dst) => {
            [fd, ptr, len, dst].iter().all(|v| v.ty == crate::I32) && results == [crate::I32]
        }
        IrInst::WasiClockTimeGet(a, b) | IrInst::WasiRandomGet(a, b) => {
            a.ty == crate::I32 && b.ty == crate::I32 && results == [crate::I32]
        }
        IrInst::DmaAtomicLoad(a, _) | IrInst::AtomicLoad(a, _) => {
            a.ty == program.word()
                && results.len() == 1
                && matches!(results[0], IrType::Int(32 | 64))
        }
        IrInst::DmaAtomicStore(a, v, _) | IrInst::AtomicStore(a, v, _) => {
            a.ty == program.word() && matches!(v.ty, IrType::Int(32 | 64)) && results.is_empty()
        }
        IrInst::TeeTdxMmioRead { width, args } | IrInst::TeeSnpMmioRead { width, args } => {
            matches!(width, 1 | 2 | 4 | 8)
                && args.iter().all(|a| a.ty == I64)
                && results == [I64]
        }
        IrInst::TeeTdxMmioWrite { width, args: [addr, val, ptr, len] } | IrInst::TeeSnpMmioWrite { width, args: [addr, val, ptr, len] } => {
            matches!(width, 1 | 2 | 4 | 8)
                && val.ty == IrType::Int(*width * 8)
                && [addr, ptr, len].iter().all(|a| a.ty == I64)
                && results == [I64]
        }
        IrInst::TeeVmgexit(a) => a.ty == I64 && results == [I64],
        IrInst::TeePvalidate(a, b, c) => {
            a.ty == I64 && b.ty == I8 && c.ty == I8 && results == [crate::I32]
        }
        IrInst::TeeSnpTakeVmpck(args) => types(args) == [I8, I64, I64] && results == [I8],
        IrInst::TeeSnpExtendedGuestRequest(args) => {
            args.iter().all(|a| a.ty == I64) && results == [I64]
        }
        IrInst::TeeSnpGuestRequest(args) | IrInst::TeeTdxGetQuote(args) => {
            args.iter().all(|a| a.ty == I64) && results == [I64]
        }
        IrInst::TeeTdxGetReport(args) => args.iter().all(|a| a.ty == I64) && results == [I64],
        IrInst::TeeTdcallRtmrExtend(args) => args.iter().all(|a| a.ty == I64) && results == [I64],
        IrInst::TeeTdcall(args) => args.iter().all(|a| a.ty == I64) && results == [I64],
        IrInst::PioIn(port) => {
            program.target_layout.triple.starts_with("x86_64-")
                && port.ty == IrType::Int(16)
                && matches!(results.as_slice(), [IrType::Int(8 | 16 | 32)])
        }
        IrInst::PioOut(port, v) => {
            program.target_layout.triple.starts_with("x86_64-")
                && port.ty == IrType::Int(16)
                && matches!(v.ty, IrType::Int(8 | 16 | 32))
                && results.is_empty()
        }
        IrInst::MmioRead(a) => {
            a.ty == program.word()
                && results.len() == 1
                && matches!(results[0], IrType::Int(8 | 16 | 32 | 64))
        }
        IrInst::MmioWrite(a, v) => {
            a.ty == program.word()
                && matches!(v.ty, IrType::Int(8 | 16 | 32 | 64))
                && results.is_empty()
        }
        IrInst::DmaAtomicFetchAdd(a, v, _) | IrInst::AtomicFetchAdd(a, v, _) => {
            a.ty == program.word() && matches!(v.ty, IrType::Int(32 | 64)) && results == [v.ty]
        }
        IrInst::DmaAtomicCas(a, x, y, _, _) | IrInst::AtomicCas(a, x, y, _, _) => {
            a.ty == program.word()
                && matches!(x.ty, IrType::Int(32 | 64))
                && x.ty == y.ty
                && results == [x.ty]
        }
        IrInst::Load(a, _) => a.ty == program.word() && results.len() == 1,
        IrInst::Store(_, a, _)
        | IrInst::InitArena(a, _)
        | IrInst::EndArena(a)
        | IrInst::VolatileZeroize { ptr: a, .. } => a.ty == program.word() && results.is_empty(),
        IrInst::Call(id, args) => program.functions.get(*id).is_some_and(|function| {
            types(args) == types(&function.params) && results == function.ret.as_slice()
        }),
        IrInst::BoundsCheck { index, len, .. } => {
            index.ty == program.word() && len.ty == program.word() && results.is_empty()
        }
        IrInst::DeclassifyBarrier { value, ty } => {
            value.ty == *ty && (results == [*ty] || (*ty == program.word() && results.is_empty()))
        }
        IrInst::GpuBarrier
        | IrInst::MmioFence
        | IrInst::GpuLaunch { .. }
        | IrInst::TrapIf { .. } => results.is_empty(),
        IrInst::Move(..)
        | IrInst::GpuCopyTo { .. }
        | IrInst::GpuCopyFrom { .. }
        | IrInst::DmaCopyTo { .. }
        | IrInst::DmaCopyFrom { .. } => {
            i.kind.inputs().iter().all(|v| v.ty == program.word()) && results.is_empty()
        }
    }
}
// A split guard must send the failing condition directly to a trap.
fn trap_edge(f: &IrFunction, b: &crate::IrBlock, outputs: &[Value]) -> bool {
    matches!(&b.term,Some(IrTerminator::Branch(cond,(fail,_),_))
        if outputs==[*cond] && f.blocks.get(*fail).is_some_and(|target| matches!(target.term,Some(IrTerminator::Trap)) && target.insts.iter().all(|i|matches!(i.kind,IrInst::VolatileZeroize{..}))))
}
fn check(
    program: &IrProgram,
    function: &IrFunction,
    confidential: bool,
) -> Result<(), &'static str> {
    if function.name.starts_with("__silex_ct_") {
        return Err("reserved constant-time helper symbol");
    }
    let kernel = function.linkage == Linkage::GpuKernel;
    if kernel
        && function
            .params
            .iter()
            .zip(&function.pointers)
            .any(|(v, p)| {
                v.space
                    != if *p {
                        MemorySpace::Gpu
                    } else {
                        MemorySpace::Host
                    }
            })
        || function.locals.iter().any(|s| {
            if kernel {
                s.arena || s.ptr.space != MemorySpace::Gpu
            } else {
                s.shared || s.ptr.space == MemorySpace::Gpu
            }
        })
    {
        return Err("invalid kernel parameter or slot space");
    }
    let addresses = kernel.then(|| function.kernel_addresses());
    if kernel && (function.ret.is_some() || function.sret.is_some()) {
        return Err("invalid kernel result");
    }
    if matches!(function.linkage, Linkage::ExternC | Linkage::ExportC)
        && function.params.iter().any(|v| v.space == MemorySpace::Gpu)
    {
        return Err("GPU value at C boundary");
    }
    if function.ret == Some(IrType::V8I8)
        || function
            .params
            .iter()
            .chain(function.blocks.iter().flat_map(|b| &b.params))
            .any(|v| v.ty == IrType::V8I8)
    {
        return Err("packed Q4 cannot be a parameter or return type");
    }
    if function.params.len() != function.pointers.len()
        || function.params.len() != function.param_signed.len()
        || function
            .params
            .iter()
            .zip(&function.pointers)
            .any(|(v, pointer)| *pointer && v.ty != program.word())
        || function.sret.is_some()
            && (function.pointers.first() != Some(&true) || function.ret.is_some())
        || function.locals.iter().any(|slot| {
            slot.ptr.ty != program.word() || slot.size == 0 || !slot.align.is_power_of_two()
        })
        || function.linkage != Linkage::ExternC && !function.stack_probe
    {
        return Err("invalid ABI");
    }

    // Lowering charges padding to the previous slot. Standalone IR must
    // use the same layout so no implicit bytes escape the budget or wipe.
    let mut end = 0u64;
    for slot in function.locals.iter().filter(|s| s.shared) {
        if slot.align > 8
            || !end.is_multiple_of(slot.align)
            || !slot.size.is_multiple_of(slot.align)
        {
            return Err("invalid shared slot layout");
        }
        end = end.checked_add(slot.size).ok_or("shared size overflow")?;
    }
    if function.linkage != Linkage::ExternC
        && (function.blocks.is_empty() || !function.blocks[0].params.is_empty())
    {
        return Err("missing entry");
    }
    let mut defs = BTreeMap::new();
    let mut initial = BTreeSet::new();
    for v in function
        .params
        .iter()
        .chain(function.locals.iter().map(|slot| &slot.ptr))
        .chain(function.blocks.iter().flat_map(|b| {
            b.params
                .iter()
                .chain(b.insts.iter().flat_map(|i| &i.outputs))
        }))
    {
        if kernel && matches!(v.space, MemorySpace::Enclave | MemorySpace::DmaShared) {
            return Err("protected CPU value in kernel");
        }
        if !matches!(v.ty.bits(), 8 | 16 | 32 | 64) || defs.insert(v.id, *v).is_some() {
            return Err("invalid or duplicate SSA definition");
        }
    }
    for v in function
        .params
        .iter()
        .chain(function.locals.iter().map(|slot| &slot.ptr))
    {
        initial.insert(v.id);
    }
    if function.linkage == Linkage::ExternC {
        return if function.blocks.is_empty() {
            Ok(())
        } else {
            Err("extern with body")
        };
    }
    let mut gpu_comparisons = BTreeSet::new();
    let mut transfer_guards = BTreeSet::new();
    let mut uses = vec![];
    let mut predecessors = vec![vec![]; function.blocks.len()];
    for b in &function.blocks {
        if let Some(term) = &b.term {
            for (to, _) in term.edges() {
                predecessors.get_mut(*to).ok_or("invalid edge")?.push(b);
            }
        }
    }
    let mut dot_uses = BTreeMap::new();
    for (bid, b) in function.blocks.iter().enumerate() {
        let mut operands = vec![];
        let mut vectors = BTreeSet::new();
        for (index, i) in b.insts.iter().enumerate() {
            if let Some(width) = i.kind.window_width()
                && let IrInst::Binary(_, len, idx) = i.kind
            {
                let Some([start, sub, count, end]) = index
                    .checked_sub(1)
                    .and_then(|first| b.insts.get(first..)?.get(..4))
                else {
                    return Err("incomplete proven SIMD window");
                };
                if !matches!(start.kind,IrInst::BoundsCheck{index:k,len:n,elidable:true} if k==idx && n==len)
                    || !matches!(count.kind,IrInst::Const(n) if n==width)
                    || !matches!(end.kind,IrInst::BoundsCheck{index:w,len:left,elidable:true} if sub.outputs==[left] && count.outputs==[w])
                {
                    return Err("invalid proven SIMD window");
                }
            }
            if let IrInst::BoundsCheck {
                index: subscript,
                len,
                elidable: false,
            } = i.kind
            {
                let [_, compare, rest @ ..] = &b.insts[index..] else {
                    return Err("missing bounds compare");
                };
                let guarded = match rest.first() {
                    Some(guard) => {
                        matches!(guard.kind,IrInst::TrapIf{cond,reason:TrapReason::Bounds} if compare.outputs.as_slice()==[cond])
                    }
                    None => trap_edge(function, b, &compare.outputs),
                };
                if !matches!(compare.kind,IrInst::Compare("uge"|"ugt",a,bound) if a==subscript&&bound==len)
                    || !guarded
                {
                    return Err("invalid bounds guard");
                }
            }
            if let IrInst::GpuLaunch {
                grid_x, block_x, ..
            } = i.kind
                && !launch_guard(
                    &b.insts[..index],
                    &predecessors[bid],
                    function,
                    bid,
                    grid_x,
                    block_x,
                )
            {
                return Err("GPU launch without nonzero dimensions guard");
            }
            if !kernel
                && matches!(i.kind,IrInst::Compare(_,a,b) if a.space==MemorySpace::Gpu||b.space==MemorySpace::Gpu)
            {
                gpu_comparisons.insert(i.outputs.first().ok_or("missing comparison result")?.id);
            }
            if confidential
                && matches!(
                    i.kind,
                    IrInst::GpuCopyFrom {
                        confidential: false,
                        ..
                    } | IrInst::GpuLaunch {
                        confidential: false,
                        ..
                    }
                )
            {
                return Err("plain download or launch in confidential GPU program");
            }
            if let Some(roots) = &addresses
                && let IrInst::Load(a, _) | IrInst::Store(_, a, _) = i.kind
                && !roots.contains_key(&a.id)
            {
                return Err("unknown kernel address provenance");
            }
            if !kernel
                && !matches!(i.kind, IrInst::DeclassifyBarrier { .. } | IrInst::Call(..))
                && !i.kind.enclave_dst()
                && i.outputs.iter().any(|v| v.space != MemorySpace::Enclave)
                && i.kind
                    .inputs()
                    .iter()
                    .any(|v| v.space == MemorySpace::Enclave)
            {
                return Err("enclave downgrade without declassification");
            }
            if !gpu_valid(program, function, kernel, i) {
                return Err("invalid GPU operation or memory space");
            }
            if let IrInst::GpuCopyTo {
                src_len, dst_len, ..
            }
            | IrInst::GpuCopyFrom {
                src_len, dst_len, ..
            }
            | IrInst::DmaCopyFrom {
                src_len, dst_len, ..
            }
            | IrInst::DmaCopyTo {
                src_len, dst_len, ..
            } = i.kind
            {
                // The transfer consumes a single count. Prove both counts were
                // compared and the mismatch trapped before reaching it.
                let guarded = match &b.insts[..index] {
                    [.., compare, guard] => {
                        matches!(compare.kind,IrInst::Compare("ne",a,c) if a==src_len&&c==dst_len)
                            && matches!(guard.kind,IrInst::TrapIf{cond,reason:TrapReason::DmaLength} if compare.outputs.as_slice()==[cond])
                    }
                    [] => matches!(predecessors[bid].as_slice(),[pred]
                        if matches!(&pred.term,Some(IrTerminator::Branch(_,_,(ok,_))) if *ok==bid)
                        && pred.insts.last().is_some_and(|cmp| matches!(cmp.kind,IrInst::Compare("ne",a,c) if a==src_len&&c==dst_len)
                            && trap_edge(function,pred,&cmp.outputs))),
                    _ => false,
                };
                if !guarded {
                    return Err("DMA transfer without matching length guard");
                }
                // The only host comparison of GPU values must consume a
                // descriptor length and feed exactly this transfer guard.
                if let IrInst::GpuCopyTo {
                    dst_ptr: ptr,
                    dst_len: len,
                    ..
                }
                | IrInst::GpuCopyFrom {
                    src_ptr: ptr,
                    src_len: len,
                    ..
                } = i.kind
                {
                    if !descriptor(function, ptr, len) {
                        return Err("invalid GPU buffer descriptor");
                    }
                    let compare = if index == 0 {
                        predecessors[bid][0].insts.last().ok_or("missing guard")?
                    } else {
                        &b.insts[index - 2]
                    };
                    transfer_guards.insert(
                        compare
                            .outputs
                            .first()
                            .ok_or("missing comparison result")?
                            .id,
                    );
                }
            }
            if matches!(
                i.kind,
                IrInst::WasiClockTimeGet(..)
                    | IrInst::WasiRandomGet(..)
                    | IrInst::WasiFdRead(..)
                    | IrInst::WasiFdWrite(..)
                    | IrInst::WasiPathOpenRo(..)
                    | IrInst::WasiPathOpenCreate(..)
                    | IrInst::WasiFdReadHandle(..)
                    | IrInst::WasiFdWriteHandle(..)
                    | IrInst::WasiFdClose(..)
            ) && program.target_layout.triple != "wasm32-wasip1"
            {
                return Err("E0604_UNSUPPORTED_TARGET: WASI instructions require wasm32-wasip1");
            }
            if !valid(program, i) {
                return Err("instruction type mismatch");
            }
            // A dot and its following accumulator add form one ternary
            // operation. The partial result must not escape that pair.
            if matches!(i.kind, IrInst::Binary(IrInst::SIMD_DOT_ACC_I8X16, ..)) {
                let dot = i.outputs[0];
                if !matches!(b.insts.get(index+1).map(|i| &i.kind),Some(IrInst::Binary("add",x,_)) if *x==dot)
                {
                    return Err("missing dot accumulator");
                }
                dot_uses.insert(dot.id, 0usize);
            }
            // Scalar targets expand lanes independently in each block.
            let inputs = i.kind.inputs();
            if (i.outputs.iter().any(|v| v.ty == IrType::V8I8)
                && !matches!(i.kind, IrInst::Load(..)))
                || (inputs.iter().any(|v| v.ty == IrType::V8I8)
                    && !matches!(i.kind, IrInst::Cast(IrInst::SIMD_UNPACK_Q4X16, _)))
            {
                return Err("packed Q4 requires a load and unpack");
            }
            if inputs
                .iter()
                .any(|v| v.ty.vector() && !vectors.contains(&v.id))
            {
                return Err("vector SSA must stay in its defining block");
            }
            vectors.extend(i.outputs.iter().filter(|v| v.ty.vector()).map(|v| v.id));
            operands.push(inputs);
        }
        let term = b.term.as_ref().ok_or("unterminated block")?;
        let mut args = vec![];
        if !kernel
            && matches!(term,IrTerminator::Return(Some(v))|IrTerminator::Branch(v,..) if v.space==MemorySpace::Gpu)
        {
            return Err("GPU operand used by host terminator");
        }
        match term {
            IrTerminator::Return(v) => {
                if v.map(|a| a.ty) != function.ret {
                    return Err("return type mismatch");
                }
                if v.is_some_and(|a| a.space == MemorySpace::Enclave)
                    && function.ret_space != MemorySpace::Enclave
                {
                    return Err("enclave return without declassification");
                }
                args.extend(v);
            }
            IrTerminator::Branch(v, ..) => args.push(*v),
            _ => {}
        }
        for (to, a) in term.edges() {
            if *to == 0
                || function.blocks.get(*to).is_none_or(|d| {
                    types(&d.params) != types(a)
                        || if kernel {
                            a.iter().chain(&d.params).any(|v| {
                                matches!(v.space, MemorySpace::Enclave | MemorySpace::DmaShared)
                            })
                        } else {
                            !same_domain(a, &d.params)
                        }
                })
            {
                return Err("invalid edge");
            }
            args.extend(a);
        }
        if args.iter().any(|v| v.ty.vector()) {
            return Err("vector SSA cannot pass through a terminator");
        }
        operands.push(args);
        if operands
            .iter()
            .flatten()
            .any(|v| defs.get(&v.id) != Some(v))
        {
            return Err("unknown or inconsistent SSA value");
        }
        uses.push(operands);
    }
    if !dot_uses.is_empty() {
        for input in uses.iter().flatten().flatten() {
            if let Some(count) = dot_uses.get_mut(&input.id) {
                *count += 1;
            }
        }
        if dot_uses.values().any(|&n| n != 1) {
            return Err("dot result used outside accumulator");
        }
    }
    if !gpu_comparisons.is_empty() || !transfer_guards.is_empty() {
        if gpu_comparisons != transfer_guards {
            return Err("GPU comparison outside a transfer guard");
        }
        for v in uses.iter().flatten().flatten() {
            if gpu_comparisons.contains(&v.id) && !transfer_guards.remove(&v.id) {
                return Err("GPU guard reused outside transfer");
            }
        }
    }
    // At joins, definitions must reach every predecessor. An outstanding wipe
    // on even one predecessor remains an obligation.
    for slot in function
        .locals
        .iter()
        .filter(|s| s.arena && s.ptr.space == MemorySpace::Enclave)
    {
        if !function
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .any(|i| matches!(i.kind,IrInst::InitArena(v,n) if v==slot.ptr&&n==slot.size))
        {
            return Err("enclave arena without initialization");
        }
    }
    let mut states = vec![None; function.blocks.len()];
    let slots: BTreeMap<_, _> = function
        .locals
        .iter()
        .filter(|s| s.ptr.space == MemorySpace::Enclave)
        .map(|s| (s.ptr.id, s.size))
        .collect();
    states[0] = Some((
        initial,
        BTreeSet::new(),
        slots.keys().copied().collect::<BTreeSet<_>>(),
    ));
    let mut queue = VecDeque::from([0]);
    while let Some(id) = queue.pop_front() {
        let (mut available, mut live, mut dirty) = states[id].clone().unwrap();
        let b = &function.blocks[id];
        available.extend(b.params.iter().map(|v| v.id));
        for (n, operands) in uses[id].iter().enumerate() {
            if operands.iter().any(|v| !available.contains(&v.id)) {
                return Err("SSA use without dominating definition");
            }
            let Some(i) = b.insts.get(n) else { break };
            available.extend(i.outputs.iter().map(|v| v.id));
            // A write through an alias or a call may repopulate a wiped slot.
            match i.kind {
                ref kind if dirty.len() != slots.len() && kind.enclave_dst() => {
                    dirty.extend(slots.keys());
                }
                IrInst::Store(..)
                | IrInst::AtomicStore(..)
                | IrInst::AtomicFetchAdd(..)
                | IrInst::TeeSmpRun { .. }
                | IrInst::ParForChunks { .. }
                | IrInst::ThreadJoin { .. }
                | IrInst::Move(..)
                | IrInst::Call(..)
                | IrInst::GpuCopyFrom { .. }
                | IrInst::GpuLaunch { .. }
                | IrInst::DmaCopyFrom { .. }
                | IrInst::DmaCopyTo { .. }
                    if dirty.len() != slots.len() =>
                {
                    dirty.extend(slots.keys());
                }
                IrInst::VolatileZeroize { ptr, len } if slots.get(&ptr.id) == Some(&len) => {
                    dirty.remove(&ptr.id);
                }
                // Per-frame trap-wipe invariant: any trap inside this function
                // must wipe all live @enclave stack slots before trapping.
                // (Caller frames on callee trap or stack-probe SIGSEGV are
                // outside the aborting-trap model; TEE runtimes disable core
                // dumps at the process/enclave boundary.)
                IrInst::TrapIf { .. } if !dirty.is_empty() => {
                    return Err("unwiped enclave slot at conditional trap");
                }
                IrInst::InitArena(v, _) => {
                    dirty.extend(slots.keys());
                    if v.space == MemorySpace::Enclave && !live.insert(v.id) {
                        return Err("arena reentered without wipe");
                    }
                }
                IrInst::EndArena(v) => {
                    let size = function
                        .locals
                        .iter()
                        .find(|slot| slot.ptr == v && slot.arena)
                        .ok_or("unknown arena")?
                        .size;
                    if !live.remove(&v.id)
                        || n == 0
                        || !matches!(b.insts[n-1].kind,IrInst::VolatileZeroize{ptr,len} if ptr==v&&len==size)
                    {
                        return Err("missing full enclave wipe");
                    }
                }
                IrInst::GpuBarrier
                | IrInst::GpuMmaStep(..)
                | IrInst::GpuWarpShuffleXor(..)
                | IrInst::GpuThreadIdX
                | IrInst::GpuBlockIdX
                | IrInst::GpuBlockDimX
                | IrInst::GpuGridDimX
                | IrInst::GpuCopyTo { .. }
                | IrInst::GpuCopyFrom { .. }
                | IrInst::GpuLaunch { .. }
                | IrInst::CtEq(..)
                | IrInst::CtSelect(..)
                | IrInst::CtEqBytes(..)
                | IrInst::DmaAtomicLoad(..)
                | IrInst::DmaAtomicStore(..)
                | IrInst::AtomicLoad(..)
                | IrInst::AtomicStore(..)
                | IrInst::DmaAtomicFetchAdd(..)
                | IrInst::AtomicFetchAdd(..)
                | IrInst::DmaAtomicCas(..)
                | IrInst::AtomicCas(..)
                | IrInst::Host(..)
                | IrInst::Fs(..)
                | IrInst::TeeSmpRun { .. }
                | IrInst::ParForChunks { .. }
                | IrInst::ThreadSpawn { .. }
                | IrInst::ThreadJoin { .. }
                | IrInst::Proc(..)
                | IrInst::Net(..)
                | IrInst::WasiClockTimeGet(..)
                | IrInst::WasiRandomGet(..)
                | IrInst::WasiFdRead(..)
                | IrInst::WasiFdWrite(..)
                | IrInst::WasiPathOpenRo(..)
                | IrInst::WasiPathOpenCreate(..)
                | IrInst::WasiFdReadHandle(..)
                | IrInst::WasiFdWriteHandle(..)
                | IrInst::WasiFdClose(..)
                | IrInst::MmioRead(..)
                | IrInst::MmioWrite(..)
                | IrInst::TeeTdxMmioRead { .. }
                | IrInst::TeeSnpMmioRead { .. }
                | IrInst::TeeTdxMmioWrite { .. }
                | IrInst::TeeSnpMmioWrite { .. }
                | IrInst::TeeVmgexit(..)
                | IrInst::TeePvalidate(..)
                | IrInst::TeeTdcall(..)
                | IrInst::TeeSnpTakeVmpck(..)
                | IrInst::TeeSnpExtendedGuestRequest(..)
                | IrInst::TeeSnpGuestRequest(..)
                | IrInst::TeeTdxGetQuote(..)
                | IrInst::TeeTdxGetReport(..)
                | IrInst::TeeTdcallRtmrExtend(..)
                | IrInst::PioIn(..)
                | IrInst::PioOut(..)
                | IrInst::MmioFence
                | IrInst::MmioWidths(..)
                | IrInst::Const(..)
                | IrInst::Bytes(..)
                | IrInst::Binary(..)
                | IrInst::Compare(..)
                | IrInst::Checked(..)
                | IrInst::Cast(..)
                | IrInst::Swap(..)
                | IrInst::Select(..)
                | IrInst::Load(..)
                | IrInst::Store(..)
                | IrInst::Move(..)
                | IrInst::Call(..)
                | IrInst::SecureZero { .. }
                | IrInst::VolatileZeroize { .. }
                | IrInst::DmaCopyFrom { .. }
                | IrInst::DmaCopyTo { .. }
                | IrInst::DeclassifyBarrier { .. }
                | IrInst::BoundsCheck { .. }
                | IrInst::TrapIf { .. } => {}
            }
        }
        let term = b.term.as_ref().unwrap();
        if matches!(term, IrTerminator::Return(_) | IrTerminator::Trap) && !dirty.is_empty() {
            return Err("unwiped enclave slot");
        }
        for (to, _) in term.edges() {
            let state = &mut states[*to];
            if let Some((a, slot, pending)) = state {
                let old = (a.len(), slot.len(), pending.len());
                a.retain(|x| available.contains(x));
                slot.extend(&live);
                pending.extend(&dirty);
                if old == (a.len(), slot.len(), pending.len()) {
                    continue;
                }
            } else {
                *state = Some((available.clone(), live.clone(), dirty.clone()));
            }
            queue.push_back(*to);
        }
    }
    Ok(())
}
impl IrProgram {
    pub fn smp_workers(&self) -> impl Iterator<Item = usize> + '_ {
        self.functions
            .iter()
            .flat_map(|f| &f.blocks)
            .flat_map(|b| &b.insts)
            .filter_map(|i| {
                if let IrInst::TeeSmpRun { worker_idx, .. } = i.kind {
                    Some(worker_idx)
                } else {
                    None
                }
            })
    }
}

// Iterative depth-first traversal. Gray edges are cycles, black nodes can
// be shared by multiple workers. Classify every new instruction explicitly.
fn verify_smp(p: &IrProgram) -> Result<(), Vec<String>> {
    use IrInst as I;
    let mut work: Vec<_> = p.smp_workers().map(|id| (id, false)).collect();
    if work.is_empty() {
        return Ok(());
    }
    let reject = || {
        vec![
            "E0604_UNSUPPORTED_TARGET: invalid tee_smp_run target, worker effect or recursion"
                .into(),
        ]
    };
    if p.source_triple != "x86_64-unknown-none-elf" {
        return Err(reject());
    }
    let mut color = vec![0; p.functions.len()];
    while let Some((id, exit)) = work.pop() {
        let f = p.functions.get(id).ok_or_else(reject)?;
        if exit {
            color[id] = 2;
            continue;
        }
        if color[id] == 2 {
            continue;
        }
        if color[id] == 1 || !matches!(f.linkage, Linkage::InternalC | Linkage::InternalFast) {
            return Err(reject());
        }
        color[id] = 1;
        work.push((id, true));
        for i in f.blocks.iter().flat_map(|b| &b.insts) {
            match i.kind {
                I::Call(to, _) => work.push((to, false)),
                I::Const(..)
                | I::Bytes(..)
                | I::Binary(..)
                | I::Compare(..)
                | I::Checked(..)
                | I::Cast(..)
                | I::Swap(..)
                | I::Select(..)
                | I::Load(..)
                | I::Store(..)
                | I::Move(..)
                | I::SecureZero { .. }
                | I::VolatileZeroize { .. }
                | I::BoundsCheck { .. }
                | I::TrapIf { .. }
                | I::CtEq(..)
                | I::CtSelect(..)
                | I::CtEqBytes(..)
                | I::MmioRead(..)
                | I::MmioWrite(..)
                | I::MmioWidths(..)
                | I::MmioFence
                | I::TeeSnpMmioRead { .. }
                | I::TeeSnpMmioWrite { .. }
                | I::TeeTdxMmioRead { .. }
                | I::TeeTdxMmioWrite { .. }
                | I::TeePvalidate(..)
                | I::TeeVmgexit(..)
                | I::TeeTdcall(..)
                | I::TeeTdxGetReport(..)
                | I::TeeTdcallRtmrExtend(..) => {}
                I::TeeSnpTakeVmpck(..)
                | I::TeeSnpExtendedGuestRequest(..)
                | I::TeeSnpGuestRequest(..)
                | I::TeeTdxGetQuote(..)
                | I::TeeSmpRun { .. }
                | I::ParForChunks { .. }
                | I::ThreadSpawn { .. }
                | I::ThreadJoin { .. }
                | I::Proc(..)
                | I::Net(..)
                | I::Host(..)
                | I::Fs(..)
                | I::GpuBarrier
                | I::GpuMmaStep(..)
                | I::GpuWarpShuffleXor(..)
                | I::GpuThreadIdX
                | I::GpuBlockIdX
                | I::GpuBlockDimX
                | I::GpuGridDimX
                | I::GpuCopyTo { .. }
                | I::GpuCopyFrom { .. }
                | I::GpuLaunch { .. }
                | I::DmaAtomicLoad(..)
                | I::DmaAtomicStore(..)
                | I::DmaAtomicFetchAdd(..)
                | I::DmaAtomicCas(..)
                | I::AtomicLoad(..)
                | I::AtomicStore(..)
                | I::AtomicFetchAdd(..)
                | I::AtomicCas(..)
                | I::WasiClockTimeGet(..)
                | I::WasiRandomGet(..)
                | I::WasiFdRead(..)
                | I::WasiFdWrite(..)
                | I::WasiPathOpenRo(..)
                | I::WasiPathOpenCreate(..)
                | I::WasiFdReadHandle(..)
                | I::WasiFdWriteHandle(..)
                | I::WasiFdClose(..)
                | I::PioIn(..)
                | I::PioOut(..)
                | I::InitArena(..)
                | I::EndArena(..)
                | I::DmaCopyFrom { .. }
                | I::DmaCopyTo { .. }
                | I::DeclassifyBarrier { .. } => return Err(reject()),
            }
        }
    }
    Ok(())
}
pub fn verify_ir(program: &IrProgram) -> Result<(), Vec<String>> {
    // Standalone device emitters can receive IR without a manifest.
    verify_with_limit(program, 96 * 1024)
}
pub(crate) fn verify_with_limit(program: &IrProgram, limit: u64) -> Result<(), Vec<String>> {
    verify_smp(program)?;
    if !program.target_layout.valid() || program.source_triple != program.target_layout.triple {
        return Err(vec!["E0604_UNSUPPORTED_TARGET: invalid IR layout".into()]);
    }
    for f in &program.functions {
        if program.source_triple != "x86_64-unknown-none-elf"
            && let Some(tee) = f
                .blocks
                .iter()
                .flat_map(|b| &b.insts)
                .find_map(|i| match i.kind {
                    IrInst::TeeTdxMmioRead { .. } | IrInst::TeeTdxMmioWrite { .. } => {
                        Some("TDX MMIO")
                    }
                    IrInst::TeeSnpMmioRead { .. } | IrInst::TeeSnpMmioWrite { .. } => {
                        Some("SNP MMIO")
                    }
                    IrInst::TeeSnpTakeVmpck(..) => Some("SNP VMPCK extraction"),
                    IrInst::TeeSnpExtendedGuestRequest(..) => Some("SNP extended guest request"),
                    IrInst::TeeSnpGuestRequest(..) => Some("SNP guest request"),
                    IrInst::TeeTdxGetQuote(..) => Some("TDX GetQuote"),
                    IrInst::TeeTdxGetReport(..) => Some("TDX report"),
                    _ => None,
                })
        {
            return Err(vec![format!(
                "E0604_UNSUPPORTED_TARGET: {tee} requires x86_64-unknown-none-elf"
            )]);
        }
        if (f.linkage == Linkage::GpuKernel || !program.target_layout.triple.starts_with("x86_64-"))
            && f.blocks.iter().flat_map(|b| &b.insts).any(|i| {
                matches!(
                    i.kind,
                    IrInst::TeeTdxMmioRead { .. }
                        | IrInst::TeeSnpMmioRead { .. }
                        | IrInst::TeeTdxMmioWrite { .. }
                        | IrInst::TeeSnpMmioWrite { .. }
                        | IrInst::TeeVmgexit(..)
                        | IrInst::TeePvalidate(..)
                        | IrInst::TeeTdcall(..)
                        | IrInst::TeeSnpTakeVmpck(..)
                        | IrInst::TeeSnpExtendedGuestRequest(..)
                        | IrInst::TeeSnpGuestRequest(..)
                        | IrInst::TeeTdxGetQuote(..)
                        | IrInst::TeeTdxGetReport(..)
                        | IrInst::TeeTdcallRtmrExtend(..)
                )
            })
        {
            return Err(vec![
                "E0604_UNSUPPORTED_TARGET: TEE operations require an x86_64 CPU".into(),
            ]);
        }
    }
    let mut parallel = false;
    for f in &program.functions {
        if f.blocks
            .iter()
            .flat_map(|b| &b.insts)
            .any(|i| matches!(i.kind, IrInst::ParForChunks { .. }))
        {
            if f.linkage == Linkage::GpuKernel
                || !crate::TARGETS.contains(&program.target_layout.triple)
            {
                return Err(vec![
                    "E0604_UNSUPPORTED_TARGET: par_for_chunks requires a 64-bit hosted CPU".into(),
                ]);
            }
            parallel = true;
        }
    }
    if program.target_layout.is_wasm() && program.functions.iter().any(wasm_forbidden) {
        return Err(vec![
            "E0604_UNSUPPORTED_TARGET: WASM requires host-only pure compute IR".into(),
        ]);
    }
    if program.target_layout.is_32bit() {
        for f in &program.functions {
            if f.linkage == Linkage::GpuKernel {
                return Err(vec![
                    "E0604_UNSUPPORTED_TARGET: GPU kernels require a 64-bit target".into(),
                ]);
            }
            for i in f.blocks.iter().flat_map(|b| &b.insts) {
                let wide = match i.kind {
                    IrInst::MmioRead(_) => i.outputs.iter().any(|v| v.ty == I64),
                    IrInst::MmioWrite(_, v) => v.ty == I64,
                    IrInst::MmioWidths(mask) => mask & 2 != 0,
                    IrInst::DmaAtomicLoad(..)
                    | IrInst::DmaAtomicStore(..)
                    | IrInst::AtomicLoad(..)
                    | IrInst::AtomicStore(..)
                    | IrInst::DmaAtomicFetchAdd(..)
                    | IrInst::AtomicFetchAdd(..)
                    | IrInst::DmaAtomicCas(..)
                    | IrInst::AtomicCas(..) => {
                        if !program.target_layout.supports_atomic_u64()
                            && i.outputs
                                .iter()
                                .chain(i.kind.inputs().iter())
                                .any(|v| v.ty == I64)
                        {
                            return Err(vec![
                                "E0604_UNSUPPORTED_TARGET: unsupported 64-bit atomic".into(),
                            ]);
                        }
                        false
                    }
                    IrInst::GpuBarrier
                    | IrInst::GpuMmaStep(..)
                    | IrInst::GpuWarpShuffleXor(..)
                    | IrInst::GpuThreadIdX
                    | IrInst::GpuBlockIdX
                    | IrInst::GpuBlockDimX
                    | IrInst::GpuGridDimX
                    | IrInst::GpuCopyTo { .. }
                    | IrInst::GpuCopyFrom { .. }
                    | IrInst::GpuLaunch { .. }
                    | IrInst::CtEq(..)
                    | IrInst::CtSelect(..)
                    | IrInst::CtEqBytes(..)
                    | IrInst::Host(..)
                    | IrInst::Fs(..)
                    | IrInst::TeeSmpRun { .. }
                    | IrInst::ParForChunks { .. }
                    | IrInst::ThreadSpawn { .. }
                    | IrInst::ThreadJoin { .. }
                    | IrInst::Proc(..)
                    | IrInst::Net(..)
                    | IrInst::WasiClockTimeGet(..)
                    | IrInst::WasiRandomGet(..)
                    | IrInst::WasiFdRead(..)
                    | IrInst::WasiFdWrite(..)
                    | IrInst::WasiPathOpenRo(..)
                    | IrInst::WasiPathOpenCreate(..)
                    | IrInst::WasiFdReadHandle(..)
                    | IrInst::WasiFdWriteHandle(..)
                    | IrInst::WasiFdClose(..)
                    | IrInst::TeeTdxMmioRead { .. }
                    | IrInst::TeeSnpMmioRead { .. }
                    | IrInst::TeeTdxMmioWrite { .. }
                    | IrInst::TeeSnpMmioWrite { .. }
                    | IrInst::TeeVmgexit(..)
                    | IrInst::TeePvalidate(..)
                    | IrInst::TeeTdcall(..)
                    | IrInst::TeeSnpTakeVmpck(..)
                    | IrInst::TeeSnpExtendedGuestRequest(..)
                    | IrInst::TeeSnpGuestRequest(..)
                    | IrInst::TeeTdxGetQuote(..)
                    | IrInst::TeeTdxGetReport(..)
                    | IrInst::TeeTdcallRtmrExtend(..)
                    | IrInst::PioIn(..)
                    | IrInst::PioOut(..)
                    | IrInst::MmioFence
                    | IrInst::Const(..)
                    | IrInst::Bytes(..)
                    | IrInst::Binary(..)
                    | IrInst::Compare(..)
                    | IrInst::Checked(..)
                    | IrInst::Cast(..)
                    | IrInst::Swap(..)
                    | IrInst::Select(..)
                    | IrInst::Load(..)
                    | IrInst::Store(..)
                    | IrInst::Move(..)
                    | IrInst::InitArena(..)
                    | IrInst::EndArena(..)
                    | IrInst::Call(..)
                    | IrInst::SecureZero { .. }
                    | IrInst::VolatileZeroize { .. }
                    | IrInst::DmaCopyFrom { .. }
                    | IrInst::DmaCopyTo { .. }
                    | IrInst::DeclassifyBarrier { .. }
                    | IrInst::BoundsCheck { .. }
                    | IrInst::TrapIf { .. } => false,
                };
                if wide {
                    return Err(vec![
                        "E0604_UNSUPPORTED_TARGET: unsupported 64-bit MMIO or DMA".into(),
                    ]);
                }
            }
        }
    }
    let confidential = program
        .functions
        .iter()
        .flat_map(|f| &f.blocks)
        .flat_map(|b| &b.insts)
        .any(|i| {
            matches!(
                i.kind,
                IrInst::GpuCopyTo {
                    confidential: true,
                    ..
                } | IrInst::GpuCopyFrom {
                    confidential: true,
                    ..
                } | IrInst::GpuLaunch {
                    confidential: true,
                    ..
                }
            )
        });
    let errors: Vec<_> = program
        .functions
        .iter()
        .filter_map(|function| {
            check(program, function, confidential)
                .err()
                .map(|e| format!("{}: {e}", function.name))
        })
        .collect();
    if !errors.is_empty() {
        return Err(errors);
    }
    if parallel {
        crate::stack_budget::verify_parallel_stacks(program).map_err(|e| vec![e])?;
    }
    crate::gpu_check::check(program, limit)
        .map_err(|code| vec![format!("{code} {}", code.explanation())])
}

fn wasm_forbidden(f: &IrFunction) -> bool {
    use IrInst as Op;
    let foreign = |v: &Value| v.space != MemorySpace::Host;
    let forbidden_inst = |i: &Instruction| {
        (match i.kind {
            Op::GpuBarrier
            | Op::GpuMmaStep(..)
            | Op::GpuWarpShuffleXor(..)
            | Op::GpuThreadIdX
            | Op::GpuBlockIdX
            | Op::GpuBlockDimX
            | Op::GpuGridDimX
            | Op::GpuLaunch { .. }
            | Op::GpuCopyTo { .. }
            | Op::GpuCopyFrom { .. }
            | Op::MmioRead(..)
            | Op::MmioWrite(..)
            | Op::MmioWidths(..)
            | Op::TeeTdxMmioRead { .. }
            | Op::TeeSnpMmioRead { .. }
            | Op::TeeTdxMmioWrite { .. }
            | Op::TeeSnpMmioWrite { .. }
            | Op::TeeSmpRun { .. }
            | Op::TeeVmgexit(..)
            | Op::TeePvalidate(..)
            | Op::TeeTdcall(..)
            | Op::TeeSnpTakeVmpck(..)
            | Op::TeeSnpExtendedGuestRequest(..)
            | Op::TeeSnpGuestRequest(..)
            | Op::TeeTdxGetQuote(..)
            | Op::TeeTdxGetReport(..)
            | Op::TeeTdcallRtmrExtend(..)
            | Op::PioIn(..)
            | Op::PioOut(..)
            | Op::MmioFence
            | Op::DmaCopyFrom { .. }
            | Op::DmaCopyTo { .. }
            | Op::DmaAtomicLoad(..)
            | Op::AtomicLoad(..)
            | Op::DmaAtomicStore(..)
            | Op::AtomicStore(..)
            | Op::DmaAtomicFetchAdd(..)
            | Op::AtomicFetchAdd(..)
            | Op::DmaAtomicCas(..)
            | Op::AtomicCas(..)
            | Op::DeclassifyBarrier { .. } => true,
            Op::CtEq(..)
            | Op::CtSelect(..)
            | Op::CtEqBytes(..)
            | Op::Host(..)
            | Op::Fs(..)
            | Op::ParForChunks { .. }
            | Op::ThreadSpawn { .. }
            | Op::ThreadJoin { .. }
            | Op::Proc(..)
            | Op::Net(..)
            | Op::WasiClockTimeGet(..)
            | Op::WasiRandomGet(..)
            | Op::WasiFdRead(..)
            | Op::WasiFdWrite(..)
            | Op::WasiPathOpenRo(..)
            | Op::WasiPathOpenCreate(..)
            | Op::WasiFdReadHandle(..)
            | Op::WasiFdWriteHandle(..)
            | Op::WasiFdClose(..)
            | Op::Const(..)
            | Op::Bytes(..)
            | Op::Binary(..)
            | Op::Compare(..)
            | Op::Checked(..)
            | Op::Cast(..)
            | Op::Swap(..)
            | Op::Select(..)
            | Op::Load(..)
            | Op::Store(..)
            | Op::Move(..)
            | Op::InitArena(..)
            | Op::EndArena(..)
            | Op::Call(..)
            | Op::SecureZero { .. }
            | Op::VolatileZeroize { .. }
            | Op::BoundsCheck { .. }
            | Op::TrapIf { .. } => false,
        }) || i.outputs.iter().any(foreign)
            || i.kind.inputs().iter().any(foreign)
    };
    let foreign_term = |t: &IrTerminator| {
        matches!(t, IrTerminator::Return(Some(v)) | IrTerminator::Branch(v,..) if foreign(v))
            || t.edges().iter().any(|e| e.1.iter().any(foreign))
    };
    matches!(f.linkage, Linkage::GpuKernel | Linkage::ExternC)
        || f.ret_space != MemorySpace::Host
        || f.params.iter().any(foreign)
        || f.locals.iter().any(|s| foreign(&s.ptr))
        || f.blocks.iter().any(|b| {
            b.params.iter().any(foreign)
                || b.term.as_ref().is_some_and(foreign_term)
                || b.insts.iter().any(forbidden_inst)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AtomicOrdering::{AcqRel, Acquire, Relaxed, Release, SeqCst};
    use crate::I32;

    #[test]
    fn snp_request_requires_shared_dma_and_private_status() {
        check_request_spaces("tee_snp_guest_request");
        check_request_spaces("tee_snp_extended_guest_request");
    }

    #[test]
    fn tdx_quote_requires_shared_dma_and_private_status() {
        check_request_spaces("tee_tdx_get_quote");
    }

    fn check_request_spaces(name: &str) {
        use MemorySpace::{DmaShared, Enclave, Gpu, Host};
        let extended = name == "tee_snp_extended_guest_request";
        let extra = if extended { "a,b," } else { "" };
        let mut d = silex_diag::DiagBag::new();
        let m = silex_parser::parse_module(silex_diag::FileId(0),
            &format!("module m fn report(let u:cap Unsafe,inout dma:MutSlice[u8]@dma_shared,copy a:usize,copy b:usize,inout o:MutSlice[u64]){{{name}(inout dma,a,b,{extra}inout o);}}"),&mut d).unwrap();
        let mut policy = silex_typeck::BuildPolicy::default();
        policy.capabilities.insert(silex_ast::CapKind::Unsafe);
        let layout = silex_ast::TargetLayout::from_triple(Some("x86_64-unknown-none-elf")).unwrap();
        let typed = silex_typeck::check_package_with_core(
            &[("m.sx".into(), m)],
            &[],
            policy,
            false,
            layout,
            &mut d,
        )
        .unwrap_or_else(|| panic!("{:?}", d.items()));
        let program = crate::lower_program(&typed[0], &mut d).unwrap();
        verify_ir(&program).unwrap();
        for index in 0..=if extended { 8 } else { 6 } {
            for space in [if index < 2 { Host } else { DmaShared }, Enclave, Gpu] {
                let mut forged = program.clone();
                let f = &mut forged.functions[0];
                // Each operand has its own load. The result has no uses.
                let insts = &mut f.blocks[0].insts;
                let pos = insts
                    .iter()
                    .position(|i| {
                        matches!(
                            i.kind,
                            IrInst::TeeSnpExtendedGuestRequest(..)
                                | IrInst::TeeSnpGuestRequest(..)
                                | IrInst::TeeTdxGetQuote(..)
                        )
                    })
                    .unwrap();
                let (defs, rest) = insts.split_at_mut(pos);
                let inst = &mut rest[0];
                let args: &mut [Value] = match &mut inst.kind {
                    IrInst::TeeSnpGuestRequest(args) | IrInst::TeeTdxGetQuote(args) => args,
                    IrInst::TeeSnpExtendedGuestRequest(args) => args,
                    _ => unreachable!(),
                };
                if index == args.len() {
                    inst.outputs[0].space = space;
                } else {
                    let arg = &mut args[index];
                    let def = defs
                        .iter_mut()
                        .flat_map(|i| &mut i.outputs)
                        .find(|v| **v == *arg)
                        .unwrap();
                    def.space = space;
                    *arg = *def;
                    if space == Enclave {
                        // Check the input alone before avoiding the earlier downgrade guard.
                        assert!(!gpu_valid(&program, &program.functions[0], false, inst));
                        inst.outputs[0].space = Enclave;
                    }
                }
                let err = verify_ir(&forged).unwrap_err().join("\n");
                assert!(
                    err.contains("invalid GPU operation or memory space"),
                    "index={index} space={space:?}: {err}"
                );
            }
        }
    }

    #[test]
    fn tdx_report_requires_private_host_words() {
        let mut d = silex_diag::DiagBag::new();
        let m = silex_parser::parse_module(silex_diag::FileId(0),
            "module m fn report(let u:cap Unsafe,let d:Slice[u8],inout o:MutSlice[u8])->u64{tee_tdx_get_report(d,inout o)}",&mut d).unwrap();
        let mut policy = silex_typeck::BuildPolicy::default();
        policy.capabilities.insert(silex_ast::CapKind::Unsafe);
        let layout = silex_ast::TargetLayout::from_triple(Some("x86_64-unknown-none-elf")).unwrap();
        let typed = silex_typeck::check_package_with_core(
            &[("m.sx".into(), m)],
            &[],
            policy,
            false,
            layout,
            &mut d,
        )
        .unwrap();
        let program = crate::lower_program(&typed[0], &mut d).unwrap();
        verify_ir(&program).unwrap();
        let function = &program.functions[0];
        let inst = function
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .find(|inst| matches!(inst.kind, IrInst::TeeTdxGetReport(..)))
            .unwrap();
        assert!(gpu_valid(&program, function, false, inst));
        for space in [
            MemorySpace::Enclave,
            MemorySpace::DmaShared,
            MemorySpace::Gpu,
        ] {
            for index in 0..5 {
                let mut forged = inst.clone();
                let IrInst::TeeTdxGetReport(args) = &mut forged.kind else {
                    unreachable!()
                };
                if index == 4 {
                    forged.outputs[0].space = space;
                } else {
                    args[index].space = space;
                }
                assert!(!gpu_valid(&program, function, false, &forged));
            }
        }
    }

    #[test]
    fn reject_cross_block_vector() {
        let mut d = silex_diag::DiagBag::new();
        let m = silex_parser::parse_module(
            silex_diag::FileId(0),
            "module m fn f(let a:Slice[bf16],let flag:bool) {
                let x=simd_load_bf16x8(a,0usize);
                if flag {let y=simd_load_bf16x8(a,1usize);}
            }",
            &mut d,
        )
        .unwrap();
        let typed = silex_typeck::check_module_with_policy(
            &m,
            Some("m.sx".into()),
            silex_typeck::BuildPolicy::default(),
            &mut d,
        )
        .unwrap();
        let mut p = crate::lower_program_with_proofs(&typed, None).unwrap();
        verify_ir(&p).unwrap();
        let (entry, rest) = p.functions[0].blocks.split_first_mut().unwrap();
        let first = entry
            .insts
            .iter()
            .find_map(|i| match i.kind {
                IrInst::Store(v, ..) if v.ty.vector() => Some(v),
                _ => None,
            })
            .unwrap();
        let second = rest
            .iter_mut()
            .flat_map(|b| &mut b.insts)
            .find_map(|i| match &mut i.kind {
                IrInst::Store(v, ..) if v.ty.vector() => Some(v),
                _ => None,
            })
            .unwrap();
        *second = first;
        assert!(
            verify_ir(&p)
                .unwrap_err()
                .iter()
                .any(|e| e.contains("vector SSA"))
        );
    }

    #[test]
    fn stream_operand_types() {
        let target_layout = silex_ast::TargetLayout::from_triple(Some("wasm32-wasip1")).unwrap();
        let program = IrProgram {
            target_layout,
            source_triple: target_layout.triple,
            rodata: vec![],
            functions: vec![],
            module_path: vec![],
            source_file: None,
        };
        let word = Value {
            id: 0,
            ty: I32,
            space: MemorySpace::Host,
        };
        for ty in [I32, I64] {
            let fd = Value { ty, ..word };
            let i = Instruction {
                span: silex_diag::Span::dummy(),
                kind: IrInst::WasiFdClose(fd, "/".into()),
                outputs: vec![word],
            };
            assert_eq!(i.kind.inputs(), [fd]);
            assert_eq!(valid(&program, &i), ty == I32);
        }
        for op in [
            IrInst::WasiFdRead,
            IrInst::WasiFdWrite,
            |a, b, c, d| IrInst::WasiPathOpenRo(a, b, c, d, "/".into()),
            |a, b, c, d| IrInst::WasiPathOpenCreate(a, b, c, d, "/".into()),
            |a, b, c, d| IrInst::WasiFdReadHandle(a, b, c, d, "/".into()),
            |a, b, c, d| IrInst::WasiFdWriteHandle(a, b, c, d, "/".into()),
        ] {
            for n in 0..=5 {
                let mut v = [word; 5];
                if n < 5 {
                    v[n].ty = I64;
                }
                let i = Instruction {
                    span: silex_diag::Span::dummy(),
                    kind: op(v[0], v[1], v[2], v[3]),
                    outputs: vec![v[4]],
                };
                assert_eq!(i.kind.inputs(), v[..4]);
                assert_eq!(valid(&program, &i), n == 5);
            }
            let make_fn = |params: Vec<Value>, inst: Instruction, out: Value| IrFunction {
                debug: crate::FunctionDebug::default(),
                gpu_params: vec![],
                source_name: "stream".into(),
                name: "stream".into(),
                linkage: Linkage::InternalFast,
                params,
                param_signed: vec![false; 4],
                ret_signed: false,
                pointers: vec![false; 4],
                ret: Some(I32),
                ret_space: MemorySpace::Host,
                sret: None,
                locals: vec![],
                blocks: vec![crate::IrBlock {
                    term_span: None,
                    params: vec![],
                    insts: vec![inst],
                    term: Some(IrTerminator::Return(Some(out))),
                }],
                stack_probe: true,
                span: silex_diag::Span::dummy(),
            };
            for space in [MemorySpace::Enclave, MemorySpace::DmaShared] {
                let mut v = [word; 5];
                for (idx, val) in v.iter_mut().enumerate() {
                    val.id = idx;
                }
                v[1].space = space;
                let func = make_fn(
                    v[..4].to_vec(),
                    Instruction {
                        span: silex_diag::Span::dummy(),
                        kind: op(v[0], v[1], v[2], v[3]),
                        outputs: vec![v[4]],
                    },
                    v[4],
                );
                assert!(wasm_forbidden(&func));
            }
            for triple in [Some("wasm32-unknown-unknown"), None] {
                let other_layout = silex_ast::TargetLayout::from_triple(triple).unwrap();
                let mut v = [word; 5];
                for (idx, val) in v.iter_mut().enumerate() {
                    val.id = idx;
                }
                let bad_prog = IrProgram {
                    target_layout: other_layout,
                    source_triple: other_layout.triple,
                    rodata: vec![],
                    functions: vec![make_fn(
                        v[..4].to_vec(),
                        Instruction {
                            span: silex_diag::Span::dummy(),
                            kind: op(v[0], v[1], v[2], v[3]),
                            outputs: vec![v[4]],
                        },
                        v[4],
                    )],
                    module_path: vec![],
                    source_file: None,
                };
                let errs = verify_ir(&bad_prog).unwrap_err();
                assert!(
                    errs.iter().any(|e| e.contains("wasm32-wasip1")),
                    "expected wasm32-wasip1 error, got {errs:?}"
                );
            }
        }
    }
    #[test]
    fn dma_atomic_instruction_types_and_orders() {
        let program = IrProgram {
            target_layout: silex_ast::TargetLayout::host(),
            source_triple: crate::HOST,
            rodata: vec![],
            functions: vec![],
            module_path: vec![],
            source_file: None,
        };
        let address = Value {
            id: 0,
            ty: program.word(),
            space: MemorySpace::DmaShared,
        };
        let value = |ty| Value {
            id: 1,
            ty,
            space: MemorySpace::Host,
        };
        let load = |ptr, ty, order| {
            valid(
                &program,
                &Instruction {
                    span: silex_diag::Span::dummy(),
                    outputs: vec![value(ty)],
                    kind: IrInst::DmaAtomicLoad(ptr, order),
                },
            )
        };
        let store = |ptr, ty, order| {
            valid(
                &program,
                &Instruction {
                    span: silex_diag::Span::dummy(),
                    outputs: vec![],
                    kind: IrInst::DmaAtomicStore(ptr, value(ty), order),
                },
            )
        };
        for ty in [I32, I64] {
            for order in [Relaxed, Acquire, SeqCst] {
                assert!(load(address, ty, order));
            }
            for order in [Relaxed, Release, SeqCst] {
                assert!(store(address, ty, order));
            }
            for order in [Release, AcqRel] {
                assert!(!load(address, ty, order));
            }
            for order in [Acquire, AcqRel] {
                assert!(!store(address, ty, order));
            }
        }
        let rmw = |kind, ty| {
            valid(
                &program,
                &Instruction {
                    span: silex_diag::Span::dummy(),
                    outputs: vec![value(ty)],
                    kind,
                },
            )
        };
        for ty in [I32, I64] {
            let cas = |desired, success, failure| {
                IrInst::DmaAtomicCas(address, value(ty), value(desired), success, failure)
            };
            assert!(rmw(cas(ty, AcqRel, Acquire), ty));
            assert!(!rmw(cas(ty, Release, Acquire), ty));
            assert!(!rmw(cas(ty, SeqCst, Release), ty));
            assert!(!rmw(cas(I8, SeqCst, Relaxed), ty));
            assert!(rmw(
                IrInst::DmaAtomicFetchAdd(address, value(ty), Release),
                ty
            ));
            assert!(!rmw(
                IrInst::DmaAtomicFetchAdd(address, value(ty), Acquire),
                I8
            ));
        }
        assert!(!rmw(
            IrInst::DmaAtomicFetchAdd(address, value(I8), Relaxed),
            I8
        ));
        let bad_ptr = Value { ty: I8, ..address };
        assert!(!load(bad_ptr, I32, Acquire));
        assert!(!store(bad_ptr, I32, Release));
        assert!(!load(address, I8, Acquire));
        assert!(!store(address, I8, Release));
    }

    #[test]
    fn enclave_writes_dirty_wiped_slot() {
        let target_layout = silex_ast::TargetLayout::host();
        let word = if target_layout.pointer_bytes == 4 {
            I32
        } else {
            I64
        };
        let slot = Value {
            id: 0,
            ty: word,
            space: MemorySpace::Enclave,
        };
        let val = Value {
            id: 1,
            ty: I64,
            space: MemorySpace::Enclave,
        };
        let cond = Value {
            id: 2,
            ty: I8,
            space: MemorySpace::Host,
        };
        let out = Value {
            id: 3,
            ty: I64,
            space: MemorySpace::Enclave,
        };
        let dummy = silex_diag::Span::dummy();
        for dirty_inst in [
            Instruction {
                span: dummy,
                outputs: vec![Value {
                    ty: I32,
                    space: MemorySpace::Host,
                    ..out
                }],
                kind: IrInst::Host(
                    silex_typeck::intrinsics::HostOp::RngFillEnclave,
                    vec![slot, val],
                ),
            },
            Instruction {
                span: dummy,
                outputs: vec![],
                kind: IrInst::AtomicStore(slot, val, Release),
            },
            Instruction {
                span: dummy,
                outputs: vec![out],
                kind: IrInst::AtomicFetchAdd(slot, val, Relaxed),
            },
        ] {
            let program = IrProgram {
                target_layout,
                source_triple: crate::HOST,
                rodata: vec![],
                functions: vec![IrFunction {
                    debug: crate::FunctionDebug::default(),
                    gpu_params: vec![],
                    source_name: "f".into(),
                    name: "f".into(),
                    linkage: Linkage::InternalFast,
                    params: vec![val, cond],
                    param_signed: vec![false, false],
                    ret_signed: false,
                    pointers: vec![false, false],
                    ret: None,
                    ret_space: MemorySpace::Host,
                    sret: None,
                    locals: vec![crate::Slot {
                        shared: false,
                        ptr: slot,
                        size: 8,
                        align: 8,
                        arena: false,
                    }],
                    blocks: vec![crate::IrBlock {
                        term_span: None,
                        params: vec![],
                        insts: vec![
                            Instruction {
                                span: dummy,
                                outputs: vec![],
                                kind: IrInst::VolatileZeroize { ptr: slot, len: 8 },
                            },
                            dirty_inst,
                            // A slice wipe can cover only part of the slot.
                            Instruction {
                                span: dummy,
                                outputs: vec![],
                                kind: IrInst::SecureZero {
                                    ptr: slot,
                                    len_bytes: val,
                                },
                            },
                            Instruction {
                                span: dummy,
                                outputs: vec![],
                                kind: IrInst::TrapIf {
                                    cond,
                                    reason: crate::TrapReason::Bounds,
                                },
                            },
                        ],
                        term: Some(IrTerminator::Return(None)),
                    }],
                    stack_probe: true,
                    span: dummy,
                }],
                module_path: vec![],
                source_file: None,
            };
            let errs = verify_ir(&program).unwrap_err();
            assert!(
                errs.iter()
                    .any(|e| e.contains("unwiped enclave slot at conditional trap")),
                "expected unwiped enclave slot error, got {errs:?}"
            );
        }
    }
}
