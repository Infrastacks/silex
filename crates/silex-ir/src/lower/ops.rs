use super::{
    BinOp, Cx, HirExpr, I8, I32, I64, IrInst, K, Layout, Res, TrapReason, Ty, Type, Value, layout,
};

use silex_ast::{IntPrim, PrimType};
use std::cmp::Ordering;

impl Cx<'_, '_> {
    fn mmio_word(&mut self, v: Value) -> Value {
        if v.ty == self.word {
            return v;
        }
        let bad = self.b.icmp_imm("ugt", v, i64::from(u32::MAX));
        self.trap(bad);
        self.resize(v, self.word, false)
    }
    fn resize(&mut self, value: Value, dst: Type, signed: bool) -> Value {
        match value.ty.bits().cmp(&dst.bits()) {
            Ordering::Equal => value,
            Ordering::Greater => self.b.one(dst, IrInst::Cast("trunc", value)),
            Ordering::Less if signed => self.b.one(dst, IrInst::Cast("sext", value)),
            Ordering::Less => self.b.one(dst, IrInst::Cast("zext", value)),
        }
    }
    pub(super) fn cast(
        &mut self,
        value: Value,
        src_signed: bool,
        dst: Type,
        dst_signed: bool,
    ) -> Value {
        let wide = self.resize(value, I64, src_signed);
        if src_signed != dst_signed {
            let negative = self.b.icmp_imm("slt", wide, 0);
            self.trap(negative);
        }
        let result = self.resize(wide, dst, false);
        let back = self.resize(result, I64, dst_signed);
        let invalid = self.b.icmp("ne", wide, back);
        self.trap(invalid);
        result
    }
    fn overflow(&mut self, op: BinOp, input: Value, b: Value, signed: bool) -> (Value, Value) {
        match (op, signed) {
            (BinOp::Add, true) => self.b.checked("sadd", input, b),
            (BinOp::Sub, true) => self.b.checked("ssub", input, b),
            (BinOp::Mul, true) => self.b.checked("smul", input, b),
            (BinOp::Add, false) => self.b.checked("uadd", input, b),
            (BinOp::Sub, false) => self.b.checked("usub", input, b),
            _ => self.b.checked("umul", input, b),
        }
    }
    pub(super) fn minimum(&mut self, value: Value) -> Value {
        let bits = value.ty.bits();
        self.b.icmp_imm("eq", value, 1i64 << (bits - 1))
    }
    pub(super) fn binary(
        &mut self,
        op: BinOp,
        lhs: &HirExpr,
        rhs: &HirExpr,
        result: &Layout,
    ) -> Res<Value> {
        use BinOp::{
            Add, And, BitAnd, BitOr, BitXor, Div, Eq, Ge, Gt, Le, Lt, Mul, Ne, Or, Rem, Shl, Shr,
            Sub,
        };
        let input = self.expr(lhs)?;
        if lhs.ty.ty.is_never() {
            return Ok(self.placeholder(result));
        }
        // Fieldless enums without repr(Int) live in memory. Compare tags,
        // never the addresses of the two temporaries.
        if matches!(lhs.ty.ty, Ty::Enum { .. }) {
            let repr = layout(self.p, &lhs.ty.ty)?;
            let left = self.tag(input, &repr);
            let right = self.expr(rhs)?;
            if rhs.ty.ty.is_never() {
                return Ok(self.placeholder(result));
            }
            let right = self.tag(right, &repr);
            let cc = if op == Eq { "eq" } else { "ne" };
            return Ok(self.b.icmp(cc, left, right));
        }
        let signed = lhs.ty.ty.is_signed_int();
        if matches!(op, And | Or) {
            let eval = self.b.create_block();
            let end = self.b.create_block();
            let out = self.b.append_block_param(end, I8);
            if op == And {
                self.b.brif(input, eval, &[], end, &[input]);
            } else {
                self.b.brif(input, end, &[input], eval, &[]);
            }
            self.switch(eval);
            let b = self.expr(rhs)?;
            if rhs.ty.ty.is_never() {
                self.b.trap();
            } else {
                self.b.jump(end, &[b]);
            }
            self.switch(end);
            return Ok(out);
        }
        let b = self.expr(rhs)?;
        if rhs.ty.ty.is_never() {
            return Ok(self.placeholder(result));
        }
        let ty = input.ty;
        if ty.float() {
            return Ok(match op {
                Add => self.b.binary("fadd", input, b),
                Sub => self.b.binary("fsub", input, b),
                Mul => self.b.binary("fmul", input, b),
                Div => self.b.binary("fdiv", input, b),
                _ => self.b.icmp(
                    match op {
                        Eq => "oeq",
                        Ne => "une",
                        Lt => "olt",
                        Le => "ole",
                        Gt => "ogt",
                        Ge => "oge",
                        _ => unreachable!(),
                    },
                    input,
                    b,
                ),
            });
        }
        Ok(match op {
            Add | Mul
                if self
                    .proofs
                    .is_some_and(|pr| pr.nonwrapping_arithmetic(self.p, self.f.id, lhs, rhs)) =>
            {
                self.b
                    .binary(if op == Mul { "mul" } else { "add" }, input, b)
            }
            Add | Sub | Mul => {
                let (value, overflow) = self.overflow(op, input, b, signed);
                self.trap(overflow);
                value
            }
            Div | Rem => {
                let zero = self.b.icmp_imm("eq", b, 0);
                self.b.guard(zero, TrapReason::DivisionByZero);
                if signed {
                    let min = self.minimum(input);
                    let neg = self.b.icmp_imm("eq", b, -1);
                    let bad = self.b.binary("and", min, neg);
                    self.trap(bad);
                    if op == Div {
                        self.b.binary("sdiv", input, b)
                    } else {
                        self.b.binary("srem", input, b)
                    }
                } else {
                    let wide = if ty.bits() < 32 { I32 } else { ty };
                    let x = self.resize(input, wide, false);
                    let y = self.resize(b, wide, false);
                    let value = if op == Div {
                        self.b.binary("udiv", x, y)
                    } else {
                        self.b.binary("urem", x, y)
                    };
                    self.resize(value, ty, false)
                }
            }
            Shl | Shr => {
                let bad = self.b.icmp_imm("uge", b, i64::from(ty.bits()));
                self.b.guard(bad, TrapReason::Shift);
                let b = self.resize(b, ty, false);
                if op == Shl {
                    self.b.binary("shl", input, b)
                } else if signed {
                    self.b.binary("ashr", input, b)
                } else {
                    self.b.binary("lshr", input, b)
                }
            }
            BitAnd => self.b.binary("and", input, b),
            BitOr => self.b.binary("or", input, b),
            BitXor => self.b.binary("xor", input, b),
            _ => {
                let cc = match op {
                    Eq => "eq",
                    Ne => "ne",
                    Lt if signed => "slt",
                    Le if signed => "sle",
                    Gt if signed => "sgt",
                    Ge if signed => "sge",
                    Lt => "ult",
                    Le => "ule",
                    Gt => "ugt",
                    Ge => "uge",
                    _ => unreachable!(),
                };
                self.b.icmp(cc, input, b)
            }
        })
    }
    fn dma(&mut self, input: &[Value], from: bool) {
        let [src_ptr, src_len, dst_ptr, dst_len] = *input else {
            unreachable!()
        };
        let bad = self.b.icmp("ne", src_len, dst_len);
        self.b.guard(bad, TrapReason::DmaLength);
        self.b.effect(if from {
            IrInst::DmaCopyFrom {
                src_ptr,
                src_len,
                dst_ptr,
                dst_len,
            }
        } else {
            IrInst::DmaCopyTo {
                src_ptr,
                src_len,
                dst_ptr,
                dst_len,
            }
        });
    }
    fn checked_device_address(
        &mut self,
        base: Value,
        len: Value,
        offset: Value,
        size: i64,
        align: i64,
    ) -> Value {
        let bad = self.b.icmp_imm("eq", base, 0);
        self.trap(bad);
        let bad = self.b.imm("and", offset, align - 1);
        let bad = self.b.icmp_imm("ne", bad, 0);
        self.trap(bad);
        let w = self.b.iconst(self.word, size);
        let bad = self.b.icmp("ugt", offset, len);
        self.trap(bad);
        let remaining = self.b.binary("sub", len, offset);
        let bad = self.b.icmp("ugt", w, remaining);
        self.trap(bad);
        let addr = self.b.binary("add", base, offset);
        let wrapped = self.b.icmp("ult", addr, base);
        self.trap(wrapped);
        let low = self.b.imm("and", addr, align - 1);
        let bad = self.b.icmp_imm("ne", low, 0);
        self.trap(bad);
        let last = self.b.imm("add", addr, size - 1);
        let wrapped = self.b.icmp("ult", last, addr);
        self.trap(wrapped);
        addr
    }

    pub(super) fn dma_pod(
        &mut self,
        write: bool,
        input: &[Value],
        out: Option<Value>,
        l: &Layout,
    ) -> Res<Value> {
        let size = i64::try_from(l.size)?;
        let base = self.checked_device_address(
            input[0],
            input[1],
            input[2],
            size,
            i64::try_from(l.align)?,
        );
        // Even a scalar u64 uses two word transactions on 32-bit targets.
        // A discarded read still performs every volatile transaction.
        let discard = out.is_none();
        let out = out.unwrap_or_else(|| self.zero());
        let host = if discard || l.indirect() {
            if write { input[3] } else { out }
        } else {
            let ptr = self.slot(l)?;
            if write {
                self.put(ptr, input[3], l);
            }
            ptr
        };
        // A valid layout's size is a multiple of its power-of-two alignment.
        let width = l.align.min(u64::from(self.word.bytes()));
        let chunk = Type::Int(u8::try_from(width * 8)?);
        let head = self.b.create_block();
        let done = self.b.create_block();
        let i = self.b.append_block_param(head, self.word);
        let start = self.zero();
        self.b.jump(head, &[start]);
        self.switch(head);
        let device = self.b.binary("add", base, i);
        if write {
            let local = self.b.binary("add", host, i);
            let v = self.b.load(chunk, local, 0);
            self.b.effect(IrInst::MmioWrite(device, v));
        } else {
            let v = self.b.one(chunk, IrInst::MmioRead(device));
            if !discard {
                let local = self.b.binary("add", host, i);
                self.b.store(v, local, 0);
            }
        }
        let next = self.b.imm("add", i, i64::try_from(width)?);
        let more = self.b.icmp_imm("ult", next, size);
        self.b.brif(more, head, &[next], done, &[]);
        self.switch(done);
        Ok(if write || discard {
            out
        } else {
            self.load(host, l)
        })
    }

    pub(super) fn spsc(
        &mut self,
        k: K,
        ty: &Ty,
        input: &[Value],
        out: Value,
        repr: &Layout,
    ) -> Res<Value> {
        use crate::AtomicOrdering::{Acquire, Relaxed, Release};
        use silex_typeck::types::SpscRole;
        let Ty::Spsc(_, t, n) = ty else {
            return Err("missing SPSC storage type".into());
        };
        if k == K::SpscSplit {
            // Each endpoint owns a descriptor. Both descriptors refer to the same channel.
            self.pair(out, input[0], input[0]);
            return Ok(out);
        }
        let el = layout(self.p, t)?;
        let channel = layout(self.p, &Ty::Spsc(SpscRole::Channel, t.clone(), *n))?;
        let base = if k == K::SpscNew {
            out
        } else {
            self.b.load(self.word, input[0], 0)
        };
        let slots = self.offset(base, channel.fields[2]);
        if k == K::SpscNew {
            let zero = self.b.iconst(I32, 0);
            self.b.store(zero, out, 0);
            self.b.store(zero, out, 4);
            if el.size != 0 {
                let head = self.b.create_block();
                let done = self.b.create_block();
                let i = self.b.append_block_param(head, self.word);
                let start = self.zero();
                self.b.jump(head, &[start]);
                self.switch(head);
                let dst = self.at(slots, i, el.size);
                self.put(dst, input[0], &el);
                let next = self.b.imm("add", i, 1);
                let more = self.b.icmp_imm("ult", next, i64::try_from(*n)?);
                self.b.brif(more, head, &[next], done, &[]);
                self.switch(done);
            }
            return Ok(out);
        }
        let push = k == K::SpscPush;
        let tail = self.offset(base, 4);
        let (own, peer) = if push { (base, tail) } else { (tail, base) };
        let cursor = self.b.one(I32, IrInst::AtomicLoad(own, Relaxed));
        let other = self.b.one(I32, IrInst::AtomicLoad(peer, Acquire));
        let ready = if push {
            let used = self.b.binary("sub", cursor, other);
            self.b.icmp_imm("ult", used, i64::try_from(*n)?)
        } else {
            let empty = self.b.icmp("eq", cursor, other);
            self.b.store(empty, out, 0);
            self.b.icmp("ne", cursor, other)
        };
        let transfer = self.b.create_block();
        let done = self.b.create_block();
        self.branch(ready, transfer, done);
        self.switch(transfer);
        if el.size != 0 {
            let idx = self.b.imm("and", cursor, i64::try_from(*n - 1)?);
            let idx = self.resize(idx, self.word, false);
            let ptr = self.at(slots, idx, el.size);
            if push {
                self.put(ptr, input[1], &el);
            } else {
                let dst = self.offset(out, repr.variants[0][0]);
                let val = self.load(ptr, &el);
                self.put(dst, val, &el);
            }
        }
        let next = self.b.imm("add", cursor, 1);
        self.b.effect(IrInst::AtomicStore(own, next, Release));
        self.jump(done);
        self.switch(done);
        Ok(if push { ready } else { out })
    }
    pub(super) fn intrinsic(
        &mut self,
        kind: K,
        input: &[Value],
        args: &[super::HirCallArg],
        confidential: bool,
        out: Value,
        repr: &Layout,
    ) -> Res<Value> {
        Ok(match kind {
            K::MmapAsSlice => {
                // Both representations are {ptr, len}. Copy only the descriptor.
                self.put(out, input[0], repr);
                out
            }
            K::Numeric(op) => self.numeric(op, input, args, out, repr)?,
            K::ArenaNew | K::ArenaAlloc | K::ArenaReset | K::ArenaUsed | K::ArenaRemaining => {
                return Err("arena operation outside its storage context".into());
            }
            K::Host(op @ silex_typeck::intrinsics::HostOp::ArgsCount) => {
                let count = self.b.one(I32, IrInst::Host(op, vec![]));
                self.resize(count, self.word, false)
            }
            K::Proc(_)
            | K::Net(_)
            | K::Host(_)
            | K::Fs(_)
            | K::WasiClockTimeGet
            | K::WasiRandomGet
            | K::WasiFdRead
            | K::WasiFdWrite
            | K::WasiPathOpenRo
            | K::WasiPathOpenCreate
            | K::WasiFdReadHandle
            | K::WasiFdWriteHandle
            | K::WasiFdClose => {
                let root = || -> Res<String> {
                    if let Some(Ty::Cap(id)) = args.first().map(|a| &a.expr.ty.ty)
                        && let silex_ast::CapKind::Fs { root, .. } = self.p.policies.resolve(*id)
                    {
                        return Ok(root.clone());
                    }
                    Err("missing WASI filesystem policy".into())
                };
                let (op, length) = match (kind, input) {
                    (K::Proc(op), input) => {
                        use silex_typeck::intrinsics::ProcOp;
                        let (Ty::Cap(id) | Ty::ProcHandle(_, id)) = args[0].expr.ty.ty else {
                            return Err("missing process policy".into());
                        };
                        let policy = self.p.policies.resolve(id);
                        let mut values = input.to_vec();
                        if op.spawns() {
                            let silex_ast::CapKind::ProcExec(path) = policy else {
                                return Err("invalid process policy".into());
                            };
                            self.budget.charge(path.len() as u64 + 1)?;
                            let index = self.data.blobs.len();
                            self.data.blobs.push(format!("{path}\0").into_bytes());
                            values.insert(0, self.b.one(I64, IrInst::Bytes(index)));
                        } else if matches!(
                            op,
                            ProcOp::PipeRead
                                | ProcOp::PipeWrite
                                | ProcOp::PipeReadTimeout
                                | ProcOp::StdinRead
                                | ProcOp::StdoutWrite
                        ) {
                            values[0] = self.b.load(I32, values[0], 0);
                        }
                        if !op.closes() {
                            values.push(self.offset(out, repr.variants[0][0]));
                        }
                        (IrInst::Proc(op, policy.clone(), values), None)
                    }
                    (K::Net(op), input) => {
                        let (Ty::Cap(id) | Ty::NetHandle(_, id)) = args[0].expr.ty.ty else {
                            return Err("missing network policy".into());
                        };
                        let policy = self.p.policies.resolve(id);
                        let socket = if op.socket().is_some() {
                            let Ty::NetHandle(_, id) = args[1].expr.ty.ty else {
                                return Err("missing socket policy".into());
                            };
                            Some(self.p.policies.resolve(id).clone())
                        } else {
                            None
                        };
                        let mut values = input.to_vec();
                        if op.endpoint() {
                            let (tag, endpoint) =
                                policy.native_net().ok_or("invalid network policy")?;
                            self.budget.charge(endpoint.len() as u64)?;
                            let index = self.data.blobs.len();
                            self.data.blobs.push(endpoint.as_bytes().to_vec());
                            values[2] = self.resize(values[2], I32, false);
                            values.splice(
                                ..0,
                                [
                                    self.b.iconst(I32, tag),
                                    self.b.one(I64, IrInst::Bytes(index)),
                                    self.b.iconst(I64, i64::try_from(endpoint.len())?),
                                ],
                            );
                        } else if op.receiver().is_some() && !op.closes() {
                            values[0] = self.b.load(I32, values[0], 0);
                        }
                        if op.has_output() {
                            values.push(self.offset(out, repr.variants[0][0]));
                        }
                        (IrInst::Net(op, policy.clone(), socket, values), None)
                    }
                    (K::Host(op), input) => {
                        let mut values = input.to_vec();
                        if op.clock() || op == silex_typeck::intrinsics::HostOp::ArgsCopy {
                            values.push(self.offset(out, repr.variants[0][0]));
                        }
                        (IrInst::Host(op, values), None)
                    }
                    (K::Fs(op), input) => {
                        use silex_typeck::intrinsics::FsOp;
                        let (Ty::Cap(id) | Ty::FileHandle(id) | Ty::MmapRo(id)) =
                            args[0].expr.ty.ty
                        else {
                            return Err("missing filesystem policy".into());
                        };
                        let policy = self.p.policies.resolve(id);
                        let mut values = input.to_vec();
                        if op == FsOp::Open {
                            let (tag, base, sub) = crate::fs_anchor(self.p, self.f, policy)
                                .ok_or("missing filesystem grant")?;
                            let mut prefix = vec![self.b.iconst(I32, tag)];
                            for path in [base, sub] {
                                self.budget.charge(path.len() as u64)?;
                                let index = self.data.blobs.len();
                                self.data.blobs.push(path.as_bytes().to_vec());
                                prefix.push(self.b.one(I64, IrInst::Bytes(index)));
                                prefix.push(self.b.iconst(I64, i64::try_from(path.len())?));
                            }
                            prefix.extend(values);
                            values = prefix;
                        } else if op == FsOp::MmapClose {
                            values =
                                vec![self.b.load(I64, input[0], 0), self.b.load(I64, input[0], 8)];
                        } else if !matches!(op, FsOp::Close | FsOp::MmapRo | FsOp::MmapRoStrict) {
                            values[0] = self.b.load(I32, values[0], 0);
                        }
                        if matches!(op, FsOp::MmapRo | FsOp::MmapRoStrict) {
                            let dst = self.offset(out, repr.variants[0][0]);
                            values.extend([dst, self.offset(dst, 8)]);
                        } else if !matches!(op, FsOp::Close | FsOp::Sync | FsOp::MmapClose) {
                            values.push(self.offset(out, repr.variants[0][0]));
                        }
                        (IrInst::Fs(op, policy.clone(), values), None)
                    }
                    (K::WasiClockTimeGet, [id]) => (
                        IrInst::WasiClockTimeGet(*id, self.offset(out, repr.variants[0][0])),
                        None,
                    ),
                    (K::WasiFdClose, [fd]) => (IrInst::WasiFdClose(*fd, root()?), None),
                    (
                        K::WasiFdRead
                        | K::WasiFdWrite
                        | K::WasiPathOpenRo
                        | K::WasiPathOpenCreate
                        | K::WasiFdReadHandle
                        | K::WasiFdWriteHandle,
                        [fd, ptr, len],
                    ) => {
                        let dst = self.offset(out, repr.variants[0][0]);
                        (
                            match kind {
                                K::WasiFdRead => IrInst::WasiFdRead(*fd, *ptr, *len, dst),
                                K::WasiFdWrite => IrInst::WasiFdWrite(*fd, *ptr, *len, dst),
                                K::WasiPathOpenRo => {
                                    IrInst::WasiPathOpenRo(*fd, *ptr, *len, dst, root()?)
                                }
                                K::WasiPathOpenCreate => {
                                    IrInst::WasiPathOpenCreate(*fd, *ptr, *len, dst, root()?)
                                }
                                K::WasiFdReadHandle => IrInst::WasiFdReadHandle(
                                    self.b.load(I32, *fd, 0),
                                    *ptr,
                                    *len,
                                    dst,
                                    root()?,
                                ),
                                K::WasiFdWriteHandle => IrInst::WasiFdWriteHandle(
                                    self.b.load(I32, *fd, 0),
                                    *ptr,
                                    *len,
                                    dst,
                                    root()?,
                                ),
                                _ => return Err("invalid WASI stream operation".into()),
                            },
                            None,
                        )
                    }
                    (K::WasiRandomGet, [ptr, len]) => {
                        (IrInst::WasiRandomGet(*ptr, *len), Some(*len))
                    }
                    _ => return Err("invalid WASI arguments".into()),
                };
                let errno = self.b.one(I32, op);
                let failed = self.b.icmp_imm("ne", errno, 0);
                self.b.store(failed, out, 0);
                if let Some(len) = length {
                    let value = self.b.select(failed, errno, len);
                    self.b
                        .store(value, out, i32::try_from(repr.variants[0][0])?);
                } else {
                    let err = self.b.create_block();
                    let done = self.b.create_block();
                    self.branch(failed, err, done);
                    self.switch(err);
                    self.b
                        .store(errno, out, i32::try_from(repr.variants[1][0])?);
                    self.jump(done);
                    self.switch(done);
                }
                out
            }
            K::AtomicNew(_) => {
                self.b.emit(IrInst::Store(input[0], out, 0), vec![]);
                out
            }
            K::AtomicLoad(i, order) => self.b.one(
                if i == IntPrim::U32 { I32 } else { I64 },
                IrInst::AtomicLoad(input[0], order),
            ),
            K::AtomicStore(_, order) => {
                self.b
                    .emit(IrInst::AtomicStore(input[0], input[1], order), vec![]);
                out
            }
            K::AtomicFetchAdd(i, order) => self.b.one(
                if i == IntPrim::U32 { I32 } else { I64 },
                IrInst::AtomicFetchAdd(input[0], input[1], order),
            ),
            K::AtomicCas(i, success, failure) => self.b.one(
                if i == IntPrim::U32 { I32 } else { I64 },
                IrInst::AtomicCas(input[0], input[1], input[2], success, failure),
            ),
            K::MmioRegion => {
                let input = &input[..4]
                    .iter()
                    .map(|&v| self.mmio_word(v))
                    .collect::<Vec<_>>();
                for v in &input[..4] {
                    let c = self.b.icmp_imm("eq", *v, 0);
                    self.trap(c);
                }
                for (v, max) in [(input[2], 3), (input[3], 15)] {
                    let c = self.b.icmp_imm("ugt", v, max);
                    self.trap(c);
                }
                let (_, overflow) = self.b.checked("uadd", input[0], input[1]);
                self.trap(overflow);
                let mut mask = self.b.iconst(self.word, 0);
                for (bit, alignment) in [(8, 2), (1, 4), (2, 8)] {
                    let enabled = self.b.imm("and", input[3], bit);
                    let enabled = self.b.icmp_imm("ne", enabled, 0);
                    let wider = self.b.iconst(self.word, alignment - 1);
                    mask = self.b.one(self.word, IrInst::Select(enabled, wider, mask));
                }
                let bad = self.b.binary("and", input[0], mask);
                let bad = self.b.icmp_imm("ne", bad, 0);
                self.trap(bad);
                for (n, v) in input[..4].iter().enumerate() {
                    self.b.emit(
                        IrInst::Store(*v, out, i32::try_from(n * usize::from(self.word.bytes()))?),
                        vec![],
                    );
                }
                out
            }
            K::TeeVmgexit => self.b.one(I64, IrInst::TeeVmgexit(input[0])),
            K::TeePvalidate => self
                .b
                .one(I32, IrInst::TeePvalidate(input[0], input[1], input[2])),
            K::TeeSnpTakeVmpck => self.b.one(I8, IrInst::TeeSnpTakeVmpck(input.try_into()?)),
            K::TeeTdxGetQuote => self.b.one(I64, IrInst::TeeTdxGetQuote(input.try_into()?)),
            K::TeeSnpExtendedGuestRequest => self
                .b
                .one(I64, IrInst::TeeSnpExtendedGuestRequest(input.try_into()?)),
            K::TeeSnpGuestRequest => self
                .b
                .one(I64, IrInst::TeeSnpGuestRequest(input.try_into()?)),
            K::TeeTdxGetReport => self.b.one(I64, IrInst::TeeTdxGetReport(input.try_into()?)),
            K::TeeTdcallRtmrExtend => self
                .b
                .one(I64, IrInst::TeeTdcallRtmrExtend(input.try_into()?)),
            K::TeeTdcall => self.b.one(I64, IrInst::TeeTdcall(input.try_into()?)),
            K::PioIn(i) => {
                let ty = match i {
                    IntPrim::U8 => I8,
                    IntPrim::U16 => Type::Int(16),
                    IntPrim::U32 => I32,
                    _ => return Err("invalid port width".into()),
                };
                self.b.one(ty, IrInst::PioIn(input[0]))
            }
            K::PioOut(_) => {
                self.b.effect(IrInst::PioOut(input[0], input[1]));
                out
            }
            K::MmioRead(i)
            | K::MmioWrite(i)
            | K::TeeTdxMmioRead(i)
            | K::TeeSnpMmioRead(i)
            | K::TeeTdxMmioWrite(i)
            | K::TeeSnpMmioWrite(i) => {
                let write = matches!(
                    kind,
                    K::MmioWrite(_) | K::TeeTdxMmioWrite(_) | K::TeeSnpMmioWrite(_)
                );
                let (width, bit, ty) = match i {
                    IntPrim::U8 => (1, 4, I8),
                    IntPrim::U16 => (2, 8, Type::Int(16)),
                    IntPrim::U32 => (4, 1, I32),
                    IntPrim::U64 => (8, 2, I64),
                    _ => return Err("invalid MMIO width".into()),
                };
                let offset = self.mmio_word(input[1]);
                let stride = i32::from(self.word.bytes());
                let base = self.b.one(self.word, IrInst::Load(input[0], 0));
                let len = self.b.one(self.word, IrInst::Load(input[0], stride));
                let perm = self.b.one(self.word, IrInst::Load(input[0], 2 * stride));
                let widths = self.b.one(self.word, IrInst::Load(input[0], 3 * stride));
                let allowed = self.b.imm("and", perm, if write { 2 } else { 1 });
                let bad = self.b.icmp_imm("eq", allowed, 0);
                self.trap(bad);
                let allowed = self.b.imm("and", widths, bit);
                let bad = self.b.icmp_imm("eq", allowed, 0);
                self.trap(bad);
                let addr = self.checked_device_address(base, len, offset, width, width);
                if matches!(kind, K::TeeSnpMmioRead(_) | K::TeeSnpMmioWrite(_)) {
                    // The GHCB overlap check needs a representable exclusive end.
                    let end = self.b.imm("add", addr, width);
                    let wrapped = self.b.icmp("ult", end, addr);
                    self.trap(wrapped);
                }
                if kind.tee() {
                    let width = u8::try_from(width)?;
                    let op = if matches!(kind, K::TeeSnpMmioWrite(_)) {
                        IrInst::TeeSnpMmioWrite {
                            width,
                            args: [addr, input[2], input[3], input[4]],
                        }
                    } else if matches!(kind, K::TeeSnpMmioRead(_)) {
                        IrInst::TeeSnpMmioRead {
                            width,
                            args: [addr, input[2], input[3]],
                        }
                    } else if write {
                        IrInst::TeeTdxMmioWrite {
                            width,
                            args: [addr, input[2], input[3], input[4]],
                        }
                    } else {
                        IrInst::TeeTdxMmioRead {
                            width,
                            args: [addr, input[2], input[3]],
                        }
                    };
                    self.b.one(I64, op)
                } else if write {
                    self.b.emit(IrInst::MmioWrite(addr, input[2]), vec![]);
                    out
                } else {
                    self.b.one(ty, IrInst::MmioRead(addr))
                }
            }
            K::SpscNew | K::SpscSplit | K::SpscPush | K::SpscPop => {
                return Err("missing SPSC type".into());
            }
            K::DmaAtomicLoad(i, order)
            | K::DmaAtomicStore(i, order)
            | K::DmaAtomicFetchAdd(i, order)
            | K::DmaAtomicCas(i, order, _) => {
                let width = if i == IntPrim::U32 { 4 } else { 8 };
                let addr = self.checked_device_address(input[0], input[1], input[2], width, width);
                let ty = if width == 4 { I32 } else { I64 };
                match kind {
                    K::DmaAtomicStore(..) => {
                        self.b.effect(IrInst::DmaAtomicStore(addr, input[3], order));
                        out
                    }
                    K::DmaAtomicFetchAdd(..) => self
                        .b
                        .one(ty, IrInst::DmaAtomicFetchAdd(addr, input[3], order)),
                    K::DmaAtomicCas(_, _, failure) => self.b.one(
                        ty,
                        IrInst::DmaAtomicCas(addr, input[3], input[4], order, failure),
                    ),
                    _ => self.b.one(ty, IrInst::DmaAtomicLoad(addr, order)),
                }
            }
            K::SecureZero => {
                let Ty::MutSlice(elem) = &args[0].expr.ty.ty else {
                    return Err("invalid wipe operand".into());
                };
                let width = layout(self.p, elem)?.size;
                // Valid slices are bounded by their addressable backing allocation.
                let len_bytes = self.b.imm("mul", input[1], i64::try_from(width)?);
                self.b.effect(IrInst::SecureZero {
                    ptr: input[0],
                    len_bytes,
                });
                out
            }
            K::DmaReadPod | K::DmaWritePod => return Err("missing DMA layout".into()),
            K::DmaRead(i) | K::DmaWrite(i) => {
                // Slice arguments flatten to a pointer and a byte count.
                let width = if i == IntPrim::U32 { 4 } else { 8 };
                let addr = self.checked_device_address(input[0], input[1], input[2], width, width);
                if matches!(kind, K::DmaWrite(_)) {
                    self.b.emit(IrInst::MmioWrite(addr, input[3]), vec![]);
                    out
                } else {
                    self.b
                        .one(if width == 4 { I32 } else { I64 }, IrInst::MmioRead(addr))
                }
            }
            K::DmaFence | K::MmioFence => {
                self.b.emit(IrInst::MmioFence, vec![]);
                out
            }
            K::CtEq => self.b.one(I8, IrInst::CtEq(input[0], input[1])),
            K::CtSelect => self
                .b
                .one(I64, IrInst::CtSelect(input[0], input[1], input[2])),
            K::CtEqBytes => self.b.one(
                I8,
                IrInst::CtEqBytes(input[0], input[1], input[2], input[3]),
            ),
            K::GpuThreadIdX => self.b.one(self.word, IrInst::GpuThreadIdX),
            K::GpuBlockIdX => self.b.one(self.word, IrInst::GpuBlockIdX),
            K::GpuBlockDimX => self.b.one(self.word, IrInst::GpuBlockDimX),
            K::GpuGridDimX => self.b.one(self.word, IrInst::GpuGridDimX),
            K::CopyFromGpu | K::CopyToGpu => return Err("missing GPU transfer authority".into()),
            K::GpuLaunch(id) => {
                let [grid_x, block_x, ref args @ ..] = *input else {
                    return Err("invalid launch".into());
                };
                let a = self.b.icmp_imm("eq", grid_x, 0);
                let b = self.b.icmp_imm("eq", block_x, 0);
                let bad = self.b.binary("or", a, b);
                self.b.guard(bad, TrapReason::LaunchDimension);
                self.b.effect(IrInst::GpuLaunch {
                    confidential,
                    kernel: self.p.extern_fns.len() + id.0 as usize,
                    grid_x,
                    block_x,
                    args: args.to_vec(),
                });
                out
            }
            K::CapExtract(_) | K::Attenuate => out,
            K::ExtractProc | K::ExtractFs => {
                return Err("unresolved cap_fs during IR lowering".into());
            }
            K::Declassify if repr.size == 0 => out,
            K::Declassify if repr.scalar.is_none() => {
                let public = self.b.one(
                    self.word,
                    IrInst::DeclassifyBarrier {
                        value: input[0],
                        ty: self.word,
                    },
                );
                self.put(out, public, repr);
                out
            }
            K::Declassify if input[0].ty.float() => {
                let t = input[0].ty;
                let bits = Type::Int(t.bits());
                let raw = self.b.one(bits, IrInst::Cast("bitcast", input[0]));
                let public = self.b.one(
                    bits,
                    IrInst::DeclassifyBarrier {
                        value: raw,
                        ty: bits,
                    },
                );
                self.b.one(t, IrInst::Cast("bitcast", public))
            }
            K::Declassify => self.b.one(
                input[0].ty,
                IrInst::DeclassifyBarrier {
                    value: input[0],
                    ty: input[0].ty,
                },
            ),
            K::BitcastI64ToU64 | K::BitcastU64ToI64 => input[0],
            K::CopyFromDma | K::CopyToDma => {
                self.dma(input, kind == K::CopyFromDma);
                out
            }
            K::CheckedAdd(i) | K::CheckedSub(i) | K::CheckedMul(i) => {
                let op = match kind {
                    K::CheckedAdd(_) => BinOp::Add,
                    K::CheckedSub(_) => BinOp::Sub,
                    _ => BinOp::Mul,
                };
                let (value, flag) = self.overflow(
                    op,
                    input[0],
                    input[1],
                    matches!(
                        i,
                        IntPrim::I8 | IntPrim::I16 | IntPrim::I32 | IntPrim::I64 | IntPrim::Isize
                    ),
                );
                self.b.store(flag, out, 0);
                self.b
                    .store(value, out, i32::try_from(repr.variants[0][0])?);
                out
            }
            K::OverflowingSubU64 => {
                let (value, flag) = self.b.checked("usub", input[0], input[1]);
                self.b.store(flag, input[2], 0);
                value
            }
            K::WrappingMul(_) => self.b.binary("mul", input[0], input[1]),
            K::WrappingAdd(_) => self.b.binary("add", input[0], input[1]),
            K::WrappingSub(_) => self.b.binary("sub", input[0], input[1]),
            K::WrappingCast { src, .. } => self.resize(
                input[0],
                repr.scalar.unwrap(),
                matches!(
                    src,
                    IntPrim::I8 | IntPrim::I16 | IntPrim::I32 | IntPrim::I64 | IntPrim::Isize
                ),
            ),
            K::DivCeilUsize => {
                let zero = self.b.icmp_imm("eq", input[1], 0);
                self.b.guard(zero, TrapReason::DivisionByZero);
                let previous = self.b.imm("add", input[0], -1);
                let quotient = self.b.binary("udiv", previous, input[1]);
                let rounded = self.b.imm("add", quotient, 1);
                let zero = self.zero();
                self.b.select(input[0], rounded, zero)
            }
            K::FromBeBytes(i) | K::FromLeBytes(i) => {
                let ty = layout(self.p, &Ty::Prim(PrimType::Int(i)))?.scalar.unwrap();
                let x = self.b.load(ty, input[0], 0);
                if matches!(kind, K::FromBeBytes(_)) {
                    self.b.bswap(x)
                } else {
                    x
                }
            }
            K::ToBeBytes(_) | K::ToLeBytes(_) => {
                let x = if matches!(kind, K::ToBeBytes(_)) {
                    self.b.bswap(input[0])
                } else {
                    input[0]
                };
                self.b.store(x, out, 0);
                out
            }
        })
    }
}
