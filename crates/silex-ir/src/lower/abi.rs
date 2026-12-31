use super::{
    Callee, Cx, HirCallArg, IrInst, IrTerminator, Layout, ParamMode, Res, TrapReason, Ty, Value,
    layout,
};

struct Range {
    ptr: Value,
    end: Value,
    nonempty: Value,
    mutable: bool,
}
impl Cx<'_, '_> {
    fn range(
        &mut self,
        ptr: Value,
        len: Option<Value>,
        repr: &Layout,
        mutable: bool,
    ) -> Res<Range> {
        let size = i64::try_from(repr.size)?;
        let misaligned = self.b.imm("and", ptr, i64::try_from(repr.align - 1)?);
        self.b.guard(misaligned, TrapReason::Alignment);
        let bytes = if let Some(len) = len {
            let huge = self.b.icmp_imm(
                "ugt",
                len,
                (if self.p.target_layout.is_32bit() {
                    i64::from(i32::MAX)
                } else {
                    i64::MAX
                })
                .checked_div(size)
                .ok_or("zero-size ABI element")?,
            );
            self.b.guard(huge, TrapReason::Length);
            self.b.imm("mul", len, size)
        } else {
            self.b.iconst(self.word, size)
        };
        let nonempty = self.b.icmp_imm("ne", bytes, 0);
        let null = self.b.icmp_imm("eq", ptr, 0);
        let invalid = self.b.binary("and", null, nonempty);
        self.b.guard(invalid, TrapReason::Null);
        let (end, overflow) = self.b.checked("uadd", ptr, bytes);
        self.b.guard(overflow, TrapReason::AddressOverflow);
        Ok(Range {
            ptr,
            end,
            nonempty,
            mutable,
        })
    }
    fn validate(&mut self, t: &Ty, v: Value) -> Res<()> {
        let count = match t {
            Ty::AssocProj { .. } => return Err("unresolved projection at ABI boundary".into()),
            Ty::Enum { id, .. } => self.p.enums[id.0 as usize].variants.len(),
            _ if t.is_bool() => 2,
            _ => return Ok(()),
        };
        let bits = v.ty.bits();
        if (count as u128) < (1u128 << bits) {
            let bad = self.b.icmp_imm("uge", v, i64::try_from(count).unwrap());
            self.b.guard(bad, TrapReason::Discriminant);
        }
        Ok(())
    }
    fn validate_place(&mut self, t: &Ty, v: Value) -> Res<()> {
        if t.is_bool() || matches!(t, Ty::Enum { .. }) {
            let value = self.load(v, &layout(self.p, t)?);
            self.validate(t, value)?;
        }
        Ok(())
    }
    pub(super) fn entry(&mut self) -> Res<()> {
        let mut values = self.b.fun.params.clone().into_iter();
        if layout(self.p, &self.f.ret.ty)?.indirect() {
            self.sret = values.next();
        }
        let mut ranges = vec![];
        let mut checks = vec![];
        for local in &self.f.locals {
            let t = &local.ty.ty;
            let repr = layout(self.p, t)?;
            let ptr = if local.gpu_shared {
                if !self.f.is_kernel || local.param_mode.is_some() {
                    return Err("invalid shared storage".into());
                }
                let mut ptr = self.b.fresh(self.word);
                ptr.space = crate::MemorySpace::Gpu;
                self.b.fun.locals.push(crate::Slot {
                    shared: true,
                    ptr,
                    size: repr.size,
                    align: repr.align,
                    arena: false,
                });
                ptr
            } else if local.param_mode.is_some()
                && (local.ty.space == silex_ast::MemorySpace::Gpu
                    || repr.size > 0
                        && !matches!(t, Ty::Slice(_) | Ty::MutSlice(_))
                        && (repr.indirect() || local.param_mode == Some(ParamMode::Inout)))
            {
                self.zero()
            } else {
                self.b.space = if self.f.is_kernel {
                    crate::MemorySpace::Gpu
                } else {
                    local.ty.space.into()
                };
                let slot = self.slot(&repr)?;
                if matches!(t, Ty::Arena { .. }) {
                    self.b.fun.locals.last_mut().unwrap().arena = true;
                }
                slot
            };
            self.locals.push(ptr);
        }
        for id in &self.f.params {
            let i = id.0 as usize;
            let local = &self.f.locals[i];
            let mutable = local.param_mode == Some(ParamMode::Inout);
            let t = &local.ty.ty;
            let repr = layout(self.p, t)?;
            if repr.size == 0 {
                continue;
            }
            let v = values.next().unwrap();
            if let Ty::Slice(e) | Ty::MutSlice(e) = t {
                let len = values.next().unwrap();
                if v.space == crate::MemorySpace::Gpu {
                    self.locals[i] = v;
                } else {
                    self.pair(self.locals[i], v, len);
                }
                if self.f.is_export_c {
                    ranges.push(self.range(v, Some(len), &layout(self.p, e)?, mutable)?);
                }
            } else if mutable || repr.indirect() || v.space == crate::MemorySpace::Gpu {
                self.locals[i] = v;
                if self.f.is_export_c {
                    ranges.push(self.range(v, None, &repr, mutable)?);
                    if mutable && repr.scalar.is_some() {
                        checks.push((t, v));
                    }
                }
            } else {
                if self.f.is_export_c {
                    self.validate(t, v)?;
                }
                self.put(self.locals[i], v, &repr);
            }
        }
        for (i, a) in ranges.iter().enumerate() {
            for b in &ranges[..i] {
                if a.mutable || b.mutable {
                    let both = self.b.binary("and", a.nonempty, b.nonempty);
                    let left = self.b.icmp("ult", a.ptr, b.end);
                    let right = self.b.icmp("ult", b.ptr, a.end);
                    let overlap = self.b.binary("and", left, right);
                    let bad = self.b.binary("and", both, overlap);
                    self.b.guard(bad, TrapReason::Overlap);
                }
            }
        }
        for (t, v) in checks {
            self.validate_place(t, v)?;
        }
        Ok(())
    }
    pub(super) fn ret(&mut self, v: Value) -> Res<()> {
        let t = &self.f.ret.ty;
        let repr = layout(self.p, t)?;
        if let Some(ptr) = self.sret {
            self.put(ptr, v, &repr);
        }
        if let Some(ty) = repr.scalar {
            if v.ty != ty {
                self.b.trap();
                return Ok(());
            }
            let out = if t.is_bool() {
                let old = self.b.space;
                self.b.space = v.space;
                let normalized = self.b.icmp_imm("ne", v, 0);
                self.b.space = old;
                normalized
            } else {
                v
            };
            self.b.end(IrTerminator::Return(Some(out)));
        } else {
            self.b.end(IrTerminator::Return(None));
        }
        Ok(())
    }
    pub(super) fn call(
        &mut self,
        callee: &Callee,
        args: &[HirCallArg],
        repr: &Layout,
        ret: &Ty,
        discard_result: bool,
        destination: Option<Value>,
    ) -> Res<Value> {
        let discard_pod =
            discard_result && matches!(callee, Callee::Intrinsic(super::K::DmaReadPod));
        let external = matches!(callee, Callee::ExternFn(_));
        let mut values = vec![];
        let mut checks = vec![];
        let result = if repr.indirect() && !discard_pod {
            match destination {
                Some(dst) => dst,
                None => self.slot(repr)?,
            }
        } else {
            self.zero()
        };
        if repr.indirect() && matches!(callee, Callee::MonoFn(_) | Callee::ExternFn(_)) {
            values.push(result);
        }
        let mut wipe_sinks = Vec::new();
        for (index, a) in args.iter().enumerate() {
            if index == 3 && matches!(callee, Callee::Intrinsic(super::K::MmioRegion)) {
                let super::E::IntLit {
                    value,
                    negative: false,
                    ..
                } = a.expr.kind
                else {
                    return Err("invalid MMIO width mask".into());
                };
                values.push(
                    self.b
                        .one(super::I64, IrInst::MmioWidths(i64::try_from(value)?)),
                );
                continue;
            }
            let t = &a.expr.ty.ty;
            let al = layout(self.p, t)?;
            let v = if !self.f.is_kernel && a.expr.ty.space == silex_ast::MemorySpace::Gpu
                || a.mode == ParamMode::Inout && !matches!(t, Ty::MutSlice(_))
            {
                self.place(&a.expr)?
            } else {
                self.expr(&a.expr)?
            };
            // A diverging argument has already left the function or loop.
            // Do not emit a partial call in the unreachable continuation.
            if t.is_never() {
                return Ok(self.placeholder(repr));
            }
            if al.size == 0 {
                continue;
            }
            // A copyable sink can still alias live caller storage. Wipe only linear moves.
            if matches!(callee, Callee::MonoFn(_) | Callee::ExternFn(_))
                && al.indirect()
                && a.mode == ParamMode::Sink
                && silex_typeck::layout::is_linear(self.p, t)
                && a.expr.ty.space == silex_ast::MemorySpace::Enclave
            {
                wipe_sinks.push((v, al.size));
            }
            if matches!(t, Ty::Slice(_) | Ty::MutSlice(_)) {
                let (mut ptr, len, elem) = self.parts(v, t)?;
                if external {
                    let sentinel = self.b.iconst(self.word, i64::try_from(elem.align)?);
                    ptr = self.b.select(len, ptr, sentinel);
                }
                values.extend([ptr, len]);
            } else if a.mode == ParamMode::Inout {
                if external {
                    checks.push((t, v));
                }
                values.push(v);
            } else if a.expr.ty.space == silex_ast::MemorySpace::Gpu {
                values.push(v);
            } else if al.indirect() && a.mode == ParamMode::Copy {
                let old = self.b.space;
                self.b.space = a.expr.ty.space.into();
                let copy = self.slot(&al)?;
                self.b.space = old;
                self.put(copy, v, &al);
                values.push(copy);
            } else if t.is_bool() {
                // Normalize the argument in its own space, independent of the call result.
                let old = self.b.space;
                self.b.space = v.space;
                values.push(self.b.icmp_imm("ne", v, 0));
                self.b.space = old;
            } else {
                values.push(v);
            }
        }
        let id = match callee {
            Callee::TeeSmpRun(id) => {
                self.b.effect(IrInst::TeeSmpRun {
                    worker_idx: self.p.extern_fns.len() + id.0 as usize,
                    args: values.try_into().map_err(|_| "invalid SMP arguments")?,
                });
                return Ok(result);
            }
            Callee::ParForChunks(id) => {
                let worker = &self.p.mono_fns[id.0 as usize];
                let packed = silex_typeck::layout::par_layout(self.p, worker)?;
                let ctx = self.slot(&packed)?;
                let Ty::MutSlice(elem) = &args[3].expr.ty.ty else {
                    return Err("invalid chunk output".into());
                };
                let elem_size = layout(self.p, elem)?.size;
                let mut inputs = values[4..].iter().copied();
                for (a, off) in args[4..].iter().zip(packed.fields) {
                    let ty = &a.expr.ty.ty;
                    let field = layout(self.p, ty)?;
                    if field.size == 0 {
                        continue;
                    }
                    let dst = self.offset(ctx, off);
                    let v = inputs.next().ok_or("missing parallel input")?;
                    if matches!(ty, Ty::Slice(_)) {
                        self.pair(dst, v, inputs.next().ok_or("missing slice length")?);
                    } else {
                        self.put(dst, v, &field);
                    }
                }
                let errno = self.b.one(
                    super::I32,
                    IrInst::ParForChunks {
                        trampoline_idx: usize::MAX,
                        worker_idx: self.p.extern_fns.len() + id.0 as usize,
                        args: [values[0], values[1], values[2], values[3], ctx],
                        elem_size,
                    },
                );
                let failed = self.b.icmp_imm("ne", errno, 0);
                self.b.store(failed, result, 0);
                self.b
                    .store(errno, result, i32::try_from(repr.variants[1][0])?);
                return Ok(result);
            }
            Callee::ThreadSpawn(id) => {
                let worker = &self.p.mono_fns[id.0 as usize];
                let (packed, r) = silex_typeck::layout::thread_layout(self.p, worker)?;
                let arg_ptr = self.slot(&packed)?;
                let mut inputs = values.into_iter();
                for (param, off) in worker.params.iter().zip(&packed.fields) {
                    let field = layout(self.p, &worker.locals[param.0 as usize].ty.ty)?;
                    if field.size != 0 {
                        let dst = self.offset(arg_ptr, *off);
                        self.put(dst, inputs.next().ok_or("missing thread argument")?, &field);
                    }
                }
                return Ok(self.b.one(
                    super::I64,
                    IrInst::ThreadSpawn {
                        trampoline_idx: usize::MAX,
                        worker_idx: self.p.extern_fns.len() + id.0 as usize,
                        arg_ptr,
                        arg_size: packed.size,
                        arg_align: packed.align,
                        ret_size: r.size,
                        ret_align: r.align,
                    },
                ));
            }
            Callee::ThreadJoin => {
                let ret_ptr = if repr.indirect() {
                    result
                } else {
                    self.slot(repr)?
                };
                self.b.effect(IrInst::ThreadJoin {
                    handle: values[0],
                    ret_ptr,
                    ret_size: repr.size,
                    ret_align: repr.align,
                });
                return Ok(self.load(ret_ptr, repr));
            }
            Callee::MonoFn(i) => self.p.extern_fns.len() + i.0 as usize,
            Callee::ExternFn(i) => i.0 as usize,
            Callee::Intrinsic(super::K::CopyFromGpu | super::K::CopyToGpu) => {
                let [src_ptr, src_len, dst_ptr, dst_len] = values[..] else {
                    return Err("invalid GPU transfer".into());
                };
                let confidential = args[2].expr.ty.ty
                    == Ty::Cap(silex_typeck::types::CapPolicyId::GPU_CONFIDENTIAL);
                let bad = self.b.icmp("ne", src_len, dst_len);
                self.b.guard(bad, TrapReason::DmaLength);
                self.b.effect(
                    if matches!(callee, Callee::Intrinsic(super::K::CopyFromGpu)) {
                        IrInst::GpuCopyFrom {
                            src_ptr,
                            src_len,
                            dst_ptr,
                            dst_len,
                            confidential,
                        }
                    } else {
                        IrInst::GpuCopyTo {
                            src_ptr,
                            src_len,
                            dst_ptr,
                            dst_len,
                            confidential,
                        }
                    },
                );
                return Ok(result);
            }
            Callee::Intrinsic(
                k @ (super::K::SpscNew
                | super::K::SpscSplit
                | super::K::SpscPush
                | super::K::SpscPop),
            ) => {
                return self.spsc(
                    *k,
                    if *k == super::K::SpscNew {
                        ret
                    } else {
                        &args[0].expr.ty.ty
                    },
                    &values,
                    result,
                    repr,
                );
            }
            Callee::Intrinsic(super::K::DmaReadPod) => {
                return self.dma_pod(false, &values, (!discard_pod).then_some(result), repr);
            }
            Callee::Intrinsic(super::K::DmaWritePod) => {
                return self.dma_pod(
                    true,
                    &values,
                    Some(result),
                    &layout(self.p, &args[2].expr.ty.ty)?,
                );
            }
            Callee::Intrinsic(k) => {
                return self.intrinsic(
                    *k,
                    &values,
                    args,
                    args.get(2).is_some_and(|a| {
                        a.expr.ty.ty == Ty::Cap(silex_typeck::types::CapPolicyId::GPU_CONFIDENTIAL)
                    }),
                    result,
                    repr,
                );
            }
            Callee::PolymorphicFn(_) => return Err("unresolved generic call".into()),
        };
        let call = IrInst::Call(id, values);
        let v = if let Some(t) = repr.scalar {
            self.b.one(t, call)
        } else {
            self.b.effect(call);
            result
        };
        for (ptr, len) in wipe_sinks {
            self.b.effect(IrInst::VolatileZeroize { ptr, len });
        }
        if let Callee::ExternFn(i) = callee {
            self.validate(&self.p.extern_fns[i.0 as usize].ret.ty, v)?;
            for (t, ptr) in checks {
                self.validate_place(t, ptr)?;
            }
        }
        Ok(v)
    }
}
