use super::{
    Block, ConstVal, Cx, E, HirBlock, HirExpr, HirPattern, I8, IrInst, Layout, P, Res, S,
    TrapReason, Ty, UnOp, Value, layout, literal, variant,
};

impl Cx<'_, '_> {
    fn block(&mut self, block: &HirBlock) -> Res<Value> {
        self.lower_block(block, false, None)
    }
    pub(super) fn lower_block(
        &mut self,
        block: &HirBlock,
        function_body: bool,
        destination: Option<Value>,
    ) -> Res<Value> {
        let previous = self.b.span;
        let depth = self.arenas.len();
        for stmt in &block.stmts {
            self.b.span = stmt.span;
            match &stmt.kind {
                S::Let { pattern, init } => {
                    // Keep pattern binding and its domain upgrade even if the
                    // initializer can write directly to a fresh local.
                    let destination = match pattern.kind {
                        P::Binding(id) => Some(self.locals[id.0 as usize]),
                        _ => None,
                    };
                    let v = self.expr_with_destination(init, destination)?;
                    if init.ty.ty.is_never() {
                        continue;
                    }
                    let fail = self.b.create_block();
                    self.pattern(pattern, v, fail)?;
                    let next = self.b.create_block();
                    self.jump(next);
                    self.switch(fail);
                    self.b.trap();
                    self.switch(next);
                }
                S::Var { local, init } => {
                    let i = local.0 as usize;
                    let ty = &self.f.locals[i].ty;
                    if self.f.locals[i].gpu_shared {
                        continue;
                    }
                    if let Ty::Arena { capacity } = ty.ty {
                        let ptr = self.locals[i];
                        self.init_arena(ptr, capacity)?;
                        if ty.space == silex_ast::MemorySpace::Enclave {
                            self.arenas.push((ptr, capacity));
                        }
                        continue;
                    }
                    let v = self.expr_with_destination(init, Some(self.locals[i]))?;
                    if init.ty.ty.is_never() {
                        continue;
                    }
                    self.put(self.locals[i], v, &layout(self.p, &init.ty.ty)?);
                }
                S::Assign { target, value } => {
                    let dst = self.place(target)?;
                    if let Ty::Arena { capacity } = target.ty.ty {
                        if target.ty.space == silex_ast::MemorySpace::Enclave {
                            self.wipe(dst, capacity)?;
                        } else {
                            self.init_arena(dst, capacity)?;
                        }
                        continue;
                    }
                    let v = self.expr(value)?;
                    if value.ty.ty.is_never() {
                        continue;
                    }
                    self.put(dst, v, &layout(self.p, &target.ty.ty)?);
                }
                S::Expr(e) => {
                    self.lower_expr(e, true)?;
                }
                S::Return(e) => {
                    let v = if let Some(e) = e {
                        self.expr_with_destination(e, self.sret)?
                    } else {
                        self.zero()
                    };
                    self.ret(v)?;
                    self.dead();
                }
                S::Break | S::Continue => {
                    let (end, step, base) = *self.loops.last().ok_or("jump outside loop")?;
                    self.cleanup(base)?;
                    self.jump(if matches!(stmt.kind, S::Break) {
                        end
                    } else {
                        step
                    });
                    self.dead();
                }
            }
        }
        self.b.span = block.span;
        let v = if let Some(e) = &block.tail {
            self.expr_with_destination(e, destination)?
        } else {
            self.zero()
        };
        // Function exits copy the result before wiping the entire frame.
        if !function_body {
            self.cleanup(depth)?;
        }
        self.arenas.truncate(depth);
        self.b.span = previous;
        Ok(v)
    }
    // Indexing excludes the upper bound. A slice endpoint may equal it.
    fn bounds(&mut self, e: &HirExpr, index: Value, len: Value, endpoint: bool) {
        let elidable = self
            .proofs
            .is_some_and(|pr| pr.elidable(self.p, self.f.id, e));
        self.b.effect(IrInst::BoundsCheck {
            index,
            len,
            elidable,
        });
        if elidable {
            return;
        }
        let bad = self
            .b
            .icmp(if endpoint { "ugt" } else { "uge" }, index, len);
        self.b.guard(bad, TrapReason::Bounds);
    }
    pub(super) fn place(&mut self, e: &HirExpr) -> Res<Value> {
        match &e.kind {
            E::Local(i) => Ok(self.locals[i.0 as usize]),
            E::Field {
                base, field_idx, ..
            } => {
                let ptr = self.expr(base)?;
                let repr = layout(self.p, &base.ty.ty)?;
                let offset = if matches!(base.ty.ty, Ty::Enum { .. }) {
                    repr.variants[*field_idx][0]
                } else {
                    repr.fields[*field_idx]
                };
                Ok(self.offset(ptr, offset))
            }
            E::Index { base, index } => {
                let v = self.expr(base)?;
                let (ptr, n, elem) = self.parts(v, &base.ty.ty)?;
                let i = self.expr(index)?;
                self.bounds(e, i, n, false);
                Ok(self.at(ptr, i, elem.size))
            }
            _ => Err("expected addressable place".into()),
        }
    }
    pub(super) fn tag(&mut self, v: Value, repr: &Layout) -> Value {
        if repr.scalar.is_some() {
            v
        } else {
            self.b.load(repr.tag.unwrap(), v, 0)
        }
    }
    fn constructor(&mut self, repr: &Layout, index: usize) -> Res<Value> {
        let tag = self.b.iconst(repr.tag.unwrap(), i64::try_from(index)?);
        if repr.scalar.is_some() {
            return Ok(tag);
        }
        let ptr = self.slot(repr)?;
        self.b.store(tag, ptr, 0);
        Ok(ptr)
    }
    fn project(&mut self, ptr: Value, off: u64, ty: &Ty) -> Res<Value> {
        let addr = self.offset(ptr, off);
        Ok(self.load(addr, &layout(self.p, ty)?))
    }
    fn pattern(&mut self, p: &HirPattern, v: Value, fail: Block) -> Res<()> {
        let repr = layout(self.p, &p.ty.ty)?;
        let expected = match &p.kind {
            P::Wildcard => return Ok(()),
            P::Binding(id) => {
                let dst = &mut self.locals[id.0 as usize];
                // A call with private inputs can produce a more restricted IR
                // value than the declared return type. Protect its first binding.
                if v.space == crate::MemorySpace::Enclave
                    && dst.space == crate::MemorySpace::Host
                    && repr.size != 0
                {
                    let slot = self
                        .b
                        .fun
                        .locals
                        .iter_mut()
                        .find(|s| s.ptr == *dst)
                        .ok_or("missing binding slot")?;
                    slot.ptr.space = crate::MemorySpace::Enclave;
                    *dst = slot.ptr;
                }
                let dst = *dst;
                self.put(dst, v, &repr);
                return Ok(());
            }
            P::Struct { fields, .. } => {
                for (i, sub) in fields {
                    let val = self.project(v, repr.fields[*i], &sub.ty.ty)?;
                    self.pattern(sub, val, fail)?;
                }
                return Ok(());
            }
            P::EnumVariant { kind, .. } => i64::try_from(variant(kind))?,
            P::BoolLit(b) => i64::from(*b),
            P::ByteLit(b) => i64::from(*b),
            P::IntLit {
                value, negative, ..
            } => literal(*value, *negative),
            P::Error => return Err("invalid pattern".into()),
        };
        let actual = self.tag(v, &repr);
        let hit = self.b.icmp_imm("eq", actual, expected);
        let next = self.b.create_block();
        self.branch(hit, next, fail);
        self.switch(next);
        if let P::EnumVariant { kind, args } = &p.kind {
            for (i, sub) in args.iter().enumerate() {
                let val = self.project(v, repr.variants[variant(kind)][i], &sub.ty.ty)?;
                self.pattern(sub, val, fail)?;
            }
        }
        Ok(())
    }
    fn constant(&mut self, id: usize, ty: &Ty) -> Res<Value> {
        let def = self.p.consts.get(id).ok_or("invalid constant id")?;
        if &def.ty != ty {
            return Err("constant type mismatch".into());
        }
        let repr = layout(self.p, ty)?;
        let index = if let Some(&entry) = self.data.constants.get(&id) {
            match entry {
                Some(index) => index,
                None => return Ok(self.zero()),
            }
        } else {
            self.budget.charge(repr.size)?;
            let mut bytes = vec![0; usize::try_from(repr.size)?];
            self.encode(&def.value, ty, &mut bytes)?;
            if bytes.is_empty() {
                self.data.constants.insert(id, None);
                return Ok(self.zero());
            }
            let index = self.data.blobs.len();
            self.data.blobs.push(bytes);
            self.data.constants.insert(id, Some(index));
            index
        };
        let ptr = self.b.one(self.word, IrInst::Bytes(index));
        Ok(self.load(ptr, &repr))
    }

    // Supported CPU targets are little endian. Keep padding initialized, including
    // the unused part of a tagged union, and use the same offsets as runtime stores.
    fn encode(&self, c: &ConstVal, ty: &Ty, out: &mut [u8]) -> Res<()> {
        let repr = layout(self.p, ty)?;
        let out = out
            .get_mut(..usize::try_from(repr.size)?)
            .ok_or("short constant buffer")?;
        match (c, ty) {
            (_, Ty::AssocProj { .. }) => return Err("unresolved projection in constant".into()),
            (ConstVal::F32(x), Ty::Prim(silex_ast::PrimType::Float(silex_ast::FloatPrim::F32))) => {
                out.copy_from_slice(&x.to_le_bytes());
            }
            (ConstVal::F64(x), Ty::Prim(silex_ast::PrimType::Float(silex_ast::FloatPrim::F64))) => {
                out.copy_from_slice(&x.to_le_bytes());
            }
            (ConstVal::Unit, Ty::Unit) => {}
            (ConstVal::Bool(b), Ty::Prim(silex_ast::PrimType::Bool)) => out[0] = u8::from(*b),
            (
                ConstVal::Int {
                    bits,
                    negative,
                    ty: prim,
                },
                _,
            ) if ty.as_int() == Some(*prim)
                && silex_typeck::types::int_literal_fits(
                    *bits,
                    *negative,
                    *prim,
                    self.p.target_layout,
                ) =>
            {
                out.copy_from_slice(&literal(*bits, *negative).to_le_bytes()[..out.len()]);
            }
            (ConstVal::Array(items), Ty::Array { elem, len }) => {
                if u64::try_from(items.len())? != *len {
                    return Err("constant array length mismatch".into());
                }
                let stride = usize::try_from(layout(self.p, elem)?.size)?;
                for (i, item) in items.iter().enumerate() {
                    let off = i.checked_mul(stride).ok_or("array offset overflow")?;
                    self.encode(
                        item,
                        elem,
                        out.get_mut(off..).ok_or("array offset outside layout")?,
                    )?;
                }
            }
            (ConstVal::Struct { fields, id: actual }, Ty::Struct { id, args })
                if actual == id && fields.len() == repr.fields.len() =>
            {
                for (i, item) in fields.iter().enumerate() {
                    let ft = self.p.structs[id.0 as usize].fields[i]
                        .ty
                        .ty
                        .substitute(args);
                    self.encode(item, &ft, &mut out[usize::try_from(repr.fields[i])?..])?;
                }
            }
            (
                ConstVal::Enum {
                    variant_idx,
                    fields,
                    id: actual,
                },
                Ty::Enum { id, args },
            ) => {
                let variant = self.p.enums[id.0 as usize]
                    .variants
                    .get(*variant_idx)
                    .ok_or("invalid constant variant")?;
                if actual != id || variant.fields.len() != fields.len() {
                    return Err("invalid constant enum".into());
                }
                let n = usize::from(repr.tag.ok_or("missing enum tag")?.bytes());
                out[..n].copy_from_slice(&variant_idx.to_le_bytes()[..n]);
                for (i, item) in fields.iter().enumerate() {
                    let ft = self.p.enums[id.0 as usize].variants[*variant_idx].fields[i]
                        .substitute(args);
                    self.encode(
                        item,
                        &ft,
                        &mut out[usize::try_from(repr.variants[*variant_idx][i])?..],
                    )?;
                }
            }
            _ => return Err("invalid typed constant".into()),
        }
        Ok(())
    }
    fn repeat(
        &mut self,
        repr: &Layout,
        value: &HirExpr,
        len: u64,
        destination: Option<Value>,
    ) -> Res<Value> {
        let out = match destination {
            Some(dst) => dst,
            None => self.slot(repr)?,
        };
        // Evaluate once, even for a zero-sized repeat. The first element
        // can serve as the source only in fresh host storage.
        let first = repr.size != 0 && self.can_init(out, value)?;
        let v = if first {
            self.initialize(out, value)?;
            out
        } else {
            self.expr(value)?
        };
        let el = layout(self.p, &value.ty.ty)?;
        if repr.size == 0 || (first && len == 1) {
            return Ok(out);
        }
        let head = self.b.create_block();
        let end = self.b.create_block();
        let i = self.b.append_block_param(head, self.word);
        let start = self.b.iconst(self.word, i64::from(first));
        self.b.jump(head, &[start]);
        self.switch(head);
        let ptr = self.at(out, i, el.size);
        self.put(ptr, v, &el);
        let next = self.b.imm("add", i, 1);
        let more = self.b.icmp_imm("ult", next, i64::try_from(len)?);
        self.b.brif(more, head, &[next], end, &[]);
        self.switch(end);
        Ok(out)
    }
    // A later operand can mutate the storage behind an aggregate rvalue.
    fn snapshot(&mut self, value: Value, repr: &Layout) -> Res<Value> {
        if !repr.indirect() {
            return Ok(value);
        }
        let slot = self.slot(repr)?;
        self.put(slot, value, repr);
        Ok(slot)
    }
    fn propagate(&mut self, e: &HirExpr, ty: &Ty) -> Res<Value> {
        let v = self.expr(e)?;
        let repr = layout(self.p, &e.ty.ty)?;
        let tag = self.tag(v, &repr);
        let fail = self.b.create_block();
        let ok = self.b.create_block();
        self.branch(tag, fail, ok);
        self.switch(fail);
        let r = layout(self.p, &self.f.ret.ty)?;
        let out = self.constructor(&r, 1)?;
        if let Ty::Result { err, .. } = &e.ty.ty {
            let value = self.project(v, repr.variants[1][0], err)?;
            let dst = self.offset(out, r.variants[1][0]);
            self.put(dst, value, &layout(self.p, err)?);
        }
        self.ret(out)?;
        self.switch(ok);
        let value = self.project(v, repr.variants[0][0], ty)?;
        self.snapshot(value, &layout(self.p, ty)?)
    }
    pub(super) fn expr(&mut self, e: &HirExpr) -> Res<Value> {
        self.lower_expr(e, false)
    }
    fn can_init(&self, dst: Value, e: &HirExpr) -> Res<bool> {
        Ok(dst.space == super::MemorySpace::Host
            && e.ty.space == silex_ast::MemorySpace::Host
            && layout(self.p, &e.ty.ty)?.indirect())
    }
    fn initialize(&mut self, dst: Value, e: &HirExpr) -> Res<()> {
        let v = self.expr_with_destination(e, Some(dst))?;
        if !e.ty.ty.is_never() {
            self.put(dst, v, &layout(self.p, &e.ty.ty)?);
        }
        Ok(())
    }
    fn expr_with_destination(&mut self, e: &HirExpr, destination: Option<Value>) -> Res<Value> {
        if let Some(dst) = destination
            && self.can_init(dst, e)?
        {
            self.lower_to(e, false, Some(dst))
        } else {
            self.expr(e)
        }
    }
    fn lower_expr(&mut self, e: &HirExpr, discard_result: bool) -> Res<Value> {
        self.lower_to(e, discard_result, None)
    }
    fn lower_to(
        &mut self,
        e: &HirExpr,
        discard_result: bool,
        destination: Option<Value>,
    ) -> Res<Value> {
        let old = self.b.space;
        self.b.space = e.ty.space.into();
        let previous = std::mem::replace(&mut self.b.span, e.span);
        let result = self.expr_inner(e, discard_result, destination);
        self.b.span = previous;
        self.b.space = old;
        result
    }
    fn expr_inner(
        &mut self,
        e: &HirExpr,
        discard_result: bool,
        destination: Option<Value>,
    ) -> Res<Value> {
        let ty = &e.ty.ty;
        let repr = layout(self.p, ty)?;
        Ok(match &e.kind {
            E::IntLit {
                value, negative, ..
            } => self
                .b
                .iconst(repr.scalar.unwrap(), literal(*value, *negative)),
            E::BoolLit(v) => self.b.iconst(I8, i64::from(*v)),
            E::ByteLit(v) => self.b.iconst(I8, i64::from(*v)),
            E::Unit => self.zero(),
            E::Const(i) => self.constant(i.0 as usize, ty)?,
            E::ByteStrLit(bytes) => {
                self.budget.charge(bytes.len() as u64)?;
                let index = self.data.blobs.len();
                self.data.blobs.push(bytes.clone());
                let ptr = self.b.one(self.word, IrInst::Bytes(index));
                if matches!(ty, Ty::Slice(_)) {
                    let out = self.slot(&repr)?;
                    let n = self.b.iconst(self.word, i64::try_from(bytes.len())?);
                    self.pair(out, ptr, n);
                    out
                } else {
                    ptr
                }
            }
            E::Local(_) | E::Field { .. } | E::Index { .. } => {
                let ptr = self.place(e)?;
                self.load(ptr, &repr)
            }
            E::ArrayRepeat { value, len } => self.repeat(&repr, value, *len, destination)?,
            E::ArrayLit(items) | E::StructLit { fields: items, .. } => {
                let out = match destination {
                    Some(dst) => dst,
                    None => self.slot(&repr)?,
                };
                // Field stores leave alignment gaps and trailing padding untouched.
                if let Ty::Struct { id, .. } = ty
                    && self.p.structs[id.0 as usize].alignment.is_some()
                    && repr.size != 0
                {
                    self.b.effect(IrInst::VolatileZeroize {
                        ptr: out,
                        len: repr.size,
                    });
                }
                for (i, item) in items.iter().enumerate() {
                    let el = layout(self.p, &item.ty.ty)?;
                    let off = if matches!(ty, Ty::Array { .. }) {
                        u64::try_from(i)?
                            .checked_mul(el.size)
                            .ok_or("array offset overflow")?
                    } else {
                        repr.fields[i]
                    };
                    let ptr = self.offset(out, off);
                    self.initialize(ptr, item)?;
                }
                out
            }
            E::EnumCtor { kind, args } => {
                let idx = variant(kind);
                let out = self.constructor(&repr, idx)?;
                for (i, item) in args.iter().enumerate() {
                    let v = self.expr(item)?;
                    let ptr = self.offset(out, repr.variants[idx][i]);
                    self.put(ptr, v, &layout(self.p, &item.ty.ty)?);
                }
                out
            }
            E::Unary { op, operand } => {
                let v = self.expr(operand)?;
                match op {
                    UnOp::Neg if v.ty.float() => self.b.one(v.ty, IrInst::Cast("fneg", v)),
                    UnOp::Neg => {
                        let bad = self.minimum(v);
                        self.trap(bad);
                        {
                            let z = self.b.iconst(v.ty, 0);
                            self.b.binary("sub", z, v)
                        }
                    }
                    UnOp::Not if ty.is_bool() => self.b.icmp_imm("eq", v, 0),
                    UnOp::Not => self.b.imm("xor", v, -1),
                }
            }
            E::Sink(inner) => self.expr(inner)?,
            E::Binary { op, lhs, rhs } => self.binary(*op, lhs, rhs, &repr)?,
            E::Call {
                callee: super::Callee::Intrinsic(k),
                args,
            } if matches!(
                k,
                super::K::ArenaAlloc
                    | super::K::ArenaUsed
                    | super::K::ArenaRemaining
                    | super::K::ArenaReset
            ) =>
            {
                self.arena_call(*k, args, ty, &repr)?
            }
            E::Call { callee, args } => {
                self.call(callee, args, &repr, &e.ty.ty, discard_result, destination)?
            }
            E::SliceLen { base } => {
                let v = self.expr(base)?;
                self.parts(v, &base.ty.ty)?.1
            }
            E::Slice {
                base, start, end, ..
            } => {
                let v = self.expr(base)?;
                let (ptr, n, elem) = self.parts(v, &base.ty.ty)?;
                let lo = if let Some(x) = start {
                    self.expr(x)?
                } else {
                    self.zero()
                };
                let hi = if let Some(x) = end { self.expr(x)? } else { n };
                self.bounds(e, lo, hi, true);
                self.bounds(e, hi, n, true);
                let data = self.at(ptr, lo, elem.size);
                let len = self.b.binary("sub", hi, lo);
                let out = self.slot(&repr)?;
                self.pair(out, data, len);
                out
            }
            E::Try(x) => self.propagate(x, ty)?,
            E::Cast { expr, .. } => {
                let v = self.expr(expr)?;
                self.cast(
                    v,
                    expr.ty.ty.is_signed_int(),
                    repr.scalar.unwrap(),
                    ty.is_signed_int(),
                )
            }
            E::Block(block) => {
                let value = self.lower_block(block, false, destination)?;
                if let Some(dst) = destination {
                    self.put(dst, value, &repr);
                    dst
                } else {
                    self.snapshot(value, &repr)?
                }
            }
            E::If {
                cond,
                then_block,
                else_branch,
            } => {
                let out = match destination {
                    Some(dst) => dst,
                    None => self.slot(&repr)?,
                };
                let c = self.expr(cond)?;
                let yes = self.b.create_block();
                let no = self.b.create_block();
                let end = self.b.create_block();
                self.branch(c, yes, no);
                self.switch(yes);
                let v = self.lower_block(then_block, false, Some(out))?;
                if !then_block.ty.ty.is_never() {
                    self.put(out, v, &repr);
                }
                self.jump(end);
                self.switch(no);
                if let Some(x) = else_branch {
                    let v = self.expr_with_destination(x, Some(out))?;
                    if !x.ty.ty.is_never() {
                        self.put(out, v, &repr);
                    }
                }
                self.jump(end);
                self.switch(end);
                self.load(out, &repr)
            }
            E::Match { scrutinee, arms } => {
                let v = self.expr(scrutinee)?;
                let out = match destination {
                    Some(dst) => dst,
                    None => self.slot(&repr)?,
                };
                let end = self.b.create_block();
                for arm in arms {
                    let next = self.b.create_block();
                    self.pattern(&arm.pattern, v, next)?;
                    let value = self.expr_with_destination(&arm.body, Some(out))?;
                    if !arm.body.ty.ty.is_never() {
                        self.put(out, value, &repr);
                    }
                    self.jump(end);
                    self.switch(next);
                }
                self.b.trap();
                self.switch(end);
                self.load(out, &repr)
            }
            E::Loop { body } | E::While { body, .. } => {
                let head = self.b.create_block();
                let end = self.b.create_block();
                self.jump(head);
                self.switch(head);
                // Invariants and decreases are static obligations. Only the guard executes.
                if let E::While { cond, .. } = &e.kind {
                    let c = self.expr(cond)?;
                    let run = self.b.create_block();
                    self.branch(c, run, end);
                    self.switch(run);
                }
                self.loops.push((end, head, self.arenas.len()));
                self.block(body)?;
                self.loops.pop();
                self.jump(head);
                self.switch(end);
                self.zero()
            }
            E::ForRange {
                binding,
                start,
                end,
                body,
                ..
            } => {
                let ptr = self.locals[binding.0 as usize];
                let el = layout(self.p, &start.ty.ty)?;
                let first = self.expr(start)?;
                if start.ty.ty.is_never() {
                    return Ok(self.zero());
                }
                let limit = self.expr(end)?;
                if end.ty.ty.is_never() {
                    return Ok(self.zero());
                }
                self.put(ptr, first, &el);
                let head = self.b.create_block();
                let run = self.b.create_block();
                let step = self.b.create_block();
                let done = self.b.create_block();
                self.jump(head);
                self.switch(head);
                let i = self.load(ptr, &el);
                let cc = if start.ty.ty.is_signed_int() {
                    "slt"
                } else {
                    "ult"
                };
                let more = self.b.icmp(cc, i, limit);
                self.branch(more, run, done);
                self.switch(run);
                self.loops.push((done, step, self.arenas.len()));
                self.block(body)?;
                self.loops.pop();
                self.jump(step);
                self.switch(step);
                let next = self.b.imm("add", i, 1);
                self.put(ptr, next, &el);
                self.jump(head);
                self.switch(done);
                self.zero()
            }
            E::Error => return Err("invalid HIR expression".into()),
        })
    }
}
