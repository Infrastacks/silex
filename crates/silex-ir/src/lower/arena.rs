use super::{Cx, HirCallArg, IrInst, K, Layout, Res, Ty, Value, layout};
use silex_typeck::layout::ARENA_BASE_ALIGN;

impl Cx<'_, '_> {
    // Fresh slices are readable. Initialize the data as well as the offset.
    pub(super) fn init_arena(&mut self, ptr: Value, capacity: u64) -> Res<()> {
        self.b.effect(IrInst::InitArena(
            ptr,
            capacity
                .checked_add(ARENA_BASE_ALIGN)
                .ok_or("arena size overflow")?,
        ));
        Ok(())
    }
    pub(super) fn cleanup(&mut self, depth: usize) -> Res<()> {
        for i in (depth..self.arenas.len()).rev() {
            let (ptr, capacity) = self.arenas[i];
            self.wipe(ptr, capacity)?;
            self.b.effect(IrInst::EndArena(ptr));
        }
        Ok(())
    }
    pub(super) fn wipe(&mut self, ptr: Value, capacity: u64) -> Res<()> {
        self.b.effect(IrInst::VolatileZeroize {
            ptr,
            len: capacity
                .checked_add(ARENA_BASE_ALIGN)
                .ok_or("arena size overflow")?,
        });
        Ok(())
    }
    pub(super) fn arena_call(
        &mut self,
        k: K,
        args: &[HirCallArg],
        ty: &Ty,
        repr: &Layout,
    ) -> Res<Value> {
        let arena = &args[0].expr;
        let Ty::Arena { capacity } = arena.ty.ty else {
            return Err("expected arena".into());
        };
        let ptr = self.place(arena)?;

        let cap = i64::try_from(capacity)?;
        if k == K::ArenaReset {
            let zero = self.zero();
            if arena.ty.space == silex_ast::MemorySpace::Enclave {
                self.wipe(ptr, capacity)?;
            } else {
                self.init_arena(ptr, capacity)?;
            }
            return Ok(zero);
        }
        if k != K::ArenaAlloc {
            let used = self.b.load(self.word, ptr, 0);
            return Ok(if k == K::ArenaUsed {
                used
            } else {
                let c = self.b.iconst(self.word, cap);
                self.b.binary("sub", c, used)
            });
        }
        let len = self.expr(&args[1].expr)?;
        let Ty::Result { ok, .. } = ty else {
            return Err("expected result".into());
        };
        let Ty::MutSlice(elem) = ok.as_ref() else {
            return Err("expected mutable slice".into());
        };
        let elem = layout(self.p, elem)?;
        let out = self.slot(repr)?;
        let offset = self.b.load(self.word, ptr, 0);
        let corrupt = self.b.icmp_imm("ugt", offset, cap);
        // The data starts after the padded cursor header.
        let data = self.offset(ptr, ARENA_BASE_ALIGN);
        let cursor = self.b.binary("add", data, offset);
        let zero = self.zero();
        let neg = self.b.binary("sub", zero, cursor);
        let padding = self.b.imm("and", neg, i64::try_from(elem.align - 1)?);
        let (aligned, pad_overflow) = self.b.checked("uadd", offset, padding);
        let size = self.b.iconst(self.word, i64::try_from(elem.size)?);
        let (bytes, mul_overflow) = self.b.checked("umul", len, size);
        let (next, add_overflow) = self.b.checked("uadd", aligned, bytes);
        let bad_offset = self.b.binary("or", corrupt, pad_overflow);
        let bad_len = self.b.binary("or", mul_overflow, add_overflow);
        let overflow = self.b.binary("or", bad_offset, bad_len);
        let full = self.b.icmp_imm("ugt", next, cap);
        let nonempty = self.b.icmp_imm("ne", len, 0);
        let oom = self.b.binary("and", full, nonempty);
        let fail = self.b.binary("or", overflow, oom);
        let err = self.b.create_block();
        let success = self.b.create_block();
        let end = self.b.create_block();
        self.b.store(fail, out, 0);
        self.branch(fail, err, success);
        self.switch(err);
        self.b
            .store(overflow, out, i32::try_from(repr.variants[1][0])?);
        self.jump(end);
        self.switch(success);
        // Empty views need an aligned sentinel even when no padding fits.
        let inside = self.b.icmp_imm("ult", aligned, cap);
        let updated = self.b.select(nonempty, next, offset);
        self.b.store(updated, ptr, 0);
        let start = self.b.binary("add", data, aligned);
        let sentinel = self.b.iconst(self.word, i64::try_from(elem.align)?);
        let addr = self.b.select(inside, start, sentinel);
        let payload = self.offset(out, repr.variants[0][0]);
        self.pair(payload, addr, len);
        self.jump(end);
        self.switch(end);
        Ok(out)
    }
}
