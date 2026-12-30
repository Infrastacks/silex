//! Single-operation basic blocks. A disconnected cursor after a terminator
//! keeps dead code out of forward ownership analysis.
use super::Context;
use super::mvs::{self, Loan, Place, place};
use crate::hir::{
    Callee, HirBlock, HirCallArg, HirExpr, HirExprKind, HirPattern, HirPatternKind, HirStmtKind,
};
use crate::intrinsics::IntrinsicKind;
use crate::types::{LocalId, Ty};
use HirExprKind as E;
use HirPatternKind as P;
use HirStmtKind as S;
use silex_ast::{BinOp, MemorySpace, ParamMode};
use silex_diag::ErrorCode::{
    E0301_LINEAR_NOT_CONSUMED, E0302_LINEAR_USE_AFTER_MOVE, E0303_LINEAR_OVERWRITE,
    E0304_LINEAR_BRANCH_MISMATCH, E0306_LINEAR_SHADOW, E0309_LINEAR_UNUSED_EXPR,
    E0311_LINEAR_PARTIAL_MOVE,
};
use silex_diag::Span;
use std::collections::BTreeSet;

const LINEAR_FIX: &str = "Destructure every named field with `let Name { field1, field2 } = sink value;` or pass `sink value` to a `sink` parameter.";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Access {
    Invariant,
    Read,
    Write,
    Move,
    Store,
}
impl Access {
    // Loop invariants and decreases measures are shared reads at every head.
    pub(super) fn shared(self) -> bool {
        matches!(self, Self::Read | Self::Invariant)
    }
}
pub(super) enum Op {
    Nop,
    RequireCap(crate::types::CapPolicyId, Vec<LocalId>),
    Bind(LocalId, Vec<LocalId>),
    End(LocalId),
    Use(Place, Access),
    Overwrite,
    Pending,
    Transfer(usize),
    Exit,
    Jump(usize),
}
pub(super) struct Node {
    pub op: Op,
    pub next: Vec<usize>,
    pub span: Span,
}
#[derive(Clone, Copy)]
struct Targets {
    head: usize,
    exit: usize,
    scope: usize,
    pending: usize,
}
struct Graph<'a, 'b> {
    cx: &'a mut Context<'b>,
    nodes: Vec<Node>,
    cursor: usize,
    loops: Vec<Targets>,
    loans: Vec<Loan>,
    secret_control: bool,
    pending: usize,
}
pub(super) fn check(cx: &mut Context<'_>) {
    let f = cx.f;
    let mut g = Graph {
        cx,
        nodes: vec![Node {
            op: Op::Nop,
            next: vec![],
            span: f.span,
        }],
        cursor: 0,
        loops: vec![],
        secret_control: false,
        loans: vec![Loan::default(); f.locals.len()],
        pending: 0,
    };
    for id in &f.params {
        g.bind(*id, None);
    }
    if let Some(t) = &f.body.tail {
        g.cx.return_flow(t);
    }
    // A secret exit can select later effects, including the next loop iteration.
    g.secret_control = g.block_has_secret_exit(&f.body, false);
    g.block(&f.body, Access::Move);
    g.emit(Op::Exit, f.span);
    mvs::check(g.cx, &g.nodes, &g.loans);
    analyze(g.cx, &g.nodes, &g.loans);
}
fn public_input_metadata(e: &HirExpr, cx: &Context<'_>) -> bool {
    if e.ty.space == MemorySpace::Host {
        return true;
    }
    match &e.kind {
        E::Binary { lhs, rhs, .. } => {
            public_input_metadata(lhs, cx) && public_input_metadata(rhs, cx)
        }
        E::SliceLen { base } => {
            matches!(base.kind,E::Local(id) if cx.local(id).param_mode==Some(ParamMode::Let)&&matches!(base.ty.ty,Ty::Slice(_)))
        }
        _ => false,
    }
}
fn secret_short_circuit(op: BinOp, lhs: &HirExpr) -> bool {
    matches!(op, BinOp::And | BinOp::Or) && lhs.ty.space == MemorySpace::Enclave
}

impl Graph<'_, '_> {
    fn node(&mut self, op: Op, span: Span) -> usize {
        let id = self.nodes.len();
        self.nodes.push(Node {
            op,
            next: vec![],
            span,
        });
        id
    }
    fn edge(&mut self, to: usize) {
        self.nodes[self.cursor].next.push(to);
    }
    fn emit(&mut self, op: Op, s: Span) {
        let n = self.node(op, s);
        self.edge(n);
        self.cursor = n;
    }
    fn abi_length_guard(&self, cond: &HirExpr) -> bool {
        // A C caller already supplies the length of an incoming slice.
        // This exception does not apply to subviews or internal calls.
        self.cx.from_c_only && public_input_metadata(cond, self.cx)
    }
    fn secret_if(&self, cond: &HirExpr) -> bool {
        cond.ty.space == MemorySpace::Enclave && !self.abi_length_guard(cond)
    }

    fn block_has_secret_exit(&self, block: &HirBlock, secret: bool) -> bool {
        let exits = |e: &HirExpr| self.expr_has_secret_exit(e, secret);
        block.stmts.iter().any(|stmt| match &stmt.kind {
            S::Return(value) => secret || value.as_ref().is_some_and(exits),
            S::Let { init, .. } | S::Var { init, .. } | S::Expr(init) => exits(init),
            S::Assign { target, value } => exits(target) || exits(value),
            S::Break | S::Continue => false,
        }) || block.tail.as_deref().is_some_and(exits)
    }

    fn expr_has_secret_exit(&self, expr: &HirExpr, secret: bool) -> bool {
        let exits = |e: &HirExpr| self.expr_has_secret_exit(e, secret);
        match &expr.kind {
            E::Try(x) => secret || x.ty.space == MemorySpace::Enclave || exits(x),
            E::Block(body) | E::Loop { body } => self.block_has_secret_exit(body, secret),
            E::If {
                cond,
                then_block,
                else_branch,
            } => {
                let branch = secret || self.secret_if(cond);
                exits(cond)
                    || self.block_has_secret_exit(then_block, branch)
                    || else_branch
                        .as_deref()
                        .is_some_and(|e| self.expr_has_secret_exit(e, branch))
            }
            E::Match { scrutinee, arms } => {
                let branch = secret || scrutinee.ty.space == MemorySpace::Enclave;
                exits(scrutinee)
                    || arms
                        .iter()
                        .any(|arm| self.expr_has_secret_exit(&arm.body, branch))
            }
            E::Binary { lhs, op, rhs } => {
                exits(lhs)
                    || self.expr_has_secret_exit(rhs, secret || secret_short_circuit(*op, lhs))
            }
            E::While { cond, body, .. } => {
                let loop_secret = secret || cond.ty.space == MemorySpace::Enclave;
                self.expr_has_secret_exit(cond, loop_secret)
                    || self.block_has_secret_exit(body, loop_secret)
            }
            E::ForRange {
                binding,
                start,
                end,
                body,
                ..
            } => {
                exits(start)
                    || exits(end)
                    || self.block_has_secret_exit(
                        body,
                        secret || self.cx.local(*binding).ty.space == MemorySpace::Enclave,
                    )
            }
            E::Call { args, .. } => args.iter().any(|a| exits(&a.expr)),
            E::ArrayLit(xs) | E::StructLit { fields: xs, .. } | E::EnumCtor { args: xs, .. } => {
                xs.iter().any(exits)
            }
            E::Unary { operand: x, .. }
            | E::Sink(x)
            | E::Field { base: x, .. }
            | E::SliceLen { base: x }
            | E::Cast { expr: x, .. }
            | E::ArrayRepeat { value: x, .. } => exits(x),
            E::Index { base, index } => exits(base) || exits(index),
            E::Slice {
                base, start, end, ..
            } => exits(base) || start.iter().chain(end).any(|x| exits(x)),
            E::Local(_)
            | E::IntLit { .. }
            | E::BoolLit(_)
            | E::ByteLit(_)
            | E::ByteStrLit(_)
            | E::Unit
            | E::Const(_)
            | E::Error => false,
        }
    }

    // Branch-selected effects can disclose a discriminant even for unit expressions.
    fn control_flow(&mut self, to: MemorySpace, s: Span) {
        if self.secret_control && to != MemorySpace::Enclave {
            self.cx.err(
                silex_diag::ErrorCode::E0412_SPACE_LEAK,
                s,
                "enclave control flow affects public storage or output",
            );
        }
    }
    fn bind(&mut self, id: LocalId, init: Option<&HirExpr>) {
        if let Some(v) = init {
            self.cx.dma_binding(id, v);
            Loan::bind(id, v, &mut self.loans, self.cx);
            if self.cx.local(id).ty.ty.has_mut_view(&self.cx.env) {
                for root in self.loans[id.0 as usize].roots() {
                    self.cx.dma_writeback(id, root);
                }
            }
        }
        let l = self.cx.local(id);
        let shadow = self
            .cx
            .scope
            .iter()
            .copied()
            .filter(|old| self.cx.local(*old).name == l.name)
            .collect();
        self.emit(Op::Bind(id, shadow), l.span);
        self.cx.scope.push(id);
    }
    fn pattern(&mut self, p: &HirPattern, borrow: bool, init: Option<&HirExpr>) {
        let linear = self.cx.env.is_linear(&p.ty.ty);
        match &p.kind {
            P::Wildcard if linear => self.cx.err(
                E0301_LINEAR_NOT_CONSUMED,
                p.span,
                "wildcard discards a linear value",
            ),
            P::Binding(id) => {
                let payload = p.ty.ty.has_view(&self.cx.env)
                    && init.is_some_and(|e| {
                        matches!(e.ty.ty, Ty::Result { .. } | Ty::Option(_)) && e.ty.ty != p.ty.ty
                    });
                if borrow && (linear || (move_only(self.cx, &p.ty.ty) && !payload)) {
                    self.cx.err(
                        E0311_LINEAR_PARTIAL_MOVE,
                        p.span,
                        "borrowed match cannot transfer a linear payload",
                    );
                }
                self.bind(*id, init);
            }
            P::Struct { fields } => {
                if linear
                    && let Ty::Struct { id, .. } = &p.ty.ty
                    && fields.len() != self.cx.p.structs[id.0 as usize].fields.len()
                {
                    self.cx.err(
                        E0301_LINEAR_NOT_CONSUMED,
                        p.span,
                        "linear destructuring must name every field",
                    );
                }
                for (_, x) in fields {
                    self.pattern(x, borrow, init);
                }
            }
            P::EnumVariant { args, .. } => {
                for x in args {
                    self.pattern(x, borrow, init);
                }
            }
            _ => {}
        }
    }
    fn end(&mut self, depth: usize, s: Span) {
        for i in (depth..self.cx.scope.len()).rev() {
            self.emit(Op::End(self.cx.scope[i]), s);
        }
    }
    fn block(&mut self, b: &HirBlock, mode: Access) {
        let depth = self.cx.scope.len();
        for stmt in &b.stmts {
            let s = stmt.span;
            match &stmt.kind {
                S::Let { pattern, init } => {
                    self.cx.flow(
                        init,
                        pattern.ty.space,
                        pattern.ty.ty.has_mut_view(&self.cx.env),
                    );
                    self.expr(init, Access::Move);
                    self.pattern(pattern, false, Some(init));
                }
                S::Var { local, init } => {
                    self.cx.flow(
                        init,
                        self.cx.local(*local).ty.space,
                        init.ty.ty.has_mut_view(&self.cx.env),
                    );
                    self.expr(init, Access::Move);
                    self.bind(*local, Some(init));
                }
                S::Assign { target, value } => {
                    if self.cx.env.contains_atomic(&target.ty.ty) {
                        self.cx.err(
                            silex_diag::ErrorCode::E0202_TYPE_MISMATCH,
                            s,
                            "ordinary assignment to atomic storage",
                        );
                    }
                    if let Some(p) = place(target) {
                        self.cx.dma_binding(p.0, value);
                    }
                    let to = self.cx.storage(target);
                    self.control_flow(to, s);
                    self.cx
                        .flow(value, to, value.ty.ty.has_mut_view(&self.cx.env));
                    self.projection(target, false);
                    self.expr(value, Access::Move);
                    if self.cx.env.is_linear(&target.ty.ty) && !matches!(target.kind, E::Local(_)) {
                        self.emit(Op::Overwrite, s);
                    }
                    self.access(target, Access::Store);
                }
                S::Expr(x) => {
                    if self.cx.env.is_linear(&x.ty.ty) {
                        self.cx
                            .err(E0309_LINEAR_UNUSED_EXPR, s, "unused linear expression");
                    }
                    self.expr(x, Access::Read);
                }
                S::Return(v) => {
                    self.control_flow(self.cx.f.ret.space, s);
                    if let Some(x) = v {
                        self.cx.return_flow(x);
                        self.expr(x, Access::Move);
                    }
                    self.emit(Op::Exit, s);
                    self.cursor = self.node(Op::Nop, s);
                }
                S::Break | S::Continue => {
                    self.control_flow(MemorySpace::Host, s);
                    let t = *self.loops.last().unwrap();
                    self.end(t.scope, s);
                    self.emit(Op::Jump(t.pending), s);
                    self.edge(if matches!(stmt.kind, S::Break) {
                        t.exit
                    } else {
                        t.head
                    });
                    self.cursor = self.node(Op::Nop, s);
                }
            }
        }
        if let Some(t) = &b.tail {
            self.expr(t, mode);
        }
        self.end(depth, b.span);
        self.cx.scope.truncate(depth);
    }
    fn access(&mut self, e: &HirExpr, mode: Access) {
        if let Some(p) = place(e) {
            let mode = if mode == Access::Move
                && !self.cx.env.is_linear(&e.ty.ty)
                && !move_only(self.cx, &e.ty.ty)
                && !matches!(e.kind, E::Sink(_))
            {
                Access::Read
            } else {
                mode
            };
            if mode == Access::Move
                && p.projected()
                && self.cx.env.is_linear(&e.ty.ty)
                && !self.cx.env.is_linear(&self.cx.local(p.0).ty.ty)
            {
                self.cx.err(
                    E0311_LINEAR_PARTIAL_MOVE,
                    e.span,
                    "cannot move a linear projection",
                );
            }
            self.emit(Op::Use(p, mode), e.span);
        }
    }
    // Synthetic slots participate only in loan liveness, never in local ownership.
    fn temporary(&mut self, e: &HirExpr) -> LocalId {
        let loan = Loan::source(e, &self.loans, self.cx);
        let id = LocalId(u32::try_from(self.loans.len()).expect("too many loans"));
        self.loans.push(loan);
        self.emit(Op::Bind(id, vec![]), e.span);
        id
    }
    fn finish_view(&mut self, id: Option<LocalId>, s: Span) {
        if let Some(id) = id {
            self.emit(Op::Use(Place(id, vec![]), Access::Read), s);
        }
    }
    fn projection(&mut self, e: &HirExpr, dma: bool) -> Option<LocalId> {
        self.cx.expression(e, dma);
        match &e.kind {
            E::Field { base, .. } | E::Sink(base) => self.projection(base, false),
            E::Index { base, index } => {
                let view = self.projection(base, false);
                self.expr(index, Access::Read);
                self.finish_view(view, e.span);
                None
            }
            E::Slice {
                base,
                start,
                end,
                is_mut,
            } => {
                let view = self.projection(base, false);
                for b in start.iter().chain(end) {
                    self.expr(b, Access::Read);
                }
                self.finish_view(view, e.span);
                // Access the backing place before the new loan becomes live.
                self.access(e, if *is_mut { Access::Write } else { Access::Read });
                Some(self.temporary(e))
            }
            E::Local(_) => None,
            _ => self.eval(e, Access::Read),
        }
    }
    fn hold(&mut self, e: &HirExpr) {
        if self.cx.env.is_linear(&e.ty.ty) {
            self.emit(Op::Pending, e.span);
            self.pending += 1;
        }
    }
    fn transfer(&mut self, depth: usize, s: Span) {
        if depth != self.pending {
            self.emit(Op::Transfer(depth), s);
            self.pending = depth;
        }
    }
    fn call(&mut self, c: &Callee, args: &[HirCallArg], s: Span) {
        use IntrinsicKind as K;
        if let Callee::MonoFn(id)
        | Callee::TeeSmpRun(id)
        | Callee::ParForChunks(id)
        | Callee::ThreadSpawn(id) = c
        {
            self.cx
                .effects
                .callers
                .entry(*id)
                .or_default()
                .push((self.cx.f.id, s));
            if self.secret_control {
                self.cx.effects.conditional.push((*id, s));
            }
        }
        if match c {
            Callee::TeeSmpRun(_)
            | Callee::ParForChunks(_)
            | Callee::ThreadSpawn(_)
            | Callee::ThreadJoin
            | Callee::ExternFn(_) => true,
            Callee::MonoFn(_) | Callee::PolymorphicFn(_) => false,
            Callee::Intrinsic(k) => match k {
                K::AtomicLoad(..)
                | K::AtomicStore(..)
                | K::AtomicFetchAdd(..)
                | K::AtomicCas(..)
                | K::Host(_)
                | K::Fs(_)
                | K::Proc(_)
                | K::Net(_)
                | K::MmioRegion
                | K::WasiClockTimeGet
                | K::WasiRandomGet
                | K::WasiFdRead
                | K::WasiFdWrite
                | K::WasiPathOpenRo
                | K::WasiPathOpenCreate
                | K::WasiFdReadHandle
                | K::WasiFdWriteHandle
                | K::WasiFdClose
                | K::MmioRead(..)
                | K::MmioWrite(..)
                | K::TeeTdxMmioRead(_)
                | K::TeeSnpMmioRead(_)
                | K::TeeTdxMmioWrite(_)
                | K::TeeSnpMmioWrite(_)
                | K::TeeVmgexit
                | K::TeePvalidate
                | K::TeeTdcall
                | K::TeeSnpTakeVmpck
                | K::TeeSnpExtendedGuestRequest
                | K::TeeSnpGuestRequest
                | K::TeeTdxGetQuote
                | K::TeeTdxGetReport
                | K::TeeTdcallRtmrExtend
                | K::PioIn(..)
                | K::PioOut(..)
                | K::MmioFence
                | K::SpscNew
                | K::SpscSplit
                | K::SpscPush
                | K::SpscPop
                | K::DmaAtomicLoad(..)
                | K::DmaAtomicStore(..)
                | K::DmaAtomicFetchAdd(..)
                | K::DmaAtomicCas(..)
                | K::DmaReadPod
                | K::DmaWritePod
                | K::DmaRead(..)
                | K::DmaWrite(..)
                | K::DmaFence
                | K::CopyFromDma
                | K::CopyToDma
                | K::CopyToGpu
                | K::CopyFromGpu
                | K::GpuLaunch(..) => true,
                K::AtomicNew(..)
                | K::CtEq
                | K::CtSelect
                | K::CtEqBytes
                | K::ArenaNew
                | K::ArenaAlloc
                | K::ArenaReset
                | K::ArenaUsed
                | K::ArenaRemaining
                | K::CapExtract(..)
                | K::ExtractProc
                | K::ExtractFs
                | K::Attenuate
                | K::SecureZero
                | K::Declassify
                | K::GpuThreadIdX
                | K::GpuBlockIdX
                | K::GpuBlockDimX
                | K::GpuGridDimX
                | K::CheckedAdd(..)
                | K::CheckedSub(..)
                | K::CheckedMul(..)
                | K::OverflowingSubU64
                | K::Numeric(_)
                | K::WrappingAdd(..)
                | K::WrappingMul(..)
                | K::WrappingSub(..)
                | K::WrappingCast { .. }
                | K::BitcastU64ToI64
                | K::BitcastI64ToU64
                | K::DivCeilUsize
                | K::FromBeBytes(..)
                | K::ToBeBytes(..)
                | K::FromLeBytes(..)
                | K::MmapAsSlice
                | K::ToLeBytes(..) => false,
            },
        } {
            self.cx.effects.external.insert(self.cx.f.id);
            self.control_flow(MemorySpace::Host, s);
        }
        let mut accesses = vec![];
        let depth = self.pending;
        for (i, a) in args.iter().enumerate() {
            let e = &a.expr;
            for k in self.cx.env.os_handle_brands(&e.ty.ty) {
                self.cx.grant(k, s);
            }
            if matches!(
                c,
                Callee::Intrinsic(K::Host(_) | K::MmapAsSlice | K::Fs(_) | K::Proc(_) | K::Net(_))
            ) {
                if let Ty::Cap(k) = e.ty.ty {
                    self.cx.grant(k, s);
                }
                let expected = if i == 1 && matches!(c, Callee::Intrinsic(k) if k.enclave_dst()) {
                    MemorySpace::Enclave
                } else {
                    MemorySpace::Host
                };
                if e.ty.space != expected {
                    self.cx.err(
                        silex_diag::ErrorCode::E0401_SPACE_MISMATCH,
                        e.span,
                        "incorrect memory space for native I/O",
                    );
                }
            }
            if a.is_inout {
                self.control_flow(e.ty.space, s);
            }
            let first = self.nodes.len();
            let dma = matches!(
                (c, i),
                (
                    Callee::Intrinsic(
                        IntrinsicKind::DmaAtomicLoad(..)
                            | IntrinsicKind::DmaAtomicStore(..)
                            | IntrinsicKind::DmaAtomicFetchAdd(..)
                            | IntrinsicKind::DmaAtomicCas(..)
                            | IntrinsicKind::DmaReadPod
                            | IntrinsicKind::DmaWritePod
                            | IntrinsicKind::DmaRead(_)
                            | IntrinsicKind::DmaWrite(_)
                            | IntrinsicKind::TeeSnpExtendedGuestRequest
                            | IntrinsicKind::TeeSnpGuestRequest
                            | IntrinsicKind::TeeTdxGetQuote
                            | IntrinsicKind::CopyFromDma
                    ),
                    0
                ) | (Callee::Intrinsic(IntrinsicKind::CopyToDma), 1)
            ) || matches!(c, Callee::MonoFn(id) if e.dma_descriptor() && {
                let f = &self.cx.p.mono_fns[id.0 as usize];
                f.locals[f.params[i].0 as usize].ty.space == MemorySpace::DmaShared
            });
            let mode = match a.mode {
                _ if matches!(c, Callee::Intrinsic(IntrinsicKind::Attenuate)) => Access::Move,
                ParamMode::Inout => Access::Write,
                ParamMode::Sink => Access::Move,
                _ => Access::Read,
            };
            let opaque = e.ty.space == MemorySpace::Gpu
                && matches!(
                    c,
                    Callee::MonoFn(_)
                        | Callee::Intrinsic(
                            IntrinsicKind::GpuLaunch(_)
                                | IntrinsicKind::CopyToGpu
                                | IntrinsicKind::CopyFromGpu
                        )
                );
            let atomic = matches!(c,Callee::Intrinsic(k) if i==0 && k.atomic_access());
            let borrow = matches!(c, Callee::MonoFn(_))
                && matches!(a.mode, ParamMode::Let | ParamMode::Inout)
                && self.cx.env.contains_atomic(&e.ty.ty);
            if atomic || borrow {
                if place(e).is_none() || matches!(e.kind, E::Sink(_)) {
                    self.cx.err(
                        silex_diag::ErrorCode::E0202_TYPE_MISMATCH,
                        s,
                        "atomic access needs a storage place",
                    );
                }
                self.projection(e, false);
                self.access(e, mode);
            } else if (dma || opaque) && matches!(e.kind, E::Local(_)) {
                self.projection(e, true);
                self.access(e, mode);
            } else {
                self.expr(e, mode);
            }
            if a.mode == ParamMode::Sink {
                self.hold(e);
            }
            let mut uses = vec![];
            for node in &self.nodes[first..] {
                if let Op::Use(p, m) = &node.op {
                    // A plain scalar endpoint is read before the range loan.
                    // Keep that read visible to competing writes (inout first).
                    let endpoint = match &e.kind {
                        E::Slice { start, end, .. } => start.iter().chain(end).any(|bound| {
                            matches!(bound.kind, E::Local(id) if id == p.0)
                                && matches!(bound.ty.ty, Ty::Prim(_))
                                && bound.ty.space == MemorySpace::Host
                                && bound.span == node.span
                        }),
                        _ => false,
                    };
                    uses.push((
                        p.clone(),
                        !m.shared()
                            || a.mode == ParamMode::Sink
                            || (!endpoint && e.ty.ty.has_mut_view(&self.cx.env)),
                    ));
                }
            }
            accesses.push(uses);
        }
        mvs::aliases(
            self.cx,
            &self.loans,
            &accesses,
            args,
            s,
            matches!(c, Callee::Intrinsic(IntrinsicKind::GpuLaunch(_))),
        );
        {
            let required: &[_] = match c {
                Callee::ExternFn(id) => &self.cx.p.extern_fns[id.0 as usize].caps,
                Callee::Intrinsic(k) if k.mmio() => &[crate::types::CapPolicyId::UNSAFE],
                _ => &[],
            };
            for &k in required {
                let mut names = BTreeSet::new();
                let candidates: Vec<_> = self
                    .cx
                    .scope
                    .iter()
                    .rev()
                    .copied()
                    .filter(|id| {
                        let l = self.cx.local(*id);
                        names.insert(&l.name) && l.ty.ty == Ty::Cap(k)
                    })
                    .collect();
                if candidates.is_empty() {
                    self.cx.d.push(
                        silex_diag::Diagnostic::error(
                            silex_diag::ErrorCode::E0502_MISSING_CAP,
                            s,
                            "missing capability for this operation",
                        )
                        .with_required_capability(self.cx.p.policies.resolve(k).as_str()),
                    );
                } else {
                    self.emit(Op::RequireCap(k, candidates), s);
                }
            }
        }
        self.transfer(depth, s);
    }
    fn cycle(
        &mut self,
        cond: Option<&HirExpr>,
        binding: Option<LocalId>,
        body: &HirBlock,
        invariants: &[(crate::hir::ContractTerm, Span)],
        decreases: Option<&(crate::hir::ContractTerm, Span)>,
    ) {
        let s = body.span;
        self.emit(Op::Nop, s);
        let head = self.cursor;
        // A back edge must still own every operand, even on the last iteration.
        for (term, span) in invariants.iter().chain(decreases) {
            use crate::hir::ContractTerm as T;
            let mut work = vec![term];
            while let Some(t) = work.pop() {
                match t {
                    T::Local(id) if Some(*id) != binding => {
                        self.cx.loop_operand(*id, *span);
                        self.emit(Op::Use(Place(*id, vec![]), Access::Invariant), *span);
                    }
                    T::Forall {
                        target,
                        start,
                        end,
                        atoms,
                        ..
                    } => {
                        work.extend([target.as_ref(), start, end]);
                        work.extend(atoms.iter().map(|(_, x)| x));
                    }
                    T::Field(x, ..) | T::Unary(_, x, _) => work.push(x),
                    T::Binary(_, x, y, _) => work.extend([x.as_ref(), y.as_ref()]),
                    _ => (),
                }
            }
        }
        let exit = self.node(Op::Nop, s);
        let scope = self.cx.scope.len();
        let outer = self.secret_control;
        self.secret_control |= cond.is_some_and(|x| x.ty.space == MemorySpace::Enclave)
            || binding.is_some_and(|id| self.cx.local(id).ty.space == MemorySpace::Enclave);
        if let Some(x) = cond {
            self.expr(x, Access::Read);
        }
        self.loops.push(Targets {
            head,
            exit,
            scope,
            pending: self.pending,
        });
        if cond.is_some() || binding.is_some() {
            self.edge(exit);
        }
        if let Some(id) = binding {
            self.bind(id, None);
        }
        self.block(body, Access::Read);
        self.secret_control = outer;
        self.end(scope, s);
        self.cx.scope.truncate(scope);
        self.edge(head);
        self.cursor = exit;
        self.loops.pop();
    }
    fn expr(&mut self, e: &HirExpr, mode: Access) {
        self.eval(e, mode);
    }
    fn eval(&mut self, e: &HirExpr, mode: Access) -> Option<LocalId> {
        let s = e.span;
        let linear = self.cx.env.is_linear(&e.ty.ty);
        if matches!(
            e.kind,
            E::Call {
                callee: Callee::Intrinsic(IntrinsicKind::SpscNew),
                ..
            } | E::StructLit { .. }
                | E::EnumCtor { .. }
                | E::ArrayLit(_)
                | E::ArrayRepeat { .. }
        ) {
            super::caps_abi::validate(self.cx.p, &e.ty, e.span, self.cx.d);
        }
        if mode == Access::Read && linear && (place(e).is_none() || matches!(e.kind, E::Sink(_))) {
            self.cx.err(
                E0309_LINEAR_UNUSED_EXPR,
                s,
                "linear temporary requires an ownership transfer",
            );
        }
        if self.cx.env.contains_atomic(&e.ty.ty)
            && (place(e).is_some() || matches!(e.kind, E::ArrayRepeat { .. }))
        {
            self.cx.err(
                silex_diag::ErrorCode::E0202_TYPE_MISMATCH,
                s,
                "atomic storage cannot be read, copied or moved",
            );
        }
        if place(e).is_some() {
            if mode == Access::Move
                && (linear
                    || (e.ty.ty.is_scoped(&self.cx.env) && e.ty.ty.has_mut_view(&self.cx.env))
                    || (matches!(e.ty.ty, Ty::MutSlice(_))
                        && !matches!(e.kind,E::Local(id) if self.loans[id.0 as usize].borrows_arena(self.cx))))
                && !matches!(e.kind, E::Sink(_) | E::Slice { .. })
            {
                self.cx.d.push(
                    silex_diag::Diagnostic::error(
                        silex_diag::ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                        s,
                        "moving this place requires explicit sink",
                    )
                    .with_suggested_fix("Prefix the moved place with `sink`."),
                );
            }
            let view = self.projection(e, false);
            let usage = match &e.kind {
                E::Sink(_) => Access::Move,
                E::Slice { .. } => return view,
                _ => mode,
            };
            self.access(e, usage);
            return view;
        }
        if (linear || self.cx.env.contains_spsc(&e.ty.ty))
            && mode == Access::Move
            && matches!(e.kind, E::Field { .. } | E::Index { .. })
        {
            self.cx.err(
                E0311_LINEAR_PARTIAL_MOVE,
                s,
                "cannot move a linear temporary projection",
            );
        }
        self.cx.expression(e, false);
        match &e.kind {
            E::Call { callee, args } => self.call(callee, args, s),
            E::ArrayLit(fields)
            | E::StructLit { fields, .. }
            | E::EnumCtor { args: fields, .. } => {
                let depth = self.pending;
                // Earlier fields remain borrowed while later initializers run.
                let mut views = Vec::new();
                for x in fields {
                    self.expr(x, Access::Move);
                    if x.ty.ty.has_view(&self.cx.env) {
                        views.push(self.temporary(x));
                    }
                    self.hold(x);
                }
                for view in views {
                    self.finish_view(Some(view), s);
                }
                self.transfer(depth, s);
            }
            E::ArrayRepeat { value, .. }
                if self.cx.env.contains_spsc(&value.ty.ty)
                    || self.cx.env.contains_mmio(&value.ty.ty) =>
            {
                self.cx.err(
                    silex_diag::ErrorCode::E0213_NOT_COPY,
                    s,
                    "cannot repeat move-only storage",
                );
                self.expr(value, Access::Move);
            }
            E::Unary { operand: x, .. }
            | E::ArrayRepeat { value: x, .. }
            | E::Field { base: x, .. }
            | E::Cast { expr: x, .. } => self.expr(x, Access::Read),
            E::SliceLen { base } if base.dma_descriptor() => {
                self.projection(base, true);
                self.access(base, Access::Read);
            }
            E::SliceLen { base } => {
                let view = self.eval(base, Access::Read);
                self.finish_view(view, s);
            }
            E::Index { base, index } => {
                let view = self.eval(base, Access::Read);
                self.expr(index, Access::Read);
                self.finish_view(view, s);
            }
            E::Slice {
                base, start, end, ..
            } => {
                let view = self.eval(base, Access::Read);
                for x in start.iter().chain(end) {
                    self.expr(x, Access::Read);
                }
                self.finish_view(view, s);
            }
            E::Sink(x) => {
                self.cx.err(
                    E0311_LINEAR_PARTIAL_MOVE,
                    s,
                    "cannot move a temporary projection",
                );
                self.expr(x, Access::Read);
            }
            E::Try(x) => {
                self.control_flow(self.cx.f.ret.space, s);
                self.expr(x, Access::Move);
                let exit = self.node(Op::Exit, s);
                self.edge(exit);
                self.emit(Op::Nop, s);
            }
            E::Binary { lhs, op, rhs } => {
                self.expr(lhs, Access::Read);
                let branch = self.cursor;
                let outer = self.secret_control;
                self.secret_control |= secret_short_circuit(*op, lhs);
                self.expr(rhs, Access::Read);
                self.secret_control = outer;
                if matches!(op, BinOp::And | BinOp::Or) {
                    self.emit(Op::Nop, s);
                    self.nodes[branch].next.push(self.cursor);
                }
            }
            E::Block(b) => self.block(b, mode),
            E::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.expr(cond, Access::Read);
                let outer = self.secret_control;
                self.secret_control |= self.secret_if(cond);
                let branch = self.cursor;
                let join = self.node(Op::Nop, s);
                self.block(then_block, mode);
                self.edge(join);
                self.cursor = branch;
                if let Some(x) = else_branch {
                    self.expr(x, mode);
                }
                self.edge(join);
                self.cursor = join;
                self.secret_control = outer;
            }
            E::Match { scrutinee, arms } => {
                let borrow = !matches!(scrutinee.kind, E::Sink(_));
                let outer = self.secret_control;
                let view = self.eval(scrutinee, if borrow { Access::Read } else { Access::Move });

                let branch = self.cursor;
                let join = self.node(Op::Nop, s);
                self.secret_control |= scrutinee.ty.space == MemorySpace::Enclave;
                for arm in arms {
                    self.cursor = branch;
                    let depth = self.cx.scope.len();
                    self.pattern(&arm.pattern, borrow, Some(scrutinee));
                    self.expr(&arm.body, mode);
                    self.end(depth, s);
                    self.cx.scope.truncate(depth);
                    self.edge(join);
                }
                self.cursor = join;
                self.secret_control = outer;
                if !matches!(scrutinee.ty.ty, Ty::Result { .. } | Ty::Option(_)) {
                    self.finish_view(view, s);
                }
            }
            E::While {
                cond,
                body,
                invariants,
                decreases,
            } => self.cycle(Some(cond), None, body, invariants, decreases.as_ref()),
            E::Loop { body } => self.cycle(None, None, body, &[], None),
            E::ForRange {
                binding,
                start,
                end,
                body,
                invariants,
            } => {
                self.expr(start, Access::Read);
                self.expr(end, Access::Read);
                // The initial counter value comes from start. The end only guards the loop.
                self.cx.dma_binding(*binding, start);
                self.cycle(None, Some(*binding), body, invariants, None);
            }
            E::Local(_)
            | E::IntLit { .. }
            | E::BoolLit(_)
            | E::ByteLit(_)
            | E::ByteStrLit(_)
            | E::Unit
            | E::Const(_)
            | E::Error => {}
        }
        // A temporary view can escape a scope even without a named binding.
        if e.ty.ty.has_view(&self.cx.env) {
            Some(self.temporary(e))
        } else {
            None
        }
    }
}

// Each stack position denotes one owned argument awaiting its parent operation.
// Linear obligations must agree. Move-only values must be live on every path.
#[derive(Default, Clone, PartialEq, Eq)]
struct State {
    linear_live: BTreeSet<LocalId>,
    move_only_live: BTreeSet<LocalId>,
    // Explicit sink consumes even a normally copyable place.
    consumed: BTreeSet<LocalId>,
    pending: usize,
}
fn move_only(cx: &Context<'_>, ty: &Ty) -> bool {
    cx.env.contains_spsc(ty)
        || cx.env.contains_mmio(ty)
        || ty.has_mut_view(&cx.env)
        || matches!(ty, Ty::Cap(_) | Ty::RootCap)
}
fn analyze(cx: &mut Context<'_>, nodes: &[Node], loans: &[Loan]) {
    let mut incoming = vec![None; nodes.len()];
    incoming[0] = Some(State::default());
    let mut work = vec![0];
    while let Some(index) = work.pop() {
        let node = &nodes[index];
        let span = node.span;
        let mut state = incoming[index].clone().unwrap();
        match &node.op {
            Op::Bind(id, _) | Op::Use(Place(id, _), _) if id.0 as usize >= cx.f.locals.len() => {}
            Op::RequireCap(k, ids) => {
                if !ids.iter().any(|id| state.move_only_live.contains(id)) {
                    cx.d.push(
                        silex_diag::Diagnostic::error(
                            silex_diag::ErrorCode::E0502_MISSING_CAP,
                            span,
                            "missing live capability for this operation",
                        )
                        .with_required_capability(cx.p.policies.resolve(*k).as_str()),
                    );
                }
            }
            Op::Bind(id, shadow) => {
                state.consumed.remove(id);
                if shadow.iter().any(|old| state.linear_live.contains(old)) {
                    cx.err(E0306_LINEAR_SHADOW, span, "shadowing a live linear binding");
                }
                let ty = &cx.local(*id).ty.ty;
                if cx.env.is_linear(ty) {
                    state.linear_live.insert(*id);
                } else if move_only(cx, ty) {
                    state.move_only_live.insert(*id);
                }
            }
            Op::End(id) => {
                state.consumed.remove(id);
                state.move_only_live.remove(id);
                if state.linear_live.remove(id) {
                    let mut d = silex_diag::Diagnostic::error(
                        E0301_LINEAR_NOT_CONSUMED,
                        span,
                        "linear local leaves scope alive",
                    );
                    if matches!(cx.local(*id).ty.ty, Ty::Struct { .. }) {
                        d = d.with_suggested_fix(LINEAR_FIX);
                    }
                    cx.d.push(d);
                }
            }
            Op::Use(p, mode) => {
                mvs::check_owned_threads(cx, loans, &state.linear_live, p, span);
                let id = p.0;
                let local = cx.local(id);
                let linear = cx.env.is_linear(&local.ty.ty);
                let tracked = linear || move_only(cx, &local.ty.ty);
                let live = if linear {
                    &mut state.linear_live
                } else {
                    &mut state.move_only_live
                };
                if *mode == Access::Store && !p.projected() {
                    state.consumed.remove(&id);
                    if tracked && !live.insert(id) {
                        cx.err(
                            E0303_LINEAR_OVERWRITE,
                            span,
                            "overwriting a live linear value",
                        );
                    }
                } else if *mode == Access::Invariant
                    && (state.consumed.contains(&id) || tracked && !live.contains(&id))
                {
                    cx.err(
                        silex_diag::ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                        span,
                        "loop contract refers to a consumed local",
                    );
                } else if state.consumed.contains(&id) {
                    cx.err(
                        silex_diag::ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                        span,
                        "use after explicit sink",
                    );
                } else if tracked && !live.contains(&id) {
                    cx.err(E0302_LINEAR_USE_AFTER_MOVE, span, "use after move");
                } else if *mode == Access::Move {
                    if local.param_mode == Some(ParamMode::Let)
                        || tracked && p.projected()
                        || (local.param_mode == Some(ParamMode::Inout)
                            && (cx.env.contains_spsc(&local.ty.ty)
                                || cx.env.contains_mmio(&local.ty.ty)))
                    {
                        cx.err(
                            E0311_LINEAR_PARTIAL_MOVE,
                            span,
                            "cannot move a borrow or part of a linear value",
                        );
                    }
                    if !tracked {
                        state.consumed.insert(id);
                    }
                    if !p.projected() {
                        live.remove(&id);
                    }
                }
            }
            Op::Overwrite => cx.err(
                E0303_LINEAR_OVERWRITE,
                span,
                "cannot overwrite a linear projection",
            ),
            Op::Pending => state.pending += 1,
            Op::Transfer(depth) => state.pending = *depth,
            Op::Jump(depth) => {
                if state.pending != *depth {
                    cx.err(
                        E0301_LINEAR_NOT_CONSUMED,
                        span,
                        "loop jump drops pending values",
                    );
                }
            }
            Op::Exit => {
                if state.pending != 0
                    || cx.f.locals.iter().any(|local| {
                        cx.env.is_linear(&local.ty.ty)
                            && match local.param_mode {
                                Some(ParamMode::Let) => false,
                                Some(ParamMode::Inout) => !state.linear_live.contains(&local.id),
                                _ => state.linear_live.contains(&local.id),
                            }
                    })
                {
                    let mut d = silex_diag::Diagnostic::error(
                        E0301_LINEAR_NOT_CONSUMED,
                        span,
                        "exit loses a linear value or leaves an inout parameter uninitialized",
                    );
                    if state.linear_live.iter().any(|id| {
                        let l = cx.local(*id);
                        matches!(l.ty.ty, Ty::Struct { .. })
                            && !matches!(l.param_mode, Some(ParamMode::Let | ParamMode::Inout))
                    }) {
                        d = d.with_suggested_fix(LINEAR_FIX);
                    }
                    cx.d.push(d);
                }
            }
            Op::Nop => {}
        }
        for &j in &node.next {
            if let Some(prev) = &mut incoming[j] {
                let old_len = prev.move_only_live.len();
                prev.move_only_live
                    .retain(|id| state.move_only_live.contains(id));
                let before = prev.consumed.len();
                prev.consumed.extend(&state.consumed);
                if old_len != prev.move_only_live.len() || before != prev.consumed.len() {
                    work.push(j);
                }
                if prev.linear_live != state.linear_live || prev.pending != state.pending {
                    cx.err(
                        E0304_LINEAR_BRANCH_MISMATCH,
                        nodes[j].span,
                        "ownership differs across incoming paths",
                    );
                }
            } else {
                incoming[j] = Some(state.clone());
                work.push(j);
            }
        }
    }
}
