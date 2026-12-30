use super::Context;
use crate::hir::{Callee, EnumCtorKind, HirExpr, HirExprKind};
use crate::intrinsics::IntrinsicKind;
use crate::types::{Ty, join_space, space_subsumes};
use HirExprKind as E;
use MemorySpace::{DmaShared, Enclave, Gpu, Host};
use silex_ast::MemorySpace;
use silex_diag::ErrorCode::{
    E0401_SPACE_MISMATCH, E0412_SPACE_LEAK, E0414_DMA_DIRECT_ACCESS, E0601_ABI_FORBIDDEN_TYPE,
};

use crate::types::{LocalId, MonoFnId};
use silex_diag::{DiagBag, Span};
use std::collections::{HashMap, HashSet};

// Host data normally admits promotion to enclave storage. Keep the additional
// restriction on untrusted DMA reads through bindings, joins and calls.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Destination {
    Device,
    Local(MonoFnId, LocalId),
    Return(MonoFnId),
    Enclave(Span),
}
/// Track data from untrusted DMA reads into `@enclave`. Control gates
/// alone are allowed, so a ready flag can guard `copy_from_dma`.
#[derive(Default)]
pub(super) struct DmaFlow {
    enabled: bool,
    edges: HashMap<Destination, Vec<Destination>>,
}
fn is_dma_source(kind: IntrinsicKind) -> bool {
    use IntrinsicKind as K;
    matches!(
        kind,
        K::DmaRead(_)
            | K::DmaReadPod
            | K::DmaAtomicLoad(..)
            | K::DmaAtomicFetchAdd(..)
            | K::DmaAtomicCas(..)
    )
}
impl DmaFlow {
    pub(super) fn for_program(p: &crate::hir::TypedProgram) -> Self {
        let mut enabled = false;
        for f in &p.mono_fns {
            if f.params
                .iter()
                .any(|id| f.locals[id.0 as usize].ty.space == DmaShared)
            {
                f.body.visit(&mut |e| {
                    enabled |= matches!(
                        e.kind,
                        E::Call { callee: Callee::Intrinsic(k), .. } if is_dma_source(k)
                    );
                });
            }
        }
        Self {
            enabled,
            ..Self::default()
        }
    }
    pub(super) fn check(&self, d: &mut DiagBag) {
        let mut pending = vec![Destination::Device];
        let mut seen = HashSet::new();
        while let Some(node) = pending.pop() {
            if !seen.insert(node) {
                continue;
            }
            if let Destination::Enclave(span) = node {
                super::error(
                    d,
                    E0401_SPACE_MISMATCH,
                    span,
                    "DMA reads produce untrusted host values",
                );
            }
            if let Some(next) = self.edges.get(&node) {
                pending.extend(next);
            }
        }
    }
    fn record(&mut self, f: MonoFnId, e: &HirExpr, to: Destination) {
        self.record_value(f, e, to, e.ty.ty.is_endpoint());
    }

    // A transferred endpoint aliases the channel in both directions. Follow
    // the same value paths for writeback, including block tails and branches.
    fn record_value(&mut self, f: MonoFnId, e: &HirExpr, to: Destination, endpoint: bool) {
        if !self.enabled {
            return;
        }
        let mut add = |x: &HirExpr| self.record_value(f, x, to, endpoint);
        match &e.kind {
            E::Local(id) => {
                let src = Destination::Local(f, *id);
                self.edges.entry(src).or_default().push(to);
                if endpoint && matches!(to, Destination::Local(..)) {
                    self.edges.entry(to).or_default().push(src);
                }
            }
            E::Call {
                callee: Callee::Intrinsic(k),
                ..
            } if is_dma_source(*k) => self.edges.entry(Destination::Device).or_default().push(to),
            E::Call {
                callee:
                    Callee::MonoFn(id)
                    | Callee::TeeSmpRun(id)
                    | Callee::ParForChunks(id)
                    | Callee::ThreadSpawn(id),
                ..
            } => self
                .edges
                .entry(Destination::Return(*id))
                .or_default()
                .push(to),
            E::Call {
                callee: Callee::Intrinsic(IntrinsicKind::SpscPush),
                ..
            }
            | E::Unit
            | E::BoolLit(_)
            | E::IntLit { .. }
            | E::ByteLit(_)
            | E::ByteStrLit(_)
            | E::Const(_)
            | E::Loop { .. }
            | E::While { .. }
            | E::ForRange { .. }
            | E::Error => {}
            E::Call { args, .. } => {
                for a in args {
                    add(&a.expr);
                }
            }
            E::ArrayLit(items)
            | E::StructLit { fields: items, .. }
            | E::EnumCtor { args: items, .. } => {
                for x in items {
                    add(x);
                }
            }
            E::Unary { operand: x, .. }
            | E::Cast { expr: x, .. }
            | E::Sink(x)
            | E::Try(x)
            | E::SliceLen { base: x }
            | E::ArrayRepeat { value: x, .. }
            | E::Field { base: x, .. } => add(x),
            E::Slice {
                base, start, end, ..
            } => {
                add(base);
                for x in start.iter().chain(end) {
                    add(x);
                }
            }
            E::Index {
                base: lhs,
                index: rhs,
            }
            | E::Binary { lhs, rhs, .. } => {
                add(lhs);
                add(rhs);
            }
            E::Block(b) => {
                if let Some(x) = &b.tail {
                    add(x);
                }
            }
            E::If {
                then_block,
                else_branch,
                ..
            } => {
                if let Some(x) = &then_block.tail {
                    add(x);
                }
                if let Some(x) = else_branch {
                    add(x);
                }
            }
            E::Match { arms, .. } => {
                for arm in arms {
                    add(&arm.body);
                }
            }
        }
    }
}

impl Context<'_> {
    pub(super) fn dma_writeback(&mut self, view: LocalId, root: LocalId) {
        let dma = &mut self.effects.dma;
        if dma.enabled {
            dma.edges
                .entry(Destination::Local(self.f.id, view))
                .or_default()
                .push(Destination::Local(self.f.id, root));
        }
    }
    pub(super) fn dma_binding(&mut self, id: LocalId, e: &HirExpr) {
        self.effects
            .dma
            .record(self.f.id, e, Destination::Local(self.f.id, id));
    }
    pub(super) fn return_flow(&mut self, e: &HirExpr) {
        self.effects
            .dma
            .record(self.f.id, e, Destination::Return(self.f.id));
        self.flow(e, self.f.ret.space, false);
    }

    pub(super) fn flow(&mut self, e: &HirExpr, to: MemorySpace, invariant: bool) {
        if self.f.is_kernel
            && matches!(e.ty.ty, Ty::Prim(_) | Ty::Unit)
            && matches!(to, Gpu | Host)
            && matches!(e.ty.space, Gpu | Host)
        {
            return;
        }
        if to == Enclave {
            self.effects
                .dma
                .record(self.f.id, e, Destination::Enclave(e.span));
        }
        if (invariant || self.env.contains_atomic(&e.ty.ty)) && e.ty.space != to {
            self.err(
                E0401_SPACE_MISMATCH,
                e.span,
                "writable storage requires identical spaces",
            );
        }
        if !space_subsumes(e.ty.space, to)
            || (invariant && e.ty.ty.has_mut_view(&self.env) && e.ty.space != to)
        {
            let mut diag = silex_diag::Diagnostic::error(
                E0412_SPACE_LEAK,
                e.span,
                "value cannot flow into this memory space",
            )
            .with_expected_actual(
                format!("@{}", to.as_str()),
                format!("@{}", e.ty.space.as_str()),
            );
            if e.ty.space == Enclave {
                diag = diag.with_required_capability("Crypto | Declassify");
            }
            self.d.push(diag);
        }
    }
    pub(super) fn storage(&mut self, e: &HirExpr) -> MemorySpace {
        match &e.kind {
            E::Index { base, index } => {
                let to = self.storage(base);
                // A write can convey the selector even when the payload is constant.
                if self.effects.dma.enabled
                    && let Some(root) = super::mvs::place(base)
                {
                    self.dma_binding(root.0, index);
                }
                self.flow(index, to, false);
                to
            }
            E::Slice {
                base, start, end, ..
            } => {
                let to = self.storage(base);
                for b in start.iter().chain(end) {
                    if self.effects.dma.enabled
                        && let Some(root) = super::mvs::place(base)
                    {
                        self.dma_binding(root.0, b);
                    }
                    self.flow(b, to, false);
                }
                to
            }
            E::Field {
                base, field_idx, ..
            } => {
                let to = self.storage(base);
                if let Ty::Struct { id, .. } = base.ty.ty {
                    join_space(
                        to,
                        self.p.structs[id.0 as usize].fields[*field_idx].ty.space,
                    )
                } else {
                    to
                }
            }
            _ => e.ty.space,
        }
    }
    pub(super) fn loop_operand(&mut self, id: LocalId, span: Span) {
        if self.local(id).ty.space != Host {
            self.err(
                silex_diag::ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                span,
                "loop contracts require host operands",
            );
        }
    }
    pub(super) fn expression(&mut self, e: &HirExpr, dma: bool) {
        use IntrinsicKind as K;
        if e.ty.space == Enclave
            && matches!(e.kind, E::Binary { .. } | E::If { .. } | E::Match { .. })
        {
            self.effects
                .dma
                .record(self.f.id, e, Destination::Enclave(e.span));
        }
        if self.f.is_kernel {
            if matches!(e.ty.space, Enclave | DmaShared)
                || matches!(
                    e.kind,
                    E::ByteStrLit(_)
                        | E::Slice { .. }
                        | E::StructLit { .. }
                        | E::EnumCtor { .. }
                        | E::ArrayLit(_)
                        | E::ArrayRepeat { .. }
                )
                || matches!(e.kind, E::Const(_)) && !matches!(e.ty.ty, Ty::Prim(_))
                || matches!(e.kind, E::If { .. } | E::Block(_) | E::Match { .. })
                    && matches!(e.ty.ty, Ty::Slice(_) | Ty::MutSlice(_))
                || matches!(&e.kind,E::Call{callee,..} if !matches!(callee,Callee::Intrinsic(K::Numeric(_)|K::GpuThreadIdX|K::GpuBlockIdX|K::GpuGridDimX|K::GpuBlockDimX)))
            {
                self.err(
                    silex_diag::ErrorCode::E0416_KERNEL_FORBIDDEN_OP,
                    e.span,
                    "forbidden kernel operation",
                );
            }
        } else if e.ty.space == Gpu && !(dma && matches!(e.kind, E::Local(_))) {
            self.err(
                silex_diag::ErrorCode::E0415_GPU_HOST_DEREF,
                e.span,
                "CPU code cannot access GPU storage",
            );
        }
        if e.ty.space == DmaShared && !(dma && matches!(e.kind, E::Local(_))) {
            self.err(
                E0414_DMA_DIRECT_ACCESS,
                e.span,
                "DMA storage requires a DMA intrinsic",
            );
        }
        // The join of two read spaces is not a valid write space. Check
        // every branch before the merged view can select a destination.
        if e.ty.ty.has_mut_view(&self.env) || self.env.contains_atomic(&e.ty.ty) {
            let mut arm = |value: &HirExpr| {
                if !value.ty.ty.is_never() {
                    self.flow(value, e.ty.space, true);
                }
            };
            match &e.kind {
                E::If {
                    then_block,
                    else_branch,
                    ..
                } => {
                    if let Some(tail) = &then_block.tail {
                        arm(tail);
                    }
                    if let Some(other) = else_branch {
                        arm(other);
                    }
                }
                E::Match { arms, .. } => {
                    for branch in arms {
                        arm(&branch.body);
                    }
                }
                _ => {}
            }
        }
        match &e.kind {
            E::Slice { is_mut: true, .. } => {
                self.storage(e);
            }
            E::StructLit { id, fields, .. } => {
                for (v, f) in fields.iter().zip(&self.p.structs[id.0 as usize].fields) {
                    self.flow(
                        v,
                        join_space(e.ty.space, f.ty.space),
                        v.ty.ty.has_mut_view(&self.env),
                    );
                }
            }
            E::EnumCtor {
                kind:
                    EnumCtorKind::User {
                        id,
                        variant_idx,
                        type_args,
                    },
                args,
            } => {
                for (v, t) in args
                    .iter()
                    .zip(&self.p.enums[id.0 as usize].variants[*variant_idx].fields)
                {
                    self.flow(
                        v,
                        join_space(
                            e.ty.space,
                            self.env.inherent_space(&t.substitute(type_args)),
                        ),
                        v.ty.ty.has_mut_view(&self.env),
                    );
                }
            }
            E::EnumCtor { args, .. } => {
                for v in args {
                    self.flow(v, e.ty.space, v.ty.ty.has_mut_view(&self.env));
                }
            }
            E::Try(x) => {
                if matches!(x.ty.ty, Ty::Result { .. }) {
                    self.effects
                        .dma
                        .record(self.f.id, x, Destination::Return(self.f.id));
                }
                self.flow(x, self.f.ret.space, false);
            }
            E::Call { callee, args } => {
                self.authority(callee, args, e.span);
                if self.effects.dma.enabled
                    && let Callee::Intrinsic(kind) = callee
                    && (matches!(
                        kind,
                        K::SpscPush | K::AtomicStore(..) | K::AtomicFetchAdd(..) | K::AtomicCas(..)
                    ) || matches!(kind, K::Numeric(op) if op.store()))
                    && let Some(root) = super::mvs::place(&args[0].expr)
                {
                    for a in &args[1..] {
                        self.dma_binding(root.0, &a.expr);
                    }
                }

                for (i, a) in args.iter().enumerate() {
                    let v = &a.expr;
                    if a.is_inout {
                        self.storage(v);
                    }
                    if matches!(callee, Callee::Intrinsic(k) if k.mmio())
                        && !(i == 0
                            && matches!(
                                callee,
                                Callee::Intrinsic(
                                    K::TeeSnpExtendedGuestRequest
                                        | K::TeeSnpGuestRequest
                                        | K::TeeTdxGetQuote
                                )
                            ))
                        && !(i == 1 && matches!(callee, Callee::Intrinsic(K::TeeSnpTakeVmpck)))
                        && v.ty.space != Host
                    {
                        self.d.push(
                            silex_diag::Diagnostic::error(
                                E0401_SPACE_MISMATCH,
                                v.span,
                                "device I/O requires @host operands",
                            )
                            .with_expected_actual("@host", format!("@{}", v.ty.space.as_str())),
                        );
                        continue;
                    }
                    let to = match callee {
                        Callee::ParForChunks(id) if i < 3 => {
                            if i == 2 {
                                let f = &self.p.mono_fns[id.0 as usize];
                                self.effects.dma.record(
                                    self.f.id,
                                    v,
                                    Destination::Local(*id, f.params[0]),
                                );
                                self.effects.dma.record(
                                    self.f.id,
                                    v,
                                    Destination::Local(*id, f.params[1]),
                                );
                            }
                            Host
                        }
                        Callee::ThreadSpawn(_) if i == 0 => Host,
                        Callee::MonoFn(id)
                        | Callee::TeeSmpRun(id)
                        | Callee::ParForChunks(id)
                        | Callee::ThreadSpawn(id) => {
                            // Worker names are absent from HIR. SMP inserts id and
                            // count after the token. Parallel chunks map output 3 to 1.
                            let i = match callee {
                                Callee::TeeSmpRun(_) if i != 0 => i + 2,
                                Callee::ParForChunks(_) => i - 2,
                                Callee::ThreadSpawn(_) => i - 1,
                                _ => i,
                            };
                            let f = &self.p.mono_fns[id.0 as usize];
                            let param = Destination::Local(*id, f.params[i]);
                            self.effects.dma.record(self.f.id, v, param);
                            if self.effects.dma.enabled
                                && (a.is_inout || self.env.contains_atomic(&v.ty.ty))
                                && let Some(root) = super::mvs::place(v)
                            {
                                self.effects
                                    .dma
                                    .edges
                                    .entry(param)
                                    .or_default()
                                    .push(Destination::Local(self.f.id, root.0));
                            }
                            f.locals[f.params[i].0 as usize].ty.space
                        }
                        Callee::ExternFn(id) => {
                            if self.effects.dma.enabled
                                && a.is_inout
                                && let Some(root) = super::mvs::place(v)
                            {
                                for other in args {
                                    self.dma_binding(root.0, &other.expr);
                                }
                            }
                            self.p.extern_fns[id.0 as usize].params[i].ty.space
                        }
                        Callee::Intrinsic(IntrinsicKind::ArenaAlloc) if i == 1 => {
                            args[0].expr.ty.space
                        }
                        Callee::Intrinsic(K::SecureZero) => v.ty.space,
                        Callee::Intrinsic(k) if i == 1 && k.enclave_dst() => Enclave,
                        Callee::Intrinsic(IntrinsicKind::Declassify) => {
                            if i == 0
                                && !(matches!(v.ty.ty, Ty::Prim(_))
                                    || matches!(&v.ty.ty,Ty::Array{elem,..} if matches!(**elem,Ty::Prim(_))))
                            {
                                self.err(
                                    E0412_SPACE_LEAK,
                                    v.span,
                                    "declassify requires a primitive or primitive array",
                                );
                            }
                            continue;
                        }
                        Callee::Intrinsic(K::Numeric(op)) => {
                            if op.store() && i > 0 {
                                args[0].expr.ty.space
                            } else {
                                continue;
                            }
                        }
                        Callee::Intrinsic(K::GpuLaunch(id)) => {
                            if i < 3 {
                                Host
                            } else {
                                let f = &self.p.mono_fns[id.0 as usize];
                                f.locals[f.params[i - 3].0 as usize].ty.space
                            }
                        }
                        Callee::Intrinsic(k @ (K::CopyToGpu | K::CopyFromGpu)) => {
                            if i == 2 {
                                Host
                            } else if i == usize::from(*k == K::CopyToGpu) {
                                Gpu
                            } else if v.ty.space == Enclave {
                                if args[2].expr.ty.ty
                                    != Ty::Cap(crate::types::CapPolicyId::GPU_CONFIDENTIAL)
                                {
                                    self.d.push(
                                        silex_diag::Diagnostic::error(
                                            silex_diag::ErrorCode::E0417_GPU_CONFIDENTIAL_REQUIRED,
                                            e.span,
                                            "enclave transfers require confidential GPU authority",
                                        )
                                        .with_required_capability("Gpu[Confidential] | Declassify"),
                                    );
                                }
                                Enclave
                            } else {
                                Host
                            }
                        }
                        Callee::Intrinsic(
                            K::DmaAtomicLoad(..)
                            | K::DmaAtomicStore(..)
                            | K::DmaAtomicFetchAdd(..)
                            | K::DmaAtomicCas(..)
                            | K::DmaReadPod
                            | K::DmaWritePod
                            | K::DmaRead(_)
                            | K::DmaWrite(_),
                        ) => {
                            if i == 0 {
                                self.flow(v, DmaShared, true);
                                continue;
                            }
                            if matches!(callee, Callee::Intrinsic(K::DmaReadPod | K::DmaWritePod)) {
                                self.flow(v, Host, true);
                                continue;
                            }
                            Host
                        }
                        Callee::Intrinsic(
                            K::TeeSnpExtendedGuestRequest
                            | K::TeeSnpGuestRequest
                            | K::TeeTdxGetQuote,
                        ) => {
                            if i == 0 {
                                self.flow(v, DmaShared, true);
                                continue;
                            }
                            Host
                        }
                        Callee::Intrinsic(IntrinsicKind::CopyFromDma) => {
                            if i == 0 {
                                DmaShared
                            } else if v.ty.space == Enclave {
                                Enclave
                            } else {
                                Host
                            }
                        }
                        Callee::Intrinsic(IntrinsicKind::CopyToDma) => {
                            if i == 0 {
                                Host
                            } else {
                                DmaShared
                            }
                        }
                        Callee::Intrinsic(IntrinsicKind::OverflowingSubU64) if i == 2 => {
                            for input in &args[..2] {
                                self.flow(&input.expr, v.ty.space, false);
                                if let Some(root) = super::mvs::place(v) {
                                    self.dma_binding(root.0, &input.expr);
                                }
                            }
                            continue;
                        }
                        Callee::Intrinsic(K::AtomicNew(..)) => e.ty.space,
                        Callee::Intrinsic(
                            K::AtomicLoad(..)
                            | K::AtomicStore(..)
                            | K::AtomicFetchAdd(..)
                            | K::AtomicCas(..),
                        ) => args[0].expr.ty.space,
                        Callee::ThreadJoin
                        | Callee::Intrinsic(
                            K::Host(_)
                            | K::MmapAsSlice
                            | K::Fs(_)
                            | K::Proc(_)
                            | K::Net(_)
                            | K::TeeSnpTakeVmpck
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
                            | K::TeeTdxGetReport
                            | K::TeeTdcallRtmrExtend
                            | K::PioIn(..)
                            | K::PioOut(..)
                            | K::MmioFence
                            | K::SpscNew
                            | K::SpscSplit
                            | K::SpscPush
                            | K::SpscPop,
                        ) => Host,
                        Callee::Intrinsic(
                            K::CtEq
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
                            | K::DmaFence
                            | K::GpuThreadIdX
                            | K::GpuBlockIdX
                            | K::GpuBlockDimX
                            | K::GpuGridDimX
                            | K::CheckedAdd(..)
                            | K::CheckedSub(..)
                            | K::CheckedMul(..)
                            | K::OverflowingSubU64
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
                            | K::ToLeBytes(..),
                        ) => continue,
                        Callee::PolymorphicFn(_) => {
                            self.err(E0601_ABI_FORBIDDEN_TYPE, e.span, "unresolved callee");
                            continue;
                        }
                    };
                    self.flow(
                        v,
                        to,
                        matches!(callee, Callee::TeeSmpRun(_) | Callee::ParForChunks(_))
                            || a.is_inout
                            || v.ty.ty.has_mut_view(&self.env)
                            || matches!(v.ty.ty, Ty::Arena { .. }),
                    );
                }
            }
            _ => {}
        }
    }
}
