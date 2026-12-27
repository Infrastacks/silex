use super::Context;
use super::linear::{Node, Op};
use crate::hir::{HirBlock, HirCallArg, HirExpr, HirExprKind};
use crate::types::{LocalId, Ty};
use HirExprKind as E;
use silex_diag::ErrorCode::{
    E0203_ALIAS_CONFLICT, E0204_BORROWED_MUTATION, E0207_BORROW_OUTLIVES_ROOT,
};
use silex_diag::Span;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Place(pub LocalId, pub(super) Vec<usize>);
impl Place {
    fn root_index(&self) -> usize {
        let LocalId(index) = self.0;
        index as usize
    }
    pub(super) fn overlaps(&self, b: &Self) -> bool {
        self.0 == b.0 && (self.1.starts_with(&b.1) || b.1.starts_with(&self.1))
    }
    pub(super) fn projected(&self) -> bool {
        !self.1.is_empty()
    }
}
pub(super) fn place(e: &HirExpr) -> Option<Place> {
    match &e.kind {
        E::Local(id) => Some(Place(*id, vec![])),
        E::Sink(x) | E::Slice { base: x, .. } => place(x),
        E::Field {
            base, field_idx, ..
        } => {
            let mut p = place(base)?;
            if p.1.last() != Some(&usize::MAX) {
                p.1.push(*field_idx);
            }
            Some(p)
        }
        E::Index { base, .. } => {
            let mut p = place(base)?;
            if p.1.last() != Some(&usize::MAX) {
                p.1.push(usize::MAX);
            }
            Some(p)
        }
        _ => None,
    }
}
fn is_const_projection(e: &HirExpr) -> bool {
    match &e.kind {
        E::Const(_) => true,
        E::Field { base, .. } | E::Index { base, .. } => is_const_projection(base),
        _ => false,
    }
}

#[derive(Default, Clone)]
pub(super) struct Loan {
    parents: BTreeMap<Place, bool>,
    // A scoped owner can contain both a view and inline array storage.
    // Reborrowing the latter requires the owner itself to stay in scope.
    storage: BTreeSet<LocalId>,
}
fn slices_inline_array(mut e: &HirExpr) -> bool {
    while let E::Slice { base, .. } | E::Sink(base) = &e.kind {
        if matches!(base.ty.ty, Ty::Array { .. } | Ty::ProjectedArray { .. }) {
            return true;
        }
        e = base;
    }
    false
}

impl Loan {
    pub(super) fn roots(&self) -> impl Iterator<Item = LocalId> + '_ {
        self.parents
            .keys()
            .map(|p| p.0)
            .chain(self.storage.iter().copied())
    }

    pub(super) fn borrows_arena(&self, cx: &Context<'_>) -> bool {
        self.parents
            .keys()
            .any(|p| matches!(cx.local(p.0).ty.ty, Ty::Arena { .. }))
    }
    fn add(&mut self, e: &HirExpr, loans: &[Self], cx: &mut Context<'_>) {
        if e.ty.ty.is_never() {
            return;
        }
        match &e.kind {
            E::Call {
                callee: crate::hir::Callee::ThreadSpawn(_),
                args,
            } => {
                for a in &args[1..] {
                    if a.expr.ty.ty.has_view(&cx.env) {
                        self.add(&a.expr, loans, cx);
                    }
                }
            }
            E::Call {
                callee: crate::hir::Callee::Intrinsic(crate::intrinsics::IntrinsicKind::SpscSplit),
                args,
            } => {
                let channel = &args[0].expr;
                let Some(root) = place(channel) else {
                    cx.err(
                        E0207_BORROW_OUTLIVES_ROOT,
                        e.span,
                        "split needs stable channel storage",
                    );
                    return;
                };
                // A projected channel can itself be accessed through a borrowed slice.
                // Preserve its storage and all ancestor loans after the slice's last use.
                let parent = &loans[root.root_index()];
                self.storage.extend(&parent.storage);
                for ancestor in parent.parents.keys() {
                    self.parents.insert(ancestor.clone(), true);
                }
                if !matches!(cx.local(root.0).ty.ty, Ty::MutSlice(_)) {
                    self.storage.insert(root.0);
                }
                self.parents.insert(root, true);
            }
            E::Call {
                callee: crate::hir::Callee::Intrinsic(crate::intrinsics::IntrinsicKind::MmapAsSlice),
                args,
            } => {
                if let Some(root) = place(&args[0].expr) {
                    let parent = &loans[root.root_index()];
                    self.storage.extend(&parent.storage);
                    for (p, w) in &parent.parents {
                        *self.parents.entry(p.clone()).or_default() |= *w;
                    }
                    self.parents.entry(root).or_default();
                } else {
                    cx.err(
                        E0207_BORROW_OUTLIVES_ROOT,
                        e.span,
                        "snapshot view needs a stable owner",
                    );
                }
            }
            E::Call {
                callee: crate::hir::Callee::Intrinsic(crate::intrinsics::IntrinsicKind::ArenaAlloc),
                args,
            } => {
                if let Some(root) = place(&args[0].expr) {
                    self.parents.insert(root, true);
                }
            }
            E::Try(x) => self.add(x, loans, cx),
            E::StructLit { fields: args, .. } | E::EnumCtor { args, .. } => {
                for arg in args {
                    if arg.ty.ty.has_view(&cx.env) {
                        self.add(arg, loans, cx);
                    }
                }
            }
            E::Block(b) => self.block(b, loans, cx),
            E::If {
                then_block,
                else_branch,
                ..
            } => {
                self.block(then_block, loans, cx);
                if let Some(x) = else_branch {
                    self.add(x, loans, cx);
                }
            }
            E::Match { arms, .. } => {
                for arm in arms {
                    self.add(&arm.body, loans, cx);
                }
            }
            E::ByteStrLit(_) if matches!(e.ty.ty, Ty::Slice(_)) => {}
            E::Slice { base, .. } if is_const_projection(base) => {}
            E::Slice { base, .. }
                if matches!(base.ty.ty, Ty::Slice(_) | Ty::MutSlice(_))
                    && place(base).is_none() =>
            {
                self.add(base, loans, cx);
            }
            E::Loop { body } if !crate::check::block_contains_break(body) => {}
            _ => {
                let Some(p) = place(e) else {
                    cx.err(
                        E0207_BORROW_OUTLIVES_ROOT,
                        e.span,
                        "view has no stable backing place",
                    );
                    return;
                };
                let parent = &loans[p.root_index()];
                self.storage.extend(&parent.storage);
                if slices_inline_array(e) {
                    self.storage.insert(p.0);
                }
                let exclusive =
                    e.ty.ty.has_mut_view(&cx.env) || cx.local(p.0).ty.ty.has_mut_view(&cx.env);
                for (ancestor, write) in &parent.parents {
                    *self.parents.entry(ancestor.clone()).or_default() |= *write;
                }
                *self.parents.entry(p).or_default() |= exclusive;
            }
        }
    }
    fn block(&mut self, b: &HirBlock, loans: &[Self], cx: &mut Context<'_>) {
        if let Some(t) = &b.tail {
            self.add(t, loans, cx);
        }
    }
    pub(super) fn bind(id: LocalId, e: &HirExpr, loans: &mut [Self], cx: &mut Context<'_>) {
        if !cx.local(id).ty.ty.has_view(&cx.env) {
            return;
        }
        loans[id.0 as usize] = Self::source(e, loans, cx);
    }
    pub(super) fn source(e: &HirExpr, loans: &[Self], cx: &mut Context<'_>) -> Self {
        let mut loan = Self::default();
        loan.add(e, loans, cx);
        if loan.storage.iter().any(|id| !cx.scope.contains(id))
            || loan
                .parents
                .keys()
                .any(|p| !cx.scope.contains(&p.0) && !cx.local(p.0).ty.ty.has_view(&cx.env))
        {
            cx.err(
                E0207_BORROW_OUTLIVES_ROOT,
                e.span,
                "view escapes its backing storage",
            );
        }
        loan
    }
}
// Only a plain primitive load ends before the call. Never discard the
// accesses of nested calls, moves, index expressions or device arguments.
fn scalar_snapshot(arg: &HirCallArg) -> bool {
    let mut e = &arg.expr;
    if arg.mode != silex_ast::ParamMode::Copy
        || !matches!(e.ty.ty, Ty::Prim(_))
        || e.ty.space == silex_ast::MemorySpace::Gpu
    {
        return false;
    }
    while let E::Field { base, .. } = &e.kind {
        e = base;
    }
    matches!(e.kind, E::Local(_))
}

fn exclusive_arg(arg: &HirCallArg, access: &Place) -> bool {
    arg.mode == silex_ast::ParamMode::Inout && place(&arg.expr).as_ref() == Some(access)
}

pub(super) fn aliases(
    cx: &mut Context<'_>,
    loans: &[Loan],
    args: &[Vec<(Place, bool)>],
    params: &[HirCallArg],
    s: Span,
    launch: bool,
) {
    for (i, arg) in args.iter().enumerate() {
        for (a, x) in arg {
            for (j, (b, y)) in args[..i]
                .iter()
                .enumerate()
                .flat_map(|(j, uses)| uses.iter().map(move |u| (j, u)))
            {
                if !launch
                    && match (*x, *y) {
                        (false, true) => {
                            exclusive_arg(&params[j], b) && scalar_snapshot(&params[i])
                        }
                        (true, false) => {
                            exclusive_arg(&params[i], a) && scalar_snapshot(&params[j])
                        }
                        _ => false,
                    }
                {
                    continue;
                }
                if a.0 == b.0
                    && matches!(
                        cx.local(a.0).ty.ty,
                        Ty::Spsc(crate::types::SpscRole::Split, ..)
                    )
                    && matches!((a.1.as_slice(), b.1.as_slice()), ([0], [1]) | ([1], [0]))
                {
                    continue;
                }
                if (*x || *y)
                    && (a.overlaps(b)
                        || loans[a.root_index()].parents.keys().any(|p| p.overlaps(b))
                        || loans[b.root_index()].parents.keys().any(|p| p.overlaps(a))
                        || loans[a.root_index()].parents.keys().any(|pa| {
                            loans[b.root_index()]
                                .parents
                                .keys()
                                .any(|pb| pa.overlaps(pb))
                        }))
                {
                    cx.err(
                        if launch {
                            silex_diag::ErrorCode::E0218_ALIAS_CONFLICT
                        } else {
                            E0203_ALIAS_CONFLICT
                        },
                        s,
                        "overlapping call arguments",
                    );
                    return;
                }
            }
        }
    }
}
// Use forward ownership even on paths with no future syntactic join.
pub(super) fn check_owned_threads(
    cx: &mut Context<'_>,
    loans: &[Loan],
    owned: &BTreeSet<LocalId>,
    place: &Place,
    span: Span,
) {
    if owned.iter().any(|id| {
        matches!(cx.local(*id).ty.ty, Ty::ThreadHandle(_))
            && loans[id.0 as usize]
                .parents
                .keys()
                .any(|q| q.overlaps(place))
    }) {
        cx.err(
            E0204_BORROWED_MUTATION,
            span,
            "channel borrowed by an unjoined worker",
        );
    }
}
// Backward may-liveness. Definitions kill a loan, including on loop back-edges.
pub(super) fn check(cx: &mut Context<'_>, nodes: &[Node], loans: &[Loan]) {
    let mut live = vec![BTreeSet::new(); nodes.len()];
    loop {
        let mut changed = false;
        for (i, n) in nodes.iter().enumerate().rev() {
            let mut input: BTreeSet<_> = n
                .next
                .iter()
                .flat_map(|j| live[*j].iter().copied())
                .collect();
            match &n.op {
                Op::Bind(id, _) | Op::End(id) => {
                    input.remove(id);
                }
                Op::Use(p, _) => {
                    input.insert(p.0);
                }
                _ => {}
            }
            if live[i] != input {
                changed = true;
                live[i] = input;
            }
        }
        if !changed {
            break;
        }
    }
    for (i, n) in nodes.iter().enumerate() {
        if let Op::Use(p, mode) = &n.op {
            for id in &live[i] {
                let loan = &loans[id.0 as usize];
                if loan
                    .parents
                    .iter()
                    .any(|(q, exclusive)| (*exclusive || !mode.shared()) && q.overlaps(p))
                {
                    cx.err(
                        E0204_BORROWED_MUTATION,
                        n.span,
                        "access conflicts with a live view",
                    );
                    break;
                }
            }
        }
    }
}
