#![forbid(unsafe_code)]
//! Path-sensitive verification of monomorphized functions.
//! Each binding maps to an immutable solver node. Rebinding replaces the
//! mapping, so saved limits and copies still denote the pre-write value.
mod loops;
mod ranges;
pub use ranges::ForallProof;
mod solver;
mod writes;
use silex_ast::{BinOp, ParamMode, UnOp};
use silex_diag::{DiagBag, Diagnostic, ErrorCode, Span};
use silex_typeck::{hir::Contracts, types::StructId};
use silex_typeck::{
    hir::{
        Callee, ContractTerm, HirBlock, HirExpr, HirExprKind as E, HirPatternKind,
        HirStmtKind as S, MonoFn, TypedProgram,
    },
    types::{ConstVal, LocalId, MonoFnId, Ty, int_literal_fits},
};
use solver::{Answer, Id, Solver, WORD, domain};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};
use writes::Writes;

// Snapshots share lazy reads. A write always creates a new map along
// the entire path, so copies and old(...) retain their original fields.
#[derive(Clone)]
struct Value {
    view: Option<ranges::View>,
    id: Id,
    fields: Option<Rc<RefCell<BTreeMap<usize, Value>>>>,
}
impl From<Id> for Value {
    fn from(id: Id) -> Self {
        Self {
            id,
            fields: None,
            view: None,
        }
    }
}
impl Value {
    fn record(id: Id, fields: BTreeMap<usize, Value>) -> Self {
        Self {
            id,
            view: None,
            fields: Some(Rc::new(RefCell::new(fields))),
        }
    }
}

type Fields = BTreeSet<(StructId, usize)>;
fn tracked_fields(p: &TypedProgram, f: &MonoFn) -> Fields {
    fn collect(term: &ContractTerm, fields: &mut Fields) {
        match term {
            ContractTerm::Forall {
                target, start, end, ..
            } => {
                for x in [target, start, end] {
                    collect(x, fields);
                }
            }
            ContractTerm::Field(base, id, index, _) => {
                fields.insert((*id, *index));
                collect(base, fields);
            }
            ContractTerm::Old(x) | ContractTerm::Unary(_, x, _) => collect(x, fields),
            ContractTerm::Binary(_, x, y, _) => {
                collect(x, fields);
                collect(y, fields);
            }
            _ => (),
        }
    }
    let mut fields = Fields::new();
    let mut add = |c: &Contracts| {
        for (t, _) in c.requires.iter().chain(&c.ensures).chain(&c.decreases) {
            collect(t, &mut fields);
        }
    };
    add(&f.contracts);
    let mut seen = BTreeSet::new();
    f.body.visit(&mut |e| match &e.kind {
        E::Call {
            callee: Callee::MonoFn(id),
            ..
        } if seen.insert((false, id.0)) => add(&p.mono_fns[id.0 as usize].contracts),
        E::Call {
            callee: Callee::ExternFn(id),
            ..
        } if seen.insert((true, id.0)) => add(&p.extern_fns[id.0 as usize].contracts),
        _ => (),
    });
    f.body.visit(&mut |e| {
        if let E::While {
            decreases: Some((term, _)),
            ..
        } = &e.kind
        {
            collect(term, &mut fields);
        }
        if let E::While { invariants, .. } | E::ForRange { invariants, .. } = &e.kind {
            for (term, _) in invariants {
                collect(term, &mut fields);
            }
        }
    });
    fields
}

type Key = (MonoFnId, u32, u32, u32);
fn key(id: MonoFnId, s: Span) -> Key {
    (id, s.file.0, s.start, s.end)
}
#[derive(Debug, Clone, Copy)]
pub enum LoopProofKind {
    DescentProven,
    BoundedRange,
}
#[derive(Debug, Clone, Copy)]
pub struct LoopProof {
    pub span: Span,
    pub kind: LoopProofKind,
}
/// Borrow the checked program for the lifetime of the proof. Even identical
/// source locations in expanded code require the very same expression.
#[derive(Debug)]
pub struct RefinementProofs<'a> {
    program: &'a TypedProgram,
    recursion: BTreeSet<MonoFnId>,
    forall: BTreeMap<MonoFnId, Vec<ForallProof>>,
    loops: BTreeMap<MonoFnId, Vec<LoopProof>>,
    sites: BTreeMap<Key, &'a HirExpr>,
    windows: BTreeMap<Key, (&'a HirExpr, &'a HirExpr, u8)>,
    arithmetic: BTreeMap<Key, (&'a HirExpr, &'a HirExpr)>,
}
impl RefinementProofs<'_> {
    pub fn recursion_descent_proven(&self, id: MonoFnId) -> bool {
        self.recursion.contains(&id)
    }
    pub fn forall_proofs(&self, id: MonoFnId) -> &[ForallProof] {
        self.forall.get(&id).map_or(&[], Vec::as_slice)
    }
    pub fn loop_proofs(&self, id: MonoFnId) -> &[LoopProof] {
        self.loops.get(&id).map_or(&[], Vec::as_slice)
    }
    pub fn elidable(&self, p: &TypedProgram, id: MonoFnId, e: &HirExpr) -> bool {
        std::ptr::eq(p, self.program)
            && self
                .sites
                .get(&key(id, e.span))
                .is_some_and(|x| std::ptr::eq(*x, e))
    }
    pub fn nonwrapping_arithmetic(
        &self,
        p: &TypedProgram,
        id: MonoFnId,
        lhs: &HirExpr,
        rhs: &HirExpr,
    ) -> bool {
        std::ptr::eq(p, self.program)
            && self
                .arithmetic
                .get(&key(id, rhs.span))
                .is_some_and(|&(a, b)| std::ptr::eq(a, lhs) && std::ptr::eq(b, rhs))
    }
    pub fn window_elidable(
        &self,
        p: &TypedProgram,
        id: MonoFnId,
        slice: &HirExpr,
        index: &HirExpr,
        width: u8,
    ) -> bool {
        std::ptr::eq(p, self.program)
            && self
                .windows
                .get(&key(id, index.span))
                .is_some_and(|&(s, i, w)| {
                    std::ptr::eq(s, slice) && std::ptr::eq(i, index) && width == w
                })
    }
    pub fn program(&self) -> &TypedProgram {
        self.program
    }
    pub fn count(&self) -> usize {
        self.sites.len() + self.windows.len()
    }
}
// Use resolved edges, including calls in unreachable branches. Const expansion
// creates distinct FnIds but preserves the original declaration span.
fn check_recursion_edges(p: &TypedProgram, d: &mut DiagBag) {
    if !p.mono_fns.iter().any(|f| f.contracts.decreases.is_some()) {
        return;
    }
    let edges: Vec<_> = p
        .mono_fns
        .iter()
        .map(|f| {
            let mut calls = Vec::new();
            f.body.visit(&mut |e| {
                if let E::Call { callee, .. } = &e.kind {
                    match callee {
                        Callee::ThreadSpawn(id) if *id == f.id => calls.push(None),
                        Callee::MonoFn(id)
                        | Callee::TeeSmpRun(id)
                        | Callee::ParForChunks(id)
                        | Callee::ThreadSpawn(id)
                        | Callee::Intrinsic(silex_typeck::intrinsics::IntrinsicKind::GpuLaunch(
                            id,
                        )) => calls.push(Some(*id)),
                        // External code can call back through an exported entry point.
                        Callee::PolymorphicFn(_) | Callee::ExternFn(_) => calls.push(None),
                        Callee::ThreadJoin | Callee::Intrinsic(_) => (),
                    }
                }
            });
            calls
        })
        .collect();
    for f in &p.mono_fns {
        let Some((_, span)) = &f.contracts.decreases else {
            continue;
        };
        let mut pending = vec![f.id];
        let mut seen = BTreeSet::new();
        let mut unsupported = false;
        while let Some(id) = pending.pop() {
            if !seen.insert(id) {
                continue;
            }
            for edge in &edges[id.0 as usize] {
                let Some(to) = *edge else {
                    unsupported = true;
                    continue;
                };
                let target = &p.mono_fns[to.0 as usize];
                if to == f.id && id == f.id {
                    continue;
                }
                if target.origin_fn == f.origin_fn || target.span == f.span {
                    unsupported = true;
                } else {
                    pending.push(to);
                }
            }
        }
        if unsupported {
            d.push(Diagnostic::error(
                ErrorCode::E0708_UNSUPPORTED_RECURSION_DESCENT,
                *span,
                "decreases requires direct recursion on the same function instance",
            ));
        }
    }
}
pub fn verify_program<'a>(p: &'a TypedProgram, d: &mut DiagBag) -> Option<RefinementProofs<'a>> {
    verify_program_with_budget(p, d, 200_000)
}
pub fn verify_program_with_budget<'a>(
    p: &'a TypedProgram,
    d: &mut DiagBag,
    steps: usize,
) -> Option<RefinementProofs<'a>> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn_scoped(scope, || verify_program_with_budget_inner(p, d, steps))
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
    })
    .unwrap_or_else(|_| {
        d.push(Diagnostic::error(
            ErrorCode::E0113_NESTING_LIMIT_EXCEEDED,
            Span::dummy(),
            "could not reserve bounded refinement stack",
        ));
        None
    })
}

fn verify_program_with_budget_inner<'a>(
    p: &'a TypedProgram,
    d: &mut DiagBag,
    steps: usize,
) -> Option<RefinementProofs<'a>> {
    if d.has_errors() {
        return None;
    }
    if !p.valid_target()
        || p.initializers
            .as_ref()
            .is_some_and(|q| q.target_layout != p.target_layout)
    {
        d.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            "invalid refinement target layout",
        ));
        return None;
    }
    if let Some(f) = p.mono_fns.iter().find(|f| !f.within_depth_limit()) {
        d.push(Diagnostic::error(
            ErrorCode::E0113_NESTING_LIMIT_EXCEEDED,
            f.span,
            "refinement depth exceeds 128",
        ));
        return None;
    }
    if let Some(initializers) = &p.initializers {
        verify_program_with_budget_inner(initializers, d, steps)?;
    }
    check_recursion_edges(p, d);
    if d.has_errors() {
        return None;
    }
    let mut proofs = RefinementProofs {
        recursion: BTreeSet::new(),
        program: p,
        sites: BTreeMap::new(),
        windows: BTreeMap::new(),
        arithmetic: BTreeMap::new(),
        forall: BTreeMap::new(),
        loops: BTreeMap::new(),
    };
    for f in &p.mono_fns {
        // Purity is a structural restriction, including in unreachable code.
        f.body.visit(&mut |e| {
            if let E::While {
                cond,
                invariants,
                decreases,
                ..
            } = &e.kind
                && (!invariants.is_empty() || decreases.is_some())
            {
                let mut header = Writes::default();
                header.expr(cond);
                if header.impure || !header.ids.is_empty() {
                    d.push(Diagnostic::error(
                        ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                        cond.span,
                        "loop contract requires a pure loop condition",
                    ));
                }
            }
        });
        let mut cx = Verifier {
            serial: 0,
            p,
            f,
            d,
            proofs: &mut proofs,
            solver: Solver::new(steps),
            tracked: tracked_fields(p, f),
            entry: vec![],
            entry_measure: None,
            state: State::default(),
            loops: Vec::new(),
            subject: None,
            opaque: std::collections::BTreeSet::new(),
            poisoned: matches!(f.ret.ty, Ty::Error),
        };
        for l in &f.locals {
            let x = cx.unknown(&l.ty.ty, &l.name);
            cx.state.locals.push(x);
        }
        for &id in &f.params {
            cx.bind_view(id, None);
            cx.state.bound.insert(id);
            let l = &f.locals[id.0 as usize];
            cx.assume(l.refinement.as_ref(), cx.local(id).id);
        }
        let entry: Vec<_> = f.params.iter().map(|&id| cx.local(id)).collect();
        cx.clauses(&f.contracts.requires, &entry, &[], None, None);
        if let Some((_, span)) = f.contracts.requires.first() {
            let impossible =
                cx.solver.vacuity(&cx.state.facts) == solver::Vacuity::ProvedContradiction;
            cx.d.record_requires(*span, impossible);
        }
        cx.capture_old(&f.contracts, &entry);
        cx.entry_measure = f
            .contracts
            .decreases
            .as_ref()
            .map(|(t, _)| cx.measure(t, &entry));
        cx.entry = entry;
        let result = cx.block_with_exit(&f.body, !f.contracts.ensures.is_empty());
        if !cx.state.dead && !f.body.ty.ty.is_never() {
            cx.require(
                f.refinement.as_ref(),
                result.id,
                f.body.tail.as_ref().map_or(f.span, |e| e.span),
            );
        }
        if cx.poisoned {
            return None;
        }
    }
    (!d.has_errors()).then_some(proofs)
}
#[derive(Default, Clone)]
struct State {
    mem: ranges::Memory,
    bound: std::collections::BTreeSet<LocalId>,
    locals: Vec<Value>,
    facts: Vec<(Id, bool)>,
    dead: bool,
}
type Clauses<'a> = &'a [(ContractTerm, Span)];
type Limits = (LocalId, Id, Id);
struct LoopContext<'a> {
    invariants: Clauses<'a>,
    decreases: Option<(&'a ContractTerm, Span, solver::Measure)>,
    limits: Option<Limits>,
    breaks: Vec<State>,
}
struct Verifier<'a, 'b> {
    serial: u64,
    loops: Vec<LoopContext<'a>>,
    p: &'a TypedProgram,
    f: &'a MonoFn,
    d: &'b mut DiagBag,
    proofs: &'b mut RefinementProofs<'a>,
    solver: Solver,
    tracked: Fields,
    entry: Vec<Value>,
    entry_measure: Option<solver::Measure>,
    state: State,
    subject: Option<Id>,
    opaque: std::collections::BTreeSet<Id>,
    poisoned: bool,
}
impl<'a> Verifier<'a, '_> {
    fn fresh(&mut self, t: &Ty, name: &str) -> Id {
        self.poisoned |= matches!(t, Ty::Error);
        if let Ty::Array { len, .. } = t {
            return self.solver.lit(i128::from(*len));
        }
        let label = if matches!(t, Ty::Slice(_) | Ty::MutSlice(_)) {
            format!("{name}.len")
        } else {
            name.to_owned()
        };
        self.solver.var(label, domain(t, self.p.target_layout))
    }
    fn unknown(&mut self, t: &Ty, name: &str) -> Value {
        let id = self.fresh(t, name);
        if matches!(t, Ty::Struct { .. }) {
            Value::record(id, BTreeMap::new())
        } else {
            id.into()
        }
    }
    // E0206 prevents replacement of scoped values and slice descriptors.
    // Only carry these immutable lengths through a call or control-flow havoc.
    fn refreshed(&mut self, t: &Ty, name: &str, previous: &Value) -> Value {
        let Ty::Struct { id, args } = t else {
            return self.unknown(t, name);
        };
        let def = &self.p.structs[id.0 as usize];
        let mut map = BTreeMap::new();
        if def.is_scoped {
            let indices: Vec<_> = self
                .tracked
                .range((*id, 0)..=(*id, usize::MAX))
                .map(|x| x.1)
                .collect();
            for index in indices {
                let field = def.fields[index].ty.ty.substitute(args);
                if matches!(field, Ty::Slice(_) | Ty::MutSlice(_)) {
                    map.insert(index, self.project(previous, *id, index, &field));
                }
            }
        }
        Value::record(self.fresh(t, name), map)
    }
    fn local(&self, id: LocalId) -> Value {
        let mut v = self.state.locals[id.0 as usize].clone();
        v.view = self.state.mem.views.get(&id).cloned();
        v
    }
    fn project(&mut self, base: &Value, id: StructId, index: usize, t: &Ty) -> Value {
        let name = &self.p.structs[id.0 as usize].fields[index].name;
        if self.tracked.contains(&(id, index))
            && let Some(fields) = &base.fields
        {
            return fields
                .borrow_mut()
                .entry(index)
                .or_insert_with(|| self.unknown(t, name))
                .clone();
        }
        self.unknown(t, name)
    }
    fn place(&mut self, e: &HirExpr) -> Option<Value> {
        match &e.kind {
            E::Local(id) => Some(self.local(*id)),
            E::Field {
                base, field_idx, ..
            } => {
                let Ty::Struct { id, .. } = base.ty.ty else {
                    return None;
                };
                let parent = self.place(base)?;
                Some(self.project(&parent, id, *field_idx, &e.ty.ty))
            }
            _ => None,
        }
    }
    fn write(&mut self, e: &HirExpr, v: Value, span: Span) {
        if let E::Local(id) = e.kind {
            self.assign(id, v, span);
            return;
        }
        self.require(self.field(e), v.id, span);
        if let E::Field {
            base, field_idx, ..
        } = &e.kind
            && let Some(parent) = self.place(base)
        {
            let mut fields = parent
                .fields
                .map(|m| m.borrow().clone())
                .unwrap_or_default();
            if let Ty::Struct { id, .. } = base.ty.ty
                && self.tracked.contains(&(id, *field_idx))
            {
                fields.insert(*field_idx, v);
            }
            let next = Value::record(self.fresh(&base.ty.ty, "updated"), fields);
            self.write(base, next, span);
        }
    }
    fn operand(&mut self, term: &ContractTerm, args: &[Value], result: Option<&Value>) -> Value {
        match term {
            ContractTerm::Local(id) => self.local(*id),
            ContractTerm::Param(i) => args
                .get(*i)
                .cloned()
                .unwrap_or_else(|| self.poison().into()),
            ContractTerm::Result => result.cloned().unwrap_or_else(|| self.poison().into()),
            ContractTerm::Field(base, id, index, t) => {
                let v = self.operand(base, args, result);
                self.project(&v, *id, *index, t)
            }
            _ => self.poison().into(),
        }
    }
    // Materialize only referenced entry fields before a sibling write can
    // fork their containing record. No postcondition is assumed here.
    fn capture_old(&mut self, c: &Contracts, args: &[Value]) {
        let mut pending: Vec<_> = c.ensures.iter().map(|(t, _)| t).collect();
        while let Some(term) = pending.pop() {
            match term {
                ContractTerm::Old(place) => {
                    self.operand(place, args, None);
                }
                ContractTerm::Unary(_, x, _) => pending.push(x),
                ContractTerm::Binary(_, x, y, _) => pending.extend([x.as_ref(), y.as_ref()]),
                _ => (),
            }
        }
    }
    fn contract(
        &mut self,
        term: &ContractTerm,
        args: &[Value],
        old: &[Value],
        result: Option<&Value>,
    ) -> Id {
        match term {
            ContractTerm::Old(x) => self.operand(x, old, None).id,
            ContractTerm::Local(_)
            | ContractTerm::Param(_)
            | ContractTerm::Result
            | ContractTerm::Field(..) => self.operand(term, args, result).id,
            ContractTerm::Forall { .. } | ContractTerm::AssociatedConst { .. } => self.poison(),
            ContractTerm::Literal(n) => self.solver.lit(*n),
            ContractTerm::Unary(op, v, t) => {
                let x = self.contract(v, args, old, result);
                let zero = self.solver.lit(0);
                let width = domain(t, self.p.target_layout);
                match op {
                    UnOp::Neg => self.solver.op("-", zero, x, width),
                    UnOp::Not if t.is_bool() => self.solver.test("==", x, zero),
                    UnOp::Not => {
                        let mask = self.solver.lit(-1);
                        self.solver.op("^", x, mask, width)
                    }
                }
            }
            ContractTerm::Binary(op, a, b, ty) => {
                let x = self.contract(a, args, old, result);
                let y = self.contract(b, args, old, result);
                self.solver
                    .op(op.as_str(), x, y, domain(ty, self.p.target_layout))
            }
        }
    }
    fn clauses(
        &mut self,
        clauses: &[(ContractTerm, Span)],
        args: &[Value],
        old: &[Value],
        result: Option<&Value>,
        proof_site: Option<Span>,
    ) {
        if self.state.dead {
            return;
        }
        for (term, span) in ranges::parts(clauses) {
            if matches!(term, ContractTerm::Forall { .. }) {
                let kind = if result.is_some() {
                    "ensures"
                } else if args.is_empty() {
                    "header"
                } else {
                    "requires"
                };
                self.range_clause(
                    term,
                    args,
                    kind,
                    proof_site.map(|s| (s, ErrorCode::E0702_REFINEMENT_UNPROVEN)),
                );
                continue;
            }
            let goal = self.contract(term, args, old, result);
            if let Some(site) = proof_site {
                let answer = self.solver.contract_query(&self.state.facts, goal);
                self.report(answer, site, span, None);
            } else {
                self.state.facts.push((goal, true));
            }
        }
    }
    fn exit(&mut self, result: &Value, span: Span) {
        if !self.f.contracts.ensures.is_empty() {
            let entry = std::mem::take(&mut self.entry);
            let post: Vec<_> = self.f.params.iter().map(|&id| self.local(id)).collect();
            self.clauses(
                &self.f.contracts.ensures,
                &post,
                &entry,
                Some(result),
                Some(span),
            );
            self.entry = entry;
        }
    }
    fn predicate(&mut self, e: &'a HirExpr, v: Id) -> Id {
        self.subject = Some(v);
        let id = self.expr(e);
        self.subject = None;
        id
    }
    fn assume(&mut self, pred: Option<&'a HirExpr>, v: Id) {
        if let Some(p) = pred {
            let id = self.predicate(p, v);
            self.state.facts.push((id, true));
        }
    }
    fn require(&mut self, pred: Option<&'a HirExpr>, v: Id, span: Span) {
        let Some(p) = pred else { return };
        if self.state.dead {
            return;
        }
        let goal = self.predicate(p, v);
        let answer = self.solver.query(&self.state.facts, goal, true);
        self.report(answer, span, p.span, Some(v));
    }
    fn report(
        &mut self,
        answer: solver::Checked<Answer>,
        span: Span,
        predicate: Span,
        subject: Option<Id>,
    ) {
        let mut diag = match answer {
            Ok(Answer::Proven) => return,
            Err(_) => Diagnostic::error(
                ErrorCode::E0701_REFINEMENT_TIMEOUT,
                span,
                "refinement verification budget exhausted",
            ),
            Ok(Answer::InvalidShift(bindings)) => {
                let mut diag = Diagnostic::error(
                    ErrorCode::E0702_REFINEMENT_UNPROVEN,
                    span,
                    "shift amount may be negative or exceed the permitted range",
                );
                diag.obligation.counterexample = Some(bindings);
                diag
            }
            Ok(answer) => {
                let mut diag = Diagnostic::error(
                    ErrorCode::E0702_REFINEMENT_UNPROVEN,
                    span,
                    "value may violate the refinement",
                );
                if let Answer::Model(mut bindings) = answer {
                    if bindings.is_empty()
                        && let Some(value) = subject.and_then(|v| self.solver.value(v))
                    {
                        bindings.push(silex_diag::CounterexampleBinding {
                            name: "self".into(),
                            value,
                        });
                    }
                    diag.obligation.counterexample = Some(bindings);
                }
                diag
            }
        };
        diag = diag.with_label(predicate, "required predicate");
        self.d.push(diag);
    }
    fn bounds(&mut self, e: &'a HirExpr, goal: Id) {
        if !self.poisoned
            && matches!(
                self.solver.query(&self.state.facts, goal, false),
                Ok(Answer::Proven)
            )
        {
            self.proofs.sites.insert(key(self.f.id, e.span), e);
        }
    }
    fn havoc(&mut self, id: LocalId) {
        let l = &self.f.locals[id.0 as usize];
        let v = self.refreshed(&l.ty.ty, &l.name, &self.local(id));
        self.state.locals[id.0 as usize] = v.clone();
        if self.state.bound.contains(&id) {
            self.assume(l.refinement.as_ref(), v.id);
        }
    }
    fn field(&self, e: &HirExpr) -> Option<&'a HirExpr> {
        if let E::Field {
            base, field_idx, ..
        } = &e.kind
            && let Ty::Struct { id, .. } = base.ty.ty
        {
            self.p.structs[id.0 as usize].fields[*field_idx]
                .refinement
                .as_ref()
        } else {
            None
        }
    }
    fn assign(&mut self, id: LocalId, v: Value, s: Span) {
        self.require(self.f.locals[id.0 as usize].refinement.as_ref(), v.id, s);
        self.state.locals[id.0 as usize] = v;
        self.state.bound.insert(id);
    }
    fn block(&mut self, b: &'a HirBlock) -> Id {
        self.block_with_exit(b, false).id
    }
    fn block_with_exit(&mut self, b: &'a HirBlock, at_exit: bool) -> Value {
        self.poisoned |= matches!(b.ty.ty, Ty::Error);
        for stmt in &b.stmts {
            if self.state.dead {
                break;
            }
            match &stmt.kind {
                S::Let { pattern, init } => {
                    let v = self.value(init);
                    if let HirPatternKind::Binding(id) = pattern.kind {
                        self.bind_view(id, Some(init));
                        self.assign(id, v, init.span);
                    }
                }
                S::Var { local, init } => {
                    let l = &self.f.locals[local.0 as usize];
                    // Shared arrays have a Unit placeholder, not a value initializer.
                    let v = if l.gpu_shared {
                        self.unknown(&l.ty.ty, &l.name)
                    } else {
                        self.value(init)
                    };
                    self.bind_view(*local, Some(init));
                    self.assign(*local, v, init.span);
                }
                S::Assign { target, value } => {
                    if let E::Index { base, index } = &target.kind {
                        let n = self.expr(base);
                        let i = self.expr(index);
                        let goal = self.solver.test("<", i, n);
                        self.bounds(target, goal);
                        let v = self.expr(value);
                        let store = self.view(base).map(|view| (view, i, v));
                        self.invalidate(writes::storage(base), store.as_ref());
                    } else {
                        self.expr(target);
                        let v = self.value(value);
                        if writes::aggregate(target) {
                            self.invalidate(writes::storage(target), None);
                        }
                        self.write(target, v, value.span);
                    }
                }
                S::Expr(e) => {
                    self.expr(e);
                }
                S::Return(val) => {
                    if let Some(e) = val {
                        let v = self.expr_with_exit(e, !self.f.contracts.ensures.is_empty());
                        self.require(self.f.refinement.as_ref(), v.id, e.span);
                    } else {
                        let unit: Value = self.solver.lit(0).into();
                        self.exit(&unit, stmt.span);
                    }
                    self.state.dead = true;
                }
                S::Break => {
                    if let Some(cx) = self.loops.last_mut() {
                        cx.breaks.push(self.state.clone());
                    }
                    self.state.dead = true;
                }
                S::Continue => {
                    self.preserve(stmt.span);
                    self.state.dead = true;
                }
            }
        }
        if !self.state.dead
            && let Some(e) = &b.tail
        {
            return self.expr_with_exit(e, at_exit);
        }
        let unit: Value = self.solver.lit(0).into();
        if at_exit && !self.state.dead && !b.ty.ty.is_never() {
            self.exit(&unit, b.span);
        }
        unit
    }
    fn join(&mut self, base: State, left: State) {
        let right = std::mem::take(&mut self.state);
        self.join_paths(base, vec![left, right]);
    }
    fn poison(&mut self) -> Id {
        self.poisoned = true;
        self.solver.var("invalid expression".into(), WORD)
    }
    fn literal(&mut self, v: u128, neg: bool, ty: &Ty) -> Id {
        if !ty
            .as_int()
            .is_some_and(|t| int_literal_fits(v, neg, t, self.p.target_layout))
        {
            return self.poison();
        }
        let Ok(magnitude) = u64::try_from(v) else {
            return self.poison();
        };
        let x = i128::from(magnitude);
        self.solver.lit(if neg { -x } else { x })
    }
    fn expr(&mut self, e: &'a HirExpr) -> Id {
        self.value(e).id
    }
    fn value(&mut self, e: &'a HirExpr) -> Value {
        self.expr_with_exit(e, false)
    }
    // Check postconditions before the join discards branch-local call facts.
    fn expr_with_exit(&mut self, expr_node: &'a HirExpr, at_exit: bool) -> Value {
        if self.state.dead {
            return self.solver.lit(0).into();
        }
        let ty = &expr_node.ty.ty;
        if matches!(ty, Ty::Error) {
            return self.poison().into();
        }
        let value: Value = match &expr_node.kind {
            E::IntLit {
                value, negative, ..
            } => self.literal(*value, *negative, ty).into(),
            E::BoolLit(b) => self.solver.lit(i128::from(*b)).into(),
            E::ByteLit(b) => self.solver.lit(i128::from(*b)).into(),
            E::ByteStrLit(bytes) => self.solver.lit(i128::try_from(bytes.len()).unwrap()).into(),
            E::Local(i) => self.subject.map_or_else(|| self.local(*i), Value::from),
            E::Const(i) => match self.p.consts[i.0 as usize].value {
                ConstVal::Int { bits, negative, .. } => self.literal(bits, negative, ty),
                ConstVal::Bool(b) => self.solver.lit(i128::from(b)),
                _ => self.fresh(ty, "constant"),
            }
            .into(),
            E::SliceLen { base } | E::Sink(base) => self.value(base),
            E::Cast { expr, .. } => {
                let x = self.expr(expr);
                self.solver
                    .op("cast", x, x, domain(ty, self.p.target_layout))
            }
            .into(),
            E::Unary { operand, .. } if ty.is_float() => {
                self.expr(operand);
                self.unknown(ty, "float")
            }
            E::Binary { lhs, rhs, .. } if lhs.ty.ty.is_float() => {
                self.expr(lhs);
                self.expr(rhs);
                let result = self.unknown(ty, "float operation");
                self.opaque.insert(result.id);
                result
            }
            E::Unary { op, operand } => {
                let x = self.expr(operand);
                let z = self.solver.lit(0);
                match op {
                    UnOp::Neg => self.solver.op("-", z, x, domain(ty, self.p.target_layout)),
                    UnOp::Not if ty.is_bool() => self.solver.test("==", x, z),
                    UnOp::Not => {
                        let mask = self.solver.lit(-1);
                        self.solver
                            .op("^", x, mask, domain(ty, self.p.target_layout))
                    }
                }
            }
            .into(),
            E::Binary { op, lhs, rhs } => {
                let x = self.expr(lhs);
                let y = if matches!(op, BinOp::And | BinOp::Or) {
                    let saved = self.state.clone();
                    if !self.opaque.contains(&x) {
                        self.state.facts.push((x, *op == BinOp::And));
                    }
                    let y = self.expr(rhs);
                    let mut skipped = saved.clone();
                    if !self.opaque.contains(&x) {
                        skipped.facts.push((x, *op == BinOp::Or));
                    }
                    self.join(saved, skipped);
                    y
                } else {
                    self.expr(rhs)
                };
                self.solver
                    .op(op.as_str(), x, y, domain(ty, self.p.target_layout))
            }
            .into(),
            E::Index { base, index } => {
                let n = self.expr(base);
                let i = self.expr(index);
                let goal = self.solver.test("<", i, n);
                self.bounds(expr_node, goal);
                self.element(base, i, ty)
            }
            E::Slice {
                base, start, end, ..
            } => {
                let n = self.expr(base);
                let lo = if let Some(x) = start {
                    self.expr(x)
                } else {
                    self.solver.lit(0)
                };
                let hi = if let Some(x) = end { self.expr(x) } else { n };
                let a = self.solver.test("<=", lo, hi);
                let b = self.solver.test("<=", hi, n);
                let goal = self.solver.test("&&", a, b);
                self.bounds(expr_node, goal);
                self.solver
                    .op("-", hi, lo, domain(ty, self.p.target_layout))
            }
            .into(),
            E::Block(b) => self.block_with_exit(b, at_exit),
            E::If {
                cond,
                then_block,
                else_branch,
            } => {
                let c = self.expr(cond);
                let saved = self.state.clone();
                if !self.opaque.contains(&c) {
                    self.state.facts.push((c, true));
                }
                let yes = self.block_with_exit(then_block, at_exit);
                let left = std::mem::replace(&mut self.state, saved.clone());
                if !self.opaque.contains(&c) {
                    self.state.facts.push((c, false));
                }
                let no = if let Some(other) = else_branch {
                    self.expr_with_exit(other, at_exit)
                } else {
                    let unit: Value = self.solver.lit(0).into();
                    if at_exit {
                        self.exit(&unit, expr_node.span);
                    }
                    unit
                };
                let value = if left.dead {
                    no
                } else if self.state.dead || yes.id == no.id {
                    yes
                } else {
                    self.solver
                        .choose(c, yes.id, no.id, domain(ty, self.p.target_layout))
                        .into()
                };
                self.join(saved, left);
                value
            }
            E::Match { scrutinee, arms } => {
                self.expr(scrutinee);
                let saved = self.state.clone();
                let mut paths = vec![];
                for a in arms {
                    self.state = saved.clone();
                    self.expr_with_exit(&a.body, at_exit);
                    paths.push(std::mem::take(&mut self.state));
                }
                self.join_paths(saved, paths);
                self.unknown(ty, "match")
            }
            E::While { body, .. } | E::Loop { body } | E::ForRange { body, .. } => {
                self.verify_loop(expr_node, body).into()
            }
            E::Call { callee, args } => {
                // Launch metadata precedes the ordinary kernel arguments.
                // Thread indices fall through to fresh unconstrained results.
                let (fun, offset) = match callee {
                    Callee::MonoFn(id) => (Some(&self.p.mono_fns[id.0 as usize]), 0),
                    Callee::Intrinsic(silex_typeck::intrinsics::IntrinsicKind::GpuLaunch(id)) => {
                        (Some(&self.p.mono_fns[id.0 as usize]), 3)
                    }
                    // Check worker bodies separately. A chunk postcondition does
                    // not hold for the whole output, especially on invalid input.
                    Callee::TeeSmpRun(_)
                    | Callee::ParForChunks(_)
                    | Callee::ThreadSpawn(_)
                    | Callee::ThreadJoin
                    | Callee::ExternFn(_)
                    | Callee::PolymorphicFn(_)
                    | Callee::Intrinsic(_) => (None, 0),
                };
                let mut values = vec![];
                for arg in args {
                    let mut v = self.value(&arg.expr);
                    v.view = self.view(&arg.expr);
                    values.push(v);
                    // Later arguments may have effects or establish new facts.
                    // Prove the index before evaluating any of them.
                    if values.len() == 2
                        && !self.state.dead
                        && let Callee::Intrinsic(silex_typeck::intrinsics::IntrinsicKind::Numeric(
                            op,
                        )) = callee
                        && let Some(width) = op.window_width()
                        && !self.poisoned
                        && let Ok(Some(scaled)) = self.solver.window(
                            &self.state.facts,
                            values[0].id,
                            values[1].id,
                            width,
                            domain(&args[1].expr.ty.ty, self.p.target_layout),
                        )
                    {
                        if let solver::WindowProof::Scaled { base, offset } = scaled {
                            // Follow the proven spine only. Never descend into
                            // the base or induction expression, even for aliases.
                            let mut node = &args[1].expr;
                            for (present, expected, right) in [
                                (offset, BinOp::Add, false),
                                (base, BinOp::Add, true),
                                (true, BinOp::Mul, false),
                            ] {
                                if !present {
                                    continue;
                                }
                                let E::Binary { op, lhs, rhs } = &node.kind else {
                                    break;
                                };
                                if *op != expected {
                                    break;
                                }
                                self.proofs
                                    .arithmetic
                                    .insert(key(self.f.id, rhs.span), (lhs, rhs));
                                // The add runs after both operands. Its left
                                // subtree ran before any guard in the offset.
                                if !right
                                    && *op == BinOp::Add
                                    && !matches!(rhs.kind, E::IntLit { .. } | E::Const(_))
                                {
                                    break;
                                }
                                node = if right { rhs } else { lhs };
                            }
                        }
                        self.proofs.windows.insert(
                            key(self.f.id, args[1].expr.span),
                            (&args[0].expr, &args[1].expr, width),
                        );
                    }
                }
                // Use the evaluated arguments before installing any callee facts.
                if matches!(callee,Callee::MonoFn(id) if *id==self.f.id)
                    && !self.state.dead
                    && let (Some(head), Some((term, span))) =
                        (self.entry_measure, &self.f.contracts.decreases)
                {
                    let post = self.measure(term, &values);
                    match self.solver.descent(&self.state.facts, head, post) {
                        Ok(true) => {
                            if !self.proofs.recursion.contains(&self.f.id)
                                && self.solver.has_path_witness(&self.state.facts)
                            {
                                self.proofs.recursion.insert(self.f.id);
                            }
                        }
                        Ok(false) => self.descent_error(expr_node.span, *span),
                        Err(e) => self.report(Err(e), expr_node.span, *span, None),
                    }
                }
                let mut outputs = vec![];
                for (j, arg) in args.iter().enumerate() {
                    let pred = fun.and_then(|f| {
                        f.locals[f.params[j.checked_sub(offset)?].0 as usize]
                            .refinement
                            .as_ref()
                    });
                    let a = &arg.expr;
                    let mut value = values[j].clone();
                    if writes::replaces(arg.mode, a) {
                        if let Some(mut current) = self.place(a) {
                            // A projected scalar/length snapshot has no storage identity.
                            current.view = self.view(a);
                            value = current;
                        }
                        outputs.push((j, a, pred));
                    }
                    self.require(pred, value.id, a.span);
                    values[j] = value;
                }
                let contracts = match callee {
                    Callee::ExternFn(id) => Some(&self.p.extern_fns[id.0 as usize].contracts),
                    _ => fun.map(|f| &f.contracts),
                };
                if let Some(c) = contracts {
                    self.capture_old(c, &values[offset..]);
                    self.clauses(
                        &c.requires,
                        &values[offset..],
                        &[],
                        None,
                        Some(expr_node.span),
                    );
                }
                for arg in args {
                    if matches!(arg.mode, ParamMode::Inout | ParamMode::Sink) {
                        self.invalidate(writes::storage(&arg.expr), None);
                    }
                }
                let pre = values.clone();
                for (j, a, pred) in outputs {
                    let mut out = self.refreshed(&a.ty.ty, "inout", &pre[j]);
                    out.view = self.view(a);
                    self.assume(pred, out.id);
                    self.write(a, out.clone(), a.span);
                    values[j] = out;
                }
                let value = self.unknown(ty, "result");
                self.assume(fun.and_then(|f| f.refinement.as_ref()), value.id);
                if let Some(c) = contracts {
                    self.clauses(
                        &c.ensures,
                        &values[offset..],
                        &pre[offset..],
                        Some(&value),
                        None,
                    );
                }
                value
            }
            E::StructLit { id, fields, .. } => {
                let mut map = BTreeMap::new();
                for (j, item) in fields.iter().enumerate() {
                    let x = self.value(item);
                    if self.tracked.contains(&(*id, j)) {
                        map.insert(j, x.clone());
                    }
                    self.require(
                        self.p.structs[id.0 as usize].fields[j].refinement.as_ref(),
                        x.id,
                        item.span,
                    );
                }
                Value::record(self.fresh(ty, "struct"), map)
            }
            E::Field {
                base, field_idx, ..
            } => {
                let parent = self.value(base);
                if matches!(base.ty.ty, Ty::Enum { .. }) {
                    return self.unknown(ty, "dispatch_payload");
                }
                if matches!(
                    base.ty.ty,
                    Ty::Spsc(silex_typeck::types::SpscRole::Split, ..)
                ) {
                    return self.unknown(ty, "endpoint");
                }
                let Ty::Struct { id, .. } = base.ty.ty else {
                    return self.poison().into();
                };
                let x = self.project(&parent, id, *field_idx, ty);
                self.assume(self.field(expr_node), x.id);
                x
            }
            E::ArrayLit(items) | E::EnumCtor { args: items, .. } => {
                for item in items {
                    self.expr(item);
                }
                self.unknown(ty, "aggregate")
            }
            E::Try(value) => {
                let operand = self.value(value);
                self.exit(&operand, expr_node.span);
                self.unknown(ty, "unwrapped")
            }
            E::ArrayRepeat { value, .. } => {
                self.expr(value);
                self.unknown(ty, "value")
            }
            E::Error => self.poison().into(),
            E::Unit => self.solver.lit(0).into(),
        };
        if ty.is_never() {
            self.state.dead = true;
        } else if at_exit && !matches!(expr_node.kind, E::Block(_) | E::If { .. } | E::Match { .. })
        {
            self.exit(&value, expr_node.span);
        }
        if ty.is_float() {
            self.unknown(ty, "float")
        } else {
            value
        }
    }
}
