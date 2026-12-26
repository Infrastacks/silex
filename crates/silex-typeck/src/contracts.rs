//! Closed contract language. No body expressions or implicit conversions.
use crate::{
    hir::{ContractTerm as Term, Contracts, HirExprKind},
    resolve::{ResolvedModule, TypeLookup},
    types::{ConstVal, ParamDef, Ty, int_literal_fits},
};
use silex_ast::{BinOp as B, Expr, ExprKind as E, IntPrim, Literal, ParamMode, PrimType, UnOp};
use silex_diag::{DiagBag, Diagnostic, ErrorCode};

type Lookup<'r> = &'r dyn Fn(&str) -> Option<&'r crate::hir::LocalDef>;
pub(crate) struct Context<'r, 'a> {
    pub locals: Option<Lookup<'r>>,
    pub module: &'r ResolvedModule<'a>,
    pub lookup: TypeLookup<'r, 'a>,
    pub params: &'r [ParamDef],
    pub ret: &'r crate::types::SpacedTy,
    pub public: bool,
    pub spaces: &'r [silex_ast::MemorySpace],
    pub names: &'r [String],
    pub args: &'r [Ty],
}
const BOOL: Ty = Ty::Prim(PrimType::Bool);
const SIZE: Ty = Ty::Prim(PrimType::Int(IntPrim::Usize));
struct Value(Term, Ty, bool);
#[derive(Clone, Copy, PartialEq, Eq)]
enum Clause {
    Invariant,
    FnMeasure,
    Pre,
    Post,
    Return,
}

impl Context<'_, '_> {
    pub fn lower(
        &self,
        refinement: Option<&Expr>,
        requires: &[Expr],
        ensures: &[Expr],
        d: &mut DiagBag,
    ) -> Contracts {
        let mut out = Contracts::default();
        if self.module.staging {
            return out;
        }
        if let Some(e) = refinement {
            if self.ret.ty.is_float() || self.float_bound(e, Clause::Return) {
                d.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    e.span,
                    "float refinement bounds are forbidden",
                ));
            } else if let Some(Value(term, BOOL, _)) = self.node(e, Clause::Return, None) {
                out.ensures.push((term, e.span));
            } else {
                d.push(Diagnostic::error(
                    ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                    e.span,
                    "expected a predicate over self",
                ));
            }
        }
        for (post, clauses, target) in [
            (Clause::Pre, requires, &mut out.requires),
            (Clause::Post, ensures, &mut out.ensures),
        ] {
            for e in clauses {
                if !(post == Clause::Post && self.params.iter().any(|p| p.name == "result"))
                    && let Some(Value(term, BOOL, _)) = self.predicate(e, post)
                {
                    target.push((term, e.span));
                } else {
                    d.push(Diagnostic::error(
                        if self.float_bound(e, post) {
                            ErrorCode::E0202_TYPE_MISMATCH
                        } else {
                            ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE
                        },
                        e.span,
                        "expected a boolean contract over integer or boolean places and lengths",
                    ));
                }
            }
        }
        out
    }
    // Diagnose an invalid numeric bound separately from a predicate
    // outside the contract grammar. Never turn a float into a solver term.
    fn float_bound(&self, e: &Expr, post: Clause) -> bool {
        match &e.kind {
            E::Ident(n) => self.binding(&n.name, post).map_or_else(
                || {
                    self.lookup
                        .scope
                        .const_map
                        .get(&n.name)
                        .is_some_and(|id| self.module.consts[id.0 as usize].ty.is_float())
                },
                |(_, ty)| ty.is_float(),
            ),
            E::Field { .. } => self
                .resolve_place(e, post, false, false)
                .is_some_and(|v| v.1.is_float()),
            E::Unary { operand, .. } | E::Old(operand) => self.float_bound(operand, post),
            E::Binary { lhs, rhs, .. } => {
                self.float_bound(lhs, post) || self.float_bound(rhs, post)
            }
            E::Forall {
                start, end, body, ..
            } => {
                self.float_bound(start, post)
                    || self.float_bound(end, post)
                    || self.float_bound(body, post)
            }
            _ => false,
        }
    }
    pub fn fn_measure(&self, e: &Expr) -> Option<Term> {
        let Value(t, ty, _) = self.node(e, Clause::FnMeasure, None)?;
        if !matches!(
            ty.as_int()?,
            IntPrim::U8 | IntPrim::U16 | IntPrim::U32 | IntPrim::U64 | IntPrim::Usize
        ) {
            return None;
        }
        let atom = |t: &Term| matches!(t, Term::Param(_) | Term::Field(..));
        (atom(&t) || matches!(&t,Term::Binary(B::Sub,a,b,_) if atom(a)&&atom(b))).then_some(t)
    }
    pub fn measure(&self, e: &Expr) -> Option<Term> {
        let Value(t, ty, _) = self.node(e, Clause::Invariant, None)?;
        if !matches!(
            ty.as_int()?,
            IntPrim::U8 | IntPrim::U16 | IntPrim::U32 | IntPrim::U64 | IntPrim::Usize
        ) {
            return None;
        }
        let atom = |x: &Term| {
            matches!(
                x,
                Term::Local(_) | Term::Literal(_) | Term::Field(..) | Term::AssociatedConst { .. }
            )
        };
        (atom(&t) || matches!(&t,Term::Binary(B::Sub,a,b,_) if atom(a)&&atom(b))).then_some(t)
    }
    pub fn invariant(&self, e: &Expr) -> Option<Term> {
        match self.predicate(e, Clause::Invariant)? {
            Value(t, BOOL, _) => Some(t),
            _ => None,
        }
    }
    fn binding(&self, name: &str, post: Clause) -> Option<(Term, Ty)> {
        if post == Clause::Invariant {
            let l = self.locals?(name)?;
            return (name != "result").then(|| (Term::Local(l.id), l.ty.ty.clone()));
        }
        if post == Clause::Return {
            return (name == "self").then(|| (Term::Result, self.ret.ty.clone()));
        }
        if post == Clause::Post && name == "result" {
            return Some((Term::Result, self.ret.ty.clone()));
        }
        let (i, p) = self
            .params
            .iter()
            .enumerate()
            .find(|(_, p)| p.name == name)?;
        if p.mode == ParamMode::Sink || post == Clause::FnMeasure && p.mode != ParamMode::Let {
            return None;
        }
        Some((Term::Param(i), p.ty.ty.substitute(self.args)))
    }
    fn predicate(&self, e: &Expr, post: Clause) -> Option<Value> {
        if let E::Binary {
            op: B::And,
            lhs,
            rhs,
        } = &e.kind
        {
            let Value(a, BOOL, _) = self.predicate(lhs, post)? else {
                return None;
            };
            let Value(b, BOOL, _) = self.predicate(rhs, post)? else {
                return None;
            };
            return Some(Value(
                Term::Binary(B::And, Box::new(a), Box::new(b), BOOL),
                BOOL,
                false,
            ));
        }
        let E::Forall {
            binder,
            start,
            end,
            body,
        } = &e.kind
        else {
            return self.node(e, post, Some(&BOOL));
        };
        if self.params.iter().any(|p| p.name == binder.name)
            || self.locals.is_some_and(|l| l(&binder.name).is_some())
            || binder.name == "result"
        {
            return None;
        }
        let endpoint = |x: &Expr| {
            let v = match &x.kind {
                E::Literal(_) => self.node(x, post, Some(&SIZE))?,
                E::Ident(_) => self.resolve_place(x, post, false, true)?,
                E::Field { field, base, .. } if field.name == "len" => {
                    let Value(t, ty, _) = self.resolve_place(base, post, false, true)?;
                    if !matches!(ty, Ty::Slice(_) | Ty::MutSlice(_) | Ty::Array { .. }) {
                        return None;
                    }
                    Value(t, SIZE, false)
                }
                _ => return None,
            };
            (v.1 == SIZE).then(|| Box::new(v.0))
        };
        let mut pending = vec![body.as_ref()];
        let mut storage = None;
        let mut atoms = vec![];
        while let Some(x) = pending.pop() {
            let E::Binary { op, lhs, rhs } = &x.kind else {
                return None;
            };
            if *op == B::And {
                pending.extend([rhs.as_ref(), lhs]);
                continue;
            }
            let (indexed, bound, op) = if matches!(lhs.kind, E::Index { .. }) {
                (lhs, rhs, *op)
            } else {
                (
                    rhs,
                    lhs,
                    match op {
                        B::Lt => B::Gt,
                        B::Le => B::Ge,
                        B::Gt => B::Lt,
                        B::Ge => B::Le,
                        _ => *op,
                    },
                )
            };
            let E::Index { base, index } = &indexed.kind else {
                return None;
            };
            if !matches!(&index.kind,E::Ident(i) if i.name==binder.name) {
                return None;
            }
            let Value(target, ty, _) = self.resolve_place(base, post, false, true)?;
            let elem = match ty {
                Ty::Array { elem, .. } | Ty::Slice(elem) | Ty::MutSlice(elem) => *elem,
                _ => return None,
            };
            if !(elem.is_int() || elem.is_bool())
                || !matches!(op, B::Eq | B::Ne | B::Lt | B::Gt | B::Le | B::Ge)
                || elem.is_bool() && !matches!(op, B::Eq | B::Ne)
            {
                return None;
            }
            let v = match &bound.kind {
                E::Ident(_) => self.resolve_place(bound, post, false, true)?,
                E::Literal(_) => self.node(bound, post, Some(&elem))?,
                _ => return None,
            };
            if v.1 != elem || storage.as_ref().is_some_and(|(t, _)| *t != target) {
                return None;
            }
            storage = Some((target, elem));
            atoms.push((op, v.0));
        }
        let (target, elem) = storage?;
        Some(Value(
            Term::Forall {
                target: Box::new(target),
                elem,
                start: endpoint(start)?,
                end: endpoint(end)?,
                atoms,
                span: e.span,
                predicate: format!(
                    "(forall {} in {}..{}: {})",
                    binder.name,
                    render(start),
                    render(end),
                    render(body)
                ),
            },
            BOOL,
            false,
        ))
    }
    fn place(&self, e: &Expr, post: Clause, old: bool) -> Option<Value> {
        self.resolve_place(e, post, old, false)
            .filter(|Value(_, ty, _)| {
                ty.is_int()
                    || ty.is_bool()
                    || matches!(ty, Ty::TypeParam(_) | Ty::AssocProj { .. })
                        && self.args.iter().any(Ty::contains_type_param)
            })
    }
    fn resolve_place(&self, e: &Expr, post: Clause, old: bool, range: bool) -> Option<Value> {
        use silex_ast::MemorySpace::{DmaShared, Enclave};
        let mut fields = vec![];
        let mut base = e;
        while let E::Field {
            base: parent,
            field,
            ..
        } = &base.kind
        {
            if fields.len() == 2 {
                return None;
            }
            fields.push(&field.name);
            base = parent;
        }
        let E::Ident(n) = &base.kind else { return None };
        let (mut term, mut ty) = self.binding(&n.name, post)?;
        let space = match term {
            Term::Local(_) => self.locals?(&n.name)?.ty.space,
            Term::Param(i) => {
                let p = &self.params[i];
                if old && p.mode != ParamMode::Inout {
                    return None;
                }
                self.spaces.get(i).copied().unwrap_or(p.ty.space)
            }
            Term::Result if !old => self.ret.space,
            _ => return None,
        };
        if range && (space != silex_ast::MemorySpace::Host || term == Term::Result) {
            return None;
        }
        if (matches!(post, Clause::Invariant | Clause::FnMeasure) || !fields.is_empty())
            && matches!(space, Enclave | DmaShared | silex_ast::MemorySpace::Gpu)
        {
            return None;
        }
        while let Some(name) = fields.pop() {
            match ty {
                Ty::Struct { id, ref args } if post != Clause::Return => {
                    let def = &self.module.structs[id.0 as usize];
                    let (idx, f) = def
                        .fields
                        .iter()
                        .enumerate()
                        .find(|(_, f)| &f.name == name)?;
                    if (!f.is_pub
                        && (self.public || def.module_path != self.lookup.scope.module_path))
                        || f.ty.space != silex_ast::MemorySpace::Host
                    {
                        return None;
                    }
                    ty = f.ty.ty.substitute(args);
                    term = Term::Field(Box::new(term), id, idx, ty.clone());
                }
                Ty::Array { .. } | Ty::ProjectedArray { .. } | Ty::Slice(_) | Ty::MutSlice(_)
                    if !range && !old && name == "len" && fields.is_empty() =>
                {
                    ty = SIZE;
                }
                // Only the declaration pass has a symbolic Self. Its output
                // is discarded. Check the full path again for each impl.
                Ty::TypeParam(i) if self.names.get(i as usize).is_some_and(|n| n == "Self") => {}
                _ => return None,
            }
        }
        Some(Value(
            if old { Term::Old(Box::new(term)) } else { term },
            ty,
            false,
        ))
    }
    fn scalar(&self, e: &Expr, post: Clause) -> Option<Value> {
        if post == Clause::FnMeasure {
            return self.place(e, post, false);
        }
        let id = match &e.kind {
            E::Ident(n) => {
                if post == Clause::Invariant
                    && (n.name == "result" || self.locals?(&n.name).is_some())
                {
                    return self.place(e, post, false);
                }
                if let Some((term, ty)) = self.binding(&n.name, post) {
                    // Templates are checked again with concrete argument types before verification.
                    return (ty.is_int()
                        || ty.is_bool()
                        || matches!(ty, Ty::TypeParam(_) | Ty::AssocProj { .. })
                            && self.args.iter().any(Ty::contains_type_param))
                    .then_some(Value(term, ty, false));
                }
                if self.params.iter().any(|p| p.name == n.name) {
                    return None;
                }
                *self.lookup.scope.const_map.get(&n.name)?
            }
            E::EnumVariantPath {
                enum_name,
                variant,
                type_args,
            } if type_args.is_empty() => {
                let h = self.module.associated_expr(
                    self.lookup,
                    enum_name,
                    variant,
                    self.names,
                    self.args,
                    &mut DiagBag::new(),
                )?;
                match h.kind {
                    HirExprKind::Const(id) => id,
                    HirExprKind::Error if self.args.iter().any(Ty::contains_type_param) => {
                        let param = self.names.iter().position(|n| n == &enum_name.name)?;
                        return Some(Value(
                            Term::AssociatedConst {
                                param,
                                member: variant.name.clone(),
                            },
                            h.ty.ty,
                            true,
                        ));
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        let c = &self.module.consts[id.0 as usize];
        let n = match c.value {
            ConstVal::Bool(b) => i128::from(b),
            ConstVal::Int { bits, negative, .. } => {
                let n = i128::try_from(bits).ok()?;
                if negative { -n } else { n }
            }
            _ => return None,
        };
        Some(Value(Term::Literal(n), c.ty.clone(), true))
    }
    // Infer unsuffixed integers from either operand, including literal-first comparisons.
    fn hint(&self, e: &Expr, post: Clause) -> Option<Ty> {
        match &e.kind {
            E::Literal(Literal::Int { suffix, .. }) => suffix.map(|i| Ty::Prim(PrimType::Int(i))),
            E::Literal(Literal::Bool(_)) => Some(BOOL),
            E::Field { .. } | E::Old(_) => self
                .node(e, post, None)
                .map(|v| v.1)
                .filter(|t| !t.contains_type_param()),
            E::Unary { operand, .. } => self.hint(operand, post),
            E::Binary {
                op: B::Add | B::Sub | B::Mul,
                lhs,
                rhs,
            } => self.hint(lhs, post).or_else(|| self.hint(rhs, post)),
            _ => self.scalar(e, post).map(|v| v.1),
        }
    }
    fn node(&self, e: &Expr, post: Clause, hint: Option<&Ty>) -> Option<Value> {
        match &e.kind {
            E::Literal(Literal::Bool(b)) => Some(Value(Term::Literal(i128::from(*b)), BOOL, true)),
            E::Literal(Literal::Int {
                value,
                negative,
                suffix,
            }) => {
                let i = suffix
                    .or_else(|| hint.and_then(Ty::as_int))
                    .unwrap_or(IntPrim::Usize);
                if !int_literal_fits(*value, *negative, i, self.module.target_layout) {
                    return None;
                }
                let n = i128::try_from(*value).ok()?;
                Some(Value(
                    Term::Literal(if *negative { -n } else { n }),
                    Ty::Prim(PrimType::Int(i)),
                    true,
                ))
            }
            E::Field { .. } | E::Old(_) => {
                let mut v = match &e.kind {
                    E::Old(inner) if post == Clause::Post => self.place(inner, post, true)?,
                    E::Field { .. } => self.place(e, post, false)?,
                    _ => return None,
                };
                if let Ty::TypeParam(i) = v.1
                    && self.names.get(i as usize).is_some_and(|n| n == "Self")
                    && let Some(t) = hint
                {
                    v.1 = t.clone();
                }
                Some(v)
            }
            E::Unary { op, operand } => {
                let Value(x, t, c) = self.node(operand, post, hint)?;
                if !match op {
                    UnOp::Not => t.is_bool() || t.is_int(),
                    UnOp::Neg => t.is_signed_int(),
                } {
                    return None;
                }
                Some(Value(Term::Unary(*op, Box::new(x), t.clone()), t, c))
            }
            E::Binary { op, lhs, rhs } => {
                let inferred = hint
                    .filter(|t| t.is_int())
                    .cloned()
                    .or_else(|| self.hint(lhs, post))
                    .or_else(|| self.hint(rhs, post))
                    .or_else(|| matches!(op, B::And | B::Or).then_some(BOOL))
                    .or_else(|| self.names.iter().any(|n| n == "Self").then_some(SIZE));
                let Value(left, ty_left, const_left) = self.node(lhs, post, inferred.as_ref())?;
                let Value(right, ty_right, const_right) = self.node(rhs, post, Some(&ty_left))?;
                if ty_left != ty_right {
                    return None;
                }
                let ty = match op {
                    B::And | B::Or if ty_left.is_bool() => BOOL,
                    B::Eq | B::Ne => BOOL,
                    B::Lt | B::Le | B::Gt | B::Ge if ty_left.is_int() => BOOL,
                    B::Add | B::Sub if ty_left.is_int() => ty_left,
                    B::Mul if ty_left.is_int() && (const_left || const_right) => ty_left,
                    _ => return None,
                };
                Some(Value(
                    Term::Binary(*op, Box::new(left), Box::new(right), ty.clone()),
                    ty,
                    const_left && const_right,
                ))
            }
            _ => self.scalar(e, post),
        }
    }
}

// Called only after validating the closed range grammar.
fn render(e: &Expr) -> String {
    match &e.kind {
        E::Ident(n) => n.name.clone(),
        E::Field { base, field, .. } => format!("{}.{}", render(base), field.name),
        E::Index { base, index } => format!("{}[{}]", render(base), render(index)),
        E::Literal(Literal::Int {
            value, negative, ..
        }) => format!("{}{value}", if *negative { "-" } else { "" }),
        E::Literal(Literal::Bool(v)) => v.to_string(),
        E::Binary { op, lhs, rhs } => format!("{} {} {}", render(lhs), op.as_str(), render(rhs)),
        _ => unreachable!(),
    }
}
