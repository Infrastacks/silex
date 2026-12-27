//! Check coherence while const parameters are still symbolic. Only concrete
//! calls enter HIR, through the ordinary function instance queue.
use crate::{
    instances::Instances,
    package::path,
    resolve::{ResolvedModule, Scope, TypeLookup},
    types::{FnId, Ty},
};
use silex_ast::{
    ArrayLen, BaseType, BaseTypeKind as K, ExprKind, GenericParam, Ident, Literal, Module,
    SpacedType, TopItem,
};
use silex_diag::{DiagBag, Diagnostic, ErrorCode, Span};
use std::collections::{BTreeMap, BTreeSet};
const CONTRACT: ErrorCode = ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH;
fn exhausted(d: &DiagBag) -> bool {
    d.items()
        .iter()
        .any(|x| x.code == ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT)
}
pub(super) fn charge(b: &Instances, n: usize, s: Span, d: &mut DiagBag) -> bool {
    if b.charge_template(n, false) {
        return true;
    }
    if exhausted(d) {
        return false;
    }
    d.push(Diagnostic::error(
        ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
        s,
        "trait construction budget exhausted",
    ));
    false
}
pub(super) fn replace_self(t: &mut BaseType, target: &BaseType) {
    match &mut t.kind {
        K::Named { name, args } if name.name == "Self" && args.is_empty() => t.clone_from(target),
        K::Named { args, .. } => {
            for a in args {
                replace_self(a, target);
            }
        }
        K::Array { elem, .. } | K::Slice(elem) | K::MutSlice(elem) => replace_self(elem, target),
        _ => {}
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Term {
    Var(usize, String),
    Node(String, Vec<Term>),
}
type Vars = BTreeMap<String, Term>;
impl Term {
    fn associated(vars: &Vars, base: &str, member: &str) -> Self {
        let key = format!("{base}::{member}");
        if let Some(t) = vars.get(&key) {
            return t.clone();
        }
        if base != "Self"
            && let Some(t) = vars.get(base)
        {
            return Self::Node(format!("associated {member}"), vec![t.clone()]);
        }
        Self::leaf(key)
    }

    // Resolve references between bindings independent of declaration order.
    // Keep these keys separate from associated constants in array lengths.
    fn expand_binding(
        &self,
        vars: &Vars,
        budget: &Instances,
        span: Span,
        depth: usize,
        d: &mut DiagBag,
    ) -> Self {
        if exhausted(d) || !charge(budget, 1, span, d) {
            return Self::leaf(String::new());
        }
        if depth > 32 {
            d.push(Diagnostic::error(
                ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                span,
                "associated type contract exceeds expansion depth",
            ));
            return Self::leaf(String::new());
        }
        match self {
            Self::Node(key, _) if key.starts_with("$type:") && vars.contains_key(key) => {
                vars[key].expand_binding(vars, budget, span, depth + 1, d)
            }
            Self::Node(key, args) => Self::Node(
                key.clone(),
                args.iter()
                    .map(|a| a.expand_binding(vars, budget, span, depth + 1, d))
                    .collect(),
            ),
            Self::Var(..) => self.clone(),
        }
    }
    // Computed associated lengths are compared after target-aware staging.
    // Keep refined aliases, modes, spaces and all other terms exact here.
    fn contract(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Node(left, x), Self::Node(right, y)) if left == right && x.len() == y.len() => {
                x.iter().zip(y).enumerate().all(|(index, (l, r))| {
                    if left == "array"
                        && index == 1
                        && [l, r]
                            .iter()
                            .any(|v| matches!(v,Self::Node(n,_) if n.starts_with("Self::")))
                    {
                        return true;
                    }
                    l.contract(r)
                })
            }
            _ => self == other,
        }
    }
    fn leaf(s: String) -> Self {
        Self::Node(s, vec![])
    }
    fn variables<'a>(&'a self, used: &mut BTreeSet<&'a str>) {
        match self {
            Self::Var(_, n) => {
                used.insert(n);
            }
            Self::Node(_, children) => {
                for child in children {
                    child.variables(used);
                }
            }
        }
    }
    fn size(&self) -> usize {
        match self {
            Self::Var(..) => 1,
            Self::Node(_, xs) => 1 + xs.iter().map(Self::size).sum::<usize>(),
        }
    }
}
// Variables in different impls are disjoint. Keep bindings as references to
// avoid expanding a shared substitution into an exponential tree.
fn overlap(
    first: &Term,
    second: &Term,
    budget: &Instances,
    span: Span,
    diags: &mut DiagBag,
) -> bool {
    let mut bindings: BTreeMap<(usize, &str), &Term> = BTreeMap::new();
    let mut todo = vec![(first, second)];
    while let Some((mut left, mut right)) = todo.pop() {
        if !charge(budget, 1, span, diags) {
            return false;
        }
        for term in [&mut left, &mut right] {
            while let Term::Var(index, n) = *term
                && let Some(next) = bindings.get(&(*index, n.as_str()))
            {
                if !charge(budget, 1, span, diags) {
                    return false;
                }
                *term = next;
            }
        }
        match (left, right) {
            (Term::Var(index, x), Term::Var(other, y)) if index == other && x == y => {}
            (Term::Var(index, x), value) | (value, Term::Var(index, x)) => {
                let mut pending = vec![value];
                while let Some(term) = pending.pop() {
                    if !charge(budget, 1, span, diags) {
                        return false;
                    }
                    match term {
                        Term::Var(other, y) => {
                            if index == other && x == y {
                                return false;
                            }
                            if let Some(z) = bindings.get(&(*other, y.as_str())) {
                                pending.push(z);
                            }
                        }
                        Term::Node(_, xs) => pending.extend(xs),
                    }
                }
                bindings.insert((*index, x), value);
            }
            (Term::Node(x, xs), Term::Node(y, ys)) => {
                if x != y || xs.len() != ys.len() {
                    return false;
                }
                todo.extend(xs.iter().zip(ys));
            }
        }
    }
    true
}
#[derive(PartialEq, Eq)]
struct TraitId<'a> {
    owner: usize,
    name: &'a str,
}
struct Source<'a> {
    staged: Option<&'a ResolvedModule<'a>>,
    defs: Vec<BTreeMap<String, (usize, &'a TopItem)>>,
    budget: &'a Instances,
    constants: &'a [BTreeMap<String, u64>],
}
impl Source<'_> {
    fn unsupported_arg(&self, m: usize, t: &BaseType, params: &[GenericParam]) -> bool {
        match &t.kind {
            K::ConstValue(_) | K::AssocProj { .. } => true,
            K::Named { name, args } => {
                (args.is_empty()
                    && params.iter().find(|p| p.name == name.name).map_or_else(
                        || matches!(self.defs[m].get(&name.name), Some((_, TopItem::Const(_)))),
                        |p| p.is_const,
                    ))
                    || args.iter().any(|a| self.unsupported_arg(m, a, params))
            }
            K::Array { elem, len } => {
                !matches!(len, silex_ast::ArrayLen::Literal(_))
                    || self.unsupported_arg(m, elem, params)
            }
            K::Slice(elem) | K::MutSlice(elem) => self.unsupported_arg(m, elem, params),
            _ => false,
        }
    }
    fn valid_args<'p>(
        &self,
        module: usize,
        args: &[BaseType],
        params: &[GenericParam],
        locals: impl IntoIterator<Item = &'p GenericParam, IntoIter: Clone>,
    ) -> bool {
        let locals = locals.into_iter();
        args.len() == params.len()
            && args.iter().zip(params).all(|(a, p)| {
                let constant = match &a.kind {
                    K::ConstValue(_) => true,
                    K::Named { name, args } if args.is_empty() => {
                        locals.clone().find(|x| x.name == name.name).map_or_else(
                            || {
                                matches!(
                                    self.defs[module].get(&name.name),
                                    Some((_, TopItem::Const(_)))
                                )
                            },
                            |x| x.is_const,
                        )
                    }
                    _ => false,
                };
                constant == p.is_const
            })
    }
    fn term(
        &self,
        m: usize,
        t: &BaseType,
        vars: &Vars,
        depth: usize,
        exact: bool,
        d: &mut DiagBag,
    ) -> Term {
        if !charge(self.budget, 1, t.span, d) {
            return Term::leaf(String::new());
        }
        if depth > 32 {
            if exhausted(d) {
                return Term::leaf(String::new());
            }
            d.push(Diagnostic::error(
                ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                t.span,
                "trait type expansion limit exceeded",
            ));
            return Term::leaf(String::new());
        }
        let child = |x: &BaseType, d: &mut DiagBag| self.term(m, x, vars, depth + 1, exact, d);
        match &t.kind {
            K::Named { name, args } => {
                if args.is_empty()
                    && let Some(v) = vars.get(&name.name)
                {
                    if !charge(self.budget, v.size(), t.span, d) {
                        return Term::leaf(String::new());
                    }
                    return v.clone();
                }
                let parts: Vec<_> = args.iter().map(|x| child(x, d)).collect();
                if let Some(&(owner, item)) = self.defs[m].get(&name.name) {
                    match item {
                        // The resolver interns closed enums by the defining trait
                        // and generated shape, independent of the use site.
                        TopItem::Enum(_)
                            if let Some((head, _)) = name
                                .name
                                .strip_prefix("$dyn$")
                                .and_then(|key| key.split_once('$'))
                                && let Some((origin, TopItem::Trait(_))) =
                                    self.defs[m].get(head) =>
                        {
                            return Term::Node(format!("{origin}:{}", name.name), parts);
                        }
                        TopItem::TypeAlias(alias) => {
                            if parts.len() != alias.type_params.len() {
                                d.push(Diagnostic::error(CONTRACT, t.span, "wrong alias arity"));
                            }
                            let env = alias
                                .type_params
                                .iter()
                                .map(|p| p.name.clone())
                                .zip(parts.iter().cloned())
                                .collect();
                            let inner = self.term(owner, &alias.target, &env, depth + 1, exact, d);
                            if exact && alias.refinement.is_some() {
                                return Term::Node(
                                    format!("where {owner}:{}", name.name),
                                    parts.into_iter().chain([inner]).collect(),
                                );
                            }
                            return inner;
                        }
                        TopItem::Const(c) => {
                            if let Some(value) = self.constants[owner].get(&name.name) {
                                return Term::leaf(format!("#{value}"));
                            }
                            if let ExprKind::Literal(Literal::Int {
                                value,
                                negative: false,
                                ..
                            }) = c.value.kind
                            {
                                return Term::leaf(format!("#{value}"));
                            }
                            d.push(Diagnostic::error(
                                CONTRACT,
                                t.span,
                                "cannot establish coherence without a resolved constant value",
                            ));
                        }
                        _ => {}
                    }
                    return Term::Node(format!("{owner}:{}", name.name), parts);
                }
                Term::Node(name.name.clone(), parts)
            }
            K::AssocProj { base, member, tail } => {
                let first = if base.name == "Self" {
                    Term::leaf(format!("$type:{}", member.name)).expand_binding(
                        vars,
                        self.budget,
                        t.span,
                        depth,
                        d,
                    )
                } else {
                    Term::associated(vars, &base.name, &member.name)
                };
                tail.iter().fold(first, |t, m| {
                    Term::Node(format!("associated {}", m.name), vec![t])
                })
            }
            K::ConstValue(v) => Term::leaf(format!("#{v}")),
            K::Array { elem, len } => {
                let len = match len {
                    ArrayLen::Literal(n) => Term::leaf(format!("#{n}")),
                    ArrayLen::Associated { base, member } => {
                        let key = format!("{}::{}", base.name, member.name);
                        if exact {
                            Term::associated(vars, &base.name, &member.name)
                        } else if let Some(Term::Var(serial, _)) = vars.get(&base.name) {
                            Term::Var(*serial, format!("$length{}_{key}", base.span.start))
                        } else if let Some(r) = self.staged
                            && let Ty::Array { len, .. } =
                                r.array_type(r.types_in(r.scope_at(m)), len, &[], Ty::Unit, d)
                        {
                            Term::leaf(format!("#{len}"))
                        } else {
                            d.push(Diagnostic::error(
                                CONTRACT,
                                t.span,
                                "unresolved associated array length in impl",
                            ));
                            Term::leaf(key)
                        }
                    }
                    ArrayLen::Named(id) => child(
                        &BaseType {
                            kind: K::Named {
                                name: id.clone(),
                                args: vec![],
                            },
                            span: id.span,
                        },
                        d,
                    ),
                };
                Term::Node("array".into(), vec![child(elem, d), len])
            }
            K::Slice(x) | K::MutSlice(x) => Term::Node(
                if matches!(t.kind, K::Slice(_)) {
                    "slice"
                } else {
                    "mut slice"
                }
                .into(),
                vec![child(x, d)],
            ),
            k @ (K::Prim(_)
            | K::Never
            | K::Unit
            | K::Cap(_)
            | K::RootCap
            | K::ProcHandle(..)
            | K::NetHandle(..)
            | K::FileHandle(_)
            | K::MmapRo(_)
            | K::WasiFd(_)
            | K::Arena { .. }) => Term::leaf(format!("{k:?}")),
        }
    }
    // Resolve the bound head in the trait namespace. Only arguments can
    // refer to type parameters, even when a parameter has the trait's name.
    fn bound_term(
        &self,
        m: usize,
        bound: &silex_ast::TraitBound,
        vars: &Vars,
        d: &mut DiagBag,
    ) -> Option<(TraitId<'_>, Vec<Term>)> {
        let K::Named { name, args } = &bound.kind else {
            return None;
        };
        if !charge(self.budget, 1, bound.span, d) {
            return None;
        }
        if copy_marker(bound) && bound.equalities.is_empty() {
            return Some((
                TraitId {
                    owner: usize::MAX,
                    name: "Copy",
                },
                vec![],
            ));
        }
        let &(owner, TopItem::Trait(tr)) = self.defs[m].get(&name.name)? else {
            return None;
        };
        // Method contracts include equalities, independently of impl selection.
        let equalities = bound
            .equalities
            .iter()
            .map(|eq| {
                Term::Node(
                    format!("$eq:{}", eq.name.name),
                    vec![self.term(m, &eq.ty.base, vars, 1, true, d)],
                )
            })
            .collect::<BTreeSet<_>>();
        Some((
            TraitId {
                owner,
                name: &tr.name.name,
            },
            args.iter()
                .map(|arg| self.term(m, arg, vars, 1, true, d))
                .chain(equalities)
                .collect(),
        ))
    }
    // Compare predicates before method constants become literals. Otherwise
    // different contracts can coincide at the only requested specialization.
    fn predicate(
        &self,
        m: usize,
        e: &silex_ast::Expr,
        vars: &Vars,
        params: &[silex_ast::Param],
        binder: Option<&str>,
        d: &mut DiagBag,
    ) -> Option<Term> {
        if !charge(self.budget, 1, e.span, d) {
            return None;
        }
        let child = |expr: &silex_ast::Expr, d: &mut DiagBag| {
            self.predicate(m, expr, vars, params, binder, d)
        };
        Some(match &e.kind {
            ExprKind::Forall {
                binder: name,
                start,
                end,
                body,
            } if binder.is_none() => Term::Node(
                "forall".into(),
                vec![
                    child(start, d)?,
                    child(end, d)?,
                    self.predicate(m, body, vars, params, Some(&name.name), d)?,
                ],
            ),
            ExprKind::Index { base, index } if matches!(&index.kind, ExprKind::Ident(i) if Some(i.name.as_str()) == binder) => {
                Term::Node("indexed by binder".into(), vec![child(base, d)?])
            }
            ExprKind::Ident(n) => {
                if let Some(i) = params.iter().position(|p| p.name.name == n.name) {
                    Term::leaf(format!("param {i}"))
                } else if !vars.contains_key(&n.name)
                    && let Some(&(owner, TopItem::Const(c))) = self.defs[m].get(&n.name)
                    && !matches!(
                        c.ty.kind,
                        K::Prim(silex_ast::PrimType::Int(silex_ast::IntPrim::Usize))
                    )
                {
                    match c.value.kind {
                        ExprKind::Literal(Literal::Int {
                            value, negative, ..
                        }) => {
                            return Some(Term::leaf(format!(
                                "#{}{value}",
                                if negative { "-" } else { "" }
                            )));
                        }
                        ExprKind::Literal(Literal::Bool(value)) => {
                            return Some(Term::leaf(value.to_string()));
                        }
                        _ => {}
                    }
                    // Module constants are closed declarations with no substitution slots.
                    Term::leaf(format!("constant {owner}:{}", n.name))
                } else if n.name == "result" {
                    Term::leaf("result".into())
                } else {
                    self.term(
                        m,
                        &BaseType {
                            kind: K::Named {
                                name: n.clone(),
                                args: vec![],
                            },
                            span: e.span,
                        },
                        vars,
                        0,
                        true,
                        d,
                    )
                }
            }
            ExprKind::Literal(Literal::Int {
                value, negative, ..
            }) => Term::leaf(format!("#{}{value}", if *negative { "-" } else { "" })),
            ExprKind::Literal(Literal::Bool(b)) => Term::leaf(b.to_string()),
            ExprKind::Field { base, field, .. } => {
                Term::Node(format!("field {}", field.name), vec![child(base, d)?])
            }
            ExprKind::Old(inner) => Term::Node("old".into(), vec![child(inner, d)?]),
            ExprKind::EnumVariantPath {
                enum_name,
                variant,
                type_args,
            } if type_args.is_empty() => Term::associated(vars, &enum_name.name, &variant.name),
            ExprKind::Unary { op, operand } => {
                Term::Node(format!("{op:?}"), vec![child(operand, d)?])
            }
            ExprKind::Binary { op, lhs, rhs } => {
                Term::Node(format!("{op:?}"), vec![child(lhs, d)?, child(rhs, d)?])
            }
            _ => return None,
        })
    }
    fn spaced(&self, m: usize, t: Option<&SpacedType>, v: &Vars, d: &mut DiagBag) -> Term {
        t.map_or_else(
            || Term::Node("host".into(), vec![Term::leaf("Unit".into())]),
            |t| {
                Term::Node(
                    t.space
                        .unwrap_or(silex_ast::MemorySpace::Host)
                        .as_str()
                        .into(),
                    vec![self.term(m, &t.base, v, 0, true, d)],
                )
            },
        )
    }
}
fn copy_marker(b: &BaseType) -> bool {
    matches!(&b.kind,K::Named{name,args} if name.name=="Copy" && args.is_empty())
}
pub(super) fn validate(
    modules: &[&Module],
    budget: &Instances,
    constants: &[BTreeMap<String, u64>],
    staged: Option<&ResolvedModule<'_>>,
    d: &mut DiagBag,
) {
    let mut src = Source {
        staged,
        defs: vec![],
        constants,
        budget,
    };
    let mut owners = BTreeMap::new();
    for (m, module) in modules.iter().enumerate() {
        owners.insert(path(&module.path), m);
        let mut defs = BTreeMap::new();
        for import in &module.imports {
            let owner = owners[&path(&import.path)];
            for n in &import.names {
                if let Some(&entry) = src.defs[owner].get(&n.name) {
                    defs.insert(n.name.clone(), entry);
                }
            }
        }
        for item in &module.items {
            let name = match item {
                TopItem::Struct(x) => &x.name,
                TopItem::Enum(x) => &x.name,
                TopItem::Const(x) => &x.name,
                TopItem::TypeAlias(x) => &x.name,
                TopItem::Trait(x) => {
                    if x.name.name == "Copy" {
                        d.push(Diagnostic::error(
                            ErrorCode::E0235_BUILTIN_TRAIT_FORBIDDEN,
                            x.span,
                            "cannot declare Copy",
                        ));
                    }
                    let mut names = BTreeSet::new();
                    for c in &x.consts {
                        if !names.insert(&c.name.name)
                            || !matches!(
                                c.ty.kind,
                                K::Prim(silex_ast::PrimType::Int(_) | silex_ast::PrimType::Bool)
                            )
                        {
                            d.push(Diagnostic::error(
                                CONTRACT,
                                c.span,
                                "expected a unique scalar associated constant",
                            ));
                        }
                    }
                    for f in &x.methods {
                        let mut method_names: BTreeSet<_> =
                            x.type_params.iter().map(|p| p.name.as_str()).collect();
                        for p in &f.type_params {
                            if p.name == "Self" || !method_names.insert(&p.name) {
                                d.push(Diagnostic::error(
                                    CONTRACT,
                                    p.span,
                                    "duplicate or shadowed method parameter",
                                ));
                            }
                        }
                        if !names.insert(&f.name.name) {
                            d.push(Diagnostic::error(
                                CONTRACT,
                                f.span,
                                "duplicate trait method",
                            ));
                        }
                    }
                    &x.name
                }
                _ => continue,
            };
            defs.insert(name.name.clone(), (m, item));
        }
        src.defs.push(defs);
    }
    let mut heads = BTreeMap::<_, (BTreeSet<Term>, Vec<Term>)>::new();
    let mut contracts = Vec::new();
    let mut inherent = BTreeSet::new();
    let mut implemented = BTreeSet::new();
    let mut serial = 0;
    'graph: for (m, module) in modules.iter().enumerate() {
        for item in &module.items {
            if let TopItem::Trait(x) = item {
                let mut seen = BTreeSet::new();
                for a in &x.assoc_types {
                    for b in &a.bounds {
                        if !charge(budget, crate::const_generics::type_cost(b), b.span, d) {
                            return;
                        }
                        let K::Named { name, args } = &b.kind else {
                            d.push(Diagnostic::error(
                                ErrorCode::E0233_UNSUPPORTED_ASSOC_PROJECTION,
                                b.span,
                                "expected a trait bound",
                            ));
                            continue;
                        };
                        if !b.equalities.is_empty()
                            || args
                                .iter()
                                .any(|arg| src.unsupported_arg(m, arg, &x.type_params))
                        {
                            d.push(Diagnostic::error(
                                ErrorCode::E0233_UNSUPPORTED_ASSOC_PROJECTION,
                                b.span,
                                "unsupported associated type bound",
                            ));
                        } else if !copy_marker(b)
                            && !matches!(src.defs[m].get(&name.name),Some((_,TopItem::Trait(t))) if src.valid_args(m,args,&t.type_params,&x.type_params))
                        {
                            d.push(Diagnostic::error(
                                CONTRACT,
                                b.span,
                                "unknown trait or wrong bound arity",
                            ));
                        }
                    }
                    if !seen.insert(&a.name) {
                        d.push(Diagnostic::error(
                            ErrorCode::E0231_DUPLICATE_ASSOC_TYPE,
                            a.span,
                            "duplicate associated type",
                        ));
                    }
                }
                for f in &x.methods {
                    for p in &f.type_params {
                        for b in &p.bounds {
                            if !charge(budget, crate::const_generics::type_cost(b), b.span, d) {
                                return;
                            }
                            if !copy_marker(b)
                                && !matches!(&b.kind,K::Named{name,args} if matches!(src.defs[m].get(&name.name),Some((_,TopItem::Trait(t))) if src.valid_args(m,args,&t.type_params,x.type_params.iter().chain(&f.type_params))))
                            {
                                d.push(Diagnostic::error(
                                    CONTRACT,
                                    b.span,
                                    "invalid trait method bound",
                                ));
                            }
                        }
                    }
                }
            }
            let params = match item {
                TopItem::Fn(f) => &f.type_params,
                TopItem::Impl(i) => &i.type_params,
                TopItem::Struct(i) => &i.type_params,
                TopItem::Enum(i) => &i.type_params,
                TopItem::Trait(t) => &t.type_params,
                _ => continue,
            };
            let mut seen = BTreeSet::new();
            for p in params {
                if p.name == "Self" || !seen.insert(&p.name) {
                    d.push(Diagnostic::error(
                        CONTRACT,
                        p.span,
                        "duplicate or reserved type parameter",
                    ));
                }
                for b in &p.bounds {
                    if !charge(budget, crate::const_generics::type_cost(b), b.span, d) {
                        return;
                    }
                    if let K::Named { name, args } = &b.kind
                        && !copy_marker(b)
                        && !matches!(src.defs[m].get(&name.name),Some((_,TopItem::Trait(t))) if src.valid_args(m,args,&t.type_params,params))
                    {
                        d.push(Diagnostic::error(
                            CONTRACT,
                            b.span,
                            "unknown trait or wrong bound arity",
                        ));
                    }
                }
            }
            let TopItem::Impl(i) = item else { continue };
            let Some(r) = &i.trait_ref else {
                if !i.assoc_types.is_empty() {
                    d.push(Diagnostic::error(
                        ErrorCode::E0230_UNKNOWN_ASSOC_TYPE,
                        i.span,
                        "associated types require a trait impl",
                    ));
                }
                let local = match &i.target.kind {
                    K::Named { name, .. }
                        if !seen.contains(&name.name) && !name.name.starts_with('$') =>
                    {
                        src.defs[m].get(&name.name).and_then(|&(owner, item)| {
                            (owner == m && matches!(item, TopItem::Struct(_) | TopItem::Enum(_)))
                                .then_some((name, item))
                        })
                    }
                    _ => None,
                };
                let Some((name, item)) = local else {
                    d.push(Diagnostic::error(
                        ErrorCode::E0226_TRAIT_ORPHAN_IMPL,
                        i.span,
                        "inherent impl requires a struct or enum declared in this module",
                    ));
                    continue;
                };
                let vars: Vars = params
                    .iter()
                    .map(|p| (p.name.clone(), Term::Var(serial, p.name.clone())))
                    .collect();
                serial += 1;
                let head = src.term(m, &i.target, &vars, 0, false, d);
                let mut used = BTreeSet::new();
                head.variables(&mut used);
                if params.iter().any(|p| !used.contains(p.name.as_str())) {
                    d.push(Diagnostic::error(
                        CONTRACT,
                        i.span,
                        "impl parameter cannot be inferred from target",
                    ));
                }
                let root = format!("{m}:{}", name.name);
                for f in &i.methods {
                    let mut names = seen.clone();
                    for p in &f.type_params {
                        if p.name == "Self" || p.name == name.name || !names.insert(&p.name) {
                            d.push(Diagnostic::error(
                                CONTRACT,
                                p.span,
                                "duplicate or reserved method parameter",
                            ));
                        }
                        for b in &p.bounds {
                            if !charge(budget, crate::const_generics::type_cost(b), b.span, d) {
                                return;
                            }
                            if !copy_marker(b)
                                && !matches!(&b.kind,K::Named{name,args} if matches!(src.defs[m].get(&name.name),Some((_,TopItem::Trait(t))) if src.valid_args(m,args,&t.type_params,params.iter().chain(&f.type_params))))
                            {
                                d.push(Diagnostic::error(
                                    CONTRACT,
                                    b.span,
                                    "invalid method trait bound",
                                ));
                            }
                        }
                    }
                    let key = (root.clone(), f.name.name.clone());
                    if matches!(item,TopItem::Enum(e) if e.variants.iter().any(|v|v.name.name==f.name.name))
                        || implemented.contains(&key)
                        || !inherent.insert(key)
                    {
                        d.push(Diagnostic::error(
                            CONTRACT,
                            f.span,
                            "duplicate or conflicting inherent method",
                        ));
                    }
                }
                continue;
            };
            let K::Named { name, args } = &r.kind else {
                continue;
            };
            if name.name == "Copy" {
                d.push(Diagnostic::error(
                    ErrorCode::E0235_BUILTIN_TRAIT_FORBIDDEN,
                    i.span,
                    "cannot implement Copy",
                ));
                continue;
            }
            let Some(&(owner, TopItem::Trait(tr))) = src.defs[m].get(&name.name) else {
                d.push(Diagnostic::error(CONTRACT, i.span, "unknown trait"));
                continue;
            };
            if !charge(budget, params.len() + 1, i.span, d) {
                return;
            }
            let vars: Vars = params
                .iter()
                .map(|p| (p.name.clone(), Term::Var(serial, p.name.clone())))
                .collect();
            serial += 1;
            let head = src.term(m, &i.target, &vars, 0, false, d);
            if exhausted(d) {
                return;
            }
            let nominal = match &head {
                Term::Node(n, _) if n.starts_with("Prim(") => Some(owner),
                Term::Node(n, _) => n.split_once(':').and_then(|(id, k)| {
                    if k.starts_with('$') {
                        return None;
                    }
                    let id = id.parse::<usize>().ok()?;
                    matches!(
                        src.defs.get(id)?.get(k),
                        Some((_, TopItem::Struct(_) | TopItem::Enum(_)))
                    )
                    .then_some(id)
                }),
                Term::Var(..) => None,
            };
            // Each module has one verified package owner. Locality of either
            // definition also proves package locality. Keep orphan heads in
            // the graph so duplicate foreign impls cannot mask overlap.
            if nominal.is_none_or(|id| owner != m && id != m) {
                d.push(Diagnostic::error(
                    ErrorCode::E0226_TRAIT_ORPHAN_IMPL,
                    i.span,
                    "impl requires a nominal target and local trait or target",
                ));
            }
            let Some(nominal) = nominal else { continue };
            let Term::Node(root, _) = &head else { continue };
            if let Some((_, k)) = root.split_once(':')
                && let Some((_, TopItem::Enum(e))) = src.defs[nominal].get(k)
                && tr
                    .methods
                    .iter()
                    .map(|f| &f.name)
                    .chain(tr.consts.iter().map(|c| &c.name))
                    .any(|n| e.variants.iter().any(|v| v.name.name == n.name))
            {
                d.push(Diagnostic::error(
                    CONTRACT,
                    i.span,
                    "trait method conflicts with enum variant",
                ));
            }
            // Default bodies bind self calls to this trait independently of
            // inherent lookup. Preserve the existing conflict rule elsewhere.
            if !tr.methods.iter().any(|m| m.body.is_some()) {
                for f in &tr.methods {
                    let key = (root.clone(), f.name.name.clone());
                    if inherent.contains(&key) {
                        d.push(Diagnostic::error(
                            CONTRACT,
                            i.span,
                            "trait method conflicts with inherent method",
                        ));
                    }
                    implemented.insert(key);
                }
            }
            let bucket = heads.entry((owner, &name.name, root.clone())).or_default();
            let key = Term::Node(
                format!("{owner}:{}", name.name),
                std::iter::once(head)
                    .chain(args.iter().map(|a| src.term(m, a, &vars, 0, false, d)))
                    .collect(),
            );
            if exhausted(d) {
                return;
            }
            let mut used = BTreeSet::new();
            key.variables(&mut used);
            for p in params {
                if !used.contains(p.name.as_str()) {
                    d.push(Diagnostic::error(
                        CONTRACT,
                        p.span,
                        "impl parameter cannot be inferred from target or trait arguments",
                    ));
                }
            }
            contracts.push((m, owner, i, tr, args, vars));
            if used.is_empty() {
                if bucket.0.contains(&key) {
                    d.push(Diagnostic::error(
                        ErrorCode::E0227_TRAIT_IMPL_OVERLAP,
                        i.span,
                        "overlapping trait implementations",
                    ));
                    break 'graph;
                }
                for prev in &bucket.1 {
                    if overlap(prev, &key, budget, i.span, d) {
                        d.push(Diagnostic::error(
                            ErrorCode::E0227_TRAIT_IMPL_OVERLAP,
                            i.span,
                            "overlapping trait implementations",
                        ));
                        break 'graph;
                    }
                    if exhausted(d) {
                        return;
                    }
                }
                bucket.0.insert(key);
            } else {
                for prev in bucket.1.iter().chain(bucket.0.iter()) {
                    if overlap(prev, &key, budget, i.span, d) {
                        d.push(Diagnostic::error(
                            ErrorCode::E0227_TRAIT_IMPL_OVERLAP,
                            i.span,
                            "overlapping trait implementations",
                        ));
                        break 'graph;
                    }
                    if exhausted(d) {
                        return;
                    }
                }
                bucket.1.push(key);
            }
        }
    }
    // Check contracts only after the graph overlap pass. Preserve independent diagnostics.
    for (m, owner, i, tr, args, vars) in contracts {
        let params = &i.type_params;
        if !charge(
            budget,
            tr.consts.len() + tr.methods.len() + i.consts.len() + i.methods.len(),
            i.span,
            d,
        ) {
            return;
        }
        let mut subst: Vars = tr
            .type_params
            .iter()
            .map(|p| p.name.clone())
            .zip(args.iter().map(|a| src.term(m, a, &vars, 0, true, d)))
            .collect();
        subst.insert("Self".into(), src.term(m, &i.target, &vars, 0, true, d));
        let mut impl_vars = vars.clone();
        impl_vars.insert("Self".into(), subst["Self"].clone());
        let binding_vars = impl_vars.clone();
        let mut seen = BTreeSet::new();
        for a in &i.assoc_types {
            if !seen.insert(&a.name.name) {
                d.push(Diagnostic::error(
                    ErrorCode::E0231_DUPLICATE_ASSOC_TYPE,
                    a.span,
                    "duplicate associated type binding",
                ));
            }
            if !tr.assoc_types.iter().any(|n| n.name == a.name.name) {
                d.push(Diagnostic::error(
                    ErrorCode::E0230_UNKNOWN_ASSOC_TYPE,
                    a.span,
                    "unknown associated type",
                ));
            }
            let term = src.term(m, &a.ty.base, &binding_vars, 0, true, d);
            let key = format!("$type:{}", a.name.name);
            subst.insert(key.clone(), term.clone());
            impl_vars.insert(key, term);
        }
        for a in &tr.assoc_types {
            if !seen.contains(&a.name) {
                d.push(Diagnostic::error(
                    ErrorCode::E0229_MISSING_ASSOC_TYPE,
                    i.span,
                    format!("missing associated type {}", a.name),
                ));
            }
        }
        for c in &i.consts {
            if let ExprKind::Literal(Literal::Int { value, .. }) = c.value.kind {
                let key = format!("Self::{}", c.name.name);
                let val = Term::leaf(format!("#{value}"));
                subst.insert(key.clone(), val.clone());
                impl_vars.insert(key, val);
            }
        }
        let mut valid = src.valid_args(m, args, &tr.type_params, params)
            && i.methods
                .iter()
                .all(|f| tr.methods.iter().any(|sig| sig.name.name == f.name.name))
            && i.methods
                .iter()
                .map(|f| &f.name.name)
                .collect::<BTreeSet<_>>()
                .len()
                == i.methods.len()
            && tr.consts.len() == i.consts.len()
            && tr.consts.iter().all(|c| {
                i.consts
                    .iter()
                    .any(|v| v.name.name == c.name.name && v.ty.kind == c.ty.kind)
            });
        for sig in &tr.methods {
            let Some(f) = i.methods.iter().find(|f| f.name.name == sig.name.name) else {
                valid &= sig.body.is_some();
                continue;
            };
            let mut method_names: BTreeSet<_> =
                i.type_params.iter().map(|p| p.name.as_str()).collect();
            for param in &f.type_params {
                valid &= param.name != "Self" && method_names.insert(&param.name);
            }
            let mut subst = subst.clone();
            let mut impl_vars = impl_vars.clone();
            valid &= sig.type_params.len() == f.type_params.len();
            for (index, (a, b)) in sig.type_params.iter().zip(&f.type_params).enumerate() {
                valid &= a.is_const == b.is_const
                    && !tr.type_params.iter().any(|p| p.name == a.name)
                    && !i.type_params.iter().any(|p| p.name == b.name);
                let term = Term::Var(usize::MAX, index.to_string());
                subst.insert(a.name.clone(), term.clone());
                impl_vars.insert(b.name.clone(), term);
            }
            for (a, b) in sig.type_params.iter().zip(&f.type_params) {
                valid &= a.bounds.len() == b.bounds.len()
                    && a.bounds.iter().zip(&b.bounds).all(|(a, b)| {
                        src.bound_term(owner, a, &subst, d).is_some_and(|expected| {
                            Some(expected) == src.bound_term(m, b, &impl_vars, d)
                        })
                    });
            }
            if !sig.type_params.is_empty() {
                let expected = sig
                    .return_refinement
                    .as_deref()
                    .into_iter()
                    .chain(&sig.requires)
                    .chain(&sig.ensures);
                let actual = f
                    .return_refinement
                    .as_deref()
                    .into_iter()
                    .chain(&f.requires)
                    .chain(&f.ensures);
                valid &= expected.zip(actual).all(|(a, b)| {
                    src.predicate(owner, a, &subst, &sig.params, None, d)
                        .is_some_and(|term| {
                            Some(term) == src.predicate(m, b, &impl_vars, &f.params, None, d)
                        })
                });
            }
            valid &= sig.return_refinement.is_some() == f.return_refinement.is_some()
                && sig.requires.len() == f.requires.len()
                && sig.ensures.len() == f.ensures.len()
                && sig.params.len() == f.params.len()
                && sig.params.iter().zip(&f.params).all(|(a, b)| {
                    a.mode == b.mode
                        && (a.name.name == "self") == (b.name.name == "self")
                        && src
                            .spaced(owner, Some(&a.ty), &subst, d)
                            .contract(&src.spaced(m, Some(&b.ty), &impl_vars, d))
                })
                && src
                    .spaced(owner, sig.ret.as_ref(), &subst, d)
                    .contract(&src.spaced(m, f.ret.as_ref(), &impl_vars, d));
        }
        if !valid {
            d.push(Diagnostic::error(
                CONTRACT,
                i.span,
                "impl methods must match the trait contract exactly",
            ));
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Arg {
    Const(u64),
    Type(Ty),
}
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct Bound {
    owner: usize,
    name: String,
    args: Vec<Arg>,
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Root {
    Struct(crate::types::StructId),
    Enum(crate::types::EnumId),
    Prim(&'static str),
}
fn has_equalities(params: &[GenericParam]) -> bool {
    params
        .iter()
        .flat_map(|p| &p.bounds)
        .any(|b| !b.equalities.is_empty())
}
fn root(ty: &Ty) -> Option<Root> {
    match ty {
        Ty::Struct { id, .. } => Some(Root::Struct(*id)),
        Ty::Enum { id, .. } => Some(Root::Enum(*id)),
        Ty::Prim(p) => Some(Root::Prim(p.as_str())),
        _ => None,
    }
}
#[derive(Clone)]
struct IndexedImpl<'a> {
    index: usize,
    scope_idx: usize,
    decl: &'a silex_ast::ImplDecl,
    pattern: Ty,
    key: Bound,
}
#[derive(Clone)]
struct ConstantProvider<'a> {
    scope_idx: usize,
    decl: &'a silex_ast::ImplDecl,
    tr: &'a silex_ast::TraitDecl,
    pattern: Ty,
}
type Selection = (Option<FnId>, Vec<Ty>, usize, usize);
type ProjectionKey = (usize, String, Vec<Ty>);
type Query = (Ty, Option<Bound>);
type Candidates<'a> = BTreeMap<(usize, String), Vec<IndexedImpl<'a>>>;
#[derive(Default, Clone)]
pub(crate) struct ImplIndex<'a> {
    declarations: Vec<&'a silex_ast::ImplDecl>,
    binding_scopes: std::collections::HashMap<Span, usize>,
    associated: Vec<ConstantProvider<'a>>,
    nominal: BTreeMap<Root, (usize, &'a [GenericParam])>,
    ready: bool,
    // Structural evidence is unavailable while nominal types are stubs.
    deferred: Option<std::cell::RefCell<Vec<(Ty, Span)>>>,
    checking: std::cell::RefCell<std::collections::HashSet<(Ty, Span)>>,
    normalized: std::cell::RefCell<std::collections::HashMap<ProjectionKey, Ty>>,
    projection_depth: std::cell::Cell<usize>,
    array_members: std::cell::RefCell<std::collections::HashSet<Span>>,
    ground_by_bound: std::collections::HashMap<(Ty, Bound), Vec<IndexedImpl<'a>>>,
    ground_by_target: std::collections::HashMap<Ty, Vec<IndexedImpl<'a>>>,
    ground_all: BTreeMap<Root, Candidates<'a>>,
    generic: BTreeMap<Root, Candidates<'a>>,
    cache: std::cell::RefCell<std::collections::HashMap<Query, Option<Selection>>>,
}
impl<'a> ResolvedModule<'a> {
    pub(super) fn dispatch_parts<'t>(&self, ty: &'t Ty) -> Option<(Bound, &'t [Ty])> {
        let Ty::Enum { id, args } = ty else {
            return None;
        };
        let (owner, name, offset) = self.dispatch.get(id)?;
        let (actual, members) = args.split_at_checked(*offset)?;
        Some((
            Bound {
                owner: *owner,
                name: name.clone(),
                args: actual.iter().cloned().map(Arg::Type).collect(),
            },
            members,
        ))
    }
    pub(super) fn valid_dispatch(&self, ty: &Ty, span: Span, d: &mut DiagBag) -> bool {
        fn safe(t: &BaseType, used: &mut BTreeSet<String>) -> bool {
            match &t.kind {
                K::Named { name, args } => {
                    name.name != "Self" && args.iter().all(|a| safe(a, used))
                }
                K::AssocProj { base, member, .. } if base.name == "Self" => {
                    used.insert(member.name.clone());
                    true
                }
                K::Array { elem, len } => {
                    !matches!(len,ArrayLen::Associated{base,..} if base.name=="Self")
                        && safe(elem, used)
                }
                K::Slice(elem) | K::MutSlice(elem) => safe(elem, used),
                _ => true,
            }
        }
        if let Some(queue) = &self.impls.deferred {
            queue.borrow_mut().push((ty.clone(), span));
            return true;
        }
        let Some((bound, members)) = self.dispatch_parts(ty) else {
            return false;
        };
        if bound.owner == usize::MAX || ty.unresolved() || !(1..=64).contains(&members.len()) {
            return false;
        }
        let scope = self.scope_at(bound.owner);
        let Some((_, tr)) = scope.traits.get(&bound.name) else {
            return false;
        };
        if tr.type_params.len() != bound.args.len() || tr.type_params.iter().any(|p| p.is_const) {
            return false;
        }
        if !charge(
            &self.instances,
            (1 + tr.methods.len()).saturating_mul(members.len()),
            span,
            d,
        ) {
            return false;
        }
        let mut used = BTreeSet::new();
        for f in &tr.methods {
            if !f.type_params.is_empty()
                || f.params.first().is_none_or(|p| p.name.name != "self")
                || !f
                    .params
                    .iter()
                    .skip(1)
                    .map(|p| &p.ty)
                    .chain(&f.ret)
                    .all(|t| safe(&t.base, &mut used))
            {
                return false;
            }
        }
        let mut seen = std::collections::HashSet::new();
        let mut common = BTreeMap::new();
        for t in members {
            if !seen.insert(t) || t.is_second_class(&self.type_env()) {
                return false;
            }
            let Some(sel) = self.select(None, t, Some(&bound), None, 0, span, d) else {
                return false;
            };
            for name in &used {
                let actual = self.selected_type(&sel, name, 0, span, d);
                if actual.unresolved()
                    || common
                        .insert(name, actual.clone())
                        .is_some_and(|prev| prev != actual)
                {
                    return false;
                }
            }
        }
        true
    }
    fn binding_type(
        &self,
        owner: usize,
        i: &'a silex_ast::ImplDecl,
        name: &str,
        d: &mut DiagBag,
    ) -> Ty {
        let Some(binding) = i.assoc_types.iter().find(|a| a.name.name == name) else {
            d.push(Diagnostic::error(
                ErrorCode::E0230_UNKNOWN_ASSOC_TYPE,
                i.span,
                "unknown associated type",
            ));
            return Ty::Error;
        };
        let depth = self.impls.projection_depth.get();
        if depth >= 32 || exhausted(d) {
            if !exhausted(d) {
                d.push(Diagnostic::error(
                    ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                    binding.span,
                    "associated type expansion depth exceeded",
                ));
            }
            return Ty::Error;
        }
        let source = self.scope_at(owner);
        if !charge(
            &self.instances,
            source.clone_cost() + i.type_params.len(),
            binding.span,
            d,
        ) {
            return Ty::Error;
        }
        self.impls.projection_depth.set(depth + 1);
        let mut scope = source.clone();
        scope.self_impl = Some(i);
        scope.current_params = &i.type_params;
        let names = i
            .type_params
            .iter()
            .map(|p| p.name.clone())
            .collect::<Vec<_>>();
        let target = self
            .types_in(source)
            .with_params(&i.type_params)
            .resolve_base_type(&i.target, &names, false, d);
        scope.bindings.insert("Self".into(), target);
        let ty = self
            .types_in(&scope)
            .resolve_base_type(&binding.ty.base, &names, true, d);
        self.impls.projection_depth.set(depth);
        ty
    }
    pub(crate) fn assoc_type(
        &self,
        scope: &Scope<'a>,
        params: &[GenericParam],
        base: &Ident,
        member: &Ident,
        names: &[String],
        d: &mut DiagBag,
    ) -> Ty {
        if base.name == "Self"
            && let Some(i) = scope.self_impl
        {
            let owner = self
                .impls
                .binding_scopes
                .get(&i.span)
                .copied()
                .unwrap_or(self.previous.len());
            return self.binding_type(owner, i, &member.name, d);
        }
        let mut choices = vec![];
        if base.name == "Self" {
            for (owner, tr) in scope.traits.values() {
                if scope
                    .current_trait
                    .is_some_and(|current| std::ptr::eq(current, *tr))
                    && tr.assoc_types.iter().any(|a| a.name == member.name)
                {
                    choices.push((
                        *owner,
                        tr.name.name.clone(),
                        tr.type_params
                            .iter()
                            .filter_map(|p| {
                                names
                                    .iter()
                                    .position(|n| n == &p.name)
                                    .map(|i| Ty::TypeParam(u32::try_from(i).unwrap()))
                            })
                            .collect::<Vec<_>>(),
                    ));
                }
            }
        } else if let Some(p) = params
            .iter()
            .chain(
                scope
                    .current_trait
                    .into_iter()
                    .flat_map(|tr| &tr.type_params),
            )
            .find(|p| p.name == base.name)
        {
            for b in &p.bounds {
                if let K::Named { name, args } = &b.kind
                    && let Some(&(owner, tr)) = scope.traits.get(&name.name)
                    && tr.assoc_types.iter().any(|a| a.name == member.name)
                {
                    choices.push((
                        owner,
                        name.name.clone(),
                        args.iter()
                            .map(|a| {
                                self.types_in(scope)
                                    .with_params(params)
                                    .resolve_base_type(a, names, true, d)
                            })
                            .collect(),
                    ));
                }
            }
        }
        choices.dedup();
        let receiver = scope.bindings.get(&base.name).cloned().or_else(|| {
            names
                .iter()
                .position(|n| n == &base.name)
                .map(|i| Ty::TypeParam(u32::try_from(i).unwrap()))
        });
        if choices.len() != 1 || receiver.is_none() {
            d.push(Diagnostic::error(
                if choices.len() > 1 {
                    ErrorCode::E0232_AMBIGUOUS_ASSOC_TYPE
                } else {
                    ErrorCode::E0230_UNKNOWN_ASSOC_TYPE
                },
                member.span,
                "projection requires one matching trait bound",
            ));
            return Ty::Error;
        }
        let (owner, trait_name, args) = choices.pop().unwrap();
        Ty::AssocProj {
            receiver: Box::new(receiver.unwrap()),
            owner,
            trait_name,
            args,
            member: member.name.clone(),
        }
    }
    pub(crate) fn substitute(&self, t: &Ty, args: &[Ty], span: Span, d: &mut DiagBag) -> Ty {
        self.substitute_in(None, t, args, span, d)
    }

    fn substitute_in(
        &self,
        caller: Option<FnId>,
        t: &Ty,
        args: &[Ty],
        span: Span,
        d: &mut DiagBag,
    ) -> Ty {
        let mut ty = self.instances.substitute(t, args, span, d);
        if ty.contains_type_param() {
            let context = caller.map(|id| {
                (
                    self.function_types(id),
                    self.fn_sigs[id.0 as usize].type_params.as_slice(),
                )
            });
            self.normalize(&mut ty, context, 0, span, d);
        }
        // Substitution can join two individually small generic types into
        // an oversized layout, even below a container such as Option.
        if t.contains_type_param()
            && !ty.contains_type_param()
            && !self.reserve_fields(&ty, span, d)
        {
            return Ty::Error;
        }
        ty
    }

    fn reserve_fields(&self, ty: &Ty, span: Span, d: &mut DiagBag) -> bool {
        match ty {
            Ty::Struct { args, .. } | Ty::Enum { args, .. } if !args.is_empty() => {
                self.instances.reserve(
                    &self.type_env(),
                    None,
                    std::slice::from_ref(ty),
                    &[],
                    span,
                    d,
                )
            }
            Ty::Option(elem) | Ty::Slice(elem) | Ty::MutSlice(elem) | Ty::Array { elem, .. } => {
                self.reserve_fields(elem, span, d)
            }
            Ty::Result { ok, err } => {
                self.reserve_fields(ok, span, d) && self.reserve_fields(err, span, d)
            }
            _ => true,
        }
    }

    pub(super) fn body_type(
        &self,
        id: FnId,
        t: &Ty,
        args: &[Ty],
        span: Span,
        d: &mut DiagBag,
    ) -> Ty {
        self.substitute_in(Some(id), t, args, span, d)
    }

    pub(super) fn in_caller(&self, ty: &mut Ty, caller: Option<FnId>, span: Span, d: &mut DiagBag) {
        if !ty.contains_type_param() {
            return;
        }
        if let Some(id) = caller {
            let lookup = self.function_types(id);
            let names = &self.fn_sigs[id.0 as usize].type_params;
            self.normalize(ty, Some((lookup, names)), 0, span, d);
        } else if let Some(params) = self.scope.params_at(span) {
            let names = params.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
            self.normalize(
                ty,
                Some((self.types_in(&self.scope).with_params(params), &names)),
                0,
                span,
                d,
            );
        }
    }

    // Selection deliberately excludes equalities. Both ordinary projections and
    // post-selection checks use the selected declaration and its substitution.
    fn selected_type(
        &self,
        selection: &Selection,
        member: &str,
        depth: usize,
        span: Span,
        d: &mut DiagBag,
    ) -> Ty {
        let (_, actual, scope, i) = selection;
        let key = (!actual.iter().any(Ty::contains_type_param))
            .then(|| (*i, member.to_owned(), actual.clone()));
        if let Some(key) = &key
            && let Some(hit) = self.impls.normalized.borrow().get(key)
        {
            return self.instances.copy_normalized(hit, span, d);
        }
        let binding = self.binding_type(*scope, self.impls.declarations[*i], member, d);
        let mut ty = self.instances.substitute(&binding, actual, span, d);
        self.normalize(&mut ty, None, depth, span, d);
        if ty.is_second_class(&self.type_env()) {
            d.push(Diagnostic::error(
                ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                span,
                "associated type must be first class",
            ));
            return Ty::Error;
        }
        if let Some(key) = key
            && !d.has_errors()
            && !ty.unresolved()
        {
            self.impls.normalized.borrow_mut().insert(key, ty.clone());
        }
        ty
    }

    fn normalize(
        &self,
        t: &mut Ty,
        context: Option<(TypeLookup<'_, '_>, &[String])>,
        depth: usize,
        span: Span,
        d: &mut DiagBag,
    ) {
        if depth > 32
            || !self.instances.charge_normalization()
            || !charge(&self.instances, 1, span, d)
        {
            if !exhausted(d) {
                d.push(Diagnostic::error(
                    ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                    span,
                    "projection normalization limit exceeded",
                ));
            }
            *t = Ty::Error;
            return;
        }
        let mut child = |ty: &mut Ty| self.normalize(ty, context, depth + 1, span, d);
        match t {
            Ty::AssocProj {
                receiver,
                owner,
                trait_name,
                args,
                member,
            } => {
                child(receiver);
                args.iter_mut().for_each(child);

                let bound = Bound {
                    owner: *owner,
                    name: trait_name.clone(),
                    args: args.iter().cloned().map(Arg::Type).collect(),
                };
                if receiver.contains_type_param() || args.iter().any(Ty::contains_type_param) {
                    if let (Ty::TypeParam(index), Some((lookup, names))) = (&**receiver, context)
                        && let Some(p) = lookup.params.get(*index as usize)
                        && let Some(mut rhs) = self.declared(lookup, p, names, &bound, member, d)
                    {
                        self.normalize(&mut rhs, context, depth + 1, span, d);
                        *t = rhs;
                    }
                    return;
                }
                let Some(selection) = self.select(None, receiver, Some(&bound), None, 0, span, d)
                else {
                    d.push(Diagnostic::error(
                        CONTRACT,
                        span,
                        "no unique implementation for associated type",
                    ));
                    *t = Ty::Error;
                    return;
                };
                *t = self.selected_type(&selection, member, depth + 1, span, d);
            }
            Ty::Struct { args, .. } | Ty::Enum { args, .. } => args.iter_mut().for_each(child),
            Ty::Result { ok, err } => {
                child(ok);
                child(err);
            }
            Ty::Array { elem, .. }
            | Ty::ProjectedArray { elem, .. }
            | Ty::Slice(elem)
            | Ty::MutSlice(elem)
            | Ty::Option(elem)
            | Ty::Spsc(_, elem, _) => child(elem),
            _ => {}
        }
    }
    pub(crate) fn prepare_impls(&mut self, module: &'a Module, d: &mut DiagBag) {
        self.impls.ready = false;
        self.impls.deferred = Some(std::cell::RefCell::default());
        let mut providers = vec![];
        for item in &module.items {
            let (key, params) = match item {
                TopItem::Struct(x) => (
                    Root::Struct(self.scope.struct_map[&x.name.name]),
                    &x.type_params,
                ),
                TopItem::Enum(x) => (
                    Root::Enum(self.scope.enum_map[&x.name.name]),
                    &x.type_params,
                ),
                TopItem::Impl(i) => {
                    if !i.consts.is_empty()
                        && let Some(K::Named { name, .. }) = i.trait_ref.as_ref().map(|r| &r.kind)
                        && let Some(&(_, tr)) = self.scope.traits.get(&name.name)
                    {
                        providers.push((i, tr));
                    }
                    continue;
                }
                _ => continue,
            };
            if params.iter().any(|p| !p.bounds.is_empty()) {
                self.impls
                    .nominal
                    .insert(key, (self.previous.len(), params));
            }
        }
        // A provider target can itself need a later provider. Each successful
        // round removes at least one item. Type resolution charges every retry.
        while !providers.is_empty() {
            let before = providers.len();
            let mut pending = DiagBag::new();
            providers.retain(|&(i, tr)| {
                let names = i
                    .type_params
                    .iter()
                    .map(|p| p.name.clone())
                    .collect::<Vec<_>>();
                let mut attempt = DiagBag::new();
                let pattern = self
                    .types_in(&self.scope)
                    .with_params(&i.type_params)
                    .resolve_base_type(&i.target, &names, false, &mut attempt);
                if attempt.has_errors() {
                    if attempt.items().iter().all(|e| e.code == CONTRACT) {
                        pending.extend(attempt);
                        return true;
                    }
                    d.extend(attempt);
                    return false;
                }
                self.impls.associated.push(ConstantProvider {
                    scope_idx: self.previous.len(),
                    decl: i,
                    tr,
                    pattern,
                });
                self.impls.cache.get_mut().clear();
                false
            });
            if providers.len() == before || exhausted(d) {
                d.extend(pending);
                break;
            }
        }
        // Resolve projected trait arguments after all constant providers.
        for item in &module.items {
            if let TopItem::Impl(i) = item {
                self.impls
                    .binding_scopes
                    .insert(i.span, self.previous.len());
                self.index_impl(i, d);
            }
        }
        self.impls.ready = true;
        for item in &module.items {
            let params = match item {
                TopItem::Impl(x) => &x.type_params,
                TopItem::Fn(x) => &x.type_params,
                TopItem::Struct(x) => &x.type_params,
                TopItem::Enum(x) => &x.type_params,
                _ => continue,
            };
            let names = params.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
            if let TopItem::Impl(i) = item {
                self.types_in(&self.scope)
                    .with_params(&i.type_params)
                    .resolve_base_type(&i.target, &names, false, d);
            }
            self.validate_bounds(self.types_in(&self.scope).with_params(params), &names, d);
        }
        for item in &module.items {
            match item {
                TopItem::Trait(tr) => {
                    let lookup = self.types_in(&self.scope).with_params(&tr.type_params);
                    let names = tr
                        .type_params
                        .iter()
                        .map(|p| p.name.clone())
                        .collect::<Vec<_>>();
                    for member in &tr.assoc_types {
                        for decl in &member.bounds {
                            self.bound(lookup, decl, &names, &[], d);
                        }
                    }
                    for method in &tr.methods {
                        if !has_equalities(&method.type_params) {
                            continue;
                        }
                        if !charge(
                            &self.instances,
                            self.scope.clone_cost()
                                + tr.type_params.len()
                                + method.type_params.len(),
                            method.span,
                            d,
                        ) {
                            return;
                        }
                        let mut scope = self.scope.clone();
                        scope.current_trait = Some(tr);
                        let mut params = tr.type_params.clone();
                        params.push(GenericParam {
                            name: "Self".into(),
                            bounds: vec![],
                            span: tr.span,
                            is_const: false,
                        });
                        params.extend_from_slice(&method.type_params);
                        let names = params.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
                        self.validate_bounds(self.types_in(&scope).with_params(&params), &names, d);
                    }
                }
                TopItem::Impl(i) => {
                    for method in &i.methods {
                        // Inherited bounds belong to the trait's lexical scope.
                        if method.name.name.contains("$default")
                            || !has_equalities(&method.type_params)
                        {
                            continue;
                        }
                        if !charge(
                            &self.instances,
                            self.scope.clone_cost() + method.type_params.len(),
                            method.span,
                            d,
                        ) {
                            return;
                        }
                        let mut scope = self.scope.clone();
                        scope.self_impl = Some(i);
                        let names = method
                            .type_params
                            .iter()
                            .map(|p| p.name.clone())
                            .collect::<Vec<_>>();
                        let target = self
                            .types_in(&scope)
                            .with_params(&i.type_params)
                            .resolve_base_type(&i.target, &names, false, d);
                        scope.bindings.insert("Self".into(), target);
                        self.validate_bounds(
                            self.types_in(&scope).with_params(&method.type_params),
                            &names,
                            d,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    pub(super) fn validate_bindings(&mut self, module: &'a Module, d: &mut DiagBag) {
        self.impls.cache.get_mut().clear();
        self.impls.normalized.get_mut().clear();
        if let Some(queue) = self.impls.deferred.take() {
            for (ty, span) in queue.into_inner() {
                if self.dispatch_parts(&ty).is_some() {
                    if !self.valid_dispatch(&ty, span, d) {
                        d.push(Diagnostic::error(
                            ErrorCode::E0236_INVALID_DYN_TRAIT,
                            span,
                            "invalid dispatch member or method signature",
                        ));
                    }
                } else {
                    self.nominal_bounds(&ty, None, span, d);
                }
            }
        }
        for item in &module.items {
            if let TopItem::Impl(i) = item {
                let names = i
                    .type_params
                    .iter()
                    .map(|p| p.name.clone())
                    .collect::<Vec<_>>();
                let lookup = self.types_in(&self.scope).with_params(&i.type_params);
                let head = i
                    .trait_ref
                    .as_ref()
                    .and_then(|r| self.bound(lookup, r, &names, &[], d));
                for binding in &i.assoc_types {
                    let mut ty = self.binding_type(self.previous.len(), i, &binding.name.name, d);
                    let Some(head) = &head else {
                        continue;
                    };
                    let Some((_, tr)) = self.scope.traits.get(&head.name) else {
                        continue;
                    };
                    let Some(member) = tr.assoc_types.iter().find(|a| a.name == binding.name.name)
                    else {
                        continue;
                    };
                    if member.bounds.is_empty() {
                        continue;
                    }
                    // Apply explicit equalities before using declaration evidence.
                    self.normalize(&mut ty, Some((lookup, &names)), 0, binding.span, d);
                    let actual = head
                        .args
                        .iter()
                        .map(|arg| match arg {
                            Arg::Type(t) => t.clone(),
                            Arg::Const(_) => Ty::Error,
                        })
                        .collect::<Vec<_>>();
                    let defining = self
                        .types_in(self.scope_at(head.owner))
                        .with_params(&tr.type_params);
                    let formals = tr
                        .type_params
                        .iter()
                        .map(|p| p.name.clone())
                        .collect::<Vec<_>>();
                    for decl in &member.bounds {
                        let ok = self
                            .bound(defining, decl, &formals, &actual, d)
                            .is_some_and(|required| match &ty {
                                Ty::TypeParam(index) => {
                                    i.type_params.get(*index as usize).is_some_and(|p| {
                                        p.bounds.iter().any(|b| {
                                            self.bound(lookup, b, &names, &[], d).as_ref()
                                                == Some(&required)
                                        })
                                    })
                                }
                                Ty::AssocProj { .. } => self.projection_proves(&ty, &required, d),
                                _ if required.name == "Copy" => {
                                    self.proves_copy(&ty, &i.type_params, &[], d)
                                }
                                _ => self
                                    .select(None, &ty, Some(&required), None, 0, binding.span, d)
                                    .is_some(),
                            });
                        if !ok {
                            d.push(Diagnostic::error(
                                CONTRACT,
                                binding.span,
                                "associated type does not satisfy its declared bound",
                            ));
                        }
                    }
                }
            }
        }
    }
    fn validate_bounds(&self, lookup: TypeLookup<'_, '_>, names: &[String], d: &mut DiagBag) {
        for p in lookup.params {
            let mut seen = std::collections::HashMap::new();
            let before = self.unresolved.get();
            for decl in &p.bounds {
                let Some(bound) = self.bound(lookup, decl, names, &[], d) else {
                    continue;
                };
                if bound.name == "Copy" && !decl.equalities.is_empty() {
                    d.push(Diagnostic::error(
                        CONTRACT,
                        decl.span,
                        "Copy takes no arguments or equalities",
                    ));
                    continue;
                }
                for eq in &decl.equalities {
                    let mut rhs = self.equality(lookup, names, &bound, eq, d);
                    if rhs.contains_type_param() {
                        self.normalize(&mut rhs, Some((lookup, names)), 0, eq.span, d);
                    }
                    if let Some(prev) = seen.insert((bound.clone(), &eq.name.name), rhs.clone()) {
                        self.matches_equality(&prev, &rhs, before, eq.span, d);
                    }
                }
            }
        }
    }

    fn equality(
        &self,
        lookup: TypeLookup<'_, '_>,
        names: &[String],
        bound: &Bound,
        eq: &silex_ast::AssocBinding,
        d: &mut DiagBag,
    ) -> Ty {
        let Some((_, tr)) = lookup.scope.traits.get(&bound.name) else {
            return Ty::Error;
        };
        if !charge(
            &self.instances,
            tr.assoc_types.len() + crate::const_generics::type_cost(&eq.ty.base),
            eq.span,
            d,
        ) {
            return Ty::Error;
        }
        if !tr.assoc_types.iter().any(|n| n.name == eq.name.name) {
            d.push(Diagnostic::error(
                ErrorCode::E0230_UNKNOWN_ASSOC_TYPE,
                eq.name.span,
                "unknown associated type in bound",
            ));
            return Ty::Error;
        }
        lookup.resolve_base_type(&eq.ty.base, names, true, d)
    }

    fn declared(
        &self,
        lookup: TypeLookup<'_, '_>,
        p: &GenericParam,
        names: &[String],
        bound: &Bound,
        member: &str,
        d: &mut DiagBag,
    ) -> Option<Ty> {
        for b in &p.bounds {
            if !charge(&self.instances, b.equalities.len() + 1, b.span, d) {
                return None;
            }
            if let Some(eq) = b.equalities.iter().find(|e| e.name.name == member)
                && self.bound(lookup, b, names, &[], d).as_ref() == Some(bound)
            {
                return Some(self.equality(lookup, names, bound, eq, d));
            }
        }
        None
    }

    fn matches_equality(
        &self,
        actual: &Ty,
        required: &Ty,
        before: usize,
        span: Span,
        d: &mut DiagBag,
    ) -> bool {
        // A pending array length is represented by zero until const evaluation.
        if actual == required || (self.staging && self.unresolved.get() != before) {
            return true;
        }
        if !required.is_error() && !actual.is_error() && !exhausted(d) {
            d.push(Diagnostic::error(
                ErrorCode::E0234_ASSOC_TYPE_MISMATCH,
                span,
                "associated type does not match the required equality",
            ));
        }
        false
    }
    pub(crate) fn nominal_bounds(&self, t: &Ty, caller: Option<FnId>, span: Span, d: &mut DiagBag) {
        if !self.impls.ready || self.impls.nominal.is_empty() {
            return;
        }
        let args = match t {
            Ty::Struct { args, .. } | Ty::Enum { args, .. } => args,
            Ty::Slice(elem)
            | Ty::MutSlice(elem)
            | Ty::Array { elem, .. }
            | Ty::ProjectedArray { elem, .. }
            | Ty::Option(elem) => return self.nominal_bounds(elem, caller, span, d),
            Ty::Result { ok, err } => {
                self.nominal_bounds(ok, caller, span, d);
                return self.nominal_bounds(err, caller, span, d);
            }
            _ => return,
        };
        for a in args {
            self.nominal_bounds(a, caller, span, d);
        }
        let Some(&(owner, params)) = self.impls.nominal.get(&root(t).unwrap()) else {
            return;
        };
        if caller.is_none() && t.contains_type_param() && self.scope.params_at(span).is_none() {
            return;
        }
        if let Some(queue) = &self.impls.deferred {
            queue.borrow_mut().push((t.clone(), span));
            return;
        }
        let key = (t.clone(), span);
        if self.impls.checking.borrow().len() >= 32 {
            d.push(Diagnostic::error(
                ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                span,
                "nominal bound depth exceeded",
            ));
            return;
        }
        if !self.impls.checking.borrow_mut().insert(key.clone()) {
            return;
        }
        if !self.satisfied(caller, self.scope_at(owner), params, args, 0, span, d) {
            d.push(Diagnostic::error(
                CONTRACT,
                span,
                "nominal type argument does not satisfy its trait bounds",
            ));
        }
        self.impls.checking.borrow_mut().remove(&key);
    }
    pub(crate) fn index_impl(&mut self, i: &'a silex_ast::ImplDecl, d: &mut DiagBag) {
        let names: Vec<_> = i.type_params.iter().map(|p| p.name.clone()).collect();
        let ty = self
            .types_in(&self.scope)
            .with_params(&i.type_params)
            .resolve_base_type(&i.target, &names, false, d);
        let Some(root) = root(&ty) else {
            return;
        };
        // An empty name cannot match any source trait obligation.
        let key = if let Some(r) = &i.trait_ref {
            let Some(key) = self.bound(
                self.types_in(&self.scope).with_params(&i.type_params),
                r,
                &names,
                &[],
                d,
            ) else {
                return;
            };
            key
        } else {
            Bound {
                owner: self.previous.len(),
                name: String::new(),
                args: vec![],
            }
        };
        let bucket = (key.owner, key.name.clone());
        let index = self.impls.declarations.len();
        self.impls.declarations.push(i);
        let entry = IndexedImpl {
            index,
            scope_idx: self.previous.len(),
            decl: i,
            pattern: ty.clone(),
            key: key.clone(),
        };

        self.impls.cache.get_mut().clear();
        if i.type_params.is_empty() {
            self.impls
                .ground_by_bound
                .entry((ty.clone(), key))
                .or_default()
                .push(entry.clone());
            self.impls
                .ground_by_target
                .entry(ty)
                .or_default()
                .push(entry.clone());
            self.impls
                .ground_all
                .entry(root)
                .or_default()
                .entry(bucket)
                .or_default()
                .push(entry);
        } else {
            self.impls
                .generic
                .entry(root)
                .or_default()
                .entry(bucket)
                .or_default()
                .push(entry);
        }
    }

    fn bound(
        &self,
        lookup: TypeLookup<'_, '_>,
        t: &BaseType,
        params: &[String],
        actual: &[Ty],
        d: &mut DiagBag,
    ) -> Option<Bound> {
        let K::Named { name, args } = &t.kind else {
            return None;
        };
        if !charge(
            &self.instances,
            crate::const_generics::type_cost(t),
            t.span,
            d,
        ) {
            return None;
        }
        let scope = lookup.scope;
        if copy_marker(t) {
            return Some(Bound {
                owner: usize::MAX,
                name: "Copy".into(),
                args: vec![],
            });
        }
        let owner = scope.traits.get(&name.name)?.0;
        let args = args
            .iter()
            .map(|a| match &a.kind {
                K::ConstValue(n) => Arg::Const(self.checked_length(*n, a.span, d)),
                K::Named { name, args }
                    if args.is_empty()
                        && !params.contains(&name.name)
                        && scope.const_map.contains_key(&name.name) =>
                {
                    Arg::Const(self.length(scope, &ArrayLen::Named(name.clone()), d))
                }
                _ => {
                    let ty = lookup.resolve_base_type(a, params, true, d);
                    Arg::Type(if actual.is_empty() {
                        ty
                    } else {
                        self.instances.substitute(&ty, actual, t.span, d)
                    })
                }
            })
            .collect();
        Some(Bound {
            owner,
            name: name.name.clone(),
            args,
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn select(
        &self,
        caller: Option<FnId>,
        target: &Ty,
        bound: Option<&Bound>,
        method: Option<(&str, bool)>,
        depth: usize,
        span: Span,
        d: &mut DiagBag,
    ) -> Option<Selection> {
        // A fresh candidate bag must not restart an exhausted search.
        if exhausted(d) {
            return None;
        }
        if depth > 32 {
            d.push(Diagnostic::error(
                ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                span,
                "trait search depth exceeded",
            ));
            return None;
        }
        let root_key = root(target)?;
        // A symbolic obligation depends on the caller's declared bounds.
        let concrete = !target.contains_type_param()
            && bound.is_none_or(|b| {
                b.args
                    .iter()
                    .all(|a| !matches!(a,Arg::Type(t) if t.contains_type_param()))
            });
        let query = (concrete && method.is_none()).then(|| (target.clone(), bound.cloned()));
        if let Some(q) = &query
            && let Some(hit) = self.impls.cache.borrow().get(q)
        {
            return hit.clone();
        }
        let mut found = None;
        let mut mismatches = DiagBag::new();
        let mut inherent = None;
        let mut ambiguous = false;
        let ground_iter: Box<dyn Iterator<Item = &IndexedImpl<'a>> + '_> = if concrete {
            if let Some(b) = bound {
                match self.impls.ground_by_bound.get(&(target.clone(), b.clone())) {
                    Some(v) => Box::new(v.iter()),
                    None => Box::new(std::iter::empty()),
                }
            } else {
                match self.impls.ground_by_target.get(target) {
                    Some(v) => Box::new(v.iter()),
                    None => Box::new(std::iter::empty()),
                }
            }
        } else if let Some(buckets) = self.impls.ground_all.get(&root_key) {
            if let Some(b) = bound {
                match buckets.get(&(b.owner, b.name.clone())) {
                    Some(v) => Box::new(v.iter()),
                    None => Box::new(std::iter::empty()),
                }
            } else {
                Box::new(buckets.values().flatten())
            }
        } else {
            Box::new(std::iter::empty())
        };
        let generic_iter: Box<dyn Iterator<Item = &IndexedImpl<'a>> + '_> =
            if let Some(buckets) = self.impls.generic.get(&root_key) {
                if let Some(b) = bound {
                    match buckets.get(&(b.owner, b.name.clone())) {
                        Some(v) => Box::new(v.iter()),
                        None => Box::new(std::iter::empty()),
                    }
                } else {
                    Box::new(buckets.values().flatten())
                }
            } else {
                Box::new(std::iter::empty())
            };
        for cand in ground_iter.chain(generic_iter) {
            let i = cand.decl;
            if !charge(
                &self.instances,
                crate::const_generics::type_cost(&i.target) + i.type_params.len(),
                span,
                d,
            ) {
                return None;
            }
            let scope = self.scope_at(cand.scope_idx);
            let key = &cand.key;
            let mut slots = vec![None; i.type_params.len()];
            if !crate::check::unify_type_params(&cand.pattern, target, &mut slots) {
                continue;
            }
            if let Some(b) = bound
                && (b.owner != key.owner
                    || b.name != key.name
                    || b.args.len() != key.args.len()
                    || !key.args.iter().zip(&b.args).all(|(x, y)| match (x, y) {
                        (Arg::Type(x), Arg::Type(y)) => {
                            crate::check::unify_type_params(x, y, &mut slots)
                        }
                        _ => x == y,
                    }))
            {
                continue;
            }

            let Some(actual) = slots.into_iter().collect::<Option<Vec<_>>>() else {
                continue;
            };
            let id = if let Some((method, dot)) = method {
                let Some(f) = i.methods.iter().find(|f| {
                    f.name
                        .name
                        .rsplit_once('$')
                        .is_some_and(|(_, n)| n == method)
                }) else {
                    continue;
                };
                if let Some(caller) = caller {
                    let site = self.function_scope(caller);
                    if i.trait_ref.is_none() {
                        if !f.is_pub && site.module_path != scope.module_path {
                            continue;
                        }
                    } else if dot
                        && site
                            .traits
                            .get(&key.name)
                            .is_none_or(|(owner, _)| *owner != key.owner)
                    {
                        continue;
                    }
                }
                Some(*scope.fn_map.get(&f.name.name)?)
            } else {
                None
            };
            let mut probe = DiagBag::new();
            let matched = self.satisfied(
                caller,
                scope,
                &i.type_params,
                &actual,
                depth + 1,
                span,
                &mut probe,
            );
            for diag in probe.items() {
                if diag.code == ErrorCode::E0234_ASSOC_TYPE_MISMATCH {
                    mismatches.push(diag.clone());
                } else {
                    d.push(diag.clone());
                }
            }
            if exhausted(d) {
                return None;
            }
            if !matched {
                continue;
            }
            if i.trait_ref.is_none() && method.is_some() {
                inherent = Some((id, actual, cand.scope_idx, cand.index));
                continue;
            }
            // A later inherent candidate takes priority even if the traits
            // encountered so far disagree. Keep searching across both indexes.
            ambiguous |= found.is_some();
            found = Some((id, actual, cand.scope_idx, cand.index));
        }
        if inherent.is_none() && found.is_none() {
            d.extend(mismatches);
        }
        let found = inherent.or(if ambiguous { None } else { found });
        if let Some(q) = query
            && !d.has_errors()
        {
            self.impls.cache.borrow_mut().insert(q, found.clone());
        }
        found
    }
    // The projection already identifies its declaring trait. No impl search
    // or inference of equalities is permitted from a declaration alone.
    fn projection_bounds(&self, ty: &Ty, d: &mut DiagBag) -> Vec<Bound> {
        let Ty::AssocProj {
            owner,
            trait_name,
            args,
            member,
            ..
        } = ty
        else {
            return vec![];
        };
        let scope = self.scope_at(*owner);
        let Some((_, tr)) = scope.traits.get(trait_name) else {
            return vec![];
        };
        if !charge(
            &self.instances,
            tr.assoc_types.len() + tr.type_params.len(),
            tr.span,
            d,
        ) {
            return vec![];
        }
        let Some(a) = tr.assoc_types.iter().find(|a| a.name == *member) else {
            return vec![];
        };
        let names = tr
            .type_params
            .iter()
            .map(|p| p.name.clone())
            .collect::<Vec<_>>();
        let lookup = self.types_in(scope).with_params(&tr.type_params);
        a.bounds
            .iter()
            .filter_map(|b| self.bound(lookup, b, &names, args, d))
            .collect()
    }
    fn proves_copy(
        &self,
        ty: &Ty,
        formals: &[GenericParam],
        inherited: &[GenericParam],
        d: &mut DiagBag,
    ) -> bool {
        self.type_env().copy_with(ty, 0, &mut |leaf| match leaf {
            Ty::TypeParam(i) => inherited
                .get(*i as usize)
                .or_else(|| formals.get(*i as usize))
                .is_some_and(|p| {
                    p.bounds
                        .iter()
                        .any(|b| copy_marker(b) && b.equalities.is_empty())
                }),
            Ty::AssocProj { .. } => self
                .projection_bounds(leaf, d)
                .iter()
                .any(|b| b.name == "Copy"),
            _ => false,
        })
    }
    fn projection_proves(&self, ty: &Ty, required: &Bound, d: &mut DiagBag) -> bool {
        self.projection_bounds(ty, d).contains(required)
    }
    pub(super) fn project_next(
        &self,
        lookup: TypeLookup<'_, '_>,
        names: &[String],
        mut receiver: Ty,
        next: &Ident,
        d: &mut DiagBag,
    ) -> Ty {
        let mut choices = self.projection_bounds(&receiver, d);
        self.normalize(&mut receiver, Some((lookup, names)), 0, next.span, d);
        if let Ty::TypeParam(i) = receiver
            && let Some(p) = lookup.params.get(i as usize)
        {
            choices.extend(
                p.bounds
                    .iter()
                    .filter_map(|b| self.bound(lookup, b, names, &[], d)),
            );
        }
        let declares = |b: &Bound| {
            b.name != "Copy"
                && self
                    .scope_at(b.owner)
                    .traits
                    .get(&b.name)
                    .is_some_and(|(_, tr)| tr.assoc_types.iter().any(|a| a.name == next.name))
        };
        choices.retain(declares);
        if choices.is_empty() && !receiver.contains_type_param() {
            for (name, (owner, tr)) in &lookup.scope.traits {
                let b = Bound {
                    owner: *owner,
                    name: name.clone(),
                    args: vec![],
                };
                if tr.type_params.is_empty()
                    && declares(&b)
                    && self
                        .select(None, &receiver, Some(&b), None, 0, next.span, d)
                        .is_some()
                {
                    choices.push(b);
                }
            }
        }
        choices.dedup();
        if choices.len() != 1 {
            d.push(Diagnostic::error(
                ErrorCode::E0233_UNSUPPORTED_ASSOC_PROJECTION,
                next.span,
                "expected one associated type bound",
            ));
            return Ty::Error;
        }
        let b = choices.pop().unwrap();
        let Some(args) = b
            .args
            .into_iter()
            .map(|a| if let Arg::Type(t) = a { Some(t) } else { None })
            .collect()
        else {
            d.push(Diagnostic::error(
                CONTRACT,
                next.span,
                "unsupported constant projection",
            ));
            return Ty::Error;
        };
        Ty::AssocProj {
            receiver: Box::new(receiver),
            owner: b.owner,
            trait_name: b.name,
            args,
            member: next.name.clone(),
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn satisfied(
        &self,
        caller: Option<FnId>,
        scope: &Scope<'_>,
        params: &[GenericParam],
        args: &[Ty],
        depth: usize,
        span: Span,
        d: &mut DiagBag,
    ) -> bool {
        if params.len() != args.len() || !charge(&self.instances, params.len(), span, d) {
            return false;
        }
        let names: Vec<_> = params.iter().map(|p| p.name.clone()).collect();
        let lookup = self.types_in(scope).with_params(params);
        params.iter().zip(args).all(|(p, t)| {
            let mut normalized;
            let t = if !p.bounds.is_empty() && matches!(t, Ty::AssocProj { .. }) {
                normalized = t.clone();
                self.in_caller(&mut normalized, caller, span, d);
                &normalized
            } else {
                t
            };
            p.bounds.iter().all(|decl| {
                self.bound(lookup, decl, &names, args, d).is_some_and(|b| {
                    if b.name == "Copy" {
                        let formals = caller
                            .map(|id| self.function_types(id).params)
                            .or_else(|| self.scope.params_at(span))
                            .unwrap_or_default();
                        // Only the leading impl slots have hidden bounds. Keep
                        // method parameters at their original indices.
                        let inherited = caller
                            .filter(|id| self.generic_decls.get(id).is_some_and(|f| f.name.name.contains("$default")))
                            .and_then(|id| self.function_scope(id).self_impl)
                            .map_or(&[][..], |i| i.type_params.as_slice());
                        return decl.equalities.is_empty() && self.proves_copy(t, formals, inherited, d);
                    }
                    let before = self.unresolved.get();
                    let mut required = vec![];
                    for eq in &decl.equalities {
                        let raw = self.equality(lookup, &names, &b, eq, d);
                        let mut rhs = self.substitute(&raw, args, span, d);
                        if rhs.contains_type_param() {
                            self.in_caller(&mut rhs, caller, span, d);
                        }
                        required.push((&eq.name.name, rhs));
                    }
                    if matches!(t, Ty::AssocProj { .. }) {
                        return required.is_empty() && self.projection_proves(t, &b, d);
                    }
                    if let Ty::TypeParam(index) = t {
                        let (caller_scope, formals) = if let Some(id) = caller {
                            let Some(f) = self.generic_decls.get(&id) else {
                                return false;
                            };
                            let site = self.function_scope(id);
                            // Inherited bodies hide impl parameter names. Their leading
                            // slots still carry the impl's obligations in its own module.
                            if f.name.name.contains("$default")
                                && let Some(i) = site.self_impl
                                && (*index as usize) < i.type_params.len()
                            {
                                (
                                    self.scope_at(self.fn_scopes[id.0 as usize]),
                                    i.type_params.as_slice(),
                                )
                            } else {
                                (site, f.type_params.as_slice())
                            }
                        } else {
                            let Some(formals) = self.scope.params_at(span) else {
                                return false;
                            };
                            (&self.scope, formals)
                        };
                        if !charge(&self.instances, formals.len(), span, d) {
                            return false;
                        }
                        let caller_names =
                            formals.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
                        let caller_lookup = self.types_in(caller_scope).with_params(formals);
                        return formals.get(*index as usize).is_some_and(|p| {
                            p.bounds.iter().any(|decl| {
                                self.bound(caller_lookup, decl, &caller_names, &[], d)
                                    .as_ref()
                                    == Some(&b)
                            }) && required.iter().all(|(member, rhs)| {
                                let mut value =
                                    self.declared(caller_lookup, p, &caller_names, &b, member, d);
                                if let Some(ty) = &mut value
                                    && ty.contains_type_param()
                                {
                                    self.normalize(
                                        ty,
                                        Some((caller_lookup, &caller_names)),
                                        0,
                                        span,
                                        d,
                                    );
                                }
                                if let Some(value) = value {
                                    return self.matches_equality(&value, rhs, before, span, d);
                                }
                                // A plain bound proves only its own symbolic projection.
                                matches!(rhs, Ty::AssocProj {receiver, owner, trait_name, args, member: name}
                                    if receiver.as_ref() == t && *owner == b.owner && trait_name == &b.name
                                        && name == *member && args.len() == b.args.len()
                                        && args.iter().zip(&b.args).all(|(a, arg)| matches!(arg, Arg::Type(ty) if a == ty)))
                            })
                        });
                    }
                    let Some(selection) = self.select(caller, t, Some(&b), None, depth, span, d)
                    else {
                        return false;
                    };
                    required.iter().all(|(member, rhs)| {
                        let mut value = self.selected_type(&selection, member, 0, span, d);
                        if value.contains_type_param() {
                            self.in_caller(&mut value, caller, span, d);
                        }
                        self.matches_equality(&value, rhs, before, span, d)
                    })
                })
            })
        })
    }
    pub(super) fn check_bounds(
        &self,
        caller: FnId,
        id: FnId,
        args: &[Ty],
        span: Span,
        d: &mut DiagBag,
    ) {
        if let Some(f) = self.generic_decls.get(&id)
            && !self.satisfied(
                Some(caller),
                self.function_scope(id),
                &f.type_params,
                args,
                0,
                span,
                d,
            )
        {
            d.push(Diagnostic::error(
                CONTRACT,
                span,
                "type argument does not satisfy its trait bounds",
            ));
        }
    }
    pub(super) fn template_method(
        &self,
        id: FnId,
        root: &Ident,
        method: &Ident,
        method_args: &[BaseType],
        d: &mut DiagBag,
    ) -> Option<TemplateMethod> {
        let scope = self.function_scope(id);
        let names = &self.fn_sigs[id.0 as usize].type_params;
        let index = names.iter().position(|p| p == &root.name)?;
        let p = &self.generic_decls.get(&id)?.type_params[index];
        let mut matches = p.bounds.iter().enumerate().filter_map(|(slot, b)| {
            let K::Named { name, .. } = &b.kind else {
                return None;
            };
            let &(owner, tr) = scope.traits.get(&name.name)?;
            let sig = tr.methods.iter().find(|f| f.name.name == method.name)?;
            Some((slot, b, owner, tr, sig))
        });
        let (slot, b, ..) = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        let bound = self.bound(self.function_types(id), b, names, &[], d)?;
        self.trait_signature(
            id,
            Ty::TypeParam(u32::try_from(index).ok()?),
            slot,
            bound,
            method,
            method_args,
            d,
        )
    }
    pub(super) fn projection_method(
        &self,
        id: FnId,
        target: &Ty,
        method: &Ident,
        method_args: &[BaseType],
        d: &mut DiagBag,
    ) -> Option<(TemplateMethod, Bound)> {
        let mut choices = self.projection_bounds(target, d).into_iter().filter(|b| {
            b.name != "Copy"
                && self
                    .scope_at(b.owner)
                    .traits
                    .get(&b.name)
                    .is_some_and(|(_, tr)| tr.methods.iter().any(|f| f.name.name == method.name))
        });
        let bound = choices.next()?;
        if choices.next().is_some() {
            return None;
        }
        Some((
            self.trait_signature(id, target.clone(), 0, bound.clone(), method, method_args, d)?,
            bound,
        ))
    }
    pub(super) fn instantiate_projection_method(
        &self,
        id: FnId,
        target: &Ty,
        mut bound: Bound,
        method: &Ident,
        args: &[Ty],
        d: &mut DiagBag,
    ) -> Option<(FnId, Vec<Ty>)> {
        for a in &mut bound.args {
            if let Arg::Type(t) = a {
                *t = self.body_type(id, t, args, method.span, d);
            }
        }
        let (callee, actual, ..) = self.select(
            Some(id),
            target,
            Some(&bound),
            Some((&method.name, false)),
            0,
            method.span,
            d,
        )?;
        Some((callee?, actual))
    }
    #[allow(clippy::too_many_arguments)]
    fn trait_signature(
        &self,
        id: FnId,
        target: Ty,
        slot: usize,
        bound: Bound,
        method: &Ident,
        method_args: &[BaseType],
        d: &mut DiagBag,
    ) -> Option<TemplateMethod> {
        let names = &self.fn_sigs[id.0 as usize].type_params;
        let owner = bound.owner;
        let (_, tr) = self.scope_at(owner).traits.get(&bound.name)?;
        let sig = tr.methods.iter().find(|f| f.name.name == method.name)?;
        let mut formal = vec!["Self".to_owned()];
        let mut actual = vec![target];
        // The const expansion pass has already specialized the signature.
        for (param, arg) in tr.type_params.iter().zip(bound.args) {
            let Arg::Type(t) = arg else { return None };
            formal.push(param.name.clone());
            actual.push(t);
        }
        if sig.type_params.iter().any(|p| p.is_const) || sig.type_params.len() != method_args.len()
        {
            d.push(Diagnostic::error(CONTRACT, method.span, "bounded trait method calls require explicit type arguments and cannot use const parameters"));
            return None;
        }
        let method_actual: Vec<_> = method_args
            .iter()
            .map(|a| {
                self.function_types(id)
                    .resolve_base_type(a, names, false, d)
            })
            .collect();
        // Resolve method obligations with the same positional environment as
        // the signature. A bound can refer to Self, trait or method parameters.
        formal.extend(sig.type_params.iter().map(|p| p.name.clone()));
        actual.extend(method_actual);
        let params: Vec<_> = formal
            .iter()
            .take(1 + tr.type_params.len())
            .map(|name| GenericParam {
                name: name.clone(),
                bounds: vec![],
                span: method.span,
                is_const: false,
            })
            .chain(sig.type_params.iter().cloned())
            .collect();
        let source = self.scope_at(owner);
        if !charge(&self.instances, source.clone_cost(), method.span, d) {
            return None;
        }
        let mut lexical = source.clone();
        lexical.current_trait = Some(tr);
        lexical.current_params = &sig.type_params;
        if !self.satisfied(Some(id), &lexical, &params, &actual, 0, method.span, d) {
            d.push(Diagnostic::error(
                CONTRACT,
                method.span,
                "method type arguments do not satisfy trait bounds",
            ));
        }
        let lookup = self.types_in(&lexical);
        let mut resolve = |t: &SpacedType, parameter: bool| {
            let mut ty = lookup.resolve_spaced_type(t, &formal, parameter, "trait method", d);
            ty.ty = self.instances.substitute(&ty.ty, &actual, t.span, d);
            ty
        };
        Some(TemplateMethod {
            slot,
            receiver: sig.params.first().is_some_and(|p| p.name.name == "self"),
            params: sig
                .params
                .iter()
                .map(|p| (p.mode, resolve(&p.ty, true)))
                .collect(),
            ret: sig
                .ret
                .as_ref()
                .map_or_else(crate::types::SpacedTy::unit, |t| resolve(t, false)),
        })
    }
    // Instantiate only the bound chosen while checking the generic body.
    pub(super) fn bound_method(
        &self,
        id: FnId,
        args: &[Ty],
        index: usize,
        slot: usize,
        method: &Ident,
        d: &mut DiagBag,
    ) -> Option<(FnId, Vec<Ty>)> {
        let p = self.generic_decls.get(&id)?.type_params.get(index)?;
        let names = &self.fn_sigs[id.0 as usize].type_params;
        let bound = self.bound(self.function_types(id), p.bounds.get(slot)?, names, args, d)?;
        let (callee, actual, ..) = self.select(
            Some(id),
            args.get(index)?,
            Some(&bound),
            Some((&method.name, false)),
            0,
            method.span,
            d,
        )?;
        Some((callee?, actual))
    }
    pub(super) fn dot_method(
        &self,
        id: FnId,
        target: &Ty,
        method: &Ident,
        d: &mut DiagBag,
    ) -> Option<(FnId, Vec<Ty>)> {
        let (callee, args, ..) = self.select(
            Some(id),
            target,
            None,
            Some((&method.name, true)),
            0,
            method.span,
            d,
        )?;
        Some((callee?, args))
    }
    pub(super) fn method(
        &self,
        id: FnId,
        args: &[Ty],
        root: &Ident,
        explicit: &[BaseType],
        method: &Ident,
        d: &mut DiagBag,
    ) -> Option<(FnId, Vec<Ty>)> {
        let scope = self.function_scope(id);
        let names = &self.fn_sigs[id.0 as usize].type_params;
        if let Some(index) = names.iter().position(|p| p == &root.name) {
            let p = &self.generic_decls.get(&id)?.type_params[index];
            let mut found = None;
            for b in &p.bounds {
                let b = self.bound(self.function_types(id), b, names, args, d)?;
                if let Some((Some(f), actual, ..)) = self.select(
                    Some(id),
                    &args[index],
                    Some(&b),
                    Some((&method.name, false)),
                    0,
                    method.span,
                    d,
                ) {
                    if found.is_some() {
                        return None;
                    }
                    found = Some((f, actual));
                }
            }
            return found;
        }
        if root.name == "Self"
            && let Some(i) = scope.self_impl
            && let Some(f) = i.methods.iter().find(|f| {
                f.name
                    .name
                    .rsplit_once('$')
                    .is_some_and(|(_, n)| n == method.name)
            })
        {
            let owner = self.scope_at(self.fn_scopes[id.0 as usize]);
            return Some((
                *owner.fn_map.get(&f.name.name)?,
                args.get(..i.type_params.len())?.to_vec(),
            ));
        }
        let ast = BaseType {
            kind: K::Named {
                name: root.clone(),
                args: explicit.to_vec(),
            },
            span: root.span,
        };
        let ty = self
            .function_types(id)
            .resolve_base_type(&ast, names, false, d);
        let target = self.substitute(&ty, args, root.span, d);
        let (id, actual, ..) = self.select(
            Some(id),
            &target,
            None,
            Some((&method.name, false)),
            0,
            method.span,
            d,
        )?;
        Some((id?, actual))
    }
}

pub(super) struct TemplateMethod {
    pub slot: usize,
    pub receiver: bool,
    pub params: Vec<(silex_ast::ParamMode, crate::types::SpacedTy)>,
    pub ret: crate::types::SpacedTy,
}

type ProjectionChoices<'a, 'r> = (
    Option<&'a silex_ast::TraitConst>,
    Vec<(usize, &'a silex_ast::ConstDecl, &'r Ty, usize)>,
);
impl<'a> ResolvedModule<'a> {
    fn projection(
        &self,
        lookup: TypeLookup<'_, 'a>,
        base: &str,
        name: &str,
        span: Span,
        d: &mut DiagBag,
    ) -> Option<&'a silex_ast::TraitConst> {
        let scope = lookup.scope;
        if base == "Self" {
            return scope
                .current_trait?
                .consts
                .iter()
                .find(|c| c.name.name == name);
        }
        let p = lookup.params.iter().find(|p| p.name == base)?;
        if !charge(&self.instances, p.bounds.len(), span, d) {
            return None;
        }
        let mut choices = p.bounds.iter().filter_map(|b| {
            let K::Named { name: n, .. } = &b.kind else {
                return None;
            };
            let (_, tr) = scope.traits.get(&n.name)?;
            tr.consts.iter().find(|c| c.name.name == name)
        });
        let result = choices.next()?;
        if choices.next().is_some() {
            return None;
        }
        Some(result)
    }
    fn candidates(
        &self,
        lookup: TypeLookup<'_, 'a>,
        base: &str,
        name: &str,
        span: Span,
        params: &[String],
        d: &mut DiagBag,
    ) -> Option<ProjectionChoices<'a, '_>> {
        let scope = lookup.scope;
        let generic = params.iter().any(|n| n == base);
        let member = if generic {
            Some(self.projection(lookup, base, name, span, d)?)
        } else {
            None
        };
        let target = if generic || base == "Self" {
            None
        } else {
            let depth = self.impls.projection_depth.get();
            if depth >= 32 {
                d.push(Diagnostic::error(
                    ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                    span,
                    "associated constant type expansion limit exceeded",
                ));
                return None;
            }
            self.impls.projection_depth.set(depth + 1);
            let ty = lookup.resolve_base_type(
                &BaseType {
                    kind: K::Named {
                        name: Ident {
                            name: base.into(),
                            span,
                        },
                        args: vec![],
                    },
                    span,
                },
                params,
                false,
                d,
            );
            self.impls.projection_depth.set(depth);
            Some(ty)
        };
        let mut result = vec![];
        for cand in &self.impls.associated {
            if !charge(
                &self.instances,
                crate::const_generics::type_cost(&cand.decl.target) + cand.decl.type_params.len(),
                span,
                d,
            ) {
                return None;
            }
            if let Some(m) = member {
                let tr = cand.tr;
                if !tr.consts.iter().any(|x| std::ptr::eq(x, m)) {
                    continue;
                }
            } else if let Some(t) = &target {
                let mut slots = vec![None; cand.decl.type_params.len()];
                if !crate::check::unify_type_params(&cand.pattern, t, &mut slots) {
                    continue;
                }
                let Some(actual) = slots.into_iter().collect::<Option<Vec<_>>>() else {
                    continue;
                };
                if !self.satisfied(
                    None,
                    self.scope_at(cand.scope_idx),
                    &cand.decl.type_params,
                    &actual,
                    0,
                    span,
                    d,
                ) {
                    continue;
                }
            } else if !scope.self_impl.is_some_and(|i| std::ptr::eq(i, cand.decl)) {
                continue;
            }
            if let Some(c) = cand
                .decl
                .consts
                .iter()
                .find(|c| c.name.name.split_once('_').is_some_and(|(_, n)| n == name))
            {
                result.push((
                    cand.scope_idx,
                    c,
                    &cand.pattern,
                    cand.decl.type_params.len(),
                ));
            }
        }
        if !generic && result.len() != 1 {
            return None;
        }
        Some((member, result))
    }
    pub(crate) fn array_type(
        &self,
        lookup: TypeLookup<'_, 'a>,
        len: &ArrayLen,
        params: &[String],
        elem: Ty,
        d: &mut DiagBag,
    ) -> Ty {
        let elem = Box::new(elem);
        if let ArrayLen::Associated { base, member: name } = len {
            let span = base.span.merge(name.span);
            let base = &base.name;
            let name = &name.name;
            let Some((member, choices)) = self.candidates(lookup, base, name, span, params, d)
            else {
                d.push(Diagnostic::error(
                    CONTRACT,
                    span,
                    "missing or ambiguous associated constant",
                ));
                return Ty::Error;
            };
            let mut values = vec![];
            for (owner, c, t, n) in choices {
                let source = self.scope_at(owner);
                let len = if owner == self.previous.len()
                    && let Some(crate::types::ConstVal::Int {
                        bits,
                        negative: false,
                        ..
                    }) = self.values.get(&c.name.name)
                {
                    self.checked_length(u64::try_from(*bits).unwrap_or_default(), span, d)
                } else {
                    self.length(source, &ArrayLen::Named(c.name.clone()), d)
                };
                if !valid_array_len(len, &elem, self.target_layout) {
                    d.push(Diagnostic::error(
                        ErrorCode::E0214_INVALID_CONST,
                        span,
                        "array exceeds target object size",
                    ));
                    return Ty::Error;
                }
                if member.is_none() {
                    return Ty::Array { elem, len };
                }
                values.push((t.clone(), n, len));
            }
            if let Some(m) = member
                && let Some(index) = params.iter().position(|s| s == base)
            {
                self.impls.array_members.borrow_mut().insert(m.span);
                return Ty::ProjectedArray {
                    elem,
                    param: index.try_into().unwrap(),
                    member: m.span,
                    values: values.into(),
                };
            }
            return Ty::Error;
        }
        Ty::Array {
            elem,
            len: self.length(lookup.scope, len, d),
        }
    }
    pub(crate) fn associated_expr(
        &self,
        lookup: TypeLookup<'_, 'a>,
        base: &Ident,
        name: &Ident,
        params: &[String],
        args: &[Ty],
        d: &mut DiagBag,
    ) -> Option<crate::hir::HirExpr> {
        use crate::hir::{HirExpr, HirExprKind};
        let span = base.span.merge(name.span);
        let (member, choices) = self.candidates(lookup, &base.name, &name.name, span, params, d)?;
        let actual = params
            .iter()
            .position(|s| s == &base.name)
            .and_then(|i| args.get(i));
        if let Some(m) = member
            && actual.is_none_or(Ty::contains_type_param)
        {
            let K::Prim(p) = m.ty.kind else { return None };
            return Some(HirExpr {
                kind: HirExprKind::Error,
                ty: crate::types::SpacedTy::host(Ty::Prim(p)),
                span,
            });
        }
        let mut matches = choices.into_iter().filter(|(_, _, t, n)| {
            actual.is_none_or(|a| crate::check::unify_type_params(t, a, &mut vec![None; *n]))
        });
        let (owner, c, _, _) = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        let cid = *self.scope_at(owner).const_map.get(&c.name.name)?;
        Some(HirExpr {
            kind: HirExprKind::Const(cid),
            ty: crate::types::SpacedTy::host(self.consts[cid.0 as usize].ty.clone()),
            span,
        })
    }
}

// An imported generic declaration can precede its concrete implementation.
// Extend its immutable projection table before resolving consumers. Tables
// remain local to this dependency closure, just like nominal type IDs.
impl ResolvedModule<'_> {
    pub(super) fn extend_projections(&mut self, d: &mut DiagBag) {
        if self.previous.is_empty() {
            return;
        }
        let mut additions = std::collections::HashMap::<Span, Vec<(Ty, usize, u64)>>::new();
        for cand in &self.impls.associated {
            if cand.scope_idx != self.previous.len() {
                continue;
            }
            let tr = cand.tr;
            for c in &cand.decl.consts {
                let Some((_, name)) = c.name.name.split_once('_') else {
                    continue;
                };
                let Some(member) = tr.consts.iter().find(|m| m.name.name == name) else {
                    continue;
                };
                if !charge(
                    &self.instances,
                    crate::const_generics::type_cost(&cand.decl.target),
                    c.span,
                    d,
                ) {
                    return;
                }
                if !self.impls.array_members.borrow().contains(&member.span) {
                    continue;
                }
                let len = self.length(&self.scope, &ArrayLen::Named(c.name.clone()), d);
                additions.entry(member.span).or_default().push((
                    cand.pattern.clone(),
                    cand.decl.type_params.len(),
                    len,
                ));
            }
        }
        if additions.is_empty() {
            return;
        }
        // Alias targets are syntax and resolve against the current index on demand.
        // Refresh each stored copy of a symbolic type, including inherited scopes.
        self.impls.cache.get_mut().clear();
        let candidates = self
            .impls
            .generic
            .values_mut()
            .flat_map(|by_trait| by_trait.values_mut().flatten())
            .filter(|c| c.scope_idx < self.previous.len());
        let impl_types = candidates.flat_map(|c| {
            std::iter::once(&mut c.pattern).chain(c.key.args.iter_mut().filter_map(|a| match a {
                Arg::Type(t) => Some(t),
                Arg::Const(_) => None,
            }))
        });
        let types = self
            .fn_sigs
            .iter_mut()
            .flat_map(|f| {
                f.params
                    .iter_mut()
                    .map(|p| &mut p.ty.ty)
                    .chain([&mut f.ret.ty])
            })
            .chain(
                self.structs
                    .iter_mut()
                    .flat_map(|s| s.fields.iter_mut().map(|f| &mut f.ty.ty)),
            )
            .chain(
                self.enums
                    .iter_mut()
                    .flat_map(|e| e.variants.iter_mut().flat_map(|v| &mut v.fields)),
            )
            .chain(
                self.inherited
                    .values_mut()
                    .flat_map(|s| s.bindings.values_mut()),
            )
            .chain(impl_types)
            .chain(
                self.impls
                    .associated
                    .iter_mut()
                    .filter(|c| c.scope_idx < self.previous.len())
                    .map(|c| &mut c.pattern),
            );
        let mut todo = Vec::new();
        for ty in types {
            todo.push(ty);
            while let Some(t) = todo.pop() {
                match t {
                    Ty::ProjectedArray {
                        elem,
                        member,
                        values,
                        ..
                    } => {
                        if let Some(extra) = additions.get(member) {
                            if !charge(&self.instances, values.len() + extra.len(), *member, d) {
                                return;
                            }
                            if extra
                                .iter()
                                .any(|(_, _, len)| !valid_array_len(*len, elem, self.target_layout))
                            {
                                d.push(Diagnostic::error(
                                    ErrorCode::E0214_INVALID_CONST,
                                    *member,
                                    "array exceeds target object size",
                                ));
                                return;
                            }
                            std::sync::Arc::make_mut(values).extend_from_slice(extra);
                        }
                        todo.push(elem);
                    }
                    Ty::AssocProj { receiver, args, .. } => {
                        todo.push(receiver);
                        todo.extend(args);
                    }
                    Ty::Struct { args, .. } | Ty::Enum { args, .. } => todo.extend(args),
                    Ty::Array { elem, .. }
                    | Ty::Slice(elem)
                    | Ty::MutSlice(elem)
                    | Ty::Option(elem) => todo.push(elem),
                    Ty::Result { ok, err } => todo.extend([ok.as_mut(), err.as_mut()]),
                    _ => {}
                }
            }
        }
    }
}

// Bound the element count before multiplying by a machine scalar width.
// Aggregate layout has its own checked size and alignment arithmetic.
fn valid_array_len(len: u64, elem: &Ty, layout: silex_ast::TargetLayout) -> bool {
    let limit = (1u64 << (layout.pointer_bits() - 1)) - 1;
    let width = elem
        .as_int()
        .map_or(1, |p| u64::from(crate::types::int_bit_width(p, layout) / 8));
    len <= limit / width
}

// Resolve constants in each declaration's lexical scope. Positional terms
// remove parameter names and spans from the comparison.
pub(crate) fn check_contracts<'a>(
    module: &ResolvedModule<'a>,
    expected: TypeLookup<'_, 'a>,
    actual: &Scope<'a>,
    sig: &silex_ast::TraitMethodSig,
    f: &crate::types::FnSig,
    expected_names: &[String],
    d: &mut DiagBag,
) {
    if sig.params.len() != f.params.len()
        || (sig.return_refinement.is_none() && sig.requires.is_empty() && sig.ensures.is_empty())
    {
        return;
    }
    let mut params = f.params.clone();
    for (p, s) in params.iter_mut().zip(&sig.params) {
        p.name.clone_from(&s.name.name);
    }
    let args: Vec<_> = (0..f.type_params.len())
        .map(|i| Ty::TypeParam(u32::try_from(i).unwrap()))
        .collect();
    let cx = crate::contracts::Context {
        locals: None,
        module,
        lookup: expected,
        params: &params,
        spaces: &[],
        public: true,
        ret: &f.ret,
        names: &f.type_params,
        args: &args,
    };
    let a = crate::contracts::Context {
        names: expected_names,
        ..cx
    }
    .lower(
        sig.return_refinement.as_deref(),
        &sig.requires,
        &sig.ensures,
        d,
    );
    let b = crate::contracts::Context {
        locals: None,
        lookup: module.types_in(actual),
        params: &f.params,
        ..cx
    }
    .lower(f.return_refinement.as_deref(), &f.requires, &f.ensures, d);
    compare_contracts(&a, &b, f.span, d);
}

// Quantifier spelling and source locations are diagnostic metadata.
// Quantifiers may also occur under a conjunction.
fn same_predicate(a: &crate::hir::ContractTerm, b: &crate::hir::ContractTerm) -> bool {
    use crate::hir::ContractTerm::{Binary, Forall};
    match (a, b) {
        (
            Forall {
                target,
                start,
                end,
                elem,
                atoms,
                ..
            },
            Forall {
                target: other_target,
                start: other_start,
                end: other_end,
                elem: ty,
                atoms: rhs,
                ..
            },
        ) => (target, start, end, elem, atoms) == (other_target, other_start, other_end, ty, rhs),
        (Binary(op, left, right, ty), Binary(other, lhs, rhs, other_ty)) => {
            op == other && ty == other_ty && same_predicate(left, lhs) && same_predicate(right, rhs)
        }
        _ => a == b,
    }
}

fn compare_contracts(
    a: &crate::hir::Contracts,
    b: &crate::hir::Contracts,
    span: Span,
    d: &mut DiagBag,
) {
    for (left, right) in [(&a.requires, &b.requires), (&a.ensures, &b.ensures)] {
        if left.len() != right.len()
            || !left
                .iter()
                .zip(right)
                .all(|(x, y)| same_predicate(&x.0, &y.0))
        {
            d.push(Diagnostic::error(
                ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH,
                span,
                "impl predicates must match the trait by parameter position",
            ));
            break;
        }
    }
}

#[test]
fn symbolic_members_are_distinct_in_trait_contracts() {
    use crate::hir::{ContractTerm, Contracts};
    // Trait parameters cannot carry bounds in source. Exercise the two
    // unresolved projections directly at the coherence check.
    let projection = |member: &str| Contracts {
        requires: vec![(
            ContractTerm::AssociatedConst {
                param: 0,
                member: member.into(),
            },
            Span::dummy(),
        )],
        ..Contracts::default()
    };
    let mut d = DiagBag::new();
    compare_contracts(&projection("N"), &projection("N"), Span::dummy(), &mut d);
    assert!(!d.has_errors());
    compare_contracts(&projection("N"), &projection("M"), Span::dummy(), &mut d);
    assert_eq!(d.items()[0].code, CONTRACT);
}

#[test]
fn satisfaction_requires_exact_arity() {
    let resolved = ResolvedModule::default();
    let mut d = DiagBag::new();
    let p = GenericParam {
        name: "T".into(),
        span: Span::dummy(),
        is_const: false,
        bounds: vec![],
    };
    let check = |params: &[GenericParam], args: &[Ty], d: &mut DiagBag| {
        resolved.satisfied(None, &resolved.scope, params, args, 0, Span::dummy(), d)
    };
    assert!(check(std::slice::from_ref(&p), &[Ty::Unit], &mut d));
    assert!(!check(&[p], &[], &mut d));
    assert!(!check(&[], &[Ty::Unit], &mut d));
}

#[test]
fn normalization_rechecks_first_class_bindings() {
    let mut d = DiagBag::new();
    let module = silex_parser::parse_module(
        silex_diag::FileId(0),
        "module m trait A{type X;} struct Wrap[T]{} impl[T] A for Wrap[T]{type X=T;}",
        &mut d,
    )
    .unwrap();
    let r = crate::resolve::resolve_module(&module, &mut d);
    assert!(!d.has_errors(), "{:?}", d.items());
    // Bypass the earlier source-level argument gate to exercise the independent
    // check after the provider substitutes T into its otherwise valid binding.
    for arg in [
        Ty::Slice(Box::new(Ty::Unit)),
        Ty::RootCap,
        Ty::Cap(crate::types::CapPolicyId::UNSAFE),
    ] {
        let mut d = DiagBag::new();
        let projection = Ty::AssocProj {
            receiver: Box::new(Ty::Struct {
                id: r.scope.struct_map["Wrap"],
                args: vec![arg],
            }),
            owner: 0,
            trait_name: "A".into(),
            args: vec![],
            member: "X".into(),
        };
        assert_eq!(
            r.substitute(&projection, &[], module.span, &mut d),
            Ty::Error
        );
        assert!(
            d.items()
                .iter()
                .any(|e| e.code == ErrorCode::E0201_SECOND_CLASS_FORBIDDEN),
            "{:?}",
            d.items()
        );
    }
}

#[test]
fn self_constant_uses_current_trait_with_identical_spans() {
    let mut d = DiagBag::new();
    let module = silex_parser::parse_module(
        silex_diag::FileId(0),
        "module m trait A{const N:usize;}",
        &mut d,
    )
    .unwrap();
    let TopItem::Trait(first) = &module.items[0] else {
        unreachable!()
    };
    let mut second = first.clone();
    second.name.name = "B".into();
    let r = ResolvedModule::default();
    let mut scope = Scope::default();
    for tr in [first, &second] {
        scope.traits.insert(tr.name.name.clone(), (0, tr));
    }
    for tr in [first, &second] {
        scope.current_trait = Some(tr);
        let member = r
            .projection(r.types_in(&scope), "Self", "N", tr.span, &mut d)
            .unwrap();
        assert!(std::ptr::eq(member, tr.consts.first().unwrap()));
    }
}
