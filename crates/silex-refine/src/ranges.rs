//! Keep lengths and storage separate. Equal lengths (including interned array
//! lengths) never identify storage. Only invalidation follows the backing root.
use super::solver::{Checked, Timeout};
use super::{
    Answer, BTreeMap, BinOp, Clauses, ContractTerm, Diagnostic, E, ErrorCode, HirExpr, Id, LocalId,
    Span, Ty, Value, Verifier, domain,
};
#[derive(Clone, Debug)]
pub struct ForallProof {
    pub span: Span,
    pub kind: &'static str,
    pub predicate: String,
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct View {
    root: LocalId,
    binding: LocalId,
    path: Vec<usize>,
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key(View, u64);
#[derive(Clone, PartialEq, Eq)]
struct Range {
    key: Key,
    lo: Id,
    hi: Id,
    atoms: Vec<(BinOp, Id)>,
    // A store at the old upper endpoint preserves the half-open prefix.
    // It may supply one extension witness, never a second store.
    stored: Option<Id>,
}
#[derive(Clone, Default)]
pub(super) struct Memory {
    pub(super) views: BTreeMap<LocalId, View>,
    versions: BTreeMap<LocalId, u64>,
    ranges: Vec<Range>,
    reads: BTreeMap<(Key, Id), Id>,
}
impl Memory {
    fn key(&self, v: View) -> Key {
        let version = self.versions.get(&v.root).copied().unwrap_or_default();
        Key(v, version)
    }
    pub(super) fn intersect(&mut self, other: &Self) {
        self.views.retain(|id, v| other.views.get(id) == Some(v));
        self.ranges.retain(|r| other.ranges.contains(r));
        self.reads.retain(|k, x| other.reads.get(k) == Some(x));
        for (&id, &v) in &other.versions {
            let n = self.versions.entry(id).or_default();
            *n = (*n).max(v);
        }
    }
}
pub(super) fn parts(clauses: Clauses<'_>) -> Vec<(&ContractTerm, Span)> {
    fn add<'a>(t: &'a ContractTerm, s: Span, out: &mut Vec<(&'a ContractTerm, Span)>) {
        if let ContractTerm::Binary(BinOp::And, a, b, _) = t {
            add(a, s, out);
            add(b, s, out);
        } else {
            out.push((t, s));
        }
    }
    let mut out = vec![];
    for (t, s) in clauses {
        add(t, *s, &mut out);
    }
    out.sort_by_key(|(t, _)| matches!(t, ContractTerm::Forall { .. }));
    out
}
impl Verifier<'_, '_> {
    pub(super) fn bind_view(&mut self, id: LocalId, init: Option<&HirExpr>) {
        let local = &self.f.locals[id.0 as usize];
        if local.ty.space != silex_ast::MemorySpace::Host {
            return;
        }
        let ty = &local.ty.ty;
        let mut v = View {
            root: id,
            binding: id,
            path: vec![],
        };
        if let Some(e) = init {
            match ty {
                Ty::Slice(_) | Ty::MutSlice(_) => {
                    let base = if let E::Slice { base, .. } = &e.kind {
                        base.as_ref()
                    } else {
                        e
                    };
                    let Some(parent) = self.view(base) else {
                        return;
                    };
                    v = View {
                        binding: id,
                        ..parent
                    };
                }
                Ty::Struct { id, .. } if self.p.structs[id.0 as usize].is_scoped => return,
                Ty::Struct { .. } | Ty::Array { .. } => (),
                _ => return,
            }
        }
        self.state.mem.views.insert(id, v);
    }
    pub(super) fn view(&self, e: &HirExpr) -> Option<View> {
        if e.ty.space != silex_ast::MemorySpace::Host {
            return None;
        }
        match &e.kind {
            E::Local(id) => self.state.mem.views.get(id).cloned(),
            E::Field {
                base, field_idx, ..
            } => {
                let mut v = self.view(base)?;
                v.path.push(*field_idx);
                Some(v)
            }
            E::Sink(x) => self.view(x),
            _ => None,
        }
    }
    fn target(&self, t: &ContractTerm, args: &[Value]) -> Option<View> {
        match t {
            ContractTerm::Local(id) => self.state.mem.views.get(id).cloned(),
            ContractTerm::Param(j) => args.get(*j)?.view.clone(),
            ContractTerm::Field(base, _, i, _) => {
                let mut v = self.target(base, args)?;
                v.path.push(*i);
                Some(v)
            }
            _ => None,
        }
    }
    fn proves(&mut self, op: &'static str, x: Id, y: Id) -> Checked<bool> {
        self.solver.check_contract_budget()?;
        if x == 0 || y == 0 {
            return Err(Timeout);
        }
        if x == y && !self.solver.has_shift(x) {
            return Ok(matches!(op, "<=" | ">=" | "=="));
        }
        let goal = self.solver.test(op, x, y);
        Ok(matches!(
            self.solver.contract_query(&self.state.facts, goal)?,
            Answer::Proven
        ))
    }
    pub(super) fn invalidate(&mut self, id: Option<LocalId>, store: Option<&(View, Id, Id)>) {
        let root = id
            .and_then(|i| self.state.mem.views.get(&i))
            .map(|v| v.root);
        let affected = |k: &Key| root.is_none_or(|r| r == k.0.root);
        self.serial += 1;
        let version = self.serial;
        let mem = &mut self.state.mem;
        if let Some(r) = root {
            mem.versions.insert(r, version);
        } else {
            for v in mem.views.values() {
                mem.versions.insert(v.root, version);
            }
        }
        mem.reads.retain(|(key, _), _| !affected(key));
        mem.ranges.retain_mut(|r| {
            if !affected(&r.key) {
                return true;
            }
            if let Some((v, i, x)) = store
                && r.key.0 == *v
                && *i != 0
                && *x != 0
                && r.hi == *i
                && r.stored.is_none()
            {
                r.key.1 = version;
                r.stored = Some(*x);
                true
            } else {
                false
            }
        });
        if let Some((view, i, x)) = store
            && *i != 0
            && *x != 0
        {
            mem.reads.insert((mem.key(view.clone()), *i), *x);
        }
    }
    pub(super) fn element(&mut self, base: &HirExpr, i: Id, ty: &Ty) -> Value {
        let Some(view) = self.view(base).filter(|_| ty.is_int() || ty.is_bool()) else {
            return self.unknown(ty, "element");
        };
        let key = self.state.mem.key(view);
        let x = if let Some(x) = self.state.mem.reads.get(&(key.clone(), i)) {
            *x
        } else {
            let x = self.fresh(ty, "element");
            self.state.mem.reads.insert((key.clone(), i), x);
            x
        };
        if let Err(err) = self.element_facts(&key, i, x) {
            self.report(Err(err), base.span, base.span, None);
        }
        x.into()
    }
    fn element_facts(&mut self, key: &Key, i: Id, x: Id) -> Checked<()> {
        for r in self.state.mem.ranges.clone() {
            if &r.key != key {
                continue;
            }
            for (op, y) in r.atoms {
                let fact = (self.solver.test(op.as_str(), x, y), true);
                if fact.0 == 0 {
                    return Err(Timeout);
                }
                if self.state.facts.contains(&fact) {
                    continue;
                }
                if !self.proves("<=", r.lo, i)? || !self.proves("<", i, r.hi)? {
                    break;
                }
                self.state.facts.push(fact);
            }
        }
        Ok(())
    }
    fn satisfies(&mut self, x: Id, r: &Range) -> Checked<bool> {
        for &(op, y) in &r.atoms {
            if !self.proves(op.as_str(), x, y)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn entails(&mut self, old: &Range, new: &Range, elem: &Ty) -> Checked<bool> {
        let x = self.fresh(elem, "arbitrary element");
        let n = self.state.facts.len();
        for &(op, y) in &old.atoms {
            self.state
                .facts
                .push((self.solver.test(op.as_str(), x, y), true));
        }
        let ok = self.satisfies(x, new);
        self.state.facts.truncate(n);
        ok
    }
    fn covered(&mut self, r: &Range, len: Id, elem: &Ty) -> Checked<bool> {
        if self.proves("==", r.lo, r.hi)? {
            return Ok(true);
        }
        for old in self.state.mem.ranges.clone() {
            if old.key != r.key || !self.proves("<=", old.lo, r.lo)? {
                continue;
            }
            if self.proves("<=", r.hi, old.hi)? && self.entails(&old, r, elem)? {
                return Ok(true);
            }
            let Some(x) = old
                .stored
                .or_else(|| self.state.mem.reads.get(&(r.key.clone(), old.hi)).copied())
            else {
                continue;
            };
            if !self.proves("<", old.hi, len)? {
                continue;
            }
            let one = self.solver.lit(1);
            let width = domain(
                &Ty::Prim(silex_ast::PrimType::Int(silex_ast::IntPrim::Usize)),
                self.p.target_layout,
            );
            let next = self.solver.op("+", old.hi, one, width);
            if self.proves("==", next, r.hi)?
                && self.entails(&old, r, elem)?
                && self.satisfies(x, r)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(super) fn range_clause(
        &mut self,
        t: &ContractTerm,
        args: &[Value],
        kind: &'static str,
        check: Option<(Span, ErrorCode)>,
    ) {
        let ContractTerm::Forall {
            target,
            start,
            end,
            atoms,
            elem,
            predicate,
            span,
        } = t
        else {
            unreachable!()
        };
        let Some(view) = self.target(target, args) else {
            self.d.push(Diagnostic::error(
                ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                check.map_or(*span, |(site, _)| site),
                "cannot resolve quantified storage. Bind the slice view to a local variable first",
            ));
            return;
        };
        let len = self.operand(target, args, None).id;
        let r = Range {
            key: self.state.mem.key(view),
            lo: self.contract(start, args, &[], None),
            hi: self.contract(end, args, &[], None),
            atoms: atoms
                .iter()
                .map(|(op, t)| (*op, self.contract(t, args, &[], None)))
                .collect(),
            stored: None,
        };
        let (site, code) = check.unwrap_or((*span, ErrorCode::E0702_REFINEMENT_UNPROVEN));
        // Header and post-call assumptions have already been checked at
        // every incoming edge / callee exit. Their well-formedness travels too.
        let proof = (|| {
            self.solver.check_contract_budget()?;
            if check.is_none() && kind != "requires" {
                return Ok(true);
            }
            Ok(self.proves("<=", r.lo, r.hi)?
                && self.proves("<=", r.hi, len)?
                && (check.is_none() || self.covered(&r, len, elem)?))
        })();
        let proven = match proof {
            Ok(ok) => ok,
            Err(err) => {
                self.report(Err(err), site, *span, None);
                return;
            }
        };
        if !proven {
            self.d.push(
                Diagnostic::error(code, site, "cannot prove universal range contract")
                    .with_label(*span, predicate),
            );
            return;
        }
        if check.is_none() {
            self.fact("<=", r.lo, r.hi);
            self.fact("<=", r.hi, len);
            self.state.mem.ranges.push(r);
        } else {
            self.proofs
                .forall
                .entry(self.f.id)
                .or_default()
                .push(ForallProof {
                    span: site,
                    kind,
                    predicate: predicate.clone(),
                });
        }
    }
}
