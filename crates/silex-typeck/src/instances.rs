//! Build-wide structural interning. Keys use declaration identities, since
//! numeric definition indices are local to each dependency closure.
use crate::types::{Ty, TypeEnv};
use silex_ast::MemorySpace;
use silex_diag::{DiagBag, Diagnostic, ErrorCode, Span};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

type InstanceKey = ((Span, String), Vec<usize>, Vec<MemorySpace>);
#[derive(Default, Clone)]
pub(crate) struct Instances(Arc<Mutex<Table>>);
#[derive(Default)]
struct Table {
    method_signatures: HashMap<(Span, String), Arc<silex_ast::TraitMethodSig>>,
    methods: HashMap<(Span, String), std::collections::BTreeSet<Vec<u64>>>,
    normalization: usize,
    nodes: usize,
    constants: usize,
    types: HashMap<Node, usize>,
    expanded: HashSet<usize>,
    concrete: HashSet<InstanceKey>,
}
#[derive(PartialEq, Eq, Hash)]
enum Node {
    Leaf(Ty),
    Array(u64, usize),
    Container(std::mem::Discriminant<Ty>, usize),
    Pair(usize, usize),
    Named((Span, String), Vec<usize>),
}
impl Table {
    fn intern(&mut self, env: &TypeEnv<'_>, t: &Ty, depth: usize) -> Option<usize> {
        if depth > 32 || self.nodes >= 65_536 {
            return None;
        }
        self.nodes += 1;
        let mut next = |child: &Ty| self.intern(env, child, depth + 1);
        let key = match t {
            Ty::Struct { id, args } => Node::Named(
                (
                    env.structs[id.0 as usize].span,
                    env.structs[id.0 as usize].name.clone(),
                ),
                args.iter().map(next).collect::<Option<_>>()?,
            ),
            Ty::Enum { id, args } => Node::Named(
                (
                    env.enums[id.0 as usize].span,
                    env.enums[id.0 as usize].name.clone(),
                ),
                args.iter().map(next).collect::<Option<_>>()?,
            ),
            Ty::AssocProj { receiver, args, .. } => {
                next(receiver)?;
                for arg in args {
                    next(arg)?;
                }
                Node::Leaf(t.clone())
            }
            Ty::ProjectedArray { elem, .. } => {
                next(elem)?;
                Node::Leaf(t.clone())
            }
            Ty::Array { elem, len } => Node::Array(*len, next(elem)?),
            Ty::Slice(x) | Ty::MutSlice(x) | Ty::Option(x) => {
                Node::Container(std::mem::discriminant(t), next(x)?)
            }
            Ty::Result { ok, err } => Node::Pair(next(ok)?, next(err)?),
            _ => Node::Leaf(t.clone()),
        };
        if let Node::Named(span, args) = &key
            && !args.is_empty()
        {
            self.concrete.insert((span.clone(), args.clone(), vec![]));
        }
        let id = self.types.len();
        Some(*self.types.entry(key).or_insert(id))
    }
}
impl Instances {
    // Each retry rebuilds the full package from the same empty baseline.
    pub fn reset_for_retry(&self) {
        let mut table = self.0.lock().unwrap();
        *table = Table {
            normalization: table.normalization,
            methods: std::mem::take(&mut table.methods),
            ..Table::default()
        };
    }

    // A generated method and its specialized declaration have different lexical scopes.
    pub fn record_signature(&self, span: Span, name: String, sig: silex_ast::TraitMethodSig) {
        self.0
            .lock()
            .unwrap()
            .method_signatures
            .insert((span, name), Arc::new(sig));
    }
    pub fn method_signature(
        &self,
        span: Span,
        name: &str,
    ) -> Option<Arc<silex_ast::TraitMethodSig>> {
        self.0
            .lock()
            .unwrap()
            .method_signatures
            .get(&(span, name.to_owned()))
            .cloned()
    }
    pub fn requests(&self, span: Span, name: &str) -> Vec<Vec<u64>> {
        self.0
            .lock()
            .unwrap()
            .methods
            .get(&(span, name.to_owned()))
            .map(|v| v.iter().cloned().collect())
            .unwrap_or_default()
    }
    pub fn request(&self, span: Span, name: String, args: Vec<u64>) {
        self.0
            .lock()
            .unwrap()
            .methods
            .entry((span, name))
            .or_default()
            .insert(args);
    }
    pub fn request_count(&self) -> usize {
        self.0
            .lock()
            .unwrap()
            .methods
            .values()
            .map(std::collections::BTreeSet::len)
            .sum()
    }

    pub fn charge_template(&self, cost: usize, concrete: bool) -> bool {
        let mut t = self.0.lock().unwrap();
        if cost > 65_536 - t.nodes || (concrete && t.constants + t.concrete.len() >= 4096) {
            return false;
        }
        t.nodes += cost;
        t.constants += usize::from(concrete);
        true
    }
    pub fn reserve(
        &self,
        env: &TypeEnv<'_>,
        origin: Option<(Span, String)>,
        args: &[Ty],
        spaces: &[MemorySpace],
        span: Span,
        d: &mut DiagBag,
    ) -> bool {
        let mut table = self.0.lock().unwrap();
        let ids = args
            .iter()
            .map(|t| table.intern(env, t, 0))
            .collect::<Option<Vec<_>>>();
        let valid = if let Some(ids) = ids {
            for (id, ty) in ids.iter().zip(args) {
                if matches!(ty, Ty::Struct { .. } | Ty::Enum { .. }) && table.expanded.insert(*id) {
                    let Some(cost) = expanded(env, ty, &[], 0, &mut 65_536)
                        .filter(|c| *c <= 65_536 - table.nodes)
                    else {
                        d.push(Diagnostic::error(
                            ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                            span,
                            "generic field expansion limit exceeded",
                        ));
                        return false;
                    };
                    table.nodes += cost;
                }
            }
            if let Some(origin) = origin {
                table.concrete.insert((origin, ids, spaces.to_vec()));
            }
            table.constants + table.concrete.len() <= 4096
        } else {
            false
        };
        if !valid && !d.has_errors() {
            d.push(Diagnostic::error(
                ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                span,
                "generic depth, instance count or type construction budget exceeded",
            ));
        }
        valid
    }
}

// Count the result without constructing a substituted tree. In particular,
// a parameter repeated many times cannot amplify a large argument unchecked.
fn measure(t: &Ty, args: &[Ty], depth: usize, remaining: &mut usize) -> bool {
    if depth > 32 || *remaining == 0 {
        return false;
    }
    if let Ty::TypeParam(i) = t
        && let Some(arg) = args.get(*i as usize)
    {
        return measure(arg, &[], depth, remaining);
    }
    if let Ty::ProjectedArray { values, .. } = t {
        for (_, slots, _) in values.iter() {
            if *remaining <= *slots + 1 {
                return false;
            }
            *remaining -= *slots + 1;
        }
    }
    *remaining -= 1;
    let mut next = |t: &Ty| measure(t, args, depth + 1, remaining);
    match t {
        Ty::AssocProj { receiver, args, .. } => next(receiver) && args.iter().all(next),
        Ty::Struct { args, .. } | Ty::Enum { args, .. } => args.iter().all(next),
        Ty::ProjectedArray { elem, .. }
        | Ty::Array { elem, .. }
        | Ty::Option(elem)
        | Ty::Slice(elem)
        | Ty::MutSlice(elem) => next(elem),
        Ty::Result { ok, err } => next(ok) && next(err),
        _ => true,
    }
}
impl Instances {
    // Unlike per-pass layout accounting, projection fuel survives staging retries.
    pub(super) fn charge_normalization(&self) -> bool {
        let mut table = self.0.lock().unwrap();
        if table.normalization >= 65_536 {
            return false;
        }
        table.normalization += 1;
        true
    }
    pub(super) fn copy_normalized(&self, t: &Ty, span: Span, d: &mut DiagBag) -> Ty {
        let mut left = 65_536;
        if !measure(t, &[], 0, &mut left) {
            d.push(Diagnostic::error(
                ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                span,
                "normalized type exceeds construction budget",
            ));
        } else if crate::traits::charge(self, 65_536 - left, span, d) {
            return t.clone();
        }
        Ty::Error
    }
    pub fn substitute(&self, t: &Ty, args: &[Ty], span: Span, d: &mut DiagBag) -> Ty {
        if !args.is_empty() && t.contains_type_param() {
            let mut table = self.0.lock().unwrap();
            let mut left = 65_536 - table.nodes;
            if !measure(t, args, 0, &mut left) {
                d.push(Diagnostic::error(
                    ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                    span,
                    "type substitution exceeds construction budget",
                ));
                return Ty::Error;
            }
            table.nodes = 65_536 - left;
        }
        t.try_substitute(args).unwrap_or_else(|| {
            d.push(Diagnostic::error(
                ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH,
                span,
                "missing or ambiguous associated array length",
            ));
            Ty::Error
        })
    }
}

// Compute by-value expansion cost symbolically. Nested Duo[Duo[...]] must
// not make layout or ownership visitors walk an exponential number of fields.
fn expanded(
    env: &TypeEnv<'_>,
    t: &Ty,
    params: &[usize],
    depth: usize,
    work: &mut usize,
) -> Option<usize> {
    if depth > 64 || *work == 0 {
        return None;
    }
    *work -= 1;
    let mut child = |t: &Ty| expanded(env, t, params, depth + 1, work);
    let n = match t {
        Ty::TypeParam(i) => *params.get(*i as usize).unwrap_or(&1),
        Ty::Struct { id, args } => {
            let costs = args.iter().map(child).collect::<Option<Vec<_>>>()?;
            env.structs[id.0 as usize]
                .fields
                .iter()
                .try_fold(1usize, |n, f| {
                    n.checked_add(expanded(env, &f.ty.ty, &costs, depth + 1, work)?)
                })?
        }
        Ty::Enum { id, args } => {
            let costs = args.iter().map(child).collect::<Option<Vec<_>>>()?;
            env.enums[id.0 as usize]
                .variants
                .iter()
                .flat_map(|v| &v.fields)
                .try_fold(1usize, |n, f| {
                    n.checked_add(expanded(env, f, &costs, depth + 1, work)?)
                })?
        }
        Ty::ProjectedArray { elem, .. }
        | Ty::Array { elem, .. }
        | Ty::Option(elem)
        | Ty::Slice(elem)
        | Ty::MutSlice(elem) => 1 + child(elem)?,
        Ty::Result { ok, err } => 1 + child(ok)? + child(err)?,
        _ => 1,
    };
    (n <= 65_536).then_some(n)
}

#[test]
fn build_counters_are_shared_and_inclusive() {
    let a = Instances::default();
    let b = a.clone();
    assert!(a.charge_template(65_535, false));
    assert!(b.charge_template(1, false));
    assert!(!a.charge_template(1, false));
    let c = Instances::default();
    for _ in 0..4096 {
        assert!(c.charge_template(1, true));
    }
    assert!(!c.charge_template(1, true));
}
