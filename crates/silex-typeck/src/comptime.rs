//! Type-check initializers as private, zero-argument functions. These temporary
//! functions never enter the runtime symbol table or the emitted program.
use crate::{
    hir::{
        Callee, EnumCtorKind, HirBlock, HirExpr, HirExprKind as E, HirPattern, HirPatternKind as P,
        HirStmtKind as S, MonoFn, TypedProgram,
    },
    intrinsics::{IntrinsicKind as K, Numeric as N},
    resolve::{ResolvedModule, resolve_items},
    types::{ConstVal as V, SpacedTy, Ty, int_bit_width, int_literal_fits},
};
use silex_ast::{
    BinOp, Block, FnDecl, IntPrim, MemorySpace, Module, ParamMode, PrimType, SpacedType, TopItem,
    UnOp,
};
use silex_diag::{DiagBag, Diagnostic, ErrorCode as Code, Span};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

const FUEL: Code = Code::E0801_COMPTIME_FUEL_EXCEEDED;
const FORBIDDEN: Code = Code::E0802_COMPTIME_FORBIDDEN_OP;
const TRAP: Code = Code::E0803_COMPTIME_TRAP;
const CYCLE: Code = Code::E0804_COMPTIME_CYCLE;
#[derive(Default)]
pub(crate) struct Build {
    pub target_layout: silex_ast::TargetLayout,
    pub instances: crate::instances::Instances,
    ops: usize,
    bytes: u64,
    nodes: u64,
    // Imported modules can appear in several dependency closures.
    cache: HashMap<Vec<String>, HashMap<String, V>>,
}

impl Build {
    pub fn retry(&mut self) {
        self.ops = 0;
        self.bytes = 0;
        self.nodes = 0;
        self.cache.clear();
        self.instances.reset_for_retry();
    }
}

fn initializers(module: &Module) -> Vec<(String, FnDecl)> {
    let mut functions = vec![];
    for item in &module.items {
        if let TopItem::Const(c) = item {
            let mut name = c.name.clone();
            name.name = format!("$init{}", functions.len());

            functions.push((
                c.name.name.clone(),
                FnDecl {
                    return_refinement: None,
                    requires: vec![],
                    decreases: None,
                    ensures: vec![],
                    id: c.id,
                    is_comptime: true,
                    is_kernel: false,
                    is_pub: false,
                    name,
                    type_params: vec![],
                    params: vec![],
                    ret: Some(SpacedType {
                        base: c.ty.clone(),
                        space: None,
                        span: c.span,
                    }),
                    body: Block {
                        id: c.id,
                        stmts: vec![],
                        tail: Some(Box::new(c.value.clone())),
                        span: c.span,
                    },
                    span: c.span,
                },
            ));
        }
    }
    functions
}

// With computed constants available, restore all contracts and check the
// initializer calls and field stores under the declaring module's policy.
pub(crate) fn contracts(
    module: &Module,
    r: &ResolvedModule<'_>,
    policy: &crate::BuildPolicy,
    d: &mut DiagBag,
) -> Option<Box<TypedProgram>> {
    let functions = initializers(module);
    if functions.is_empty() {
        return None;
    }
    let mut check = r.clone();
    check.test_exports.clear();
    check.root_first_fn = crate::types::FnId(check.fn_sigs.len().try_into().unwrap());
    check.root_first_extern = crate::types::ExternFnId(check.extern_fns.len().try_into().unwrap());
    for (_, f) in &functions {
        crate::resolve::resolve_fn(f, &mut check, d);
    }
    check
        .fn_scopes
        .resize(check.fn_sigs.len(), check.previous.len());
    if d.has_errors() {
        return None;
    }
    let p = crate::check::check_and_monomorphize(&check, None, policy.clone(), d);
    if !d.has_errors() {
        crate::soundness::check_program(&p, d);
    }
    Some(Box::new(p))
}

pub(crate) fn stage(
    module: &Module,
    r: &mut ResolvedModule<'_>,
    build: &mut Build,
    d: &mut DiagBag,
) {
    if let Some(values) = build.cache.get(&r.module_path) {
        r.values.clone_from(values);
        return;
    }
    // Debug builds of the recursive HIR visitor can exhaust Rust's small
    // test-thread stack before a legal 64-call program finishes. Use a
    // bounded stack independent of the embedding thread, plus a separate
    // limit on nested interpreter frames for deeply nested expressions.
    let result = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn_scoped(scope, || {
                while !d.has_errors() && !build.cache.contains_key(&r.module_path) {
                    stage_inner(module, r, build, d);
                }
            })
            .map(std::thread::ScopedJoinHandle::join)
    });
    match result {
        Ok(Ok(())) => {}
        Ok(Err(panic)) => std::panic::resume_unwind(panic),
        Err(_) => d.push(Diagnostic::error(
            FUEL,
            module.span,
            "cannot allocate comptime stack",
        )),
    }
}

fn stage_inner(module: &Module, r: &mut ResolvedModule<'_>, build: &mut Build, d: &mut DiagBag) {
    let mut temp = module.clone();
    for item in &mut temp.items {
        if let TopItem::TypeAlias(alias) = item {
            alias.refinement = None;
        }
    }
    let mut names = vec![];
    for (name, f) in initializers(module) {
        names.push((name, f.name.name.clone()));
        temp.items.push(TopItem::Fn(f));
    }
    let mut staged = r.clone();
    staged.staging = true;
    staged.root_first_fn = crate::types::FnId(staged.fn_sigs.len().try_into().unwrap());
    resolve_items(&temp, &mut staged, d);
    staged
        .fn_scopes
        .resize(staged.fn_sigs.len(), staged.previous.len());
    for sig in staged
        .fn_sigs
        .iter()
        .filter(|s| staged.pure.contains(&s.id))
    {
        if !sig.type_params.is_empty()
            || !allowed(&staged, &sig.ret)
            || sig.params.iter().any(|p| {
                !allowed(&staged, &p.ty) || !matches!(p.mode, ParamMode::Let | ParamMode::Copy)
            })
        {
            forbidden(d, sig.span);
        }
    }
    if d.has_errors() {
        return;
    }
    let mut body_diags = DiagBag::new();
    let mut p = crate::check::check_and_monomorphize(
        &staged,
        None,
        crate::BuildPolicy::default(),
        &mut body_diags,
    );
    let mut pending = staged.pending.take();
    if pending.is_empty() {
        d.extend(body_diags);
    } else {
        // Resolve the scalar size dependencies first. Provisional lengths
        // must never reach the interpreter or escape into a runtime body.
        if pending
            .iter()
            .any(|n| r.values.contains_key(n) || !names.iter().any(|(key, _)| key == n))
        {
            d.push(Diagnostic::error(
                Code::E0214_INVALID_CONST,
                module.span,
                "array length must name an integer constant",
            ));
            return;
        }
        let mut sizes = staged.clone();
        // Follow only dependencies of the named lengths. An unrelated
        // scalar initializer may itself index an array of the pending size.
        let functions: HashMap<_, _> = p.mono_fns.iter().map(|f| (f.origin_fn, f)).collect();
        let by_const: HashMap<_, _> = names
            .iter()
            .map(|(n, f)| (staged.scope.const_map[n], staged.scope.fn_map[f]))
            .collect();
        let mut ready = HashSet::new();
        pending.retain(|name| {
            let mut work = vec![by_const[&staged.scope.const_map[name]]];
            sizes.pure.clear();
            while let Some(id) = work.pop() {
                if !sizes.pure.insert(id) {
                    continue;
                }
                if let Some(f) = functions.get(&id) {
                    f.body.visit(&mut |e| {
                        if staged.provisional_type(&e.ty.ty) {
                            staged.provisional.borrow_mut().insert(id);
                        }
                        match e.kind {
                            E::Const(c) => {
                                if let Some(init) = by_const.get(&c) {
                                    work.push(*init);
                                }
                            }
                            E::Call {
                                callee: Callee::MonoFn(c),
                                ..
                            } => work.push(p.mono_fns[c.0 as usize].origin_fn),
                            _ => {}
                        }
                    });
                }
            }
            if !sizes.pure.is_disjoint(&staged.provisional.borrow()) {
                return false;
            }
            ready.extend(sizes.pure.iter().copied());
            true
        });
        if pending.is_empty() {
            d.push(Diagnostic::error(
                CYCLE,
                module.span,
                "constant dependency cycle through an array length",
            ));
            return;
        }
        sizes.pure = ready;
        p = crate::check::check_and_monomorphize(&sizes, None, crate::BuildPolicy::default(), d);
    }
    for f in &p.mono_fns {
        if !staged.pure.contains(&f.origin_fn) {
            forbidden(d, f.span);
            continue;
        }
        for l in &f.locals {
            if !allowed(&staged, &l.ty) {
                forbidden(d, l.span);
            }
        }
        f.body.visit(&mut |e| {
            let pure = match &e.kind {
                E::Call {
                    callee: Callee::MonoFn(id),
                    ..
                } => staged.pure.contains(&p.mono_fns[id.0 as usize].origin_fn),
                E::Call {
                    callee: Callee::Intrinsic(k),
                    ..
                } => matches!(
                    k,
                    K::Numeric(
                        N::F32FromBits
                            | N::F32ToBits
                            | N::F64FromBits
                            | N::F64ToBits
                            | N::I32ToF32
                            | N::U32ToF32
                            | N::F32ToF64
                            | N::F64ToF32
                            | N::F32ToI32Sat
                            | N::F32Sqrt
                            | N::F32Rsqrt
                    ) | K::WrappingAdd(_)
                        | K::WrappingMul(..)
                        | K::WrappingSub(_)
                        | K::WrappingCast { .. }
                        | K::BitcastI64ToU64
                        | K::BitcastU64ToI64
                ),
                E::IntLit { .. }
                | E::BoolLit(_)
                | E::ByteLit(_)
                | E::ByteStrLit(_)
                | E::Unit
                | E::Local(_)
                | E::Const(_)
                | E::ArrayRepeat { .. }
                | E::ArrayLit(_)
                | E::StructLit { .. }
                | E::EnumCtor {
                    kind: EnumCtorKind::User { .. },
                    ..
                }
                | E::Unary { .. }
                | E::Binary { .. }
                | E::Field { .. }
                | E::SliceLen { .. }
                | E::Index { .. }
                | E::Cast { .. }
                | E::Block(_)
                | E::If { .. }
                | E::Match { .. }
                | E::While { .. }
                | E::Loop { .. }
                | E::ForRange { .. } => true,
                _ => false,
            };
            if !pure || !allowed(&staged, &e.ty) {
                forbidden(d, e.span);
            }
        });
    }
    if d.has_errors() {
        return;
    }
    let functions: HashMap<_, _> = p.mono_fns.iter().map(|f| (f.origin_fn, f)).collect();
    let mut initializers = HashMap::new();
    for (name, init) in &names {
        let id = staged.scope.const_map[name].0 as usize;
        let origin = staged.scope.fn_map[init];
        if let Some(&f) = functions.get(&origin) {
            initializers.insert(id, f);
        }
    }
    let mut vm = Vm {
        p: &p,
        build,
        initializers,
        active: HashSet::new(),
        memo: r
            .values
            .iter()
            .map(|(name, v)| (staged.scope.const_map[name].0 as usize, v.clone()))
            .collect(),
        charges: HashMap::new(),
        first_local: r.consts.len(),
        fuel: 0,
        depth: 0,
        frames: 0,
    };
    for (name, _) in names {
        if r.values.contains_key(&name) || (!pending.is_empty() && !pending.contains(&name)) {
            continue;
        }

        let id = staged.scope.const_map[&name].0 as usize;
        match vm.constant(id) {
            Ok(v) => {
                r.values.insert(name, v);
            }
            Err(reason) => {
                let (code, msg) = match reason {
                    Flow::Limit(msg) => (FUEL, msg),
                    Flow::MissingInitializer => {
                        (TRAP, "internal error: missing local constant initializer")
                    }
                    Flow::Error(Code::E0805_GENERIC_INSTANTIATION_LIMIT) => (
                        Code::E0805_GENERIC_INSTANTIATION_LIMIT,
                        "constant dependency budget exhausted",
                    ),
                    Flow::Error(TRAP) if name.starts_with("$assoc") => (
                        Code::E0214_INVALID_CONST,
                        "associated constant out of range",
                    ),
                    Flow::Error(CYCLE) => (CYCLE, "cyclic constant dependency"),
                    Flow::Error(TRAP) => (TRAP, "arithmetic or bounds trap in constant"),
                    _ => (FORBIDDEN, "unsupported constant expression"),
                };
                d.push(Diagnostic::error(code, p.consts[id].span, msg));
                return;
            }
        }
    }
    if !pending.is_empty() {
        for (id, value) in vm.memo {
            r.values.insert(p.consts[id].name.clone(), value);
        }

        return;
    }
    for c in &p.consts {
        if c.name.starts_with("$assoc")
            && !c.ty.is_signed_int()
            && matches!(r.values.get(&c.name), Some(V::Int { negative: true, .. }))
        {
            d.push(Diagnostic::error(
                Code::E0214_INVALID_CONST,
                c.span,
                "negative associated constant",
            ));
        }
        if c.name.starts_with("$bound") && r.values.get(&c.name) != Some(&V::Bool(true)) {
            d.push(Diagnostic::error(
                TRAP,
                c.span,
                "constant generic struct constraint failed",
            ));
        }
    }
    build.cache.insert(r.module_path.clone(), r.values.clone());
}
fn forbidden(d: &mut DiagBag, span: Span) {
    d.push(Diagnostic::error(
        FORBIDDEN,
        span,
        "operation or type is forbidden in comptime",
    ));
}
fn allowed(r: &ResolvedModule<'_>, t: &SpacedTy) -> bool {
    matches!(t.space, MemorySpace::Host | MemorySpace::Enclave)
        && !t.ty.is_second_class(&r.type_env())
        && r.type_env().is_copy(&t.ty)
        && matches!(
            t.ty,
            Ty::Prim(_)
                | Ty::Unit
                | Ty::Never
                | Ty::Array { .. }
                | Ty::Struct { .. }
                | Ty::Enum { .. }
        )
        && matches!(
            r.type_env().inherent_space(&t.ty),
            MemorySpace::Host | MemorySpace::Enclave
        )
}
enum Flow {
    Limit(&'static str),
    MissingInitializer,
    Error(Code),
    Return(V),
    Break,
    Continue,
}
type R<T> = Result<T, Flow>;
struct Vm<'a> {
    p: &'a TypedProgram,
    build: &'a mut Build,
    initializers: HashMap<usize, &'a MonoFn>,
    active: HashSet<usize>,
    memo: HashMap<usize, V>,
    charges: HashMap<Ty, (u64, u64)>,
    first_local: usize,
    fuel: usize,
    depth: usize,
    frames: usize,
}
fn number(v: &V) -> R<i128> {
    if let V::Int { bits, negative, .. } = v {
        let x = i128::try_from(*bits).map_err(|_| Flow::Error(TRAP))?;
        Ok(if *negative { -x } else { x })
    } else {
        Err(Flow::Error(FORBIDDEN))
    }
}
fn int(layout: silex_ast::TargetLayout, ty: IntPrim, x: i128) -> R<V> {
    let bits = x.unsigned_abs();
    let negative = x < 0;
    if !int_literal_fits(bits, negative, ty, layout) {
        return Err(Flow::Error(TRAP));
    }
    Ok(V::Int { ty, bits, negative })
}
fn wrap(layout: silex_ast::TargetLayout, ty: IntPrim, x: i128) -> R<V> {
    let modulus = 1i128 << int_bit_width(ty, layout);
    let n = x.rem_euclid(modulus);
    int(
        layout,
        ty,
        if Ty::Prim(PrimType::Int(ty)).is_signed_int() && n >= modulus / 2 {
            n - modulus
        } else {
            n
        },
    )
}
/// Evaluate literal flag expressions with the same arithmetic as initializers.
/// A runtime value or a trapping expression has no static result.
pub(crate) fn constant_flags(e: &HirExpr, r: &ResolvedModule<'_>) -> Option<u128> {
    fn evaluate(e: &HirExpr, r: &ResolvedModule<'_>) -> Option<V> {
        if e.ty.ty.as_int() != Some(IntPrim::U32) {
            return None;
        }
        match &e.kind {
            E::IntLit {
                value,
                ty,
                negative,
            } => Some(V::Int {
                bits: *value,
                ty: *ty,
                negative: *negative,
            }),
            E::Const(id) => Some(r.consts.get(id.0 as usize)?.value.clone()),
            E::Binary { op, lhs, rhs } => {
                binary(r.target_layout, *op, &evaluate(lhs, r)?, &evaluate(rhs, r)?).ok()
            }
            _ => None,
        }
    }
    match evaluate(e, r)? {
        V::Int { bits, .. } => Some(bits),
        _ => None,
    }
}
#[allow(clippy::float_cmp)] // Language equality is the IEEE operation.
fn binary(layout: silex_ast::TargetLayout, op: BinOp, l: &V, r: &V) -> R<V> {
    use BinOp::{
        Add, And, BitAnd, BitOr, BitXor, Div, Eq, Ge, Gt, Le, Lt, Mul, Ne, Or, Rem, Shl, Shr, Sub,
    };
    macro_rules! float_binary {
        ($a:expr,$b:expr,$kind:ident) => {{
            let (a, b) = ($a, $b);
            return Ok(match op {
                Eq => V::Bool(a == b),
                Ne => V::Bool(a != b),
                Lt => V::Bool(a < b),
                Le => V::Bool(a <= b),
                Gt => V::Bool(a > b),
                Ge => V::Bool(a >= b),
                Add => V::$kind((a + b).to_bits()),
                Sub => V::$kind((a - b).to_bits()),
                Mul => V::$kind((a * b).to_bits()),
                Div => V::$kind((a / b).to_bits()),
                _ => return Err(Flow::Error(FORBIDDEN)),
            });
        }};
    }
    match (l, r) {
        (V::F32(a), V::F32(b)) => float_binary!(f32::from_bits(*a), f32::from_bits(*b), F32),
        (V::F64(a), V::F64(b)) => float_binary!(f64::from_bits(*a), f64::from_bits(*b), F64),
        _ => {}
    }
    match op {
        Eq => return Ok(V::Bool(l == r)),
        Ne => return Ok(V::Bool(l != r)),
        And | Or => return Ok(r.clone()),
        _ => {}
    }
    let V::Int { ty, .. } = *l else {
        return Err(Flow::Error(FORBIDDEN));
    };
    let (a, b) = (number(l)?, number(r)?);
    let width = int_bit_width(ty, layout);
    if matches!(op, Div | Rem) && (b == 0 || (a == -(1i128 << (width - 1)) && b == -1)) {
        return Err(Flow::Error(TRAP));
    }
    if matches!(op, Shl | Shr) && !(0..i128::from(width)).contains(&b) {
        return Err(Flow::Error(TRAP));
    }
    int(
        layout,
        ty,
        match op {
            Add => a + b,
            Sub => a - b,
            Mul => a.checked_mul(b).ok_or(Flow::Error(TRAP))?,
            Div => a / b,
            Rem => a % b,
            Shl => return wrap(layout, ty, a << b),
            Shr => a >> b,
            BitAnd => a & b,
            BitOr => a | b,
            BitXor => a ^ b,
            Lt => return Ok(V::Bool(a < b)),
            Le => return Ok(V::Bool(a <= b)),
            Gt => return Ok(V::Bool(a > b)),
            Ge => return Ok(V::Bool(a >= b)),
            _ => unreachable!(),
        },
    )
}
const BYTES: Flow = Flow::Limit("comptime byte budget exceeded");
const DEPTH: Flow = Flow::Limit("comptime call depth exceeded");
impl Vm<'_> {
    fn tick(&mut self) -> R<()> {
        self.fuel = self
            .fuel
            .checked_sub(1)
            .ok_or(Flow::Limit("per-constant operation fuel exhausted"))?;
        self.build.ops += 1;
        if self.build.ops > 1_000_000 {
            return Err(Flow::Limit("build-wide operation fuel exhausted"));
        }
        Ok(())
    }
    fn reserve(&mut self, bytes: u64, nodes: u64) -> R<()> {
        self.build.bytes = self.build.bytes.saturating_add(bytes);
        self.build.nodes = self.build.nodes.saturating_add(nodes);
        if self.build.bytes > 16 * 1024 * 1024 {
            return Err(BYTES);
        }
        if self.build.nodes > 16 * 1024 * 1024 {
            return Err(Flow::Limit("comptime node budget exceeded"));
        }
        Ok(())
    }
    fn constant(&mut self, id: usize) -> R<V> {
        if self.p.consts[id].name.starts_with("$assoc")
            && !self.build.instances.charge_template(1, false)
        {
            return Err(Flow::Error(Code::E0805_GENERIC_INSTANTIATION_LIMIT));
        }
        if !self.active.insert(id) {
            return Err(Flow::Error(CYCLE));
        }
        if self.active.len() > 64 {
            return Err(DEPTH);
        }
        let result = if let Some(v) = self.memo.get(&id) {
            Ok(v.clone())
        } else if let Some(&f) = self.initializers.get(&id) {
            let caller = std::mem::replace(&mut self.fuel, 100_000);
            let result = self.call(f, vec![]);
            self.fuel = caller;
            result.and_then(|v| {
                if let V::Int { bits, negative, ty } = v
                    && (self.p.consts[id].ty.as_int() != Some(ty)
                        || !int_literal_fits(bits, negative, ty, self.p.target_layout))
                {
                    return Err(Flow::Error(TRAP));
                }
                self.memo.insert(id, v.clone());
                Ok(v)
            })
        } else if id < self.first_local {
            Ok(self.p.consts[id].value.clone())
        } else {
            Err(Flow::MissingInitializer)
        };
        self.active.remove(&id);
        result
    }
    fn call(&mut self, f: &MonoFn, mut locals: Vec<V>) -> R<V> {
        let counted = !f.name.starts_with("$init");
        self.depth += usize::from(counted);
        if self.depth > 64 {
            return Err(DEPTH);
        }
        locals.resize(f.locals.len(), V::Unit);
        let result = self.block(&f.body, &mut locals);
        self.depth -= usize::from(counted);
        match result {
            Err(Flow::Return(v)) => Ok(v),
            other => other,
        }
    }
    fn block(&mut self, b: &HirBlock, l: &mut [V]) -> R<V> {
        self.tick()?;
        for s in &b.stmts {
            match &s.kind {
                S::Let { pattern, init } => {
                    let v = self.expr(init, l)?;
                    if !bind(pattern, v, l)? {
                        return Err(Flow::Error(TRAP));
                    }
                }
                S::Var { local, init } => l[local.0 as usize] = self.expr(init, l)?,
                S::Assign { target, value } => {
                    let mut path = vec![];
                    let root = self.place(target, l, &mut path)?;
                    let v = self.expr(value, l)?;
                    let mut dst = &mut l[root];
                    for i in path {
                        let (V::Array(fields) | V::Struct { fields, .. }) = dst else {
                            return Err(Flow::Error(TRAP));
                        };
                        dst = self.unique(fields)?.get_mut(i).ok_or(Flow::Error(TRAP))?;
                    }
                    *dst = v;
                }
                S::Expr(e) => {
                    self.expr(e, l)?;
                }
                S::Return(e) => {
                    return Err(Flow::Return(if let Some(e) = e {
                        self.expr(e, l)?
                    } else {
                        V::Unit
                    }));
                }
                S::Break => return Err(Flow::Break),
                S::Continue => return Err(Flow::Continue),
            }
        }
        b.tail.as_ref().map_or(Ok(V::Unit), |e| self.expr(e, l))
    }
    fn unique<'b>(&mut self, values: &'b mut Arc<Vec<V>>) -> R<&'b mut Vec<V>> {
        if Arc::get_mut(values).is_none() {
            self.reserve(0, values.len() as u64)?;
        }
        Ok(Arc::make_mut(values))
    }
    // Save projections, not a mutable reference across RHS evaluation.
    fn place(&mut self, e: &HirExpr, l: &mut [V], path: &mut Vec<usize>) -> R<usize> {
        match &e.kind {
            E::Local(id) => Ok(id.0 as usize),
            E::Field {
                base, field_idx, ..
            } => {
                let root = self.place(base, l, path)?;
                path.push(*field_idx);
                Ok(root)
            }
            E::Index { base, index } => {
                let root = self.place(base, l, path)?;
                let i = usize::try_from(number(&self.expr(index, l)?)?)
                    .map_err(|_| Flow::Error(TRAP))?;
                let Ty::Array { len, .. } = base.ty.ty else {
                    return Err(Flow::Error(TRAP));
                };
                if i as u64 >= len {
                    return Err(Flow::Error(TRAP));
                }
                path.push(i);
                Ok(root)
            }
            _ => Err(Flow::Error(FORBIDDEN)),
        }
    }
    fn fields(&mut self, es: &[HirExpr], l: &mut [V]) -> R<Vec<V>> {
        es.iter().map(|e| self.expr(e, l)).collect()
    }
    fn iteration(&mut self, b: &HirBlock, l: &mut [V]) -> R<bool> {
        match self.block(b, l) {
            Ok(_) | Err(Flow::Continue) => Ok(true),
            Err(Flow::Break) => Ok(false),
            Err(f) => Err(f),
        }
    }
    fn expr(&mut self, e: &HirExpr, l: &mut [V]) -> R<V> {
        if self.frames >= 768 {
            return Err(Flow::Limit("comptime expression depth exceeded"));
        }
        self.frames += 1;
        let result = self.expr_inner(e, l);
        self.frames -= 1;
        // Check each integer as it is produced, including aggregate members.
        if let Ok(V::Int { ty, bits, negative }) = &result
            && (e.ty.ty.as_int() != Some(*ty)
                || !int_literal_fits(*bits, *negative, *ty, self.p.target_layout))
        {
            return Err(Flow::Error(TRAP));
        }
        result
    }
    fn expr_inner(&mut self, e: &HirExpr, l: &mut [V]) -> R<V> {
        self.tick()?;
        if matches!(
            e.kind,
            E::ArrayRepeat { .. }
                | E::ArrayLit(_)
                | E::StructLit { .. }
                | E::EnumCtor { .. }
                | E::ByteStrLit(_)
        ) {
            // Repeated construction must never walk the elements of a value.
            let (bytes, nodes) = if let Some(&cost) = self.charges.get(&e.ty.ty) {
                cost
            } else {
                let layout = crate::layout::layout(self.p, &e.ty.ty).map_err(|_| BYTES)?;
                let cost = (layout.size, layout.nodes);
                self.charges.insert(e.ty.ty.clone(), cost);
                cost
            };
            self.reserve(bytes, nodes)?;
        }
        match &e.kind {
            E::Unit => Ok(V::Unit),
            E::BoolLit(b) => Ok(V::Bool(*b)),
            E::IntLit {
                ty,
                value,
                negative,
            } => Ok(V::Int {
                ty: *ty,
                bits: *value,
                negative: *negative && *value != 0,
            }),
            E::ByteLit(b) => int(self.p.target_layout, IntPrim::U8, i128::from(*b)),
            E::ByteStrLit(bytes) => Ok(V::Array(
                bytes
                    .iter()
                    .map(|b| int(self.p.target_layout, IntPrim::U8, i128::from(*b)))
                    .collect::<R<Vec<_>>>()?
                    .into(),
            )),
            E::Local(id) => {
                let v = &l[id.0 as usize];
                Ok(v.clone())
            }
            E::Const(id) => self.constant(id.0 as usize),
            E::ArrayRepeat { value, len } => {
                let n = usize::try_from(*len).map_err(|_| BYTES)?;
                let v = self.expr(value, l)?;
                Ok(V::Array(vec![v; n].into()))
            }
            E::ArrayLit(es) => Ok(V::Array(self.fields(es, l)?.into())),
            E::StructLit { id, fields, .. } => Ok(V::Struct {
                id: *id,
                fields: self.fields(fields, l)?.into(),
            }),
            E::EnumCtor {
                kind: EnumCtorKind::User {
                    id, variant_idx, ..
                },
                args,
            } => Ok(V::Enum {
                id: *id,
                variant_idx: *variant_idx,
                fields: self.fields(args, l)?.into(),
            }),
            E::Unary { op, operand } => {
                let v = self.expr(operand, l)?;
                match (op, &v) {
                    (UnOp::Not, V::Bool(b)) => Ok(V::Bool(!b)),
                    (UnOp::Not, V::Int { ty, .. }) => wrap(self.p.target_layout, *ty, !number(&v)?),
                    (UnOp::Neg, V::F32(x)) => Ok(V::F32(x ^ (1 << 31))),
                    (UnOp::Neg, V::F64(x)) => Ok(V::F64(x ^ (1 << 63))),
                    (UnOp::Neg, V::Int { ty, .. }) => int(self.p.target_layout, *ty, -number(&v)?),
                    _ => Err(Flow::Error(FORBIDDEN)),
                }
            }
            E::Binary { op, lhs, rhs } => {
                let a = self.expr(lhs, l)?;
                if matches!(
                    (op, &a),
                    (BinOp::And, V::Bool(false)) | (BinOp::Or, V::Bool(true))
                ) {
                    return Ok(a);
                }
                binary(self.p.target_layout, *op, &a, &self.expr(rhs, l)?)
            }
            E::Cast {
                expr,
                target: PrimType::Int(ty),
            } => int(
                self.p.target_layout,
                *ty,
                match self.expr(expr, l)? {
                    V::Bool(b) => i128::from(b),
                    v => number(&v)?,
                },
            ),
            E::Block(b) => self.block(b, l),
            E::If {
                cond,
                then_block,
                else_branch,
            } => {
                if self.expr(cond, l)? == V::Bool(true) {
                    self.block(then_block, l)
                } else {
                    else_branch
                        .as_ref()
                        .map_or(Ok(V::Unit), |x| self.expr(x, l))
                }
            }
            E::While {
                cond,
                body,
                decreases,
                ..
            } => {
                if decreases.is_some() {
                    self.tick()?;
                }
                while self.expr(cond, l)? == V::Bool(true) && self.iteration(body, l)? {}
                Ok(V::Unit)
            }
            E::Loop { body } => {
                while self.iteration(body, l)? {}
                Ok(V::Unit)
            }
            E::ForRange {
                binding,
                start,
                end,
                body,
                ..
            } => {
                let a = number(&self.expr(start, l)?)?;
                let b = number(&self.expr(end, l)?)?;
                let ty = start.ty.ty.as_int().ok_or(Flow::Error(TRAP))?;
                for i in a..b {
                    l[binding.0 as usize] = int(self.p.target_layout, ty, i)?;
                    if !self.iteration(body, l)? {
                        break;
                    }
                }
                Ok(V::Unit)
            }
            E::SliceLen { base } => {
                let V::Array(a) = self.expr(base, l)? else {
                    return Err(Flow::Error(FORBIDDEN));
                };
                int(
                    self.p.target_layout,
                    IntPrim::Usize,
                    i128::try_from(a.len()).map_err(|_| Flow::Error(TRAP))?,
                )
            }
            E::Field {
                base, field_idx, ..
            } => {
                let V::Struct { fields, .. } = self.expr(base, l)? else {
                    return Err(Flow::Error(TRAP));
                };
                Ok(fields[*field_idx].clone())
            }
            E::Index { base, index } => {
                let V::Array(fields) = self.expr(base, l)? else {
                    return Err(Flow::Error(TRAP));
                };
                let i = usize::try_from(number(&self.expr(index, l)?)?)
                    .map_err(|_| Flow::Error(TRAP))?;
                if i >= fields.len() {
                    return Err(Flow::Error(TRAP));
                }
                Ok(fields[i].clone())
            }
            E::Call { callee, args } => {
                let values = args
                    .iter()
                    .map(|a| self.expr(&a.expr, l))
                    .collect::<R<Vec<_>>>()?;
                match callee {
                    Callee::MonoFn(id) => self.call(&self.p.mono_fns[id.0 as usize], values),
                    // These casts implement the requested rounding and saturating semantics.
                    #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
                    Callee::Intrinsic(K::Numeric(op)) => {
                        let layout = self.p.target_layout;
                        match (op, &values[0]) {
                            (N::F32FromBits, v) => Ok(V::F32(
                                u32::try_from(number(v)?).map_err(|_| Flow::Error(TRAP))?,
                            )),
                            (N::F64FromBits, v) => Ok(V::F64(
                                u64::try_from(number(v)?).map_err(|_| Flow::Error(TRAP))?,
                            )),
                            (N::F32ToBits, V::F32(x)) => int(
                                layout,
                                IntPrim::U32,
                                if f32::from_bits(*x).is_nan() {
                                    0x7fc0_0000
                                } else {
                                    i128::from(*x)
                                },
                            ),
                            (N::F64ToBits, V::F64(x)) => int(
                                layout,
                                IntPrim::U64,
                                if f64::from_bits(*x).is_nan() {
                                    0x7ff8_0000_0000_0000
                                } else {
                                    i128::from(*x)
                                },
                            ),
                            (N::I32ToF32 | N::U32ToF32, v) => {
                                Ok(V::F32((number(v)? as f32).to_bits()))
                            }
                            (N::F32ToF64, V::F32(x)) => {
                                Ok(V::F64(f64::from(f32::from_bits(*x)).to_bits()))
                            }
                            (N::F64ToF32, V::F64(x)) => {
                                Ok(V::F32((f64::from_bits(*x) as f32).to_bits()))
                            }
                            (N::F32ToI32Sat, V::F32(x)) => {
                                int(layout, IntPrim::I32, i128::from(f32::from_bits(*x) as i32))
                            }
                            (N::F32Sqrt | N::F32Rsqrt, V::F32(x)) => {
                                let s = f32::from_bits(*x).sqrt();
                                Ok(V::F32(
                                    if *op == N::F32Rsqrt { 1.0 / s } else { s }.to_bits(),
                                ))
                            }
                            _ => Err(Flow::Error(FORBIDDEN)),
                        }
                    }
                    Callee::Intrinsic(k) => {
                        let a = number(&values[0])?;
                        let ty = e.ty.ty.as_int().ok_or(Flow::Error(FORBIDDEN))?;
                        wrap(
                            self.p.target_layout,
                            ty,
                            match k {
                                K::WrappingAdd(_) => a + number(&values[1])?,
                                K::WrappingMul(_) => a.wrapping_mul(number(&values[1])?),
                                K::WrappingSub(_) => a - number(&values[1])?,
                                K::WrappingCast { .. }
                                | K::BitcastU64ToI64
                                | K::BitcastI64ToU64 => a,
                                _ => return Err(Flow::Error(FORBIDDEN)),
                            },
                        )
                    }
                    _ => Err(Flow::Error(FORBIDDEN)),
                }
            }
            E::Match { scrutinee, arms } => {
                let v = self.expr(scrutinee, l)?;
                for arm in arms {
                    if bind(&arm.pattern, v.clone(), l)? {
                        return self.expr(&arm.body, l);
                    }
                }
                Err(Flow::Error(TRAP))
            }
            _ => Err(Flow::Error(FORBIDDEN)),
        }
    }
}
fn bind(pattern: &HirPattern, v: V, l: &mut [V]) -> R<bool> {
    Ok(match (&pattern.kind, v) {
        (P::Wildcard, _) => true,
        (P::Binding(id), v) => {
            l[id.0 as usize] = v;
            true
        }
        (P::BoolLit(a), V::Bool(b)) => *a == b,
        (P::ByteLit(a), v) => i128::from(*a) == number(&v)?,
        (
            P::IntLit {
                value, negative, ..
            },
            V::Int {
                bits, negative: n, ..
            },
        ) => *value == bits && (*negative && *value != 0) == n,
        (P::Struct { fields, .. }, V::Struct { fields: values, .. }) => {
            for (i, p) in fields {
                if !bind(p, values[*i].clone(), l)? {
                    return Ok(false);
                }
            }
            true
        }
        (
            P::EnumVariant {
                kind: EnumCtorKind::User { variant_idx, .. },
                args,
            },
            V::Enum {
                variant_idx: i,
                fields,
                ..
            },
        ) if *variant_idx == i => {
            for (p, v) in args.iter().zip(fields.iter().cloned()) {
                if !bind(p, v, l)? {
                    return Ok(false);
                }
            }
            true
        }
        _ => false,
    })
}
