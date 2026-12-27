//! Expand constant parameters before resolution. Every concrete body is checked normally.
use crate::{instances::Instances, package::path};
use silex_ast::{
    ArrayLen, BaseType, BaseTypeKind, Block, CallArg, ElseBranch, Expr, ExprKind, GenericParam,
    Ident, IntPrim, Literal, Module, Param, Pattern, PatternKind, PrimType, SpacedType, StmtKind,
    TopItem,
};
use silex_diag::{DiagBag, Diagnostic, ErrorCode, Span};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
pub(super) fn method_instance<'a>(
    name: &str,
    params: impl Iterator<Item = &'a GenericParam>,
    numbers: &[u64],
) -> String {
    use std::fmt::Write;
    let mut key = String::from("$method");
    // Preserve the positions of type slots among length-prefixed constants.
    let mut numbers = numbers.iter();
    for param in params {
        if !param.is_const {
            key.push('t');
            continue;
        }
        let n = numbers.next().expect("validated method arguments");
        let digits = n.to_string();
        write!(key, "{}:{digits}", digits.len()).unwrap();
    }
    key.push_str(name);
    key
}
type Values = BTreeMap<String, u64>;
fn parameters(item: &TopItem) -> Option<(&Ident, &[GenericParam])> {
    match item {
        TopItem::Struct(x) => Some((&x.name, &x.type_params)),
        TopItem::Enum(x) => Some((&x.name, &x.type_params)),
        TopItem::Trait(x) => Some((&x.name, &x.type_params)),
        TopItem::Fn(x) => Some((&x.name, &x.type_params)),
        TopItem::TypeAlias(x) => Some((&x.name, &x.type_params)),
        _ => None,
    }
}
// Only compiler-generated identifiers have this prefix. Look up the resulting
// name in the current lexical scope before accepting a pattern.
pub(crate) fn matches_source(generated: &str, source: &str) -> bool {
    generated
        .strip_prefix("silex_const_")
        .and_then(|n| n.split_once('_'))
        .is_some_and(|(_, n)| n == source)
}
type InstanceKey = (usize, String, Vec<u64>);
type Pending = (TopItem, Values, usize);

pub(crate) fn expand(
    modules: &[&Module],
    budget: &Instances,
    target_layout: silex_ast::TargetLayout,
    diags: &mut DiagBag,
) -> Vec<Module> {
    let mut out: Vec<_> = modules.iter().map(|m| (*m).clone()).collect();
    let owners: BTreeMap<_, _> = modules
        .iter()
        .enumerate()
        .map(|(i, m)| (path(&m.path), i))
        .collect();
    for module in modules {
        check_template_cycles(module, diags);
    }
    let mut scopes = Vec::new();
    for (index, module) in modules.iter().enumerate() {
        let mut templates = BTreeMap::new();
        for item in &module.items {
            if let Some((name, params)) = parameters(item) {
                if name.name == "Self"
                    && matches!(
                        item,
                        TopItem::Struct(_) | TopItem::Enum(_) | TopItem::TypeAlias(_)
                    )
                {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH,
                        name.span,
                        "Self is reserved for trait implementations",
                    ));
                }
                let mut names = BTreeSet::new();
                for p in params {
                    if !names.insert(&p.name) {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0202_TYPE_MISMATCH,
                            p.span,
                            "duplicate generic parameter",
                        ));
                    }
                }
                if params.iter().any(|p| p.is_const) {
                    templates.insert(name.name.clone(), (index, item));
                }
            }
        }
        scopes.push(templates);
    }
    if scopes.iter().all(BTreeMap::is_empty)
        && !modules.iter().any(|m| {
            m.items.iter().any(|i| {
                matches!(i, TopItem::Impl(_) | TopItem::Trait(_))
                    || parameters(i)
                        .is_some_and(|(_, params)| params.iter().any(|p| !p.bounds.is_empty()))
            })
        })
    {
        return out;
    }
    // Const impls are templates too. Keep their source heads for matching
    // requests from concrete bounds and nominal type specializations.
    let mut impl_templates = Vec::new();
    for (index, module) in out.iter_mut().enumerate() {
        module.items.retain(|item| {
            if let TopItem::Impl(i) = item
                && i.type_params.iter().any(|p| p.is_const)
            {
                impl_templates.push((index, i.clone()));
                return false;
            }
            true
        });
        module
            .items
            .retain(|i| !parameters(i).is_some_and(|(n, _)| scopes[index].contains_key(&n.name)));
        for import in &module.imports {
            let owner = owners[&path(&import.path)];
            for n in &import.names {
                if let Some(&entry) = scopes[owner].get(&n.name) {
                    scopes[index].insert(n.name.clone(), entry);
                }
            }
        }
    }
    let mut pass = Pass {
        method_values: std::collections::HashMap::new(),
        assoc: None,
        next_assoc: 0,
        target_layout,
        impl_templates,
        requested: BTreeSet::new(),
        scanning: None,
        globals: BTreeSet::new(),
        default_names: None,
        constants: Values::new(),
        templates: BTreeMap::new(),
        instances: BTreeMap::new(),
        budget,
        depth: 0,
        locals: BTreeMap::new(),
        queue: vec![VecDeque::new(); modules.len()],
        diags,
    };
    let mut constants = constant_arguments(&out, modules, &scopes, &mut pass);
    if pass.diags.has_errors() {
        return out;
    }
    // Request specializations in reverse dependency order. Generated bodies
    // always resolve names in the original defining module.
    let mut initial = true;
    loop {
        for (index, module) in out.iter_mut().enumerate().rev() {
            pass.globals.clear();
            for import in &module.imports {
                pass.globals
                    .extend(import.names.iter().map(|n| n.name.clone()));
            }
            for item in &modules[index].items {
                match item {
                    TopItem::Fn(f) => {
                        pass.globals.insert(f.name.name.clone());
                    }
                    TopItem::ExportFn(f) => {
                        pass.globals.insert(f.name.name.clone());
                    }
                    TopItem::Const(c) => {
                        pass.globals.insert(c.name.name.clone());
                    }
                    TopItem::ExternBlock(b) => pass
                        .globals
                        .extend(b.fns.iter().map(|f| f.name.name.clone())),
                    _ => {}
                }
            }
            pass.templates = scopes[index].clone();
            pass.depth = 0;
            pass.constants = std::mem::take(&mut constants[index]);
            if initial {
                for item in &mut module.items {
                    pass.item(item, &Values::new());
                }
            }
            while let Some((mut item, values, depth)) = pass.queue[index].pop_front() {
                pass.depth = depth;
                pass.item(&mut item, &values);
                // Evaluate the bound once per concrete shape with the ordinary target-aware VM.
                if let TopItem::Struct(st) = &mut item
                    && let Some(mut value) = st.constraint.take()
                {
                    pass.expr(&mut value, &values);
                    let span = value.span;
                    module.items.push(TopItem::Const(silex_ast::ConstDecl {
                        id: st.id,
                        is_pub: false,
                        name: Ident {
                            name: format!("$bound{}", st.name.name),
                            span,
                        },
                        ty: BaseType {
                            kind: BaseTypeKind::Prim(PrimType::Bool),
                            span,
                        },
                        value,
                        span,
                    }));
                }
                module.items.push(item);
            }
            constants[index] = std::mem::take(&mut pass.constants);
        }
        initial = false;
        // A declaration can use a const alias that the implementation spells
        // differently. Drain all requests from those aliases before rewriting imports.
        if !pass.method_values.is_empty() {
            pass.specialize_signatures(&out, &owners, &scopes, &constants);
        }
        // Default bodies can request more const instances. Drain those requests
        // before lifting constants and rewriting imports.
        if !pass.diags.has_errors() && pass.queue.iter().all(VecDeque::is_empty) {
            materialize_defaults(&mut out, &owners, &scopes, &constants, &mut pass);
        }
        if pass.diags.has_errors() || pass.queue.iter().all(VecDeque::is_empty) {
            break;
        }
    }
    // The ordinary comptime VM owns dependency tracking, target arithmetic and cycles.
    for module in &mut out {
        let mut lifted = vec![];
        for item in &module.items {
            if let TopItem::Impl(i) = item {
                lifted.extend(i.consts.iter().cloned().map(TopItem::Const));
            }
        }
        module.items.extend(lifted);
    }
    // A dependency may itself request instances after its consumers were visited.
    for (index, module) in out.iter_mut().enumerate() {
        for import in &mut module.imports {
            let owner = owners[&path(&import.path)];
            let mut names = vec![];
            for n in std::mem::take(&mut import.names) {
                if scopes[index].contains_key(&n.name) {
                    for ((id, source, _), generated) in &pass.instances {
                        if *id == owner && source == &n.name {
                            names.push(Ident {
                                name: generated.clone(),
                                span: n.span,
                            });
                        }
                    }
                } else {
                    names.push(n);
                }
            }
            import.names = names;
        }
    }

    out
}
fn materialize_defaults<'a>(
    out: &mut [Module],
    owners: &BTreeMap<String, usize>,
    scopes: &[Templates<'a>],
    constants: &[Values],
    pass: &mut Pass<'a>,
) {
    let budget = pass.budget;
    // Materialize inherited bodies only after specializing the trait in its own module.
    let mut traits = Vec::<BTreeMap<String, (usize, &silex_ast::TraitDecl)>>::new();
    let mut additions = Vec::new();
    for (m, module) in out.iter().enumerate() {
        let mut visible = BTreeMap::new();
        for import in &module.imports {
            for n in &import.names {
                let owner = owners[&path(&import.path)];
                if scopes[m].contains_key(&n.name) {
                    for ((id, source, _), generated) in &pass.instances {
                        if *id == owner
                            && *source == n.name
                            && let Some(&tr) = traits[owner].get(generated)
                        {
                            visible.insert(generated.clone(), tr);
                        }
                    }
                }
                if let Some(&tr) = traits[owner].get(&n.name) {
                    visible.insert(n.name.clone(), tr);
                }
            }
        }
        for item in &module.items {
            if let TopItem::Trait(tr) = item {
                visible.insert(tr.name.name.clone(), (m, tr));
            }
        }
        for (j, item) in module.items.iter().enumerate() {
            let TopItem::Impl(i) = item else { continue };
            let Some(BaseTypeKind::Named { name, .. }) = i.trait_ref.as_ref().map(|r| &r.kind)
            else {
                continue;
            };
            let Some(&(owner, tr)) = visible.get(&name.name) else {
                continue;
            };
            for sig in &tr.methods {
                let Some(body) = &sig.body else { continue };
                if i.methods.iter().any(|f| {
                    f.name
                        .name
                        .rsplit_once('$')
                        .is_some_and(|(_, n)| n == sig.name.name)
                }) {
                    continue;
                }
                let cost = block_cost(body)
                    + contract_cost(
                        &sig.requires,
                        &sig.ensures,
                        sig.return_refinement.as_deref(),
                        None,
                    )
                    + generic_cost(&i.type_params)
                    + generic_cost(&sig.type_params)
                    + sig
                        .params
                        .iter()
                        .map(|p| type_cost(&p.ty.base))
                        .sum::<usize>()
                    + sig.ret.as_ref().map_or(0, |t| type_cost(&t.base));
                if !crate::traits::charge(budget, cost, sig.span, pass.diags) {
                    return;
                }
                let mut name = sig.name.clone();
                name.name = format!("$default{j}:{}${}", name.name.len(), name.name);
                additions.push((
                    owner,
                    m,
                    j,
                    silex_ast::FnDecl {
                        return_refinement: sig.return_refinement.clone(),
                        requires: sig.requires.clone(),
                        decreases: None,
                        ensures: sig.ensures.clone(),
                        id: body.id,
                        is_comptime: false,
                        is_kernel: false,
                        is_pub: false,
                        name,
                        type_params: i
                            .type_params
                            .iter()
                            .cloned()
                            .enumerate()
                            .map(|(index, mut p)| {
                                // Selection has already checked impl bounds in the impl scope.
                                p.bounds.clear();
                                p.name = format!("$tp{index}");
                                p
                            })
                            .chain(sig.type_params.iter().cloned())
                            .collect(),
                        params: sig.params.clone(),
                        ret: sig.ret.clone(),
                        body: body.clone(),
                        span: sig.span,
                    },
                ));
            }
        }
        traits.push(visible);
    }
    for (owner, m, j, mut f) in additions {
        if let TopItem::Impl(i) = &mut out[m].items[j] {
            if f.type_params.iter().any(|p| p.is_const) {
                let start = i.methods.len();
                pass.templates.clone_from(&scopes[owner]);
                pass.constants.clone_from(&constants[owner]);
                pass.depth = 0;
                for numbers in budget.requests(f.span, &f.name.name) {
                    if !crate::traits::charge(
                        budget,
                        block_cost(&f.body)
                            + generic_cost(&f.type_params)
                            + contract_cost(
                                &f.requires,
                                &f.ensures,
                                f.return_refinement.as_deref(),
                                f.decreases.as_deref(),
                            )
                            + f.params
                                .iter()
                                .map(|p| type_cost(&p.ty.base))
                                .sum::<usize>()
                            + f.ret.as_ref().map_or(0, |t| type_cost(&t.base)),
                        f.span,
                        pass.diags,
                    ) {
                        return;
                    }
                    let values = f
                        .type_params
                        .iter()
                        .filter(|p| p.is_const)
                        .map(|p| p.name.clone())
                        .zip(numbers.iter().copied())
                        .collect();
                    let mut instance = f.clone();
                    instance.name.name =
                        method_instance(&f.name.name, f.type_params.iter(), &numbers);
                    instance.type_params.retain(|p| !p.is_const);
                    let mut item = TopItem::Fn(instance);
                    pass.item(&mut item, &values);
                    if let TopItem::Fn(instance) = item {
                        i.methods.push(instance);
                    }
                }
                for p in &mut f.type_params {
                    p.bounds.clear();
                }
                f.params.truncate(usize::from(
                    f.params.first().is_some_and(|p| p.name.name == "self"),
                ));
                f.ret = None;
                f.requires.clear();
                f.ensures.clear();
                f.decreases = None;
                f.return_refinement = None;
                f.body.stmts.clear();
                f.body.tail = None;
                i.methods.insert(start, f);
                continue;
            }
            i.methods.push(f);
        }
    }
}
// Stage scalar constants before specializing signatures. Keep this cache
// separate from the final program, which validates every initializer again.
fn constant_arguments<'a>(
    modules: &[Module],
    originals: &[&Module],
    scopes: &[Templates<'a>],
    pass: &mut Pass<'a>,
) -> Vec<Values> {
    let computed = modules.iter().flat_map(|m| &m.items).any(|item| {
        matches!(item,TopItem::Impl(i) if !i.consts.is_empty()) || matches!(item,TopItem::Const(c) if matches!(c.ty.kind,BaseTypeKind::Prim(PrimType::Int(IntPrim::Usize))) && !matches!(c.value.kind,ExprKind::Literal(_)))
    });
    let mut inputs = Vec::new();
    if computed {
        let mut deferred = BTreeMap::<String, BTreeSet<String>>::new();
        for (module, scope) in modules.iter().zip(scopes) {
            let mut input = module.clone();
            let mut blocked: BTreeSet<_> = scope.keys().cloned().collect();
            for import in &module.imports {
                let prior = &deferred[&path(&import.path)];
                blocked.extend(
                    import
                        .names
                        .iter()
                        .filter(|n| prior.contains(&n.name))
                        .map(|n| n.name.clone()),
                );
            }
            // Exclude declarations that depend (even indirectly) on a template.
            // Their full definitions are checked after specialization.
            let mut users = BTreeMap::<String, Vec<String>>::new();
            let mut lifted = vec![];
            input.items.retain_mut(|item| {
                if let TopItem::Impl(i) = item {
                    if i.consts.is_empty() {
                        return false;
                    }
                    i.methods.clear();
                    pass.scanning = Some(BTreeSet::new());
                    pass.item(item, &Values::new());
                    let refs = pass.scanning.take().unwrap();
                    if refs.iter().any(|n| blocked.contains(n)) {
                        return false;
                    }
                    if let TopItem::Impl(i) = item {
                        lifted.extend(i.consts.iter().cloned().map(TopItem::Const));
                    }
                    return true;
                }
                let name = match item {
                    TopItem::Const(c) => c.name.name.clone(),
                    TopItem::Fn(f) if !f.is_comptime => return false,
                    _ => match parameters(item) {
                        Some((n, _)) => n.name.clone(),
                        None => return false,
                    },
                };
                pass.scanning = Some(BTreeSet::new());
                pass.item(item, &Values::new());
                for dependency in pass.scanning.take().unwrap() {
                    users.entry(dependency).or_default().push(name.clone());
                }
                true
            });
            let mut work: Vec<_> = blocked.iter().cloned().collect();
            while let Some(n) = work.pop() {
                for user in users.remove(&n).unwrap_or_default() {
                    if blocked.insert(user.clone()) {
                        work.push(user);
                    }
                }
            }
            input.items.retain(|item| {
                let name = match item {
                    TopItem::Const(c) => &c.name,
                    TopItem::Impl(_) => return true,
                    _ => parameters(item).unwrap().0,
                };
                !blocked.contains(&name.name)
            });
            input.items.extend(lifted);
            deferred.insert(path(&module.path), blocked);
            inputs.push(input);
        }
    }
    let mut build = crate::comptime::Build::default();
    build.target_layout = pass.target_layout;
    build.instances = pass.budget.clone();
    let mut diagnostics = DiagBag::new();
    let resolved = computed.then(|| {
        crate::resolve::resolve_ordered(
            &inputs.iter().collect::<Vec<_>>(),
            None,
            &mut build,
            &mut diagnostics,
        )
    });
    let mut by_module = BTreeMap::<String, Values>::new();
    let mut result = vec![];
    for (i, module) in modules.iter().enumerate() {
        let mut values = Values::new();
        for import in &module.imports {
            for n in &import.names {
                if let Some(v) = by_module[&path(&import.path)].get(&n.name) {
                    values.insert(n.name.clone(), *v);
                }
            }
        }
        for item in &module.items {
            if let TopItem::Const(c) = item
                && matches!(c.ty.kind, BaseTypeKind::Prim(PrimType::Int(IntPrim::Usize)))
            {
                let value = match c.value.kind {
                    ExprKind::Literal(Literal::Int {
                        negative: false,
                        value,
                        ..
                    }) => u64::try_from(value).ok(),
                    _ => resolved
                        .as_ref()
                        .filter(|_| !diagnostics.has_errors())
                        .and_then(|r| {
                            let id = r.scope_at(i).const_map.get(&c.name.name)?;
                            match r.consts[id.0 as usize].value {
                                crate::types::ConstVal::Int {
                                    negative: false,
                                    bits,
                                    ..
                                } => u64::try_from(bits).ok(),
                                _ => None,
                            }
                        }),
                };
                if let Some(v) = value {
                    values.insert(c.name.name.clone(), v);
                }
            }
        }
        by_module.insert(path(&module.path), values.clone());
        result.push(values);
    }
    crate::traits::validate(
        originals,
        pass.budget,
        &result,
        resolved.as_ref().filter(|_| !diagnostics.has_errors()),
        pass.diags,
    );
    result
}

type Templates<'a> = BTreeMap<String, (usize, &'a TopItem)>;
struct AssocContext {
    serial: usize,
    members: BTreeSet<String>,
    params: BTreeSet<String>,
    target: BaseType,
}
struct Pass<'a> {
    method_values: std::collections::HashMap<(Span, String), Vec<u64>>,
    assoc: Option<AssocContext>,
    next_assoc: usize,
    target_layout: silex_ast::TargetLayout,
    impl_templates: Vec<(usize, silex_ast::ImplDecl)>,
    requested: BTreeSet<(usize, Vec<u64>)>,
    // During the staging scan, record uses without creating incomplete instances.
    scanning: Option<BTreeSet<String>>,
    globals: BTreeSet<String>,
    default_names: Option<BTreeSet<String>>,
    constants: Values,
    depth: usize,
    budget: &'a Instances,
    locals: BTreeMap<String, BaseType>,
    templates: Templates<'a>,
    instances: BTreeMap<InstanceKey, String>,
    queue: Vec<VecDeque<Pending>>,
    diags: &'a mut DiagBag,
}
impl<'a> Pass<'a> {
    fn specialize_signatures(
        &mut self,
        out: &[Module],
        owners: &BTreeMap<String, usize>,
        scopes: &[Templates<'a>],
        constants: &[Values],
    ) {
        let definitions: Vec<BTreeMap<_, _>> = out
            .iter()
            .map(|module| {
                module
                    .items
                    .iter()
                    .filter_map(|item| match item {
                        TopItem::Trait(tr) => Some((tr.name.name.as_str(), tr)),
                        _ => None,
                    })
                    .collect()
            })
            .collect();
        for (m, module) in out.iter().enumerate() {
            let mut visible = BTreeMap::new();
            for import in &module.imports {
                let owner = owners[&path(&import.path)];
                for n in &import.names {
                    visible.insert(n.name.as_str(), owner);
                }
            }

            for item in &module.items {
                let TopItem::Impl(i) = item else { continue };
                let Some(BaseTypeKind::Named { name, .. }) = i.trait_ref.as_ref().map(|r| &r.kind)
                else {
                    continue;
                };
                let owner = if let Some((_, base)) = name
                    .name
                    .strip_prefix("silex_const_")
                    .and_then(|s| s.split_once('_'))
                {
                    scopes[m].get(base).map_or(m, |entry| entry.0)
                } else {
                    visible.get(name.name.as_str()).copied().unwrap_or(m)
                };
                let Some(&tr) = definitions[owner].get(name.name.as_str()) else {
                    continue;
                };
                // Reuse the declaration module's expansion environment for dependent
                // types and predicates. Symbolic agreement has already been checked.
                for f in &i.methods {
                    let Some(numbers) = self.method_values.remove(&(f.span, f.name.name.clone()))
                    else {
                        continue;
                    };
                    let Some((_, method)) = f.name.name.rsplit_once('$') else {
                        continue;
                    };
                    let Some(sig) = tr.methods.iter().find(|s| s.name.name == method) else {
                        continue;
                    };
                    if numbers.len() != sig.type_params.iter().filter(|p| p.is_const).count() {
                        self.error(f.span, "wrong method constant count");
                        continue;
                    }
                    let cost = signature_cost(sig) + scopes[owner].len() + constants[owner].len();
                    if !crate::traits::charge(self.budget, cost, sig.span, self.diags) {
                        return;
                    }
                    let mut sig = sig.clone();
                    let values = sig
                        .type_params
                        .iter()
                        .filter(|p| p.is_const)
                        .map(|p| p.name.clone())
                        .zip(numbers)
                        .collect();
                    sig.type_params.retain(|p| !p.is_const);
                    self.templates.clone_from(&scopes[owner]);
                    self.constants.clone_from(&constants[owner]);
                    self.depth = 0;
                    self.locals.clear();
                    self.params(&mut sig.params, &mut sig.ret, &values);
                    for e in sig
                        .return_refinement
                        .as_deref_mut()
                        .into_iter()
                        .chain(&mut sig.requires)
                        .chain(&mut sig.ensures)
                    {
                        self.expr(e, &values);
                    }
                    self.budget
                        .record_signature(f.span, f.name.name.clone(), sig);
                }
            }
        }
    }

    fn infer_expr(&self, e: &Expr) -> Option<BaseType> {
        let kind = match &e.kind {
            ExprKind::Ident(n) => return self.locals.get(&n.name).cloned(),
            ExprKind::Literal(Literal::Int {
                suffix: Some(i), ..
            }) => BaseTypeKind::Prim(PrimType::Int(*i)),
            ExprKind::Literal(Literal::Byte(_)) => BaseTypeKind::Prim(PrimType::Int(IntPrim::U8)),
            ExprKind::Literal(Literal::Bool(_)) => BaseTypeKind::Prim(PrimType::Bool),
            ExprKind::ArrayRepeat { value, len } => BaseTypeKind::Array {
                elem: Box::new(self.infer_expr(value)?),
                len: len.clone(),
            },
            ExprKind::ArrayLit(es) => BaseTypeKind::Array {
                elem: Box::new(self.infer_expr(es.first()?)?),
                len: ArrayLen::Literal(es.len().try_into().ok()?),
            },
            ExprKind::StructLit {
                name, type_args, ..
            }
            | ExprKind::EnumVariantPath {
                enum_name: name,
                type_args,
                ..
            } => BaseTypeKind::Named {
                name: name.clone(),
                args: type_args.clone(),
            },
            ExprKind::Call { callee, .. }
                if matches!(callee.kind, ExprKind::EnumVariantPath { .. }) =>
            {
                return self.infer_expr(callee);
            }
            ExprKind::Sink(e) | ExprKind::Old(e) | ExprKind::Try(e) => return self.infer_expr(e),
            _ => return None,
        };
        Some(BaseType { kind, span: e.span })
    }
    // Recover the source arguments of a previously specialized nominal type
    // when inferring N from a parameter such as Ring[T, N].
    fn source_type(&self, mut actual: BaseType) -> BaseType {
        if let BaseTypeKind::Named { name, args } = &mut actual.kind
            && let Some(((_, source, constants), _)) = self
                .instances
                .iter()
                .find(|(_, generated)| **generated == name.name)
            && let Some((_, template)) = self.templates.get(source)
        {
            let mut types = std::mem::take(args).into_iter();
            let mut numbers = constants.iter();
            name.name.clone_from(source);
            for param in parameters(template).unwrap().1 {
                if param.is_const {
                    args.push(BaseType {
                        kind: BaseTypeKind::ConstValue(*numbers.next().unwrap()),
                        span: name.span,
                    });
                } else if let Some(t) = types.next() {
                    args.push(t);
                }
            }
        }
        actual
    }
    fn infer_fields<'b>(
        &self,
        params: &[GenericParam],
        pairs: impl Iterator<Item = (&'b BaseType, &'b Expr)>,
    ) -> Option<Vec<BaseType>> {
        let mut bindings = BTreeMap::new();
        for (pattern, expr) in pairs {
            if let Some(actual) = self.infer_expr(expr) {
                infer_pair(pattern, &self.source_type(actual), params, &mut bindings)?;
            }
        }
        params
            .iter()
            .map(|p| bindings.get(&p.name).cloned())
            .collect()
    }
    fn infer_args(&self, name: &Ident, args: &[CallArg]) -> Option<Vec<BaseType>> {
        let TopItem::Fn(f) = self.templates.get(&name.name)?.1 else {
            return None;
        };
        if f.params.len() != args.len() {
            return None;
        }
        self.infer_fields(
            &f.type_params,
            f.params
                .iter()
                .zip(args)
                .map(|(p, a)| (&p.ty.base, &a.expr)),
        )
    }
    fn error(&mut self, span: Span, msg: &str) {
        self.diags
            .push(Diagnostic::error(ErrorCode::E0202_TYPE_MISMATCH, span, msg));
    }
    fn request_impls(&mut self, name: &Ident, args: &[BaseType]) {
        if self.impl_templates.is_empty() || args.is_empty() {
            return;
        }
        for (index, (owner, i)) in self.impl_templates.iter().enumerate() {
            if !self.budget.charge_template(1, false) {
                self.diags.push(Diagnostic::error(
                    ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                    name.span,
                    "trait search budget exceeded",
                ));
                return;
            }
            for head in i.trait_ref.iter().chain([&i.target]) {
                let BaseTypeKind::Named {
                    name: root,
                    args: patterns,
                } = &head.kind
                else {
                    continue;
                };
                if root.name != name.name || patterns.len() != args.len() {
                    continue;
                }
                let mut values = Values::new();
                for (pattern, arg) in patterns.iter().zip(args) {
                    if let BaseTypeKind::Named {
                        name: n,
                        args: inner,
                    } = &pattern.kind
                        && inner.is_empty()
                        && i.type_params.iter().any(|p| p.is_const && p.name == n.name)
                    {
                        let number = match &arg.kind {
                            BaseTypeKind::ConstValue(n) => Some(*n),
                            BaseTypeKind::Named { name, .. } => {
                                self.constants.get(&name.name).copied()
                            }
                            _ => None,
                        };
                        if let Some(numeric) = number {
                            values.insert(n.name.clone(), numeric);
                        }
                    }
                }
                if values.len() != i.type_params.iter().filter(|p| p.is_const).count()
                    || !self
                        .requested
                        .insert((index, values.values().copied().collect()))
                {
                    continue;
                }
                let cost = generic_cost(&i.type_params) * (1 + i.methods.len())
                    + type_cost(&i.target)
                    + i.trait_ref.as_ref().map_or(0, type_cost)
                    + i.assoc_types
                        .iter()
                        .map(|a| 1 + type_cost(&a.ty.base))
                        .sum::<usize>()
                    + i.consts
                        .iter()
                        .map(|c| 1 + type_cost(&c.ty) + expr_cost(&c.value))
                        .sum::<usize>()
                    + i.methods
                        .iter()
                        .map(|f| {
                            1 + block_cost(&f.body)
                                + contract_cost(
                                    &f.requires,
                                    &f.ensures,
                                    f.return_refinement.as_deref(),
                                    f.decreases.as_deref(),
                                )
                                + generic_cost(&f.type_params)
                                + f.ret.as_ref().map_or(0, |t| type_cost(&t.base))
                                + f.params
                                    .iter()
                                    .map(|p| type_cost(&p.ty.base))
                                    .sum::<usize>()
                        })
                        .sum::<usize>();
                if self.depth >= 32 || !self.budget.charge_template(cost, true) {
                    self.diags.push(Diagnostic::error(
                        ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                        name.span,
                        "constant impl construction limit exceeded",
                    ));
                    return;
                }
                let mut instance = i.clone();
                instance.type_params.retain(|p| !p.is_const);
                self.queue[*owner].push_back((TopItem::Impl(instance), values, self.depth + 1));
            }
        }
    }
    fn instance(&mut self, name: &mut Ident, args: &mut Vec<BaseType>) {
        if (crate::types::SpscRole::parse(&name.name).is_some()
            || matches!(
                name.name.as_str(),
                "spsc_channel_new" | "spsc_split" | "spsc_push" | "spsc_pop"
            ))
            && let Some(arg) = args.get_mut(1)
            && let BaseTypeKind::Named { name, args } = &arg.kind
            && args.is_empty()
            && let Some(n) = self.constants.get(&name.name)
        {
            arg.kind = BaseTypeKind::ConstValue(*n);
        }

        self.check_assoc_param(name);
        if let Some(refs) = &mut self.scanning {
            refs.insert(name.name.clone());
            return;
        }
        self.request_impls(name, args);
        let Some(&(owner, template)) = self.templates.get(&name.name) else {
            return;
        };
        let params = parameters(template).unwrap().1;
        if params.len() != args.len() {
            self.error(
                name.span,
                "constant generic arguments must be explicit and complete",
            );
            return;
        }
        let mut values = Values::new();
        let mut constants = vec![];
        let mut types = vec![];
        for (param, arg) in params.iter().zip(args.iter()) {
            if param.is_const {
                if matches!(arg.kind, BaseTypeKind::AssocProj { .. }) {
                    self.diags.push(Diagnostic::error(
                        ErrorCode::E0214_INVALID_CONST,
                        arg.span,
                        "associated constants cannot be template arguments",
                    ));
                    return;
                }
                let value = match &arg.kind {
                    BaseTypeKind::ConstValue(n) => Some(*n),
                    BaseTypeKind::Named { name, args } if args.is_empty() => {
                        self.constants.get(&name.name).copied()
                    }
                    _ => None,
                };
                let Some(value) = value else {
                    self.error(
                        arg.span,
                        "expected a usize literal, constant or forwarded parameter",
                    );
                    return;
                };
                if self.target_layout.is_32bit() && value > u64::from(u32::MAX) {
                    self.error(arg.span, "constant argument exceeds target usize");
                    return;
                }
                values.insert(param.name.clone(), value);
                constants.push(value);
            } else {
                if matches!(arg.kind, BaseTypeKind::ConstValue(_)) {
                    self.error(arg.span, "expected a type argument");
                    return;
                }
                types.push(arg.clone());
            }
        }
        let key = (owner, name.name.clone(), constants);
        if let Some(existing) = self.instances.get(&key) {
            name.name.clone_from(existing);
            *args = types;
            return;
        }
        if self.depth >= 32
            || !self
                .budget
                .charge_template(item_cost(template), types.is_empty())
        {
            self.diags.push(Diagnostic::error(
                ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                name.span,
                "constant generic construction limit exceeded",
            ));
            return;
        }
        // The reserved prefix makes this encoding unambiguous. Preserve the
        // positions of constants even when they alternate with type parameters.
        let shape = params
            .iter()
            .map(|p| {
                if p.is_const {
                    format!("n{}", values[&p.name])
                } else {
                    "t".into()
                }
            })
            .collect::<Vec<_>>()
            .join("x");
        let generated = format!("silex_const_{shape}_{}", name.name);
        self.instances.insert(key, generated.clone());
        let mut item = template.clone();
        match &mut item {
            TopItem::Struct(x) => {
                x.name.name.clone_from(&generated);
                x.type_params.retain(|p| !p.is_const);
            }
            TopItem::Enum(x) => {
                x.name.name.clone_from(&generated);
                x.type_params.retain(|p| !p.is_const);
            }
            TopItem::Trait(x) => {
                x.name.name.clone_from(&generated);
                x.type_params.retain(|p| !p.is_const);
            }
            TopItem::Fn(x) => {
                x.name.name.clone_from(&generated);
                x.type_params.retain(|p| !p.is_const);
            }
            TopItem::TypeAlias(x) => {
                x.name.name.clone_from(&generated);
                x.type_params.retain(|p| !p.is_const);
            }
            _ => unreachable!(),
        }
        self.queue[owner].push_back((item, values, self.depth + 1));
        name.name = generated;
        *args = types;
    }
    fn check_assoc_param(&mut self, id: &Ident) {
        if self
            .assoc
            .as_ref()
            .is_some_and(|a| a.params.contains(&id.name))
        {
            self.diags.push(Diagnostic::error(
                ErrorCode::E0214_INVALID_CONST,
                id.span,
                "associated constant cannot depend on an impl type parameter",
            ));
        }
    }
    fn len(&mut self, len: &mut ArrayLen, values: &Values) {
        if let ArrayLen::Associated { base, member } = len {
            self.check_assoc_param(base);
            if base.name == "Self"
                && let Some(a) = &self.assoc
            {
                if a.members.contains(&member.name) {
                    *len = ArrayLen::Named(Ident {
                        name: format!("$assoc{}_{}", a.serial, member.name),
                        span: member.span,
                    });
                } else if let BaseTypeKind::Named { name, .. } = &a.target.kind {
                    base.name.clone_from(&name.name);
                }
            }
        }
        if let Some(refs) = &mut self.scanning
            && let ArrayLen::Named(n) = len
        {
            refs.insert(n.name.clone());
        }
        if let ArrayLen::Named(n) = len
            && let Some(v) = values.get(&n.name)
        {
            *len = ArrayLen::Literal(*v);
        }
    }
    fn trait_bound(&mut self, b: &mut silex_ast::TraitBound, values: &Values) {
        self.ty(&mut b.reference, values);
        for eq in &mut b.equalities {
            self.ty(&mut eq.ty.base, values);
        }
    }
    fn ty(&mut self, ty: &mut BaseType, values: &Values) {
        if let BaseTypeKind::Named { name, .. } = &ty.kind {
            self.check_assoc_param(name);
            if name.name == "Self"
                && let Some(a) = &self.assoc
            {
                if !a.params.is_empty() {
                    self.diags.push(Diagnostic::error(
                        ErrorCode::E0214_INVALID_CONST,
                        ty.span,
                        "generic Self in associated constant",
                    ));
                }
                ty.clone_from(&a.target);
                return;
            }
        }
        match &mut ty.kind {
            BaseTypeKind::Named { name, args } => {
                if args.is_empty()
                    && let Some(v) = values.get(&name.name)
                {
                    ty.kind = BaseTypeKind::ConstValue(*v);
                    return;
                }
                for a in args.iter_mut() {
                    self.ty(a, values);
                }
                self.instance(name, args);
            }
            BaseTypeKind::Array { elem, len } => {
                self.ty(elem, values);
                self.len(len, values);
            }
            BaseTypeKind::Slice(t) | BaseTypeKind::MutSlice(t) => self.ty(t, values),
            _ => {}
        }
    }
    fn params(&mut self, params: &mut [Param], ret: &mut Option<SpacedType>, values: &Values) {
        for p in params {
            self.binding(&p.name, values);
            self.ty(&mut p.ty.base, values);
            self.locals.insert(p.name.name.clone(), p.ty.base.clone());
        }
        if let Some(t) = ret {
            self.ty(&mut t.base, values);
        }
    }
    fn item(&mut self, item: &mut TopItem, values: &Values) {
        self.locals.clear();
        match item {
            TopItem::Struct(x) => {
                for p in &mut x.type_params {
                    for b in &mut p.bounds {
                        self.trait_bound(b, values);
                    }
                }
                for f in &mut x.fields {
                    self.ty(&mut f.ty.base, values);
                }
            }
            TopItem::Enum(x) => {
                for p in &mut x.type_params {
                    for b in &mut p.bounds {
                        self.trait_bound(b, values);
                    }
                }
                for v in &mut x.variants {
                    for t in &mut v.fields {
                        self.ty(t, values);
                    }
                }
            }
            TopItem::TypeAlias(x) => {
                self.ty(&mut x.target, values);
                if let Some(e) = &mut x.refinement {
                    self.expr(e, values);
                }
            }
            TopItem::Const(x) => {
                self.ty(&mut x.ty, values);
                self.expr(&mut x.value, values);
            }
            TopItem::Trait(tr) => {
                for sig in &mut tr.methods {
                    // Substitute enclosing constants now. Defer dependent nominal
                    // instances until the implementation receives method arguments.
                    let defer =
                        self.scanning.is_none() && sig.type_params.iter().any(|p| p.is_const);
                    if defer {
                        self.scanning = Some(BTreeSet::new());
                    }
                    for param in &mut sig.type_params {
                        for bound in &mut param.bounds {
                            self.trait_bound(bound, values);
                        }
                    }
                    for e in sig
                        .return_refinement
                        .as_deref_mut()
                        .into_iter()
                        .chain(&mut sig.requires)
                        .chain(&mut sig.ensures)
                    {
                        self.expr(e, values);
                    }
                    if let Some(body) = &mut sig.body {
                        if !sig.type_params.is_empty() && (defer || self.scanning.is_none()) {
                            self.default_names = Some(
                                sig.params
                                    .iter()
                                    .map(|p| p.name.name.clone())
                                    .chain(
                                        sig.type_params
                                            .iter()
                                            .chain(&tr.type_params)
                                            .map(|p| p.name.clone()),
                                    )
                                    .collect(),
                            );
                        }
                        self.block(body, values);
                        self.default_names = None;
                    }
                    for ty in sig.params.iter_mut().map(|p| &mut p.ty).chain(&mut sig.ret) {
                        self.ty(&mut ty.base, values);
                    }
                    if defer {
                        self.scanning = None;
                    }
                }
            }
            TopItem::Impl(i) => {
                if let Some(r) = &mut i.trait_ref {
                    self.ty(r, values);
                }
                self.ty(&mut i.target, values);
                for a in &mut i.assoc_types {
                    self.ty(&mut a.ty.base, values);
                }
                for p in &mut i.type_params {
                    for b in &mut p.bounds {
                        self.trait_bound(b, values);
                    }
                }
                // Rewrite Self references once, in the impl's original template scope.
                let serial = self.next_assoc;
                self.next_assoc += 1;
                self.assoc = Some(AssocContext {
                    serial,
                    members: i.consts.iter().map(|c| c.name.name.clone()).collect(),
                    params: i.type_params.iter().map(|p| p.name.clone()).collect(),
                    target: i.target.clone(),
                });
                for c in &mut i.consts {
                    if !crate::traits::charge(
                        self.budget,
                        1 + expr_cost(&c.value),
                        c.span,
                        self.diags,
                    ) {
                        return;
                    }
                    c.name.name = format!("$assoc{serial}_{}", c.name.name);
                    self.expr(&mut c.value, values);
                }
                self.assoc = None;
                let suffix = values
                    .values()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join("x");
                for mut f in std::mem::take(&mut i.methods) {
                    f.name.name = format!(
                        "$impl{}:{}:{suffix}:{}${}",
                        i.span.start,
                        suffix.len(),
                        f.name.name.len(),
                        f.name.name
                    );
                    let mut jobs = vec![];
                    if f.type_params.iter().any(|p| p.is_const) {
                        // Register only a receiver for lookup. No body or dependent
                        // signature is resolved until a typed call requests it.
                        for numbers in self.budget.requests(f.span, &f.name.name) {
                            let cost = 1
                                + block_cost(&f.body)
                                + generic_cost(&f.type_params)
                                + contract_cost(
                                    &f.requires,
                                    &f.ensures,
                                    f.return_refinement.as_deref(),
                                    f.decreases.as_deref(),
                                )
                                + f.params
                                    .iter()
                                    .map(|p| type_cost(&p.ty.base))
                                    .sum::<usize>()
                                + f.ret.as_ref().map_or(0, |t| type_cost(&t.base));
                            if !self.budget.charge_template(cost, true) {
                                self.diags.push(Diagnostic::error(
                                    ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                                    f.span,
                                    "method specialization limit exceeded",
                                ));
                                return;
                            }
                            let mut instance = f.clone();
                            let mut bindings = values.clone();
                            bindings.extend(
                                f.type_params
                                    .iter()
                                    .filter(|p| p.is_const)
                                    .map(|p| p.name.clone())
                                    .zip(numbers.iter().copied()),
                            );
                            instance.type_params.retain(|p| !p.is_const);
                            instance.name.name = method_instance(
                                &f.name.name,
                                i.type_params.iter().chain(&f.type_params),
                                &numbers,
                            );
                            if i.trait_ref.is_some() {
                                self.method_values
                                    .insert((f.span, instance.name.name.clone()), numbers);
                            }
                            jobs.push((instance, bindings));
                        }
                        // A bound can itself mention a method constant. Resolve it
                        // only on the concrete declaration, never on this lookup entry.
                        for param in &mut f.type_params {
                            param.bounds.clear();
                        }
                        f.params.truncate(usize::from(
                            f.params.first().is_some_and(|p| p.name.name == "self"),
                        ));
                        f.ret = None;
                        f.requires.clear();
                        f.ensures.clear();
                        f.decreases = None;
                        f.return_refinement = None;
                        f.body.stmts.clear();
                        f.body.tail = None;
                    }
                    jobs.push((f, values.clone()));
                    for (mut f, bindings) in jobs.into_iter().rev() {
                        let values = &bindings;
                        for p in &mut f.type_params {
                            for b in &mut p.bounds {
                                self.trait_bound(b, values);
                            }
                        }
                        f.type_params.splice(0..0, i.type_params.iter().cloned());
                        for t in f.params.iter_mut().map(|p| &mut p.ty).chain(&mut f.ret) {
                            crate::traits::replace_self(&mut t.base, &i.target);
                        }
                        self.locals.clear();
                        for e in f
                            .return_refinement
                            .as_deref_mut()
                            .into_iter()
                            .chain(&mut f.requires)
                            .chain(&mut f.ensures)
                        {
                            self.expr(e, values);
                        }
                        self.params(&mut f.params, &mut f.ret, values);
                        self.block(&mut f.body, values);
                        i.methods.push(f);
                    }
                }
            }
            TopItem::Fn(x) => {
                for p in &mut x.type_params {
                    for b in &mut p.bounds {
                        self.trait_bound(b, values);
                    }
                }
                for e in x
                    .return_refinement
                    .as_deref_mut()
                    .into_iter()
                    .chain(&mut x.requires)
                    .chain(&mut x.ensures)
                {
                    self.expr(e, values);
                }
                self.params(&mut x.params, &mut x.ret, values);
                self.block(&mut x.body, values);
            }
            TopItem::ExportFn(x) => {
                for e in x
                    .return_refinement
                    .as_deref_mut()
                    .into_iter()
                    .chain(&mut x.requires)
                    .chain(&mut x.ensures)
                {
                    self.expr(e, values);
                }
                self.params(&mut x.params, &mut x.ret, values);
                self.block(&mut x.body, values);
            }
            TopItem::Test(x) => self.block(&mut x.body, values),
            TopItem::ExternBlock(x) => {
                for f in &mut x.fns {
                    for e in f
                        .return_refinement
                        .as_deref_mut()
                        .into_iter()
                        .chain(&mut f.requires)
                        .chain(&mut f.ensures)
                    {
                        self.expr(e, values);
                    }
                    self.params(&mut f.params, &mut f.ret, values);
                }
            }
        }
    }
    fn binding(&mut self, name: &Ident, values: &Values) {
        if let Some(names) = &mut self.default_names {
            names.insert(name.name.clone());
        }
        if values.contains_key(&name.name) {
            self.error(
                name.span,
                "a local binding cannot shadow a constant parameter",
            );
        }
    }
    fn pattern(&mut self, p: &mut Pattern, values: &Values) {
        match &mut p.kind {
            PatternKind::Struct { name, .. }
            | PatternKind::EnumVariant {
                enum_name: name, ..
            } => {
                self.check_assoc_param(name);
                if name.name == "Self"
                    && let Some(a) = &self.assoc
                    && let BaseTypeKind::Named { name: target, .. } = &a.target.kind
                {
                    name.name.clone_from(&target.name);
                }
            }
            _ => {}
        }
        match &mut p.kind {
            PatternKind::Ident(n) => self.binding(n, values),
            PatternKind::Struct { fields, .. } => {
                for f in fields {
                    if let Some(p) = &mut f.pattern {
                        self.pattern(p, values);
                    } else {
                        self.binding(&f.name, values);
                    }
                }
            }
            PatternKind::EnumVariant { args, .. } => {
                for p in args {
                    self.pattern(p, values);
                }
            }
            _ => {}
        }
    }
    fn expected_constructor(&self, expr: &mut Expr, expected: &BaseType) {
        let BaseTypeKind::Named { name, args } = &expected.kind else {
            return;
        };
        let target = match &mut expr.kind {
            ExprKind::Call { callee, .. } => &mut callee.kind,
            kind => kind,
        };
        if let ExprKind::StructLit {
            name: n, type_args, ..
        }
        | ExprKind::EnumVariantPath {
            enum_name: n,
            type_args,
            ..
        } = target
            && n.name == name.name
            && type_args.is_empty()
            && self.templates.contains_key(&n.name)
        {
            type_args.clone_from(args);
        }
    }
    fn block(&mut self, b: &mut Block, values: &Values) {
        let outer_names = self.default_names.clone();
        let outer_locals = self.locals.clone();
        for stmt in &mut b.stmts {
            match &mut stmt.kind {
                StmtKind::Let { pattern, ty, init } => {
                    if let Some(t) = ty {
                        self.expected_constructor(init, &t.base);
                        self.ty(&mut t.base, values);
                    }
                    self.expr(init, values);
                    let actual = ty
                        .as_ref()
                        .map(|t| t.base.clone())
                        .or_else(|| self.infer_expr(init));
                    self.pattern(pattern, values);
                    if let PatternKind::Ident(n) = &pattern.kind
                        && let Some(t) = actual
                    {
                        self.locals.insert(n.name.clone(), t);
                    }
                }
                StmtKind::Var { name, ty, init } => {
                    if let Some(t) = ty {
                        self.expected_constructor(init, &t.base);
                        self.ty(&mut t.base, values);
                    }
                    self.expr(init, values);
                    self.binding(name, values);
                    if let Some(t) = ty
                        .as_ref()
                        .map(|t| t.base.clone())
                        .or_else(|| self.infer_expr(init))
                    {
                        self.locals.insert(name.name.clone(), t);
                    }
                }
                StmtKind::Assign { target, value } => {
                    self.expr(target, values);
                    self.expr(value, values);
                }
                StmtKind::Expr(e) | StmtKind::Return(Some(e)) => self.expr(e, values),
                _ => {}
            }
        }
        if let Some(e) = &mut b.tail {
            self.expr(e, values);
        }
        self.locals = outer_locals;
        self.default_names = outer_names;
    }
    fn check_default_name(&mut self, n: &Ident, call: bool) {
        if let Some(names) = &self.default_names
            && !self.globals.contains(&n.name)
            && !(if call {
                crate::check::builtin(&n.name).is_some()
                    || crate::intrinsics::lookup_intrinsic(&n.name).is_some()
            } else {
                names.contains(&n.name) || crate::intrinsics::Ordering::from_name(&n.name).is_some()
            })
        {
            self.diags.push(Diagnostic::error(
                ErrorCode::E0208_UNKNOWN_IDENT,
                n.span,
                format!("unknown name `{}` in default method", n.name),
            ));
        }
    }
    fn expr(&mut self, e: &mut Expr, values: &Values) {
        match &mut e.kind {
            ExprKind::Ident(n) => {
                if !values.contains_key(&n.name) {
                    self.check_default_name(n, false);
                }
                self.check_assoc_param(n);
                if let Some(refs) = &mut self.scanning {
                    refs.insert(n.name.clone());
                }
                if let Some(value) = values.get(&n.name) {
                    e.kind = ExprKind::Literal(Literal::Int {
                        value: u128::from(*value),
                        negative: false,
                        suffix: Some(IntPrim::Usize),
                    });
                }
            }
            ExprKind::EnumVariantPath {
                enum_name, variant, ..
            } if enum_name.name == "Self"
                && self
                    .assoc
                    .as_ref()
                    .is_some_and(|a| a.members.contains(&variant.name)) =>
            {
                e.kind = ExprKind::Ident(Ident {
                    name: format!(
                        "$assoc{}_{}",
                        self.assoc.as_ref().unwrap().serial,
                        variant.name
                    ),
                    span: e.span,
                });
            }
            ExprKind::EnumVariantPath {
                enum_name,
                type_args,
                ..
            } => {
                for a in type_args.iter_mut() {
                    self.ty(a, values);
                }

                if enum_name.name == "Self"
                    && let Some(a) = &self.assoc
                    && let BaseTypeKind::Named { name, .. } = &a.target.kind
                {
                    enum_name.name.clone_from(&name.name);
                }
                self.instance(enum_name, type_args);
            }
            ExprKind::StructLit {
                name,
                type_args,
                fields,
            } => {
                for a in type_args.iter_mut() {
                    self.ty(a, values);
                }
                for f in fields.iter_mut() {
                    self.expr(&mut f.value, values);
                }
                if type_args.is_empty()
                    && let Some((_, TopItem::Struct(def))) = self.templates.get(&name.name)
                    && let Some(inferred) = self.infer_fields(
                        &def.type_params,
                        def.fields.iter().filter_map(|f| {
                            fields
                                .iter()
                                .find(|v| v.name.name == f.name.name)
                                .map(|v| (&f.ty.base, &v.value))
                        }),
                    )
                {
                    *type_args = inferred;
                }
                self.instance(name, type_args);
            }
            ExprKind::Call {
                callee,
                args,
                type_args,
            } => {
                for a in args.iter_mut() {
                    self.expr(&mut a.expr, values);
                }
                for a in type_args.iter_mut() {
                    self.ty(a, values);
                }
                if let ExprKind::Ident(n) = &mut callee.kind {
                    self.check_default_name(n, true);
                    if type_args.is_empty()
                        && let Some(inferred) = self.infer_args(n, args)
                    {
                        *type_args = inferred;
                    }
                    self.instance(n, type_args);
                } else {
                    if let ExprKind::EnumVariantPath {
                        enum_name,
                        variant,
                        type_args,
                    } = &mut callee.kind
                        && type_args.is_empty()
                        && let Some((_, TopItem::Enum(def))) = self.templates.get(&enum_name.name)
                        && let Some(v) = def.variants.iter().find(|v| v.name.name == variant.name)
                        && let Some(inferred) = self.infer_fields(
                            &def.type_params,
                            v.fields.iter().zip(args.iter().map(|a| &a.expr)),
                        )
                    {
                        *type_args = inferred;
                    }
                    self.expr(callee, values);
                }
            }
            ExprKind::ArrayRepeat { value, len } => {
                self.expr(value, values);
                self.len(len, values);
            }
            ExprKind::ArrayLit(es) => {
                for e in es {
                    self.expr(e, values);
                }
            }
            ExprKind::Forall {
                start, end, body, ..
            } => {
                for x in [start, end, body] {
                    self.expr(x, values);
                }
            }
            ExprKind::Unary { operand, .. }
            | ExprKind::Sink(operand)
            | ExprKind::Old(operand)
            | ExprKind::Try(operand)
            | ExprKind::Cast { expr: operand, .. } => self.expr(operand, values),
            ExprKind::Binary { lhs, rhs, .. } => {
                self.expr(lhs, values);
                self.expr(rhs, values);
            }
            ExprKind::Field { base, .. } => self.expr(base, values),
            ExprKind::Index { base, index } => {
                self.expr(base, values);
                self.expr(index, values);
            }
            ExprKind::Slice { base, start, end } => {
                self.expr(base, values);
                if let Some(e) = start {
                    self.expr(e, values);
                }
                if let Some(e) = end {
                    self.expr(e, values);
                }
            }
            ExprKind::Block(b) | ExprKind::Loop { body: b } => self.block(b, values),
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.expr(cond, values);
                self.block(then_block, values);
                if let Some(b) = else_branch {
                    match b {
                        ElseBranch::If(e) => self.expr(e, values),
                        ElseBranch::Block(b) => self.block(b, values),
                    }
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                self.expr(scrutinee, values);
                for a in arms {
                    let outer = self.default_names.clone();
                    self.pattern(&mut a.pattern, values);
                    self.expr(&mut a.body, values);
                    self.default_names = outer;
                }
            }
            ExprKind::While {
                decreases,
                cond,
                invariants,
                body,
            } => {
                self.expr(cond, values);
                if let Some(m) = decreases {
                    self.expr(m, values);
                }
                for i in invariants {
                    self.expr(i, values);
                }
                self.block(body, values);
            }
            ExprKind::ForRange {
                invariants,
                binding,
                start,
                end,
                body,
            } => {
                self.expr(start, values);
                self.expr(end, values);
                let outer = self.default_names.clone();
                self.binding(binding, values);
                for i in invariants {
                    self.expr(i, values);
                }
                self.block(body, values);
                self.default_names = outer;
            }
            ExprKind::Literal(_) | ExprKind::Unit => {}
        }
    }
}

fn infer_pair(
    pattern: &BaseType,
    actual: &BaseType,
    params: &[GenericParam],
    bindings: &mut BTreeMap<String, BaseType>,
) -> Option<()> {
    if let BaseTypeKind::Named { name, args } = &pattern.kind
        && args.is_empty()
        && params.iter().any(|p| {
            p.name == name.name && p.is_const == matches!(actual.kind, BaseTypeKind::ConstValue(_))
        })
    {
        if let Some(previous) = bindings.get(&name.name) {
            if previous.kind != actual.kind {
                return None;
            }
        } else {
            bindings.insert(name.name.clone(), actual.clone());
        }
        return Some(());
    }
    match (&pattern.kind, &actual.kind) {
        (BaseTypeKind::Named { name: p, args: pa }, BaseTypeKind::Named { name: a, args: aa })
            if p.name == a.name && pa.len() == aa.len() =>
        {
            for (p, a) in pa.iter().zip(aa) {
                infer_pair(p, a, params, bindings)?;
            }
            Some(())
        }
        (BaseTypeKind::ConstValue(p), BaseTypeKind::ConstValue(a)) if p == a => Some(()),
        (BaseTypeKind::Array { elem: p, len: pl }, BaseTypeKind::Array { elem: a, len: al }) => {
            infer_pair(p, a, params, bindings)?;
            if let (ArrayLen::Named(n), ArrayLen::Literal(v)) = (pl, al)
                && params.iter().any(|p| p.is_const && p.name == n.name)
            {
                let value = BaseType {
                    kind: BaseTypeKind::ConstValue(*v),
                    span: n.span,
                };
                if let Some(previous) = bindings.get(&n.name) {
                    if previous.kind != value.kind {
                        return None;
                    }
                } else {
                    bindings.insert(n.name.clone(), value);
                }
                return Some(());
            }
            if pl != al {
                return None;
            }
            Some(())
        }
        (BaseTypeKind::Slice(p), BaseTypeKind::Slice(a))
        | (BaseTypeKind::MutSlice(p), BaseTypeKind::MutSlice(a)) => {
            infer_pair(p, a, params, bindings)
        }
        (BaseTypeKind::Prim(p), BaseTypeKind::Prim(a)) if p == a => Some(()),
        (BaseTypeKind::ProcHandle(k, p), BaseTypeKind::ProcHandle(l, a)) if k == l && p == a => {
            Some(())
        }
        (BaseTypeKind::NetHandle(k, p), BaseTypeKind::NetHandle(l, a)) if k == l && p == a => {
            Some(())
        }
        (BaseTypeKind::MmapRo(p), BaseTypeKind::MmapRo(a)) if p == a => Some(()),
        (BaseTypeKind::FileHandle(p), BaseTypeKind::FileHandle(a)) if p == a => Some(()),
        (BaseTypeKind::WasiFd(p), BaseTypeKind::WasiFd(a)) if p == a => Some(()),
        _ => None,
    }
}

pub(super) fn type_cost(t: &BaseType) -> usize {
    1 + match &t.kind {
        BaseTypeKind::Named { args, .. } => args.iter().map(type_cost).sum(),
        BaseTypeKind::Array { elem, .. }
        | BaseTypeKind::Slice(elem)
        | BaseTypeKind::MutSlice(elem) => type_cost(elem),
        _ => 0,
    }
}
fn pattern_cost(p: &Pattern) -> usize {
    1 + match &p.kind {
        PatternKind::EnumVariant { args, .. } => args.iter().map(pattern_cost).sum(),
        PatternKind::Struct { fields, .. } => fields
            .iter()
            .map(|f| 1 + f.pattern.as_ref().map_or(0, pattern_cost))
            .sum(),
        _ => 0,
    }
}
fn block_cost(b: &Block) -> usize {
    1 + b.tail.as_ref().map_or(0, |e| expr_cost(e))
        + b.stmts
            .iter()
            .map(|s| {
                1 + match &s.kind {
                    StmtKind::Let { pattern, ty, init } => {
                        pattern_cost(pattern)
                            + ty.as_ref().map_or(0, |t| type_cost(&t.base))
                            + expr_cost(init)
                    }
                    StmtKind::Var { ty, init, .. } => {
                        ty.as_ref().map_or(0, |t| type_cost(&t.base)) + expr_cost(init)
                    }
                    StmtKind::Assign { target, value } => expr_cost(target) + expr_cost(value),
                    StmtKind::Expr(e) | StmtKind::Return(Some(e)) => expr_cost(e),
                    _ => 0,
                }
            })
            .sum::<usize>()
}
fn contract_cost(pre: &[Expr], post: &[Expr], ret: Option<&Expr>, measure: Option<&Expr>) -> usize {
    pre.iter()
        .chain(post)
        .chain(ret)
        .map(expr_cost)
        .sum::<usize>()
        + measure.map_or(0, expr_cost)
}
fn expr_cost(e: &Expr) -> usize {
    1 + match &e.kind {
        ExprKind::Literal(Literal::StaticStr(bytes) | Literal::ByteStr(bytes)) => bytes.len(),
        ExprKind::EnumVariantPath { type_args, .. } => type_args.iter().map(type_cost).sum(),
        ExprKind::StructLit {
            type_args, fields, ..
        } => {
            type_args.iter().map(type_cost).sum::<usize>()
                + fields
                    .iter()
                    .map(|f| 1 + expr_cost(&f.value))
                    .sum::<usize>()
        }
        ExprKind::Call {
            callee,
            args,
            type_args,
        } => {
            expr_cost(callee)
                + args.iter().map(|a| expr_cost(&a.expr)).sum::<usize>()
                + type_args.iter().map(type_cost).sum::<usize>()
        }
        ExprKind::Forall {
            start, end, body, ..
        } => expr_cost(start) + expr_cost(end) + expr_cost(body),
        ExprKind::ArrayRepeat { value, .. }
        | ExprKind::Unary { operand: value, .. }
        | ExprKind::Sink(value)
        | ExprKind::Old(value)
        | ExprKind::Try(value)
        | ExprKind::Cast { expr: value, .. }
        | ExprKind::Field { base: value, .. } => expr_cost(value),
        ExprKind::ArrayLit(es) => es.iter().map(expr_cost).sum(),
        ExprKind::Binary { lhs, rhs, .. }
        | ExprKind::Index {
            base: lhs,
            index: rhs,
        } => expr_cost(lhs) + expr_cost(rhs),
        ExprKind::Slice { base, start, end } => {
            expr_cost(base)
                + start.as_ref().map_or(0, |e| expr_cost(e))
                + end.as_ref().map_or(0, |e| expr_cost(e))
        }
        ExprKind::Block(b) | ExprKind::Loop { body: b } => block_cost(b),
        ExprKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            expr_cost(cond)
                + block_cost(then_block)
                + else_branch.as_ref().map_or(0, |b| match b {
                    ElseBranch::If(e) => expr_cost(e),
                    ElseBranch::Block(b) => block_cost(b),
                })
        }
        ExprKind::While {
            decreases,
            cond,
            invariants,
            body,
        } => {
            expr_cost(cond)
                + decreases.as_deref().map_or(0, expr_cost)
                + invariants.iter().map(expr_cost).sum::<usize>()
                + block_cost(body)
        }
        ExprKind::Match { scrutinee, arms } => {
            expr_cost(scrutinee)
                + arms
                    .iter()
                    .map(|a| pattern_cost(&a.pattern) + expr_cost(&a.body))
                    .sum::<usize>()
        }
        ExprKind::ForRange {
            start,
            end,
            body,
            invariants,
            ..
        } => {
            invariants.iter().map(expr_cost).sum::<usize>()
                + expr_cost(start)
                + expr_cost(end)
                + block_cost(body)
        }
        _ => 0,
    }
}
fn generic_cost(params: &[GenericParam]) -> usize {
    params.len()
        + params
            .iter()
            .flat_map(|p| &p.bounds)
            .map(|b| {
                type_cost(b)
                    + b.equalities
                        .iter()
                        .map(|e| type_cost(&e.ty.base))
                        .sum::<usize>()
            })
            .sum::<usize>()
}
fn signature_cost(sig: &silex_ast::TraitMethodSig) -> usize {
    1 + generic_cost(&sig.type_params)
        + contract_cost(
            &sig.requires,
            &sig.ensures,
            sig.return_refinement.as_deref(),
            None,
        )
        + sig
            .params
            .iter()
            .map(|p| 1 + type_cost(&p.ty.base))
            .sum::<usize>()
        + sig.ret.as_ref().map_or(0, |t| type_cost(&t.base))
}
fn item_cost(i: &TopItem) -> usize {
    1 + match i {
        TopItem::Struct(x) => {
            x.type_params.len()
                + x.constraint.as_ref().map_or(0, |e| 2 + expr_cost(e))
                + x.fields
                    .iter()
                    .map(|f| 1 + type_cost(&f.ty.base))
                    .sum::<usize>()
        }
        TopItem::Enum(x) => {
            x.type_params.len()
                + x.variants
                    .iter()
                    .map(|v| 1 + v.fields.iter().map(type_cost).sum::<usize>())
                    .sum::<usize>()
        }
        TopItem::Trait(x) => {
            generic_cost(&x.type_params)
                + x.consts.iter().map(|c| 1 + type_cost(&c.ty)).sum::<usize>()
                + x.methods
                    .iter()
                    .map(|sig| signature_cost(sig) + sig.body.as_ref().map_or(0, block_cost))
                    .sum::<usize>()
        }
        TopItem::Fn(x) => {
            generic_cost(&x.type_params)
                + x.params
                    .iter()
                    .map(|p| 1 + type_cost(&p.ty.base))
                    .sum::<usize>()
                + x.ret.as_ref().map_or(0, |t| type_cost(&t.base))
                + block_cost(&x.body)
                + contract_cost(
                    &x.requires,
                    &x.ensures,
                    x.return_refinement.as_deref(),
                    x.decreases.as_deref(),
                )
        }
        TopItem::TypeAlias(x) => {
            x.type_params.len() + type_cost(&x.target) + x.refinement.as_ref().map_or(0, expr_cost)
        }
        _ => 0,
    }
}

// Unused constant templates are removed before normal name resolution.
// Reject cycles in these declarations even if no constructor was requested.
fn check_template_cycles(module: &Module, d: &mut DiagBag) {
    fn edges<'a>(ty: &'a BaseType, refs: &mut Vec<&'a str>) {
        match &ty.kind {
            BaseTypeKind::Named { name, args } => {
                refs.push(&name.name);
                for arg in args {
                    edges(arg, refs);
                }
            }
            BaseTypeKind::Array { elem, .. } => edges(elem, refs),
            _ => {}
        }
    }
    let mut graph = BTreeMap::new();
    let mut roots = vec![];
    for item in &module.items {
        let Some((name, params)) = parameters(item) else {
            continue;
        };
        let mut refs = vec![];
        match item {
            TopItem::Struct(s) => {
                for f in &s.fields {
                    edges(&f.ty.base, &mut refs);
                }
            }
            TopItem::Enum(e) => {
                for f in e.variants.iter().flat_map(|v| &v.fields) {
                    edges(f, &mut refs);
                }
            }
            TopItem::TypeAlias(a) => edges(&a.target, &mut refs),
            _ => continue,
        }
        refs.retain(|n| !params.iter().any(|p| p.name == *n));
        if params.iter().any(|p| p.is_const) {
            roots.push(name);
        }
        graph.insert(name.name.as_str(), refs);
    }
    for root in roots {
        let mut work = graph[&root.name.as_str()].clone();
        let mut visited = BTreeSet::new();
        while let Some(next) = work.pop() {
            if next == root.name {
                d.push(Diagnostic::error(
                    ErrorCode::E0601_ABI_FORBIDDEN_TYPE,
                    root.span,
                    "recursive constant generic layout",
                ));
                break;
            }
            if visited.insert(next)
                && let Some(children) = graph.get(next)
            {
                work.extend(children);
            }
        }
    }
}
