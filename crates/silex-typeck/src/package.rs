//! In-memory package graph and explicit import validation.
use crate::{BuildPolicy, TypedProgram, check_ordered};
use silex_ast::{Ident, Module, TopItem};
use silex_diag::{DiagBag, Diagnostic, ErrorCode, Span};
use std::collections::{BTreeMap, BTreeSet};

// Double underscores are reserved by the C/C++ header generator, even for object emission.
pub(super) const TEST_PREFIX: &str = "silex_test_";

pub(super) fn path(parts: &[Ident]) -> String {
    parts
        .iter()
        .map(|p| p.name.as_str())
        .collect::<Vec<_>>()
        .join(".")
}

fn declarations(module: &Module) -> Vec<(&Ident, bool, bool)> {
    let mut names = vec![];
    for item in &module.items {
        let (name, visible) = match item {
            TopItem::Struct(x) => (&x.name, x.is_pub),
            TopItem::Enum(x) => (&x.name, x.is_pub),
            TopItem::TypeAlias(x) => (&x.name, x.is_pub),
            TopItem::Const(x) => (&x.name, x.is_pub),
            TopItem::Fn(x) => (&x.name, x.is_pub),
            TopItem::ExportFn(x) => (&x.name, true),
            TopItem::ExternBlock(x) => {
                names.extend(x.fns.iter().map(|f| (&f.name, f.is_pub, true)));
                continue;
            }
            TopItem::Trait(t) => (&t.name, t.is_pub),
            TopItem::Impl(_) | TopItem::Test(_) => continue,
        };
        names.push((name, visible, matches!(item, TopItem::ExportFn(_))));
    }
    names
}

fn validate_tests(module: &Module, diags: &mut DiagBag) {
    let mut tests = BTreeSet::new();
    for item in &module.items {
        if let TopItem::Test(t) = item
            && !tests.insert(&t.name)
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0224_TEST_SIGNATURE,
                t.span,
                format!("duplicate test name {:?}", t.name),
            ));
        }
    }
    for (id, _, _) in declarations(module) {
        reserved(&id.name, id.span, diags);
    }
}

pub(crate) fn is_reserved_symbol(name: &str) -> bool {
    matches!(
        name,
        "_init" | "_fini" | "ct_eq_u64" | "ct_select_u64" | "ct_eq_bytes"
    ) || silex_ast::TargetLayout::TARGETS
        .into_iter()
        .any(|target| silex_ast::compiler_runtime_helpers(target).any(|helper| helper == name))
        || name.starts_with("__")
        || name.starts_with("silex_gpu_")
        || name.starts_with("silex_sim_")
        || name
            .strip_prefix(TEST_PREFIX)
            .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
}

fn reserved(name: &str, span: silex_diag::Span, diags: &mut DiagBag) {
    if is_reserved_symbol(name) {
        diags.push(Diagnostic::error(
            if name == "__silex_smp_state" {
                ErrorCode::E0607_BINARY_VERIFY_FAILED
            } else {
                ErrorCode::E0505_FFI_SYMBOL_COLLISION
            },
            span,
            format!("reserved compiler symbol `{name}`"),
        ));
    }
}

type Input<'a> = (Option<&'a str>, &'a Module);

fn order<'a>(files: &BTreeMap<String, Input<'a>>, diags: &mut DiagBag) -> Option<Vec<Input<'a>>> {
    let mut pending = BTreeMap::new();
    let mut users: BTreeMap<String, Vec<&String>> = BTreeMap::new();
    let mut ready = BTreeSet::new();
    for (name, (_, module)) in files {
        pending.insert(name, module.imports.len());
        if module.imports.is_empty() {
            ready.insert(name);
        }
        for import in &module.imports {
            let target = path(&import.path);
            if !files.contains_key(&target) {
                diags.push(Diagnostic::error(
                    ErrorCode::E0222_UNKNOWN_MODULE,
                    import.span,
                    format!("unknown module `{target}`"),
                ));
            }
            users.entry(target).or_default().push(name);
        }
    }
    if diags.has_errors() {
        return None;
    }
    let mut sorted = vec![];
    while let Some(name) = ready.pop_first() {
        sorted.push(files[name]);
        pending.remove(name);
        for &user in users.get(name).into_iter().flatten() {
            let n = pending.get_mut(user).expect("dependent still pending");
            *n -= 1;
            if *n == 0 {
                ready.insert(user);
            }
        }
    }
    if let Some((&name, _)) = pending.first_key_value() {
        diags.push(Diagnostic::error(
            ErrorCode::E0220_IMPORT_CYCLE,
            files[name].1.span,
            format!("import cycle blocks module `{name}`"),
        ));
        return None;
    }
    Some(sorted)
}

/// Check a package in dependency order, breaking ties by canonical dotted path.
/// Test symbols are numbered across the package in this same order.
pub fn check_package_with_policy(
    modules: &[(String, Module)],
    policy: BuildPolicy,
    include_tests: bool,
    diags: &mut DiagBag,
) -> Option<Vec<TypedProgram>> {
    check_package_for_target(
        modules,
        policy,
        include_tests,
        silex_ast::TargetLayout::host(),
        diags,
    )
}
pub fn check_package_for_target(
    modules: &[(String, Module)],
    policy: BuildPolicy,
    include_tests: bool,
    target_layout: silex_ast::TargetLayout,
    diags: &mut DiagBag,
) -> Option<Vec<TypedProgram>> {
    check_package_with_core(modules, &[], policy, include_tests, target_layout, diags)
}

pub(super) fn check_inputs(
    modules: &[Input<'_>],
    policy: BuildPolicy,
    include_tests: bool,
    target_layout: silex_ast::TargetLayout,
    diags: &mut DiagBag,
) -> Option<Vec<TypedProgram>> {
    check_graph(modules, &[], policy, include_tests, target_layout, diags)
}

/// Embedded modules are dependencies only. Their code is instantiated in consumers.
pub fn check_package_with_core(
    users: &[(String, Module)],
    core: &[Module],
    policy: BuildPolicy,
    include_tests: bool,
    target_layout: silex_ast::TargetLayout,
    diags: &mut DiagBag,
) -> Option<Vec<TypedProgram>> {
    let inputs: Vec<_> = users
        .iter()
        .map(|(file, m)| (Some(file.as_str()), m))
        .collect();
    check_graph(&inputs, core, policy, include_tests, target_layout, diags)
}

fn reserved_embedded(name: &str) -> bool {
    name.split('.')
        .next()
        .is_some_and(silex_ast::is_embedded_root)
}

fn wasi_cap(cap: &silex_ast::CapKind) -> bool {
    use silex_ast::{CapKind, FsMode};
    matches!(cap, CapKind::Clock | CapKind::Rng)
        || matches!(
            cap,
            CapKind::Fs {
                mode: FsMode::ReadOnly | FsMode::ReadWrite,
                ..
            }
        )
}
// Inspect declarations before expansion drops unused const templates.
struct Restrictions<'a> {
    // For a rejected embedded item, locate a target-specific call even
    // when its capability parameter precedes the call in source order.
    only_callee: Option<&'a str>,
    declassify: Option<&'a str>,
    wasi: bool,
    // Before template expansion, mirror the call resolver's user-function precedence.
    wasm_functions: Option<&'a BTreeSet<&'a str>>,
}
impl Restrictions<'_> {
    fn ty(&self, ty: &silex_ast::BaseType) -> Option<Span> {
        use silex_ast::BaseTypeKind as K;
        if self.only_callee.is_some() {
            return None;
        }
        match &ty.kind {
            K::WasiFd(_) if self.wasm_functions.is_none() => Some(ty.span),
            K::Cap(cap) if self.wasi && wasi_cap(cap) => None,
            K::RootCap
            | K::ProcHandle(..)
            | K::NetHandle(..)
            | K::FileHandle(_)
            | K::MmapRo(_)
            | K::Cap(_) => Some(ty.span),
            K::Named { name, .. }
                if name.name == "ThreadHandle"
                    || (self.wasm_functions.is_none() && name.name == "MmioRegion")
                    || (self.wasm_functions.is_some()
                        && crate::types::SpscRole::parse(&name.name).is_some()) =>
            {
                Some(name.span)
            }
            K::Named { name, args }
                if self.wasm_functions.is_some()
                    && args.is_empty()
                    && matches!(name.name.as_str(), "MmioRegion" | "AtomicU32" | "AtomicU64") =>
            {
                Some(name.span)
            }
            K::Named { args, .. } => args.iter().find_map(|t| self.ty(t)),
            K::Slice(t) | K::MutSlice(t) | K::Array { elem: t, .. } => self.ty(t),
            _ => None,
        }
    }
    fn spaced(&self, t: &silex_ast::SpacedType) -> Option<Span> {
        if self.wasm_functions.is_some()
            && t.space.is_some_and(|s| s != silex_ast::MemorySpace::Host)
        {
            Some(t.span)
        } else {
            self.ty(&t.base)
        }
    }
    fn block(&self, block: &silex_ast::Block) -> Option<Span> {
        use silex_ast::StmtKind as S;
        block
            .stmts
            .iter()
            .find_map(|s| match &s.kind {
                S::Let { ty, init, .. } | S::Var { ty, init, .. } => ty
                    .as_ref()
                    .and_then(|t| self.spaced(t))
                    .or_else(|| self.expr(init)),
                S::Assign { target, value } => self.expr(target).or_else(|| self.expr(value)),
                S::Expr(e) | S::Return(Some(e)) => self.expr(e),
                S::Return(None) | S::Break | S::Continue => None,
            })
            .or_else(|| block.tail.as_deref().and_then(|e| self.expr(e)))
    }
    fn callee(&self, e: &silex_ast::Expr) -> Option<Span> {
        use crate::intrinsics::{IntrinsicKind as K, lookup_intrinsic};
        let silex_ast::ExprKind::Ident(n) = &e.kind else {
            return self.expr(e);
        };
        let name = n.name.as_str();
        if let Some(only) = self.only_callee {
            return (name == only).then_some(n.span);
        }
        let Some(functions) = self.wasm_functions else {
            return (matches!(
                name,
                "tee_smp_run" | "par_for_chunks" | "thread_spawn" | "thread_join" | "gpu_launch"
            ) || name.starts_with("mmio_")
                || name.starts_with("pio_")
                || lookup_intrinsic(name).is_some_and(|k| {
                    k.wasi()
                        || k.tee()
                        || matches!(
                            k,
                            K::CapExtract(_)
                                | K::ExtractProc
                                | K::ExtractFs
                                | K::Attenuate
                                | K::Proc(_)
                                | K::Net(_)
                                | K::Host(_)
                                | K::MmapAsSlice
                                | K::Fs(_)
                                | K::Declassify
                        )
                }))
            .then_some(n.span);
        };
        // These special forms are dispatched before ordinary calls.
        if matches!(
            name,
            "spsc_channel_new"
                | "spsc_split"
                | "spsc_push"
                | "spsc_pop"
                | "dma_read_pod"
                | "dma_write_pod"
                | "dma_atomic_load_u32"
                | "dma_atomic_load_u64"
                | "dma_atomic_store_u32"
                | "dma_atomic_store_u64"
                | "dma_atomic_fetch_add_u32"
                | "dma_atomic_fetch_add_u64"
                | "dma_atomic_cas_u32"
                | "dma_atomic_cas_u64"
                | "tee_smp_run"
                | "par_for_chunks"
                | "thread_spawn"
                | "thread_join"
                | "gpu_launch"
                | "atomic_load"
                | "atomic_store"
                | "atomic_cas"
                | "atomic_fetch_add"
        ) {
            return Some(n.span);
        }
        if functions.contains(name) {
            return None;
        }
        // Preserve the target diagnostic for the legacy DMA spellings.
        (matches!(name, "dma_load_u32" | "dma_store_u32")
            || lookup_intrinsic(name)
                .is_some_and(|k| wasm_intrinsic(k) || (!self.wasi && k.wasi())))
        .then_some(n.span)
    }
    fn expr(&self, e: &silex_ast::Expr) -> Option<Span> {
        use silex_ast::{ElseBranch, ExprKind as E};
        let expr = |e: &silex_ast::Expr| self.expr(e);
        let ty = |t: &silex_ast::BaseType| self.ty(t);
        match &e.kind {
            E::Forall {
                start, end, body, ..
            } => expr(start).or_else(|| expr(end)).or_else(|| expr(body)),
            E::Ident(_) | E::Literal(_) | E::Unit => None,
            E::EnumVariantPath { type_args, .. } => type_args.iter().find_map(ty),
            E::StructLit {
                type_args, fields, ..
            } => type_args
                .iter()
                .find_map(ty)
                .or_else(|| fields.iter().find_map(|f| expr(&f.value))),
            E::Call {
                type_args,
                callee,
                args,
            } => {
                let explicit = matches!(&callee.kind, E::Ident(n) if n.name == "declassify")
                    && args.len() == 2
                    && matches!(&args[1].expr.kind, E::Ident(id) if Some(id.name.as_str()) == self.declassify);
                if !explicit && let Some(span) = self.callee(callee) {
                    return Some(span);
                }
                type_args
                    .iter()
                    .find_map(ty)
                    .or_else(|| args.iter().find_map(|a| expr(&a.expr)))
            }
            E::ArrayLit(es) => es.iter().find_map(expr),
            E::Field { base: x, .. }
            | E::ArrayRepeat { value: x, .. }
            | E::Cast { expr: x, .. }
            | E::Unary { operand: x, .. }
            | E::Sink(x)
            | E::Old(x)
            | E::Try(x) => expr(x),
            E::Index {
                base: lhs,
                index: rhs,
            }
            | E::Binary { lhs, rhs, .. } => expr(lhs).or_else(|| expr(rhs)),
            E::Slice { base, start, end } => expr(base)
                .or_else(|| start.as_deref().and_then(expr))
                .or_else(|| end.as_deref().and_then(expr)),
            E::Block(b) | E::Loop { body: b } => self.block(b),
            E::If {
                cond,
                then_block,
                else_branch,
            } => expr(cond).or_else(|| self.block(then_block)).or_else(|| {
                else_branch.as_ref().and_then(|b| match b {
                    ElseBranch::Block(b) => self.block(b),
                    ElseBranch::If(e) => expr(e),
                })
            }),
            E::Match { scrutinee, arms } => {
                expr(scrutinee).or_else(|| arms.iter().find_map(|a| expr(&a.body)))
            }
            E::While {
                decreases,
                cond,
                body,
                invariants,
            } => expr(cond)
                .or_else(|| decreases.as_deref().and_then(expr))
                .or_else(|| invariants.iter().find_map(expr))
                .or_else(|| self.block(body)),
            E::ForRange {
                start,
                end,
                body,
                invariants,
                ..
            } => expr(start)
                .or_else(|| invariants.iter().find_map(expr))
                .or_else(|| expr(end))
                .or_else(|| self.block(body)),
        }
    }
    fn item(&self, item: &TopItem) -> Option<Span> {
        use silex_ast::{Param, SpacedType};
        let ty = |t: &silex_ast::BaseType| self.ty(t);
        let signature = |params: &[Param], ret: &Option<SpacedType>| {
            params
                .iter()
                .find_map(|p| {
                    if self.declassify == Some(p.name.name.as_str())
                        && matches!(
                            p.ty.base.kind,
                            silex_ast::BaseTypeKind::Cap(silex_ast::CapKind::Declassify)
                        )
                    {
                        None
                    } else {
                        self.spaced(&p.ty)
                    }
                })
                .or_else(|| ret.as_ref().and_then(|t| self.spaced(t)))
        };
        let bounds = |params: &[silex_ast::GenericParam]| {
            params
                .iter()
                .flat_map(|p| &p.bounds)
                .find_map(|b| ty(b).or_else(|| b.equalities.iter().find_map(|e| ty(&e.ty.base))))
        };
        let contracts = |requires: &[silex_ast::Expr],
                         ensures: &[silex_ast::Expr],
                         refinement: Option<&silex_ast::Expr>| {
            requires
                .iter()
                .chain(ensures)
                .chain(refinement)
                .find_map(|e| self.expr(e))
        };
        let function = |f: &silex_ast::FnDecl| {
            (f.is_kernel && self.only_callee.is_none())
                .then_some(f.span)
                .or_else(|| bounds(&f.type_params))
                .or_else(|| signature(&f.params, &f.ret))
                .or_else(|| contracts(&f.requires, &f.ensures, f.return_refinement.as_deref()))
                .or_else(|| f.decreases.as_deref().and_then(|e| self.expr(e)))
                .or_else(|| self.block(&f.body))
        };
        let constant = |c: &silex_ast::ConstDecl| ty(&c.ty).or_else(|| self.expr(&c.value));
        match item {
            TopItem::ExternBlock(b) => Some(b.span),
            TopItem::ExportFn(f) => signature(&f.params, &f.ret).or_else(|| self.block(&f.body)),
            TopItem::Fn(f) => function(f),
            TopItem::Trait(t) => bounds(&t.type_params)
                .or_else(|| {
                    t.assoc_types.iter().flat_map(|a| &a.bounds).find_map(|b| {
                        ty(&b.reference)
                            .or_else(|| b.equalities.iter().find_map(|e| ty(&e.ty.base)))
                    })
                })
                .or_else(|| t.consts.iter().find_map(|c| ty(&c.ty)))
                .or_else(|| {
                    t.methods.iter().find_map(|f| {
                        bounds(&f.type_params)
                            .or_else(|| signature(&f.params, &f.ret))
                            .or_else(|| {
                                contracts(&f.requires, &f.ensures, f.return_refinement.as_deref())
                            })
                            .or_else(|| f.body.as_ref().and_then(|b| self.block(b)))
                    })
                }),
            TopItem::Impl(t) => bounds(&t.type_params)
                .or_else(|| ty(&t.target))
                .or_else(|| t.trait_ref.as_ref().and_then(ty))
                .or_else(|| t.assoc_types.iter().find_map(|a| self.spaced(&a.ty)))
                .or_else(|| t.methods.iter().find_map(function))
                .or_else(|| t.consts.iter().find_map(constant)),
            TopItem::TypeAlias(a) => bounds(&a.type_params)
                .or_else(|| ty(&a.target))
                .or_else(|| a.refinement.as_ref().and_then(|e| self.expr(e))),
            TopItem::Struct(s) => bounds(&s.type_params)
                .or_else(|| s.constraint.as_ref().and_then(|e| self.expr(e)))
                .or_else(|| s.fields.iter().find_map(|f| self.spaced(&f.ty))),
            TopItem::Enum(e) => bounds(&e.type_params)
                .or_else(|| e.variants.iter().flat_map(|v| &v.fields).find_map(ty)),
            TopItem::Const(c) => constant(c),
            TopItem::Test(t) => self.block(&t.body),
        }
    }
}

fn forbidden_wasm_span(
    wasi: bool,
    m: &Module,
    files: &BTreeMap<String, Input<'_>>,
) -> Option<Span> {
    let mut functions = m
        .items
        .iter()
        .filter_map(|item| match item {
            TopItem::Fn(f) => Some(f.name.name.as_str()),
            TopItem::ExportFn(f) => Some(f.name.name.as_str()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    for import in &m.imports {
        if let Some((_, source)) = files.get(&path(&import.path)) {
            for item in &source.items {
                let name = match item {
                    TopItem::Fn(f) if f.is_pub => &f.name.name,
                    TopItem::ExportFn(f) => &f.name.name,
                    _ => continue,
                };
                if import.names.iter().any(|id| &id.name == name) {
                    functions.insert(name.as_str());
                }
            }
        }
    }
    let restrictions = Restrictions {
        only_callee: None,
        declassify: None,
        wasi,
        wasm_functions: Some(&functions),
    };
    m.items.iter().find_map(|item| restrictions.item(item))
}

fn forbidden_core_item(item: &TopItem, standard: bool) -> Option<Diagnostic> {
    // No manifest grant is added to Core. Only top-level std functions
    // can borrow an explicit token, and only by its parameter name.
    let declassify = match item {
        TopItem::Fn(f) if standard => f
            .params
            .iter()
            .find(|p| {
                p.mode == silex_ast::ParamMode::Let
                    && p.ty.space.is_none_or(|s| s == silex_ast::MemorySpace::Host)
                    && matches!(
                        p.ty.base.kind,
                        silex_ast::BaseTypeKind::Cap(silex_ast::CapKind::Declassify)
                    )
            })
            .map(|p| p.name.name.as_str()),
        _ => None,
    };
    let restrictions = Restrictions {
        only_callee: None,
        declassify,
        wasi: false,
        wasm_functions: None,
    };
    let span = match item {
        TopItem::ExportFn(f) => f.span,
        _ => restrictions.item(item)?,
    };
    if let Some(call) = (Restrictions {
        only_callee: Some("tee_tdx_get_report"),
        ..restrictions
    })
    .item(item)
        && !matches!(item, TopItem::ExternBlock(_) | TopItem::ExportFn(_))
    {
        return Some(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            call,
            "TDX reports are unavailable in embedded modules",
        ));
    }
    let (code, message) = if matches!(item, TopItem::ExternBlock(_) | TopItem::ExportFn(_)) {
        (
            ErrorCode::E0222_UNKNOWN_MODULE,
            "embedded modules cannot declare C interfaces",
        )
    } else {
        (
            ErrorCode::E0503_MANIFEST_CAP_DENIED,
            "embedded modules cannot use capabilities or OS handles",
        )
    };
    Some(Diagnostic::error(code, span, message))
}

fn check_graph(
    modules: &[Input<'_>],
    core: &[Module],
    policy: BuildPolicy,
    include_tests: bool,
    target_layout: silex_ast::TargetLayout,
    diags: &mut DiagBag,
) -> Option<Vec<TypedProgram>> {
    let span = modules
        .first()
        .map_or_else(silex_diag::Span::dummy, |(_, m)| m.span);
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn_scoped(scope, || {
                check_graph_inner(modules, core, policy, include_tests, target_layout, diags)
            })
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
    })
    .unwrap_or_else(|_| {
        diags.push(Diagnostic::error(
            silex_diag::ErrorCode::E0113_NESTING_LIMIT_EXCEEDED,
            span,
            "could not reserve bounded type-checker stack",
        ));
        None
    })
}

fn check_graph_inner(
    modules: &[Input<'_>],
    core: &[Module],
    policy: BuildPolicy,
    include_tests: bool,
    target_layout: silex_ast::TargetLayout,
    diags: &mut DiagBag,
) -> Option<Vec<TypedProgram>> {
    use silex_ast::depth::{Bounded, MAX_AST_DEPTH};
    const MAX_ROUNDS: usize = 32;
    // Validate before resolution, cloning, or any recursive soundness pass.
    for module in modules.iter().map(|(_, m)| *m).chain(core) {
        if !module.within(MAX_AST_DEPTH) {
            diags.push(Diagnostic::error(
                silex_diag::ErrorCode::E0113_NESTING_LIMIT_EXCEEDED,
                module.span,
                "type checking supports up to 128 nested expressions, patterns or types",
            ));
            return None;
        }
    }
    if !target_layout.valid() {
        diags.push(Diagnostic::error(
            silex_diag::ErrorCode::E0604_UNSUPPORTED_TARGET,
            silex_diag::Span::dummy(),
            "invalid target layout",
        ));
        return None;
    }
    // Embedders can also supply a BuildPolicy directly, bypassing TOML parsing.
    let span = modules
        .first()
        .map_or_else(silex_diag::Span::dummy, |(_, m)| m.span);
    policy.check_import_grants(span, diags);
    policy.check_graph(modules.iter().map(|(_, m)| *m), span, diags);
    if diags.has_errors() {
        return None;
    }
    // Source names are package-relative. Check ownership before expansion,
    // including templates and tests that would otherwise disappear.
    let mut filtered = BTreeMap::new();
    for &(source, m) in modules {
        let Ok(owner) = source.map_or(Ok(None), |file| policy.checked_source_owner(file)) else {
            diags.push(Diagnostic::error(
                ErrorCode::E0506_INVALID_MANIFEST,
                m.span,
                "source in an undeclared dependency subdirectory",
            ));
            continue;
        };
        if let Some(key) = owner {
            let Some((_, dep)) = policy.loaded_dependencies.get(key) else {
                diags.push(Diagnostic::error(
                    ErrorCode::E0506_INVALID_MANIFEST,
                    m.span,
                    "dependency source has no loaded policy",
                ));
                continue;
            };
            if m.path.len() < 2
                || m.path[0].name != *key
                || m.imports.iter().any(|i| {
                    i.path.len() < 2 || {
                        let target = &i.path[0].name;
                        !silex_ast::is_embedded_root(target)
                            && target != key
                            && !dep.dependencies.contains_key(target)
                    }
                })
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0506_INVALID_MANIFEST,
                    m.span,
                    "invalid dependency namespace or import",
                ));
            }
            if m.items
                .iter()
                .any(|i| matches!(i, TopItem::ExternBlock(_) | TopItem::ExportFn(_)))
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0504_UNTRUSTED_FFI,
                    m.span,
                    "C interfaces are root-only",
                ));
            }
            if m.items.iter().any(|i| matches!(i, TopItem::Test(_))) {
                let mut clean = m.clone();
                clean.items.retain(|i| !matches!(i, TopItem::Test(_)));
                filtered.insert(source, clean);
            }
        } else if m.path.first().is_some_and(|id| {
            policy
                .dependencies
                .keys()
                .any(|key| key.eq_ignore_ascii_case(&id.name))
        }) {
            diags.push(Diagnostic::error(
                ErrorCode::E0506_INVALID_MANIFEST,
                m.span,
                "root module shadows a dependency",
            ));
        }
    }
    if diags.has_errors() {
        return None;
    }
    let mut folded = BTreeSet::new();
    let mut files = BTreeMap::new();
    let mut sources = BTreeSet::new();
    for m in core {
        let name = path(&m.path);
        if !folded.insert(name.to_ascii_lowercase())
            || !silex_ast::is_embedded_module(&name)
            || files.insert(name, (None, m)).is_some()
            || m.imports.iter().any(|i| {
                !silex_ast::is_embedded_module(&path(&i.path))
                    || (m.path[0].name.eq_ignore_ascii_case("core")
                        && !i.path[0].name.eq_ignore_ascii_case("core"))
            })
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0222_UNKNOWN_MODULE,
                m.span,
                "invalid embedded module namespace or import",
            ));
        } else if let Some(error) = m
            .items
            .iter()
            .find_map(|item| forbidden_core_item(item, m.path[0].name == "std"))
        {
            diags.push(error);
        }
    }
    for &(source, module) in modules {
        let file = (source, filtered.get(&source).unwrap_or(module));
        if let Some(source) = file.0
            && !sources.insert(source)
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0220_IMPORT_CYCLE,
                file.1.span,
                format!("duplicate source file `{source}`"),
            ));
        }
        let name = path(&file.1.path);
        if reserved_embedded(&name) {
            diags.push(Diagnostic::error(
                ErrorCode::E0506_INVALID_MANIFEST,
                file.1.span,
                format!(
                    "reserved {} module namespace",
                    file.1.path[0].name.to_ascii_lowercase()
                ),
            ));
            continue;
        }
        if !folded.insert(name.to_ascii_lowercase()) && !files.contains_key(&name) {
            diags.push(Diagnostic::error(
                ErrorCode::E0506_INVALID_MANIFEST,
                file.1.span,
                format!("case-colliding module {name}"),
            ));
        }
        if files.insert(name.clone(), file).is_some() {
            diags.push(Diagnostic::error(
                ErrorCode::E0220_IMPORT_CYCLE,
                file.1.span,
                format!("duplicate module `{name}`"),
            ));
        }
    }
    if target_layout.is_wasm()
        && let Some(offending) = modules.iter().find_map(|(_, m)| {
            forbidden_wasm_span(target_layout.triple == "wasm32-wasip1", m, &files)
        })
    {
        diags.push(Diagnostic::error(
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                offending,
                "WASM requires host-only compute without devices, atomics, unsupported capabilities or external declarations",
            ));
        return None;
    }
    let sorted = order(&files, diags)?;
    let mut symbols = BTreeMap::new();
    let mut exported_abi = BTreeSet::new();
    let mut imported_abi = BTreeMap::new();
    let mut c_types = BTreeMap::new();
    let mut header_conflicts = Vec::new();
    let mut closures: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    for (index, (_, module)) in sorted.iter().enumerate() {
        validate_tests(module, diags);
        let mut local = BTreeMap::new();
        for (id, visible, abi) in declarations(module) {
            if let Some((_, previous)) = local.insert(&id.name, (visible, abi)) {
                duplicate(id, abi || previous, diags);
            }
        }
        // Keep the existing header diagnostic for macros that would
        // redefine or substitute another identifier in this same header.
        let mut macros = BTreeSet::new();

        for item in &module.items {
            let mut register = |name: String, span| {
                if c_types.insert(name.clone(), span).is_some() {
                    collision(&name, span, diags);
                }
            };
            match item {
                TopItem::Struct(s) if s.is_repr_c => register(s.name.name.clone(), s.name.span),
                TopItem::Enum(e) if e.repr_int.is_some() => {
                    register(e.name.name.clone(), e.name.span);
                    for v in &e.variants {
                        let name = format!("{}_{}", e.name.name, v.name.name);
                        register(name.clone(), v.name.span);
                        if !macros.insert(name.clone())
                            || local.get(&name).is_some_and(|(_, abi)| *abi)
                        {
                            header_conflicts.push(Diagnostic::error(
                                ErrorCode::E0603_CODEGEN_ERROR,
                                v.name.span,
                                format!(
                                    "C header macro `{name}` conflicts with another declaration"
                                ),
                            ));
                        }
                    }
                }
                TopItem::ExportFn(f) => {
                    if !exported_abi.insert(&f.name.name) || imported_abi.contains_key(&f.name.name)
                    {
                        collision(&f.name.name, f.name.span, diags);
                    }
                }
                TopItem::ExternBlock(b) => {
                    for f in &b.fns {
                        // Compare structural policies across modules. Each resolved ABI
                        // must also match the same unique manifest entry in caps_abi.
                        let mut caps: BTreeSet<_> = b.caps.iter().collect();
                        if caps.is_empty() {
                            caps.insert(&silex_ast::CapPolicy::Unsafe);
                        }
                        if exported_abi.contains(&f.name.name)
                            || imported_abi
                                .insert(&f.name.name, caps.clone())
                                .is_some_and(|prior| prior != caps)
                        {
                            collision(&f.name.name, f.name.span, diags);
                        }
                    }
                }
                _ => {}
            }
        }
        let mut seen = local.clone();
        let mut closure = BTreeSet::from([index]);
        for import in &module.imports {
            let target = path(&import.path);
            closure.extend(&closures[&target]);
            let exports: &BTreeMap<&String, (bool, bool)> = &symbols[&target];
            for id in &import.names {
                let entry = exports.get(&id.name).copied().unwrap_or_default();
                if let Some((_, previous)) = seen.insert(&id.name, entry) {
                    duplicate(id, previous || entry.1, diags);
                }
                match exports.get(&id.name) {
                    None => diags.push(Diagnostic::error(
                        ErrorCode::E0223_UNKNOWN_IMPORT_SYMBOL,
                        id.span,
                        format!("no `{}` in `{target}`", id.name),
                    )),
                    Some((false, _)) => diags.push(Diagnostic::error(
                        ErrorCode::E0221_PRIVATE_ITEM,
                        id.span,
                        format!("`{}.{}` is private", target, id.name),
                    )),
                    Some((true, _)) => {}
                }
            }
        }
        symbols.insert(path(&module.path), local);
        closures.insert(path(&module.path), closure);
    }
    for (name, span) in c_types {
        reserved(&name, span, diags);
        if exported_abi.contains(&name) || imported_abi.contains_key(&name) {
            collision(&name, span, diags);
        }
    }
    for diagnostic in header_conflicts {
        diags.push(diagnostic);
    }
    if diags.has_errors() {
        return None;
    }
    // A typed receiver can request a new const signature. Discard provisional
    // programs and diagnostics. Only requests and comptime fuel survive retries.
    let mut build = crate::comptime::Build::default();
    build.target_layout = target_layout;
    let mut policies = std::iter::repeat(policy);
    let originals: Vec<_> = sorted.iter().map(|(_, m)| *m).collect();
    for round_index in 0..MAX_ROUNDS {
        if round_index != 0 {
            build.retry();
        }
        let before = build.instances.request_count();
        let mut round = DiagBag::new();
        let result = (|diags: &mut DiagBag| {
            let mut programs = vec![];

            // Validate visibility and collisions on source names before replacing
            // imports with concrete constant specializations in their owner modules.
            let expanded =
                crate::const_generics::expand(&originals, &build.instances, target_layout, diags);
            if diags.has_errors() {
                return None;
            }
            let mut offset = 0;
            for ((file, module), policy) in sorted.iter().zip(policies.by_ref()) {
                let embedded = reserved_embedded(&path(&module.path));
                let dependencies: Vec<_> = closures[&path(&module.path)]
                    .iter()
                    .map(|&i| &expanded[i])
                    .collect();
                let mut program = check_ordered(
                    &dependencies,
                    &mut build,
                    file.map(str::to_owned),
                    &policy,
                    (include_tests && !embedded).then_some(offset),
                    diags,
                )?;
                if embedded {
                    continue;
                }
                program
                    .root_generics
                    .extend(module.items.iter().filter_map(|item| match item {
                        TopItem::Fn(f) if f.type_params.iter().any(|p| p.is_const) => {
                            Some(f.name.name.clone())
                        }
                        _ => None,
                    }));
                offset += program.test_exports.len();
                programs.push(program);
            }
            Some(programs)
        })(&mut round);
        if before == build.instances.request_count()
            || round
                .items()
                .iter()
                .any(|d| d.code == ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT)
        {
            diags.extend(round);
            return result;
        }
    }
    diags.push(Diagnostic::error(
        ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
        originals[0].path[0].span,
        "method specialization round limit exceeded",
    ));
    None
}

fn collision(name: &str, span: silex_diag::Span, diags: &mut DiagBag) {
    diags.push(Diagnostic::error(
        ErrorCode::E0505_FFI_SYMBOL_COLLISION,
        span,
        format!("duplicate package ABI symbol `{name}`"),
    ));
}

fn duplicate(id: &Ident, abi: bool, diags: &mut DiagBag) {
    if abi {
        return collision(&id.name, id.span, diags);
    }
    diags.push(Diagnostic::error(
        ErrorCode::E0202_TYPE_MISMATCH,
        id.span,
        format!("duplicate definition `{}`", id.name),
    ));
}

fn wasm_intrinsic(k: crate::intrinsics::IntrinsicKind) -> bool {
    use crate::intrinsics::IntrinsicKind as K;
    match k {
        K::AtomicNew(..)
        | K::AtomicLoad(..)
        | K::AtomicStore(..)
        | K::AtomicFetchAdd(..)
        | K::AtomicCas(..)
        | K::Host(_)
        | K::MmapAsSlice
        | K::Fs(_)
        | K::Proc(_)
        | K::Net(_)
        | K::MmioRegion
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
        | K::CapExtract(..)
        | K::ExtractProc
        | K::ExtractFs
        | K::Attenuate
        | K::Declassify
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
        | K::GpuLaunch(..)
        | K::GpuThreadIdX
        | K::GpuBlockIdX
        | K::GpuBlockDimX
        | K::GpuGridDimX => true,
        K::SecureZero
        | K::WasiClockTimeGet
        | K::WasiRandomGet
        | K::WasiFdRead
        | K::WasiFdWrite
        | K::WasiPathOpenRo
        | K::WasiPathOpenCreate
        | K::WasiFdReadHandle
        | K::WasiFdWriteHandle
        | K::WasiFdClose
        | K::CtEq
        | K::CtSelect
        | K::CtEqBytes
        | K::ArenaNew
        | K::ArenaAlloc
        | K::ArenaReset
        | K::ArenaUsed
        | K::ArenaRemaining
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
        | K::ToLeBytes(..) => false,
    }
}
// Check only instantiated embedded code. Other core functions may use enclave storage.
pub(crate) fn check_wasm_instances(p: &TypedProgram, d: &mut DiagBag) {
    use crate::{
        hir::{Callee, HirExprKind},
        types::{SpacedTy, Ty},
    };
    let env = p.type_env();
    let forbidden = |t: &SpacedTy| {
        t.space != silex_ast::MemorySpace::Host
            || match t.ty {
                Ty::Cap(id) if wasi_cap(p.policies.resolve(id)) => {
                    p.target_layout.triple != "wasm32-wasip1"
                }
                Ty::RootCap | Ty::Cap(_) => true,
                _ => false,
            }
            || (p.target_layout.triple != "wasm32-wasip1" && env.contains_os_handle(&t.ty))
            || env.requires_host(&t.ty)
            || env.inherent_space(&t.ty) != silex_ast::MemorySpace::Host
    };
    for f in &p.mono_fns {
        let mut bad = (f.is_kernel || forbidden(&f.ret))
            .then_some(f.span)
            .or_else(|| f.locals.iter().find(|l| forbidden(&l.ty)).map(|l| l.span));
        f.body.visit(&mut |e| {
            if forbidden(&e.ty) || matches!(e.kind, HirExprKind::Call { callee: Callee::Intrinsic(k), .. } if wasm_intrinsic(k)){
                bad.get_or_insert(e.span);
            }
        });
        if let Some(span) = bad {
            d.push(Diagnostic::error(
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                span,
                format!("unsupported WASM function: {}", f.name),
            ));
        }
    }
}
