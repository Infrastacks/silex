//! Core type checker, match exhaustiveness checker, and depth-bounded monomorphizer (Milestone 2).

mod dispatch;
use std::collections::{HashMap, HashSet, VecDeque};

use silex_ast::{
    BinOp, Block, CallArg, ElseBranch, Expr, ExprKind, IntPrim, Literal, MemorySpace, ParamMode,
    Pattern, PatternKind, PrimType, Stmt, StmtKind, UnOp,
};
use silex_diag::{DiagBag, Diagnostic, ErrorCode, Span};

use crate::hir::{
    Callee, EnumCtorKind, HirBlock, HirCallArg, HirExpr, HirExprKind, HirMatchArm, HirPattern,
    HirPatternKind, HirStmt, HirStmtKind, LocalDef, MonoFn, TypedProgram,
};
use crate::intrinsics::{IntrinsicKind, Numeric, intrinsic_sig, lookup_intrinsic};
use crate::resolve::ResolvedModule;
use crate::types::{
    ExternFnDef, ExternFnId, FnId, LocalId, MonoFnId, SpacedTy, Ty, TypeEnv, int_literal_fits,
    join_space,
};
use crate::{PackageId, manifest::BuildPolicy};

/// Maximum monomorphization recursion depth (spec §4).
pub const MAX_MONO_DEPTH: usize = 32;

type MonoKey = (FnId, Vec<Ty>, Vec<MemorySpace>);

fn instance_return(ret: &SpacedTy, ty: Ty, spaces: &[MemorySpace]) -> SpacedTy {
    let mut result = SpacedTy::new(ty, ret.space);
    if ret.ty.contains_type_param() {
        result.space = spaces.iter().copied().fold(result.space, join_space);
    }
    result
}

struct MonoTask {
    mono_id: MonoFnId,
    fn_id: FnId,
    type_args: Vec<Ty>,
    spaces: Vec<MemorySpace>,
    instantiation_chain: Vec<Span>,
}

fn unsupported_numeric_type(ty: &Ty, triple: &str) -> bool {
    let unsupported = |ty| unsupported_numeric_type(ty, triple);
    match ty {
        Ty::Prim(PrimType::Float(silex_ast::FloatPrim::F64)) => true,
        Ty::Prim(PrimType::Float(_) | PrimType::Vector(_)) => {
            triple == "riscv32imac-unknown-none-elf"
        }
        Ty::ThreadHandle(t)
        | Ty::Spsc(_, t, _)
        | Ty::Array { elem: t, .. }
        | Ty::ProjectedArray { elem: t, .. }
        | Ty::Slice(t)
        | Ty::MutSlice(t)
        | Ty::Option(t) => unsupported(t),
        Ty::Result { ok, err } => unsupported(ok) || unsupported(err),
        Ty::Struct { args, .. } | Ty::Enum { args, .. } => args.iter().any(unsupported),
        _ => false,
    }
}

fn check_numeric_type(ty: &Ty, triple: &str, span: Span, diags: &mut DiagBag) {
    if matches!(
        triple,
        "riscv32imac-unknown-none-elf" | "thumbv7em-none-eabihf"
    ) && unsupported_numeric_type(ty, triple)
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            span,
            format!("unsupported numeric type on {triple}"),
        ));
    }
}

/// Type-check and monomorphize a resolved module into a [`TypedProgram`].
pub fn check_and_monomorphize(
    resolved: &ResolvedModule<'_>,
    source_file: Option<String>,
    policy: BuildPolicy,
    diags: &mut DiagBag,
) -> TypedProgram {
    check_with_tests(resolved, source_file, policy, diags).0
}

// Production calls form a closed prefix of both ID tables. Tests can reuse
// that prefix and append new instances without changing production IDs.
pub(crate) fn check_with_tests(
    resolved: &ResolvedModule<'_>,
    source_file: Option<String>,
    policy: BuildPolicy,
    diags: &mut DiagBag,
) -> (TypedProgram, usize, usize) {
    let triple = resolved.target_layout.triple;
    for c in &resolved.consts {
        check_numeric_type(&c.ty, triple, c.span, diags);
    }
    for field in resolved.structs.iter().flat_map(|s| &s.fields) {
        check_numeric_type(&field.ty.ty, triple, field.span, diags);
    }
    for variant in resolved.enums.iter().flat_map(|e| &e.variants) {
        for ty in &variant.fields {
            check_numeric_type(ty, triple, variant.span, diags);
        }
    }
    for def in &resolved.extern_fns[resolved.root_first_extern.0 as usize..] {
        for ty in def.params.iter().map(|p| &p.ty).chain([&def.ret]) {
            check_numeric_type(&ty.ty, triple, def.span, diags);
        }
    }
    let mut checker = ProgramChecker {
        extern_ids: HashMap::new(),
        extern_fns: Vec::new(),
        resolved,
        mono_map: HashMap::new(),
        templates: HashSet::new(),
        dots: HashMap::new(),
        mono_queue: VecDeque::new(),
        mono_fns: Vec::new(),
        dispatch_contracts: Vec::new(),
    };

    for def in &resolved.extern_fns[resolved.root_first_extern.0 as usize..] {
        checker.retain_extern(def.id);
    }
    let (ordinary, tests) = resolved
        .fn_sigs
        .split_at(resolved.fn_sigs.len() - resolved.test_exports.len());
    let roots = &ordinary[resolved.root_first_fn.0 as usize..];
    if resolved.staging {
        for sig in roots.iter().filter(|s| resolved.pure.contains(&s.id)) {
            checker.instantiate(std::slice::from_ref(sig), diags);
        }
    } else {
        checker.instantiate(roots, diags);
    }
    let production_fns = checker.mono_fns.len();
    let production_externs = checker.extern_fns.len();
    checker.instantiate(tests, diags);
    checker.forward_dispatch_contracts(diags);

    // Concrete arguments can satisfy bounds that the template never declared.
    for sig in roots {
        if !resolved.staging && !sig.type_params.is_empty() {
            checker.check_template(sig.id, diags);
        }
    }

    let mut root = policy;
    let loaded = std::mem::take(&mut root.loaded_dependencies);
    let owner = |path: &[String]| match path.first() {
        Some(key) if silex_ast::is_embedded_root(key) => PackageId::Core,
        Some(key) if loaded.contains_key(key) => PackageId::Dep {
            key: key.clone(),
            lock_digest: loaded[key].0.clone(),
        },
        _ => PackageId::Root,
    };
    for f in &mut checker.mono_fns {
        if f.has_unresolved_types() && !diags.has_errors() {
            diags.push(Diagnostic::error(
                ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH,
                f.span,
                "unresolved type in concrete function",
            ));
            continue;
        }
        let mut linear = f
            .locals
            .iter()
            .any(|l| resolved.has_linear_array(&l.ty.ty, l.span, diags));
        f.body.visit(&mut |e| {
            linear |= matches!(
                e.kind,
                HirExprKind::StructLit { .. } | HirExprKind::EnumCtor { .. }
            ) && resolved.has_linear_array(&e.ty.ty, e.span, diags);
        });
        if linear {
            diags.push(Diagnostic::error(
                ErrorCode::E0310_LINEAR_ARRAY_UNSUPPORTED,
                f.span,
                "arrays of linear types are forbidden",
            ));
        }
        let scope = resolved.fn_scopes[f.origin_fn.0 as usize];
        let dispatch = f.name.starts_with("$dispatch");
        if !dispatch {
            f.trait_method = resolved.trait_origins.get(&f.origin_fn).copied();
        }
        let path = &resolved.function_scope(f.origin_fn).module_path;
        f.defining_package = owner(path);
        // A generic parameter instantiated with a capability is not an
        // explicit declaration of authority in the embedded source.
        if f.defining_package == PackageId::Core {
            let sig = &resolved.fn_sigs[f.origin_fn.0 as usize];
            for (i, id) in f.params.iter().enumerate() {
                let l = &f.locals[id.0 as usize];
                if matches!(l.ty.ty, Ty::Cap(_))
                    && !(path.first().is_some_and(|s| s == "std")
                        && sig.params.get(i).is_some_and(|p| {
                            p.ty.ty == Ty::Cap(crate::types::CapPolicyId::DECLASSIFY)
                        }))
                {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0503_MANIFEST_CAP_DENIED,
                        l.span,
                        "embedded capability parameters must explicitly declare Declassify",
                    ));
                }
            }
        }
        if resolved.fn_sigs[f.origin_fn.0 as usize]
            .name
            .contains("$default")
        {
            f.impl_package = Some(owner(&resolved.scope_at(scope).module_path));
        }
        // Wrappers inherit authority from their call site, but must have a
        // distinct origin for recursion proofs and initializer lookup.
        if dispatch {
            f.origin_fn = FnId(u32::try_from(resolved.fn_sigs.len()).unwrap() + f.id.0);
        }
    }
    let current = owner(&resolved.module_path);
    let mut package_policies = std::collections::BTreeMap::from([
        (PackageId::Root, root),
        (PackageId::Core, BuildPolicy::default()),
    ]);
    for (key, (lock_digest, policy)) in loaded {
        package_policies.insert(PackageId::Dep { key, lock_digest }, policy);
    }
    (
        TypedProgram {
            executable: false,
            policy: package_policies[&current].clone(),
            package_policies,
            target_layout: resolved.target_layout,
            checked_triple: Some(resolved.target_layout.triple),
            initializers: None,
            policies: resolved.policies.borrow().clone(),
            test_exports: resolved.test_exports.clone(),
            declarations: resolved.declarations.clone(),
            module_path: resolved.module_path.clone(),
            source_file,
            structs: resolved.structs.clone(),
            enums: resolved.enums.clone(),
            consts: resolved.consts.clone(),
            extern_fns: checker.extern_fns,
            root_first_fn: resolved.root_first_fn,
            root_generics: roots
                .iter()
                .filter(|s| !s.type_params.is_empty())
                .map(|s| s.name.clone())
                .collect(),
            mono_fns: checker.mono_fns,
        },
        production_fns,
        production_externs,
    )
}

// Resolve against the symbolic receiver before any concrete substitution.
// A bounded type parameter selects only from its declared trait bounds.
#[derive(Clone)]
enum DotTarget {
    Projection(crate::traits::Bound),
    Static(FnId, Vec<Ty>),
    Bound { index: usize, slot: usize },
}
struct ProgramChecker<'a> {
    templates: HashSet<FnId>,
    dots: HashMap<(FnId, u32), DotTarget>,
    extern_ids: HashMap<ExternFnId, ExternFnId>,
    extern_fns: Vec<ExternFnDef>,
    resolved: &'a ResolvedModule<'a>,
    mono_map: HashMap<MonoKey, MonoFnId>,
    mono_queue: VecDeque<MonoTask>,
    mono_fns: Vec<MonoFn>,
    dispatch_contracts: Vec<(MonoFnId, MonoFnId)>,
}

impl ProgramChecker<'_> {
    fn retain_extern(&mut self, id: ExternFnId) -> ExternFnId {
        *self.extern_ids.entry(id).or_insert_with(|| {
            let mut def = self.resolved.extern_fns[id.0 as usize].clone();
            let new_id = ExternFnId(self.extern_fns.len().try_into().expect("too many externs"));
            def.id = new_id;
            self.extern_fns.push(def);
            new_id
        })
    }

    fn check_template(&mut self, id: FnId, diags: &mut DiagBag) {
        if self
            .resolved
            .generic_decls
            .get(&id)
            .is_some_and(|f| f.type_params.iter().any(|p| p.is_const))
            || !self.templates.insert(id)
        {
            return;
        }
        let sig = &self.resolved.fn_sigs[id.0 as usize];
        let poly_args: Vec<Ty> = (0..sig.type_params.len())
            .map(|i| Ty::TypeParam(u32::try_from(i).unwrap_or(u32::MAX)))
            .collect();
        let dummy_task = MonoTask {
            mono_id: MonoFnId(u32::MAX),
            fn_id: sig.id,
            type_args: poly_args,
            spaces: vec![],
            instantiation_chain: Vec::new(),
        };
        let _ = self.check_fn_instance(&dummy_task, diags);
    }
    fn instantiate(&mut self, sigs: &[crate::types::FnSig], diags: &mut DiagBag) {
        for sig in sigs {
            if sig.type_params.is_empty() {
                self.enqueue_mono(sig.id, vec![], vec![], vec![], sig.span, diags);
            }
        }
        while let Some(task) = self.mono_queue.pop_front() {
            if !self.resolved.staging && !task.type_args.is_empty() {
                self.check_template(task.fn_id, diags);
            }
            let before = self.resolved.unresolved.get();
            let instance = self.check_fn_instance(&task, diags);
            if self.resolved.staging
                && (before != self.resolved.unresolved.get()
                    || self.resolved.provisional_type(&instance.ret.ty)
                    || instance
                        .locals
                        .iter()
                        .any(|l| self.resolved.provisional_type(&l.ty.ty)))
            {
                self.resolved.provisional.borrow_mut().insert(task.fn_id);
            }
            self.mono_fns[task.mono_id.0 as usize] = instance;
        }
    }

    fn enqueue_mono(
        &mut self,
        fn_id: FnId,
        type_args: Vec<Ty>,
        spaces: Vec<MemorySpace>,
        instantiation_chain: Vec<Span>,
        call_span: Span,
        diags: &mut DiagBag,
    ) -> Option<MonoFnId> {
        let key = (fn_id, type_args, spaces);
        if let Some(&existing) = self.mono_map.get(&key) {
            return Some(existing);
        }
        if instantiation_chain.len() > MAX_MONO_DEPTH {
            let sig = &self.resolved.fn_sigs[fn_id.0 as usize];
            diags.push(Diagnostic::error(
                ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                call_span,
                format!(
                    "monomorphization depth exceeded limit ({MAX_MONO_DEPTH}) while instantiating `{}`",
                    sig.name
                ),
            ));
            return None;
        }
        let (_, type_args, spaces) = &key;
        if !type_args.is_empty()
            && !self.resolved.instances.reserve(
                &self.resolved.type_env(),
                Some((
                    self.resolved.fn_sigs[fn_id.0 as usize].span,
                    self.resolved.fn_sigs[fn_id.0 as usize].name.clone(),
                )),
                type_args,
                spaces,
                call_span,
                diags,
            )
        {
            return None;
        }
        let mono_id = MonoFnId(u32::try_from(self.mono_fns.len()).expect("too many mono fns"));
        self.mono_map.insert(key.clone(), mono_id);
        let (_, type_args, spaces) = key;

        // Push placeholder slot to preserve index alignment.
        let sig = &self.resolved.fn_sigs[fn_id.0 as usize];
        self.mono_fns.push(MonoFn {
            contracts: crate::hir::Contracts::default(),
            refinement: None,
            id: mono_id,
            trait_method: None,
            impl_package: None,
            defining_package: crate::PackageId::Root,
            origin_fn: fn_id,
            name: sig.name.clone(),
            is_pub: sig.is_pub,
            is_kernel: sig.is_kernel,
            is_export_c: sig.is_export_c,
            type_args: type_args.clone(),
            instantiation_chain: instantiation_chain.clone(),
            params: Vec::new(),
            ret: instance_return(
                &sig.ret,
                self.resolved
                    .substitute(&sig.ret.ty, &type_args, sig.span, diags),
                &spaces,
            ),
            locals: Vec::new(),
            body: HirBlock {
                stmts: Vec::new(),
                tail: None,
                ty: SpacedTy::unit(),
                span: sig.span,
            },
            span: sig.span,
        });

        self.mono_queue.push_back(MonoTask {
            mono_id,
            fn_id,
            type_args,
            spaces,
            instantiation_chain,
        });
        Some(mono_id)
    }

    fn check_fn_instance(&mut self, task: &MonoTask, diags: &mut DiagBag) -> MonoFn {
        let sig = &self.resolved.fn_sigs[task.fn_id.0 as usize];
        for ty in sig.params.iter().map(|p| &p.ty).chain([&sig.ret]) {
            check_numeric_type(&ty.ty, self.resolved.target_layout.triple, sig.span, diags);
            self.resolved
                .nominal_bounds(&ty.ty, Some(task.fn_id), sig.span, diags);
            if !task.type_args.is_empty()
                && !task.type_args.iter().any(Ty::contains_type_param)
                && ty.ty.contains_type_param()
            {
                let actual = self
                    .resolved
                    .substitute(&ty.ty, &task.type_args, sig.span, diags);
                self.resolved
                    .nominal_bounds(&actual, Some(task.fn_id), sig.span, diags);
            }
        }
        let body_ast = self.resolved.fn_bodies[task.fn_id.0 as usize];
        let is_polymorphic_template = task.type_args.iter().any(Ty::contains_type_param);

        let ret_ty = instance_return(
            &sig.ret,
            self.resolved
                .body_type(task.fn_id, &sig.ret.ty, &task.type_args, sig.span, diags),
            &task.spaces,
        );
        if !is_polymorphic_template
            && !self.resolved.staging
            && (!task.type_args.is_empty()
                || self.resolved.function_scope(task.fn_id).self_impl.is_some())
        {
            for ty in sig.params.iter().map(|p| &p.ty.ty).chain([&sig.ret.ty]) {
                let actual = self
                    .resolved
                    .substitute(ty, &task.type_args, sig.span, diags);
                if actual.unresolved() && !diags.has_errors() {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH,
                        sig.span,
                        "unresolved type before instance layout",
                    ));
                }
                if !actual.unresolved()
                    && crate::traits::charge(&self.resolved.instances, 1, sig.span, diags)
                    && let Err(err) = crate::layout::checked(&self.resolved.type_env(), &actual)
                {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0807_INVALID_LAYOUT_ATTR,
                        sig.span,
                        err.to_string(),
                    ));
                }
            }
        }
        if !is_polymorphic_template {
            if ret_ty.ty.is_second_class(&self.resolved.type_env()) {
                diags.push(Diagnostic::error(
                    ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                    sig.span,
                    "second-class types are forbidden as function return types",
                ));
            }
            if self.resolved.has_linear_array(&ret_ty.ty, sig.span, diags) {
                diags.push(Diagnostic::error(
                    ErrorCode::E0310_LINEAR_ARRAY_UNSUPPORTED,
                    sig.span,
                    "arrays of linear types are forbidden in Silex v0.1",
                ));
            }
        }

        if sig.is_kernel && sig.ret != SpacedTy::unit() {
            diags.push(Diagnostic::error(
                ErrorCode::E0416_KERNEL_FORBIDDEN_OP,
                sig.span,
                "kernel must return unit",
            ));
        }
        let mut fn_cx = FnChecker {
            fn_id: task.fn_id,
            ascription: None,
            is_kernel: sig.is_kernel,
            scope: self.resolved.function_scope(task.fn_id),
            is_test: task.fn_id.0 as usize
                >= self.resolved.fn_sigs.len() - self.resolved.test_exports.len(),
            prog: self,
            type_params: &sig.type_params,
            type_args: &task.type_args,
            instantiation_chain: &task.instantiation_chain,
            is_polymorphic_template,
            ret_ty: ret_ty.clone(),
            locals: Vec::new(),
            scopes: vec![HashMap::new()],
            loop_depth: 0,
        };

        let mut param_ids = Vec::with_capacity(sig.params.len());
        let mut spaces = task.spaces.iter();
        let declaration = fn_cx.prog.resolved.generic_decls.get(&task.fn_id).copied();
        for (index, p) in sig.params.iter().enumerate() {
            let mut pty = p.ty.clone();
            pty.ty =
                fn_cx
                    .prog
                    .resolved
                    .body_type(task.fn_id, &p.ty.ty, &task.type_args, p.span, diags);
            if p.ty.ty.contains_type_param()
                && let Some(space) = spaces.next()
            {
                pty.space = join_space(pty.space, *space);
            }
            if !is_polymorphic_template {
                let env = fn_cx.prog.resolved.type_env();
                if p.mode == ParamMode::Copy && matches!(pty.ty, Ty::MutSlice(_)) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                        p.span,
                        "cannot copy a mutable view",
                    ));
                }
                // A direct host Thread token is erased at the ABI. Allow the
                // copy parameter spelling without making capabilities Copy data.
                let thread_token = !sig.is_export_c
                    && !sig.is_kernel
                    && p.ty == SpacedTy::host(Ty::Cap(crate::types::CapPolicyId::THREAD));
                if p.mode == ParamMode::Copy
                    && !pty.ty.is_error()
                    && !env.is_copy(&pty.ty)
                    && !thread_token
                {
                    // Keep the ownership diagnostic and report the ABI violation
                    // here because type errors prevent the later ABI pass.
                    if sig.is_export_c {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0601_ABI_FORBIDDEN_TYPE,
                            p.span,
                            "unsupported C parameter type, space or mode",
                        ));
                    }
                    diags.push(Diagnostic::error(
                        ErrorCode::E0213_NOT_COPY,
                        p.span,
                        format!(
                            "`copy` parameter `{}` has non-Copy type `{}`",
                            p.name,
                            pty.ty.display_name(
                                &fn_cx.prog.resolved.structs,
                                &fn_cx.prog.resolved.enums
                            )
                        ),
                    ));
                }
            }
            let is_mut =
                p.mode == ParamMode::Inout || (p.mode == ParamMode::Sink && pty.ty.is_endpoint());
            let lid = fn_cx.add_local(p.name.clone(), pty, is_mut, Some(p.mode), p.span);
            let local = &mut fn_cx.locals[lid.0 as usize];
            if let Some(f) = declaration
                && p.refinement.is_some()
            {
                local.refinement = fn_cx
                    .prog
                    .resolved
                    .function_types(fn_cx.fn_id)
                    .refinement_inner(
                        &f.params[index].ty.base,
                        &local.ty,
                        diags,
                        0,
                        &sig.type_params,
                        &task.type_args,
                    );
            } else {
                local.refinement.clone_from(&p.refinement);
            }
            param_ids.push(lid);
        }

        let forbidden = (sig.is_export_c || sig.is_kernel) && !sig.requires.is_empty()
            || !sig.ensures.is_empty() && (sig.is_kernel || ret_ty.ty.is_never());
        let contracts = if forbidden {
            diags.push(Diagnostic::error(
                ErrorCode::E0704_CONTRACT_BOUNDARY_FORBIDDEN,
                sig.span,
                "contract forbidden on this function boundary",
            ));
            crate::hir::Contracts::default()
        } else {
            let spaces: Vec<_> = param_ids
                .iter()
                .map(|id| fn_cx.locals[id.0 as usize].ty.space)
                .collect();
            let mut params = sig.params.clone();
            for (param, id) in params.iter_mut().zip(&param_ids) {
                param.ty.ty.clone_from(&fn_cx.locals[id.0 as usize].ty.ty);
            }
            let context = crate::contracts::Context {
                locals: None,
                spaces: &spaces,
                module: fn_cx.prog.resolved,
                lookup: fn_cx.prog.resolved.function_types(task.fn_id),
                params: &params,
                public: sig.is_pub
                    || sig.is_export_c
                    || fn_cx.scope.self_impl.is_some_and(|i| i.trait_ref.is_some()),
                ret: &ret_ty,
                names: &sig.type_params,
                args: &task.type_args,
            };
            let mut contracts = context.lower(
                sig.return_refinement.as_deref(),
                &sig.requires,
                &sig.ensures,
                diags,
            );
            if let Some(e) = &sig.decreases {
                if let Some(t) = context.fn_measure(e) {
                    contracts.decreases = Some((t, e.span));
                } else {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                        e.span,
                        "expected an unsigned host let parameter or difference of two such places",
                    ));
                }
            }
            contracts
        };
        let body = fn_cx.check_block(body_ast, Some(&ret_ty.ty), diags);
        if !body.ty.ty.is_never() && !body.ty.ty.is_error() && !ret_ty.ty.is_error() {
            fn_cx.check_return(&body.ty.ty, body_ast.span, diags);
        }

        MonoFn {
            contracts,
            refinement: if let Some(ast) = declaration.and_then(|f| f.ret.as_ref())
                && sig.refinement.is_some()
            {
                fn_cx
                    .prog
                    .resolved
                    .function_types(fn_cx.fn_id)
                    .refinement_inner(
                        &ast.base,
                        &ret_ty,
                        diags,
                        0,
                        &sig.type_params,
                        &task.type_args,
                    )
            } else {
                sig.refinement.clone()
            },
            id: task.mono_id,
            trait_method: None,
            impl_package: None,
            defining_package: crate::PackageId::Root,
            origin_fn: task.fn_id,
            name: sig.name.clone(),
            is_pub: sig.is_pub,
            is_kernel: sig.is_kernel,
            is_export_c: sig.is_export_c,
            type_args: task.type_args.clone(),
            instantiation_chain: task.instantiation_chain.clone(),
            params: param_ids,
            ret: ret_ty,
            locals: fn_cx.locals,
            body,
            span: sig.span,
        }
    }
}

struct FnChecker<'a, 'b> {
    fn_id: FnId,
    ascription: Option<Span>,
    scope: &'a crate::resolve::Scope<'a>,
    is_kernel: bool,
    is_test: bool,
    prog: &'b mut ProgramChecker<'a>,
    type_params: &'a [String],
    type_args: &'b [Ty],
    instantiation_chain: &'b [Span],
    is_polymorphic_template: bool,
    ret_ty: SpacedTy,
    locals: Vec<LocalDef>,
    scopes: Vec<HashMap<String, LocalId>>,
    loop_depth: usize,
}

impl FnChecker<'_, '_> {
    fn check_return(&self, actual: &Ty, span: Span, diags: &mut DiagBag) {
        if self.is_test && !matches!(actual, Ty::Unit | Ty::Error | Ty::Never) {
            diags.push(Diagnostic::error(
                ErrorCode::E0224_TEST_SIGNATURE,
                span,
                "tests must return ()",
            ));
        } else {
            self.expect_type_eq(&self.ret_ty.ty, actual, span, diags);
        }
    }
    fn type_env(&self) -> TypeEnv<'_> {
        self.prog.resolved.type_env()
    }

    fn fmt_ty(&self, ty: &Ty) -> String {
        if let Ty::ProcHandle(k, id) = ty {
            return format!(
                "{k:?}[{}]",
                self.prog.resolved.policies.borrow().resolve(*id)
            );
        }
        if let Ty::NetHandle(k, id) = ty {
            return format!(
                "{k:?}[{}]",
                self.prog.resolved.policies.borrow().resolve(*id)
            );
        }
        if let Ty::MmapRo(id) = ty {
            return self
                .prog
                .resolved
                .policies
                .borrow()
                .resolve(*id)
                .to_string()
                .replacen("Fs[ReadOnly, ", "MmapRo[", 1);
        }
        if let Ty::FileHandle(id) = ty {
            return self
                .prog
                .resolved
                .policies
                .borrow()
                .resolve(*id)
                .to_string()
                .replacen("Fs", "FileHandle", 1);
        }
        if let Ty::Cap(id) = ty {
            return format!("cap {}", self.prog.resolved.policies.borrow().resolve(*id));
        }
        ty.display_name(&self.prog.resolved.structs, &self.prog.resolved.enums)
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    fn add_local(
        &mut self,
        name: String,
        ty: SpacedTy,
        is_mut: bool,
        param_mode: Option<ParamMode>,
        span: Span,
    ) -> LocalId {
        let id = LocalId(u32::try_from(self.locals.len()).expect("too many locals"));
        self.locals.push(LocalDef {
            gpu_shared: false,
            refinement: None,
            id,
            name: name.clone(),
            ty,
            is_mut,
            param_mode,
            span,
        });
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, id);
        }
        id
    }

    fn check_invariant_header(header: &HirExpr, diags: &mut DiagBag) {
        let mut invalid = false;
        header.visit(&mut |x| {
            invalid |= matches!(
                x.ty.space,
                MemorySpace::Enclave | MemorySpace::DmaShared | MemorySpace::Gpu
            );
        });
        if invalid {
            diags.push(Diagnostic::error(
                ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                header.span,
                "protected values cannot supply loop invariant facts",
            ));
        }
    }
    fn loop_clauses(
        &self,
        clauses: &[silex_ast::Expr],
        measure: bool,
        d: &mut DiagBag,
    ) -> Vec<(crate::hir::ContractTerm, Span)> {
        // Module constants have no values until the final pass.
        if self.prog.resolved.staging {
            return Vec::new();
        }
        let lookup = |name: &str| {
            self.lookup_local(name)
                .map(|id| &self.locals[id.0 as usize])
        };
        let cx = crate::contracts::Context {
            locals: Some(&lookup),
            module: self.prog.resolved,
            lookup: self.prog.resolved.function_types(self.fn_id),
            params: &[],
            spaces: &[],
            public: false,
            ret: &self.ret_ty,
            names: self.type_params,
            args: self.type_args,
        };
        clauses
            .iter()
            .filter_map(|e| {
                if self.is_kernel {
                    d.push(Diagnostic::error(
                        ErrorCode::E0704_CONTRACT_BOUNDARY_FORBIDDEN,
                        e.span,
                        "kernel cannot declare loop contracts",
                    ));
                } else if let Some(t) = if measure {
                    cx.measure(e)
                } else {
                    cx.invariant(e)
                } {
                    return Some((t, e.span));
                } else {
                    d.push(Diagnostic::error(
                        ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                        e.span,
                        if measure {
                            "expected an unsigned host measure x or hi - lo"
                        } else {
                            "expected a boolean invariant over accessible scalar places and lengths"
                        },
                    ));
                }
                None
            })
            .collect()
    }
    fn lookup_local(&self, name: &str) -> Option<LocalId> {
        for scope in self.scopes.iter().rev() {
            if let Some(&id) = scope.get(name) {
                return Some(id);
            }
        }
        None
    }

    fn resolve_local_type(
        &self,
        ast_ty: &silex_ast::SpacedType,
        allow_second_class: bool,
        ctx: &str,
        diags: &mut DiagBag,
    ) -> SpacedTy {
        let raw = self
            .prog
            .resolved
            .function_types(self.fn_id)
            .resolve_spaced_type(ast_ty, self.type_params, allow_second_class, ctx, diags);
        let sub = SpacedTy::new(
            self.prog
                .resolved
                .body_type(self.fn_id, &raw.ty, self.type_args, ast_ty.span, diags),
            raw.space,
        );
        check_numeric_type(
            &sub.ty,
            self.type_env().target_layout.triple,
            ast_ty.span,
            diags,
        );
        self.prog
            .resolved
            .nominal_bounds(&sub.ty, Some(self.fn_id), ast_ty.span, diags);
        if !allow_second_class && sub.ty.is_second_class(&self.type_env()) {
            diags.push(Diagnostic::error(
                ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                ast_ty.span,
                format!("second-class types are forbidden in {ctx}"),
            ));
        }
        if !self.is_polymorphic_template
            && self
                .prog
                .resolved
                .has_linear_array(&sub.ty, ast_ty.span, diags)
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0310_LINEAR_ARRAY_UNSUPPORTED,
                ast_ty.span,
                "arrays of linear types are forbidden in Silex v0.1",
            ));
        }
        sub
    }

    fn expect_type_eq(&self, expected: &Ty, actual: &Ty, span: Span, diags: &mut DiagBag) -> bool {
        if expected.is_error() || actual.is_error() || actual.is_never() {
            return true;
        }
        if expected == actual {
            return true;
        }
        diags.push(Diagnostic::error(
            if matches!(
                (expected, actual),
                (Ty::FileHandle(_), Ty::FileHandle(_)) | (Ty::MmapRo(_), Ty::MmapRo(_))
            ) {
                ErrorCode::E0510_FS_CAP_MISMATCH
            } else if matches!((expected, actual), (Ty::NetHandle(..), Ty::NetHandle(..))) {
                ErrorCode::E0511_NET_CAP_MISMATCH
            } else if matches!(expected, Ty::Cap(crate::types::CapPolicyId::ALLOC)) {
                ErrorCode::E0501_CAP_FORGE
            } else {
                ErrorCode::E0202_TYPE_MISMATCH
            },
            span,
            format!(
                "type mismatch: expected `{}`, found `{}`",
                self.fmt_ty(expected),
                self.fmt_ty(actual)
            ),
        ));
        false
    }

    fn check_block(
        &mut self,
        block: &Block,
        expected: Option<&Ty>,
        diags: &mut DiagBag,
    ) -> HirBlock {
        self.push_scope();
        let mut stmts = Vec::with_capacity(block.stmts.len());
        let mut diverged = false;
        for stmt in &block.stmts {
            let hstmt = self.check_stmt(stmt, diags);
            if matches!(
                hstmt.kind,
                HirStmtKind::Return(_) | HirStmtKind::Break | HirStmtKind::Continue
            ) {
                diverged = true;
            } else if let HirStmtKind::Expr(ref e) = hstmt.kind
                && e.ty.ty.is_never()
            {
                diverged = true;
            }
            stmts.push(hstmt);
        }

        let (tail, ty) = if let Some(tail_expr) = &block.tail {
            let hexpr = self.check_expr(tail_expr, expected, diags);
            let ty = if diverged {
                SpacedTy::never()
            } else {
                hexpr.ty.clone()
            };
            (Some(Box::new(hexpr)), ty)
        } else if diverged {
            (None, SpacedTy::never())
        } else {
            (None, SpacedTy::unit())
        };

        self.pop_scope();
        HirBlock {
            stmts,
            tail,
            ty,
            span: block.span,
        }
    }

    fn check_arena_init(ty: &Ty, e: &HirExpr, d: &mut DiagBag) {
        if matches!(ty, Ty::Arena { .. })
            && !matches!(
                e.kind,
                HirExprKind::Call {
                    callee: Callee::Intrinsic(IntrinsicKind::ArenaNew),
                    ..
                }
            )
        {
            d.push(Diagnostic::error(
                ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                e.span,
                "an arena requires direct Arena::new() initialization",
            ));
        }
    }
    fn check_initializer(
        &mut self,
        init: &Expr,
        annotated: Option<&SpacedTy>,
        diags: &mut DiagBag,
    ) -> HirExpr {
        let previous = self.ascription;
        self.ascription = annotated.map(|_| init.span);
        let mut init_hir = self.check_expr(init, annotated.map(|t| &t.ty), diags);
        if self.is_kernel
            && matches!(init_hir.ty.ty, Ty::Array { .. })
            && init_hir.ty.space == MemorySpace::Gpu
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0401_SPACE_MISMATCH,
                init.span,
                "shared storage cannot be rebound",
            ));
        }
        // Construct a new cell directly in the declared space.
        if annotated.is_some_and(|t| t.space == MemorySpace::Enclave)
            && init_hir.ty.space == MemorySpace::Host
            && matches!(
                init_hir.kind,
                HirExprKind::Call {
                    callee: Callee::Intrinsic(IntrinsicKind::AtomicNew(_)),
                    ..
                }
            )
        {
            init_hir.ty.space = MemorySpace::Enclave;
        }
        self.ascription = previous;
        init_hir
    }

    fn check_stmt(&mut self, stmt: &Stmt, diags: &mut DiagBag) -> HirStmt {
        let kind = match &stmt.kind {
            StmtKind::Let { pattern, ty, init } => {
                let annotated = ty
                    .as_ref()
                    .map(|t| self.resolve_local_type(t, true, "`let` bindings", diags));
                let init_hir = self.check_initializer(init, annotated.as_ref(), diags);
                let bind_ty = if let Some(ann) = annotated {
                    self.expect_type_eq(&ann.ty, &init_hir.ty.ty, init.span, diags);
                    ann
                } else {
                    init_hir.ty.clone()
                };
                let pat_hir = self.check_pattern(pattern, &bind_ty, diags);
                if let Some(ast) = ty {
                    let predicate = self
                        .prog
                        .resolved
                        .function_types(self.fn_id)
                        .refinement_inner(
                            &ast.base,
                            &bind_ty,
                            diags,
                            0,
                            self.type_params,
                            self.type_args,
                        );
                    if let Some(predicate) = predicate {
                        if let HirPatternKind::Binding(id) = pat_hir.kind {
                            self.locals[id.0 as usize].refinement = Some(predicate);
                        } else {
                            diags.push(Diagnostic::error(
                                ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                                pattern.span,
                                "refined let requires a named binding",
                            ));
                        }
                    }
                }
                HirStmtKind::Let {
                    pattern: pat_hir,
                    init: init_hir,
                }
            }
            StmtKind::Var { name, ty, init } => {
                if let Some(ast) = ty
                    && ast.space == Some(MemorySpace::GpuShared)
                {
                    let mut ty = self.resolve_local_type(ast, false, "shared storage", diags);
                    if !self.is_kernel
                        || self.scopes.len() != 2
                        || !matches!(&ty.ty,Ty::Array{elem,len} if *len>0 && matches!(**elem,Ty::Prim(_)))
                    {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0401_SPACE_MISMATCH,
                            name.span,
                            "shared storage requires a fixed primitive array at kernel top level",
                        ));
                    }
                    // The allocation has workgroup lifetime. Element values
                    // use the same kernel value domain as global loads.
                    ty.space = MemorySpace::Gpu;
                    let local = self.add_local(name.name.clone(), ty, true, None, name.span);
                    self.locals[local.0 as usize].gpu_shared = true;
                    return HirStmt {
                        span: stmt.span,
                        kind: HirStmtKind::Var {
                            local,
                            init: HirExpr {
                                kind: HirExprKind::Unit,
                                ty: SpacedTy::unit(),
                                span: init.span,
                            },
                        },
                    };
                }
                let annotated = ty
                    .as_ref()
                    .map(|t| self.resolve_local_type(t, true, "`var` locals", diags));
                let init_hir = self.check_initializer(init, annotated.as_ref(), diags);
                let bind_ty = if let Some(ann) = annotated {
                    self.expect_type_eq(&ann.ty, &init_hir.ty.ty, init.span, diags);
                    if ann.ty.is_second_class(&self.type_env())
                        && !ann.ty.is_scoped(&self.type_env())
                        && !matches!(ann.ty, Ty::Arena { .. })
                    {
                        let mut d = Diagnostic::error(
                            ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                            name.span,
                            "only arenas and scoped structs may use mutable second-class storage",
                        );
                        if matches!(ann.ty, Ty::Slice(_) | Ty::MutSlice(_)) {
                            d = d
                                .with_suggested_fix("Use `let` instead of `var` for a slice view.");
                        }
                        diags.push(d);
                    }
                    Self::check_arena_init(&ann.ty, &init_hir, diags);
                    ann
                } else {
                    if init_hir.ty.ty.is_second_class(&self.type_env())
                        && !init_hir.ty.ty.is_scoped(&self.type_env())
                    {
                        let mut d = Diagnostic::error(
                            ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                            name.span,
                            "this second-class type cannot use mutable local storage",
                        );
                        if matches!(init_hir.ty.ty, Ty::Slice(_) | Ty::MutSlice(_)) {
                            d = d
                                .with_suggested_fix("Use `let` instead of `var` for a slice view.");
                        }
                        diags.push(d);
                    }
                    init_hir.ty.clone()
                };
                let local = self.add_local(name.name.clone(), bind_ty, true, None, name.span);
                if let Some(ast) = ty {
                    self.locals[local.0 as usize].refinement = self
                        .prog
                        .resolved
                        .function_types(self.fn_id)
                        .refinement_inner(
                            &ast.base,
                            &self.locals[local.0 as usize].ty,
                            diags,
                            0,
                            self.type_params,
                            self.type_args,
                        );
                }
                HirStmtKind::Var {
                    local,
                    init: init_hir,
                }
            }
            StmtKind::Assign { target, value } => {
                let target_hir = self.check_expr(target, None, diags);
                if self.is_kernel && matches!(target_hir.ty.ty, Ty::Array { .. }) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0401_SPACE_MISMATCH,
                        target.span,
                        "shared arrays require element access",
                    ));
                }
                if target_hir.ty.ty.has_view(&self.type_env())
                    && let HirExprKind::Local(id) = target_hir.kind
                    && self
                        .scopes
                        .last()
                        .is_some_and(|scope| !scope.values().any(|v| *v == id))
                {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0207_BORROW_OUTLIVES_ROOT,
                        target.span,
                        "cannot transfer a view to an outer binding",
                    ));
                }
                self.check_mutable_place(target, &target_hir, true, diags);
                let value_hir = self.check_expr(value, Some(&target_hir.ty.ty), diags);
                self.expect_type_eq(&target_hir.ty.ty, &value_hir.ty.ty, value.span, diags);
                Self::check_arena_init(&target_hir.ty.ty, &value_hir, diags);
                HirStmtKind::Assign {
                    target: target_hir,
                    value: value_hir,
                }
            }
            StmtKind::Expr(e) => {
                let hexpr = self.check_expr(e, None, diags);
                HirStmtKind::Expr(hexpr)
            }
            StmtKind::Return(opt) => {
                let expected = self.ret_ty.ty.clone();
                if let Some(e) = opt {
                    let hexpr = self.check_expr(e, Some(&expected), diags);
                    self.check_return(&hexpr.ty.ty, e.span, diags);
                    HirStmtKind::Return(Some(hexpr))
                } else {
                    self.expect_type_eq(&expected, &Ty::Unit, stmt.span, diags);
                    HirStmtKind::Return(None)
                }
            }
            StmtKind::Break => {
                if self.loop_depth == 0 {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        stmt.span,
                        "`break` is only valid inside a loop",
                    ));
                }
                HirStmtKind::Break
            }
            StmtKind::Continue => {
                if self.loop_depth == 0 {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        stmt.span,
                        "`continue` is only valid inside a loop",
                    ));
                }
                HirStmtKind::Continue
            }
        };
        HirStmt {
            kind,
            span: stmt.span,
        }
    }

    fn check_mutable_place(
        &self,
        ast_expr: &Expr,
        hir_expr: &HirExpr,
        is_direct_assign: bool,
        diags: &mut DiagBag,
    ) {
        if hir_expr.ty.ty.is_error() {
            return;
        }
        if hir_expr.ty.ty.is_second_class(&self.type_env())
            && (is_direct_assign
                || (!hir_expr.ty.ty.is_scoped(&self.type_env())
                    && !matches!(hir_expr.ty.ty, Ty::MutSlice(_) | Ty::Arena { .. })))
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0206_SECOND_CLASS_ASSIGN,
                ast_expr.span,
                "cannot reassign a binding of second-class type",
            ));
            return;
        }
        match &hir_expr.kind {
            HirExprKind::Local(lid) => {
                let local = &self.locals[lid.0 as usize];
                if !local.is_mut && !matches!(local.ty.ty, Ty::MutSlice(_)) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0212_IMMUTABLE_ASSIGN,
                        ast_expr.span,
                        format!("cannot mutate immutable binding `{}`", local.name),
                    ));
                }
            }
            HirExprKind::Field { base, .. } => {
                self.check_place_root_mutable(base, ast_expr.span, diags);
            }
            HirExprKind::Index { base, .. } => {
                if matches!(base.ty.ty, Ty::MutSlice(_)) {
                    if !self.is_mutable_slice_base(base) {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0211_INVALID_PLACE,
                            ast_expr.span,
                            "mutable view requires a local backing place",
                        ));
                    }
                } else if matches!(base.ty.ty, Ty::Slice(_)) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0212_IMMUTABLE_ASSIGN,
                        ast_expr.span,
                        "cannot mutate elements through an immutable `Slice`",
                    ));
                } else {
                    self.check_place_root_mutable(base, ast_expr.span, diags);
                }
            }
            HirExprKind::Slice { is_mut: true, .. } if !is_direct_assign => {}
            HirExprKind::Error => {}
            _ => {
                diags.push(Diagnostic::error(
                    ErrorCode::E0211_INVALID_PLACE,
                    ast_expr.span,
                    "expression is not a valid mutable place",
                ));
            }
        }
    }

    fn check_place_root_mutable(&self, base: &HirExpr, span: Span, diags: &mut DiagBag) {
        match &base.kind {
            HirExprKind::Local(lid) => {
                let local = &self.locals[lid.0 as usize];
                if !local.is_mut {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0212_IMMUTABLE_ASSIGN,
                        span,
                        format!("cannot mutate through immutable binding `{}`", local.name),
                    ));
                }
            }
            HirExprKind::Field { base: inner, .. } => {
                self.check_place_root_mutable(inner, span, diags);
            }
            HirExprKind::Index { base: inner, .. } => {
                if matches!(inner.ty.ty, Ty::MutSlice(_)) {
                    if !self.is_mutable_slice_base(inner) {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0211_INVALID_PLACE,
                            span,
                            "mutable view requires a local backing place",
                        ));
                    }
                } else if matches!(inner.ty.ty, Ty::Slice(_)) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0212_IMMUTABLE_ASSIGN,
                        span,
                        "cannot mutate elements through an immutable `Slice`",
                    ));
                } else {
                    self.check_place_root_mutable(inner, span, diags);
                }
            }
            HirExprKind::Error => {}
            _ => {
                diags.push(Diagnostic::error(
                    ErrorCode::E0211_INVALID_PLACE,
                    span,
                    "expression is not a valid mutable place",
                ));
            }
        }
    }

    fn is_mutable_slice_base(&self, base: &HirExpr) -> bool {
        if matches!(base.ty.ty, Ty::Slice(_)) {
            return false;
        }
        match &base.kind {
            HirExprKind::Local(lid) => {
                let local = &self.locals[lid.0 as usize];
                local.is_mut || matches!(local.ty.ty, Ty::MutSlice(_))
            }
            HirExprKind::Field { base: inner, .. }
            | HirExprKind::Index { base: inner, .. }
            | HirExprKind::Slice {
                base: inner,
                is_mut: true,
                ..
            } => self.is_mutable_slice_base(inner),
            _ => false,
        }
    }

    fn check_expr(&mut self, expr: &Expr, expected: Option<&Ty>, diags: &mut DiagBag) -> HirExpr {
        let mut e = self.check_expr_inner(expr, expected, diags);
        if let Some(target @ Ty::Enum { id, args }) = expected
            && let Some((_, members)) = self.prog.resolved.dispatch_parts(target)
            && let Some(variant_idx) = members.iter().position(|t| t == &e.ty.ty)
        {
            let space = join_space(e.ty.space, self.type_env().inherent_space(target));
            e = HirExpr {
                span: e.span,
                ty: SpacedTy::new(target.clone(), space),
                kind: HirExprKind::EnumCtor {
                    kind: EnumCtorKind::User {
                        id: *id,
                        type_args: args.clone(),
                        variant_idx,
                    },
                    args: vec![e],
                },
            };
        }
        if matches!(
            e.kind,
            HirExprKind::StructLit { .. } | HirExprKind::EnumCtor { .. }
        ) && matches!(&e.ty.ty,Ty::Struct{args,..}|Ty::Enum{args,..} if !args.is_empty())
            && !self.is_polymorphic_template
        {
            self.prog.resolved.instances.reserve(
                &self.type_env(),
                None,
                std::slice::from_ref(&e.ty.ty),
                &[],
                e.span,
                diags,
            );
        }
        if matches!(e.ty.ty, Ty::Arena { .. })
            && !matches!(
                e.kind,
                HirExprKind::Local(_)
                    | HirExprKind::Call {
                        callee: Callee::Intrinsic(IntrinsicKind::ArenaNew),
                        ..
                    }
            )
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                e.span,
                "arena storage cannot be moved",
            ));
        }
        e
    }
    fn check_expr_inner(
        &mut self,
        expr: &Expr,
        expected: Option<&Ty>,
        diags: &mut DiagBag,
    ) -> HirExpr {
        match &expr.kind {
            ExprKind::Unit => HirExpr {
                kind: HirExprKind::Unit,
                ty: SpacedTy::unit(),
                span: expr.span,
            },
            ExprKind::Literal(lit) => self.check_literal(lit, expected, expr.span, diags),
            ExprKind::Ident(ident) => {
                if let Some(lid) = self.lookup_local(&ident.name) {
                    let ty = self.locals[lid.0 as usize].ty.clone();
                    return HirExpr {
                        kind: HirExprKind::Local(lid),
                        ty,
                        span: expr.span,
                    };
                }
                if let Some(&cid) = self.scope.const_map.get(&ident.name) {
                    let ty = self.prog.resolved.consts[cid.0 as usize].ty.clone();
                    return HirExpr {
                        kind: HirExprKind::Const(cid),
                        ty: SpacedTy::host(ty),
                        span: expr.span,
                    };
                }
                if let Some(bit) = [
                    "FS_OPEN_READ",
                    "FS_OPEN_WRITE",
                    "FS_OPEN_CREATE",
                    "FS_OPEN_EXCL",
                    "FS_OPEN_TRUNC",
                    "FS_OPEN_APPEND",
                ]
                .iter()
                .position(|n| *n == ident.name)
                {
                    return self.check_literal(
                        &Literal::Int {
                            value: 1 << bit,
                            negative: false,
                            suffix: Some(IntPrim::U32),
                        },
                        expected,
                        expr.span,
                        diags,
                    );
                }
                diags.push(Diagnostic::error(
                    ErrorCode::E0208_UNKNOWN_IDENT,
                    ident.span,
                    format!("unknown identifier `{}`", ident.name),
                ));
                HirExpr {
                    kind: HirExprKind::Error,
                    ty: SpacedTy::error(),
                    span: expr.span,
                }
            }
            ExprKind::EnumVariantPath {
                enum_name,
                variant,
                type_args,
            } => {
                if type_args.is_empty()
                    && (self.type_params.contains(&enum_name.name)
                        || enum_name.name == "Self" && !self.scope.enum_map.contains_key("Self")
                        || self.scope.struct_map.contains_key(&enum_name.name)
                        || self.scope.type_aliases.contains_key(&enum_name.name)
                        || self.scope.enum_map.get(&enum_name.name).is_some_and(|id| {
                            !self.prog.resolved.enums[id.0 as usize]
                                .variants
                                .iter()
                                .any(|v| v.name == variant.name)
                        }))
                {
                    if let Some(e) = self.prog.resolved.associated_expr(
                        self.prog.resolved.function_types(self.fn_id),
                        enum_name,
                        variant,
                        self.type_params,
                        self.type_args,
                        diags,
                    ) {
                        return e;
                    }
                    diags.push(Diagnostic::error(
                        ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH,
                        expr.span,
                        "missing or ambiguous associated constant",
                    ));
                    return HirExpr {
                        kind: HirExprKind::Error,
                        ty: SpacedTy::error(),
                        span: expr.span,
                    };
                }
                let explicit = self.explicit_aggregate_type(enum_name, type_args, diags);
                self.check_enum_ctor(
                    enum_name,
                    variant,
                    &[],
                    explicit.as_ref().or(expected),
                    expr.span,
                    diags,
                )
            }
            ExprKind::ArrayRepeat { value, len } => {
                let elem_exp = match expected {
                    Some(Ty::ProjectedArray { elem, .. } | Ty::Array { elem, .. }) => {
                        Some(elem.as_ref())
                    }
                    _ => None,
                };
                let val_hir = self.check_expr(value, elem_exp, diags);
                if !self.is_polymorphic_template
                    && self.type_env().forbidden_array_element(&val_hir.ty.ty)
                {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0310_LINEAR_ARRAY_UNSUPPORTED,
                        expr.span,
                        "arrays of linear types are forbidden in Silex v0.1",
                    ));
                }
                if val_hir.ty.ty.is_second_class(&self.type_env()) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                        expr.span,
                        "second-class types are forbidden in arrays",
                    ));
                }
                let arr_ty = self.prog.resolved.array_type(
                    self.prog.resolved.function_types(self.fn_id),
                    len,
                    self.type_params,
                    val_hir.ty.ty.clone(),
                    diags,
                );
                let arr_ty = match arr_ty {
                    Ty::ProjectedArray { .. } => self.prog.resolved.body_type(
                        self.fn_id,
                        &arr_ty,
                        self.type_args,
                        expr.span,
                        diags,
                    ),
                    other => other,
                };
                let len = match &arr_ty {
                    Ty::Array { len, .. } => len,
                    _ => &0,
                };
                let space = val_hir.ty.space;
                HirExpr {
                    kind: HirExprKind::ArrayRepeat {
                        value: Box::new(val_hir),
                        len: *len,
                    },
                    ty: SpacedTy::new(arr_ty, space),
                    span: expr.span,
                }
            }
            ExprKind::ArrayLit(elems) => {
                let elem_exp = match expected {
                    Some(Ty::Array { elem, .. } | Ty::ProjectedArray { elem, .. }) => {
                        Some(elem.as_ref())
                    }
                    _ => None,
                };
                if elems.is_empty() {
                    let elem_ty = elem_exp.cloned().unwrap_or_else(|| {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0202_TYPE_MISMATCH,
                            expr.span,
                            "cannot infer element type of empty array literal",
                        ));
                        Ty::Error
                    });
                    if self.type_env().forbidden_array_element(&elem_ty) {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0310_LINEAR_ARRAY_UNSUPPORTED,
                            expr.span,
                            "arrays of linear types are forbidden",
                        ));
                    }
                    return HirExpr {
                        kind: HirExprKind::ArrayLit(Vec::new()),
                        ty: SpacedTy::host(Ty::Array {
                            elem: Box::new(elem_ty),
                            len: 0,
                        }),
                        span: expr.span,
                    };
                }
                let mut hir_elems = Vec::with_capacity(elems.len());
                let first = self.check_expr(&elems[0], elem_exp, diags);
                let elem_ty = first.ty.ty.clone();
                let mut space = first.ty.space;
                hir_elems.push(first);
                for el in &elems[1..] {
                    let hel = self.check_expr(el, Some(&elem_ty), diags);
                    self.expect_type_eq(&elem_ty, &hel.ty.ty, el.span, diags);
                    space = join_space(space, hel.ty.space);
                    hir_elems.push(hel);
                }
                if !self.is_polymorphic_template
                    && self.type_env().forbidden_array_element(&elem_ty)
                {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0310_LINEAR_ARRAY_UNSUPPORTED,
                        expr.span,
                        "arrays of linear types are forbidden in Silex v0.1",
                    ));
                }
                if elem_ty.is_second_class(&self.type_env()) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                        expr.span,
                        "second-class array element",
                    ));
                }
                let len = elems.len() as u64;
                HirExpr {
                    kind: HirExprKind::ArrayLit(hir_elems),
                    ty: SpacedTy::new(
                        Ty::Array {
                            elem: Box::new(elem_ty),
                            len,
                        },
                        space,
                    ),
                    span: expr.span,
                }
            }
            ExprKind::StructLit {
                name,
                fields,
                type_args,
            } => {
                let explicit = self.explicit_aggregate_type(name, type_args, diags);
                self.check_struct_lit(
                    name,
                    fields,
                    explicit.as_ref().or(expected),
                    expr.span,
                    diags,
                )
            }
            ExprKind::Unary { op, operand } => {
                let op_hir = self.check_expr(operand, expected, diags);
                match op {
                    UnOp::Not => {
                        if !op_hir.ty.ty.is_bool()
                            && !op_hir.ty.ty.is_int()
                            && !op_hir.ty.ty.is_error()
                        {
                            diags.push(Diagnostic::error(
                                ErrorCode::E0202_TYPE_MISMATCH,
                                operand.span,
                                format!(
                                    "`!` requires `bool` or integer operand, found `{}`",
                                    self.fmt_ty(&op_hir.ty.ty)
                                ),
                            ));
                        }
                    }
                    UnOp::Neg => {
                        if !op_hir.ty.ty.arithmetic_float()
                            && !op_hir.ty.ty.is_signed_int()
                            && !op_hir.ty.ty.is_error()
                        {
                            diags.push(Diagnostic::error(
                                ErrorCode::E0202_TYPE_MISMATCH,
                                operand.span,
                                format!(
                                    "unary `-` is only defined on signed integers, found `{}`",
                                    self.fmt_ty(&op_hir.ty.ty)
                                ),
                            ));
                        }
                    }
                }
                let ty = op_hir.ty.clone();
                HirExpr {
                    kind: HirExprKind::Unary {
                        op: *op,
                        operand: Box::new(op_hir),
                    },
                    ty,
                    span: expr.span,
                }
            }
            ExprKind::Sink(inner) => {
                let inner_hir = self.check_expr(inner, None, diags);
                if !matches!(
                    inner_hir.kind,
                    HirExprKind::Local(_)
                        | HirExprKind::Field { .. }
                        | HirExprKind::Index { .. }
                        | HirExprKind::Error
                ) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0211_INVALID_PLACE,
                        inner.span,
                        "`sink` requires a place expression",
                    ));
                }
                let ty = inner_hir.ty.clone();
                HirExpr {
                    kind: HirExprKind::Sink(Box::new(inner_hir)),
                    ty,
                    span: expr.span,
                }
            }
            ExprKind::Binary { op, lhs, rhs } => {
                self.check_binary(*op, lhs, rhs, expected, expr.span, diags)
            }
            ExprKind::Call {
                callee,
                args,
                type_args,
            } => self.check_call(callee, args, type_args, expected, expr.span, diags),
            ExprKind::Field { base, field, .. } => self.check_field(base, field, expr.span, diags),
            ExprKind::Index { base, index } => self.check_index(base, index, expr.span, diags),
            ExprKind::Slice { base, start, end } => self.check_slice(
                base,
                start.as_deref(),
                end.as_deref(),
                expected,
                expr.span,
                diags,
            ),
            ExprKind::Forall { .. } | ExprKind::Old(_) => {
                diags.push(Diagnostic::error(
                    ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                    expr.span,
                    "invalid contract expression in executable code",
                ));
                HirExpr {
                    kind: HirExprKind::Error,
                    ty: SpacedTy::error(),
                    span: expr.span,
                }
            }
            ExprKind::Try(inner) => {
                let sig = &self.prog.resolved.fn_sigs[self.fn_id.0 as usize];
                if sig.return_refinement.is_some() {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0704_CONTRACT_BOUNDARY_FORBIDDEN,
                        expr.span,
                        "use explicit returns with postconditions",
                    ));
                }
                self.check_try(inner, expected, expr.span, diags)
            }
            ExprKind::Cast {
                expr: inner,
                target,
            } => {
                let inner_hir = self.check_expr(inner, None, diags);
                let ok = matches!(
                    (&inner_hir.ty.ty, target),
                    (Ty::Error, _)
                        | (
                            Ty::Prim(PrimType::Int(_) | PrimType::Bool),
                            PrimType::Int(_)
                        )
                );
                if !ok {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        expr.span,
                        format!(
                            "cannot cast `{}` to `{}`",
                            self.fmt_ty(&inner_hir.ty.ty),
                            target.as_str()
                        ),
                    ));
                }
                let space = inner_hir.ty.space;
                HirExpr {
                    kind: HirExprKind::Cast {
                        expr: Box::new(inner_hir),
                        target: *target,
                    },
                    ty: SpacedTy::new(Ty::Prim(*target), space),
                    span: expr.span,
                }
            }
            ExprKind::Block(b) => {
                let hb = self.check_block(b, expected, diags);
                let ty = hb.ty.clone();
                HirExpr {
                    kind: HirExprKind::Block(hb),
                    ty,
                    span: expr.span,
                }
            }
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => self.check_if(
                cond,
                then_block,
                else_branch.as_ref(),
                expected,
                expr.span,
                diags,
            ),
            ExprKind::Match { scrutinee, arms } => {
                self.check_match(scrutinee, arms, expected, expr.span, diags)
            }
            ExprKind::While {
                decreases,
                cond,
                invariants,
                body,
            } => {
                let decreases = decreases.as_deref().and_then(|e| {
                    self.loop_clauses(std::slice::from_ref(e), true, diags)
                        .pop()
                });
                let invariants = self.loop_clauses(invariants, false, diags);
                let cond_hir = self.check_expr(cond, Some(&Ty::Prim(PrimType::Bool)), diags);
                if !invariants.is_empty() || decreases.is_some() {
                    Self::check_invariant_header(&cond_hir, diags);
                }
                self.expect_type_eq(&Ty::Prim(PrimType::Bool), &cond_hir.ty.ty, cond.span, diags);
                self.loop_depth += 1;
                let body_hir = self.check_block(body, Some(&Ty::Unit), diags);
                self.loop_depth -= 1;
                if !body_hir.ty.ty.is_never() {
                    self.expect_type_eq(&Ty::Unit, &body_hir.ty.ty, body.span, diags);
                }
                HirExpr {
                    kind: HirExprKind::While {
                        decreases,
                        invariants,
                        cond: Box::new(cond_hir),
                        body: body_hir,
                    },
                    ty: SpacedTy::unit(),
                    span: expr.span,
                }
            }
            ExprKind::Loop { body } => {
                self.loop_depth += 1;
                let body_hir = self.check_block(body, Some(&Ty::Unit), diags);
                self.loop_depth -= 1;
                if !body_hir.ty.ty.is_never() {
                    self.expect_type_eq(&Ty::Unit, &body_hir.ty.ty, body.span, diags);
                }
                let has_break = block_contains_break(&body_hir);
                let ty = if has_break {
                    SpacedTy::unit()
                } else {
                    SpacedTy::never()
                };
                HirExpr {
                    kind: HirExprKind::Loop { body: body_hir },
                    ty,
                    span: expr.span,
                }
            }
            ExprKind::ForRange {
                invariants,
                binding,
                start,
                end,
                body,
            } => {
                let usize_ty = Ty::Prim(PrimType::Int(IntPrim::Usize));
                let start_hir = self.check_expr(start, Some(&usize_ty), diags);
                let idx_ty = if start_hir.ty.ty.is_int() {
                    start_hir.ty.ty.clone()
                } else {
                    if !start_hir.ty.ty.is_error() {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0202_TYPE_MISMATCH,
                            start.span,
                            format!(
                                "`for` range start must be an integer, found `{}`",
                                self.fmt_ty(&start_hir.ty.ty)
                            ),
                        ));
                    }
                    usize_ty
                };
                let end_hir = self.check_expr(end, Some(&idx_ty), diags);
                self.expect_type_eq(&idx_ty, &end_hir.ty.ty, end.span, diags);
                if !invariants.is_empty() {
                    Self::check_invariant_header(&start_hir, diags);
                    Self::check_invariant_header(&end_hir, diags);
                }
                let idx_space = join_space(start_hir.ty.space, end_hir.ty.space);
                self.push_scope();
                let local = self.add_local(
                    binding.name.clone(),
                    SpacedTy::new(idx_ty, idx_space),
                    false,
                    None,
                    binding.span,
                );
                let invariants = self.loop_clauses(invariants, false, diags);
                self.loop_depth += 1;
                let body_hir = self.check_block(body, Some(&Ty::Unit), diags);
                self.loop_depth -= 1;
                self.pop_scope();
                if !body_hir.ty.ty.is_never() {
                    self.expect_type_eq(&Ty::Unit, &body_hir.ty.ty, body.span, diags);
                }
                HirExpr {
                    kind: HirExprKind::ForRange {
                        invariants,
                        binding: local,
                        start: Box::new(start_hir),
                        end: Box::new(end_hir),
                        body: body_hir,
                    },
                    ty: SpacedTy::unit(),
                    span: expr.span,
                }
            }
        }
    }

    fn check_literal(
        &self,
        lit: &Literal,
        expected: Option<&Ty>,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        match lit {
            Literal::Bool(b) => HirExpr {
                kind: HirExprKind::BoolLit(*b),
                ty: SpacedTy::host(Ty::Prim(PrimType::Bool)),
                span,
            },
            Literal::Byte(b) => HirExpr {
                kind: HirExprKind::ByteLit(*b),
                ty: SpacedTy::host(Ty::Prim(PrimType::Int(IntPrim::U8))),
                span,
            },
            Literal::StaticStr(bytes) => HirExpr {
                kind: HirExprKind::ByteStrLit(bytes.clone()),
                ty: SpacedTy::host(Ty::Slice(Box::new(Ty::Prim(PrimType::Int(IntPrim::U8))))),
                span,
            },
            Literal::ByteStr(bytes) => {
                let len = bytes.len() as u64;
                HirExpr {
                    kind: HirExprKind::ByteStrLit(bytes.clone()),
                    ty: SpacedTy::host(Ty::Array {
                        elem: Box::new(Ty::Prim(PrimType::Int(IntPrim::U8))),
                        len,
                    }),
                    span,
                }
            }
            Literal::Int {
                value,
                negative,
                suffix,
            } => {
                let int_ty = if let Some(suf) = suffix {
                    *suf
                } else if let Some(exp_int) = expected.and_then(Ty::as_int) {
                    exp_int
                } else {
                    IntPrim::I32
                };
                if !int_literal_fits(*value, *negative, int_ty, self.type_env().target_layout) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        span,
                        format!("integer literal out of range for `{}`", int_ty.as_str()),
                    ));
                }
                HirExpr {
                    kind: HirExprKind::IntLit {
                        ty: int_ty,
                        value: *value,
                        negative: *negative,
                    },
                    ty: SpacedTy::host(Ty::Prim(PrimType::Int(int_ty))),
                    span,
                }
            }
        }
    }

    fn explicit_aggregate_type(
        &self,
        name: &silex_ast::Ident,
        args: &[silex_ast::BaseType],
        diags: &mut DiagBag,
    ) -> Option<Ty> {
        if args.is_empty() {
            return self.scope.bindings.get(&name.name).map(|t| {
                self.prog
                    .resolved
                    .body_type(self.fn_id, t, self.type_args, name.span, diags)
            });
        }
        let ty = silex_ast::BaseType {
            kind: silex_ast::BaseTypeKind::Named {
                name: name.clone(),
                args: args.to_vec(),
            },
            span: name.span,
        };
        let raw = self
            .prog
            .resolved
            .function_types(self.fn_id)
            .resolve_base_type(&ty, self.type_params, false, diags);
        let ty = self
            .prog
            .resolved
            .body_type(self.fn_id, &raw, self.type_args, name.span, diags);
        check_numeric_type(&ty, self.type_env().target_layout.triple, name.span, diags);
        Some(ty)
    }

    fn check_struct_lit(
        &mut self,
        name: &silex_ast::Ident,
        fields: &[silex_ast::StructFieldInit],
        expected: Option<&Ty>,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        let Some(&sid) = self.scope.struct_map.get(&name.name) else {
            diags.push(Diagnostic::error(
                ErrorCode::E0208_UNKNOWN_IDENT,
                name.span,
                format!("unknown struct `{}`", name.name),
            ));
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        };
        let sdef = self.prog.resolved.structs[sid.0 as usize].clone();
        let mut inferred: Vec<Option<Ty>> = vec![None; sdef.type_params.len()];
        if let Some(Ty::Struct { id, args }) = expected
            && *id == sid
            && args.len() == inferred.len()
        {
            for (slot, a) in inferred.iter_mut().zip(args.iter()) {
                *slot = Some(a.clone());
            }
        }

        let mut provided: HashMap<String, (Span, &Expr)> = HashMap::new();
        for f in fields {
            if provided
                .insert(f.name.name.clone(), (f.span, &f.value))
                .is_some()
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    f.name.span,
                    format!(
                        "duplicate field `{}` in struct literal `{}`",
                        f.name.name, sdef.name
                    ),
                ));
            }
        }

        // Check for unknown fields and visibility (E0308).
        for (fname, (fspan, _)) in &provided {
            let Some(fdef) = sdef.fields.iter().find(|df| &df.name == fname) else {
                diags.push(Diagnostic::error(
                    ErrorCode::E0208_UNKNOWN_IDENT,
                    *fspan,
                    format!("struct `{}` has no field `{fname}`", sdef.name),
                ));
                continue;
            };
            if !fdef.is_pub && sdef.module_path != self.scope.module_path {
                diags.push(Diagnostic::error(
                    ErrorCode::E0308_PRIVATE_FIELD,
                    *fspan,
                    format!("field `{fname}` of struct `{}` is private", sdef.name),
                ));
            }
        }

        let mut ordered_exprs = Vec::with_capacity(sdef.fields.len());
        let mut space = MemorySpace::Host;
        for fdef in &sdef.fields {
            let Some((_, val_expr)) = provided.get(&fdef.name) else {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    format!(
                        "missing field `{}` in struct literal `{}`",
                        fdef.name, sdef.name
                    ),
                ));
                ordered_exprs.push(HirExpr {
                    kind: HirExprKind::Error,
                    ty: SpacedTy::error(),
                    span,
                });
                continue;
            };
            let current_args: Vec<Ty> = inferred
                .iter()
                .enumerate()
                .map(|(i, opt)| {
                    opt.clone()
                        .unwrap_or_else(|| Ty::TypeParam(u32::try_from(i).unwrap_or(u32::MAX)))
                })
                .collect();
            let field_pat_ty = fdef.ty.ty.substitute(&current_args);
            let exp_opt = (!field_pat_ty.contains_type_param()).then_some(&field_pat_ty);
            let val_hir = self.check_expr(val_expr, exp_opt, diags);
            if !unify_type_params(&fdef.ty.ty, &val_hir.ty.ty, &mut inferred) {
                self.expect_type_eq(&field_pat_ty, &val_hir.ty.ty, val_expr.span, diags);
            }
            space = join_space(space, join_space(fdef.ty.space, val_hir.ty.space));
            ordered_exprs.push(val_hir);
        }

        let mut final_args = Vec::with_capacity(sdef.type_params.len());
        for (i, slot) in inferred.into_iter().enumerate() {
            if let Some(ty) = slot {
                check_numeric_type(&ty, self.type_env().target_layout.triple, span, diags);
                if ty.is_second_class(&self.type_env()) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                        span,
                        "second-class types are forbidden as generic type arguments",
                    ));
                }
                final_args.push(ty);
            } else {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    format!(
                        "cannot infer type argument `{}` for struct `{}`",
                        sdef.type_params[i], sdef.name
                    ),
                ));
                final_args.push(Ty::Error);
            }
        }

        // The internal pair uses two substitution slots for layout. They
        // represent a single public brand, even in an inferred literal.
        if sdef.name == "PipePair"
            && !matches!(final_args.as_slice(),[
            Ty::ProcHandle(silex_ast::ProcHandle::PipeRead,a),
            Ty::ProcHandle(silex_ast::ProcHandle::PipeWrite,b)] if a==b)
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0202_TYPE_MISMATCH,
                span,
                "PipePair requires read and write handles of the same process policy",
            ));
        }
        self.prog.resolved.nominal_bounds(
            &Ty::Struct {
                id: sid,
                args: final_args.clone(),
            },
            Some(self.fn_id),
            span,
            diags,
        );
        // Re-check any field whose expected type wasn't fully known before unification.
        for (fdef, fexpr) in sdef.fields.iter().zip(ordered_exprs.iter()) {
            let concrete =
                self.prog
                    .resolved
                    .body_type(self.fn_id, &fdef.ty.ty, &final_args, span, diags);
            self.expect_type_eq(&concrete, &fexpr.ty.ty, fexpr.span, diags);
        }

        HirExpr {
            kind: HirExprKind::StructLit {
                id: sid,
                type_args: final_args.clone(),
                fields: ordered_exprs,
            },
            ty: SpacedTy::new(
                Ty::Struct {
                    id: sid,
                    args: final_args,
                },
                space,
            ),
            span,
        }
    }

    fn check_enum_ctor(
        &mut self,
        enum_name: &silex_ast::Ident,
        variant: &silex_ast::Ident,
        args: &[CallArg],
        expected: Option<&Ty>,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        // Built-in Option::Some / Option::None
        if enum_name.name == "Option" {
            let exp_inner = match expected {
                Some(Ty::Option(t)) => Some(t.as_ref()),
                _ => None,
            };
            match variant.name.as_str() {
                "None" => {
                    if !args.is_empty() {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0215_ARG_COUNT_MISMATCH,
                            span,
                            "`Option::None` takes 0 arguments",
                        ));
                    }
                    let inner = exp_inner.cloned().unwrap_or_else(|| {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0202_TYPE_MISMATCH,
                            span,
                            "cannot infer type parameter `T` for `Option::None`",
                        ));
                        Ty::Error
                    });
                    return HirExpr {
                        kind: HirExprKind::EnumCtor {
                            kind: EnumCtorKind::OptionNone(inner.clone()),
                            args: Vec::new(),
                        },
                        ty: SpacedTy::host(Ty::Option(Box::new(inner))),
                        span,
                    };
                }
                "Some" => {
                    if args.len() != 1 {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0215_ARG_COUNT_MISMATCH,
                            span,
                            format!("`Option::Some` expects 1 argument, found {}", args.len()),
                        ));
                        return HirExpr {
                            kind: HirExprKind::Error,
                            ty: SpacedTy::error(),
                            span,
                        };
                    }
                    if args[0].is_inout {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                            args[0].span,
                            "enum constructors do not accept `inout` arguments",
                        ));
                    }
                    let val = self.check_expr(&args[0].expr, exp_inner, diags);
                    if let Some(exp_t) = exp_inner {
                        self.expect_type_eq(exp_t, &val.ty.ty, args[0].span, diags);
                    }
                    if val.dma_descriptor() {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0414_DMA_DIRECT_ACCESS,
                            args[0].span,
                            "DMA windows cannot be stored in Option",
                        ));
                    } else if val.ty.ty.is_second_class(&self.type_env()) {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                            args[0].span,
                            "second-class types are forbidden inside `Option[T]`",
                        ));
                    }
                    let inner = val.ty.ty.clone();
                    let space = val.ty.space;
                    return HirExpr {
                        kind: HirExprKind::EnumCtor {
                            kind: EnumCtorKind::OptionSome(inner.clone()),
                            args: vec![val],
                        },
                        ty: SpacedTy::new(Ty::Option(Box::new(inner)), space),
                        span,
                    };
                }
                _ => {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0208_UNKNOWN_IDENT,
                        variant.span,
                        format!("`Option` has no variant `{}`", variant.name),
                    ));
                    return HirExpr {
                        kind: HirExprKind::Error,
                        ty: SpacedTy::error(),
                        span,
                    };
                }
            }
        }

        // Built-in Result::Ok / Result::Err
        if enum_name.name == "Result" {
            let (exp_ok, exp_err) = match expected {
                Some(Ty::Result { ok, err }) => (Some(ok.as_ref()), Some(err.as_ref())),
                _ => (None, None),
            };
            match variant.name.as_str() {
                "Ok" => {
                    if args.len() != 1 {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0215_ARG_COUNT_MISMATCH,
                            span,
                            format!("`Result::Ok` expects 1 argument, found {}", args.len()),
                        ));
                        return HirExpr {
                            kind: HirExprKind::Error,
                            ty: SpacedTy::error(),
                            span,
                        };
                    }
                    if args[0].is_inout {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                            args[0].span,
                            "enum constructors do not accept `inout` arguments",
                        ));
                    }
                    let val = self.check_expr(&args[0].expr, exp_ok, diags);
                    if let Some(eo) = exp_ok {
                        self.expect_type_eq(eo, &val.ty.ty, args[0].span, diags);
                    }
                    let ok = val.ty.ty.clone();
                    let err = exp_err.cloned().unwrap_or_else(|| {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0202_TYPE_MISMATCH,
                            span,
                            "cannot infer error type `E` for `Result::Ok`",
                        ));
                        Ty::Error
                    });
                    if ok.is_second_class(&self.type_env()) {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                            args[0].span,
                            "second-class types are forbidden inside `Result[T, E]`",
                        ));
                    }
                    let space = val.ty.space;
                    return HirExpr {
                        kind: HirExprKind::EnumCtor {
                            kind: EnumCtorKind::ResultOk {
                                ok: ok.clone(),
                                err: err.clone(),
                            },
                            args: vec![val],
                        },
                        ty: SpacedTy::new(
                            Ty::Result {
                                ok: Box::new(ok),
                                err: Box::new(err),
                            },
                            space,
                        ),
                        span,
                    };
                }
                "Err" => {
                    if args.len() != 1 {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0215_ARG_COUNT_MISMATCH,
                            span,
                            format!("`Result::Err` expects 1 argument, found {}", args.len()),
                        ));
                        return HirExpr {
                            kind: HirExprKind::Error,
                            ty: SpacedTy::error(),
                            span,
                        };
                    }
                    if args[0].is_inout {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                            args[0].span,
                            "enum constructors do not accept `inout` arguments",
                        ));
                    }
                    let val = self.check_expr(&args[0].expr, exp_err, diags);
                    if let Some(ee) = exp_err {
                        self.expect_type_eq(ee, &val.ty.ty, args[0].span, diags);
                    }
                    let err = val.ty.ty.clone();
                    let ok = exp_ok.cloned().unwrap_or_else(|| {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0202_TYPE_MISMATCH,
                            span,
                            "cannot infer ok type `T` for `Result::Err`",
                        ));
                        Ty::Error
                    });
                    if err.is_second_class(&self.type_env()) {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                            args[0].span,
                            "second-class types are forbidden inside `Result[T, E]`",
                        ));
                    }
                    let space = val.ty.space;
                    return HirExpr {
                        kind: HirExprKind::EnumCtor {
                            kind: EnumCtorKind::ResultErr {
                                ok: ok.clone(),
                                err: err.clone(),
                            },
                            args: vec![val],
                        },
                        ty: SpacedTy::new(
                            Ty::Result {
                                ok: Box::new(ok),
                                err: Box::new(err),
                            },
                            space,
                        ),
                        span,
                    };
                }
                _ => {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0208_UNKNOWN_IDENT,
                        variant.span,
                        format!("`Result` has no variant `{}`", variant.name),
                    ));
                    return HirExpr {
                        kind: HirExprKind::Error,
                        ty: SpacedTy::error(),
                        span,
                    };
                }
            }
        }

        // User-defined enum
        let Some(&eid) = self.scope.enum_map.get(&enum_name.name) else {
            diags.push(Diagnostic::error(
                ErrorCode::E0208_UNKNOWN_IDENT,
                enum_name.span,
                format!("unknown enum `{}`", enum_name.name),
            ));
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        };
        let edef = self.prog.resolved.enums[eid.0 as usize].clone();
        let Some((vidx, vdef)) = edef
            .variants
            .iter()
            .enumerate()
            .find(|(_, v)| v.name == variant.name)
        else {
            diags.push(Diagnostic::error(
                ErrorCode::E0208_UNKNOWN_IDENT,
                variant.span,
                format!("enum `{}` has no variant `{}`", edef.name, variant.name),
            ));
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        };

        if args.len() != vdef.fields.len() {
            diags.push(Diagnostic::error(
                ErrorCode::E0215_ARG_COUNT_MISMATCH,
                span,
                format!(
                    "variant `{}::{}` expects {} argument(s), found {}",
                    edef.name,
                    vdef.name,
                    vdef.fields.len(),
                    args.len()
                ),
            ));
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        }

        let mut inferred: Vec<Option<Ty>> = vec![None; edef.type_params.len()];
        if let Some(Ty::Enum { id, args: eargs }) = expected
            && *id == eid
            && eargs.len() == inferred.len()
        {
            for (slot, a) in inferred.iter_mut().zip(eargs.iter()) {
                *slot = Some(a.clone());
            }
        }

        let mut hir_args = Vec::with_capacity(args.len());
        let mut space = MemorySpace::Host;
        for (arg, fty) in args.iter().zip(vdef.fields.iter()) {
            if arg.is_inout {
                diags.push(Diagnostic::error(
                    ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                    arg.span,
                    "enum constructors do not accept `inout` arguments",
                ));
            }
            let current: Vec<Ty> = inferred
                .iter()
                .enumerate()
                .map(|(i, o)| {
                    o.clone()
                        .unwrap_or_else(|| Ty::TypeParam(u32::try_from(i).unwrap_or(u32::MAX)))
                })
                .collect();
            let sub = fty.substitute(&current);
            let exp_opt = (!sub.contains_type_param()).then_some(&sub);
            let a_hir = self.check_expr(&arg.expr, exp_opt, diags);
            if !unify_type_params(fty, &a_hir.ty.ty, &mut inferred) {
                self.expect_type_eq(&sub, &a_hir.ty.ty, arg.span, diags);
            }
            space = join_space(space, a_hir.ty.space);
            hir_args.push(a_hir);
        }

        let mut final_args = Vec::with_capacity(edef.type_params.len());
        for (i, slot) in inferred.into_iter().enumerate() {
            if let Some(ty) = slot {
                check_numeric_type(&ty, self.type_env().target_layout.triple, span, diags);
                if ty.is_second_class(&self.type_env()) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                        span,
                        "second-class types are forbidden as generic type arguments",
                    ));
                }
                final_args.push(ty);
            } else {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    format!(
                        "cannot infer type argument `{}` for enum `{}`",
                        edef.type_params[i], edef.name
                    ),
                ));
                final_args.push(Ty::Error);
            }
        }

        self.prog.resolved.nominal_bounds(
            &Ty::Enum {
                id: eid,
                args: final_args.clone(),
            },
            Some(self.fn_id),
            span,
            diags,
        );
        for (fty, a_hir) in vdef.fields.iter().zip(hir_args.iter()) {
            let concrete = self
                .prog
                .resolved
                .body_type(self.fn_id, fty, &final_args, span, diags);
            self.expect_type_eq(&concrete, &a_hir.ty.ty, a_hir.span, diags);
        }

        HirExpr {
            kind: HirExprKind::EnumCtor {
                kind: EnumCtorKind::User {
                    id: eid,
                    type_args: final_args.clone(),
                    variant_idx: vidx,
                },
                args: hir_args,
            },
            ty: SpacedTy::new(
                Ty::Enum {
                    id: eid,
                    args: final_args,
                },
                space,
            ),
            span,
        }
    }

    fn check_binary(
        &mut self,
        op: BinOp,
        lhs: &Expr,
        rhs: &Expr,
        expected: Option<&Ty>,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        match op {
            BinOp::And | BinOp::Or => {
                let bool_ty = Ty::Prim(PrimType::Bool);
                let l = self.check_expr(lhs, Some(&bool_ty), diags);
                let r = self.check_expr(rhs, Some(&bool_ty), diags);
                self.expect_type_eq(&bool_ty, &l.ty.ty, lhs.span, diags);
                self.expect_type_eq(&bool_ty, &r.ty.ty, rhs.span, diags);
                let space = join_space(l.ty.space, r.ty.space);
                HirExpr {
                    kind: HirExprKind::Binary {
                        op,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                    },
                    ty: SpacedTy::new(bool_ty, space),
                    span,
                }
            }
            BinOp::Eq | BinOp::Ne => {
                let l = self.check_expr(lhs, None, diags);
                let r = self.check_expr(rhs, Some(&l.ty.ty), diags);
                self.expect_type_eq(&l.ty.ty, &r.ty.ty, rhs.span, diags);
                let comparable = match &l.ty.ty {
                    Ty::Prim(PrimType::Float(_) | PrimType::Vector(_)) => {
                        l.ty.ty.arithmetic_float()
                    }
                    Ty::Prim(_) | Ty::Error => true,
                    Ty::Enum { id, .. } => self.prog.resolved.enums[id.0 as usize]
                        .variants
                        .iter()
                        .all(|v| v.fields.is_empty()),
                    _ => false,
                };
                if !comparable {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        span,
                        format!(
                            "`{}` is not supported on type `{}`",
                            op.as_str(),
                            self.fmt_ty(&l.ty.ty)
                        ),
                    ));
                }
                let space = join_space(l.ty.space, r.ty.space);
                HirExpr {
                    kind: HirExprKind::Binary {
                        op,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                    },
                    ty: SpacedTy::new(Ty::Prim(PrimType::Bool), space),
                    span,
                }
            }
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let l = self.check_expr(lhs, None, diags);
                let r = self.check_expr(rhs, Some(&l.ty.ty), diags);
                if !l.ty.ty.arithmetic_float() && !l.ty.ty.is_int() && !l.ty.ty.is_error() {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        lhs.span,
                        format!(
                            "`{}` requires integer operands, found `{}`",
                            op.as_str(),
                            self.fmt_ty(&l.ty.ty)
                        ),
                    ));
                }
                self.expect_type_eq(&l.ty.ty, &r.ty.ty, rhs.span, diags);
                let space = join_space(l.ty.space, r.ty.space);
                HirExpr {
                    kind: HirExprKind::Binary {
                        op,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                    },
                    ty: SpacedTy::new(Ty::Prim(PrimType::Bool), space),
                    span,
                }
            }
            BinOp::Shl | BinOp::Shr => {
                let l = self.check_expr(lhs, expected, diags);
                if !l.ty.ty.is_int() && !l.ty.ty.is_error() {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        lhs.span,
                        format!(
                            "`{}` requires integer left operand, found `{}`",
                            op.as_str(),
                            self.fmt_ty(&l.ty.ty)
                        ),
                    ));
                }
                let r = self.check_expr(rhs, Some(&l.ty.ty), diags);
                if !r.ty.ty.is_int() && !r.ty.ty.is_error() {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        rhs.span,
                        format!(
                            "`{}` requires integer shift amount, found `{}`",
                            op.as_str(),
                            self.fmt_ty(&r.ty.ty)
                        ),
                    ));
                }
                let ty = l.ty.ty.clone();
                let space = join_space(l.ty.space, r.ty.space);
                HirExpr {
                    kind: HirExprKind::Binary {
                        op,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                    },
                    ty: SpacedTy::new(ty, space),
                    span,
                }
            }
            BinOp::Add
            | BinOp::Sub
            | BinOp::Mul
            | BinOp::Div
            | BinOp::Rem
            | BinOp::BitAnd
            | BinOp::BitXor
            | BinOp::BitOr => {
                let l = self.check_expr(lhs, expected, diags);
                let r = self.check_expr(rhs, Some(&l.ty.ty), diags);
                let allows_bool = matches!(op, BinOp::BitAnd | BinOp::BitXor | BinOp::BitOr);
                if !((l.ty.ty.arithmetic_float() && !allows_bool && op != BinOp::Rem)
                    || l.ty.ty.is_int()
                    || l.ty.ty.is_error()
                    || (allows_bool && l.ty.ty.is_bool()))
                {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        lhs.span,
                        format!(
                            "`{}` requires integer operands, found `{}`",
                            op.as_str(),
                            self.fmt_ty(&l.ty.ty)
                        ),
                    ));
                }
                self.expect_type_eq(&l.ty.ty, &r.ty.ty, rhs.span, diags);
                let ty = l.ty.ty.clone();
                let space = join_space(l.ty.space, r.ty.space);
                HirExpr {
                    kind: HirExprKind::Binary {
                        op,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                    },
                    ty: SpacedTy::new(ty, space),
                    span,
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_template_call(
        &mut self,
        sig: crate::traits::TemplateMethod,
        args: &[CallArg],
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        if args.len() != sig.params.len() {
            diags.push(Diagnostic::error(
                ErrorCode::E0215_ARG_COUNT_MISMATCH,
                span,
                format!(
                    "trait method expects {} arguments, found {}",
                    sig.params.len(),
                    args.len()
                ),
            ));
        }
        let mut ret = sig.ret;
        for (index, arg) in args.iter().enumerate() {
            let Some((mode, param)) = sig.params.get(index) else {
                self.check_expr(&arg.expr, None, diags);
                continue;
            };
            Self::check_call_arg_mode(arg, *mode, diags);
            let mut expected = param.ty.clone();
            self.prog
                .resolved
                .in_caller(&mut expected, Some(self.fn_id), arg.span, diags);
            let value = self.check_expr(&arg.expr, Some(&expected), diags);
            if *mode == ParamMode::Inout {
                self.check_mutable_place(&arg.expr, &value, false, diags);
            }
            self.expect_type_eq(&expected, &value.ty.ty, arg.span, diags);
            if ret.ty.contains_type_param() && param.ty.contains_type_param() {
                ret.space = join_space(ret.space, value.ty.space);
            }
        }
        self.prog
            .resolved
            .in_caller(&mut ret.ty, Some(self.fn_id), span, diags);
        // No concrete callee exists until monomorphization.
        HirExpr {
            kind: HirExprKind::Error,
            ty: ret,
            span,
        }
    }
    fn check_call(
        &mut self,
        callee: &Expr,
        args: &[CallArg],
        type_args: &[silex_ast::BaseType],
        expected: Option<&Ty>,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        use IntrinsicKind as K;
        if let ExprKind::Ident(name) = &callee.kind
            && builtin(&name.name) == Some(Builtin::Layout)
        {
            if type_args.len() != 1 || !args.is_empty() {
                diags.push(Diagnostic::error(
                    ErrorCode::E0807_INVALID_LAYOUT_ATTR,
                    span,
                    "layout queries require one type argument and no value arguments",
                ));
                return HirExpr {
                    kind: HirExprKind::Error,
                    ty: SpacedTy::error(),
                    span,
                };
            }
            let ast_ty = silex_ast::SpacedType {
                base: type_args[0].clone(),
                space: None,
                span,
            };
            let ty = self.resolve_local_type(&ast_ty, true, "layout query", diags);
            if ty.ty.is_second_class(&self.type_env())
                && !matches!(
                    ty.ty,
                    Ty::Slice(_) | Ty::MutSlice(_) | Ty::Arena { .. } | Ty::MmioRegion
                )
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                    span,
                    "second-class type in layout query",
                ));
            }
            if self.prog.resolved.staging && self.prog.resolved.provisional_type(&ty.ty) {
                self.prog
                    .resolved
                    .provisional
                    .borrow_mut()
                    .insert(self.fn_id);
            }
            if !crate::traits::charge(&self.prog.resolved.instances, 1, span, diags) {
                return HirExpr {
                    kind: HirExprKind::Error,
                    ty: SpacedTy::error(),
                    span,
                };
            }
            let value = if ty.ty.contains_type_param() && self.is_polymorphic_template {
                0
            } else {
                match crate::layout::checked(&self.type_env(), &ty.ty) {
                    Ok(layout) => {
                        if name.name == "size_of" {
                            layout.size
                        } else {
                            layout.align
                        }
                    }
                    Err(err) => {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0807_INVALID_LAYOUT_ATTR,
                            span,
                            err.to_string(),
                        ));
                        return HirExpr {
                            kind: HirExprKind::Error,
                            ty: SpacedTy::error(),
                            span,
                        };
                    }
                }
            };
            return HirExpr {
                kind: HirExprKind::IntLit {
                    ty: IntPrim::Usize,
                    value: u128::from(value),
                    negative: false,
                },
                ty: SpacedTy::host(Ty::Prim(PrimType::Int(IntPrim::Usize))),
                span,
            };
        }
        if let ExprKind::Ident(n) = &callee.kind
            && builtin(&n.name) == Some(Builtin::Dma)
        {
            if self.is_kernel {
                diags.push(Diagnostic::error(
                    ErrorCode::E0416_KERNEL_FORBIDDEN_OP,
                    span,
                    "DMA requires host execution",
                ));
            }
            let [base] = type_args else {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    "expected one DMA descriptor type",
                ));
                return HirExpr {
                    kind: HirExprKind::Error,
                    ty: SpacedTy::error(),
                    span,
                };
            };
            let ty = self.resolve_local_type(
                &silex_ast::SpacedType {
                    base: base.clone(),
                    space: None,
                    span,
                },
                true,
                "DMA descriptor",
                diags,
            );
            if self
                .prog
                .resolved
                .function_types(self.fn_id)
                .has_refinement(base, 0)
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                    span,
                    "DMA descriptor cannot have refinements",
                ));
            } else if !(ty.ty.is_error()
                || self.is_polymorphic_template && ty.ty.contains_type_param())
                && let Err(code) =
                    crate::layout::is_dma_pod(&self.type_env(), &ty.ty, &self.scope.module_path)
            {
                diags.push(Diagnostic::error(
                    code,
                    span,
                    if code == ErrorCode::E0308_PRIVATE_FIELD {
                        "DMA descriptor types, fields and type arguments from other modules must be public (`pub`)"
                    } else {
                        "expected an unrefined, padding-free host DMA descriptor"
                    },
                ));
            }
            return self.check_intrinsic_call(
                if n.name == "dma_read_pod" {
                    K::DmaReadPod
                } else {
                    K::DmaWritePod
                },
                args,
                Some(&ty.ty),
                span,
                diags,
            );
        }
        if matches!(&callee.kind,ExprKind::Ident(n) if builtin(&n.name)==Some(Builtin::Arena)) {
            if self.is_kernel {
                diags.push(Diagnostic::error(
                    ErrorCode::E0416_KERNEL_FORBIDDEN_OP,
                    span,
                    "arena allocation is forbidden in kernels",
                ));
            }
            let [base] = type_args else {
                diags.push(Diagnostic::error(
                    ErrorCode::E0225_INVALID_ARENA_CAPACITY,
                    span,
                    "arena_alloc_slice needs one element type",
                ));
                return HirExpr {
                    kind: HirExprKind::Error,
                    ty: SpacedTy::error(),
                    span,
                };
            };
            let elem = self
                .resolve_local_type(
                    &silex_ast::SpacedType {
                        base: base.clone(),
                        space: None,
                        span,
                    },
                    false,
                    "arena element",
                    diags,
                )
                .ty;
            let env = self.type_env();
            let deferred = self.is_polymorphic_template
                && elem.contains_type_param()
                && matches!(
                    elem,
                    Ty::AssocProj { .. }
                        | Ty::TypeParam(_)
                        | Ty::Struct { .. }
                        | Ty::Array { .. }
                        | Ty::ProjectedArray { .. }
                );
            if !elem.is_error()
                && (self
                    .prog
                    .resolved
                    .function_types(self.fn_id)
                    .has_refinement(base, 0)
                    || !(deferred
                        || env.zero_valid(&elem, &self.scope.module_path)
                            && env.is_copy(&elem)
                            && crate::traits::charge(
                                &self.prog.resolved.instances,
                                1,
                                span,
                                diags,
                            )
                            && crate::layout::checked(&env, &elem).is_ok_and(|l| {
                                l.size > 0 && l.align <= crate::layout::ARENA_BASE_ALIGN
                            })))
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0225_INVALID_ARENA_CAPACITY,
                    span,
                    "expected a nonempty zero-valid Copy element with accessible fields and alignment at most 16",
                ));
            }
            let mut call = self.check_intrinsic_call(K::ArenaAlloc, args, None, span, diags);
            if let Ty::Result { ok, .. } = &mut call.ty.ty {
                **ok = Ty::MutSlice(Box::new(elem));
            }
            return call;
        }
        if let ExprKind::Ident(n) = &callee.kind
            && builtin(&n.name) == Some(Builtin::Spsc)
        {
            if self.is_kernel {
                diags.push(Diagnostic::error(
                    ErrorCode::E0416_KERNEL_FORBIDDEN_OP,
                    span,
                    "SPSC requires host execution",
                ));
            }
            return self.spsc_call(n, args, type_args, expected, diags);
        }
        if !type_args.is_empty()
            && !matches!(
                callee.kind,
                ExprKind::Field { .. } | ExprKind::EnumVariantPath { .. }
            )
            && !matches!(&callee.kind, ExprKind::Ident(n) if self.scope.fn_map.contains_key(&n.name))
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0202_TYPE_MISMATCH,
                span,
                "explicit type arguments require a user-defined function",
            ));
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        }
        if let ExprKind::Field {
            base,
            field,
            inout_receiver,
        } = &callee.kind
        {
            let value = self.check_expr(base, None, diags);
            let sink = matches!(base.kind, ExprKind::Sink(_));
            if !inout_receiver
                && !sink
                && type_args.is_empty()
                && field.name == "len"
                && args.is_empty()
                && matches!(
                    value.ty.ty,
                    Ty::Slice(_) | Ty::MutSlice(_) | Ty::ProjectedArray { .. } | Ty::Array { .. }
                )
            {
                return self.checked_field(value, field, span, diags);
            }
            if self.is_kernel {
                diags.push(Diagnostic::error(
                    ErrorCode::E0416_KERNEL_FORBIDDEN_OP,
                    span,
                    "method calls are forbidden in kernels",
                ));
            }
            if type_args.is_empty() && self.prog.resolved.dispatch_parts(&value.ty.ty).is_some() {
                return self.dispatch_call(
                    base,
                    *inout_receiver,
                    value,
                    field,
                    args,
                    expected,
                    span,
                    diags,
                );
            }
            let key = (self.fn_id, field.span.start);
            let resolved = self.prog.resolved;
            let selected = match self.prog.dots.get(&key).cloned() {
                Some(DotTarget::Static(id, params)) => Some((
                    id,
                    params
                        .iter()
                        .map(|p| resolved.body_type(self.fn_id, p, self.type_args, span, diags))
                        .collect(),
                )),
                Some(DotTarget::Projection(bound)) => resolved.instantiate_projection_method(
                    self.fn_id,
                    &value.ty.ty,
                    bound,
                    field,
                    self.type_args,
                    diags,
                ),
                Some(DotTarget::Bound { index, slot }) => {
                    resolved.bound_method(self.fn_id, self.type_args, index, slot, field, diags)
                }
                None => {
                    if matches!(value.ty.ty, Ty::TypeParam(_) | Ty::AssocProj { .. }) {
                        let choice = if let Ty::TypeParam(index) = value.ty.ty {
                            let root = silex_ast::Ident {
                                name: self.type_params[index as usize].clone(),
                                span: field.span,
                            };
                            resolved
                                .template_method(self.fn_id, &root, field, type_args, diags)
                                .map(|sig| {
                                    let slot = sig.slot;
                                    (
                                        sig,
                                        DotTarget::Bound {
                                            index: index as usize,
                                            slot,
                                        },
                                    )
                                })
                        } else {
                            resolved
                                .projection_method(
                                    self.fn_id,
                                    &value.ty.ty,
                                    field,
                                    type_args,
                                    diags,
                                )
                                .map(|(sig, b)| (sig, DotTarget::Projection(b)))
                        };
                        if let Some((mut sig, target)) = choice
                            && sig.receiver
                        {
                            self.prog.dots.insert(key, target);
                            let (mode, param) = sig.params.remove(0);
                            Self::check_mode(*inout_receiver, span, mode, diags);
                            if !receiver_mode(base, mode) {
                                diags.push(Diagnostic::error(
                                    ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                                    span,
                                    "sink receiver mode must match the method declaration",
                                ));
                            }
                            if mode == ParamMode::Inout {
                                self.check_mutable_place(base, &value, false, diags);
                            }
                            self.expect_type_eq(&param.ty, &value.ty.ty, span, diags);
                            if sig.ret.ty.contains_type_param() {
                                sig.ret.space = join_space(sig.ret.space, value.ty.space);
                            }
                            return self.check_template_call(sig, args, span, diags);
                        }
                        None
                    } else {
                        let found = if resolved.fn_sigs[self.fn_id.0 as usize]
                            .name
                            .contains("$default")
                            && self.scope.bindings.get("Self").is_some_and(|ty| {
                                resolved.body_type(self.fn_id, ty, self.type_args, base.span, diags)
                                    == value.ty.ty
                            }) {
                            let root = silex_ast::Ident {
                                name: "Self".into(),
                                span: base.span,
                            };
                            resolved.method(self.fn_id, self.type_args, &root, &[], field, diags)
                        } else {
                            resolved.dot_method(self.fn_id, &value.ty.ty, field, diags)
                        };
                        if self.is_polymorphic_template
                            && let Some((id, params)) = &found
                        {
                            self.prog
                                .dots
                                .insert(key, DotTarget::Static(*id, params.clone()));
                        }
                        found
                    }
                }
            };
            if let Some((id, selected)) = selected
                && let Some(param) = resolved.fn_sigs[id.0 as usize].params.first()
                && param.name == "self"
            {
                if !receiver_mode(base, param.mode) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                        span,
                        "sink receiver mode must match the method declaration",
                    ));
                }
                return self.check_fn_call(
                    id,
                    args,
                    Some((base, *inout_receiver, value)),
                    &selected,
                    type_args,
                    expected,
                    span,
                    diags,
                );
            }
            diags.push(Diagnostic::error(
                ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH,
                span,
                "missing, private or ambiguous receiver method",
            ));
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        }

        if self.is_kernel && matches!(&callee.kind,ExprKind::Ident(n) if n.name.starts_with("gpu_copy_")||matches!(n.name.as_str(),"copy_to_gpu"|"copy_from_gpu"))
            && args.iter().any(|a| matches!(&a.expr.kind, ExprKind::Ident(name) if self.lookup_local(&name.name).is_some_and(|id|self.locals[id.0 as usize].gpu_shared))){
            diags.push(Diagnostic::error(ErrorCode::E0401_SPACE_MISMATCH,span,"shared memory cannot cross a GPU transfer"));
        }
        let thread = matches!(&callee.kind, ExprKind::Ident(n) if matches!(
            lookup_intrinsic(&n.name),
            Some(K::Numeric(Numeric::GpuBarrier|Numeric::GpuWarpShuffleXor|Numeric::GpuMma) | K::GpuThreadIdX | K::GpuBlockIdX | K::GpuBlockDimX | K::GpuGridDimX)
        ));
        if self.is_kernel
            && matches!(&callee.kind,ExprKind::Ident(n) if matches!(lookup_intrinsic(&n.name),Some(K::CtEq|K::CtSelect|K::CtEqBytes)))
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0415_GPU_HOST_DEREF,
                span,
                "constant-time operations require CPU memory",
            ));
        } else if self.is_kernel != thread
            && !(self.is_kernel
                && matches!(&callee.kind,ExprKind::Ident(n) if matches!(lookup_intrinsic(&n.name),Some(K::Numeric(_)))))
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0416_KERNEL_FORBIDDEN_OP,
                span,
                "kernel calls require a GPU or numeric intrinsic",
            ));
        }
        if let ExprKind::Ident(n) = &callee.kind
            && builtin(&n.name) == Some(Builtin::Atomic)
        {
            return self.atomic_call(&n.name, args, span, diags);
        }
        // 1. Enum constructor call: `Enum::Variant(args...)`
        if let ExprKind::EnumVariantPath {
            enum_name,
            variant,
            type_args: owner_args,
        } = &callee.kind
        {
            let bounded = self.type_params.contains(&enum_name.name);
            if bounded
                || self.scope.bindings.contains_key(&enum_name.name)
                    && !self.scope.enum_map.contains_key(&enum_name.name)
                || self.scope.struct_map.contains_key(&enum_name.name)
                || self.scope.type_aliases.contains_key(&enum_name.name)
                || self.scope.enum_map.get(&enum_name.name).is_some_and(|id| {
                    !self.prog.resolved.enums[id.0 as usize]
                        .variants
                        .iter()
                        .any(|v| v.name == variant.name)
                })
            {
                if self.is_polymorphic_template && bounded {
                    if let Some(sig) = self
                        .prog
                        .resolved
                        .template_method(self.fn_id, enum_name, variant, type_args, diags)
                    {
                        return self.check_template_call(sig, args, span, diags);
                    }
                } else if let Some((id, selected)) = self.prog.resolved.method(
                    self.fn_id,
                    self.type_args,
                    enum_name,
                    owner_args,
                    variant,
                    diags,
                ) {
                    return self.check_fn_call(
                        id, args, None, &selected, type_args, expected, span, diags,
                    );
                }
                diags.push(Diagnostic::error(
                    ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH,
                    span,
                    "missing or ambiguous trait method",
                ));
                return HirExpr {
                    kind: HirExprKind::Error,
                    ty: SpacedTy::error(),
                    span,
                };
            }
            if !type_args.is_empty() {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    "put constructor arguments on the enum type",
                ));
            }
            let explicit = self.explicit_aggregate_type(enum_name, owner_args, diags);
            let expected = explicit.as_ref().or(expected);
            if enum_name.name == "Arena" && variant.name == "new" {
                return self.check_intrinsic_call(
                    IntrinsicKind::ArenaNew,
                    args,
                    expected,
                    span,
                    diags,
                );
            }
            return self.check_enum_ctor(enum_name, variant, args, expected, span, diags);
        }

        // 2. Named function / extern / intrinsic call
        let ExprKind::Ident(ident) = &callee.kind else {
            diags.push(Diagnostic::error(
                ErrorCode::E0202_TYPE_MISMATCH,
                callee.span,
                "call target must be a function, intrinsic, or enum variant",
            ));
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        };

        if ident.name == "tee_smp_run" {
            use crate::types::CapPolicyId;
            if self.is_kernel || self.type_env().target_layout.triple != "x86_64-unknown-none-elf" {
                diags.push(Diagnostic::error(
                    ErrorCode::E0604_UNSUPPORTED_TARGET,
                    span,
                    "tee_smp_run requires freestanding x86-64",
                ));
            }
            let byte = Ty::Prim(PrimType::Int(IntPrim::U8));
            let id_ty = Ty::Prim(PrimType::Int(IntPrim::U32));
            let token = Ty::Cap(CapPolicyId::UNSAFE);
            let signature = [
                (ParamMode::Let, token.clone()),
                (ParamMode::Copy, id_ty.clone()),
                (ParamMode::Copy, id_ty),
                (ParamMode::Let, Ty::Slice(Box::new(byte.clone()))),
                (ParamMode::Inout, Ty::MutSlice(Box::new(byte))),
            ];
            if let [cap, input, output, target] = args
                && type_args.is_empty()
                && !target.is_inout
                && let ExprKind::Ident(name) = &target.expr.kind
                && self.lookup_local(&name.name).is_none()
                && let Some(&id) = self.scope.fn_map.get(&name.name)
                && let sig = &self.prog.resolved.fn_sigs[id.0 as usize]
                && !sig.is_kernel
                && !sig.is_export_c
                && sig.type_params.is_empty()
                && !self.prog.resolved.generic_decls.contains_key(&id)
                && sig.requires.is_empty()
                && sig.ensures.is_empty()
                && sig.decreases.is_none()
                && sig.return_refinement.is_none()
                && sig.refinement.is_none()
                && sig.ret == SpacedTy::host(Ty::Unit)
                && sig.params.len() == signature.len()
                && sig.params.iter().zip(signature).all(|(p, (mode, ty))| {
                    p.mode == mode && p.ty == SpacedTy::host(ty) && p.refinement.is_none()
                })
            {
                // Check the complete call, then remove the two runtime-supplied indices.
                let mut index = target.clone();
                index.expr.kind = ExprKind::Literal(silex_ast::Literal::Int {
                    value: 0,
                    negative: false,
                    suffix: Some(IntPrim::U32),
                });
                let full = [
                    cap.clone(),
                    index.clone(),
                    index,
                    input.clone(),
                    output.clone(),
                ];
                let mut call =
                    self.check_fn_call_inner(id, &full, None, &[], &[], None, false, span, diags);
                if let HirExprKind::Call { callee, args } = &mut call.kind {
                    if args[0].expr.ty.ty != token {
                        diags.push(
                            Diagnostic::error(
                                ErrorCode::E0502_MISSING_CAP,
                                cap.span,
                                "tee_smp_run requires cap Unsafe",
                            )
                            .with_required_capability("Unsafe"),
                        );
                    }
                    args.drain(1..3);
                    if let Callee::MonoFn(mid) = callee {
                        *callee = Callee::TeeSmpRun(*mid);
                    }
                }
                return call;
            }
            let code = if args.len() < 4 {
                ErrorCode::E0502_MISSING_CAP
            } else {
                ErrorCode::E0202_TYPE_MISMATCH
            };
            diags.push(Diagnostic::error(
                code,
                span,
                "tee_smp_run requires cap Unsafe and a direct, monomorphic, unrefined host worker",
            ));
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        }
        if matches!(
            ident.name.as_str(),
            "par_for_chunks" | "thread_spawn" | "thread_join"
        ) {
            use crate::types::{CapPolicyId, SpscRole};
            let parallel = ident.name == "par_for_chunks";
            let target_layout = self.type_env().target_layout;
            if parallel
                && (self.is_kernel
                    || target_layout.is_wasm()
                    || target_layout.is_bare_metal()
                    || target_layout.is_32bit())
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0604_UNSUPPORTED_TARGET,
                    span,
                    "par_for_chunks requires a 64-bit hosted CPU",
                ));
            }
            let parts = match args {
                [cap, n, len, target, rest @ ..] if parallel && !n.is_inout && !len.is_inout => {
                    Some((cap, target, rest, Some((n, len))))
                }
                [cap, target, rest @ ..] if ident.name == "thread_spawn" => {
                    Some((cap, target, rest, None))
                }
                _ => None,
            };
            if let Some((cap, target, rest, counts)) = parts
                && type_args.is_empty()
                && !target.is_inout
                && !cap.is_inout
                && let ExprKind::Ident(name) = &target.expr.kind
                && self.lookup_local(&name.name).is_none()
                && let Some(&id) = self.scope.fn_map.get(&name.name)
            {
                let sig = &self.prog.resolved.fn_sigs[id.0 as usize];
                let env = self.type_env();
                let word = Ty::Prim(PrimType::Int(IntPrim::Usize));
                if !sig.is_kernel
                    && !sig.is_export_c
                    && sig.type_params.is_empty()
                    && sig.requires.is_empty()
                    && sig.return_refinement.is_none()
                    && sig.refinement.is_none()
                    && sig.ret.space == MemorySpace::Host
                    && env.worker_data(&sig.ret.ty, false)
                    && sig
                        .params
                        .iter()
                        .all(|p| p.refinement.is_none() && p.ty.space == MemorySpace::Host)
                    && if parallel {
                        sig.ret.ty == Ty::Unit
                            && (2..=10).contains(&sig.params.len())
                            && sig.params.iter().enumerate().all(|(i, p)| {
                                let ty = &p.ty.ty;
                                let input = matches!(p.mode, ParamMode::Let | ParamMode::Copy);
                                match (i, ty) {
                                    (0, _) => input && *ty == word,
                                    (1, Ty::MutSlice(u)) => {
                                        p.mode == ParamMode::Inout
                                            && env.worker_data(u, false)
                                            && crate::layout::checked(&env, u)
                                                .is_ok_and(|l| l.size > 0)
                                    }
                                    (1, _) => false,
                                    (_, Ty::Slice(t)) => {
                                        p.mode == ParamMode::Let && env.worker_data(t, false)
                                    }
                                    _ => {
                                        input
                                            && env.is_copy(ty)
                                            && env.worker_data(ty, false)
                                            && crate::layout::checked(&env, ty)
                                                .is_ok_and(|l| l.size <= 256)
                                    }
                                }
                            })
                    } else {
                        sig.params.iter().all(|p| {
                            env.worker_data(&p.ty.ty, true)
                                && match p.mode {
                                    ParamMode::Let => {
                                        env.is_copy(&p.ty.ty) || matches!(p.ty.ty, Ty::Cap(_))
                                    }
                                    ParamMode::Sink => matches!(
                                        p.ty.ty,
                                        Ty::Spsc(SpscRole::Producer | SpscRole::Consumer, ..)
                                            | Ty::Struct { .. }
                                            | Ty::Enum { .. }
                                            | Ty::Array { .. }
                                            | Ty::Option(_)
                                            | Ty::Result { .. }
                                    ),
                                    _ => false,
                                }
                        })
                    }
                {
                    let cap_ty = Ty::Cap(CapPolicyId::THREAD);
                    let expr = self.check_expr(&cap.expr, Some(&cap_ty), diags);
                    self.expect_type_eq(&cap_ty, &expr.ty.ty, cap.span, diags);
                    let mut prefix = vec![HirCallArg {
                        mode: ParamMode::Let,
                        is_inout: false,
                        expr,
                        span: cap.span,
                    }];
                    let index = counts.map(|(n, len)| {
                        for a in [n, len] {
                            let expr = self.check_expr(&a.expr, Some(&word), diags);
                            self.expect_type_eq(&word, &expr.ty.ty, a.span, diags);
                            prefix.push(HirCallArg {
                                mode: ParamMode::Let,
                                is_inout: false,
                                expr,
                                span: a.span,
                            });
                        }
                        // Check the implicit index with the ordinary argument checker.
                        (
                            &target.expr,
                            false,
                            HirExpr {
                                kind: HirExprKind::IntLit {
                                    ty: IntPrim::Usize,
                                    value: 0,
                                    negative: false,
                                },
                                ty: SpacedTy::host(word),
                                span: target.span,
                            },
                        )
                    });
                    let call = self.check_fn_call_inner(
                        id,
                        rest,
                        index,
                        &[],
                        &[],
                        None,
                        false,
                        span,
                        diags,
                    );
                    if let HirExprKind::Call { callee, mut args } = call.kind
                        && let Some(mid) = match callee {
                            Callee::MonoFn(mid) => Some(mid),
                            Callee::PolymorphicFn(_) if self.is_polymorphic_template => {
                                Some(MonoFnId(u32::MAX))
                            }
                            _ => None,
                        }
                    {
                        args.splice(..usize::from(parallel), prefix);
                        if parallel {
                            return HirExpr {
                                kind: HirExprKind::Call {
                                    callee: Callee::ParForChunks(mid),
                                    args,
                                },
                                ty: SpacedTy::host(Ty::Result {
                                    ok: Box::new(Ty::Unit),
                                    err: Box::new(Ty::Prim(PrimType::Int(IntPrim::I32))),
                                }),
                                span,
                            };
                        }
                        return HirExpr {
                            kind: HirExprKind::Call {
                                callee: Callee::ThreadSpawn(mid),
                                args,
                            },
                            ty: SpacedTy::host(Ty::ThreadHandle(Box::new(call.ty.ty))),
                            span,
                        };
                    }
                }
            }
            if ident.name == "thread_join"
                && type_args.is_empty()
                && let [a] = args
                && !a.is_inout
            {
                let expr = self.check_expr(&a.expr, None, diags);
                if let Ty::ThreadHandle(r) = expr.ty.ty.clone() {
                    return HirExpr {
                        kind: HirExprKind::Call {
                            callee: Callee::ThreadJoin,
                            args: vec![HirCallArg {
                                mode: ParamMode::Sink,
                                is_inout: false,
                                expr,
                                span: a.span,
                            }],
                        },
                        ty: SpacedTy::host(*r),
                        span,
                    };
                }
            }
            let message = if parallel {
                "par_for_chunks requires a concrete unrefined host worker, nonempty element layout and at most eight safe inputs"
            } else if ident.name == "thread_spawn" {
                "thread_spawn requires a Thread capability and a concrete, unrefined host worker with transferable arguments"
            } else {
                "thread_join requires one thread handle"
            };
            diags.push(Diagnostic::error(
                ErrorCode::E0202_TYPE_MISMATCH,
                span,
                message,
            ));
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        }
        if builtin(&ident.name) == Some(Builtin::Gpu) {
            if let [target, grid, block, cap, rest @ ..] = args
                && !target.is_inout
                && let ExprKind::Ident(name) = &target.expr.kind
                && let Some(&id) = self.scope.fn_map.get(&name.name)
                && self.prog.resolved.fn_sigs[id.0 as usize].is_kernel
            {
                let call =
                    self.check_fn_call_inner(id, rest, None, &[], &[], None, true, span, diags);
                if let HirExprKind::Call { callee, args: tail } = call.kind
                    && let Some(mid) = match callee {
                        Callee::MonoFn(mid) => Some(mid),
                        // Templates are discarded and rechecked at instantiation.
                        Callee::PolymorphicFn(_) if self.is_polymorphic_template => {
                            Some(MonoFnId(u32::MAX))
                        }
                        _ => None,
                    }
                {
                    let mut launch = self.check_intrinsic_call(
                        K::GpuLaunch(mid),
                        &[grid.clone(), block.clone(), cap.clone()],
                        None,
                        span,
                        diags,
                    );
                    if let HirExprKind::Call { args, .. } = &mut launch.kind {
                        args.extend(tail);
                    }
                    return launch;
                }
            }
            diags.push(Diagnostic::error(
                ErrorCode::E0416_KERNEL_FORBIDDEN_OP,
                span,
                "gpu_launch requires a kernel identifier, grid, block, capability and matching arguments",
            ));
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        }
        // 2a. User function
        if let Some(&fn_id) = self.scope.fn_map.get(&ident.name) {
            return self.check_fn_call(fn_id, args, None, &[], type_args, expected, span, diags);
        }

        // 2b. Extern "C" function
        if let Some(&ext_id) = self.scope.extern_fn_map.get(&ident.name) {
            return self.check_extern_call(ext_id, args, span, diags);
        }

        // An empty HIR match always reaches the backend's unmatched-case trap.
        if builtin(&ident.name) == Some(Builtin::Trap) {
            if !args.is_empty() {
                diags.push(Diagnostic::error(
                    ErrorCode::E0215_ARG_COUNT_MISMATCH,
                    span,
                    "trap expects zero arguments",
                ));
            }
            return HirExpr {
                kind: HirExprKind::Match {
                    scrutinee: Box::new(HirExpr {
                        kind: HirExprKind::Unit,
                        ty: SpacedTy::unit(),
                        span,
                    }),
                    arms: vec![],
                },
                ty: SpacedTy::never(),
                span,
            };
        }

        // 2c. Built-in intrinsic
        if let Some(ikind) = lookup_intrinsic(&ident.name) {
            return self.check_intrinsic_call(ikind, args, expected, span, diags);
        }

        diags.push(Diagnostic::error(
            ErrorCode::E0208_UNKNOWN_IDENT,
            ident.span,
            format!("unknown function `{}`", ident.name),
        ));
        HirExpr {
            kind: HirExprKind::Error,
            ty: SpacedTy::error(),
            span,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_fn_call(
        &mut self,
        fn_id: FnId,
        args: &[CallArg],
        receiver: Option<(&Expr, bool, HirExpr)>,
        selected: &[Ty],
        type_args: &[silex_ast::BaseType],
        expected: Option<&Ty>,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        self.check_fn_call_inner(
            fn_id, args, receiver, selected, type_args, expected, false, span, diags,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn check_fn_call_inner(
        &mut self,
        fn_id: FnId,
        args: &[CallArg],
        receiver: Option<(&Expr, bool, HirExpr)>,
        selected: &[Ty],
        type_args: &[silex_ast::BaseType],
        expected: Option<&Ty>,
        allow_kernel: bool,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        let resolved = self.prog.resolved;
        let mut fn_id = fn_id;
        let mut explicit = Vec::new();
        let mut type_args = type_args;
        if let Some(f) = resolved.generic_decls.get(&fn_id)
            && f.type_params.iter().any(|p| p.is_const)
        {
            let mut numbers = vec![];
            let params = &f.type_params[selected.len()..];
            for (p, arg) in params.iter().zip(type_args) {
                if p.is_const {
                    let value = match &arg.kind {
                        silex_ast::BaseTypeKind::ConstValue(n) => Some(*n),
                        silex_ast::BaseTypeKind::Named { name, args } if args.is_empty() => {
                            self.scope.const_map.get(&name.name).and_then(|id| {
                                let c = &resolved.consts[id.0 as usize];
                                if let crate::types::ConstVal::Int {
                                    negative: false,
                                    bits,
                                    ..
                                } = c.value
                                    && c.ty == Ty::Prim(PrimType::Int(IntPrim::Usize))
                                {
                                    u64::try_from(bits).ok()
                                } else {
                                    None
                                }
                            })
                        }
                        _ => None,
                    };
                    if let Some(n) = value
                        && (!resolved.target_layout.is_32bit() || u32::try_from(n).is_ok())
                    {
                        numbers.push(n);
                    }
                } else {
                    explicit.push(arg.clone());
                }
            }
            if params.len() != type_args.len() || numbers.len() + explicit.len() != params.len() {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    "expected explicit method type and usize arguments",
                ));
                return HirExpr {
                    kind: HirExprKind::Error,
                    ty: SpacedTy::error(),
                    span,
                };
            }
            let key = crate::const_generics::method_instance(
                &f.name.name,
                f.type_params.iter(),
                &numbers,
            );
            let owner = resolved.scope_at(resolved.fn_scopes[fn_id.0 as usize]);
            let Some(&instance) = owner.fn_map.get(&key) else {
                if crate::traits::charge(&resolved.instances, 1 + params.len(), span, diags) {
                    resolved
                        .instances
                        .request(f.span, f.name.name.clone(), numbers);
                }
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    "unresolved method specialization",
                ));
                return HirExpr {
                    kind: HirExprKind::Error,
                    ty: SpacedTy::error(),
                    span,
                };
            };
            fn_id = instance;
            type_args = &explicit;
        }
        let sig = self.prog.resolved.fn_sigs[fn_id.0 as usize].clone();
        if sig.is_kernel && !allow_kernel {
            diags.push(Diagnostic::error(
                ErrorCode::E0416_KERNEL_FORBIDDEN_OP,
                span,
                "use gpu_launch to call a kernel",
            ));
        }
        if receiver.is_none()
            && let Some(param) = sig.params.first()
            && param.name == "self"
            && let Some(arg) = args.first()
            && !receiver_mode(&arg.expr, param.mode)
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                arg.span,
                "sink receiver mode must match the method declaration",
            ));
        }
        let arity = args.len() + usize::from(receiver.is_some());
        let embedded_token = resolved
            .function_scope(fn_id)
            .module_path
            .first()
            .is_some_and(|s| s == "std")
            && sig
                .params
                .iter()
                .any(|p| p.ty.ty == Ty::Cap(crate::types::CapPolicyId::DECLASSIFY));
        if embedded_token && arity < sig.params.len() {
            diags.push(
                Diagnostic::error(
                    ErrorCode::E0502_MISSING_CAP,
                    span,
                    "expected an explicit Declassify token",
                )
                .with_required_capability("Declassify"),
            );
        }
        if arity != sig.params.len() {
            diags.push(Diagnostic::error(
                ErrorCode::E0215_ARG_COUNT_MISMATCH,
                span,
                format!(
                    "function `{}` expects {} argument(s), found {}",
                    sig.name,
                    sig.params.len(),
                    arity
                ),
            ));
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        }

        if !sig.type_params.is_empty()
            && !crate::traits::charge(
                &self.prog.resolved.instances,
                (arity + 1).saturating_mul(sig.type_params.len()),
                span,
                diags,
            )
        {
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        }
        let mut inferred: Vec<Option<Ty>> = vec![None; sig.type_params.len()];
        for (slot, t) in inferred.iter_mut().zip(selected) {
            *slot = Some(t.clone());
        }
        if !type_args.is_empty() {
            if type_args.len() + selected.len() != sig.type_params.len() {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    "wrong number of explicit type arguments",
                ));
                return HirExpr {
                    kind: HirExprKind::Error,
                    ty: SpacedTy::error(),
                    span,
                };
            }
            for (slot, arg) in inferred.iter_mut().skip(selected.len()).zip(type_args) {
                let raw = self
                    .prog
                    .resolved
                    .function_types(self.fn_id)
                    .resolve_base_type(arg, self.type_params, true, diags);
                *slot = Some(self.prog.resolved.body_type(
                    self.fn_id,
                    &raw,
                    self.type_args,
                    arg.span,
                    diags,
                ));
            }
        }

        if let Some(exp) = expected {
            let _ = unify_type_params(&sig.ret.ty, exp, &mut inferred);
        }

        let mut hir_args = Vec::with_capacity(arity);
        let mut spaces = vec![];
        let inputs = receiver
            .into_iter()
            .map(|(e, m, h)| (e, m, e.span, Some(h)))
            .chain(args.iter().map(|a| (&a.expr, a.is_inout, a.span, None)));
        for ((expr, is_inout, arg_span, checked), param) in inputs.zip(&sig.params) {
            Self::check_mode(is_inout, arg_span, param.mode, diags);
            let current: Vec<Ty> = inferred
                .iter()
                .enumerate()
                .map(|(i, o)| {
                    o.clone()
                        .unwrap_or_else(|| Ty::TypeParam(u32::try_from(i).unwrap_or(u32::MAX)))
                })
                .collect();
            let pty = self
                .prog
                .resolved
                .substitute(&param.ty.ty, &current, span, diags);
            // A range needs the view mode before its element type is inferred.
            let mutable_range = param.mode == ParamMode::Inout
                && matches!(pty, Ty::MutSlice(_))
                && matches!(expr.kind, ExprKind::Slice { .. });
            let exp_opt = (mutable_range || !pty.contains_type_param()).then_some(&pty);
            let a_hir = checked.unwrap_or_else(|| self.check_expr(expr, exp_opt, diags));
            if embedded_token
                && pty == Ty::Cap(crate::types::CapPolicyId::DECLASSIFY)
                && a_hir.ty.ty != pty
            {
                diags.push(
                    Diagnostic::error(
                        ErrorCode::E0502_MISSING_CAP,
                        arg_span,
                        "expected a Declassify token",
                    )
                    .with_required_capability("Declassify"),
                );
            }
            if matches!(a_hir.ty.ty, Ty::Arena { .. })
                && !matches!(a_hir.kind, HirExprKind::Local(_))
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                    arg_span,
                    "arena argument must be a place",
                ));
            }
            if param.mode == ParamMode::Inout {
                self.check_mutable_place(expr, &a_hir, false, diags);
            }
            // A later argument can determine a projection receiver. The
            // final substituted argument check below diagnoses mismatches.
            let _ = unify_type_params(&param.ty.ty, &a_hir.ty.ty, &mut inferred);
            // A generic space join can hide the parameter's declared space.
            if a_hir.ty.space == MemorySpace::DmaShared && param.ty.space != MemorySpace::DmaShared
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0414_DMA_DIRECT_ACCESS,
                    arg_span,
                    "a DMA window requires a parameter declared @dma_shared",
                ));
            }
            if param.ty.ty.contains_type_param() {
                spaces.push(a_hir.ty.space);
            }
            hir_args.push(HirCallArg {
                is_inout,
                mode: param.mode,
                expr: a_hir,
                span: arg_span,
            });
        }

        let mut final_args = Vec::with_capacity(sig.type_params.len());
        for (i, slot) in inferred.into_iter().enumerate() {
            if let Some(ty) = slot {
                check_numeric_type(&ty, self.type_env().target_layout.triple, span, diags);
                if ty.is_second_class(&self.type_env()) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                        span,
                        "second-class types are forbidden as generic type arguments",
                    ));
                }
                final_args.push(ty);
            } else {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    format!(
                        "cannot infer type argument `{}` in call to `{}`",
                        sig.type_params[i], sig.name
                    ),
                ));
                final_args.push(Ty::Error);
            }
        }

        self.prog
            .resolved
            .check_bounds(self.fn_id, fn_id, &final_args, span, diags);
        // Verify all concrete argument types match substituted params.
        for (param, harg) in sig.params.iter().zip(hir_args.iter()) {
            let concrete_param =
                self.prog
                    .resolved
                    .body_type(self.fn_id, &param.ty.ty, &final_args, span, diags);
            if self.type_env().target_layout.triple == "wasm32-wasip1"
                && param.mode == ParamMode::Let
                && let (Ty::Cap(to), Ty::Cap(from)) = (&concrete_param, &harg.expr.ty.ty)
            {
                let policies = self.prog.resolved.policies.borrow();
                if policies.resolve(*to).wasi_allows(policies.resolve(*from)) {
                    continue;
                }
            }
            if !dma_borrow(&param.ty, &harg.expr) {
                self.expect_type_eq(&concrete_param, &harg.expr.ty.ty, harg.span, diags);
            }
        }

        let mut ret_ty = SpacedTy::new(
            self.prog
                .resolved
                .body_type(self.fn_id, &sig.ret.ty, &final_args, span, diags),
            sig.ret.space,
        );
        if sig.ret.ty.contains_type_param() {
            ret_ty.space = spaces.iter().copied().fold(ret_ty.space, join_space);
        }
        let callee = if self.is_polymorphic_template
            || final_args.iter().any(Ty::contains_type_param)
            || final_args.iter().any(Ty::is_error)
        {
            Callee::PolymorphicFn(fn_id)
        } else {
            let mut chain = self.instantiation_chain.to_vec();
            chain.push(span);
            if let Some(mono_id) = self
                .prog
                .enqueue_mono(fn_id, final_args, spaces, chain, span, diags)
            {
                Callee::MonoFn(mono_id)
            } else {
                Callee::PolymorphicFn(fn_id)
            }
        };

        HirExpr {
            kind: HirExprKind::Call {
                callee,
                args: hir_args,
            },
            ty: ret_ty,
            span,
        }
    }

    fn check_extern_call(
        &mut self,
        ext_id: crate::types::ExternFnId,
        args: &[CallArg],
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        let def = self.prog.resolved.extern_fns[ext_id.0 as usize].clone();
        if args.len() != def.params.len() {
            diags.push(Diagnostic::error(
                ErrorCode::E0215_ARG_COUNT_MISMATCH,
                span,
                format!(
                    "extern function `{}` expects {} argument(s), found {}",
                    def.name,
                    def.params.len(),
                    args.len()
                ),
            ));
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        }
        let mut hir_args = Vec::with_capacity(args.len());
        for (arg, param) in args.iter().zip(def.params.iter()) {
            Self::check_call_arg_mode(arg, param.mode, diags);
            let a_hir = self.check_expr(&arg.expr, Some(&param.ty.ty), diags);
            if param.mode == ParamMode::Inout {
                self.check_mutable_place(&arg.expr, &a_hir, false, diags);
            }
            self.expect_type_eq(&param.ty.ty, &a_hir.ty.ty, arg.span, diags);
            hir_args.push(HirCallArg {
                is_inout: arg.is_inout,
                mode: param.mode,
                expr: a_hir,
                span: arg.span,
            });
        }
        HirExpr {
            kind: HirExprKind::Call {
                callee: Callee::ExternFn(if self.is_polymorphic_template {
                    ext_id
                } else {
                    self.prog.retain_extern(ext_id)
                }),
                args: hir_args,
            },
            ty: def.ret,
            span,
        }
    }

    fn spsc_call(
        &mut self,
        name: &silex_ast::Ident,
        args: &[CallArg],
        types: &[silex_ast::BaseType],
        expected: Option<&Ty>,
        diags: &mut DiagBag,
    ) -> HirExpr {
        use crate::types::SpscRole::{Channel, Consumer, Producer, Split};
        use IntrinsicKind as K;
        let span = name.span;
        let (kind, role) = match name.name.as_str() {
            "spsc_channel_new" => (K::SpscNew, Channel),
            "spsc_split" => (K::SpscSplit, Channel),
            "spsc_push" => (K::SpscPush, Producer),
            _ => (K::SpscPop, Consumer),
        };
        let bad = |d: &mut DiagBag, code, msg: &str| {
            d.push(Diagnostic::error(code, span, msg));
            HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            }
        };
        if args.len() != 1 + usize::from(kind == K::SpscPush) {
            return bad(
                diags,
                ErrorCode::E0215_ARG_COUNT_MISMATCH,
                "wrong SPSC argument count",
            );
        }
        let explicit = if types.is_empty() {
            None
        } else {
            let base = silex_ast::BaseType {
                span,
                kind: silex_ast::BaseTypeKind::Named {
                    name: silex_ast::Ident {
                        name: format!("Spsc{role:?}"),
                        span,
                    },
                    args: types.to_vec(),
                },
            };
            Some(
                self.resolve_local_type(
                    &silex_ast::SpacedType {
                        base,
                        space: None,
                        span,
                    },
                    true,
                    "SPSC",
                    diags,
                )
                .ty,
            )
        };
        let mut checked = vec![];
        let source = if kind == K::SpscNew {
            explicit.as_ref().or(expected)
        } else {
            let a = &args[0];
            Self::check_call_arg_mode(a, ParamMode::Inout, diags);
            let expr = self.check_expr(&a.expr, explicit.as_ref(), diags);
            self.check_mutable_place(&a.expr, &expr, false, diags);
            if let Some(t) = &explicit {
                self.expect_type_eq(t, &expr.ty.ty, a.span, diags);
            }
            checked.push(HirCallArg {
                is_inout: true,
                mode: ParamMode::Inout,
                expr,
                span: a.span,
            });
            Some(&checked[0].expr.ty.ty)
        };
        let Some(Ty::Spsc(r, t, n)) = source else {
            return bad(
                diags,
                ErrorCode::E0202_TYPE_MISMATCH,
                "expected SPSC type and capacity",
            );
        };
        if *r != role {
            return bad(diags, ErrorCode::E0202_TYPE_MISMATCH, "wrong SPSC endpoint");
        }
        let (t, n) = (t.clone(), *n);
        if matches!(kind, K::SpscNew | K::SpscPush) {
            let a = &args[args.len() - 1];
            Self::check_call_arg_mode(a, ParamMode::Copy, diags);
            let expr = self.check_expr(&a.expr, Some(&t), diags);
            self.expect_type_eq(&t, &expr.ty.ty, a.span, diags);
            checked.push(HirCallArg {
                is_inout: false,
                mode: ParamMode::Copy,
                expr,
                span: a.span,
            });
        }
        let ret = match kind {
            K::SpscNew => Ty::Spsc(Channel, t, n),
            K::SpscSplit => Ty::Spsc(Split, t, n),
            K::SpscPush => Ty::Prim(PrimType::Bool),
            _ => Ty::Option(t),
        };
        HirExpr {
            kind: HirExprKind::Call {
                callee: Callee::Intrinsic(kind),
                args: checked,
            },
            ty: SpacedTy::host(ret),
            span,
        }
    }
    fn atomic_call(
        &mut self,
        name: &str,
        args: &[CallArg],
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        use crate::intrinsics::Ordering as O;
        use IntrinsicKind as K;
        let fail = |d: &mut DiagBag, code, msg: &str| {
            d.push(Diagnostic::error(code, span, msg));
            HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            }
        };
        let (values, orders) = match name {
            "dma_atomic_store_u32"
            | "dma_atomic_store_u64"
            | "dma_atomic_fetch_add_u32"
            | "dma_atomic_fetch_add_u64" => (3, 1),
            "dma_atomic_cas_u32" | "dma_atomic_cas_u64" => (4, 2),
            "atomic_load" => (1, 1),
            "atomic_cas" => (3, 2),
            _ => (2, 1),
        };
        if args.len() != values + orders {
            return fail(
                diags,
                ErrorCode::E0215_ARG_COUNT_MISMATCH,
                "wrong atomic argument count",
            );
        }
        let invalid = |d: &mut DiagBag| {
            fail(
                d,
                ErrorCode::E0808_INVALID_ATOMIC_ORDER,
                "invalid atomic memory ordering",
            )
        };
        if args[values..].iter().any(|a| a.is_inout) {
            return invalid(diags);
        }
        let Some(order) = O::parse(&args[values].expr) else {
            return invalid(diags);
        };
        if name.starts_with("dma_atomic_") {
            let i = if name.ends_with("u32") {
                IntPrim::U32
            } else {
                IntPrim::U64
            };
            let k = match name {
                "dma_atomic_fetch_add_u32" | "dma_atomic_fetch_add_u64" => {
                    K::DmaAtomicFetchAdd(i, order)
                }
                "dma_atomic_cas_u32" | "dma_atomic_cas_u64" => {
                    let Some(failure) =
                        O::parse(&args[values + 1].expr).filter(|f| order.permits_failure(*f))
                    else {
                        return invalid(diags);
                    };
                    K::DmaAtomicCas(i, order, failure)
                }
                "dma_atomic_load_u32" | "dma_atomic_load_u64"
                    if matches!(order, O::Relaxed | O::Acquire | O::SeqCst) =>
                {
                    K::DmaAtomicLoad(i, order)
                }
                "dma_atomic_store_u32" | "dma_atomic_store_u64"
                    if matches!(order, O::Relaxed | O::Release | O::SeqCst) =>
                {
                    K::DmaAtomicStore(i, order)
                }
                _ => return invalid(diags),
            };
            return self.check_intrinsic_call(k, &args[..values], None, span, diags);
        }
        let cell = self.check_expr(&args[0].expr, None, diags);
        if cell.ty.space != MemorySpace::Host
            && (cell.ty.space != MemorySpace::Enclave || name == "atomic_cas")
        {
            return fail(
                diags,
                ErrorCode::E0401_SPACE_MISMATCH,
                "atomic access requires host or enclave storage, and CAS requires host storage",
            );
        }
        let Ty::Atomic(i) = cell.ty.ty else {
            return fail(
                diags,
                ErrorCode::E0202_TYPE_MISMATCH,
                "expected an atomic cell",
            );
        };
        let kind = match name {
            "atomic_load" if matches!(order, O::Relaxed | O::Acquire | O::SeqCst) => {
                K::AtomicLoad(i, order)
            }
            "atomic_store" if matches!(order, O::Relaxed | O::Release | O::SeqCst) => {
                K::AtomicStore(i, order)
            }
            "atomic_fetch_add" => K::AtomicFetchAdd(i, order),
            "atomic_cas" => {
                let Some(f) = O::parse(&args[4].expr).filter(|f| order.permits_failure(*f)) else {
                    return invalid(diags);
                };
                K::AtomicCas(i, order, f)
            }
            _ => return invalid(diags),
        };
        let sig = intrinsic_sig(kind, self.type_env().target_layout);
        Self::check_call_arg_mode(&args[0], ParamMode::Let, diags);
        let space = cell.ty.space;
        let mut checked = vec![HirCallArg {
            mode: ParamMode::Let,
            is_inout: false,
            expr: cell,
            span: args[0].span,
        }];
        for a in &args[1..values] {
            Self::check_call_arg_mode(a, ParamMode::Copy, diags);
            let ty = Ty::Prim(PrimType::Int(i));
            let expr = self.check_expr(&a.expr, Some(&ty), diags);
            self.expect_type_eq(&ty, &expr.ty.ty, a.span, diags);
            checked.push(HirCallArg {
                mode: ParamMode::Copy,
                is_inout: false,
                expr,
                span: a.span,
            });
        }
        let ret_space = if sig.ret.ty == Ty::Unit {
            MemorySpace::Host
        } else {
            space
        };
        HirExpr {
            kind: HirExprKind::Call {
                callee: Callee::Intrinsic(kind),
                args: checked,
            },
            ty: SpacedTy::new(sig.ret.ty, ret_space),
            span,
        }
    }

    fn check_intrinsic_call(
        &mut self,
        kind: IntrinsicKind,
        args: &[CallArg],
        expected: Option<&Ty>,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        use crate::types::CapPolicyId;
        use silex_ast::CapPolicy;
        let triple = self.type_env().target_layout.triple;
        let tee_mmio = matches!(
            kind,
            IntrinsicKind::TeeTdxMmioRead(_)
                | IntrinsicKind::TeeSnpMmioRead(_)
                | IntrinsicKind::TeeTdxMmioWrite(_)
                | IntrinsicKind::TeeSnpMmioWrite(_)
        );
        if (tee_mmio
            || matches!(
                kind,
                IntrinsicKind::TeeSnpTakeVmpck
                    | IntrinsicKind::TeeTdxGetReport
                    | IntrinsicKind::TeeSnpExtendedGuestRequest
                    | IntrinsicKind::TeeSnpGuestRequest
                    | IntrinsicKind::TeeTdxGetQuote
            ))
            && triple != "x86_64-unknown-none-elf"
            || (kind.tee() || matches!(kind, IntrinsicKind::PioIn(_) | IntrinsicKind::PioOut(_)))
                && (self.is_kernel || !triple.starts_with("x86_64-"))
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                span,
                "port I/O or TEE operations require freestanding x86_64",
            ));
        }
        if let IntrinsicKind::Numeric(op) = kind
            && (triple == "riscv32imac-unknown-none-elf"
                || triple == "thumbv7em-none-eabihf"
                    && matches!(
                        op,
                        Numeric::F64FromBits
                            | Numeric::F64ToBits
                            | Numeric::F64ToF32
                            | Numeric::F32ToF64
                            | Numeric::F32Exp
                            | Numeric::F32Sin
                            | Numeric::F32Cos
                    ))
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                span,
                format!("numeric intrinsic {op:?} is unsupported on {triple}"),
            ));
        }
        if kind.wasi() && self.type_env().target_layout.triple != "wasm32-wasip1" {
            diags.push(Diagnostic::error(
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                span,
                "WASI requires wasm32-wasip1",
            ));
        }
        let target = match expected {
            Some(Ty::Cap(id)) if self.ascription == Some(span) => Some(*id),
            _ => None,
        };
        let invalid = |diags: &mut DiagBag| {
            diags.push(Diagnostic::error(
                ErrorCode::E0509_INVALID_CAP_POLICY,
                span,
                "expected an explicit capability type on this binding",
            ));
            HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            }
        };
        let kind = match kind {
            IntrinsicKind::ExtractProc => {
                let Some(id) = target else {
                    return invalid(diags);
                };
                if !matches!(
                    self.prog.resolved.policies.borrow().resolve(id),
                    CapPolicy::ProcExec(_)
                ) {
                    return invalid(diags);
                }
                IntrinsicKind::CapExtract(id)
            }
            IntrinsicKind::ExtractFs => {
                let Some(id) = target else {
                    return invalid(diags);
                };
                if !matches!(
                    self.prog.resolved.policies.borrow().resolve(id),
                    CapPolicy::Fs { .. }
                ) {
                    return invalid(diags);
                }
                IntrinsicKind::CapExtract(id)
            }
            IntrinsicKind::CapExtract(CapPolicyId::NET)
                if let Some(id) = target
                    && matches!(
                        self.prog.resolved.policies.borrow().resolve(id),
                        CapPolicy::NetAllowHost(_) | CapPolicy::NetListen(_)
                    ) =>
            {
                IntrinsicKind::CapExtract(id)
            }
            _ => kind,
        };
        if matches!(kind, IntrinsicKind::AtomicNew(IntPrim::U64))
            && !self.type_env().target_layout.supports_atomic_u64()
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                span,
                "AtomicU64 requires native 64-bit atomics",
            ));
        }
        if matches!(
            kind,
            IntrinsicKind::Host(_)
                | IntrinsicKind::Proc(_)
                | IntrinsicKind::MmapAsSlice
                | IntrinsicKind::Fs(_)
                | IntrinsicKind::Net(_)
        ) && (self.type_env().target_layout.is_wasm()
            || self.type_env().target_layout.is_bare_metal())
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                span,
                "native I/O requires a hosted target",
            ));
        }
        if self.is_kernel
            && matches!(
                kind,
                IntrinsicKind::MmapAsSlice
                    | IntrinsicKind::Fs(
                        crate::intrinsics::FsOp::MmapRo
                            | crate::intrinsics::FsOp::MmapRoStrict
                            | crate::intrinsics::FsOp::MmapClose
                    )
            )
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                span,
                "GPU kernels cannot use mapped snapshots",
            ));
        }
        let mut sig = intrinsic_sig(kind, self.type_env().target_layout);
        if let IntrinsicKind::Net(op) = kind {
            use crate::intrinsics::NetOp;
            let builtin = |name: &str| Ty::Struct {
                id: self.scope.struct_map[name],
                args: vec![],
            };
            match op {
                NetOp::ReactorPoll => {
                    sig.params[2].ty.ty = Ty::MutSlice(Box::new(builtin("NetEvent")));
                }
                NetOp::UdpRecvFrom => sig.params[2].ty.ty = builtin("NetAddrV4"),
                _ => {}
            }
        }
        if kind == IntrinsicKind::DmaReadPod {
            sig.ret.ty = expected.unwrap().clone();
        }
        if kind == IntrinsicKind::DmaWritePod {
            sig.params[2].ty.ty = expected.unwrap().clone();
        }
        if args.len() != sig.params.len() {
            diags.push(Diagnostic::error(
                if matches!(kind, IntrinsicKind::Host(_)) && args.len() < sig.params.len() {
                    ErrorCode::E0502_MISSING_CAP
                } else {
                    ErrorCode::E0215_ARG_COUNT_MISMATCH
                },
                span,
                format!(
                    "intrinsic expects {} argument(s), found {}",
                    sig.params.len(),
                    args.len()
                ),
            ));
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        }

        if kind == IntrinsicKind::Attenuate {
            let Some(to) = target else {
                return invalid(diags);
            };
            let arg = &args[0];
            Self::check_call_arg_mode(arg, ParamMode::Let, diags);
            let expr = self.check_expr(&arg.expr, None, diags);
            let Ty::Cap(from) = expr.ty.ty else {
                return invalid(diags);
            };
            let table = self.prog.resolved.policies.borrow();
            let allowed = if self.type_env().target_layout.triple == "wasm32-wasip1" {
                table.resolve(to).wasi_allows(table.resolve(from))
            } else {
                silex_ast::policy_subsumes(table.resolve(to), table.resolve(from))
            };
            if !allowed {
                diags.push(Diagnostic::error(
                    ErrorCode::E0507_CAP_ESCALATION,
                    span,
                    format!(
                        "cannot attenuate {} to {}",
                        table.resolve(from),
                        table.resolve(to)
                    ),
                ));
            }
            return HirExpr {
                kind: HirExprKind::Call {
                    callee: Callee::Intrinsic(kind),
                    args: vec![HirCallArg {
                        is_inout: false,
                        mode: ParamMode::Let,
                        expr,
                        span: arg.span,
                    }],
                },
                ty: SpacedTy::host(Ty::Cap(to)),
                span,
            };
        }
        if kind == IntrinsicKind::ArenaNew {
            if let Some(ty @ Ty::Arena { .. }) = expected {
                sig.ret.ty = ty.clone();
            } else {
                diags.push(Diagnostic::error(
                    ErrorCode::E0217_TYPE_MISMATCH,
                    span,
                    "Arena::new requires an arena destination",
                ));
                sig.ret.ty = Ty::Error;
            }
        }
        if kind == IntrinsicKind::ArenaAlloc
            && let Some(Ty::Result { ok, .. }) = expected
            && let Ty::MutSlice(elem) = ok.as_ref()
            && matches!(**elem, Ty::Prim(_))
            && let Ty::Result { ok: result, .. } = &mut sig.ret.ty
        {
            result.clone_from(ok);
        }
        if sig.is_generic_declassify {
            Self::check_call_arg_mode(&args[0], ParamMode::Let, diags);
            Self::check_call_arg_mode(&args[1], ParamMode::Let, diags);
            let val_hir = self.check_expr(&args[0].expr, expected, diags);
            let cap_ty = Ty::Cap(crate::types::CapPolicyId::DECLASSIFY);
            let cap_hir = self.check_expr(&args[1].expr, Some(&cap_ty), diags);
            self.expect_type_eq(&cap_ty, &cap_hir.ty.ty, args[1].span, diags);
            let ret_ty = SpacedTy::host(val_hir.ty.ty.clone());
            return HirExpr {
                kind: HirExprKind::Call {
                    callee: Callee::Intrinsic(kind),
                    args: vec![
                        HirCallArg {
                            is_inout: false,
                            mode: ParamMode::Let,
                            expr: val_hir,
                            span: args[0].span,
                        },
                        HirCallArg {
                            is_inout: false,
                            mode: ParamMode::Let,
                            expr: cap_hir,
                            span: args[1].span,
                        },
                    ],
                },
                ty: ret_ty,
                span,
            };
        }

        if self.type_env().target_layout.is_32bit()
            && matches!(
                kind,
                IntrinsicKind::DmaAtomicLoad(IntPrim::U64, _)
                    | IntrinsicKind::DmaAtomicStore(IntPrim::U64, _)
                    | IntrinsicKind::DmaAtomicFetchAdd(IntPrim::U64, _)
                    | IntrinsicKind::DmaAtomicCas(IntPrim::U64, _, _)
                    | IntrinsicKind::DmaRead(IntPrim::U64)
                    | IntrinsicKind::DmaWrite(IntPrim::U64)
                    | IntrinsicKind::MmioRead(IntPrim::U64)
                    | IntrinsicKind::MmioWrite(IntPrim::U64)
            )
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                span,
                "64-bit MMIO or DMA requires a 64-bit target",
            ));
        }
        let mut region_args;
        let args = if kind == IntrinsicKind::MmioRegion {
            region_args = args.to_vec();
            for (i, a) in region_args.iter_mut().enumerate().skip(2) {
                let value = match (i, &a.expr.kind) {
                    (2, ExprKind::Ident(n)) => match n.name.as_str() {
                        "ReadOnly" => 1,
                        "WriteOnly" => 2,
                        "ReadWrite" => 3,
                        _ => 0,
                    },
                    (3, _) => mmio_mask(&a.expr).unwrap_or(0),
                    (
                        2,
                        ExprKind::Literal(Literal::Int {
                            value,
                            negative: false,
                            ..
                        }),
                    ) if (1..=3).contains(value) => *value,
                    _ => 0,
                };
                if i == 3 && value & 2 != 0 && self.type_env().target_layout.is_32bit() {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0604_UNSUPPORTED_TARGET,
                        a.span,
                        "64-bit MMIO requires a 64-bit target",
                    ));
                }
                if value == 0 {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        a.span,
                        "invalid MMIO permission or access width",
                    ));
                }
                a.expr.kind = ExprKind::Literal(Literal::Int {
                    value,
                    negative: false,
                    suffix: Some(IntPrim::U64),
                });
            }
            &region_args[..]
        } else {
            args
        };
        let mut hir_args = Vec::with_capacity(args.len());
        let mut arg_space = MemorySpace::Host;
        let mut read_only = false;
        let mut proc_brand = None;
        let mut fd_root = None;
        for (arg, param) in args.iter().zip(sig.params.iter_mut()) {
            if let Ty::WasiFd(root) = &mut param.ty.ty
                && let Some(actual) = fd_root.take()
            {
                *root = actual;
            }
            Self::check_call_arg_mode(arg, param.mode, diags);
            let a_hir = self.check_expr(&arg.expr, Some(&param.ty.ty), diags);
            if tee_mmio && param.mode == ParamMode::Inout && a_hir.ty.space != MemorySpace::Host {
                diags.push(
                    Diagnostic::error(
                        ErrorCode::E0401_SPACE_MISMATCH,
                        arg.span,
                        "TEE MMIO output requires @host storage",
                    )
                    .with_expected_actual("@host", format!("@{}", a_hir.ty.space.as_str())),
                );
            }
            if self.type_env().target_layout.is_32bit()
                && (kind == IntrinsicKind::MmioRegion
                    || matches!(
                        kind,
                        IntrinsicKind::MmioRead(_) | IntrinsicKind::MmioWrite(_)
                    ) && hir_args.len() == 1)
                && matches!(a_hir.kind,HirExprKind::IntLit{value,..} if value>u128::from(u32::MAX))
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    arg.span,
                    "MMIO word exceeds target address width",
                ));
            }
            if param.mode == ParamMode::Inout {
                self.check_mutable_place(&arg.expr, &a_hir, false, diags);
            }
            if matches!(
                kind,
                IntrinsicKind::Numeric(_)
                    | IntrinsicKind::CtEq
                    | IntrinsicKind::CtSelect
                    | IntrinsicKind::CtEqBytes
            ) {
                match a_hir.ty.space {
                    MemorySpace::DmaShared => diags.push(Diagnostic::error(
                        ErrorCode::E0414_DMA_DIRECT_ACCESS,
                        arg.span,
                        "copy DMA data before comparison",
                    )),
                    MemorySpace::Gpu if self.is_kernel => {}
                    MemorySpace::GpuShared | MemorySpace::Gpu => diags.push(Diagnostic::error(
                        ErrorCode::E0415_GPU_HOST_DEREF,
                        arg.span,
                        "copy GPU data before comparison",
                    )),
                    MemorySpace::Host | MemorySpace::Enclave => {}
                }
            }
            if matches!(kind, IntrinsicKind::CapExtract(_)) && a_hir.ty.ty != Ty::RootCap {
                diags.push(Diagnostic::error(
                    ErrorCode::E0501_CAP_FORGE,
                    arg.span,
                    "capability extraction requires RootCap",
                ));
            }
            if let IntrinsicKind::Proc(op) = kind
                && matches!(param.ty.ty, Ty::Cap(_) | Ty::ProcHandle(..))
            {
                use crate::intrinsics::ProcOp;
                use silex_ast::ProcHandle;
                let brand = match (&param.ty.ty, &a_hir.ty.ty) {
                    (Ty::Cap(_), Ty::Cap(id)) => Some(*id),
                    (Ty::ProcHandle(k, _), Ty::ProcHandle(actual, id)) if k == actual => Some(*id),
                    _ => None,
                };
                if let Some(id) = brand
                    && (if op.stdio() {
                        id == CapPolicyId::STDIO
                    } else {
                        matches!(
                            self.prog.resolved.policies.borrow().resolve(id),
                            CapPolicy::ProcExec(_)
                        )
                    })
                    && *proc_brand.get_or_insert(id) == id
                {
                    if let Ty::Result { ok, .. } = &mut sig.ret.ty {
                        match op {
                            ProcOp::Pipe => {
                                **ok = crate::resolve::proc_type(
                                    ProcHandle::PipePair,
                                    id,
                                    self.scope.struct_map["PipePair"],
                                );
                            }
                            ProcOp::Spawn | ProcOp::SpawnIo => {
                                **ok = Ty::ProcHandle(ProcHandle::ProcessHandle, id);
                            }
                            ProcOp::StdioTake => {
                                **ok = Ty::Struct {
                                    id: self.scope.struct_map["StdioPair"],
                                    args: vec![],
                                }
                            }
                            ProcOp::Wait | ProcOp::WaitTimeout | ProcOp::Kill => {
                                **ok = Ty::Struct {
                                    id: self.scope.struct_map["ProcExit"],
                                    args: vec![],
                                };
                            }
                            _ => {}
                        }
                    }
                } else {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        arg.span,
                        "expected matching process policy and handle kind",
                    ));
                }
            } else if let IntrinsicKind::Net(op) = kind
                && matches!(param.ty.ty, Ty::Cap(_) | Ty::NetHandle(..))
            {
                let id = match (&param.ty.ty, &a_hir.ty.ty) {
                    (Ty::Cap(_), Ty::Cap(id)) => Some(*id),
                    (Ty::NetHandle(k, _), Ty::NetHandle(actual, id)) if k == actual => Some(*id),
                    _ => None,
                };
                if let Some(id) = id
                    && op.accepts(self.prog.resolved.policies.borrow().resolve(id))
                {
                    if let Some(k) = op.output()
                        && let Ty::Result { ok, .. } = &mut sig.ret.ty
                    {
                        **ok = Ty::NetHandle(k, id);
                    }
                } else {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0511_NET_CAP_MISMATCH,
                        arg.span,
                        "expected a matching network handle or policy with a valid endpoint",
                    ));
                }
            } else if kind == IntrinsicKind::SecureZero {
                if !matches!(&a_hir.ty.ty,Ty::MutSlice(t) if matches!(**t,Ty::Prim(PrimType::Int(IntPrim::U8|IntPrim::U16|IntPrim::U32|IntPrim::U64|IntPrim::Usize))))
                {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        arg.span,
                        "secure_zero needs a mutable unsigned integer slice",
                    ));
                }
                if !matches!(a_hir.ty.space, MemorySpace::Host | MemorySpace::Enclave) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0401_SPACE_MISMATCH,
                        arg.span,
                        "secure_zero requires host or enclave storage",
                    ));
                }
            } else if kind == IntrinsicKind::MmapAsSlice {
                if !matches!(a_hir.ty.ty, Ty::MmapRo(_)) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        arg.span,
                        "expected MmapRo",
                    ));
                }
            } else if let IntrinsicKind::Fs(op) = kind
                && hir_args.is_empty()
            {
                use crate::intrinsics::FsOp;
                let id = match (&a_hir.ty.ty, op) {
                    (Ty::Cap(id), FsOp::Open) | (Ty::MmapRo(id), FsOp::MmapClose) => Some(*id),
                    (Ty::FileHandle(id), op) if !matches!(op, FsOp::Open | FsOp::MmapClose) => {
                        Some(*id)
                    }
                    _ => None,
                };
                let policies = self.prog.resolved.policies.borrow();
                if let Some(id) = id
                    && let CapPolicy::Fs { mode, .. } = policies.resolve(id)
                {
                    read_only = *mode == silex_ast::FsMode::ReadOnly;
                    if !op.allows_mode(*mode) {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0510_FS_CAP_MISMATCH,
                            arg.span,
                            if read_only {
                                "operation requires ReadWrite"
                            } else if matches!(op, FsOp::MmapRo | FsOp::MmapRoStrict) {
                                "snapshot requires ReadOnly"
                            } else {
                                "operation requires ReadOnly"
                            },
                        ));
                    }
                    if matches!(op, FsOp::MmapRo | FsOp::MmapRoStrict)
                        && let Ty::Result { ok, .. } = &mut sig.ret.ty
                    {
                        **ok = Ty::MmapRo(id);
                    }
                    if op == FsOp::Open
                        && let Ty::Result { ok, .. } = &mut sig.ret.ty
                    {
                        **ok = Ty::FileHandle(id);
                    }
                } else {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0510_FS_CAP_MISMATCH,
                        arg.span,
                        "expected a matching filesystem capability or file handle",
                    ));
                }
            } else if let IntrinsicKind::Host(op) = kind
                && hir_args.is_empty()
                && a_hir.ty.ty != Ty::Cap(op.token())
            {
                diags.push(
                    Diagnostic::error(
                        ErrorCode::E0502_MISSING_CAP,
                        arg.span,
                        "expected explicit host capability token",
                    )
                    .with_required_capability(
                        if op.token() == CapPolicyId::ARGS {
                            "Args"
                        } else if op.clock() {
                            "Clock"
                        } else {
                            "Rng"
                        },
                    ),
                );
            } else if kind.wasi()
                && let (Ty::Cap(required), Ty::Cap(actual)) = (&param.ty.ty, &a_hir.ty.ty)
            {
                let policies = self.prog.resolved.policies.borrow();
                let actual = policies.resolve(*actual);
                let requirement = kind.wasi_requirement(policies.resolve(*required), actual);
                if !requirement.wasi_allows(actual) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0507_CAP_ESCALATION,
                        arg.span,
                        format!("operation requires {requirement}"),
                    ));
                }
                if let CapPolicy::Fs { root, .. } = actual {
                    if let Ty::Result { ok, .. } = &mut sig.ret.ty
                        && let Ty::WasiFd(brand) = ok.as_mut()
                    {
                        brand.clone_from(root);
                    }
                    fd_root = Some(root.clone());
                }
            } else if matches!(param.ty.ty, Ty::Cap(crate::types::CapPolicyId::GPU))
                && matches!(
                    a_hir.ty.ty,
                    Ty::Cap(crate::types::CapPolicyId::GPU_CONFIDENTIAL)
                )
            {
                // Attested authority also permits ordinary GPU operations.
            } else if matches!(
                kind,
                IntrinsicKind::Numeric(_)
                    | IntrinsicKind::CopyFromGpu
                    | IntrinsicKind::CopyToGpu
                    | IntrinsicKind::DmaAtomicLoad(..)
                    | IntrinsicKind::DmaRead(_)
                    | IntrinsicKind::DmaReadPod
                    | IntrinsicKind::CopyFromDma
            ) && matches!((&param.ty.ty,&a_hir.ty.ty),(Ty::Slice(a),Ty::MutSlice(b)) if a==b)
            {
                // These operations only read their source.
            } else if kind != IntrinsicKind::DmaWritePod && matches!(param.ty.ty, Ty::TypeParam(_))
            {
                if !matches!(a_hir.ty.ty, Ty::Arena { .. })
                    || !matches!(a_hir.kind, HirExprKind::Local(_))
                {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        arg.span,
                        "expected an arena place",
                    ));
                }
            } else {
                self.expect_type_eq(&param.ty.ty, &a_hir.ty.ty, arg.span, diags);
            }
            if read_only
                && kind == IntrinsicKind::Fs(crate::intrinsics::FsOp::Open)
                && hir_args.len() == 2
                && crate::comptime::constant_flags(&a_hir, self.prog.resolved)
                    .is_some_and(|v| v & 0x3e != 0)
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0510_FS_CAP_MISMATCH,
                    arg.span,
                    "write flags require ReadWrite",
                ));
            }
            arg_space = join_space(arg_space, a_hir.ty.space);
            hir_args.push(HirCallArg {
                is_inout: arg.is_inout,
                mode: param.mode,
                expr: a_hir,
                span: arg.span,
            });
        }

        // Preserve secrecy space for pure arithmetic/byte-order intrinsics.
        let out_space = match kind {
            IntrinsicKind::TeeTdxGetReport => MemorySpace::Host,
            k if k.wasi()
                || matches!(
                    k,
                    IntrinsicKind::Host(_)
                        | IntrinsicKind::Proc(_)
                        | IntrinsicKind::MmapAsSlice
                        | IntrinsicKind::Fs(_)
                        | IntrinsicKind::Net(_)
                ) =>
            {
                MemorySpace::Host
            }
            IntrinsicKind::DmaAtomicLoad(..)
            | IntrinsicKind::DmaAtomicStore(..)
            | IntrinsicKind::DmaAtomicFetchAdd(..)
            | IntrinsicKind::DmaAtomicCas(..)
            | IntrinsicKind::SecureZero
            | IntrinsicKind::ArenaReset => MemorySpace::Host,
            IntrinsicKind::GpuLaunch(_)
            | IntrinsicKind::CopyToGpu
            | IntrinsicKind::CopyFromGpu
            | IntrinsicKind::GpuThreadIdX
            | IntrinsicKind::GpuBlockIdX
            | IntrinsicKind::GpuGridDimX
            | IntrinsicKind::GpuBlockDimX
            | IntrinsicKind::CapExtract(_)
            | IntrinsicKind::DmaRead(_)
            | IntrinsicKind::DmaReadPod
            | IntrinsicKind::DmaWritePod
            | IntrinsicKind::DmaWrite(_)
            | IntrinsicKind::CopyFromDma
            | IntrinsicKind::CopyToDma
            | IntrinsicKind::TeeSnpTakeVmpck
            | IntrinsicKind::TeeSnpExtendedGuestRequest
            | IntrinsicKind::TeeSnpGuestRequest
            | IntrinsicKind::TeeTdxGetQuote
            | IntrinsicKind::Declassify => sig.ret.space,
            IntrinsicKind::ArenaAlloc => hir_args[0].expr.ty.space,
            _ => join_space(sig.ret.space, arg_space),
        };

        HirExpr {
            kind: HirExprKind::Call {
                callee: Callee::Intrinsic(kind),
                args: hir_args,
            },
            ty: SpacedTy::new(sig.ret.ty, out_space),
            span,
        }
    }

    fn check_call_arg_mode(arg: &CallArg, mode: ParamMode, diags: &mut DiagBag) {
        Self::check_mode(arg.is_inout, arg.span, mode, diags);
    }
    fn check_mode(is_inout: bool, span: Span, mode: ParamMode, diags: &mut DiagBag) {
        match mode {
            ParamMode::Inout if !is_inout => {
                diags.push(Diagnostic::error(
                    ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                    span,
                    "expected `inout` at call site for `inout` parameter",
                ));
            }
            ParamMode::Let | ParamMode::Sink | ParamMode::Copy if is_inout => {
                diags.push(Diagnostic::error(
                    ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                    span,
                    format!("unexpected `inout` for `{}` parameter", mode.as_str()),
                ));
            }
            _ => {}
        }
    }

    fn check_field(
        &mut self,
        base: &Expr,
        field: &silex_ast::Ident,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        let base_hir = self.check_expr(base, None, diags);
        self.checked_field(base_hir, field, span, diags)
    }
    fn checked_field(
        &self,
        base_hir: HirExpr,
        field: &silex_ast::Ident,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        match &base_hir.ty.ty {
            Ty::Spsc(crate::types::SpscRole::Split, t, n)
                if matches!(field.name.as_str(), "producer" | "consumer") =>
            {
                use crate::types::SpscRole::{Consumer, Producer};
                let (role, idx) = if field.name == "producer" {
                    (Producer, 0)
                } else {
                    (Consumer, 1)
                };
                let ty = SpacedTy::host(Ty::Spsc(role, t.clone(), *n));
                HirExpr {
                    kind: HirExprKind::Field {
                        base: Box::new(base_hir),
                        field_idx: idx,
                        field_name: field.name.clone(),
                    },
                    ty,
                    span,
                }
            }
            Ty::Slice(_) | Ty::MutSlice(_) | Ty::ProjectedArray { .. } | Ty::Array { .. }
                if field.name == "len" =>
            {
                let space = if base_hir.dma_descriptor() {
                    MemorySpace::Host
                } else {
                    base_hir.ty.space
                };
                HirExpr {
                    kind: HirExprKind::SliceLen {
                        base: Box::new(base_hir),
                    },
                    ty: SpacedTy::new(Ty::Prim(PrimType::Int(IntPrim::Usize)), space),
                    span,
                }
            }
            Ty::Struct { id, args } => {
                let sdef = &self.prog.resolved.structs[id.0 as usize];
                let Some((fidx, fdef)) = sdef
                    .fields
                    .iter()
                    .enumerate()
                    .find(|(_, f)| f.name == field.name)
                else {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0208_UNKNOWN_IDENT,
                        field.span,
                        format!("struct `{}` has no field `{}`", sdef.name, field.name),
                    ));
                    return HirExpr {
                        kind: HirExprKind::Error,
                        ty: SpacedTy::error(),
                        span,
                    };
                };
                if !fdef.is_pub && sdef.module_path != self.scope.module_path {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0308_PRIVATE_FIELD,
                        field.span,
                        format!(
                            "field `{}` of struct `{}` is private",
                            field.name, sdef.name
                        ),
                    ));
                }
                let concrete_ty = fdef.ty.ty.substitute(args);
                let space = join_space(base_hir.ty.space, fdef.ty.space);
                HirExpr {
                    kind: HirExprKind::Field {
                        base: Box::new(base_hir),
                        field_idx: fidx,
                        field_name: field.name.clone(),
                    },
                    ty: SpacedTy::new(concrete_ty, space),
                    span,
                }
            }
            Ty::Error => HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            },
            other => {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    field.span,
                    format!(
                        "cannot access field `{}` on type `{}`",
                        field.name,
                        self.fmt_ty(other)
                    ),
                ));
                HirExpr {
                    kind: HirExprKind::Error,
                    ty: SpacedTy::error(),
                    span,
                }
            }
        }
    }

    fn check_index(
        &mut self,
        base: &Expr,
        index: &Expr,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        let base_hir = self.check_expr(base, None, diags);
        let usize_ty = Ty::Prim(PrimType::Int(IntPrim::Usize));
        let idx_hir = self.check_expr(index, Some(&usize_ty), diags);
        self.expect_type_eq(&usize_ty, &idx_hir.ty.ty, index.span, diags);

        let elem_ty = match &base_hir.ty.ty {
            Ty::ProjectedArray { elem, .. }
            | Ty::Array { elem, .. }
            | Ty::Slice(elem)
            | Ty::MutSlice(elem) => (**elem).clone(),
            Ty::Error => Ty::Error,
            other => {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    base.span,
                    format!("cannot index into type `{}`", self.fmt_ty(other)),
                ));
                Ty::Error
            }
        };
        let space = join_space(base_hir.ty.space, idx_hir.ty.space);
        HirExpr {
            kind: HirExprKind::Index {
                base: Box::new(base_hir),
                index: Box::new(idx_hir),
            },
            ty: SpacedTy::new(elem_ty, space),
            span,
        }
    }

    fn check_slice(
        &mut self,
        base: &Expr,
        start: Option<&Expr>,
        end: Option<&Expr>,
        expected: Option<&Ty>,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        let base_hir = self.check_expr(base, None, diags);
        let usize_ty = Ty::Prim(PrimType::Int(IntPrim::Usize));
        let mut space = base_hir.ty.space;
        if self.is_kernel && matches!(base_hir.ty.ty, Ty::Array { .. }) {
            diags.push(Diagnostic::error(
                ErrorCode::E0401_SPACE_MISMATCH,
                span,
                "shared storage cannot form a slice",
            ));
        }
        let start_hir = start.map(|s| {
            let h = self.check_expr(s, Some(&usize_ty), diags);
            self.expect_type_eq(&usize_ty, &h.ty.ty, s.span, diags);
            space = join_space(space, h.ty.space);
            Box::new(h)
        });
        let end_hir = end.map(|e| {
            let h = self.check_expr(e, Some(&usize_ty), diags);
            self.expect_type_eq(&usize_ty, &h.ty.ty, e.span, diags);
            space = join_space(space, h.ty.space);
            Box::new(h)
        });

        let elem_ty = match &base_hir.ty.ty {
            Ty::ProjectedArray { elem, .. }
            | Ty::Array { elem, .. }
            | Ty::Slice(elem)
            | Ty::MutSlice(elem) => (**elem).clone(),
            Ty::Error => Ty::Error,
            other => {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    base.span,
                    format!("cannot slice type `{}`", self.fmt_ty(other)),
                ));
                Ty::Error
            }
        };

        let want_mut = matches!(expected, Some(Ty::MutSlice(_)));
        if want_mut && !self.is_mutable_slice_base(&base_hir) {
            diags.push(Diagnostic::error(
                ErrorCode::E0205_MUT_SLICE_FROM_IMMUT,
                span,
                "cannot create `MutSlice` from an immutable value",
            ));
        }

        let res_ty = if elem_ty.is_error() {
            Ty::Error
        } else if want_mut {
            Ty::MutSlice(Box::new(elem_ty))
        } else {
            Ty::Slice(Box::new(elem_ty))
        };

        HirExpr {
            kind: HirExprKind::Slice {
                base: Box::new(base_hir),
                start: start_hir,
                end: end_hir,
                is_mut: want_mut,
            },
            ty: SpacedTy::new(res_ty, space),
            span,
        }
    }

    fn check_try(
        &mut self,
        inner: &Expr,
        expected: Option<&Ty>,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        let hint = match (expected, &self.ret_ty.ty) {
            (Some(view @ Ty::MutSlice(_)), Ty::Result { err, .. }) => Some(Ty::Result {
                ok: Box::new(view.clone()),
                err: err.clone(),
            }),
            _ => None,
        };
        let inner_hir = self.check_expr(inner, hint.as_ref(), diags);
        let space = inner_hir.ty.space;
        match (&inner_hir.ty.ty.clone(), &self.ret_ty.ty) {
            (Ty::Option(ok), Ty::Option(_)) => HirExpr {
                kind: HirExprKind::Try(Box::new(inner_hir)),
                ty: SpacedTy::new((**ok).clone(), space),
                span,
            },
            (Ty::Result { ok, err }, Ty::Result { err: ret_err, .. }) => {
                self.expect_type_eq(ret_err, err, span, diags);
                HirExpr {
                    kind: HirExprKind::Try(Box::new(inner_hir)),
                    ty: SpacedTy::new((**ok).clone(), space),
                    span,
                }
            }
            (Ty::Error, _) => HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            },
            _ => {
                diags.push(Diagnostic::error(
                    ErrorCode::E0216_INVALID_TRY_CONTEXT,
                    span,
                    format!(
                        "`?` cannot be used on `{}` in a function returning `{}`",
                        self.fmt_ty(&inner_hir.ty.ty),
                        self.fmt_ty(&self.ret_ty.ty)
                    ),
                ));
                HirExpr {
                    kind: HirExprKind::Error,
                    ty: SpacedTy::error(),
                    span,
                }
            }
        }
    }

    fn check_if(
        &mut self,
        cond: &Expr,
        then_block: &Block,
        else_branch: Option<&ElseBranch>,
        expected: Option<&Ty>,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        let bool_ty = Ty::Prim(PrimType::Bool);
        let cond_hir = self.check_expr(cond, Some(&bool_ty), diags);
        self.expect_type_eq(&bool_ty, &cond_hir.ty.ty, cond.span, diags);

        let then_hir = self.check_block(then_block, expected, diags);
        if let Some(eb) = else_branch {
            let else_hir = match eb {
                ElseBranch::Block(b) => {
                    let hb = self.check_block(b, expected.or(Some(&then_hir.ty.ty)), diags);
                    let ty = hb.ty.clone();
                    HirExpr {
                        kind: HirExprKind::Block(hb),
                        ty,
                        span: b.span,
                    }
                }
                ElseBranch::If(e) => self.check_expr(e, expected.or(Some(&then_hir.ty.ty)), diags),
            };
            let mut res_ty = if then_hir.ty.ty.is_never() {
                else_hir.ty.clone()
            } else if else_hir.ty.ty.is_never() {
                then_hir.ty.clone()
            } else {
                self.expect_type_eq(&then_hir.ty.ty, &else_hir.ty.ty, else_hir.span, diags);
                SpacedTy::new(
                    then_hir.ty.ty.clone(),
                    join_space(then_hir.ty.space, else_hir.ty.space),
                )
            };
            if !matches!(res_ty.ty, Ty::Unit | Ty::Never) {
                res_ty.space = join_space(res_ty.space, cond_hir.ty.space);
            }
            HirExpr {
                kind: HirExprKind::If {
                    cond: Box::new(cond_hir),
                    then_block: then_hir,
                    else_branch: Some(Box::new(else_hir)),
                },
                ty: res_ty,
                span,
            }
        } else {
            if !then_hir.ty.ty.is_never() {
                self.expect_type_eq(&Ty::Unit, &then_hir.ty.ty, then_block.span, diags);
            }
            HirExpr {
                kind: HirExprKind::If {
                    cond: Box::new(cond_hir),
                    then_block: then_hir,
                    else_branch: None,
                },
                ty: SpacedTy::unit(),
                span,
            }
        }
    }

    fn check_match(
        &mut self,
        scrutinee: &Expr,
        arms: &[silex_ast::MatchArm],
        expected: Option<&Ty>,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirExpr {
        let scrut_hir = self.check_expr(scrutinee, None, diags);
        let scrut_ty = scrut_hir.ty.clone();

        let mut hir_arms = Vec::with_capacity(arms.len());
        let mut arm_ty: Option<SpacedTy> = expected.map(|t| SpacedTy::host(t.clone()));
        let mut result_ty: Option<SpacedTy> = None;

        for arm in arms {
            self.push_scope();
            let pat_hir = self.check_pattern(&arm.pattern, &scrut_ty, diags);
            let exp_ref = arm_ty.as_ref().map(|t| &t.ty);
            let body_hir = self.check_expr(&arm.body, exp_ref, diags);
            self.pop_scope();

            if !body_hir.ty.ty.is_never() && !body_hir.ty.ty.is_error() {
                if let Some(ref mut cur) = result_ty {
                    self.expect_type_eq(&cur.ty, &body_hir.ty.ty, arm.body.span, diags);
                    cur.space = join_space(cur.space, body_hir.ty.space);
                } else {
                    result_ty = Some(body_hir.ty.clone());
                    if arm_ty.is_none() {
                        arm_ty = Some(body_hir.ty.clone());
                    }
                }
            }

            hir_arms.push(HirMatchArm {
                pattern: pat_hir,
                body: body_hir,
                span: arm.span,
            });
        }

        // Check match exhaustiveness (E0210).
        if !scrut_ty.ty.is_error() {
            let pats: Vec<&HirPattern> = hir_arms.iter().map(|a| &a.pattern).collect();
            if !self.is_exhaustive(&scrut_ty.ty, &pats) {
                diags.push(Diagnostic::error(
                    ErrorCode::E0210_NON_EXHAUSTIVE_MATCH,
                    span,
                    format!(
                        "non-exhaustive `match` on type `{}`",
                        self.fmt_ty(&scrut_ty.ty)
                    ),
                ));
            }
        }

        let mut final_ty = result_ty.unwrap_or_else(SpacedTy::never);
        if !matches!(final_ty.ty, Ty::Unit | Ty::Never) {
            final_ty.space = join_space(final_ty.space, scrut_ty.space);
        }

        HirExpr {
            kind: HirExprKind::Match {
                scrutinee: Box::new(scrut_hir),
                arms: hir_arms,
            },
            ty: final_ty,
            span,
        }
    }

    fn check_pattern(
        &mut self,
        pat: &Pattern,
        expected: &SpacedTy,
        diags: &mut DiagBag,
    ) -> HirPattern {
        if matches!(expected.ty, Ty::Arena { .. }) {
            diags.push(Diagnostic::error(
                ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                pat.span,
                "arena cannot be bound by a pattern",
            ));
        }
        match &pat.kind {
            PatternKind::Wildcard => HirPattern {
                kind: HirPatternKind::Wildcard,
                ty: expected.clone(),
                span: pat.span,
            },
            PatternKind::Ident(ident) => {
                let lid = self.add_local(
                    ident.name.clone(),
                    expected.clone(),
                    false,
                    None,
                    ident.span,
                );
                HirPattern {
                    kind: HirPatternKind::Binding(lid),
                    ty: expected.clone(),
                    span: pat.span,
                }
            }
            PatternKind::Literal(lit) => match lit {
                Literal::Bool(b) => {
                    self.expect_type_eq(&Ty::Prim(PrimType::Bool), &expected.ty, pat.span, diags);
                    HirPattern {
                        kind: HirPatternKind::BoolLit(*b),
                        ty: expected.clone(),
                        span: pat.span,
                    }
                }
                Literal::Byte(b) => {
                    self.expect_type_eq(
                        &Ty::Prim(PrimType::Int(IntPrim::U8)),
                        &expected.ty,
                        pat.span,
                        diags,
                    );
                    HirPattern {
                        kind: HirPatternKind::ByteLit(*b),
                        ty: expected.clone(),
                        span: pat.span,
                    }
                }
                Literal::Int {
                    value,
                    negative,
                    suffix,
                } => {
                    let Some(target) = expected.ty.as_int() else {
                        if !expected.ty.is_error() {
                            diags.push(Diagnostic::error(
                                ErrorCode::E0202_TYPE_MISMATCH,
                                pat.span,
                                format!(
                                    "integer pattern cannot match type `{}`",
                                    self.fmt_ty(&expected.ty)
                                ),
                            ));
                        }
                        return HirPattern {
                            kind: HirPatternKind::Error,
                            ty: expected.clone(),
                            span: pat.span,
                        };
                    };
                    if let Some(suf) = suffix
                        && *suf != target
                    {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0202_TYPE_MISMATCH,
                            pat.span,
                            format!(
                                "pattern suffix `{}` does not match `{}`",
                                suf.as_str(),
                                target.as_str()
                            ),
                        ));
                    }
                    if !int_literal_fits(*value, *negative, target, self.type_env().target_layout) {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0202_TYPE_MISMATCH,
                            pat.span,
                            format!("integer pattern out of range for `{}`", target.as_str()),
                        ));
                    }
                    HirPattern {
                        kind: HirPatternKind::IntLit {
                            ty: target,
                            value: *value,
                            negative: *negative,
                        },
                        ty: expected.clone(),
                        span: pat.span,
                    }
                }
                Literal::StaticStr(_) | Literal::ByteStr(_) => {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        pat.span,
                        "byte-string literals are not supported in patterns",
                    ));
                    HirPattern {
                        kind: HirPatternKind::Error,
                        ty: expected.clone(),
                        span: pat.span,
                    }
                }
            },
            PatternKind::EnumVariant {
                enum_name,
                variant,
                args,
            } => self.check_enum_pattern(enum_name, variant, args, expected, pat.span, diags),
            PatternKind::Struct { name, fields } => {
                self.check_struct_pattern(name, fields, expected, pat.span, diags)
            }
        }
    }

    fn check_enum_pattern(
        &mut self,
        enum_name: &silex_ast::Ident,
        variant: &silex_ast::Ident,
        args: &[Pattern],
        expected: &SpacedTy,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirPattern {
        if enum_name.name == "Option" {
            let Ty::Option(inner) = &expected.ty else {
                if !expected.ty.is_error() {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        span,
                        format!(
                            "`Option` pattern cannot match type `{}`",
                            self.fmt_ty(&expected.ty)
                        ),
                    ));
                }
                return HirPattern {
                    kind: HirPatternKind::Error,
                    ty: expected.clone(),
                    span,
                };
            };
            match variant.name.as_str() {
                "None" => {
                    if !args.is_empty() {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0215_ARG_COUNT_MISMATCH,
                            span,
                            "`Option::None` pattern takes 0 arguments",
                        ));
                    }
                    return HirPattern {
                        kind: HirPatternKind::EnumVariant {
                            kind: EnumCtorKind::OptionNone((**inner).clone()),
                            args: Vec::new(),
                        },
                        ty: expected.clone(),
                        span,
                    };
                }
                "Some" => {
                    if args.len() != 1 {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0215_ARG_COUNT_MISMATCH,
                            span,
                            "`Option::Some` pattern expects 1 argument",
                        ));
                        return HirPattern {
                            kind: HirPatternKind::Error,
                            ty: expected.clone(),
                            span,
                        };
                    }
                    let sub_ty = SpacedTy::new((**inner).clone(), expected.space);
                    let sub_pat = self.check_pattern(&args[0], &sub_ty, diags);
                    return HirPattern {
                        kind: HirPatternKind::EnumVariant {
                            kind: EnumCtorKind::OptionSome((**inner).clone()),
                            args: vec![sub_pat],
                        },
                        ty: expected.clone(),
                        span,
                    };
                }
                _ => {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0208_UNKNOWN_IDENT,
                        variant.span,
                        format!("`Option` has no variant `{}`", variant.name),
                    ));
                    return HirPattern {
                        kind: HirPatternKind::Error,
                        ty: expected.clone(),
                        span,
                    };
                }
            }
        }

        if enum_name.name == "Result" {
            let Ty::Result { ok, err } = &expected.ty else {
                if !expected.ty.is_error() {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        span,
                        format!(
                            "`Result` pattern cannot match type `{}`",
                            self.fmt_ty(&expected.ty)
                        ),
                    ));
                }
                return HirPattern {
                    kind: HirPatternKind::Error,
                    ty: expected.clone(),
                    span,
                };
            };
            match variant.name.as_str() {
                "Ok" => {
                    if args.len() != 1 {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0215_ARG_COUNT_MISMATCH,
                            span,
                            "`Result::Ok` pattern expects 1 argument",
                        ));
                        return HirPattern {
                            kind: HirPatternKind::Error,
                            ty: expected.clone(),
                            span,
                        };
                    }
                    let sub_ty = SpacedTy::new((**ok).clone(), expected.space);
                    let sub_pat = self.check_pattern(&args[0], &sub_ty, diags);
                    return HirPattern {
                        kind: HirPatternKind::EnumVariant {
                            kind: EnumCtorKind::ResultOk {
                                ok: (**ok).clone(),
                                err: (**err).clone(),
                            },
                            args: vec![sub_pat],
                        },
                        ty: expected.clone(),
                        span,
                    };
                }
                "Err" => {
                    if args.len() != 1 {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0215_ARG_COUNT_MISMATCH,
                            span,
                            "`Result::Err` pattern expects 1 argument",
                        ));
                        return HirPattern {
                            kind: HirPatternKind::Error,
                            ty: expected.clone(),
                            span,
                        };
                    }
                    let sub_ty = SpacedTy::new((**err).clone(), expected.space);
                    let sub_pat = self.check_pattern(&args[0], &sub_ty, diags);
                    return HirPattern {
                        kind: HirPatternKind::EnumVariant {
                            kind: EnumCtorKind::ResultErr {
                                ok: (**ok).clone(),
                                err: (**err).clone(),
                            },
                            args: vec![sub_pat],
                        },
                        ty: expected.clone(),
                        span,
                    };
                }
                _ => {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0208_UNKNOWN_IDENT,
                        variant.span,
                        format!("`Result` has no variant `{}`", variant.name),
                    ));
                    return HirPattern {
                        kind: HirPatternKind::Error,
                        ty: expected.clone(),
                        span,
                    };
                }
            }
        }

        let mut lookup = &enum_name.name;
        if let Ty::Enum { id, .. } = &expected.ty {
            let concrete = &self.prog.resolved.enums[id.0 as usize].name;
            if crate::const_generics::matches_source(concrete, lookup) {
                lookup = concrete;
            }
        }
        let Some(&eid) = self.scope.enum_map.get(lookup) else {
            diags.push(Diagnostic::error(
                ErrorCode::E0208_UNKNOWN_IDENT,
                enum_name.span,
                format!("unknown enum `{}`", enum_name.name),
            ));
            return HirPattern {
                kind: HirPatternKind::Error,
                ty: expected.clone(),
                span,
            };
        };
        let Ty::Enum {
            id: exp_id,
            args: type_args,
        } = &expected.ty
        else {
            if !expected.ty.is_error() {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    format!(
                        "enum pattern `{}` cannot match type `{}`",
                        enum_name.name,
                        self.fmt_ty(&expected.ty)
                    ),
                ));
            }
            return HirPattern {
                kind: HirPatternKind::Error,
                ty: expected.clone(),
                span,
            };
        };
        if *exp_id != eid {
            diags.push(Diagnostic::error(
                ErrorCode::E0202_TYPE_MISMATCH,
                span,
                format!(
                    "enum pattern `{}` does not match expected `{}`",
                    enum_name.name,
                    self.fmt_ty(&expected.ty)
                ),
            ));
            return HirPattern {
                kind: HirPatternKind::Error,
                ty: expected.clone(),
                span,
            };
        }

        let edef = self.prog.resolved.enums[eid.0 as usize].clone();
        let Some((vidx, vdef)) = edef
            .variants
            .iter()
            .enumerate()
            .find(|(_, v)| v.name == variant.name)
        else {
            diags.push(Diagnostic::error(
                ErrorCode::E0208_UNKNOWN_IDENT,
                variant.span,
                format!("enum `{}` has no variant `{}`", edef.name, variant.name),
            ));
            return HirPattern {
                kind: HirPatternKind::Error,
                ty: expected.clone(),
                span,
            };
        };

        if args.len() != vdef.fields.len() {
            diags.push(Diagnostic::error(
                ErrorCode::E0215_ARG_COUNT_MISMATCH,
                span,
                format!(
                    "variant `{}::{}` expects {} pattern argument(s), found {}",
                    edef.name,
                    vdef.name,
                    vdef.fields.len(),
                    args.len()
                ),
            ));
            return HirPattern {
                kind: HirPatternKind::Error,
                ty: expected.clone(),
                span,
            };
        }

        let mut hir_args = Vec::with_capacity(args.len());
        for (p, fty) in args.iter().zip(vdef.fields.iter()) {
            let concrete = fty.substitute(type_args);
            let sub_ty = SpacedTy::new(concrete, expected.space);
            hir_args.push(self.check_pattern(p, &sub_ty, diags));
        }

        HirPattern {
            kind: HirPatternKind::EnumVariant {
                kind: EnumCtorKind::User {
                    id: eid,
                    type_args: type_args.clone(),
                    variant_idx: vidx,
                },
                args: hir_args,
            },
            ty: expected.clone(),
            span,
        }
    }

    fn check_struct_pattern(
        &mut self,
        name: &silex_ast::Ident,
        fields: &[silex_ast::StructFieldPattern],
        expected: &SpacedTy,
        span: Span,
        diags: &mut DiagBag,
    ) -> HirPattern {
        if let Ty::Spsc(crate::types::SpscRole::Split, t, n) = &expected.ty
            && name.name == "SpscSplit"
        {
            use crate::types::SpscRole::{Consumer, Producer};
            let mut parts = vec![];
            for fp in fields {
                let (idx, role) = match fp.name.name.as_str() {
                    "producer" => (0, Producer),
                    "consumer" => (1, Consumer),
                    _ => {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0208_UNKNOWN_IDENT,
                            fp.name.span,
                            "unknown SPSC endpoint",
                        ));
                        continue;
                    }
                };
                if parts.iter().any(|(i, _)| *i == idx) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        fp.name.span,
                        "duplicate endpoint",
                    ));
                    continue;
                }
                let ty = SpacedTy::host(Ty::Spsc(role, t.clone(), *n));
                let pat = if let Some(inner) = &fp.pattern {
                    self.check_pattern(inner, &ty, diags)
                } else {
                    let id =
                        self.add_local(fp.name.name.clone(), ty.clone(), true, None, fp.name.span);
                    HirPattern {
                        kind: HirPatternKind::Binding(id),
                        ty,
                        span: fp.name.span,
                    }
                };
                if let HirPatternKind::Binding(id) = pat.kind {
                    self.locals[id.0 as usize].is_mut = true;
                }
                parts.push((idx, pat));
            }
            return HirPattern {
                kind: HirPatternKind::Struct { fields: parts },
                ty: expected.clone(),
                span,
            };
        }
        let mut lookup = &name.name;
        if let Ty::Struct { id, .. } = &expected.ty {
            let concrete = &self.prog.resolved.structs[id.0 as usize].name;
            if crate::const_generics::matches_source(concrete, lookup) {
                lookup = concrete;
            }
        }
        let Some(&sid) = self.scope.struct_map.get(lookup) else {
            diags.push(Diagnostic::error(
                ErrorCode::E0208_UNKNOWN_IDENT,
                name.span,
                format!("unknown struct `{}`", name.name),
            ));
            return HirPattern {
                kind: HirPatternKind::Error,
                ty: expected.clone(),
                span,
            };
        };
        let Ty::Struct {
            id: exp_id,
            args: type_args,
        } = &expected.ty
        else {
            if !expected.ty.is_error() {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    format!(
                        "struct pattern `{}` cannot match type `{}`",
                        name.name,
                        self.fmt_ty(&expected.ty)
                    ),
                ));
            }
            return HirPattern {
                kind: HirPatternKind::Error,
                ty: expected.clone(),
                span,
            };
        };
        if *exp_id != sid {
            diags.push(Diagnostic::error(
                ErrorCode::E0202_TYPE_MISMATCH,
                span,
                format!(
                    "struct pattern `{}` does not match expected `{}`",
                    name.name,
                    self.fmt_ty(&expected.ty)
                ),
            ));
            return HirPattern {
                kind: HirPatternKind::Error,
                ty: expected.clone(),
                span,
            };
        }

        let sdef = self.prog.resolved.structs[sid.0 as usize].clone();
        let mut seen = HashSet::new();
        let mut hir_fields = Vec::with_capacity(fields.len());

        for fp in fields {
            if !seen.insert(fp.name.name.clone()) {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    fp.name.span,
                    format!("duplicate field `{}` in struct pattern", fp.name.name),
                ));
                continue;
            }
            let Some((fidx, fdef)) = sdef
                .fields
                .iter()
                .enumerate()
                .find(|(_, f)| f.name == fp.name.name)
            else {
                diags.push(Diagnostic::error(
                    ErrorCode::E0208_UNKNOWN_IDENT,
                    fp.name.span,
                    format!("struct `{}` has no field `{}`", sdef.name, fp.name.name),
                ));
                continue;
            };
            if !fdef.is_pub && sdef.module_path != self.scope.module_path {
                diags.push(Diagnostic::error(
                    ErrorCode::E0308_PRIVATE_FIELD,
                    fp.name.span,
                    format!(
                        "field `{}` of struct `{}` is private",
                        fp.name.name, sdef.name
                    ),
                ));
            }
            let fty = SpacedTy::new(
                fdef.ty.ty.substitute(type_args),
                join_space(expected.space, fdef.ty.space),
            );
            let sub_pat = if let Some(ref inner) = fp.pattern {
                self.check_pattern(inner, &fty, diags)
            } else {
                let lid =
                    self.add_local(fp.name.name.clone(), fty.clone(), false, None, fp.name.span);
                HirPattern {
                    kind: HirPatternKind::Binding(lid),
                    ty: fty,
                    span: fp.name.span,
                }
            };
            hir_fields.push((fidx, sub_pat));
        }

        HirPattern {
            kind: HirPatternKind::Struct { fields: hir_fields },
            ty: expected.clone(),
            span,
        }
    }

    /// Exhaustiveness check for `match` patterns (E0210).
    fn is_exhaustive(&self, ty: &Ty, pats: &[&HirPattern]) -> bool {
        if pats.iter().any(|p| {
            matches!(
                p.kind,
                HirPatternKind::Wildcard | HirPatternKind::Binding(_)
            )
        }) {
            return true;
        }

        match ty {
            Ty::Unit => !pats.is_empty(),
            Ty::Prim(PrimType::Bool) => {
                let has_true = pats
                    .iter()
                    .any(|p| matches!(p.kind, HirPatternKind::BoolLit(true)));
                let has_false = pats
                    .iter()
                    .any(|p| matches!(p.kind, HirPatternKind::BoolLit(false)));
                has_true && has_false
            }
            Ty::Option(inner) => {
                let has_none = pats.iter().any(|p| {
                    matches!(
                        p.kind,
                        HirPatternKind::EnumVariant {
                            kind: EnumCtorKind::OptionNone(_),
                            ..
                        }
                    )
                });
                let some_inners: Vec<&HirPattern> = pats
                    .iter()
                    .filter_map(|p| match &p.kind {
                        HirPatternKind::EnumVariant {
                            kind: EnumCtorKind::OptionSome(_),
                            args,
                        } => args.first(),
                        _ => None,
                    })
                    .collect();
                has_none && !some_inners.is_empty() && self.is_exhaustive(inner, &some_inners)
            }
            Ty::Result { ok, err } => {
                let ok_inners: Vec<&HirPattern> = pats
                    .iter()
                    .filter_map(|p| match &p.kind {
                        HirPatternKind::EnumVariant {
                            kind: EnumCtorKind::ResultOk { .. },
                            args,
                        } => args.first(),
                        _ => None,
                    })
                    .collect();
                let err_inners: Vec<&HirPattern> = pats
                    .iter()
                    .filter_map(|p| match &p.kind {
                        HirPatternKind::EnumVariant {
                            kind: EnumCtorKind::ResultErr { .. },
                            args,
                        } => args.first(),
                        _ => None,
                    })
                    .collect();
                !ok_inners.is_empty()
                    && !err_inners.is_empty()
                    && self.is_exhaustive(ok, &ok_inners)
                    && self.is_exhaustive(err, &err_inners)
            }
            Ty::Enum { id, args } => {
                let edef = &self.prog.resolved.enums[id.0 as usize];
                for (vidx, vdef) in edef.variants.iter().enumerate() {
                    let matching_arms: Vec<&Vec<HirPattern>> = pats
                        .iter()
                        .filter_map(|p| match &p.kind {
                            HirPatternKind::EnumVariant {
                                kind: EnumCtorKind::User { variant_idx, .. },
                                args: pargs,
                            } if *variant_idx == vidx => Some(pargs),
                            _ => None,
                        })
                        .collect();
                    if matching_arms.is_empty() {
                        return false;
                    }
                    if !vdef.fields.is_empty() {
                        // Require at least one arm with catch-all subpatterns per payload slot,
                        // or single-payload recursive exhaustiveness.
                        if vdef.fields.len() == 1 {
                            let fty = vdef.fields[0].substitute(args);
                            let sub_pats: Vec<&HirPattern> =
                                matching_arms.iter().filter_map(|a| a.first()).collect();
                            if !self.is_exhaustive(&fty, &sub_pats) {
                                return false;
                            }
                        } else {
                            let all_catch_all = matching_arms.iter().any(|pargs| {
                                pargs.iter().all(|sp| {
                                    matches!(
                                        sp.kind,
                                        HirPatternKind::Wildcard | HirPatternKind::Binding(_)
                                    )
                                })
                            });
                            if !all_catch_all {
                                return false;
                            }
                        }
                    }
                }
                true
            }
            Ty::Struct { .. } => pats.iter().any(|p| match &p.kind {
                HirPatternKind::Struct { fields, .. } => fields.iter().all(|(_, sp)| {
                    matches!(
                        sp.kind,
                        HirPatternKind::Wildcard | HirPatternKind::Binding(_)
                    )
                }),
                _ => false,
            }),
            // Integers, arrays, second-class types, type params require a wildcard or binding.
            _ => false,
        }
    }
}

/// Unify a possibly-generic pattern type against a concrete argument type.
pub(super) fn unify_type_params(pattern: &Ty, actual: &Ty, slots: &mut [Option<Ty>]) -> bool {
    if actual.is_error() || actual.is_never() {
        return true;
    }
    match (pattern, actual) {
        (Ty::Spsc(role, t, n), Ty::Spsc(other, u, m)) => {
            role == other && n == m && unify_type_params(t, u, slots)
        }
        (Ty::TypeParam(idx), _) => {
            let i = *idx as usize;
            if let Some(slot) = slots.get_mut(i) {
                if let Some(existing) = slot {
                    return existing == actual;
                }
                *slot = Some(actual.clone());
                true
            } else {
                false
            }
        }
        (
            Ty::Array {
                elem: pe,
                len: plen,
            },
            Ty::Array {
                elem: ae,
                len: alen,
            },
        ) => plen == alen && unify_type_params(pe, ae, slots),
        (
            Ty::ProjectedArray {
                elem,
                param,
                member,
                ..
            },
            Ty::ProjectedArray {
                elem: other,
                param: index,
                member: right,
                ..
            },
        ) => {
            member == right
                && unify_type_params(&Ty::TypeParam(*param), &Ty::TypeParam(*index), slots)
                && unify_type_params(elem, other, slots)
        }
        (
            Ty::ProjectedArray {
                elem,
                param,
                values,
                ..
            },
            Ty::Array { elem: other, len },
        ) => {
            let Some(Some(actual)) = slots.get(*param as usize) else {
                return false;
            };
            let mut choices = values
                .iter()
                .filter(|(pat, n, _)| unify_type_params(pat, actual, &mut vec![None; *n]));
            matches!((choices.next(),choices.next()),(Some((_,_,v)),None) if v==len)
                && unify_type_params(elem, other, slots)
        }
        (Ty::Slice(pe), Ty::Slice(ae))
        | (Ty::MutSlice(pe), Ty::MutSlice(ae))
        | (Ty::Option(pe), Ty::Option(ae)) => unify_type_params(pe, ae, slots),
        (Ty::Result { ok: po, err: pe }, Ty::Result { ok: ao, err: ae }) => {
            unify_type_params(po, ao, slots) && unify_type_params(pe, ae, slots)
        }
        (
            Ty::Struct {
                id: pid,
                args: pargs,
            },
            Ty::Struct {
                id: aid,
                args: aargs,
            },
        ) => {
            pid == aid
                && pargs.len() == aargs.len()
                && pargs
                    .iter()
                    .zip(aargs.iter())
                    .all(|(p, a)| unify_type_params(p, a, slots))
        }
        (
            Ty::Enum {
                id: pid,
                args: pargs,
            },
            Ty::Enum {
                id: aid,
                args: aargs,
            },
        ) => {
            pid == aid
                && pargs.len() == aargs.len()
                && pargs
                    .iter()
                    .zip(aargs.iter())
                    .all(|(p, a)| unify_type_params(p, a, slots))
        }
        _ => pattern == actual,
    }
}

pub(crate) fn block_contains_break(block: &HirBlock) -> bool {
    use HirStmtKind as S;
    block.stmts.iter().any(|stmt| match &stmt.kind {
        S::Break => true,
        S::Continue => false,
        S::Let { init, .. } | S::Var { init, .. } | S::Expr(init) => expr_contains_break(init),
        S::Return(value) => value.as_ref().is_some_and(expr_contains_break),
        S::Assign { target, value } => expr_contains_break(target) || expr_contains_break(value),
    }) || block.tail.as_deref().is_some_and(expr_contains_break)
}

fn expr_contains_break(expr: &HirExpr) -> bool {
    use HirExprKind as E;
    match &expr.kind {
        E::Block(b) => block_contains_break(b),
        E::If {
            cond,
            then_block,
            else_branch,
        } => {
            expr_contains_break(cond)
                || block_contains_break(then_block)
                || else_branch.as_deref().is_some_and(expr_contains_break)
        }
        E::Match { scrutinee, arms } => {
            expr_contains_break(scrutinee) || arms.iter().any(|a| expr_contains_break(&a.body))
        }
        E::Call { args, .. } => args.iter().any(|a| expr_contains_break(&a.expr)),
        E::ArrayLit(xs) | E::StructLit { fields: xs, .. } | E::EnumCtor { args: xs, .. } => {
            xs.iter().any(expr_contains_break)
        }
        E::Unary { operand: x, .. }
        | E::Sink(x)
        | E::Field { base: x, .. }
        | E::SliceLen { base: x }
        | E::Try(x)
        | E::Cast { expr: x, .. }
        | E::ArrayRepeat { value: x, .. }
        | E::While { cond: x, .. } => expr_contains_break(x),
        E::Binary { lhs: a, rhs: b, .. }
        | E::Index { base: a, index: b }
        | E::ForRange {
            start: a, end: b, ..
        } => expr_contains_break(a) || expr_contains_break(b),
        E::Slice {
            base, start, end, ..
        } => expr_contains_break(base) || start.iter().chain(end).any(|x| expr_contains_break(x)),
        E::Loop { .. }
        | E::Local(_)
        | E::IntLit { .. }
        | E::BoolLit(_)
        | E::ByteLit(_)
        | E::ByteStrLit(_)
        | E::Unit
        | E::Const(_)
        | E::Error => false,
    }
}

fn dma_borrow(param: &SpacedTy, arg: &HirExpr) -> bool {
    param.space == MemorySpace::DmaShared
        && arg.dma_descriptor()
        && matches!((&param.ty,&arg.ty.ty),(Ty::Slice(a),Ty::MutSlice(b)) if a==b)
}

fn receiver_mode(expr: &Expr, mode: ParamMode) -> bool {
    match expr.kind {
        ExprKind::Sink(_) => mode == ParamMode::Sink,
        ExprKind::Call { .. } | ExprKind::StructLit { .. } | ExprKind::EnumVariantPath { .. } => {
            true
        }
        _ => mode != ParamMode::Sink,
    }
}

#[derive(PartialEq, Eq)]
pub(crate) enum Builtin {
    Layout,
    Dma,
    Spsc,
    Atomic,
    Arena,
    Gpu,
    Trap,
}
pub(crate) fn builtin(name: &str) -> Option<Builtin> {
    Some(match name {
        "size_of" | "align_of" => Builtin::Layout,
        "dma_read_pod" | "dma_write_pod" => Builtin::Dma,
        "spsc_channel_new" | "spsc_split" | "spsc_push" | "spsc_pop" => Builtin::Spsc,
        "dma_atomic_load_u32"
        | "dma_atomic_load_u64"
        | "dma_atomic_store_u32"
        | "dma_atomic_store_u64"
        | "dma_atomic_fetch_add_u32"
        | "dma_atomic_fetch_add_u64"
        | "dma_atomic_cas_u32"
        | "dma_atomic_cas_u64"
        | "atomic_load"
        | "atomic_store"
        | "atomic_fetch_add"
        | "atomic_cas" => Builtin::Atomic,
        "arena_alloc_slice" => Builtin::Arena,
        "gpu_launch" => Builtin::Gpu,
        "trap" => Builtin::Trap,
        _ => return None,
    })
}

fn mmio_mask(e: &Expr) -> Option<u128> {
    match &e.kind {
        ExprKind::Ident(n) => match n.name.as_str() {
            "u32" => Some(1),
            "u64" => Some(2),
            "u8" => Some(4),
            "u16" => Some(8),
            _ => None,
        },
        ExprKind::Literal(Literal::Int {
            value,
            negative: false,
            ..
        }) if (1..=15).contains(value) => Some(*value),
        ExprKind::Binary {
            op: BinOp::BitOr,
            lhs,
            rhs,
        } => Some(mmio_mask(lhs)? | mmio_mask(rhs)?),
        _ => None,
    }
}
