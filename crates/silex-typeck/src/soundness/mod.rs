//! Soundness checks on concrete HIR only.
pub(super) mod caps_abi;
mod linear;
mod mvs;
mod spaces;

use crate::{
    hir::{LocalDef, MonoFn, TypedProgram},
    types::{LocalId, MonoFnId, Ty, TypeEnv},
};
use silex_ast::ParamMode;
use silex_diag::{
    DiagBag, Diagnostic,
    ErrorCode::{self, E0112_INVALID_CALL_ARG_MODE, E0206_SECOND_CLASS_ASSIGN},
    Span,
};
use std::collections::{BTreeMap, BTreeSet};

fn error(d: &mut DiagBag, c: ErrorCode, s: Span, msg: &str) {
    d.push(Diagnostic::error(c, s, msg));
}

#[derive(Default)]
struct Effects {
    workers: BTreeSet<MonoFnId>,
    dma: spaces::DmaFlow,
    callers: BTreeMap<MonoFnId, Vec<(MonoFnId, Span)>>,
    grants: BTreeSet<(MonoFnId, crate::types::CapPolicyId)>,
    external: BTreeSet<MonoFnId>,
    conditional: Vec<(MonoFnId, Span)>,
}
// A locked service can use its own edge grant behind a public RootCap
// entry point. Never treat a capability or handle transfer as a service.
fn eligible_service(
    p: &TypedProgram,
    caller: &MonoFn,
    f: &MonoFn,
    k: crate::types::CapPolicyId,
) -> bool {
    use crate::PackageId;
    use silex_ast::{CapKind, FsMode, MemorySpace};
    let env = p.type_env();
    caller.defining_package == PackageId::Root
        && caller.impl_package.is_none()
        && matches!(f.defining_package, PackageId::Dep { .. })
        && f.is_pub
        && f.impl_package.is_none()
        && f.type_args.is_empty()
        && matches!(
            p.policies.resolve(k),
            CapKind::ProcExec(_)
                | CapKind::Declassify
                | CapKind::Fs {
                    mode: FsMode::ReadOnly,
                    ..
                }
        )
        && f.params.first().is_some_and(|id| {
            let root = &f.locals[id.0 as usize];
            root.ty.ty == Ty::RootCap && root.param_mode == Some(ParamMode::Let)
        })
        && (!matches!(p.policies.resolve(k), CapKind::Declassify)
            || f.params.iter().all(|id| {
                let t = &f.locals[id.0 as usize].ty;
                t.space == MemorySpace::Host && env.inherent_space(&t.ty) == MemorySpace::Host
            }))
        && !env.contains_authority(&f.ret.ty)
        && f.params.iter().skip(1).all(|id| {
            let l = &f.locals[id.0 as usize];
            !env.contains_authority(&l.ty.ty)
        })
}

impl Effects {
    fn check(mut self, p: &TypedProgram, d: &mut DiagBag) {
        self.dma.check(d);
        // A helper may extract a capability internally. Propagate requirements
        // through concrete calls even when the signature has no capability.
        // Trait contracts still account for all observable effects, including
        // delegated calls. Only local grant requirements stop at the edge.
        let mut contracts = self.grants.clone();
        let mut work: Vec<_> = contracts.iter().copied().collect();
        while let Some((callee, k)) = work.pop() {
            for &(caller, _) in self.callers.get(&callee).into_iter().flatten() {
                if contracts.insert((caller, k)) {
                    work.push((caller, k));
                }
            }
        }
        work.extend(self.grants.iter().copied());
        while let Some((callee, k)) = work.pop() {
            for &(caller, span) in self.callers.get(&callee).into_iter().flatten() {
                let service = &p.mono_fns[callee.0 as usize];
                let calling = &p.mono_fns[caller.0 as usize];
                let mut blocked = None;
                if eligible_service(p, calling, service, k) {
                    let names: Vec<_> = service
                        .params
                        .iter()
                        .skip(1)
                        .map(|id| &service.locals[id.0 as usize])
                        .filter(|l| l.param_mode == Some(ParamMode::Inout))
                        .map(|l| format!("'{}'", l.name))
                        .collect();
                    if names.is_empty() {
                        continue;
                    }
                    blocked = Some(names.join(", "));
                }
                if self.grants.insert((caller, k)) {
                    grant_packages(p, calling, k, span, d, blocked.as_deref());
                    work.push((caller, k));
                }
            }
        }
        // A trait contract must expose every policy used by its implementation,
        // including requirements reached through helpers or other methods.
        for (id, k) in contracts {
            let f = &p.mono_fns[id.0 as usize];
            if p.test_exports.iter().any(|(_, name)| name == &f.name)
                && p.policy
                    .test_caps
                    .as_ref()
                    .is_some_and(|caps| !caps.contains(p.policies.resolve(k)))
            {
                d.push(
                    Diagnostic::error(
                        ErrorCode::E0503_MANIFEST_CAP_DENIED,
                        f.span,
                        "test capability was not explicitly enabled",
                    )
                    .with_required_capability(p.policies.resolve(k).as_str()),
                );
            }
            if let Some(site) = f.trait_method
                && !f.locals.iter().any(|l| {
                    l.param_mode.is_some()
                        && (l.ty.ty == Ty::Cap(k)
                            || p.type_env().os_handle_brands(&l.ty.ty).contains(&k))
                })
            {
                d.push(
                    Diagnostic::error(
                        ErrorCode::E0502_MISSING_CAP,
                        site,
                        "trait method requires an undeclared capability",
                    )
                    .with_required_capability(p.policies.resolve(k).as_str()),
                );
            }
        }
        // Propagate observable effects backwards, including through recursive calls.
        let mut pending: Vec<_> = self.external.iter().copied().collect();
        while let Some(id) = pending.pop() {
            if let Some(callers) = self.callers.get(&id) {
                for &(caller, _) in callers {
                    if self.external.insert(caller) {
                        pending.push(caller);
                    }
                }
            }
        }
        for (callee, span) in self.conditional {
            if self.external.contains(&callee) {
                error(
                    d,
                    ErrorCode::E0412_SPACE_LEAK,
                    span,
                    "enclave control flow selects an external effect",
                );
            }
        }
    }
}
// These effects can lower to ordinary loads, stores or MMIO instructions.
// Reject them while their source identity is still available.
fn check_smp_source(p: &TypedProgram, d: &mut DiagBag, mut work: Vec<MonoFnId>) {
    use crate::{
        hir::{Callee, HirExprKind as E},
        intrinsics::IntrinsicKind as K,
    };
    let mut seen = std::collections::BTreeSet::new();
    while let Some(id) = work.pop() {
        if !seen.insert(id) {
            continue;
        }
        let f = &p.mono_fns[id.0 as usize];
        let mut forbidden = f.is_export_c || f.is_kernel;
        f.body.visit(&mut |e| {
            if let E::Call { callee, .. } = &e.kind {
                match callee {
                    Callee::MonoFn(to) => work.push(*to),
                    Callee::ExternFn(_)
                    | Callee::Intrinsic(
                        K::AtomicNew(..)
                        | K::DmaReadPod
                        | K::DmaWritePod
                        | K::DmaFence
                        | K::DmaRead(..)
                        | K::DmaWrite(..)
                        | K::ArenaNew
                        | K::ArenaAlloc
                        | K::ArenaReset
                        | K::ArenaUsed
                        | K::ArenaRemaining
                        | K::MmapAsSlice
                        | K::SpscNew
                        | K::SpscSplit
                        | K::SpscPush
                        | K::SpscPop,
                    ) => forbidden = true,
                    _ => {}
                }
            }
        });
        if forbidden {
            error(
                d,
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                f.span,
                "unsupported SMP worker effect",
            );
        }
    }
}

pub(super) fn check_program(p: &TypedProgram, d: &mut DiagBag) {
    let mut smp_workers = Vec::new();
    caps_abi::declarations(p, d);
    let program_uses_confidential_gpu = p
        .gpu_capabilities()
        .contains(&silex_ast::CapKind::GpuConfidential);
    // A generic dependency may first become concrete inside a user program.
    // Resolve its authority by declaration scope, never by the caller.
    let mut effects = Effects {
        dma: spaces::DmaFlow::for_program(p),
        ..Effects::default()
    };
    for f in &p.mono_fns {
        f.body.visit(&mut |e| {
            if let crate::hir::HirExprKind::Call {
                callee: crate::hir::Callee::TeeSmpRun(id),
                ..
            } = e.kind
            {
                smp_workers.push(id);
            }
            if let crate::hir::HirExprKind::Call {
                callee: crate::hir::Callee::ParForChunks(id),
                ..
            } = e.kind
            {
                effects.workers.insert(id);
            }
            if let crate::hir::HirExprKind::Call {
                callee: crate::hir::Callee::ThreadSpawn(id),
                ..
            } = e.kind
                && effects.workers.insert(id)
                && !crate::layout::thread_layout(p, &p.mono_fns[id.0 as usize]).is_ok_and(
                    |(a, r)| {
                        [a, r]
                            .iter()
                            .all(|l| crate::layout::valid_transfer(l.size, l.align))
                    },
                )
            {
                d.push(silex_diag::Diagnostic::error(
                    silex_diag::ErrorCode::E0606_STACK_BUDGET_EXCEEDED,
                    e.span,
                    "thread transfer exceeds 65536 bytes or 4096-byte alignment",
                ));
            }
        });
    }
    check_smp_source(p, d, smp_workers);
    for f in &p.mono_fns {
        let mut diagnostics = DiagBag::new();
        let mut cx = Context {
            program_uses_confidential_gpu,
            p,
            f,
            effects: &mut effects,
            from_c_only: f.is_export_c,
            d: &mut diagnostics,
            scope: Vec::new(),
            env: p.type_env(),
        };
        cx.signature();
        linear::check(&mut cx);
        for diag in diagnostics.items() {
            let mut diag = diag.clone();
            for span in &f.instantiation_chain {
                diag = diag.with_label(*span, "instantiated here");
            }
            d.push(diag);
        }
    }
    // An exported function reached from Silex can receive private lengths.
    if d.has_errors() {
        return;
    }
    let internal: BTreeSet<_> = effects.callers.keys().copied().collect();
    for f in p
        .mono_fns
        .iter()
        .filter(|f| f.is_export_c && internal.contains(&f.id))
    {
        let mut cx = Context {
            program_uses_confidential_gpu,
            p,
            f,
            effects: &mut effects,
            from_c_only: false,
            d,
            scope: Vec::new(),
            env: p.type_env(),
        };
        linear::check(&mut cx);
    }
    effects.check(p, d);
}
struct Context<'a> {
    program_uses_confidential_gpu: bool,
    from_c_only: bool,
    effects: &'a mut Effects,
    p: &'a TypedProgram,
    f: &'a MonoFn,
    d: &'a mut DiagBag,
    scope: Vec<LocalId>,
    env: TypeEnv<'a>,
}
impl Context<'_> {
    fn local(&self, id: LocalId) -> &LocalDef {
        &self.f.locals[id.0 as usize]
    }
    fn err(&mut self, c: ErrorCode, s: Span, msg: &str) {
        error(self.d, c, s, msg);
    }
    fn grant(&mut self, k: crate::types::CapPolicyId, span: Span) {
        self.effects.grants.insert((self.f.id, k));
        grant_packages(self.p, self.f, k, span, self.d, None);
    }
    fn signature(&mut self) {
        for l in &self.f.locals {
            caps_abi::validate(self.p, &l.ty, l.span, self.d);
            if l.param_mode == Some(ParamMode::Sink) && self.env.contains_atomic(&l.ty.ty) {
                self.err(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    l.span,
                    "atomic storage cannot be moved into a sink parameter",
                );
            }
            for k in self.env.os_handle_brands(&l.ty.ty) {
                self.grant(k, l.span);
            }
            if self.f.defining_package == crate::PackageId::Core
                && matches!(l.ty.ty, Ty::Cap(_))
                && (l.param_mode != Some(ParamMode::Let)
                    || l.ty.ty != Ty::Cap(crate::types::CapPolicyId::DECLASSIFY))
            {
                self.err(
                    ErrorCode::E0503_MANIFEST_CAP_DENIED,
                    l.span,
                    "embedded capabilities must be explicit Declassify parameters",
                );
            }
            if let Ty::Cap(k) = l.ty.ty {
                self.grant(k, l.span);
            }
            if l.param_mode == Some(ParamMode::Inout)
                && l.ty.ty.is_second_class(&self.env)
                && !l.ty.ty.is_scoped(&self.env)
                && !matches!(l.ty.ty, Ty::MutSlice(_) | Ty::Arena { .. })
            {
                self.err(
                    E0206_SECOND_CLASS_ASSIGN,
                    l.span,
                    "only mutable views can be inout second-class parameters",
                );
            }
            if matches!(
                l.param_mode,
                Some(ParamMode::Let | ParamMode::Sink | ParamMode::Copy)
            ) && l.ty.ty.has_mut_view(&self.env)
                && !(l.param_mode == Some(ParamMode::Sink)
                    && l.ty.ty.is_endpoint()
                    && self.effects.workers.contains(&self.f.id))
            {
                self.err(
                    E0112_INVALID_CALL_ARG_MODE,
                    l.span,
                    "a mutable view needs an exclusive parameter",
                );
            }
        }
        for k in self.env.os_handle_brands(&self.f.ret.ty) {
            self.grant(k, self.f.span);
        }
        caps_abi::validate(self.p, &self.f.ret, self.f.span, self.d);
    }
}

fn grant_packages(
    p: &TypedProgram,
    f: &MonoFn,
    k: crate::types::CapPolicyId,
    span: Span,
    d: &mut DiagBag,
    blocked: Option<&str>,
) {
    let cap = p.policies.resolve(k);
    let explain = |denial| match blocked {
        Some(names) => crate::manifest::inout_denial(denial, names),
        None => denial,
    };
    for owner in std::iter::once(&f.defining_package).chain(
        f.impl_package
            .iter()
            .filter(|id| **id != f.defining_package),
    ) {
        if p.target_layout.triple == "wasm32-wasip1" && matches!(cap, silex_ast::CapKind::Fs { .. })
        {
            let granted = p.package_policies[owner]
                .capabilities
                .iter()
                .any(|g| cap.wasi_allows(g));
            let edge = match owner {
                crate::PackageId::Dep { key, .. } => p.package_policies[&crate::PackageId::Root]
                    .dependencies
                    .get(key)
                    .is_some_and(|spec| spec.capabilities.iter().any(|g| cap.wasi_allows(g))),
                _ => true,
            };
            if !granted || !edge {
                d.push(explain(
                    silex_diag::Diagnostic::error(
                        silex_diag::ErrorCode::E0503_MANIFEST_CAP_DENIED,
                        span,
                        format!("WASI policy does not grant {cap}"),
                    )
                    .with_required_capability(cap.as_str()),
                ));
            }
            continue;
        }
        // Keep the requirement in the call graph. Only the embedded
        // implementation borrowing the token has no manifest of its own.
        if *owner == crate::PackageId::Core
            && f.defining_package == crate::PackageId::Core
            && k == crate::types::CapPolicyId::DECLASSIFY
            && f.params.iter().any(|id| {
                let param = &f.locals[id.0 as usize];
                param.param_mode == Some(ParamMode::Let) && param.ty.ty == Ty::Cap(k)
            })
        {
            continue;
        }
        if let Some(denial) = p.package_policies[owner].grant_denial(cap, span) {
            d.push(explain(denial));
        }
        if let crate::PackageId::Dep { key, .. } = owner {
            p.package_policies[&crate::PackageId::Root].check_dependency_grant(key, cap, span, d);
        }
    }
}
