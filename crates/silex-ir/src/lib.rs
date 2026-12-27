#![forbid(unsafe_code)]
//! Silex SSA. Addresses are target-width words with explicit space provenance.
mod debug;
mod gpu_check;
pub use debug::*;
mod fmt;
mod ir;
mod layout;
mod lower;
pub use lower::thread_trampoline;
mod stack_budget;
mod verify;
pub use ir::*;
pub use layout::{Layout as IrLayout, layout};
pub use stack_budget::{
    FunctionStack, compute_stack_report, report_host_stack, verify_measured_stack_budget,
    verify_stack_budget,
};
pub use verify::verify_ir;
type Res<T> = Result<T, Box<dyn std::error::Error>>;
use silex_diag::{DiagBag, Diagnostic, ErrorCode, Span};
/// Cumulative size of immutable globals emitted by one build.
#[derive(Default)]
pub struct DataBudget(u64);
const DATA_LIMIT: u64 = 16 * 1024 * 1024;
impl DataBudget {
    fn charge(&mut self, n: u64) -> Res<()> {
        self.0 = self.0.saturating_add(n);
        if self.0 > DATA_LIMIT {
            return Err("build-wide read-only data byte budget exceeded".into());
        }
        Ok(())
    }
}

/// Anchor attenuation at the widest applicable manifest root, including the dependency edge.
pub fn fs_anchor<'a>(
    p: &'a silex_typeck::TypedProgram,
    f: &silex_typeck::hir::MonoFn,
    policy: &'a silex_ast::CapKind,
) -> Option<(i64, &'a str, &'a str)> {
    use silex_ast::{CapKind::Fs, FsMode};
    let Fs { mode, root } = policy else {
        return None;
    };
    let mut base = root.as_str();
    for owner in std::iter::once(&f.defining_package).chain(&f.impl_package) {
        let mut check = |caps: &'a std::collections::BTreeSet<silex_ast::CapKind>| {
            let candidate = caps
                .iter()
                .filter(|g| silex_ast::policy_subsumes(policy, g))
                .filter_map(|g| match g {
                    Fs { root, .. } => Some(root.as_str()),
                    _ => None,
                })
                .min_by_key(|r| r.len())?;
            if candidate.len() < base.len() {
                base = candidate;
            }
            Some(())
        };
        check(&p.package_policies.get(owner)?.capabilities)?;
        if let silex_typeck::PackageId::Dep { key, .. } = owner {
            check(
                &p.package_policies
                    .get(&silex_typeck::PackageId::Root)?
                    .dependencies
                    .get(key)?
                    .capabilities,
            )?;
        }
    }
    Some((
        match mode {
            FsMode::ReadOnly => 1,
            FsMode::ReadWrite => 2,
        },
        base,
        root.strip_prefix(base)?.trim_start_matches('/'),
    ))
}
pub const HOST: &str = silex_ast::TargetLayout::HOST;
/// Hosted triples supported by both backends.
pub const TARGETS: [&str; 3] = {
    let all = silex_ast::TargetLayout::TARGETS;
    [all[0], all[1], all[2]]
};
pub fn canonical_target(target: Option<&str>) -> Result<&str, String> {
    silex_ast::TargetLayout::from_triple(target).map(|layout| layout.triple)
}
pub fn check_target(
    p: &silex_typeck::TypedProgram,
    target: Option<&str>,
    dev: bool,
    d: &mut DiagBag,
) -> Option<()> {
    if silex_ast::TargetLayout::from_triple(target) != Ok(p.target_layout)
        || dev && (p.target_layout.is_32bit() || p.target_layout.is_bare_metal())
    {
        d.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            "target layout mismatch or unsupported dev backend target",
        ));
        return None;
    }
    Some(())
}
pub fn validate_target<'a>(target: Option<&'a str>, d: &mut DiagBag) -> Option<&'a str> {
    canonical_target(target)
        .map_err(|e| {
            d.push(Diagnostic::error(
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                Span::dummy(),
                e,
            ));
        })
        .ok()
}
impl IrProgram {
    pub fn word(&self) -> IrType {
        IrType::Int(self.target_layout.pointer_bytes * 8)
    }
    /// Object sizes are multiples of their alignment, including tail padding.
    /// A blob can also hold a string, for which extra alignment is harmless.
    pub fn data_alignment(&self, index: usize) -> u64 {
        1u64 << self.rodata[index]
            .len()
            .trailing_zeros()
            .clamp(self.target_layout.pointer_align.trailing_zeros(), 12)
    }

    pub fn uses_ct(&self) -> bool {
        self.functions
            .iter()
            .flat_map(|f| &f.blocks)
            .flat_map(|b| &b.insts)
            .any(|i| {
                matches!(
                    i.kind,
                    IrInst::CtEq(..) | IrInst::CtSelect(..) | IrInst::CtEqBytes(..)
                )
            })
    }
    /// CPU backends can omit standalone kernels but cannot execute dispatch.
    pub fn require_cpu_dispatch(&self, d: &mut DiagBag) -> Option<()> {
        for f in &self.functions {
            if f.blocks.iter().flat_map(|b| &b.insts).any(|i| {
                matches!(
                    i.kind,
                    IrInst::GpuLaunch { .. }
                        | IrInst::GpuCopyTo { .. }
                        | IrInst::GpuCopyFrom { .. }
                )
            }) {
                d.push(Diagnostic::error(
                    ErrorCode::E0605_CODEGEN_ERROR,
                    f.span,
                    "GPU dispatch requires --emit=mlir, --emit=ptx or --emit=spv",
                ));
                return None;
            }
        }
        Some(())
    }
}
pub fn lower_program(p: &silex_typeck::TypedProgram, d: &mut DiagBag) -> Option<IrProgram> {
    lower_checked(p, None, d)
}
pub fn lower_program_with_proofs(
    p: &silex_typeck::TypedProgram,
    proofs: Option<&silex_refine::RefinementProofs<'_>>,
) -> Result<IrProgram, String> {
    compile_verified(p, proofs, &mut DataBudget::default())
}
fn compile_verified(
    p: &silex_typeck::TypedProgram,
    proofs: Option<&silex_refine::RefinementProofs<'_>>,
    budget: &mut DataBudget,
) -> Result<IrProgram, String> {
    if !p.valid_target() || proofs.is_some_and(|q| q.program().target_layout != p.target_layout) {
        return Err("E0604_UNSUPPORTED_TARGET: typed program layout mismatch".into());
    }
    let ir = lower::compile(p, proofs, budget).map_err(|e| e.to_string())?;
    verify::verify_with_limit(&ir, p.policy.max_shared_bytes.unwrap_or(48 * 1024))
        .map_err(|e| e.join("\n"))?;
    Ok(ir)
}
pub fn lower_checked(
    p: &silex_typeck::TypedProgram,
    proofs: Option<&silex_refine::RefinementProofs<'_>>,
    d: &mut DiagBag,
) -> Option<IrProgram> {
    lower_with_budget(p, proofs, d, &mut DataBudget::default())
}
pub fn lower_with_budget(
    p: &silex_typeck::TypedProgram,
    proofs: Option<&silex_refine::RefinementProofs<'_>>,
    d: &mut DiagBag,
    budget: &mut DataBudget,
) -> Option<IrProgram> {
    if d.has_errors() {
        return None;
    }
    compile_verified(p, proofs, budget)
        .map_err(|e| {
            d.push(Diagnostic::error(
                if e.starts_with("E0113") {
                    ErrorCode::E0113_NESTING_LIMIT_EXCEEDED
                } else if e.starts_with("E0219") {
                    ErrorCode::E0219_GPU_DATA_RACE
                } else if e.starts_with("E0237") {
                    ErrorCode::E0237_GPU_BARRIER_DIVERGENCE
                } else if e.starts_with("E0238") {
                    ErrorCode::E0238_GPU_SHARED_BUDGET
                } else if e.contains("E0604_UNSUPPORTED_TARGET") {
                    ErrorCode::E0604_UNSUPPORTED_TARGET
                } else if p.target_layout.default_max_stack_bytes().is_some()
                    && e.starts_with("stack ")
                {
                    ErrorCode::E0606_STACK_BUDGET_EXCEEDED
                } else if budget.0 > DATA_LIMIT {
                    ErrorCode::E0801_COMPTIME_FUEL_EXCEEDED
                } else {
                    ErrorCode::E0603_CODEGEN_ERROR
                },
                Span::dummy(),
                e,
            ));
        })
        .ok()
}

#[test]
fn rodata_budget_is_shared_across_lowerings() {
    let mut d = DiagBag::new();
    let m = silex_parser::parse_module(
        silex_diag::FileId(0),
        "module sample const A:[u8;4]=[7u8;4]; fn f()->u8{A[0]+A[1]} fn g()->u8{A[2]}",
        &mut d,
    )
    .unwrap();
    let p = silex_typeck::check_module(&m, &mut d).unwrap();
    let mut budget = DataBudget(DATA_LIMIT - 4);
    let ir = lower_with_budget(&p, None, &mut d, &mut budget).unwrap();
    assert_eq!(ir.rodata, [vec![7; 4]]);
    assert_eq!(budget.0, DATA_LIMIT);
    assert!(lower_with_budget(&p, None, &mut d, &mut budget).is_none());
    assert_eq!(d.items()[0].code, ErrorCode::E0801_COMPTIME_FUEL_EXCEEDED);
}

#[test]
fn host_and_explicit_target_share_the_allowlist() {
    assert_eq!(canonical_target(None), canonical_target(Some(HOST)));
    for target in TARGETS {
        assert_eq!(canonical_target(Some(target)), Ok(target));
    }
    let mut diagnostics = DiagBag::new();
    assert!(validate_target(Some("x86_64-linux-gnu"), &mut diagnostics).is_none());
    assert_eq!(
        diagnostics.items()[0].code,
        ErrorCode::E0604_UNSUPPORTED_TARGET
    );
}
