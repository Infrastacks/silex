#![forbid(unsafe_code)]
//! Silex v0.1 type checker, monomorphizer, and soundness checkers (Milestones 2–3).

pub mod check;
mod comptime;
mod const_generics;
mod contracts;
pub mod hir;
mod instances;
pub mod intrinsics;
pub mod layout;
pub mod manifest;
mod package;
pub mod refinement;
pub mod resolve;
pub use package::{check_package_for_target, check_package_with_core, check_package_with_policy};
mod soundness;
mod traits;
pub mod types;

use silex_ast::Module;
use silex_diag::DiagBag;

pub use crate::hir::TypedProgram;
pub use crate::manifest::{BuildPolicy, DepSource, DependencySpec, PackageId};

/// Check a single module with the default policy and an explicit data model.
pub fn check_module_for_target(
    module: &Module,
    target: silex_ast::TargetLayout,
    diags: &mut DiagBag,
) -> Option<TypedProgram> {
    package::check_inputs(
        &[(None, module)],
        BuildPolicy::default(),
        false,
        target,
        diags,
    )?
    .pop()
}

/// Type-check and monomorphize a parsed module using the default fail-closed build policy.
pub fn check_module(module: &Module, diags: &mut DiagBag) -> Option<TypedProgram> {
    check_module_with_policy(module, None, BuildPolicy::default(), diags)
}

/// Type-check and monomorphize a parsed module with an explicit root [`BuildPolicy`].
#[expect(
    clippy::needless_pass_by_value,
    reason = "preserve the public owned source path API"
)]
pub fn check_module_with_policy(
    module: &Module,
    source_file: Option<String>,
    policy: BuildPolicy,
    diags: &mut DiagBag,
) -> Option<TypedProgram> {
    package::check_inputs(
        &[(source_file.as_deref(), module)],
        policy,
        false,
        silex_ast::TargetLayout::host(),
        diags,
    )?
    .pop()
}

/// Include callable test exports under the default fail-closed policy.
pub fn check_module_with_tests(module: &Module, diags: &mut DiagBag) -> Option<TypedProgram> {
    package::check_inputs(
        &[(None, module)],
        BuildPolicy::default(),
        true,
        silex_ast::TargetLayout::host(),
        diags,
    )?
    .pop()
}

fn check_ordered(
    modules: &[&Module],
    build: &mut comptime::Build,
    source_file: Option<String>,
    policy: &BuildPolicy,
    test_offset: Option<usize>,
    diags: &mut DiagBag,
) -> Option<TypedProgram> {
    let module = modules.last()?;
    let resolved =
        resolve::resolve_ordered(modules, Some(test_offset.unwrap_or_default()), build, diags);
    if diags.has_errors() {
        return None;
    }
    let (mut program, production_fns, production_externs) =
        check::check_with_tests(&resolved, source_file, policy.clone(), diags);
    if test_offset.is_some() {
        program
            .policy
            .test_caps
            .get_or_insert_with(Default::default);
    }
    if program.target_layout.is_wasm()
        && program
            .module_path
            .first()
            .is_none_or(|n| !silex_ast::is_embedded_root(n))
    {
        package::check_wasm_instances(&program, diags);
    }
    if !diags.has_errors() {
        program.initializers = comptime::contracts(module, &resolved, policy, diags);
        if diags.has_errors() {
            return None;
        }
        soundness::check_program(&program, diags);
        // Check file trust at the declaration site. Dependency blocks have
        // already passed this check under the same root policy.
        for item in &module.items {
            if let silex_ast::TopItem::ExternBlock(block) = item {
                soundness::caps_abi::check_block(&program, &block.caps, block.span, diags);
            }
        }
    }
    if diags.has_errors() {
        None
    } else {
        if test_offset.is_none() {
            program.test_exports.clear();
            program.mono_fns.truncate(production_fns);
            program.extern_fns.truncate(production_externs);
        }
        Some(program)
    }
}
