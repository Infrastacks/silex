use super::{Context, error};
use crate::hir::{Callee, HirCallArg, HirExprKind, TypedProgram};
use crate::intrinsics::IntrinsicKind;
use crate::types::{SpacedTy, Ty, int_bit_width, space_subsumes};
use silex_ast::{CapKind, FloatPrim, MemorySpace, ParamMode, PrimType};
use silex_diag::ErrorCode::{
    E0201_SECOND_CLASS_FORBIDDEN, E0307_LINEAR_IN_NON_LINEAR, E0310_LINEAR_ARRAY_UNSUPPORTED,
    E0401_SPACE_MISMATCH, E0501_CAP_FORGE, E0504_UNTRUSTED_FFI, E0505_FFI_SYMBOL_COLLISION,
    E0601_ABI_FORBIDDEN_TYPE, E0602_REPR_C_PADDING,
};
use silex_diag::{DiagBag, Diagnostic, ErrorCode, Span};
use std::collections::BTreeSet;

pub(crate) fn check_block(p: &TypedProgram, caps: &[CapKind], s: Span, d: &mut DiagBag) {
    if !p.source_file.as_ref().is_some_and(|file| {
        p.policy.trusted_ffi_files.contains(file)
            && crate::manifest::normalize_relative_path(file).as_ref() == Some(file)
    }) {
        error(
            d,
            E0504_UNTRUSTED_FFI,
            s,
            "extern block outside a trusted source file",
        );
    }
    if caps.is_empty() {
        p.policy.grant(&CapKind::Unsafe, s, d);
    }
    for k in caps {
        p.policy.grant(k, s, d);
    }
}
impl Context<'_> {
    pub(super) fn authority(&mut self, c: &Callee, args: &[HirCallArg], s: Span) {
        if matches!(c, Callee::TeeSmpRun(_)) {
            self.grant(crate::types::CapPolicyId::UNSAFE, s);
        }
        if matches!(
            c,
            Callee::ParForChunks(_) | Callee::ThreadSpawn(_) | Callee::ThreadJoin
        ) {
            self.grant(crate::types::CapPolicyId::THREAD, s);
        }
        if self.program_uses_confidential_gpu {
            match c {
                Callee::Intrinsic(IntrinsicKind::CopyFromGpu)
                    if args[1].expr.ty.space != MemorySpace::Enclave =>
                {
                    self.d.push(
                        Diagnostic::error(
                            ErrorCode::E0412_SPACE_LEAK,
                            args[1].span,
                            "download confidential GPU data into enclave memory before declassification",
                        )
                        .with_required_capability("Declassify"),
                    );
                }
                Callee::Intrinsic(IntrinsicKind::GpuLaunch(_))
                    if args[2].expr.ty.ty
                        != Ty::Cap(crate::types::CapPolicyId::GPU_CONFIDENTIAL) =>
                {
                    self.d.push(
                        Diagnostic::error(
                            ErrorCode::E0417_GPU_CONFIDENTIAL_REQUIRED,
                            args[2].span,
                            "confidential GPU programs require confidential launches",
                        )
                        .with_required_capability("Gpu[Confidential]"),
                    );
                }
                _ => {}
            }
        }
        if let Callee::Intrinsic(k) = c
            && k.wasi()
            && let Ty::Cap(id) = args[0].expr.ty.ty
        {
            self.grant(id, s);
        }
        if let Callee::Intrinsic(IntrinsicKind::CapExtract(k)) = c {
            self.grant(*k, s);
            if !matches!(args[0].expr.kind,HirExprKind::Local(id) if self.scope.contains(&id)&&self.local(id).ty.ty==Ty::RootCap)
            {
                self.err(
                    E0501_CAP_FORGE,
                    s,
                    "capability extraction needs a RootCap binding",
                );
            }
        }
    }
}

fn spelling(p: &TypedProgram, t: &SpacedTy) -> String {
    if let Ty::Cap(id) = t.ty {
        return format!("cap {}@{}", p.policies.resolve(id), t.space.as_str());
    }
    format!(
        "{}@{}",
        t.ty.display_name(&p.structs, &p.enums),
        t.space.as_str()
    )
}
pub(super) fn declarations(p: &TypedProgram, d: &mut DiagBag) {
    for f in &p.mono_fns {
        if f.is_kernel {
            for l in &f.locals {
                if l.param_mode.is_none() && matches!(l.ty.ty, Ty::Slice(_) | Ty::MutSlice(_)) {
                    error(
                        d,
                        ErrorCode::E0416_KERNEL_FORBIDDEN_OP,
                        l.span,
                        "kernel slices cannot be rebound",
                    );
                }
            }
        }
        if f.is_kernel
            && f.locals
                .iter()
                .any(|l| matches!(l.ty.space, MemorySpace::Enclave | MemorySpace::DmaShared))
        {
            error(
                d,
                ErrorCode::E0416_KERNEL_FORBIDDEN_OP,
                f.span,
                "kernel locals cannot use CPU protected spaces",
            );
        }
    }
    // Manifest spellings omit module paths. Require a unique definition
    // for every representable nominal type, including nested field types.
    let mut names = BTreeSet::new();
    for def in &p.structs {
        if def.is_repr_c && !names.insert(&def.name) {
            error(
                d,
                E0505_FFI_SYMBOL_COLLISION,
                def.span,
                "ambiguous C type name",
            );
        }
        if def.type_params.is_empty()
            && crate::layout::layout(
                p,
                &Ty::Struct {
                    id: def.id,
                    args: vec![],
                },
            )
            .is_err()
        {
            error(
                d,
                ErrorCode::E0807_INVALID_LAYOUT_ATTR,
                def.span,
                "unsupported structure size",
            );
        }
        if def.is_repr_c && def.fields.iter().any(|f| !f.is_pub) {
            error(
                d,
                E0601_ABI_FORBIDDEN_TYPE,
                def.span,
                "C structure fields must be public",
            );
        }
        if def.is_repr_c
            && def.type_params.is_empty()
            && let Err(code) = layout(
                p,
                &Ty::Struct {
                    id: def.id,
                    args: vec![],
                },
                0,
            )
        {
            error(
                d,
                code,
                def.span,
                if code == E0602_REPR_C_PADDING {
                    "implicit padding in C layout"
                } else {
                    "unsupported C structure layout"
                },
            );
        }
        for field in &def.fields {
            if !field.ty.ty.contains_type_param() {
                validate(p, &field.ty, field.span, d);
            }
        }
    }
    for def in &p.enums {
        if def.repr_int.is_some() && !names.insert(&def.name) {
            error(
                d,
                E0505_FFI_SYMBOL_COLLISION,
                def.span,
                "ambiguous C type name",
            );
        }
        if let Some(repr) = def.repr_int
            && !crate::types::int_literal_fits(
                def.variants.len().saturating_sub(1) as u128,
                false,
                repr,
                p.target_layout,
            )
        {
            error(
                d,
                E0601_ABI_FORBIDDEN_TYPE,
                def.span,
                "enum discriminant exceeds representation",
            );
        }
        for v in &def.variants {
            for ty in &v.fields {
                if !ty.contains_type_param() {
                    check_type(p, ty, 0, v.span, d);
                }
            }
        }
    }
    for f in &p.extern_fns {
        if crate::package::is_reserved_symbol(&f.name) {
            error(
                d,
                E0505_FFI_SYMBOL_COLLISION,
                f.span,
                "extern uses a reserved compiler or runtime symbol name",
            );
        }
        let caps: BTreeSet<_> = f.caps.iter().map(|&id| p.policies.resolve(id)).collect();
        let params: Vec<_> = f
            .params
            .iter()
            .map(|a| format!("{} {}", a.mode.as_str(), spelling(p, &a.ty)))
            .collect();
        let mut imports = p.policy.ffi_imports.iter().filter(|i| i.symbol == f.name);
        let trusted = imports.next().is_some_and(|i| {
            i.caps.iter().collect::<BTreeSet<_>>() == caps
                && i.params == params
                && i.ret.as_deref().unwrap_or("()@host") == spelling(p, &f.ret)
        }) && imports.next().is_none();
        if !trusted
            || (f.params.iter().any(|a| a.ty.space == MemorySpace::Enclave)
                && !caps.contains(&CapKind::Crypto)
                && !caps.contains(&CapKind::Declassify))
        {
            error(
                d,
                E0504_UNTRUSTED_FFI,
                f.span,
                "import signature or capability clause is not authorized",
            );
        }
        for a in &f.params {
            if let Ty::Cap(k) = a.ty.ty {
                p.policy.grant(p.policies.resolve(k), a.span, d);
            }
            validate(p, &a.ty, a.span, d);
            param(p, &a.ty, a.mode, false, a.span, d);
        }
        validate(p, &f.ret, f.span, d);
        result(p, &f.ret, f.span, d);
    }
    for f in p.mono_fns.iter().filter(|f| f.is_export_c) {
        if !p.test_exports.iter().any(|(_, sym)| sym == &f.name)
            && crate::package::is_reserved_symbol(&f.name)
        {
            error(
                d,
                E0505_FFI_SYMBOL_COLLISION,
                f.span,
                "export uses a reserved compiler or runtime symbol name",
            );
        }
        if p.policy.ffi_imports.iter().any(|i| i.symbol == f.name) {
            error(
                d,
                E0505_FFI_SYMBOL_COLLISION,
                f.span,
                "export uses a reserved import name",
            );
        }
        for id in &f.params {
            let a = &f.locals[id.0 as usize];
            if a.ty.ty == Ty::RootCap && p.test_exports.iter().any(|(_, sym)| sym == &f.name) {
                continue;
            }
            param(p, &a.ty, a.param_mode.unwrap(), true, a.span, d);
        }
        result(p, &f.ret, f.span, d);
    }
}

pub(super) fn validate(p: &TypedProgram, t: &SpacedTy, s: Span, d: &mut DiagBag) {
    if crate::layout::layout(p, &t.ty).is_err() {
        error(
            d,
            ErrorCode::E0807_INVALID_LAYOUT_ATTR,
            s,
            "unsupported object layout",
        );
        return;
    }
    check_type(p, &t.ty, 0, s, d);
    if t.space != MemorySpace::Host
        && (p.type_env().requires_host(&t.ty)
            || (t.space != MemorySpace::Enclave && p.type_env().contains_atomic(&t.ty))
            || p.type_env().contains_os_handle(&t.ty))
    {
        error(
            d,
            E0401_SPACE_MISMATCH,
            s,
            "OS handle, atomic, SPSC and MMIO storage requires host memory",
        );
    }
    let space = p.type_env().inherent_space(&t.ty);
    if space != MemorySpace::Host && !space_subsumes(space, t.space) {
        error(
            d,
            E0401_SPACE_MISMATCH,
            s,
            "type requires a stronger memory space",
        );
    }
}
fn check_type(p: &TypedProgram, t: &Ty, depth: usize, span: Span, diags: &mut DiagBag) {
    check_type_once(
        p,
        t,
        depth,
        span,
        diags,
        &mut std::collections::HashSet::new(),
    );
}
fn check_type_once(
    p: &TypedProgram,
    t: &Ty,
    depth: usize,
    span: Span,
    diags: &mut DiagBag,
    seen: &mut std::collections::HashSet<Ty>,
) {
    if !seen.insert(t.clone()) {
        return;
    }
    if depth > 64
        || matches!(
            t,
            Ty::Error | Ty::AssocProj { .. } | Ty::ProjectedArray { .. } | Ty::TypeParam(_)
        )
    {
        error(
            diags,
            E0601_ABI_FORBIDDEN_TYPE,
            span,
            "unresolved or excessively deep type",
        );
        return;
    }
    let env = p.type_env();
    let mut child = |ty: &Ty, linear: bool, diags: &mut DiagBag| {
        check_type_once(p, ty, depth + 1, span, diags, seen);
        if !linear && env.is_linear(ty) {
            error(
                diags,
                E0307_LINEAR_IN_NON_LINEAR,
                span,
                "linear field in non-linear type",
            );
        }
        if matches!(ty, Ty::ThreadHandle(_))
            || ty.is_second_class(&env)
                && !(t.is_scoped(&env)
                    && (ty.is_scoped(&env) || matches!(ty, Ty::Slice(_) | Ty::MutSlice(_))))
                && !(matches!(t, Ty::Result { .. } | Ty::Option(_))
                    && ty.has_view(&env)
                    && !ty.is_scoped(&env))
        {
            error(
                diags,
                E0201_SECOND_CLASS_FORBIDDEN,
                span,
                "nested second-class type",
            );
        }
    };
    match t {
        Ty::Struct { id, args } => {
            let def = &p.structs[id.0 as usize];
            for field in &def.fields {
                let sub = field.ty.ty.substitute(args);
                if field.ty.space != MemorySpace::Host
                    && (env.requires_host(&sub)
                        || (field.ty.space != MemorySpace::Enclave && env.contains_atomic(&sub))
                        || env.contains_os_handle(&sub))
                {
                    error(
                        diags,
                        E0401_SPACE_MISMATCH,
                        field.span,
                        "OS handle, atomic and MMIO fields require host memory",
                    );
                }
                let fspace = env.inherent_space(&sub);
                if fspace != MemorySpace::Host && !space_subsumes(fspace, field.ty.space) {
                    error(
                        diags,
                        E0401_SPACE_MISMATCH,
                        field.span,
                        "field cannot hold the substituted memory space",
                    );
                }
                child(&sub, def.is_linear, diags);
            }
        }
        Ty::Enum { id, args } => {
            let def = &p.enums[id.0 as usize];
            for v in &def.variants {
                for field in &v.fields {
                    child(
                        &field.substitute(args),
                        def.is_linear || def.name.starts_with("$dyn$"),
                        diags,
                    );
                }
            }
        }
        Ty::Result { ok, err } => {
            child(ok, true, diags);
            child(err, true, diags);
        }
        Ty::Spsc(_, elem, _) => child(elem, false, diags),
        Ty::Option(x) | Ty::Slice(x) | Ty::MutSlice(x) => child(x, true, diags),
        Ty::Array { elem, .. } => {
            child(elem, true, diags);
            if env.is_linear(elem) {
                error(
                    diags,
                    E0310_LINEAR_ARRAY_UNSUPPORTED,
                    span,
                    "linear array element",
                );
            }
        }
        Ty::Unit
        | Ty::Never
        | Ty::Prim(_)
        | Ty::Cap(_)
        | Ty::RootCap
        | Ty::ThreadHandle(_)
        | Ty::Atomic(_)
        | Ty::ProcHandle(..)
        | Ty::NetHandle(..)
        | Ty::FileHandle(_)
        | Ty::MmapRo(_)
        | Ty::WasiFd(_)
        | Ty::MmioRegion
        | Ty::Arena { .. }
        | Ty::Error
        | Ty::AssocProj { .. }
        | Ty::ProjectedArray { .. }
        | Ty::TypeParam(_) => {}
    }
}

fn scalar(p: &TypedProgram, t: &Ty) -> bool {
    match t {
        Ty::Prim(PrimType::Int(_) | PrimType::Bool) => true,
        Ty::Enum { id, args } => {
            let e = &p.enums[id.0 as usize];
            args.is_empty()
                && !e.is_linear
                && e.repr_int.is_some()
                && !e.variants.is_empty()
                && e.variants.iter().all(|v| v.fields.is_empty())
        }
        _ => false,
    }
}
fn result(p: &TypedProgram, t: &SpacedTy, s: Span, d: &mut DiagBag) {
    if t.space != MemorySpace::Host || !(t.ty.is_unit() || scalar(p, &t.ty)) {
        error(
            d,
            E0601_ABI_FORBIDDEN_TYPE,
            s,
            "C return requires unit or a host scalar",
        );
    }
}
fn param(
    p: &TypedProgram,
    param: &SpacedTy,
    mode: ParamMode,
    export: bool,
    span: Span,
    diags: &mut DiagBag,
) {
    use MemorySpace::{DmaShared, Enclave, Host};
    use ParamMode::{Inout, Let};
    let storage = |ty: &Ty| {
        if layout(p, ty, 0)?.bf16 && param.space == Enclave {
            return Err(E0601_ABI_FORBIDDEN_TYPE);
        }
        Ok(())
    };
    let allowed = match (&param.ty, mode, param.space) {
        (ty, _, _) if p.type_env().contains_os_handle(ty) => Err(E0601_ABI_FORBIDDEN_TYPE),
        (Ty::Prim(PrimType::Float(FloatPrim::Bf16)), Let, _) => Err(E0601_ABI_FORBIDDEN_TYPE),
        (Ty::Cap(_), Let, Host) => Ok(()),
        (Ty::Slice(e), Let, Host | Enclave | DmaShared)
        | (Ty::MutSlice(e), Inout, Host | DmaShared) => storage(e),
        (ty, ParamMode::Copy, Host | Enclave) if export && scalar(p, ty) => Ok(()),
        (ty, Let, Host | Enclave) | (ty, Inout, Host) if scalar(p, ty) => Ok(()),
        (ty, Let, Host | Enclave) | (ty, Inout, Host) => storage(ty),
        _ => Err(E0601_ABI_FORBIDDEN_TYPE),
    };
    if let Err(c) = allowed {
        error(
            diags,
            c,
            span,
            if c == E0602_REPR_C_PADDING {
                "implicit padding in C layout"
            } else {
                "unsupported C parameter type, space or mode"
            },
        );
    }
}

#[derive(Clone, Copy)]
struct AbiLayout {
    size: u64,
    align: u64,
    bf16: bool,
    padded: bool,
}
fn layout(p: &TypedProgram, t: &Ty, depth: usize) -> Result<AbiLayout, ErrorCode> {
    layout_cached(p, t, depth, &mut std::collections::HashMap::new())
}
fn layout_cached(
    p: &TypedProgram,
    t: &Ty,
    depth: usize,
    cache: &mut std::collections::HashMap<Ty, AbiLayout>,
) -> Result<AbiLayout, ErrorCode> {
    if let Some(l) = cache.get(t) {
        return Ok(*l);
    }
    let l = layout_inner(p, t, depth, cache)?;
    cache.insert(t.clone(), l);
    Ok(l)
}
fn layout_inner(
    p: &TypedProgram,
    t: &Ty,
    depth: usize,
    cache: &mut std::collections::HashMap<Ty, AbiLayout>,
) -> Result<AbiLayout, ErrorCode> {
    let invalid = E0601_ABI_FORBIDDEN_TYPE;
    if depth > 64 {
        return Err(invalid);
    }
    match t {
        Ty::Prim(PrimType::Float(FloatPrim::Bf16)) => Ok(AbiLayout {
            size: 2,
            align: 2,
            bf16: true,
            padded: false,
        }),
        Ty::Prim(PrimType::Int(i)) => {
            let n = u64::from(int_bit_width(*i, p.target_layout)) / 8;
            Ok(AbiLayout {
                size: n,
                align: n,
                bf16: false,
                padded: false,
            })
        }
        Ty::Struct { id, args } => {
            let def = &p.structs[id.0 as usize];
            if def.is_scoped
                || !def.is_repr_c
                || def.is_linear
                || def.fields.is_empty()
                || def.type_params.len() != args.len()
            {
                return Err(invalid);
            }
            let mut bf16 = false;
            let mut padded = false;
            let mut size = 0u64;
            let mut align = 1;
            for f in &def.fields {
                if f.ty.space != MemorySpace::Host {
                    return Err(invalid);
                }
                let field = match &f.ty.ty.substitute(args) {
                    Ty::Array { elem, len }
                        if *len > 0
                            && (elem.is_int()
                                || matches!(
                                    **elem,
                                    Ty::Prim(PrimType::Float(FloatPrim::Bf16))
                                )
                                || def.alignment.is_some()
                                    && matches!(**elem, Ty::Struct { .. })) =>
                    {
                        let item = layout_cached(p, elem, depth + 1, cache)?;
                        AbiLayout {
                            size: item.size.checked_mul(*len).ok_or(invalid)?,
                            ..item
                        }
                    }
                    ty => layout_cached(p, ty, depth + 1, cache)?,
                };
                bf16 |= field.bf16;
                padded |= field.padded;
                if def.alignment.is_none() && !size.is_multiple_of(field.align) {
                    return Err(E0602_REPR_C_PADDING);
                }
                size = size
                    .checked_add(field.size)
                    .filter(|n| *n < (1u64 << (p.target_layout.pointer_bits() - 1)))
                    .ok_or(invalid)?;
                align = align.max(field.align);
            }
            if def.fields.iter().any(|f| !f.is_pub) {
                return Err(invalid);
            }
            if def.alignment.is_some() {
                let repr = crate::layout::layout(p, t).map_err(|_| invalid)?;
                // Existing aligned integer layouts can contain padding. Carry
                // that fact through arrays and structs into any BF16 parent.
                padded |= repr.size != size;
                size = repr.size;
                align = repr.align;
            }
            if !size.is_multiple_of(align) || (bf16 && padded) {
                return Err(E0602_REPR_C_PADDING);
            }
            Ok(AbiLayout {
                size,
                align,
                bf16,
                padded,
            })
        }
        _ => Err(invalid),
    }
}
