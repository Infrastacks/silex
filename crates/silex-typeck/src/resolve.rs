//! Top-level name resolution, type-alias expansion, item signature lowering, and `const` evaluation.

use std::collections::HashMap;

use silex_ast::{
    BaseType, BaseTypeKind, BinOp, ConstDecl, EnumDecl, ExportFnDecl, Expr, ExprKind, ExternFnDecl,
    FnDecl, IntPrim, Literal, MemorySpace, Module, Param, ParamMode, PrimType, SpacedType,
    StructDecl, TopItem, TypeAlias,
};
use silex_diag::{DiagBag, Diagnostic, ErrorCode, Span};

use crate::types::{
    ConstDef, ConstId, ConstVal, EnumDef, EnumId, ExternFnDef, ExternFnId, FieldDef, FnId, FnSig,
    ParamDef, SpacedTy, StructDef, StructId, Ty, TypeEnv, VariantDef, int_literal_fits,
};

const MAX_ALIAS_DEPTH: usize = 32;

/// Resolved top-level tables for a module before function-body type checking & monomorphization.
#[derive(Default, Clone)]
pub struct ResolvedModule<'a> {
    pub target_layout: silex_ast::TargetLayout,
    /// Source identities of declarative traits and impls, including imports.
    pub(crate) declarations: Vec<Span>,
    pub(crate) impls: crate::traits::ImplIndex<'a>,
    pub(crate) instances: crate::instances::Instances,
    pub(crate) staging: bool,
    // Each dependency closure resolves its annotations and walks its layouts again.
    // Shared across staging clones of the same ResolvedModule so comptime retries
    // cannot reset the local budget.
    pub(crate) type_nodes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    // Count requests, including repeated uses of the same unresolved name.
    pub(crate) unresolved: std::cell::Cell<usize>,
    pub(crate) provisional: std::cell::RefCell<std::collections::HashSet<FnId>>,
    provisional_structs: std::collections::HashSet<StructId>,
    provisional_enums: std::collections::HashSet<EnumId>,
    pub(crate) pending: std::cell::RefCell<std::collections::BTreeSet<String>>,
    pub(crate) pure: std::collections::HashSet<FnId>,
    pub(crate) values: HashMap<String, ConstVal>,
    pub(crate) policies: std::cell::RefCell<crate::types::CapPolicyInterner>,
    pub module_path: Vec<String>,
    pub structs: Vec<StructDef>,
    pub enums: Vec<EnumDef>,
    pub(crate) dispatch: HashMap<EnumId, (usize, String, usize)>,
    pub consts: Vec<ConstDef>,
    pub root_first_fn: FnId,
    pub root_first_extern: ExternFnId,
    pub fn_sigs: Vec<FnSig>,
    pub fn_bodies: Vec<&'a silex_ast::Block>,
    pub(crate) generic_decls: HashMap<FnId, &'a FnDecl>,
    pub extern_fns: Vec<ExternFnDef>,
    pub scope: Scope<'a>,
    // All scopes share definition IDs. Only explicitly imported names enter a new scope.
    pub(crate) previous: Vec<Scope<'a>>,
    pub(crate) inherited: HashMap<FnId, Scope<'a>>,
    pub(crate) trait_origins: HashMap<FnId, Span>,
    pub(crate) fn_scopes: Vec<usize>,
    pub(crate) test_exports: Vec<(String, String)>,
}

#[derive(Default, Clone)]
pub struct Scope<'a> {
    pub module_path: Vec<String>,
    pub(crate) traits: HashMap<String, (usize, &'a silex_ast::TraitDecl)>,
    pub(crate) current_params: &'a [silex_ast::GenericParam],
    pub(crate) current_trait: Option<&'a silex_ast::TraitDecl>,
    pub(crate) generics: Vec<(Span, &'a [silex_ast::GenericParam])>,
    pub(crate) bindings: HashMap<String, Ty>,
    pub(crate) self_impl: Option<&'a silex_ast::ImplDecl>,
    pub struct_map: HashMap<String, StructId>,
    pub enum_map: HashMap<String, EnumId>,
    pub const_map: HashMap<String, ConstId>,
    pub fn_map: HashMap<String, FnId>,
    pub extern_fn_map: HashMap<String, ExternFnId>,
    /// Owner scope and declaration. Resolve the target in its original scope.
    pub type_aliases: HashMap<String, (usize, &'a TypeAlias)>,
}

impl<'a> ResolvedModule<'a> {
    fn charge_type_node(&self) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        self.type_nodes
            .fetch_update(Relaxed, Relaxed, |used| (used < 65_536).then_some(used + 1))
            .is_ok()
    }

    pub(crate) fn function_scope(&self, id: FnId) -> &Scope<'a> {
        self.inherited
            .get(&id)
            .unwrap_or_else(|| self.scope_at(self.fn_scopes[id.0 as usize]))
    }
    pub(crate) fn provisional_type(&self, ty: &Ty) -> bool {
        if self.provisional_structs.is_empty() && self.provisional_enums.is_empty() {
            return false;
        }
        let pending = |t: &Ty| self.provisional_type(t);
        match ty {
            Ty::AssocProj { .. } => true,
            Ty::ThreadHandle(elem)
            | Ty::Spsc(_, elem, _)
            | Ty::ProjectedArray { elem, .. }
            | Ty::Array { elem, .. }
            | Ty::Option(elem) => pending(elem),
            Ty::Result { ok, err } => pending(ok) || pending(err),
            Ty::Struct { id, args } => {
                self.provisional_structs.contains(id)
                    || args.iter().any(pending)
                    || self.structs[id.0 as usize]
                        .fields
                        .iter()
                        .any(|f| pending(&f.ty.ty))
            }
            Ty::Enum { id, args } => {
                self.provisional_enums.contains(id)
                    || args.iter().any(pending)
                    || self.enums[id.0 as usize]
                        .variants
                        .iter()
                        .flat_map(|v| &v.fields)
                        .any(pending)
            }
            _ => false,
        }
    }
    pub(crate) fn checked_length(&self, n: u64, span: Span, d: &mut DiagBag) -> u64 {
        if self.target_layout.is_32bit() && n > u64::from(u32::MAX) {
            d.push(Diagnostic::error(
                ErrorCode::E0214_INVALID_CONST,
                span,
                "length exceeds target usize",
            ));
            return 0;
        }
        n
    }
    pub(crate) fn length(
        &self,
        scope: &Scope<'_>,
        len: &silex_ast::ArrayLen,
        d: &mut DiagBag,
    ) -> u64 {
        match len {
            silex_ast::ArrayLen::Literal(n) => self.checked_length(*n, Span::dummy(), d),
            silex_ast::ArrayLen::Associated { base, .. } => {
                d.push(Diagnostic::error(
                    ErrorCode::E0214_INVALID_CONST,
                    base.span,
                    "associated length requires a type context",
                ));
                0
            }
            silex_ast::ArrayLen::Named(id) => {
                let value = scope
                    .const_map
                    .get(&id.name)
                    .map(|i| &self.consts[i.0 as usize].value)
                    .or_else(|| self.values.get(&id.name));
                if let Some(ConstVal::Int {
                    bits,
                    negative: false,
                    ..
                }) = value
                {
                    return self.checked_length(
                        u64::try_from(*bits).unwrap_or_default(),
                        id.span,
                        d,
                    );
                }
                if self.staging {
                    self.unresolved.set(self.unresolved.get() + 1);
                    self.pending.borrow_mut().insert(id.name.clone());
                } else {
                    d.push(Diagnostic::error(
                        ErrorCode::E0214_INVALID_CONST,
                        id.span,
                        "expected a non-negative integer constant",
                    ));
                }
                0
            }
        }
    }
    pub(crate) fn scope_at(&self, index: usize) -> &Scope<'a> {
        if index == self.previous.len() {
            &self.scope
        } else {
            &self.previous[index]
        }
    }

    pub(crate) fn types_in<'r>(&'r self, scope: &'r Scope<'a>) -> TypeLookup<'r, 'a> {
        TypeLookup {
            resolved: self,
            scope,
            params: scope.current_params,
        }
    }
    pub(crate) fn function_types(&self, id: FnId) -> TypeLookup<'_, 'a> {
        let mut lookup = self.types_in(self.function_scope(id));
        if let Some(decl) = self.generic_decls.get(&id) {
            lookup.params = &decl.type_params;
        }
        lookup
    }

    pub fn resolve_spaced_type(
        &self,
        ast_ty: &SpacedType,
        type_params: &[String],
        allow_second_class: bool,
        context_desc: &str,
        diags: &mut DiagBag,
    ) -> SpacedTy {
        self.types_in(&self.scope).resolve_spaced_type(
            ast_ty,
            type_params,
            allow_second_class,
            context_desc,
            diags,
        )
    }

    pub fn resolve_base_type(
        &self,
        ast_ty: &BaseType,
        type_params: &[String],
        in_type_arg: bool,
        diags: &mut DiagBag,
    ) -> Ty {
        self.types_in(&self.scope)
            .resolve_base_type(ast_ty, type_params, in_type_arg, diags)
    }

    // Visit each instantiated nominal once. Repeated fields can otherwise
    // multiply the work at each level of a nested generic type.
    pub(crate) fn has_linear_array(&self, ty: &Ty, span: Span, d: &mut DiagBag) -> bool {
        let env = self.type_env();
        let mut seen = std::collections::HashSet::new();
        let mut work = vec![ty.clone()];
        while let Some(t) = work.pop() {
            match t {
                Ty::AssocProj { receiver, .. } if !receiver.contains_type_param() => {
                    d.push(Diagnostic::error(
                        ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH,
                        span,
                        "unresolved projection before linearity checks",
                    ));
                    return false;
                }
                Ty::Array { elem, .. } | Ty::ProjectedArray { elem, .. } => {
                    if env.forbidden_array_element(&elem) {
                        return true;
                    }
                    work.push(*elem);
                }
                Ty::Option(x) | Ty::Slice(x) | Ty::MutSlice(x) => work.push(*x),
                Ty::Result { ok, err } => work.extend([*ok, *err]),
                Ty::Struct { ref args, .. } | Ty::Enum { ref args, .. } if !args.is_empty() => {
                    if !seen.insert(t.clone()) {
                        continue;
                    }
                    if !crate::traits::charge(&self.instances, 1, span, d) {
                        return false;
                    }
                    work.extend(args.iter().cloned());
                    let field = |f: &Ty| work.push(self.instances.substitute(f, args, span, d));
                    match t {
                        Ty::Struct { id, .. } => env.structs[id.0 as usize]
                            .fields
                            .iter()
                            .map(|f| &f.ty.ty)
                            .for_each(field),
                        Ty::Enum { id, .. } => env.enums[id.0 as usize]
                            .variants
                            .iter()
                            .flat_map(|v| &v.fields)
                            .for_each(field),
                        _ => unreachable!(),
                    }
                }
                _ => {}
            }
        }
        false
    }

    pub fn type_env(&self) -> TypeEnv<'_> {
        TypeEnv {
            structs: &self.structs,
            enums: &self.enums,
            target_layout: self.target_layout,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct TypeLookup<'r, 'a> {
    pub(crate) params: &'r [silex_ast::GenericParam],
    resolved: &'r ResolvedModule<'a>,
    pub(crate) scope: &'r Scope<'a>,
}

impl<'r> TypeLookup<'r, '_> {
    pub(crate) fn with_params(mut self, params: &'r [silex_ast::GenericParam]) -> Self {
        self.params = params;
        self
    }

    pub(crate) fn has_refinement(&self, base: &BaseType, depth: usize) -> bool {
        if depth > MAX_ALIAS_DEPTH {
            return true;
        }
        if let BaseTypeKind::Named { name, .. } = &base.kind
            && let Some(&(owner, alias)) = self.scope.type_aliases.get(&name.name)
        {
            return alias.refinement.is_some()
                || self
                    .resolved
                    .types_in(self.resolved.scope_at(owner))
                    .has_refinement(&alias.target, depth + 1);
        }
        false
    }

    fn expand_refinement_constants(
        &self,
        expr: &Expr,
        params: &[String],
        args: &[Ty],
        diags: &mut DiagBag,
    ) -> Expr {
        let mut out = expr.clone();
        match &mut out.kind {
            ExprKind::Call {
                callee,
                args: call_args,
                type_args,
            } if call_args.is_empty() && type_args.len() == 1 => {
                if let ExprKind::Ident(n) = &callee.kind
                    && matches!(n.name.as_str(), "size_of" | "align_of")
                {
                    let raw = self.resolve_base_type(&type_args[0], params, false, diags);
                    let ty = self
                        .resolved
                        .instances
                        .substitute(&raw, args, expr.span, diags);
                    if ty.is_second_class(&self.resolved.type_env()) {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                            expr.span,
                            "second-class type in layout query",
                        ));
                        return out;
                    }
                    if self.resolved.staging && self.resolved.provisional_type(&ty) {
                        self.resolved
                            .unresolved
                            .set(self.resolved.unresolved.get() + 1);
                    }
                    if ty.contains_type_param() {
                        // Validate the predicate shape only. Recompute at each alias use.
                        out.kind = ExprKind::Literal(Literal::Int {
                            value: 0,
                            negative: false,
                            suffix: Some(IntPrim::Usize),
                        });
                        return out;
                    }
                    if !crate::traits::charge(&self.resolved.instances, 1, expr.span, diags) {
                        return out;
                    }
                    match crate::layout::checked(&self.resolved.type_env(), &ty) {
                        Ok(l) => {
                            out.kind = ExprKind::Literal(Literal::Int {
                                value: u128::from(if n.name == "size_of" {
                                    l.size
                                } else {
                                    l.align
                                }),
                                negative: false,
                                suffix: Some(IntPrim::Usize),
                            });
                        }
                        Err(e) => diags.push(Diagnostic::error(
                            ErrorCode::E0807_INVALID_LAYOUT_ATTR,
                            expr.span,
                            e.to_string(),
                        )),
                    }
                }
            }
            ExprKind::EnumVariantPath {
                enum_name, variant, ..
            } => {
                if let Some(e) = self
                    .resolved
                    .associated_expr(*self, enum_name, variant, params, args, diags)
                    && let crate::hir::HirExprKind::Const(id) = e.kind
                    && let ConstVal::Int { ty, bits, negative } =
                        self.resolved.consts[id.0 as usize].value
                {
                    out.kind = ExprKind::Literal(Literal::Int {
                        value: bits,
                        negative,
                        suffix: Some(ty),
                    });
                }
            }
            ExprKind::Ident(n) if n.name != "self" => {
                if let Some(id) = self.scope.const_map.get(&n.name) {
                    let constant = &self.resolved.consts[id.0 as usize];
                    if constant.ty.is_float() {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0202_TYPE_MISMATCH,
                            expr.span,
                            "a float cannot be a refinement bound",
                        ));
                        return out;
                    }
                    out.kind = match &constant.value {
                        ConstVal::Bool(b) => ExprKind::Literal(Literal::Bool(*b)),
                        ConstVal::Int { ty, bits, negative } => ExprKind::Literal(Literal::Int {
                            value: *bits,
                            negative: *negative,
                            suffix: Some(*ty),
                        }),
                        _ => return out,
                    };
                }
            }
            ExprKind::Unary { operand, .. } => {
                **operand = self.expand_refinement_constants(operand, params, args, diags);
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                **lhs = self.expand_refinement_constants(lhs, params, args, diags);
                **rhs = self.expand_refinement_constants(rhs, params, args, diags);
            }
            _ => {}
        }
        out
    }
    pub(crate) fn refinement(
        &self,
        base: &BaseType,
        ty: &SpacedTy,
        diags: &mut DiagBag,
    ) -> Option<crate::hir::HirExpr> {
        self.refinement_inner(base, ty, diags, 0, &[], &[])
    }
    pub(crate) fn refinement_inner(
        &self,
        base: &BaseType,
        ty: &SpacedTy,
        diags: &mut DiagBag,
        depth: usize,
        params: &[String],
        substitutions: &[Ty],
    ) -> Option<crate::hir::HirExpr> {
        if depth > 64 {
            return None;
        }
        let BaseTypeKind::Named { name, args } = &base.kind else {
            return None;
        };
        let &(owner, alias) = self.scope.type_aliases.get(&name.name)?;
        let lookup = self
            .resolved
            .types_in(self.resolved.scope_at(owner))
            .with_params(&alias.type_params);
        if !lookup.has_refinement(&alias.target, depth + 1) && alias.refinement.is_none() {
            return None;
        }
        let actual: Vec<_> = args
            .iter()
            .map(|arg| {
                let raw = self.resolve_base_type(arg, params, true, diags);
                self.resolved
                    .substitute(&raw, substitutions, arg.span, diags)
            })
            .collect();
        let names: Vec<_> = alias.type_params.iter().map(|p| p.name.clone()).collect();
        let inherited =
            lookup.refinement_inner(&alias.target, ty, diags, depth + 1, &names, &actual);
        let Some(expr) = &alias.refinement else {
            return inherited;
        };
        if ty.ty.is_float() {
            diags.push(Diagnostic::error(
                ErrorCode::E0202_TYPE_MISMATCH,
                expr.span,
                "float refinement bounds are forbidden",
            ));
            return None;
        }
        let errors = diags.error_count();
        let expanded = lookup.expand_refinement_constants(expr, &names, &actual, diags);
        if diags.error_count() != errors {
            return inherited;
        }
        let Some(predicate) = crate::refinement::lower(&expanded, ty, self.resolved.target_layout)
        else {
            diags.push(Diagnostic::error(
                ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                expr.span,
                "invalid refinement predicate",
            ));
            return inherited;
        };
        Some(if let Some(prior) = inherited {
            crate::hir::HirExpr {
                span: expr.span,
                ty: SpacedTy::host(Ty::Prim(PrimType::Bool)),
                kind: crate::hir::HirExprKind::Binary {
                    op: BinOp::And,
                    lhs: Box::new(prior),
                    rhs: Box::new(predicate),
                },
            }
        } else {
            predicate
        })
    }

    fn reject_erased(&self, t: &BaseType, d: &mut DiagBag) {
        if self.has_refinement(t, 0) {
            d.push(Diagnostic::error(
                ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                t.span,
                "this position cannot preserve a refinement",
            ));
        }
    }
    fn container_payload(
        &self,
        t: &BaseType,
        params: &[String],
        depth: usize,
        d: &mut DiagBag,
    ) -> Ty {
        self.reject_erased(t, d);
        let ty = self.resolve_base_type_inner(t, params, false, depth, d);
        if ty.is_scoped(&self.resolved.type_env())
            || (ty.is_second_class(&self.resolved.type_env())
                && !ty.has_view(&self.resolved.type_env()))
        {
            d.push(Diagnostic::error(
                ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                t.span,
                "cannot wrap an arena or capability",
            ));
        }
        ty
    }
    pub fn resolve_base_type(
        &self,
        ast_ty: &BaseType,
        type_params: &[String],
        in_type_arg: bool,
        diags: &mut DiagBag,
    ) -> Ty {
        self.resolve_base_type_inner(ast_ty, type_params, in_type_arg, 0, diags)
    }

    fn resolve_base_type_inner(
        &self,
        ast_ty: &BaseType,
        type_params: &[String],
        in_type_arg: bool,
        alias_depth: usize,
        diags: &mut DiagBag,
    ) -> Ty {
        // Alias expansion also consumes the shared build budget.
        if !self.resolved.charge_type_node()
            || (alias_depth > 0 && !self.resolved.instances.charge_template(1, false))
        {
            if !diags.has_errors() {
                diags.push(Diagnostic::error(
                    ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT,
                    ast_ty.span,
                    "type construction budget exceeded",
                ));
            }
            return Ty::Error;
        }
        if alias_depth > MAX_ALIAS_DEPTH {
            diags.push(Diagnostic::error(
                ErrorCode::E0209_MONO_DEPTH_EXCEEDED,
                ast_ty.span,
                "type alias expansion exceeded maximum nesting depth",
            ));
            return Ty::Error;
        }

        let ty = match &ast_ty.kind {
            BaseTypeKind::AssocProj { base, member, tail } => {
                let mut ty = self.resolved.assoc_type(
                    self.scope,
                    self.params,
                    base,
                    member,
                    type_params,
                    diags,
                );
                for next in tail {
                    ty = self
                        .resolved
                        .project_next(*self, type_params, ty, next, diags);
                }
                ty
            }
            BaseTypeKind::ConstValue(_) => {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    ast_ty.span,
                    "constant argument used where a type is required",
                ));
                Ty::Error
            }
            BaseTypeKind::Prim(p) => Ty::Prim(*p),
            BaseTypeKind::Arena { capacity } => {
                if !(1..=16 * 1024 * 1024).contains(capacity) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0225_INVALID_ARENA_CAPACITY,
                        ast_ty.span,
                        "arena capacity must be 1..=16777216 bytes",
                    ));
                }
                Ty::Arena {
                    capacity: *capacity,
                }
            }
            BaseTypeKind::Never => Ty::Never,
            BaseTypeKind::Unit => Ty::Unit,
            BaseTypeKind::Array { elem, len } => {
                let elem_ty =
                    self.resolve_base_type_inner(elem, type_params, true, alias_depth, diags);
                if matches!(elem_ty, Ty::Cap(_) | Ty::RootCap) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0310_LINEAR_ARRAY_UNSUPPORTED,
                        elem.span,
                        "arrays of capabilities are forbidden",
                    ));
                }
                if elem_ty.is_second_class(&self.resolved.type_env()) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                        elem.span,
                        "second-class types are forbidden as array elements",
                    ));
                }
                self.resolved
                    .array_type(*self, len, type_params, elem_ty, diags)
            }
            BaseTypeKind::Slice(elem) => {
                let elem_ty =
                    self.resolve_base_type_inner(elem, type_params, true, alias_depth, diags);
                if elem_ty.is_second_class(&self.resolved.type_env()) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                        elem.span,
                        "second-class types are forbidden inside `Slice[...]`",
                    ));
                }
                Ty::Slice(Box::new(elem_ty))
            }
            BaseTypeKind::MutSlice(elem) => {
                let elem_ty =
                    self.resolve_base_type_inner(elem, type_params, true, alias_depth, diags);
                if elem_ty.is_second_class(&self.resolved.type_env()) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                        elem.span,
                        "second-class types are forbidden inside `MutSlice[...]`",
                    ));
                }
                Ty::MutSlice(Box::new(elem_ty))
            }
            BaseTypeKind::Cap(k) => Ty::Cap(self.resolved.policies.borrow_mut().intern(k)),
            BaseTypeKind::RootCap => Ty::RootCap,
            BaseTypeKind::ProcHandle(kind, k) => {
                if self.resolved.target_layout.is_bare_metal()
                    || self.resolved.target_layout.is_wasm()
                {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0604_UNSUPPORTED_TARGET,
                        ast_ty.span,
                        "process handles require a hosted target",
                    ));
                }
                let id = self.resolved.policies.borrow_mut().intern(k);
                proc_type(*kind, id, self.resolved.scope.struct_map["PipePair"])
            }
            BaseTypeKind::NetHandle(kind, k) => {
                if self.resolved.target_layout.is_bare_metal()
                    || self.resolved.target_layout.is_wasm()
                {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0604_UNSUPPORTED_TARGET,
                        ast_ty.span,
                        "network handles require a hosted target",
                    ));
                }
                if k.native_net().is_none() {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0511_NET_CAP_MISMATCH,
                        ast_ty.span,
                        "invalid native network policy",
                    ));
                }
                Ty::NetHandle(*kind, self.resolved.policies.borrow_mut().intern(k))
            }
            BaseTypeKind::MmapRo(k) => {
                let target = self.resolved.target_layout;
                if target.pointer_bytes != 8 || target.is_bare_metal() || target.is_wasm() {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0604_UNSUPPORTED_TARGET,
                        ast_ty.span,
                        "MmapRo requires a 64-bit hosted native target",
                    ));
                }
                Ty::MmapRo(self.resolved.policies.borrow_mut().intern(k))
            }
            BaseTypeKind::FileHandle(k) => {
                if self.resolved.target_layout.is_bare_metal()
                    || self.resolved.target_layout.is_wasm()
                {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0604_UNSUPPORTED_TARGET,
                        ast_ty.span,
                        "FileHandle requires a hosted native target",
                    ));
                }
                Ty::FileHandle(self.resolved.policies.borrow_mut().intern(k))
            }
            BaseTypeKind::WasiFd(root) => self.wasi_fd(root, ast_ty.span, diags),
            BaseTypeKind::Named { name, args } => {
                if in_type_arg && self.has_refinement(ast_ty, 0) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                        ast_ty.span,
                        "nested refined type arguments are not supported",
                    ));
                }
                self.resolve_named_type(name, args, ast_ty.span, type_params, alias_depth, diags)
            }
        };

        if in_type_arg && ty.is_second_class(&self.resolved.type_env()) {
            diags.push(Diagnostic::error(
                ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                ast_ty.span,
                "second-class types (`Slice`, `MutSlice`, `cap`, `RootCap`) cannot be used as generic type arguments",
            ));
        }

        ty
    }

    fn wasi_fd(&self, root: &str, span: Span, diags: &mut DiagBag) -> Ty {
        if self.resolved.target_layout.triple != "wasm32-wasip1" {
            diags.push(Diagnostic::error(
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                span,
                "WasiFd requires wasm32-wasip1",
            ));
        }
        Ty::WasiFd(root.into())
    }

    fn resolve_named_type(
        &self,
        name: &silex_ast::Ident,
        args: &[BaseType],
        span: Span,
        type_params: &[String],
        alias_depth: usize,
        diags: &mut DiagBag,
    ) -> Ty {
        if args.is_empty() {
            match name.name.as_str() {
                "AtomicU32" => return Ty::Atomic(IntPrim::U32),
                "AtomicU64" => {
                    if !self.resolved.target_layout.supports_atomic_u64() {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0604_UNSUPPORTED_TARGET,
                            span,
                            "AtomicU64 requires native 64-bit atomics",
                        ));
                    }
                    return Ty::Atomic(IntPrim::U64);
                }
                "WasiFd" => return self.wasi_fd("/", span, diags),
                "MmioRegion" => return Ty::MmioRegion,
                _ => {}
            }
        }
        if args.is_empty()
            && let Some(t) = self.scope.bindings.get(&name.name)
        {
            return t.clone();
        }
        // 1. In-scope generic type parameter
        if let Some(idx) = type_params.iter().position(|tp| tp == &name.name) {
            if !args.is_empty() {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    format!(
                        "type parameter `{}` does not accept type arguments",
                        name.name
                    ),
                ));
            }
            return Ty::TypeParam(u32::try_from(idx).unwrap_or(u32::MAX));
        }

        if name.name == "ThreadHandle"
            && let [r] = args
        {
            return Ty::ThreadHandle(Box::new(self.container_payload(
                r,
                type_params,
                alias_depth,
                diags,
            )));
        }
        if let Some(role) = crate::types::SpscRole::parse(&name.name) {
            if let [
                t,
                BaseType {
                    kind: BaseTypeKind::ConstValue(n),
                    ..
                },
            ] = args
                && (2..=2_147_483_648).contains(n)
                && n.is_power_of_two()
            {
                let elem = self.container_payload(t, type_params, alias_depth, diags);
                return Ty::Spsc(role, Box::new(elem), *n);
            }
            diags.push(Diagnostic::error(
                ErrorCode::E0202_TYPE_MISMATCH,
                span,
                "expected a type and a power-of-two capacity from 2 through 2_147_483_648",
            ));
            return Ty::Error;
        }
        // 2. Built-in Option[T]
        if name.name == "Option" {
            if args.len() != 1 {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    format!("`Option` expects 1 type argument, found {}", args.len()),
                ));
                return Ty::Error;
            }
            let inner = self.container_payload(&args[0], type_params, alias_depth, diags);
            return Ty::Option(Box::new(inner));
        }

        // 3. Built-in Result[T, E]
        if name.name == "Result" {
            if args.len() != 2 {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    format!("`Result` expects 2 type arguments, found {}", args.len()),
                ));
                return Ty::Error;
            }
            let ok = self.container_payload(&args[0], type_params, alias_depth, diags);
            let err = self.container_payload(&args[1], type_params, alias_depth, diags);
            return Ty::Result {
                ok: Box::new(ok),
                err: Box::new(err),
            };
        }

        // 4. Struct
        if let Some(&id) = self.scope.struct_map.get(&name.name) {
            let expected = self.resolved.structs[id.0 as usize].type_params.len();
            if args.len() != expected {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    format!(
                        "struct `{}` expects {expected} type argument(s), found {}",
                        name.name,
                        args.len()
                    ),
                ));
                return Ty::Error;
            }
            let resolved_args = args
                .iter()
                .map(|a| self.resolve_base_type_inner(a, type_params, true, alias_depth, diags))
                .collect();
            let concrete = Ty::Struct {
                id,
                args: resolved_args,
            };
            if expected > 0
                && !concrete.contains_type_param()
                && !self.resolved.instances.reserve(
                    &self.resolved.type_env(),
                    None,
                    std::slice::from_ref(&concrete),
                    &[],
                    span,
                    diags,
                )
            {
                return Ty::Error;
            }
            if expected > 0
                && !concrete.contains_type_param()
                && self.resolved.has_linear_array(&concrete, span, diags)
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0310_LINEAR_ARRAY_UNSUPPORTED,
                    span,
                    "arrays of linear types are forbidden",
                ));
            }
            self.resolved.nominal_bounds(&concrete, None, span, diags);
            return concrete;
        }

        // 5. Enum
        if let Some(&id) = self.scope.enum_map.get(&name.name) {
            let expected = self.resolved.enums[id.0 as usize].type_params.len();
            if args.len() != expected {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    format!(
                        "enum `{}` expects {expected} type argument(s), found {}",
                        name.name,
                        args.len()
                    ),
                ));
                return Ty::Error;
            }
            let resolved_args = args
                .iter()
                .map(|a| self.resolve_base_type_inner(a, type_params, true, alias_depth, diags))
                .collect();
            let concrete = Ty::Enum {
                id,
                args: resolved_args,
            };
            if self.resolved.dispatch.contains_key(&id) {
                for arg in args {
                    self.reject_erased(arg, diags);
                }
                if !self.resolved.valid_dispatch(&concrete, span, diags) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0236_INVALID_DYN_TRAIT,
                        span,
                        "expected distinct concrete members implementing one dispatch-safe trait",
                    ));
                    return Ty::Error;
                }
            }
            if expected > 0
                && !concrete.contains_type_param()
                && !self.resolved.instances.reserve(
                    &self.resolved.type_env(),
                    None,
                    std::slice::from_ref(&concrete),
                    &[],
                    span,
                    diags,
                )
            {
                return Ty::Error;
            }
            if expected > 0
                && !concrete.contains_type_param()
                && self.resolved.has_linear_array(&concrete, span, diags)
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0310_LINEAR_ARRAY_UNSUPPORTED,
                    span,
                    "arrays of linear types are forbidden",
                ));
            }
            self.resolved.nominal_bounds(&concrete, None, span, diags);
            return concrete;
        }

        // 6. Type alias
        if let Some(&(owner, alias)) = self.scope.type_aliases.get(&name.name) {
            if args.len() != alias.type_params.len() {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    span,
                    format!(
                        "type alias `{}` expects {} type argument(s), found {}",
                        name.name,
                        alias.type_params.len(),
                        args.len()
                    ),
                ));
                return Ty::Error;
            }
            let arg_tys: Vec<Ty> = args
                .iter()
                .map(|a| self.resolve_base_type_inner(a, type_params, true, alias_depth, diags))
                .collect();
            if !crate::traits::charge(&self.resolved.instances, 1, span, diags) {
                return Ty::Error;
            }
            let alias_params: Vec<String> =
                alias.type_params.iter().map(|tp| tp.name.clone()).collect();
            let target_ty = self
                .resolved
                .types_in(self.resolved.scope_at(owner))
                .with_params(&alias.type_params)
                .resolve_base_type_inner(
                    &alias.target,
                    &alias_params,
                    false,
                    alias_depth + 1,
                    diags,
                );
            if arg_tys.is_empty() {
                return target_ty;
            }
            if !self.resolved.instances.reserve(
                &self.resolved.type_env(),
                None,
                &arg_tys,
                &[],
                span,
                diags,
            ) {
                return Ty::Error;
            }
            let ty = self
                .resolved
                .instances
                .substitute(&target_ty, &arg_tys, span, diags);
            self.resolved.nominal_bounds(&ty, None, span, diags);
            return ty;
        }

        diags.push(Diagnostic::error(
            ErrorCode::E0208_UNKNOWN_IDENT,
            name.span,
            format!("unknown type `{}`", name.name),
        ));
        Ty::Error
    }

    pub fn resolve_spaced_type(
        &self,
        ast_ty: &SpacedType,
        type_params: &[String],
        allow_second_class: bool,
        context_desc: &str,
        diags: &mut DiagBag,
    ) -> SpacedTy {
        let base = self.resolve_base_type(&ast_ty.base, type_params, false, diags);
        if let Some(space) = ast_ty.space
            && matches!(base, Ty::TypeParam(_) | Ty::AssocProj { .. })
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0406_SPACE_ON_TYPE_PARAM,
                ast_ty.span,
                format!(
                    "memory-space annotation `@{}` is forbidden on generic type parameters",
                    space.as_str()
                ),
            ));
        }
        if matches!(base, Ty::Arena { .. }) && ast_ty.space == Some(MemorySpace::Gpu) {
            diags.push(Diagnostic::error(
                ErrorCode::E0401_SPACE_MISMATCH,
                ast_ty.span,
                "GPU arenas are forbidden",
            ));
        }
        if matches!(base, Ty::Arena { .. }) && ast_ty.space == Some(MemorySpace::DmaShared) {
            diags.push(Diagnostic::error(
                ErrorCode::E0414_DMA_DIRECT_ACCESS,
                ast_ty.span,
                "DMA arenas are forbidden",
            ));
        }
        if !allow_second_class && base.is_second_class(&self.resolved.type_env()) {
            diags.push(Diagnostic::error(
                ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                ast_ty.span,
                format!("second-class types are forbidden in {context_desc}"),
            ));
        }
        SpacedTy::new(base, ast_ty.space.unwrap_or(MemorySpace::Host))
    }
}

/// Resolve all top-level items in `module`.
pub fn resolve_module<'a>(module: &'a Module, diags: &mut DiagBag) -> ResolvedModule<'a> {
    resolve_ordered(
        &[module],
        None,
        &mut crate::comptime::Build::default(),
        diags,
    )
}

pub(crate) fn resolve_ordered<'a>(
    modules: &[&'a Module],
    test_offset: Option<usize>,
    build: &mut crate::comptime::Build,
    diags: &mut DiagBag,
) -> ResolvedModule<'a> {
    let mut resolved = ResolvedModule {
        target_layout: build.target_layout,
        instances: build.instances.clone(),
        ..ResolvedModule::default()
    };
    let mut indices = HashMap::new();
    if let Some(module) = modules.first() {
        let span = module.span;
        resolved.enums.push(EnumDef {
            id: crate::types::ALLOC_ERR,
            module_path: vec![],
            name: "AllocErr".into(),
            is_pub: true,
            repr_int: Some(IntPrim::U8),
            is_linear: false,
            type_params: vec![],
            variants: ["OutOfMemory", "Overflow"]
                .map(|name| VariantDef {
                    name: name.into(),
                    fields: vec![],
                    span,
                })
                .into(),
            span,
        });
    }
    for (index, &module) in modules.iter().enumerate() {
        if index > 0 {
            resolved.previous.push(std::mem::take(&mut resolved.scope));
        }
        resolved
            .scope
            .enum_map
            .insert("AllocErr".into(), crate::types::ALLOC_ERR);
        let path: Vec<_> = module.path.iter().map(|i| i.name.clone()).collect();
        resolved.module_path.clone_from(&path);
        resolved.scope.module_path.clone_from(&path);
        indices.insert(path.join("."), index);
        for import in &module.imports {
            let Some(&owner) = indices.get(&crate::package::path(&import.path)) else {
                diags.push(Diagnostic::error(
                    ErrorCode::E0222_UNKNOWN_MODULE,
                    import.span,
                    "unknown import target",
                ));
                continue;
            };
            if owner == index {
                diags.push(Diagnostic::error(
                    ErrorCode::E0220_IMPORT_CYCLE,
                    import.span,
                    "module imports itself",
                ));
                continue;
            }
            let source = &resolved.previous[owner];
            for name in &import.names {
                resolved.scope.import(source, &name.name);
            }
        }
        let first = resolved.fn_sigs.len();
        let root = index + 1 == modules.len();
        if root {
            resolved.root_first_fn = FnId(first.try_into().expect("too many functions"));
            resolved.root_first_extern = ExternFnId(
                resolved
                    .extern_fns
                    .len()
                    .try_into()
                    .expect("too many externs"),
            );
        }
        resolved.values.clear();
        if module
            .items
            .iter()
            .any(|i| matches!(i, TopItem::Const(_)) || matches!(i,TopItem::Fn(f) if f.is_comptime))
        {
            crate::comptime::stage(module, &mut resolved, build, diags);
            if diags.has_errors() {
                break;
            }
        }
        resolve_items(module, &mut resolved, diags);
        resolved
            .declarations
            .extend(module.items.iter().filter_map(|item| match item {
                TopItem::Trait(t) => Some(t.span),
                TopItem::Impl(i) => Some(i.span),
                _ => None,
            }));
        if root && let Some(offset) = test_offset {
            for item in &module.items {
                if let TopItem::Test(t) = item {
                    let name = format!(
                        "{}{}",
                        crate::package::TEST_PREFIX,
                        offset + resolved.test_exports.len()
                    );
                    resolved.test_exports.push((t.name.clone(), name.clone()));
                    let params =
                        resolve_params(&t.params, &[], &resolved.types_in(&resolved.scope), diags);
                    if !params.is_empty()
                        && !matches!(params.as_slice(),[p] if p.mode==silex_ast::ParamMode::Let && p.ty==SpacedTy::host(Ty::RootCap) && p.refinement.is_none())
                    {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0224_TEST_SIGNATURE,
                            t.span,
                            "expected one let RootCap parameter",
                        ));
                    }
                    resolved.fn_sigs.push(FnSig {
                        return_refinement: None,
                        requires: vec![],
                        decreases: None,
                        ensures: vec![],
                        refinement: None,
                        id: FnId(
                            u32::try_from(resolved.fn_sigs.len()).expect("too many functions"),
                        ),
                        name,
                        is_pub: true,
                        is_kernel: false,
                        is_export_c: true,
                        type_params: vec![],
                        params,
                        ret: SpacedTy::unit(),
                        span: t.span,
                    });
                    resolved.fn_bodies.push(&t.body);
                }
            }
        }
        resolved.fn_scopes.resize(resolved.fn_sigs.len(), index);
        if !root {
            for sig in &mut resolved.fn_sigs[first..] {
                sig.is_export_c = false;
            }
        }
        if diags.has_errors() {
            break;
        }
    }
    resolved
}

impl Scope<'_> {
    pub(crate) fn clone_cost(&self) -> usize {
        self.fn_map.len()
            + self.struct_map.len()
            + self.const_map.len()
            + self.enum_map.len()
            + self.traits.len()
            + self.type_aliases.len()
            + self.extern_fn_map.len()
            + self.generics.len()
            + 1
    }
    pub(crate) fn params_at(&self, span: Span) -> Option<&[silex_ast::GenericParam]> {
        if !self.current_params.is_empty() {
            return Some(self.current_params);
        }
        self.generics
            .iter()
            .find(|(s, _)| s.file == span.file && s.start <= span.start && s.end >= span.end)
            .map(|(_, params)| *params)
    }

    fn import(&mut self, source: &Self, name: &str) {
        if let Some(&owner) = source.traits.get(name) {
            self.traits.insert(name.into(), owner);
        }
        if let Some(&value) = source.struct_map.get(name) {
            self.struct_map.insert(name.to_owned(), value);
        }
        if let Some(&value) = source.enum_map.get(name) {
            self.enum_map.insert(name.to_owned(), value);
        }
        if let Some(&value) = source.type_aliases.get(name) {
            self.type_aliases.insert(name.to_owned(), value);
        }
        if let Some(&value) = source.const_map.get(name) {
            self.const_map.insert(name.to_owned(), value);
        }
        if let Some(&value) = source.fn_map.get(name) {
            self.fn_map.insert(name.to_owned(), value);
        }
        if let Some(&value) = source.extern_fn_map.get(name) {
            self.extern_fn_map.insert(name.to_owned(), value);
        }
    }
}

pub(crate) fn proc_type(
    kind: silex_ast::ProcHandle,
    id: crate::types::CapPolicyId,
    pair: StructId,
) -> Ty {
    use silex_ast::ProcHandle::{PipePair, PipeRead, PipeWrite};
    if kind == PipePair {
        Ty::Struct {
            id: pair,
            args: vec![Ty::ProcHandle(PipeRead, id), Ty::ProcHandle(PipeWrite, id)],
        }
    } else {
        Ty::ProcHandle(kind, id)
    }
}

fn native_structs(resolved: &mut ResolvedModule<'_>, diags: &mut DiagBag) {
    // One nominal definition per graph, shared by all module scopes.
    use IntPrim::{I32, U8, U16, U32, U64};
    for (name, fields) in [
        (
            "NetEvent",
            vec![("token", U64), ("readiness", U32), ("_pad", U32)],
        ),
        ("ProcExit", vec![("kind", U8), ("code", I32)]),
        ("StdioPair", vec![("stdin", I32), ("stdout", I32)]),
        ("PipePair", vec![("reader", I32), ("writer", I32)]),
        ("NetAddrV4", vec![("ip", U32), ("port", U16), ("_pad", U16)]),
    ] {
        let id = if let Some(def) = resolved
            .structs
            .iter()
            .find(|s| s.name == name && s.module_path == ["$native"])
        {
            def.id
        } else {
            let id = StructId(u32::try_from(resolved.structs.len()).expect("too many structs"));
            resolved.structs.push(StructDef {
                id,
                name: name.into(),
                module_path: vec!["$native".into()],
                is_pub: true,
                is_repr_c: !matches!(name, "ProcExit" | "StdioPair"),
                is_scoped: false,
                alignment: None,
                is_linear: matches!(name, "PipePair" | "StdioPair"),
                type_params: if name == "PipePair" {
                    vec!["R".into(), "W".into()]
                } else {
                    vec![]
                },
                span: Span::dummy(),
                fields: fields
                    .into_iter()
                    .enumerate()
                    .map(|(index, (field, i))| FieldDef {
                        name: field.into(),
                        is_pub: true,
                        ty: SpacedTy::host(if name == "StdioPair" {
                            Ty::ProcHandle(
                                if index == 0 {
                                    silex_ast::ProcHandle::Stdin
                                } else {
                                    silex_ast::ProcHandle::Stdout
                                },
                                crate::types::CapPolicyId::STDIO,
                            )
                        } else if name == "PipePair" {
                            Ty::TypeParam(u32::try_from(index).unwrap())
                        } else {
                            Ty::Prim(PrimType::Int(i))
                        }),
                        refinement: None,
                        span: Span::dummy(),
                    })
                    .collect(),
            });
            id
        };
        let scope = &resolved.scope;
        let declaration = scope
            .struct_map
            .get(name)
            .map(|id| resolved.structs[id.0 as usize].span)
            .or_else(|| {
                scope
                    .enum_map
                    .get(name)
                    .map(|id| resolved.enums[id.0 as usize].span)
            })
            .or_else(|| scope.type_aliases.get(name).map(|(_, alias)| alias.span));
        if let Some(span) = declaration {
            diags.push(Diagnostic::error(
                ErrorCode::E0202_TYPE_MISMATCH,
                span,
                format!("reserved native type {name}"),
            ));
        } else {
            resolved.scope.struct_map.insert(name.into(), id);
        }
    }
}
pub(crate) fn resolve_items<'a>(
    module: &'a Module,
    resolved: &mut ResolvedModule<'a>,
    diags: &mut DiagBag,
) {
    fn projects(t: &BaseType) -> bool {
        match &t.kind {
            BaseTypeKind::AssocProj { .. } => true,
            BaseTypeKind::Named { args, .. } => args.iter().any(projects),
            BaseTypeKind::Slice(t)
            | BaseTypeKind::MutSlice(t)
            | BaseTypeKind::Array { elem: t, .. } => projects(t),
            _ => false,
        }
    }
    let module_path = resolved.module_path.clone();
    // Pass 1: Register all type names, function names, and extern names.
    for item in &module.items {
        match item {
            TopItem::Struct(s) => {
                if s.name.name.starts_with("$tuple")
                    && let Some(existing) =
                        resolved.structs.iter().find(|def| def.name == s.name.name)
                {
                    resolved
                        .scope
                        .struct_map
                        .insert(s.name.name.clone(), existing.id);
                } else {
                    register_struct_stub(s, &module_path, resolved, diags);
                }
            }
            TopItem::Enum(e) if e.name.name.starts_with("$dyn$") => {}
            TopItem::Enum(e) => register_enum_stub(e, &module_path, resolved, diags),
            TopItem::TypeAlias(ta) => {
                if resolved.scope.struct_map.contains_key(&ta.name.name)
                    || resolved.scope.enum_map.contains_key(&ta.name.name)
                    || resolved.scope.type_aliases.contains_key(&ta.name.name)
                {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0202_TYPE_MISMATCH,
                        ta.name.span,
                        format!("duplicate type definition `{}`", ta.name.name),
                    ));
                } else {
                    resolved
                        .scope
                        .type_aliases
                        .insert(ta.name.name.clone(), (resolved.previous.len(), ta));
                }
            }
            TopItem::Trait(t) => {
                resolved
                    .scope
                    .traits
                    .insert(t.name.name.clone(), (resolved.previous.len(), t));
            }
            TopItem::Impl(_)
            | TopItem::Test(_)
            | TopItem::Const(_)
            | TopItem::Fn(_)
            | TopItem::ExportFn(_)
            | TopItem::ExternBlock(_) => {}
        }
    }

    native_structs(resolved, diags);
    // Intern by trait identity across imports. Install payloads before any
    // field can query the layout, space or ownership of the closed enum.
    for item in &module.items {
        let TopItem::Enum(e) = item else { continue };
        let Some(key) = e.name.name.strip_prefix("$dyn$") else {
            continue;
        };
        let Some((name, _)) = key.split_once('$') else {
            continue;
        };
        let owner = resolved.scope.traits.get(name).map_or(usize::MAX, |t| t.0);
        let offset = e.type_params.len() - e.variants.len();
        if let Some((&id, _)) = resolved.dispatch.iter().find(|(id, (m, _, _))| {
            *m == owner && resolved.enums[id.0 as usize].name == e.name.name
        }) {
            resolved.scope.enum_map.insert(e.name.name.clone(), id);
        } else {
            register_enum_stub(e, &module_path, resolved, diags);
            let id = resolved.scope.enum_map[&e.name.name];
            resolved.dispatch.insert(id, (owner, name.into(), offset));
            populate_enum_variants(e, resolved, diags);
        }
    }
    for item in &module.items {
        let (span, params) = match item {
            TopItem::Fn(x) => (x.span, &x.type_params),
            TopItem::Struct(x) => (x.span, &x.type_params),
            TopItem::Enum(x) => (x.span, &x.type_params),
            TopItem::Trait(t) => {
                if !t.type_params.is_empty() {
                    resolved.scope.generics.push((t.span, &t.type_params));
                }
                for sig in &t.methods {
                    if !sig.type_params.is_empty() {
                        resolved.scope.generics.push((sig.span, &sig.type_params));
                    }
                }
                continue;
            }
            TopItem::Impl(x) => {
                for method in &x.methods {
                    if method.type_params.len() > x.type_params.len()
                        && !method.type_params.iter().any(|p| p.is_const)
                    {
                        resolved
                            .scope
                            .generics
                            .push((method.span, &method.type_params));
                    }
                }
                (x.span, &x.type_params)
            }
            TopItem::TypeAlias(x) => (x.span, &x.type_params),
            _ => continue,
        };
        if !params.is_empty() {
            resolved.scope.generics.push((span, params));
        }
    }
    resolved.prepare_impls(module, diags);
    resolved.extend_projections(diags);
    // Pass 2: Populate struct fields and enum variants.
    for item in &module.items {
        match item {
            TopItem::Struct(s) => {
                let before = resolved.unresolved.get();
                populate_struct_fields(s, resolved, diags);
                if before != resolved.unresolved.get() {
                    resolved
                        .provisional_structs
                        .insert(resolved.scope.struct_map[&s.name.name]);
                }
            }
            TopItem::Enum(e) if e.name.name.starts_with("$dyn$") => {}
            TopItem::Enum(e) => {
                let before = resolved.unresolved.get();
                populate_enum_variants(e, resolved, diags);
                if before != resolved.unresolved.get() {
                    resolved
                        .provisional_enums
                        .insert(resolved.scope.enum_map[&e.name.name]);
                }
            }
            _ => {}
        }
    }

    // Reject infinite value layouts before expanding generic field substitutions.
    if !finite_definitions(resolved, diags) {
        return;
    }

    resolved.validate_bindings(module, diags);
    // Pass 2b: Validate linearity contagion (E0307) and linear arrays (E0310) on type definitions.
    validate_type_definitions(resolved, diags);

    // Field and signature predicates can refer to module constants.
    for item in &module.items {
        if let TopItem::Const(c) = item {
            resolve_const(c, resolved, diags);
        }
    }
    for item in &module.items {
        if let TopItem::Struct(s) = item
            && let Some(&id) = resolved.scope.struct_map.get(&s.name.name)
        {
            let index = id.0 as usize;
            for (j, field) in s.fields.iter().enumerate() {
                let Some(def) = resolved.structs[index].fields.get(j) else {
                    break;
                };
                let predicate = resolved
                    .types_in(&resolved.scope)
                    .with_params(&s.type_params)
                    .refinement(&field.ty.base, &def.ty, diags);
                resolved.structs[index].fields[j].refinement = predicate;
            }
        }
    }
    // Validate declarations even when there is no selected implementation.
    // Self and associated constants remain symbolic until impl selection.
    if !resolved.staging {
        for item in &module.items {
            let TopItem::Trait(tr) = item else { continue };
            resolved.scope.current_trait = Some(tr);
            for sig in &tr.methods {
                resolved.scope.current_params = &sig.type_params;
                let lookup = resolved.types_in(&resolved.scope);
                // Method constants are available only on a requested specialization.
                if sig.type_params.iter().any(|p| p.is_const) {
                    continue;
                }
                if tr.assoc_types.is_empty()
                    && !sig.params.iter().any(|p| projects(&p.ty.base))
                    && !sig.ret.as_ref().is_some_and(|t| projects(&t.base))
                    && sig.ensures.is_empty()
                    && sig.requires.is_empty()
                    && sig.return_refinement.is_none()
                {
                    continue;
                }
                let names: Vec<_> = tr
                    .type_params
                    .iter()
                    .map(|p| p.name.clone())
                    .chain(["Self".to_owned()])
                    .chain(sig.type_params.iter().map(|p| p.name.clone()))
                    .collect();
                let args: Vec<_> = (0..names.len())
                    .map(|i| Ty::TypeParam(u32::try_from(i).unwrap()))
                    .collect();
                let params = resolve_params(&sig.params, &names, &lookup, diags);
                let ret = sig.ret.as_ref().map_or_else(SpacedTy::unit, |r| {
                    lookup.resolve_spaced_type(r, &names, false, "trait method", diags)
                });
                if ret.ty.is_never() && !sig.ensures.is_empty() {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0704_CONTRACT_BOUNDARY_FORBIDDEN,
                        sig.span,
                        "a diverging method cannot declare ensures",
                    ));
                }
                crate::contracts::Context {
                    locals: None,
                    module: resolved,
                    lookup,
                    params: &params,
                    spaces: &[],
                    public: true,
                    ret: &ret,
                    names: &names,
                    args: &args,
                }
                .lower(
                    sig.return_refinement.as_deref(),
                    &sig.requires,
                    &sig.ensures,
                    diags,
                );
            }
            resolved.scope.current_trait = None;
            resolved.scope.current_params = &[];
        }
    }
    // Resolve functions only after all field contracts are available.
    for item in &module.items {
        match item {
            TopItem::Fn(f) if resolved.staging => {
                let before = resolved.unresolved.get();
                resolve_fn(f, resolved, diags);
                if before != resolved.unresolved.get()
                    && let Some(id) = resolved.scope.fn_map.get(&f.name.name)
                {
                    resolved.provisional.get_mut().insert(*id);
                }
            }
            TopItem::Fn(f) => resolve_fn(f, resolved, diags),
            TopItem::ExportFn(ef) => resolve_export_fn(ef, resolved, diags),
            TopItem::ExternBlock(eb) => {
                let caps = if eb.caps.is_empty() {
                    vec![crate::types::CapPolicyId::UNSAFE]
                } else {
                    eb.caps
                        .iter()
                        .map(|k| resolved.policies.get_mut().intern(k))
                        .collect()
                };
                for ef in &eb.fns {
                    resolve_extern_fn(ef, &caps, resolved, diags);
                }
            }
            TopItem::Impl(_)
            | TopItem::Trait(_)
            | TopItem::Const(_)
            | TopItem::Test(_)
            | TopItem::Struct(_)
            | TopItem::Enum(_)
            | TopItem::TypeAlias(_) => {}
        }
    }
    for item in &module.items {
        let TopItem::Impl(i) = item else { continue };
        let contract = if let Some(r) = &i.trait_ref {
            let BaseTypeKind::Named { name, args } = &r.kind else {
                continue;
            };
            let Some(&(owner, tr)) = resolved.scope.traits.get(&name.name) else {
                continue;
            };
            Some((owner, tr, args))
        } else {
            None
        };
        let names = i
            .type_params
            .iter()
            .map(|p| p.name.clone())
            .collect::<Vec<_>>();
        let target = resolved
            .types_in(&resolved.scope)
            .with_params(&i.type_params)
            .resolve_base_type(&i.target, &names, false, diags);
        for f in &i.methods {
            let default = f.name.name.contains("$default");
            if let Some((_, tr, _)) = contract
                && !default
                && f.params.first().is_none_or(|p| p.name.name != "self")
                && i.consts.is_empty()
                && tr.assoc_types.is_empty()
                && f.return_refinement.is_none()
                && f.requires.is_empty()
                && f.ensures.is_empty()
                && !tr
                    .methods
                    .iter()
                    .any(|s| s.body.is_some() || !s.requires.is_empty() || !s.ensures.is_empty())
            {
                resolve_fn(f, resolved, diags);
                continue;
            }
            let source = match contract {
                Some((owner, _, _)) if default => resolved.scope_at(owner),
                _ => &resolved.scope,
            };
            if !crate::traits::charge(
                &resolved.instances,
                source.clone_cost() + crate::const_generics::type_cost(&i.target),
                f.span,
                diags,
            ) {
                return;
            }
            let mut lexical = source.clone();
            lexical.bindings.insert("Self".into(), target.clone());
            lexical.self_impl = Some(i);
            lexical.current_params = &f.type_params;
            match &target {
                Ty::Struct { id, .. } => {
                    lexical.struct_map.insert("Self".into(), *id);
                }
                Ty::Enum { id, .. } => {
                    lexical.enum_map.insert("Self".into(), *id);
                }
                _ => {}
            }
            if default && let Some((_, tr, args)) = contract {
                for (p, a) in tr.type_params.iter().zip(args) {
                    lexical.bindings.insert(
                        p.name.clone(),
                        resolved
                            .types_in(&resolved.scope)
                            .with_params(&i.type_params)
                            .resolve_base_type(a, &names, true, diags),
                    );
                }
            }
            resolve_fn_in(f, resolved, Some(&lexical), diags);
            if let Some(&id) = resolved.scope.fn_map.get(&f.name.name) {
                lexical.fn_map.insert(f.name.name.clone(), id);
                if let Some((owner, tr, args)) = contract
                    && !default
                    && !resolved.staging
                    && !f.type_params.iter().any(|p| p.is_const)
                    && (!tr.consts.is_empty()
                        || !tr.assoc_types.is_empty()
                        || f.return_refinement.is_some()
                        || !f.requires.is_empty()
                        || !f.ensures.is_empty()
                        || tr
                            .methods
                            .iter()
                            .any(|s| !s.requires.is_empty() || !s.ensures.is_empty()))
                {
                    let source = resolved.scope_at(owner);
                    if !crate::traits::charge(
                        &resolved.instances,
                        source.clone_cost() + crate::const_generics::type_cost(&i.target),
                        f.span,
                        diags,
                    ) {
                        return;
                    }
                    let mut contract = source.clone();
                    contract.bindings.insert("Self".into(), target.clone());
                    contract.self_impl = Some(i);
                    for (p, a) in tr.type_params.iter().zip(args) {
                        contract.bindings.insert(
                            p.name.clone(),
                            resolved
                                .types_in(&resolved.scope)
                                .with_params(&i.type_params)
                                .resolve_base_type(a, &names, true, diags),
                        );
                    }
                    let actual = &resolved.fn_sigs[id.0 as usize];
                    let method = f.name.name.rsplit_once('$').unwrap().1;
                    if let Some(sig) = tr.methods.iter().find(|s| s.name.name == method) {
                        let specialized = resolved.instances.method_signature(f.span, &f.name.name);
                        let sig = specialized.as_deref().unwrap_or(sig);
                        if sig.type_params.iter().any(|p| p.is_const) {
                            diags.push(Diagnostic::error(
                                ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH,
                                f.span,
                                "missing specialized trait signature",
                            ));
                            continue;
                        }
                        // Keep impl slots for positional types, but hide their names in trait scope.
                        let mut expected_names: Vec<_> =
                            (0..names.len()).map(|i| format!("$impl{i}")).collect();
                        for param in &sig.type_params {
                            contract.bindings.insert(
                                param.name.clone(),
                                Ty::TypeParam(u32::try_from(expected_names.len()).unwrap()),
                            );
                            expected_names.push(param.name.clone());
                        }
                        let mut lookup = resolved.types_in(&contract);
                        lookup.params = &sig.type_params;
                        let ret = sig.ret.as_ref().map_or_else(SpacedTy::unit, |t| {
                            lookup.resolve_spaced_type(
                                t,
                                &expected_names,
                                false,
                                "trait method",
                                diags,
                            )
                        });
                        crate::traits::check_contracts(
                            resolved,
                            lookup,
                            &lexical,
                            sig,
                            actual,
                            &expected_names,
                            diags,
                        );
                        if ret != actual.ret
                            || sig.params.iter().zip(&actual.params).any(|(a, b)| {
                                lookup.resolve_spaced_type(
                                    &a.ty,
                                    &expected_names,
                                    true,
                                    "trait method",
                                    diags,
                                ) != b.ty
                            })
                        {
                            diags.push(Diagnostic::error(
                                ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH,
                                f.span,
                                "associated lengths do not match the trait signature",
                            ));
                        }
                    }
                }
                resolved.inherited.insert(id, lexical);
            }
        }
        // Static methods can share the module scope. Keep their trait origin
        // independent of whether the method needs a lexical scope of its own.
        if let Some(reference) = &i.trait_ref {
            for method in &i.methods {
                if let Some(&id) = resolved.scope.fn_map.get(&method.name.name) {
                    resolved.trait_origins.insert(id, reference.span);
                }
            }
        }
    }
    for item in &module.items {
        if let TopItem::TypeAlias(alias) = item {
            let params: Vec<String> = alias.type_params.iter().map(|p| p.name.clone()).collect();
            let lookup = resolved
                .types_in(&resolved.scope)
                .with_params(&alias.type_params);
            let ty = lookup.resolve_base_type(&alias.target, &params, false, diags);
            let Some(expr) = &alias.refinement else {
                continue;
            };
            if ty.is_float() {
                diags.push(Diagnostic::error(
                    ErrorCode::E0202_TYPE_MISMATCH,
                    expr.span,
                    "float refinement bounds are forbidden",
                ));
                continue;
            }
            let errors = diags.error_count();
            let expanded = lookup.expand_refinement_constants(expr, &params, &[], diags);
            if diags.error_count() == errors
                && crate::refinement::lower(&expanded, &SpacedTy::host(ty), resolved.target_layout)
                    .is_none()
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                    expr.span,
                    "invalid refinement predicate",
                ));
            }
        }
    }
}

fn register_struct_stub(
    s: &StructDecl,
    module_path: &[String],
    resolved: &mut ResolvedModule<'_>,
    diags: &mut DiagBag,
) {
    if resolved.scope.struct_map.contains_key(&s.name.name)
        || resolved.scope.enum_map.contains_key(&s.name.name)
        || resolved.scope.type_aliases.contains_key(&s.name.name)
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0202_TYPE_MISMATCH,
            s.name.span,
            format!("duplicate type definition `{}`", s.name.name),
        ));
        return;
    }
    let id = StructId(u32::try_from(resolved.structs.len()).expect("too many structs"));
    resolved.scope.struct_map.insert(s.name.name.clone(), id);
    resolved.structs.push(StructDef {
        id,
        module_path: module_path.to_vec(),
        name: s.name.name.clone(),
        is_pub: s.is_pub,
        is_repr_c: s.is_repr_c,
        is_scoped: s.is_scoped,
        alignment: s.alignment,
        is_linear: s.is_linear,
        type_params: s.type_params.iter().map(|tp| tp.name.clone()).collect(),
        fields: Vec::new(),
        span: s.span,
    });
}

fn register_enum_stub(
    e: &EnumDecl,
    module_path: &[String],
    resolved: &mut ResolvedModule<'_>,
    diags: &mut DiagBag,
) {
    if resolved.scope.struct_map.contains_key(&e.name.name)
        || resolved.scope.enum_map.contains_key(&e.name.name)
        || resolved.scope.type_aliases.contains_key(&e.name.name)
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0202_TYPE_MISMATCH,
            e.name.span,
            format!("duplicate type definition `{}`", e.name.name),
        ));
        return;
    }
    let id = EnumId(u32::try_from(resolved.enums.len()).expect("too many enums"));
    resolved.scope.enum_map.insert(e.name.name.clone(), id);
    resolved.enums.push(EnumDef {
        id,
        module_path: module_path.to_vec(),
        name: e.name.name.clone(),
        is_pub: e.is_pub,
        repr_int: e.repr_int,
        is_linear: e.is_linear,
        type_params: e.type_params.iter().map(|tp| tp.name.clone()).collect(),
        variants: Vec::new(),
        span: e.span,
    });
}

fn populate_struct_fields(s: &StructDecl, resolved: &mut ResolvedModule<'_>, diags: &mut DiagBag) {
    let Some(&id) = resolved.scope.struct_map.get(&s.name.name) else {
        return;
    };
    let type_params: Vec<String> = s.type_params.iter().map(|tp| tp.name.clone()).collect();
    let mut seen = HashMap::new();
    let mut fields = Vec::with_capacity(s.fields.len());
    for f in &s.fields {
        if seen.insert(f.name.name.clone(), f.span).is_some() {
            diags.push(Diagnostic::error(
                ErrorCode::E0202_TYPE_MISMATCH,
                f.name.span,
                format!(
                    "duplicate field `{}` in struct `{}`",
                    f.name.name, s.name.name
                ),
            ));
            continue;
        }
        let ty = resolved
            .types_in(&resolved.scope)
            .with_params(&s.type_params)
            .resolve_spaced_type(&f.ty, &type_params, s.is_scoped, "struct fields", diags);
        if ty.space == MemorySpace::DmaShared && matches!(ty.ty, Ty::Slice(_) | Ty::MutSlice(_)) {
            diags.push(Diagnostic::error(
                ErrorCode::E0414_DMA_DIRECT_ACCESS,
                f.span,
                "DMA windows cannot be stored in structure fields",
            ));
        }
        if s.is_scoped
            && ty.ty.is_second_class(&resolved.type_env())
            && !ty.ty.is_scoped(&resolved.type_env())
            && !matches!(ty.ty, Ty::Slice(_) | Ty::MutSlice(_))
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                f.span,
                "unsupported scoped field",
            ));
        }
        if s.is_repr_c && ty.ty.is_second_class(&resolved.type_env()) {
            diags.push(Diagnostic::error(
                ErrorCode::E0601_ABI_FORBIDDEN_TYPE,
                f.span,
                "second-class field in C struct",
            ));
        }
        fields.push(FieldDef {
            refinement: None,
            name: f.name.name.clone(),
            is_pub: f.is_pub,
            ty,
            span: f.span,
        });
    }
    resolved.structs[id.0 as usize].fields = fields;
}

fn populate_enum_variants(e: &EnumDecl, resolved: &mut ResolvedModule<'_>, diags: &mut DiagBag) {
    let Some(&id) = resolved.scope.enum_map.get(&e.name.name) else {
        return;
    };
    let type_params: Vec<String> = e.type_params.iter().map(|tp| tp.name.clone()).collect();
    let mut seen = HashMap::new();
    let mut variants = Vec::with_capacity(e.variants.len());
    for v in &e.variants {
        if seen.insert(v.name.name.clone(), v.span).is_some() {
            diags.push(Diagnostic::error(
                ErrorCode::E0202_TYPE_MISMATCH,
                v.name.span,
                format!(
                    "duplicate variant `{}` in enum `{}`",
                    v.name.name, e.name.name
                ),
            ));
            continue;
        }
        let mut payload = Vec::with_capacity(v.fields.len());
        for ft in &v.fields {
            resolved.types_in(&resolved.scope).reject_erased(ft, diags);
            let ty = resolved
                .types_in(&resolved.scope)
                .with_params(&e.type_params)
                .resolve_base_type(ft, &type_params, false, diags);
            if ty.is_second_class(&resolved.type_env()) {
                diags.push(Diagnostic::error(
                    ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                    ft.span,
                    "second-class types are forbidden in enum variant payloads",
                ));
            }
            payload.push(ty);
        }
        variants.push(VariantDef {
            name: v.name.name.clone(),
            fields: payload,
            span: v.span,
        });
    }
    resolved.enums[id.0 as usize].variants = variants;
}

/// Walk declaration references without substituting their arguments. In
/// particular, expanding recursive definitions such as F[Pair[T,T]] first
/// would exhaust memory before the concrete depth check can run.
fn finite_definitions(resolved: &ResolvedModule<'_>, diags: &mut DiagBag) -> bool {
    fn finite(env: &TypeEnv<'_>, ty: &Ty, depth: usize, charge: &mut impl FnMut() -> bool) -> bool {
        if depth > 64 || !charge() {
            return false;
        }
        let mut next = |child: &Ty| finite(env, child, depth + 1, charge);
        match ty {
            Ty::Struct { id, args } => {
                args.iter().all(&mut next)
                    && env.structs[id.0 as usize]
                        .fields
                        .iter()
                        .all(|f| next(&f.ty.ty))
            }
            Ty::Enum { id, args } => {
                args.iter().all(&mut next)
                    && env.enums[id.0 as usize]
                        .variants
                        .iter()
                        .all(|v| v.fields.iter().all(&mut next))
            }
            Ty::ProjectedArray { elem, .. }
            | Ty::Array { elem, .. }
            | Ty::Option(elem)
            | Ty::Slice(elem)
            | Ty::ThreadHandle(elem)
            | Ty::Spsc(_, elem, _)
            | Ty::MutSlice(elem) => next(elem),
            Ty::Result { ok, err } => next(ok) && next(err),
            Ty::AssocProj { .. } => false,
            Ty::TypeParam(_)
            | Ty::Prim(_)
            | Ty::Unit
            | Ty::Never
            | Ty::Cap(_)
            | Ty::RootCap
            | Ty::Atomic(_)
            | Ty::ProcHandle(..)
            | Ty::NetHandle(..)
            | Ty::FileHandle(_)
            | Ty::MmapRo(_)
            | Ty::WasiFd(_)
            | Ty::MmioRegion
            | Ty::Arena { .. }
            | Ty::Error => true,
        }
    }
    let env = resolved.type_env();
    let fields = resolved
        .structs
        .iter()
        .flat_map(|def| def.fields.iter().map(|f| (&f.ty.ty, f.span)));
    let payloads = resolved.enums.iter().flat_map(|def| {
        def.variants
            .iter()
            .flat_map(|v| v.fields.iter().map(|t| (t, v.span)))
    });
    for (ty, span) in fields.chain(payloads) {
        let mut exhausted = false;
        if !finite(&env, ty, 0, &mut || {
            exhausted = !resolved.charge_type_node();
            !exhausted
        }) {
            diags.push(Diagnostic::error(
                if exhausted {
                    ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT
                } else {
                    ErrorCode::E0601_ABI_FORBIDDEN_TYPE
                },
                span,
                "recursive or excessively complex value layout",
            ));
            return false;
        }
    }
    true
}

fn validate_type_definitions(resolved: &ResolvedModule<'_>, diags: &mut DiagBag) {
    let env = resolved.type_env();
    for s in &resolved.structs {
        for f in &s.fields {
            if resolved.has_linear_array(&f.ty.ty, f.span, diags) {
                diags.push(Diagnostic::error(
                    ErrorCode::E0310_LINEAR_ARRAY_UNSUPPORTED,
                    f.span,
                    "arrays of linear types are forbidden in Silex v0.1",
                ));
            }
            if !s.is_linear && env.is_linear(&f.ty.ty) {
                diags.push(Diagnostic::error(
                    ErrorCode::E0307_LINEAR_IN_NON_LINEAR,
                    f.span,
                    format!(
                        "non-linear struct `{}` cannot contain linear field `{}`",
                        s.name, f.name
                    ),
                ));
            }
        }
    }
    for e in &resolved.enums {
        for v in &e.variants {
            for ft in &v.fields {
                if resolved.has_linear_array(ft, v.span, diags) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0310_LINEAR_ARRAY_UNSUPPORTED,
                        v.span,
                        "arrays of linear types are forbidden in Silex v0.1",
                    ));
                }
                if !e.is_linear && env.is_linear(ft) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0307_LINEAR_IN_NON_LINEAR,
                        v.span,
                        format!(
                            "non-linear enum `{}` cannot contain linear payload in variant `{}`",
                            e.name, v.name
                        ),
                    ));
                }
            }
        }
    }
}

fn resolve_params(
    params: &[Param],
    type_params: &[String],
    lookup: &TypeLookup<'_, '_>,
    diags: &mut DiagBag,
) -> Vec<ParamDef> {
    let mut seen = HashMap::new();
    let mut out = Vec::with_capacity(params.len());
    for p in params {
        if seen.insert(p.name.name.clone(), p.span).is_some() {
            diags.push(Diagnostic::error(
                ErrorCode::E0202_TYPE_MISMATCH,
                p.name.span,
                format!("duplicate parameter `{}`", p.name.name),
            ));
            continue;
        }
        let ty = lookup.resolve_spaced_type(&p.ty, type_params, true, "parameters", diags);
        let env = lookup.resolved.type_env();
        if matches!(p.mode, ParamMode::Let | ParamMode::Sink | ParamMode::Copy)
            && ty.ty.has_mut_view(&env)
            && !(p.mode == ParamMode::Sink && ty.ty.is_endpoint())
            && !matches!(ty.ty, Ty::ThreadHandle(_))
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                p.span,
                "a scoped mutable view requires an exclusive parameter",
            ));
        }
        if matches!(ty.ty, Ty::Arena { .. })
            && !matches!(
                p.mode,
                silex_ast::ParamMode::Let | silex_ast::ParamMode::Inout
            )
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0201_SECOND_CLASS_FORBIDDEN,
                p.span,
                "arena requires let or inout",
            ));
        }
        out.push(ParamDef {
            refinement: lookup.refinement_inner(&p.ty.base, &ty, diags, 0, type_params, &[]),
            mode: p.mode,
            name: p.name.name.clone(),
            ty,
            span: p.span,
        });
    }
    out
}

pub(crate) fn resolve_fn<'a>(
    f: &'a FnDecl,
    resolved: &mut ResolvedModule<'a>,
    diags: &mut DiagBag,
) {
    resolved.scope.current_params = &f.type_params;
    resolve_fn_in(f, resolved, None, diags);
    resolved.scope.current_params = &[];
}
fn resolve_fn_in<'a>(
    f: &'a FnDecl,
    resolved: &mut ResolvedModule<'a>,
    lexical: Option<&Scope<'a>>,
    diags: &mut DiagBag,
) {
    if resolved.scope.fn_map.contains_key(&f.name.name)
        || resolved.scope.extern_fn_map.contains_key(&f.name.name)
    {
        diags.push(Diagnostic::error(
            if resolved.scope.extern_fn_map.contains_key(&f.name.name)
                || resolved
                    .scope
                    .fn_map
                    .get(&f.name.name)
                    .is_some_and(|id| resolved.fn_sigs[id.0 as usize].is_export_c)
            {
                ErrorCode::E0505_FFI_SYMBOL_COLLISION
            } else {
                ErrorCode::E0202_TYPE_MISMATCH
            },
            f.name.span,
            format!("duplicate function `{}`", f.name.name),
        ));
        return;
    }
    let type_params: Vec<String> = f.type_params.iter().map(|tp| tp.name.clone()).collect();
    let lookup = resolved.types_in(lexical.unwrap_or(&resolved.scope));
    let params = resolve_params(&f.params, &type_params, &lookup, diags);
    if f.is_kernel && params.iter().any(|p| p.refinement.is_some()) {
        diags.push(Diagnostic::error(
            ErrorCode::E0601_ABI_FORBIDDEN_TYPE,
            f.span,
            "kernel parameters cannot have refinements",
        ));
    }
    if f.is_kernel
        && params
            .iter()
            .any(|p| p.ty.ty == Ty::Cap(crate::types::CapPolicyId::THREAD))
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            f.span,
            "GPU kernels cannot use hosted threads",
        ));
    }
    if f.is_kernel && resolved.target_layout.is_32bit() {
        diags.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            f.name.span,
            "GPU kernels require a 64-bit target",
        ));
    }
    if f.is_kernel
        && (!type_params.is_empty()
            || params.iter().any(|p| !match &p.ty.ty {
                Ty::Slice(t) | Ty::MutSlice(t) => {
                    matches!(
                        **t,
                        Ty::Prim(
                            silex_ast::PrimType::Int(_)
                                | silex_ast::PrimType::Float(_)
                                | silex_ast::PrimType::Vector(_)
                        )
                    ) && p.ty.space == MemorySpace::Gpu
                        && matches!(
                            (&p.ty.ty, p.mode),
                            (Ty::Slice(_), silex_ast::ParamMode::Let)
                                | (Ty::MutSlice(_), silex_ast::ParamMode::Inout)
                        )
                }
                Ty::Prim(silex_ast::PrimType::Int(_) | silex_ast::PrimType::Bool) => {
                    p.ty.space == MemorySpace::Host
                        && matches!(
                            p.mode,
                            silex_ast::ParamMode::Let | silex_ast::ParamMode::Copy
                        )
                }
                _ => false,
            }))
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0416_KERNEL_FORBIDDEN_OP,
            f.span,
            "kernels require GPU integer slices or uniform scalars and cannot be generic",
        ));
    }
    let ret = f.ret.as_ref().map_or_else(SpacedTy::unit, |r| {
        let ty = lookup.resolve_spaced_type(r, &type_params, false, "return types", diags);
        if ty.space == MemorySpace::DmaShared && matches!(ty.ty, Ty::Slice(_) | Ty::MutSlice(_)) {
            diags.push(Diagnostic::error(
                ErrorCode::E0414_DMA_DIRECT_ACCESS,
                r.span,
                "DMA windows cannot be returned",
            ));
        }
        ty
    });
    if f.is_kernel
        && (resolved.type_env().contains_mmap_ro(&ret.ty)
            || params
                .iter()
                .any(|p| resolved.type_env().contains_mmap_ro(&p.ty.ty)))
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            f.span,
            "GPU kernels cannot use mapped snapshots",
        ));
    }
    let id = FnId(u32::try_from(resolved.fn_sigs.len()).expect("too many functions"));
    if !type_params.is_empty() {
        resolved.generic_decls.insert(id, f);
    }
    resolved.scope.fn_map.insert(f.name.name.clone(), id);
    resolved.fn_sigs.push(FnSig {
        return_refinement: f.return_refinement.clone(),
        requires: f.requires.clone(),
        decreases: f.decreases.clone(),
        ensures: f.ensures.clone(),
        refinement: f.ret.as_ref().and_then(|r| {
            resolved
                .types_in(lexical.unwrap_or(&resolved.scope))
                .refinement_inner(&r.base, &ret, diags, 0, &type_params, &[])
        }),
        id,
        name: f.name.name.clone(),
        is_pub: f.is_pub,
        is_kernel: f.is_kernel,
        is_export_c: false,
        type_params,
        params,
        ret,
        span: f.span,
    });
    if f.is_comptime {
        resolved.pure.insert(id);
    }
    resolved.fn_bodies.push(&f.body);
}

fn check_c_params(params: &[ParamDef], resolved: &ResolvedModule<'_>, diags: &mut DiagBag) {
    for param in params {
        if (resolved.target_layout.is_wasm()
            && matches!(param.ty.ty, Ty::Cap(_))
            && param.mode != ParamMode::Let)
            || matches!(param.ty.ty, Ty::Arena { .. })
            // Mutable views already fail mode resolution before the ABI pass.
            || (param.mode == ParamMode::Copy && param.ty.ty.has_mut_view(&resolved.type_env()))
            || param.refinement.is_some()
            || forbidden_c_component(&param.ty.ty, resolved, 0)
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0601_ABI_FORBIDDEN_TYPE,
                param.span,
                "unsupported storage or refinement in C signature",
            ));
        }
    }
}

fn resolve_export_fn<'a>(
    ef: &'a ExportFnDecl,
    resolved: &mut ResolvedModule<'a>,
    diags: &mut DiagBag,
) {
    if resolved.target_layout.is_wasm()
        && matches!(ef.name.name.as_str(), "_start" | "_initialize" | "memory")
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            ef.name.span,
            format!("reserved WASM export `{}`", ef.name.name),
        ));
        return;
    }
    if resolved.scope.fn_map.contains_key(&ef.name.name)
        || resolved.scope.extern_fn_map.contains_key(&ef.name.name)
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0505_FFI_SYMBOL_COLLISION,
            ef.name.span,
            format!(
                "duplicate exported or extern function symbol `{}`",
                ef.name.name
            ),
        ));
        return;
    }
    let params = resolve_params(&ef.params, &[], &resolved.types_in(&resolved.scope), diags);
    check_c_params(&params, resolved, diags);
    let ret = ef.ret.as_ref().map_or_else(SpacedTy::unit, |r| {
        let ty = resolved.resolve_spaced_type(r, &[], false, "return types", diags);
        if (resolved.target_layout.is_wasm() && matches!(ty.ty, Ty::Cap(_)))
            || forbidden_c_component(&ty.ty, resolved, 0)
            || matches!(ty.ty, Ty::Arena { .. })
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0601_ABI_FORBIDDEN_TYPE,
                r.span,
                "unsupported storage or refinement in C signature",
            ));
        }
        ty
    });
    let id = FnId(u32::try_from(resolved.fn_sigs.len()).expect("too many functions"));
    resolved.scope.fn_map.insert(ef.name.name.clone(), id);
    resolved.fn_sigs.push(FnSig {
        return_refinement: ef.return_refinement.clone(),
        requires: ef.requires.clone(),
        decreases: ef.decreases.clone(),
        ensures: ef.ensures.clone(),
        refinement: ef.ret.as_ref().and_then(|r| {
            resolved
                .types_in(&resolved.scope)
                .refinement(&r.base, &ret, diags)
        }),
        id,
        name: ef.name.name.clone(),
        is_pub: true,
        is_kernel: false,
        is_export_c: true,
        type_params: Vec::new(),
        params,
        ret,
        span: ef.span,
    });
    resolved.fn_bodies.push(&ef.body);
}

fn resolve_extern_fn(
    ef: &ExternFnDecl,
    caps: &[crate::types::CapPolicyId],
    resolved: &mut ResolvedModule<'_>,
    diags: &mut DiagBag,
) {
    if resolved.scope.fn_map.contains_key(&ef.name.name)
        || resolved.scope.extern_fn_map.contains_key(&ef.name.name)
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0505_FFI_SYMBOL_COLLISION,
            ef.name.span,
            format!(
                "duplicate extern or exported function symbol `{}`",
                ef.name.name
            ),
        ));
        return;
    }
    let params = resolve_params(&ef.params, &[], &resolved.types_in(&resolved.scope), diags);
    check_c_params(&params, resolved, diags);
    let ret = ef.ret.as_ref().map_or_else(SpacedTy::unit, |r| {
        let ty = resolved.resolve_spaced_type(r, &[], false, "return types", diags);
        if ef.return_refinement.is_some()
            || matches!(ty.ty, Ty::Arena { .. })
            || forbidden_c_component(&ty.ty, resolved, 0)
            || resolved
                .types_in(&resolved.scope)
                .refinement(&r.base, &ty, diags)
                .is_some()
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0601_ABI_FORBIDDEN_TYPE,
                r.span,
                "unsupported storage or refinement in C signature",
            ));
        }
        ty
    });
    let id = ExternFnId(u32::try_from(resolved.extern_fns.len()).expect("too many extern fns"));
    resolved
        .scope
        .extern_fn_map
        .insert(ef.name.name.clone(), id);
    if !ef.ensures.is_empty() {
        diags.push(Diagnostic::error(
            ErrorCode::E0704_CONTRACT_BOUNDARY_FORBIDDEN,
            ef.span,
            "external functions cannot promise postconditions",
        ));
    }
    let contracts = crate::contracts::Context {
        locals: None,
        module: resolved,
        lookup: resolved.types_in(&resolved.scope),
        params: &params,
        spaces: &[],
        public: ef.is_pub,
        ret: &ret,
        names: &[],
        args: &[],
    }
    .lower(None, &ef.requires, &[], diags);
    resolved.extern_fns.push(ExternFnDef {
        contracts,
        id,
        name: ef.name.name.clone(),
        is_pub: ef.is_pub,
        caps: caps.to_vec(),
        params,
        ret,
        span: ef.span,
    });
}

fn resolve_const(c: &ConstDecl, resolved: &mut ResolvedModule<'_>, diags: &mut DiagBag) {
    if resolved.scope.const_map.contains_key(&c.name.name) {
        diags.push(Diagnostic::error(
            ErrorCode::E0202_TYPE_MISMATCH,
            c.name.span,
            format!("duplicate const `{}`", c.name.name),
        ));
        return;
    }
    resolved
        .types_in(&resolved.scope)
        .reject_erased(&c.ty, diags);
    let ty = resolved.resolve_base_type(&c.ty, &[], false, diags);
    let env = resolved.type_env();
    if ty.is_second_class(&env) {
        diags.push(Diagnostic::error(
            if ty.is_scoped(&env) {
                ErrorCode::E0201_SECOND_CLASS_FORBIDDEN
            } else {
                ErrorCode::E0802_COMPTIME_FORBIDDEN_OP
            },
            c.ty.span,
            "second-class types are forbidden in `const` declarations",
        ));
        return;
    }
    if !ty.is_error() && !env.is_copy(&ty) {
        diags.push(Diagnostic::error(
            ErrorCode::E0802_COMPTIME_FORBIDDEN_OP,
            c.ty.span,
            "`const` type must be `Copy`",
        ));
        return;
    }
    if !ty.is_error() && env.inherent_space(&ty) != MemorySpace::Host {
        diags.push(Diagnostic::error(
            ErrorCode::E0802_COMPTIME_FORBIDDEN_OP,
            c.ty.span,
            "`const` type must reside in `@host` memory space",
        ));
        return;
    }

    if let ExprKind::Literal(Literal::Int {
        value, negative, ..
    }) = c.value.kind
        && let Some(i) = ty.as_int()
        && !int_literal_fits(value, negative, i, resolved.target_layout)
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0214_INVALID_CONST,
            c.span,
            "integer constant out of range",
        ));
    }
    let value = resolved.values.get(&c.name.name);
    if !resolved.staging {
        if c.name.name.starts_with("$bound") && value != Some(&ConstVal::Bool(true)) {
            diags.push(Diagnostic::error(
                ErrorCode::E0803_COMPTIME_TRAP,
                c.span,
                "constant generic struct constraint failed",
            ));
            return;
        }
        if value.is_none() && ty != Ty::Unit {
            diags.push(Diagnostic::error(
                ErrorCode::E0214_INVALID_CONST,
                c.span,
                "missing evaluated constant",
            ));
            return;
        }
    }
    let val = value.cloned().unwrap_or(ConstVal::Unit);
    let id = ConstId(u32::try_from(resolved.consts.len()).expect("too many consts"));
    resolved.scope.const_map.insert(c.name.name.clone(), id);
    resolved.consts.push(ConstDef {
        id,
        name: c.name.name.clone(),
        is_pub: c.is_pub,
        ty,
        value: val,
        span: c.span,
    });
}

fn forbidden_c_component(ty: &Ty, resolved: &ResolvedModule<'_>, depth: usize) -> bool {
    c_component_walk(ty, resolved, depth, &mut std::collections::HashSet::new())
}
fn c_component_walk(
    ty: &Ty,
    resolved: &ResolvedModule<'_>,
    depth: usize,
    seen: &mut std::collections::HashSet<Ty>,
) -> bool {
    if depth > 64 {
        return true;
    }
    if ty.is_scoped(&resolved.type_env()) || (depth > 0 && ty.is_second_class(&resolved.type_env()))
    {
        return true;
    }
    if !seen.insert(ty.clone()) {
        return false;
    }
    match ty {
        Ty::Struct { id, args } => resolved.structs[id.0 as usize].fields.iter().any(|f| {
            f.refinement.is_some()
                || c_component_walk(&f.ty.ty.substitute(args), resolved, depth + 1, seen)
        }),
        Ty::Enum { id, args } => resolved.enums[id.0 as usize]
            .variants
            .iter()
            .flat_map(|v| &v.fields)
            .any(|t| c_component_walk(&t.substitute(args), resolved, depth + 1, seen)),
        Ty::Array { elem, .. } | Ty::Slice(elem) | Ty::MutSlice(elem) | Ty::Option(elem) => {
            c_component_walk(elem, resolved, depth + 1, seen)
        }
        Ty::Result { ok, err } => {
            c_component_walk(ok, resolved, depth + 1, seen)
                || c_component_walk(err, resolved, depth + 1, seen)
        }
        _ => false,
    }
}

#[test]
fn plain_annotations_have_a_local_limit() {
    let resolved = ResolvedModule::default();
    let lookup = resolved.types_in(&resolved.scope);
    let annotation = BaseType {
        kind: BaseTypeKind::Prim(PrimType::Bool),
        span: Span::dummy(),
    };
    let mut diags = DiagBag::new();
    for _ in 0..65_536 {
        assert_eq!(
            lookup.resolve_base_type(&annotation, &[], false, &mut diags),
            Ty::Prim(PrimType::Bool)
        );
    }
    assert!(!diags.has_errors());
    assert_eq!(
        lookup.resolve_base_type(&annotation, &[], false, &mut diags),
        Ty::Error
    );
    assert_eq!(
        diags.items()[0].code,
        ErrorCode::E0805_GENERIC_INSTANTIATION_LIMIT
    );
    assert!(resolved.instances.charge_template(65_536, false));
    // Clones (used across comptime staging passes) share the same counter.
    let cloned = resolved.clone();
    assert!(!cloned.charge_type_node());
}
