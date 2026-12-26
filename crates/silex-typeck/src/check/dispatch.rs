//! A closed call becomes a normal function with a match. Its arguments are
//! evaluated once and the ordinary call graph contains every concrete edge.
use super::{
    CallArg, Callee, DiagBag, Diagnostic, EnumCtorKind, ErrorCode, Expr, FnChecker, HirBlock,
    HirCallArg, HirExpr, HirExprKind, HirMatchArm, HirPattern, HirPatternKind, LocalDef, LocalId,
    MonoFn, MonoFnId, PackageId, ParamMode, SpacedTy, Span, Ty, instance_return, join_space,
    receiver_mode,
};

fn local(id: LocalId, ty: SpacedTy, span: Span, mode: ParamMode) -> HirExpr {
    let mut e = HirExpr {
        kind: HirExprKind::Local(id),
        ty: ty.clone(),
        span,
    };
    if mode == ParamMode::Sink {
        e = HirExpr {
            kind: HirExprKind::Sink(Box::new(e)),
            ty,
            span,
        };
    }
    e
}
fn invalid(span: Span, d: &mut DiagBag) -> HirExpr {
    d.push(Diagnostic::error(
        ErrorCode::E0236_INVALID_DYN_TRAIT,
        span,
        "no uniform method for closed dispatch",
    ));
    HirExpr {
        kind: HirExprKind::Error,
        ty: SpacedTy::error(),
        span,
    }
}
// A receiver place in a member predicate refers to the payload, while
// parameter zero of the wrapper is the entire tagged enum.
fn uses_receiver(term: &crate::hir::ContractTerm) -> bool {
    use crate::hir::ContractTerm as T;
    match term {
        T::Param(i) => *i == 0,
        T::Field(t, ..) | T::Old(t) | T::Unary(_, t, _) => uses_receiver(t),
        T::Binary(_, a, b, _) => uses_receiver(a) || uses_receiver(b),
        T::Forall {
            target,
            start,
            end,
            atoms,
            ..
        } => {
            uses_receiver(target)
                || uses_receiver(start)
                || uses_receiver(end)
                || atoms.iter().any(|(_, t)| uses_receiver(t))
        }
        T::AssociatedConst { .. } | T::Local(_) | T::Result | T::Literal(_) => false,
    }
}

impl super::ProgramChecker<'_> {
    pub(super) fn forward_dispatch_contracts(&mut self, d: &mut DiagBag) {
        // Enqueued methods can still be placeholders during dispatch_call.
        // Trait checking equates contracts by parameter position. Each arm
        // must prove the same wrapper postconditions in the refinement pass.
        if d.has_errors() {
            return;
        }
        for (wrapper, target) in self.dispatch_contracts.drain(..) {
            let method = &self.mono_fns[target.0 as usize];
            let c = &method.contracts;
            if c.requires
                .iter()
                .chain(&c.ensures)
                .any(|(t, _)| uses_receiver(t))
                || method.locals[method.params[0].0 as usize]
                    .refinement
                    .is_some()
            {
                d.push(Diagnostic::error(
                    ErrorCode::E0236_INVALID_DYN_TRAIT,
                    self.mono_fns[wrapper.0 as usize].span,
                    "closed dispatch cannot expose a concrete receiver in a contract",
                ));
                continue;
            }
            let contracts = crate::hir::Contracts {
                requires: c.requires.clone(),
                ensures: c.ensures.clone(),
                decreases: None,
            };
            let refinement = method.refinement.clone();
            let params: Vec<_> = method
                .params
                .iter()
                .map(|id| method.locals[id.0 as usize].refinement.clone())
                .collect();
            let f = &mut self.mono_fns[wrapper.0 as usize];
            f.contracts = contracts;
            f.refinement = refinement;
            for (id, pred) in f.params.iter().zip(params) {
                f.locals[id.0 as usize].refinement = pred;
            }
        }
    }
}

impl FnChecker<'_, '_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn dispatch_call(
        &mut self,
        base: &Expr,
        inout: bool,
        value: HirExpr,
        field: &silex_ast::Ident,
        args: &[CallArg],
        expected: Option<&Ty>,
        span: Span,
        d: &mut DiagBag,
    ) -> HirExpr {
        let r = self.prog.resolved;
        // Impl methods cannot be declared comptime. Reject before a
        // generated function can enter the initializer interpreter.
        if r.staging {
            d.push(Diagnostic::error(
                ErrorCode::E0802_COMPTIME_FORBIDDEN_OP,
                span,
                "trait dispatch calls a runtime method",
            ));
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        }
        let original = value.ty.clone();
        let Ty::Enum {
            id: enum_id,
            args: types,
        } = &original.ty
        else {
            return invalid(span, d);
        };
        let Some((bound, members)) = r.dispatch_parts(&original.ty) else {
            return invalid(span, d);
        };
        if !crate::traits::charge(
            &r.instances,
            members.len().saturating_mul(types.len() + args.len() + 1),
            span,
            d,
        ) {
            return invalid(span, d);
        }
        let mut targets = vec![];
        for t in members {
            let Some((id, actual)) =
                r.instantiate_projection_method(self.fn_id, t, bound.clone(), field, &[], d)
            else {
                return invalid(span, d);
            };
            let f = &r.fn_sigs[id.0 as usize];
            if f.params.first().is_none_or(|p| p.name != "self")
                || f.type_params.len() != actual.len()
            {
                return invalid(span, d);
            }
            targets.push((id, actual));
        }
        let Some((first, actual)) = targets.first() else {
            return invalid(span, d);
        };
        let mode = r.fn_sigs[first.0 as usize].params[0].mode;
        if !receiver_mode(base, mode) {
            d.push(Diagnostic::error(
                ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                span,
                "sink receiver mode must match the method declaration",
            ));
        }
        if mode == ParamMode::Copy && !r.type_env().is_copy(&value.ty.ty) {
            d.push(Diagnostic::error(
                ErrorCode::E0213_NOT_COPY,
                span,
                "copy receiver requires every dispatch member to be Copy",
            ));
        }
        // Check the source arguments once. Keep the original place for alias
        // checks at the wrapper boundary, including inout and explicit sink.
        let mut proxy = value.clone();
        proxy.ty.ty = members[0].clone();
        let mut call = self.check_fn_call(
            *first,
            args,
            Some((base, inout, proxy)),
            actual,
            &[],
            expected,
            span,
            d,
        );
        let HirExprKind::Call {
            callee,
            args: inputs,
        } = &mut call.kind
        else {
            return call;
        };
        let receiver = value.ty.clone();
        inputs[0].expr = value;
        if !matches!(call.ty.ty, Ty::Unit | Ty::Never) {
            call.ty.space = join_space(call.ty.space, receiver.space);
        }
        if d.has_errors() {
            return HirExpr {
                kind: HirExprKind::Error,
                ty: SpacedTy::error(),
                span,
            };
        }
        if self.is_polymorphic_template {
            return call;
        }
        let mut locals = vec![];
        let mut params = vec![];
        for a in inputs.iter() {
            let id = LocalId(u32::try_from(locals.len()).unwrap());
            params.push(id);
            locals.push(LocalDef {
                gpu_shared: false,
                refinement: None,
                id,
                name: format!("$arg{}", id.0),
                ty: a.expr.ty.clone(),
                is_mut: a.is_inout,
                param_mode: Some(a.mode),
                span,
            });
        }
        let refined_result = r.fn_sigs[first.0 as usize].refinement.is_some();
        let mut arms = vec![];
        let mut contract_source = None;
        for (index, ((id, actual), member)) in targets.into_iter().zip(members).enumerate() {
            let f = &r.fn_sigs[id.0 as usize];
            if f.params.len() != inputs.len()
                || r.substitute(&f.ret.ty, &actual, span, d) != call.ty.ty
            {
                return invalid(span, d);
            }
            let mut forwarded = vec![];
            let mut spaces = vec![];
            let mut bindings = vec![];
            for (i, (p, a)) in f.params.iter().zip(inputs.iter()).enumerate() {
                let mut ty = a.expr.ty.clone();
                if i == 0 {
                    ty.ty = member.clone();
                }
                if p.mode != a.mode || r.substitute(&p.ty.ty, &actual, span, d) != ty.ty {
                    return invalid(span, d);
                }
                if p.ty.ty.contains_type_param() {
                    spaces.push(ty.space);
                }
                let expr = if i != 0 {
                    local(params[i], ty, span, a.mode)
                } else if mode == ParamMode::Sink {
                    let lid = LocalId(u32::try_from(locals.len()).unwrap());
                    locals.push(LocalDef {
                        gpu_shared: false,
                        refinement: None,
                        id: lid,
                        name: format!("$payload{index}"),
                        ty: ty.clone(),
                        is_mut: false,
                        param_mode: None,
                        span,
                    });
                    bindings.push(HirPattern {
                        kind: HirPatternKind::Binding(lid),
                        ty: ty.clone(),
                        span,
                    });
                    local(lid, ty, span, mode)
                } else {
                    // Only the matching arm may address this variant. Preserve
                    // the original payload address for mutable receivers.
                    HirExpr {
                        kind: HirExprKind::Field {
                            base: Box::new(local(params[0], receiver.clone(), span, mode)),
                            field_idx: index,
                            field_name: "$payload".into(),
                        },
                        ty,
                        span,
                    }
                };
                forwarded.push(HirCallArg {
                    expr,
                    mode: a.mode,
                    is_inout: a.is_inout,
                    span,
                });
            }
            let mut chain = self.instantiation_chain.to_vec();
            chain.push(span);
            let ret = instance_return(&f.ret, call.ty.ty.clone(), &spaces);
            call.ty.space = join_space(call.ty.space, ret.space);
            let Some(mid) = self.prog.enqueue_mono(id, actual, spaces, chain, span, d) else {
                return invalid(span, d);
            };
            contract_source.get_or_insert(mid);
            let mut body = HirExpr {
                kind: HirExprKind::Call {
                    callee: Callee::MonoFn(mid),
                    args: forwarded,
                },
                ty: ret,
                span,
            };
            // The verifier loses the value at a match join. Check a refined
            // result on each return while the member's facts are available.
            if refined_result {
                use crate::hir::{HirStmt, HirStmtKind};
                body = HirExpr {
                    kind: HirExprKind::Block(HirBlock {
                        stmts: vec![HirStmt {
                            kind: HirStmtKind::Return(Some(body)),
                            span,
                        }],
                        tail: None,
                        ty: SpacedTy::never(),
                        span,
                    }),
                    ty: SpacedTy::never(),
                    span,
                };
            }
            arms.push(HirMatchArm {
                span,
                pattern: HirPattern {
                    kind: HirPatternKind::EnumVariant {
                        kind: EnumCtorKind::User {
                            id: *enum_id,
                            type_args: types.clone(),
                            variant_idx: index,
                        },
                        args: bindings,
                    },
                    ty: receiver.clone(),
                    span,
                },
                body,
            });
        }
        let scrutinee = Box::new(local(params[0], receiver, span, mode));
        let tail = HirExpr {
            kind: HirExprKind::Match { scrutinee, arms },
            ty: if refined_result {
                SpacedTy::never()
            } else {
                call.ty.clone()
            },
            span,
        };
        let id = MonoFnId(u32::try_from(self.prog.mono_fns.len()).unwrap());
        self.prog.mono_fns.push(MonoFn {
            contracts: crate::hir::Contracts::default(),
            trait_method: None,
            impl_package: None,
            defining_package: PackageId::Root,
            refinement: None,
            id,
            origin_fn: self.fn_id,
            name: format!("$dispatch{}", id.0),
            is_pub: false,
            is_kernel: false,
            is_export_c: false,
            type_args: vec![],
            instantiation_chain: self.instantiation_chain.to_vec(),
            params,
            ret: call.ty.clone(),
            locals,
            body: HirBlock {
                stmts: vec![],
                ty: tail.ty.clone(),
                tail: Some(Box::new(tail)),
                span,
            },
            span,
        });
        self.prog
            .dispatch_contracts
            .push((id, contract_source.expect("nonempty dispatch")));
        *callee = Callee::MonoFn(id);
        call
    }
}
