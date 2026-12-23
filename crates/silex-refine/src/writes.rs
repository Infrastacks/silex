//! Compute loop write sets before visiting the first iteration.
use super::{E, HirBlock, HirExpr, LocalId, ParamMode, S};
use std::collections::BTreeSet;

// Inout calls (including wasi_fd_read on Ok and Err) may change elements.
// Content invalidation is independent of descriptor replacement,
// and E0206 prevents replacement of the descriptor used by contracts.
pub fn replaces(mode: ParamMode, e: &HirExpr) -> bool {
    mode == ParamMode::Inout && !matches!(e.ty.ty, super::Ty::MutSlice(_))
}

pub fn root(e: &HirExpr) -> Option<LocalId> {
    match &e.kind {
        E::Local(i) => Some(*i),
        E::Field { base, .. } => root(base),
        // Stores through a view change elements, never the descriptor.
        _ => None,
    }
}
pub fn storage(e: &HirExpr) -> Option<LocalId> {
    match &e.kind {
        E::Index { base, .. } | E::Slice { base, .. } | E::Field { base, .. } | E::Sink(base) => {
            storage(base)
        }
        E::Local(id) => Some(*id),
        _ => None,
    }
}
pub fn aggregate(e: &HirExpr) -> bool {
    matches!(e.kind, E::Field { .. } | E::Index { .. })
        || matches!(
            e.ty.ty,
            super::Ty::Array { .. }
                | super::Ty::Struct { .. }
                | super::Ty::MutSlice(_)
                | super::Ty::Slice(_)
        )
}
#[derive(Default)]
pub struct Writes {
    pub contents: BTreeSet<Option<LocalId>>,
    pub ids: BTreeSet<LocalId>,
    pub impure: bool,
}
impl Writes {
    pub fn block(&mut self, b: &HirBlock) {
        for stmt in &b.stmts {
            match &stmt.kind {
                S::Let { init, .. } | S::Var { init, .. } | S::Expr(init) => self.expr(init),
                S::Return(Some(init)) => {
                    self.impure = true;
                    self.expr(init);
                }
                S::Assign { target, value } => {
                    self.impure = true;
                    if aggregate(target) {
                        self.contents.insert(storage(target));
                    }
                    self.ids.extend(root(target));
                    self.expr(target);
                    self.expr(value);
                }
                S::Break | S::Continue | S::Return(None) => self.impure = true,
            }
        }
        if let Some(t) = &b.tail {
            self.expr(t);
        }
    }
    pub fn expr(&mut self, e: &HirExpr) {
        match &e.kind {
            E::Sink(operand) | E::Try(operand) => {
                self.impure = true;
                self.expr(operand);
            }
            E::Unary { operand, .. }
            | E::ArrayRepeat { value: operand, .. }
            | E::Cast { expr: operand, .. }
            | E::Field { base: operand, .. }
            | E::SliceLen { base: operand } => self.expr(operand),
            E::Binary { lhs, rhs, .. }
            | E::Index {
                base: lhs,
                index: rhs,
            } => {
                self.expr(lhs);
                self.expr(rhs);
            }
            E::Slice {
                base, start, end, ..
            } => {
                self.expr(base);
                for x in start.iter().chain(end) {
                    self.expr(x);
                }
            }
            E::ArrayLit(items)
            | E::StructLit { fields: items, .. }
            | E::EnumCtor { args: items, .. } => {
                for x in items {
                    self.expr(x);
                }
            }
            E::Call { args, .. } => {
                self.impure = true;
                for arg in args {
                    if matches!(arg.mode, ParamMode::Inout | ParamMode::Sink) {
                        self.contents.insert(storage(&arg.expr));
                    }
                    if replaces(arg.mode, &arg.expr) {
                        self.ids.extend(root(&arg.expr));
                    }
                    self.expr(&arg.expr);
                }
            }
            E::ForRange {
                start, end, body, ..
            } => {
                self.expr(start);
                self.expr(end);
                self.block(body);
            }
            E::While { cond, body, .. } => {
                self.expr(cond);
                self.block(body);
            }
            E::Loop { body } | E::Block(body) => self.block(body),
            E::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.expr(cond);
                self.block(then_block);
                if let Some(x) = else_branch {
                    self.expr(x);
                }
            }
            E::Match { scrutinee, arms } => {
                self.expr(scrutinee);
                for a in arms {
                    self.expr(&a.body);
                }
            }
            E::IntLit { .. }
            | E::BoolLit(_)
            | E::ByteLit(_)
            | E::ByteStrLit(_)
            | E::Unit
            | E::Local(_)
            | E::Const(_)
            | E::Error => (),
        }
    }
}
