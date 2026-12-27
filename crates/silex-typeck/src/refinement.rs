//! Pure, bounded refinement predicate lowering.
use crate::{
    hir::{HirExpr, HirExprKind},
    types::{LocalId, SpacedTy, Ty, int_bit_width, int_literal_fits},
};
use silex_ast::{BinOp, Expr, ExprKind, IntPrim, Literal, PrimType, UnOp};

pub const SELF_LOCAL: LocalId = LocalId(u32::MAX);

pub(crate) fn lower(
    expr: &Expr,
    subject: &SpacedTy,
    layout: silex_ast::TargetLayout,
) -> Option<HirExpr> {
    let int = match subject.ty {
        Ty::Prim(PrimType::Int(i)) => i,
        Ty::Slice(_) | Ty::MutSlice(_) | Ty::Array { .. } => IntPrim::Usize,
        _ => return None,
    };
    let result = node(expr, subject, int, layout)?;
    (result.ty.ty == Ty::Prim(PrimType::Bool)).then_some(result)
}
pub type Range = (i128, i128);
pub const BOOL: Range = (0, 1);
pub const WORD: Range = (0, u64::MAX as i128);
pub fn domain(t: &Ty, layout: silex_ast::TargetLayout) -> Range {
    if t.is_bool() {
        return BOOL;
    }
    let Some(i) = t.as_int() else {
        return (0, (1i128 << layout.pointer_bits()) - 1);
    };
    let size = 1i128 << int_bit_width(i, layout);
    if t.is_signed_int() {
        (-size / 2, size / 2 - 1)
    } else {
        (0, size - 1)
    }
}
fn wrap(x: i128, (lo, hi): Range) -> i128 {
    let mask = hi - lo;
    let bits = x & mask;
    if bits > hi { bits - mask - 1 } else { bits }
}
pub fn exact(op: &str, x: i128, y: i128, d: Range) -> Option<i128> {
    let bits = d.1.checked_sub(d.0)?.count_ones();
    Some(wrap(
        match op {
            "+" => x.checked_add(y)?,
            "-" => x.checked_sub(y)?,
            // Unsigned 64-bit products can exceed i128. Reduce in the
            // target bit-vector domain only after computing the full product.
            "*" if x >= 0 && y >= 0 => {
                let product = x.cast_unsigned().checked_mul(y.cast_unsigned())?;
                (product & d.1.checked_sub(d.0)?.cast_unsigned()).cast_signed()
            }
            "*" => x.checked_mul(y)?,
            "/" => x.checked_div(y)?,
            "%" => x.checked_rem(y)?,
            "&" | "&&" => x & y,
            "|" | "||" => x | y,
            "^" => x ^ y,
            "<<" | ">>" => {
                if !(0..i128::from(bits)).contains(&y) {
                    return None;
                }
                if op == "<<" { x << y } else { x >> y }
            }
            "==" => i128::from(x == y),
            "!=" => i128::from(x != y),
            "<" => i128::from(x < y),
            ">" => i128::from(x > y),
            "<=" => i128::from(x <= y),
            ">=" => i128::from(x >= y),
            "cast" => x,
            _ => return None,
        },
        d,
    ))
}

fn integer_constant(layout: silex_ast::TargetLayout, e: &HirExpr) -> Option<i128> {
    let width = domain(&e.ty.ty, layout);
    match &e.kind {
        HirExprKind::IntLit {
            value, negative, ..
        } => {
            let n = i128::try_from(*value).ok()?;
            Some(if *negative { -n } else { n })
        }
        HirExprKind::Binary { op, lhs, rhs } => exact(
            op.as_str(),
            integer_constant(layout, lhs)?,
            integer_constant(layout, rhs)?,
            width,
        ),
        HirExprKind::Unary { op, operand } => {
            let n = integer_constant(layout, operand)?;
            match op {
                UnOp::Not => exact("^", n, -1, width),
                UnOp::Neg => exact("-", 0, n, width),
            }
        }
        _ => None,
    }
}
fn constant(e: &HirExpr) -> bool {
    match &e.kind {
        HirExprKind::IntLit { .. } | HirExprKind::BoolLit(_) => true,
        HirExprKind::Unary { operand, .. } => constant(operand),
        HirExprKind::Binary { lhs, rhs, .. } => constant(lhs) && constant(rhs),
        _ => false,
    }
}
fn node(
    e: &Expr,
    subject: &SpacedTy,
    int: IntPrim,
    layout: silex_ast::TargetLayout,
) -> Option<HirExpr> {
    let integer = Ty::Prim(PrimType::Int(int));
    let boolean = Ty::Prim(PrimType::Bool);
    let (kind, ty) = match &e.kind {
        ExprKind::Ident(n) if n.name == "self" && subject.ty.is_int() => {
            (HirExprKind::Local(SELF_LOCAL), subject.ty.clone())
        }
        ExprKind::Literal(Literal::Int {
            value,
            negative,
            suffix,
        }) if suffix.is_none_or(|i| i == int)
            && int_literal_fits(*value, *negative, int, layout) =>
        {
            (
                HirExprKind::IntLit {
                    ty: int,
                    value: *value,
                    negative: *negative,
                },
                integer,
            )
        }
        ExprKind::Literal(Literal::Bool(b)) => (HirExprKind::BoolLit(*b), boolean),
        ExprKind::Field { base, field, .. }
            if field.name == "len"
                && matches!(&base.kind,ExprKind::Ident(n) if n.name=="self")
                && matches!(
                    subject.ty,
                    Ty::Slice(_) | Ty::MutSlice(_) | Ty::Array { .. }
                ) =>
        {
            (
                HirExprKind::SliceLen {
                    base: Box::new(HirExpr {
                        kind: HirExprKind::Local(SELF_LOCAL),
                        ty: subject.clone(),
                        span: base.span,
                    }),
                },
                integer,
            )
        }
        ExprKind::Unary { op, operand } => {
            let v = node(operand, subject, int, layout)?;
            if !(matches!(
                (op, &v.ty.ty),
                (UnOp::Not, Ty::Prim(PrimType::Bool | PrimType::Int(_)))
            ) || *op == UnOp::Neg && v.ty.ty.is_signed_int())
            {
                return None;
            }
            let ty = v.ty.ty.clone();
            (
                HirExprKind::Unary {
                    op: *op,
                    operand: Box::new(v),
                },
                ty,
            )
        }
        ExprKind::Binary { op, lhs, rhs } => {
            let a = node(lhs, subject, int, layout)?;
            let b = node(rhs, subject, int, layout)?;
            if a.ty.ty != b.ty.ty {
                return None;
            }
            let ty = match op {
                BinOp::And | BinOp::Or if a.ty.ty == boolean => boolean,
                BinOp::Eq | BinOp::Ne if a.ty.ty == boolean || a.ty.ty == integer => boolean,
                BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge if a.ty.ty == integer => boolean,
                BinOp::Mul if a.ty.ty == integer && (constant(&a) || constant(&b)) => integer,
                BinOp::Div | BinOp::Rem
                    if a.ty.ty == integer
                        && integer_constant(layout, &b).is_some_and(|v| v != 0) =>
                {
                    integer
                }
                BinOp::Add
                | BinOp::Sub
                | BinOp::Shl
                | BinOp::Shr
                | BinOp::BitAnd
                | BinOp::BitOr
                | BinOp::BitXor
                    if a.ty.ty == integer =>
                {
                    integer
                }
                _ => return None,
            };
            (
                HirExprKind::Binary {
                    op: *op,
                    lhs: Box::new(a),
                    rhs: Box::new(b),
                },
                ty,
            )
        }
        _ => return None,
    };
    Some(HirExpr {
        kind,
        ty: SpacedTy::host(ty),
        span: e.span,
    })
}
