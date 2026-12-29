//! Monomorphized typed HIR (`TypedProgram`) produced by M2 and consumed by M3 soundness & M4 codegen.

use silex_ast::{BinOp, IntPrim, ParamMode, PrimType, UnOp};
use silex_diag::Span;

use crate::intrinsics::IntrinsicKind;
use crate::manifest::BuildPolicy;
use crate::types::{
    ConstDef, ConstId, EnumDef, EnumId, ExternFnDef, ExternFnId, FnId, LocalId, MonoFnId, SpacedTy,
    StructDef, StructId, Ty,
};

/// Verified, monomorphized Silex v0.1 program.
#[derive(Debug, Default)]
pub struct TypedProgram {
    pub executable: bool,
    pub target_layout: silex_ast::TargetLayout,
    pub(crate) checked_triple: Option<&'static str>,
    /// Initializers have a separate function ID space. They are checked for
    /// contracts but never exported or emitted as runtime code.
    pub initializers: Option<Box<TypedProgram>>,
    pub policies: crate::types::CapPolicyInterner,
    /// Display name and C symbol, in source order. Empty in production.
    pub test_exports: Vec<(String, String)>,
    /// Join resolved declarations to their original source before const expansion.
    pub declarations: Vec<Span>,
    pub module_path: Vec<String>,
    pub source_file: Option<String>,
    pub policy: BuildPolicy,
    pub package_policies: std::collections::BTreeMap<crate::PackageId, BuildPolicy>,
    pub structs: Vec<StructDef>,
    pub enums: Vec<EnumDef>,
    pub consts: Vec<ConstDef>,
    pub extern_fns: Vec<ExternFnDef>,
    /// Imported functions precede this ID in the resolver.
    pub root_first_fn: FnId,
    /// Generic declarations may have no monomorphized instance.
    pub root_generics: Vec<String>,
    pub mono_fns: Vec<MonoFn>,
}

/// Contract operands use parameter positions, independent of local names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractTerm {
    Forall {
        target: Box<Self>,
        start: Box<Self>,
        end: Box<Self>,
        elem: Ty,
        atoms: Vec<(BinOp, Self)>,
        predicate: String,
        span: Span,
    },
    /// Template only. Concrete verification requires a resolved literal.
    AssociatedConst {
        param: usize,
        member: String,
    },
    Field(Box<Self>, crate::types::StructId, usize, Ty),
    Old(Box<Self>),
    Local(LocalId),
    Param(usize),
    Result,
    Literal(i128),
    Unary(UnOp, Box<Self>, Ty),
    Binary(BinOp, Box<Self>, Box<Self>, Ty),
}
#[derive(Debug, Clone, Default)]
pub struct Contracts {
    pub decreases: Option<(ContractTerm, Span)>,
    pub requires: Vec<(ContractTerm, Span)>,
    pub ensures: Vec<(ContractTerm, Span)>,
}

/// Concrete monomorphized function.
#[derive(Debug, Clone)]
pub struct MonoFn {
    pub contracts: Contracts,
    pub(crate) trait_method: Option<Span>,
    pub impl_package: Option<crate::PackageId>,
    pub defining_package: crate::PackageId,
    pub refinement: Option<HirExpr>,
    pub id: MonoFnId,
    pub origin_fn: FnId,
    pub name: String,
    pub is_pub: bool,
    pub is_kernel: bool,
    pub is_export_c: bool,
    pub type_args: Vec<Ty>,
    pub instantiation_chain: Vec<Span>,
    pub params: Vec<LocalId>,
    pub ret: SpacedTy,
    pub locals: Vec<LocalDef>,
    pub body: HirBlock,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct LocalDef {
    pub gpu_shared: bool,
    pub refinement: Option<HirExpr>,
    pub id: LocalId,
    pub name: String,
    pub ty: SpacedTy,
    pub is_mut: bool,
    pub param_mode: Option<ParamMode>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct HirBlock {
    pub stmts: Vec<HirStmt>,
    pub tail: Option<Box<HirExpr>>,
    pub ty: SpacedTy,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct HirStmt {
    pub kind: HirStmtKind,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum HirStmtKind {
    Let { pattern: HirPattern, init: HirExpr },
    Var { local: LocalId, init: HirExpr },
    Assign { target: HirExpr, value: HirExpr },
    Expr(HirExpr),
    Return(Option<HirExpr>),
    Break,
    Continue,
}

#[derive(Debug, Clone)]
pub struct HirExpr {
    pub kind: HirExprKind,
    pub ty: SpacedTy,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum HirExprKind {
    IntLit {
        ty: IntPrim,
        value: u128,
        negative: bool,
    },
    BoolLit(bool),
    ByteLit(u8),
    ByteStrLit(Vec<u8>),
    Unit,
    Local(LocalId),
    Const(ConstId),
    ArrayRepeat {
        value: Box<HirExpr>,
        len: u64,
    },
    ArrayLit(Vec<HirExpr>),
    StructLit {
        id: StructId,
        type_args: Vec<Ty>,
        /// Field values ordered by `StructDef::fields` index.
        fields: Vec<HirExpr>,
    },
    EnumCtor {
        kind: EnumCtorKind,
        args: Vec<HirExpr>,
    },
    Unary {
        op: UnOp,
        operand: Box<HirExpr>,
    },
    Sink(Box<HirExpr>),
    Binary {
        op: BinOp,
        lhs: Box<HirExpr>,
        rhs: Box<HirExpr>,
    },
    Call {
        callee: Callee,
        args: Vec<HirCallArg>,
    },
    Field {
        base: Box<HirExpr>,
        field_idx: usize,
        field_name: String,
    },
    SliceLen {
        base: Box<HirExpr>,
    },
    Index {
        base: Box<HirExpr>,
        index: Box<HirExpr>,
    },
    Slice {
        base: Box<HirExpr>,
        start: Option<Box<HirExpr>>,
        end: Option<Box<HirExpr>>,
        is_mut: bool,
    },
    Try(Box<HirExpr>),
    Cast {
        expr: Box<HirExpr>,
        target: PrimType,
    },
    Block(HirBlock),
    If {
        cond: Box<HirExpr>,
        then_block: HirBlock,
        else_branch: Option<Box<HirExpr>>,
    },
    Match {
        scrutinee: Box<HirExpr>,
        arms: Vec<HirMatchArm>,
    },
    While {
        decreases: Option<(ContractTerm, Span)>,
        invariants: Vec<(ContractTerm, Span)>,
        cond: Box<HirExpr>,
        body: HirBlock,
    },
    Loop {
        body: HirBlock,
    },
    ForRange {
        invariants: Vec<(ContractTerm, Span)>,
        binding: LocalId,
        start: Box<HirExpr>,
        end: Box<HirExpr>,
        body: HirBlock,
    },
    Error,
}

#[derive(Debug, Clone)]
pub enum EnumCtorKind {
    User {
        id: EnumId,
        type_args: Vec<Ty>,
        variant_idx: usize,
    },
    OptionSome(Ty),
    OptionNone(Ty),
    ResultOk {
        ok: Ty,
        err: Ty,
    },
    ResultErr {
        ok: Ty,
        err: Ty,
    },
}

#[derive(Debug, Clone)]
pub enum Callee {
    TeeSmpRun(MonoFnId),
    ParForChunks(MonoFnId),
    ThreadSpawn(MonoFnId),
    ThreadJoin,
    MonoFn(MonoFnId),
    ExternFn(ExternFnId),
    Intrinsic(IntrinsicKind),
    /// Used only while checking an uninstantiated generic template body.
    PolymorphicFn(FnId),
}

#[derive(Debug, Clone)]
pub struct HirCallArg {
    pub is_inout: bool,
    pub mode: ParamMode,
    pub expr: HirExpr,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct HirMatchArm {
    pub pattern: HirPattern,
    pub body: HirExpr,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct HirPattern {
    pub kind: HirPatternKind,
    pub ty: SpacedTy,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum HirPatternKind {
    Wildcard,
    IntLit {
        ty: IntPrim,
        value: u128,
        negative: bool,
    },
    BoolLit(bool),
    ByteLit(u8),
    Binding(LocalId),
    EnumVariant {
        kind: EnumCtorKind,
        args: Vec<HirPattern>,
    },
    Struct {
        /// `(field_idx, pattern)` pairs.
        fields: Vec<(usize, HirPattern)>,
    },
    Error,
}

impl TypedProgram {
    pub(crate) fn type_env(&self) -> crate::types::TypeEnv<'_> {
        crate::types::TypeEnv {
            structs: &self.structs,
            enums: &self.enums,
            target_layout: self.target_layout,
        }
    }

    pub fn has_dependencies(&self) -> bool {
        self.package_policies
            .keys()
            .any(|id| matches!(id, crate::PackageId::Dep { .. }))
    }

    pub fn valid_target(&self) -> bool {
        self.target_layout.valid()
            && self.checked_triple.unwrap_or(silex_ast::TargetLayout::HOST)
                == self.target_layout.triple
    }

    /// Include inline capability extraction, even when no binding holds the token.
    pub fn gpu_capabilities(&self) -> std::collections::BTreeSet<silex_ast::CapKind> {
        use crate::types::CapPolicyId;
        let mut caps = std::collections::BTreeSet::new();
        for f in &self.mono_fns {
            for l in &f.locals {
                if let Ty::Cap(k @ (CapPolicyId::GPU | CapPolicyId::GPU_CONFIDENTIAL)) = l.ty.ty {
                    caps.insert(self.policies.resolve(k).clone());
                }
            }
            let mut visit = |e: &HirExpr| {
                if let Ty::Cap(k @ (CapPolicyId::GPU | CapPolicyId::GPU_CONFIDENTIAL)) = e.ty.ty {
                    caps.insert(self.policies.resolve(k).clone());
                }
                if let HirExprKind::Call {
                    callee: Callee::Intrinsic(IntrinsicKind::CopyToGpu),
                    args,
                } = &e.kind
                    && args
                        .first()
                        .is_some_and(|a| a.expr.ty.space == silex_ast::MemorySpace::Enclave)
                {
                    caps.insert(silex_ast::CapKind::GpuConfidential);
                }
            };
            for e in f
                .refinement
                .iter()
                .chain(f.locals.iter().filter_map(|l| l.refinement.as_ref()))
            {
                e.visit(&mut visit);
            }
            f.body.visit(&mut visit);
        }
        caps
    }
}
// HIR may include implicit conversions and generated nodes. Validate it
// before the first recursive analysis, including for direct library callers.
const HIR_LIMIT: usize = silex_ast::depth::MAX_AST_DEPTH;
impl HirPattern {
    fn check_depth(&self, n: usize) -> Option<()> {
        let n = n.checked_sub(1)?;
        match &self.kind {
            HirPatternKind::EnumVariant { args, .. } => {
                for p in args {
                    p.check_depth(n)?;
                }
            }
            HirPatternKind::Struct { fields, .. } => {
                for (_, p) in fields {
                    p.check_depth(n)?;
                }
            }
            _ => (),
        }
        Some(())
    }
}
impl ContractTerm {
    fn check_depth(&self, n: usize) -> Option<()> {
        let n = n.checked_sub(1)?;
        match self {
            Self::Forall {
                target,
                start,
                end,
                atoms,
                ..
            } => {
                target.check_depth(n)?;
                start.check_depth(n)?;
                end.check_depth(n)?;
                for (_, t) in atoms {
                    t.check_depth(n)?;
                }
            }
            Self::Field(t, ..) | Self::Old(t) | Self::Unary(_, t, _) => t.check_depth(n)?,
            Self::Binary(_, x, y, _) => {
                x.check_depth(n)?;
                y.check_depth(n)?;
            }
            _ => (),
        }
        Some(())
    }
}
impl MonoFn {
    pub fn within_depth_limit(&self) -> bool {
        let mut valid = true;
        let mut inspect = |e: &HirExpr| {
            valid &= e.ty.ty.within_depth(HIR_LIMIT);
            match &e.kind {
                HirExprKind::While {
                    invariants,
                    decreases,
                    ..
                } => {
                    valid &= invariants
                        .iter()
                        .chain(decreases)
                        .all(|(t, _)| t.check_depth(HIR_LIMIT).is_some());
                }
                HirExprKind::ForRange { invariants, .. } => {
                    valid &= invariants
                        .iter()
                        .all(|(t, _)| t.check_depth(HIR_LIMIT).is_some());
                }
                _ => (),
            }
        };
        self.body.walk(&mut inspect, HIR_LIMIT).is_some()
            && self
                .refinement
                .iter()
                .chain(self.locals.iter().filter_map(|l| l.refinement.as_ref()))
                .all(|e| e.walk(&mut inspect, HIR_LIMIT).is_some())
            && valid
            && self.ret.ty.within_depth(HIR_LIMIT)
            && self
                .type_args
                .iter()
                .chain(self.locals.iter().map(|l| &l.ty.ty))
                .all(|ty| ty.within_depth(HIR_LIMIT))
            && self
                .contracts
                .requires
                .iter()
                .chain(&self.contracts.ensures)
                .chain(&self.contracts.decreases)
                .all(|(t, _)| t.check_depth(HIR_LIMIT).is_some())
    }
}
impl HirBlock {
    pub fn visit(&self, visit: &mut impl FnMut(&HirExpr)) {
        let _ = self.walk(visit, usize::MAX);
    }
    fn walk(&self, visit: &mut impl FnMut(&HirExpr), remaining: usize) -> Option<()> {
        use HirStmtKind as S;
        for s in &self.stmts {
            if remaining <= HIR_LIMIT
                && let S::Let { pattern, .. } = &s.kind
            {
                pattern.check_depth(HIR_LIMIT)?;
            }
            match &s.kind {
                S::Let { init, .. }
                | S::Var { init, .. }
                | S::Expr(init)
                | S::Return(Some(init)) => init.walk(visit, remaining)?,
                S::Assign { target, value } => {
                    target.walk(visit, remaining)?;
                    value.walk(visit, remaining)?;
                }
                S::Break | S::Continue | S::Return(None) => (),
            }
        }
        if let Some(e) = &self.tail {
            e.walk(visit, remaining)?;
        }
        Some(())
    }
}
impl HirExpr {
    pub(crate) fn visit(&self, visit: &mut impl FnMut(&Self)) {
        let _ = self.walk(visit, usize::MAX);
    }
    fn walk(&self, visit: &mut impl FnMut(&Self), remaining: usize) -> Option<()> {
        use HirExprKind as E;
        let remaining = remaining.checked_sub(1)?;
        visit(self);
        match &self.kind {
            E::ArrayRepeat { value, .. }
            | E::Unary { operand: value, .. }
            | E::Sink(value)
            | E::Try(value)
            | E::Field { base: value, .. }
            | E::SliceLen { base: value }
            | E::Cast { expr: value, .. } => value.walk(visit, remaining)?,
            E::ArrayLit(es) | E::StructLit { fields: es, .. } | E::EnumCtor { args: es, .. } => {
                for e in es {
                    e.walk(visit, remaining)?;
                }
            }
            E::Binary { lhs, rhs, .. }
            | E::Index {
                base: lhs,
                index: rhs,
            } => {
                lhs.walk(visit, remaining)?;
                rhs.walk(visit, remaining)?;
            }
            E::Call { args, .. } => {
                for a in args {
                    a.expr.walk(visit, remaining)?;
                }
            }
            E::Slice {
                base, start, end, ..
            } => {
                base.walk(visit, remaining)?;
                for e in start.iter().chain(end) {
                    e.walk(visit, remaining)?;
                }
            }
            E::Block(b) | E::Loop { body: b } => b.walk(visit, remaining)?,
            E::If {
                cond,
                then_block,
                else_branch,
            } => {
                cond.walk(visit, remaining)?;
                then_block.walk(visit, remaining)?;
                if let Some(e) = else_branch {
                    e.walk(visit, remaining)?;
                }
            }
            E::Match { scrutinee, arms } => {
                scrutinee.walk(visit, remaining)?;
                for a in arms {
                    if remaining <= HIR_LIMIT {
                        a.pattern.check_depth(HIR_LIMIT)?;
                    }
                    a.body.walk(visit, remaining)?;
                }
            }
            E::While { cond, body, .. } => {
                cond.walk(visit, remaining)?;
                body.walk(visit, remaining)?;
            }
            E::ForRange {
                start, end, body, ..
            } => {
                start.walk(visit, remaining)?;
                end.walk(visit, remaining)?;
                body.walk(visit, remaining)?;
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
        Some(())
    }
}

impl MonoFn {
    pub fn has_unresolved_types(&self) -> bool {
        fn pattern(p: &HirPattern) -> bool {
            p.ty.ty.unresolved()
                || match &p.kind {
                    HirPatternKind::EnumVariant { args, .. } => args.iter().any(pattern),
                    HirPatternKind::Struct { fields, .. } => fields.iter().any(|(_, p)| pattern(p)),
                    _ => false,
                }
        }
        fn block(b: &HirBlock) -> bool {
            b.ty.ty.unresolved()
                || b.stmts
                    .iter()
                    .any(|s| matches!(&s.kind,HirStmtKind::Let{pattern:p,..} if pattern(p)))
        }
        if self.ret.ty.unresolved()
            || self.type_args.iter().any(Ty::unresolved)
            || self.locals.iter().any(|l| l.ty.ty.unresolved())
            || block(&self.body)
        {
            return true;
        }
        let mut invalid = false;
        let mut inspect = |e: &HirExpr| {
            invalid |= e.ty.ty.unresolved()
                || match &e.kind {
                    HirExprKind::Call {
                        callee: Callee::PolymorphicFn(_),
                        ..
                    } => true,
                    HirExprKind::Match { arms, .. } => arms.iter().any(|a| pattern(&a.pattern)),
                    HirExprKind::Block(b)
                    | HirExprKind::If { then_block: b, .. }
                    | HirExprKind::Loop { body: b }
                    | HirExprKind::While { body: b, .. }
                    | HirExprKind::ForRange { body: b, .. } => block(b),
                    HirExprKind::StructLit { type_args, .. } => {
                        type_args.iter().any(Ty::unresolved)
                    }
                    _ => false,
                };
        };
        self.body.visit(&mut inspect);
        for e in self
            .refinement
            .iter()
            .chain(self.locals.iter().filter_map(|l| l.refinement.as_ref()))
        {
            e.visit(&mut inspect);
        }
        invalid
    }
}

impl HirExpr {
    pub(crate) fn dma_descriptor(&self) -> bool {
        self.ty.space == silex_ast::MemorySpace::DmaShared
            && matches!(self.kind, HirExprKind::Local(_))
            && matches!(&self.ty.ty,crate::types::Ty::Slice(e)|crate::types::Ty::MutSlice(e) if **e==crate::types::Ty::Prim(silex_ast::PrimType::Int(silex_ast::IntPrim::U8)))
    }
}
