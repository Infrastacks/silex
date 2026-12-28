//! Core semantic type representations and item definitions for Silex v0.1.

use silex_ast::{CapKind, IntPrim, MemorySpace, ParamMode, PrimType};
use silex_diag::Span;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StructId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EnumId(pub u32);

/// The resolver installs this enum once, before all user definitions.
pub(crate) const ALLOC_ERR: EnumId = EnumId(0);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FnId(pub u32);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExternFnId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConstId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MonoFnId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LocalId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpscRole {
    Channel,
    Split,
    Producer,
    Consumer,
}
impl SpscRole {
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "SpscChannel" => Self::Channel,
            "SpscSplit" => Self::Split,
            "SpscProducer" => Self::Producer,
            "SpscConsumer" => Self::Consumer,
            _ => return None,
        })
    }
}
/// Semantic base type (without outermost memory-space annotation).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Ty {
    Spsc(SpscRole, Box<Ty>, u64),
    ThreadHandle(Box<Ty>),
    Atomic(IntPrim),
    ProcHandle(silex_ast::ProcHandle, CapPolicyId),
    NetHandle(silex_ast::NetHandle, CapPolicyId),
    FileHandle(CapPolicyId),
    MmapRo(CapPolicyId),
    WasiFd(String),
    MmioRegion,
    Arena {
        capacity: u64,
    },
    Prim(PrimType),
    Unit,
    /// Bottom type for diverging expressions (`return`, `break`, `continue`, infinite `loop`).
    Never,
    ProjectedArray {
        elem: Box<Ty>,
        param: u32,
        member: Span,
        values: std::sync::Arc<Vec<(Ty, usize, u64)>>,
    },
    Array {
        elem: Box<Ty>,
        len: u64,
    },
    Slice(Box<Ty>),
    MutSlice(Box<Ty>),
    Cap(CapPolicyId),
    RootCap,
    Struct {
        id: StructId,
        args: Vec<Ty>,
    },
    Enum {
        id: EnumId,
        args: Vec<Ty>,
    },
    Option(Box<Ty>),
    Result {
        ok: Box<Ty>,
        err: Box<Ty>,
    },
    AssocProj {
        receiver: Box<Ty>,
        owner: usize,
        trait_name: String,
        args: Vec<Ty>,
        member: String,
    },
    TypeParam(u32),
    /// Poison type emitted after a diagnostic to avoid cascading errors.
    Error,
}

/// Outermost semantic type paired with its memory space (`@host` default).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SpacedTy {
    pub ty: Ty,
    pub space: MemorySpace,
}

impl SpacedTy {
    pub const fn host(ty: Ty) -> Self {
        Self {
            ty,
            space: MemorySpace::Host,
        }
    }

    pub const fn new(ty: Ty, space: MemorySpace) -> Self {
        Self { ty, space }
    }

    pub const fn unit() -> Self {
        Self::host(Ty::Unit)
    }

    pub const fn never() -> Self {
        Self::host(Ty::Never)
    }

    pub const fn error() -> Self {
        Self::host(Ty::Error)
    }

    #[must_use]
    pub fn substitute(&self, args: &[Ty]) -> Self {
        Self {
            ty: self.ty.substitute(args),
            space: self.space,
        }
    }
}

impl Ty {
    pub(crate) fn within_depth(&self, n: usize) -> bool {
        let Some(n) = n.checked_sub(1) else {
            return false;
        };
        match self {
            Self::ThreadHandle(t)
            | Self::Spsc(_, t, _)
            | Self::ProjectedArray { elem: t, .. }
            | Self::Array { elem: t, .. }
            | Self::Slice(t)
            | Self::MutSlice(t)
            | Self::Option(t) => t.within_depth(n),
            Self::Struct { args, .. } | Self::Enum { args, .. } => {
                args.iter().all(|t| t.within_depth(n))
            }
            Self::AssocProj { receiver, args, .. } => {
                receiver.within_depth(n) && args.iter().all(|t| t.within_depth(n))
            }
            Self::Result { ok, err } => ok.within_depth(n) && err.within_depth(n),
            _ => true,
        }
    }

    pub(crate) fn unresolved(&self) -> bool {
        match self {
            Self::Error
            | Self::TypeParam(_)
            | Self::AssocProj { .. }
            | Self::ProjectedArray { .. } => true,
            Self::Struct { args, .. } | Self::Enum { args, .. } => {
                args.iter().any(Self::unresolved)
            }
            Self::ThreadHandle(elem)
            | Self::Spsc(_, elem, _)
            | Self::Array { elem, .. }
            | Self::Slice(elem)
            | Self::MutSlice(elem)
            | Self::Option(elem) => elem.unresolved(),
            Self::Result { ok, err } => ok.unresolved() || err.unresolved(),
            _ => false,
        }
    }

    pub(crate) fn is_endpoint(&self) -> bool {
        matches!(
            self,
            Self::Spsc(SpscRole::Producer | SpscRole::Consumer, ..)
        )
    }
    pub fn is_scoped(&self, env: &TypeEnv<'_>) -> bool {
        matches!(self, Self::ThreadHandle(_))
            || matches!(self,Self::Spsc(role,..) if *role!=SpscRole::Channel)
            || matches!(self,Self::Struct{id,..} if env.structs[id.0 as usize].is_scoped)
    }
    pub fn is_second_class(&self, env: &TypeEnv<'_>) -> bool {
        match self {
            Self::AssocProj { .. } => false,
            Self::Option(x)
            | Self::Array { elem: x, .. }
            | Self::ProjectedArray { elem: x, .. } => x.is_second_class(env),
            Self::Result { ok, err } => ok.is_second_class(env) || err.is_second_class(env),
            Self::Arena { .. }
            | Self::Cap(_)
            | Self::RootCap
            | Self::Slice(_)
            | Self::MutSlice(_) => true,
            _ => self.is_scoped(env),
        }
    }
    pub fn has_view(&self, env: &TypeEnv<'_>) -> bool {
        self.view(env, false, &mut std::collections::HashSet::new())
    }
    pub fn has_mut_view(&self, env: &TypeEnv<'_>) -> bool {
        self.view(env, true, &mut std::collections::HashSet::new())
    }
    fn view(
        &self,
        env: &TypeEnv<'_>,
        exclusive: bool,
        seen: &mut std::collections::HashSet<Self>,
    ) -> bool {
        let mut child = |t: &Self| t.view(env, exclusive, seen);
        match self {
            Self::Spsc(role, ..) => *role != SpscRole::Channel,
            Self::Slice(_) => !exclusive,
            Self::ThreadHandle(_) | Self::MutSlice(_) => true,
            Self::Option(x)
            | Self::Array { elem: x, .. }
            | Self::ProjectedArray { elem: x, .. } => child(x),
            Self::Result { ok, err } => child(ok) || child(err),
            Self::Struct { id, args } if self.is_scoped(env) && seen.insert(self.clone()) => env
                .structs[id.0 as usize]
                .fields
                .iter()
                .any(|f| f.ty.ty.substitute(args).view(env, exclusive, seen)),
            Self::AssocProj { .. }
            | Self::Prim(_)
            | Self::Unit
            | Self::Never
            | Self::Cap(_)
            | Self::RootCap
            | Self::Atomic(_)
            | Self::ProcHandle(..)
            | Self::NetHandle(..)
            | Self::FileHandle(_)
            | Self::MmapRo(_)
            | Self::WasiFd(_)
            | Self::MmioRegion
            | Self::Arena { .. }
            | Self::Struct { .. }
            | Self::Enum { .. }
            | Self::TypeParam(_)
            | Self::Error => false,
        }
    }
    pub const fn is_float(&self) -> bool {
        matches!(self, Self::Prim(PrimType::Float(_)))
    }
    pub const fn arithmetic_float(&self) -> bool {
        matches!(
            self,
            Self::Prim(PrimType::Float(
                silex_ast::FloatPrim::F32 | silex_ast::FloatPrim::F64
            ))
        )
    }
    pub const fn is_int(&self) -> bool {
        matches!(self, Self::Prim(PrimType::Int(_)))
    }

    pub const fn as_int(&self) -> Option<IntPrim> {
        match self {
            Self::Prim(PrimType::Int(i)) => Some(*i),
            _ => None,
        }
    }

    pub const fn is_signed_int(&self) -> bool {
        matches!(
            self,
            Self::Prim(PrimType::Int(
                IntPrim::I8 | IntPrim::I16 | IntPrim::I32 | IntPrim::I64 | IntPrim::Isize
            ))
        )
    }

    pub const fn is_bool(&self) -> bool {
        matches!(self, Self::Prim(PrimType::Bool))
    }

    pub const fn is_unit(&self) -> bool {
        matches!(self, Self::Unit)
    }

    pub const fn is_never(&self) -> bool {
        matches!(self, Self::Never)
    }

    pub const fn is_error(&self) -> bool {
        matches!(self, Self::Error)
    }

    pub fn contains_type_param(&self) -> bool {
        match self {
            Self::ThreadHandle(t) | Self::Spsc(_, t, _) => t.contains_type_param(),
            Self::TypeParam(_) | Self::AssocProj { .. } | Self::ProjectedArray { .. } => true,
            Self::Array { elem, .. }
            | Self::Slice(elem)
            | Self::MutSlice(elem)
            | Self::Option(elem) => elem.contains_type_param(),
            Self::Result { ok, err } => ok.contains_type_param() || err.contains_type_param(),
            Self::Struct { args, .. } | Self::Enum { args, .. } => {
                args.iter().any(Self::contains_type_param)
            }
            Self::Prim(_)
            | Self::Unit
            | Self::Never
            | Self::Cap(_)
            | Self::Atomic(_)
            | Self::ProcHandle(..)
            | Self::NetHandle(..)
            | Self::FileHandle(_)
            | Self::MmapRo(_)
            | Self::WasiFd(_)
            | Self::MmioRegion
            | Self::Arena { .. }
            | Self::RootCap
            | Self::Error => false,
        }
    }

    #[must_use]
    pub fn substitute(&self, args: &[Self]) -> Self {
        // Inference may lack a concrete provider. Keep the symbolic projection
        // visible until checked substitution or the concrete HIR validation.
        self.try_substitute(args).unwrap_or_else(|| self.clone())
    }

    // Checked substitutions distinguish failed projections from pre-existing
    // error nodes, including failures nested inside a partial substitution.
    pub(crate) fn try_substitute(&self, args: &[Self]) -> Option<Self> {
        Some(match self {
            Self::AssocProj {
                receiver,
                owner,
                trait_name,
                args: bound,
                member,
            } => Self::AssocProj {
                receiver: Box::new(receiver.try_substitute(args)?),
                owner: *owner,
                trait_name: trait_name.clone(),
                member: member.clone(),
                args: bound
                    .iter()
                    .map(|t| t.try_substitute(args))
                    .collect::<Option<_>>()?,
            },
            Self::TypeParam(idx) => args
                .get(*idx as usize)
                .cloned()
                .unwrap_or(Self::TypeParam(*idx)),
            Self::ProjectedArray {
                elem,
                param,
                member,
                values,
            } => {
                let elem = Box::new(elem.try_substitute(args)?);
                match args.get(*param as usize) {
                    None => self.clone(),
                    Some(Self::TypeParam(index)) => Self::ProjectedArray {
                        elem,
                        param: *index,
                        member: *member,
                        values: values.clone(),
                    },
                    Some(actual) => {
                        let mut matches = values.iter().filter(|(pattern, n, _)| {
                            crate::check::unify_type_params(pattern, actual, &mut vec![None; *n])
                        });
                        match (matches.next(), matches.next()) {
                            (Some((_, _, len)), None) => Self::Array { elem, len: *len },
                            _ => return None,
                        }
                    }
                }
            }
            Self::Array { elem, len } => Self::Array {
                elem: Box::new(elem.try_substitute(args)?),
                len: *len,
            },
            Self::Slice(elem) => Self::Slice(Box::new(elem.try_substitute(args)?)),
            Self::MutSlice(elem) => Self::MutSlice(Box::new(elem.try_substitute(args)?)),
            Self::Option(inner) => Self::Option(Box::new(inner.try_substitute(args)?)),
            Self::Result { ok, err } => Self::Result {
                ok: Box::new(ok.try_substitute(args)?),
                err: Box::new(err.try_substitute(args)?),
            },
            Self::ThreadHandle(t) => Self::ThreadHandle(Box::new(t.try_substitute(args)?)),
            Self::Spsc(r, t, n) => Self::Spsc(*r, Box::new(t.try_substitute(args)?), *n),
            Self::Struct { id, args: sargs } => Self::Struct {
                id: *id,
                args: sargs
                    .iter()
                    .map(|a| a.try_substitute(args))
                    .collect::<Option<_>>()?,
            },
            Self::Enum { id, args: eargs } => Self::Enum {
                id: *id,
                args: eargs
                    .iter()
                    .map(|a| a.try_substitute(args))
                    .collect::<Option<_>>()?,
            },
            Self::Prim(_)
            | Self::Unit
            | Self::Never
            | Self::Cap(_)
            | Self::Atomic(_)
            | Self::ProcHandle(..)
            | Self::NetHandle(..)
            | Self::FileHandle(_)
            | Self::MmapRo(_)
            | Self::WasiFd(_)
            | Self::MmioRegion
            | Self::Arena { .. }
            | Self::RootCap
            | Self::Error => self.clone(),
        })
    }

    pub fn display_name(&self, structs: &[StructDef], enums: &[EnumDef]) -> String {
        match self {
            Self::Prim(p) => p.as_str().to_string(),
            Self::Unit => "()".to_string(),
            Self::Never => "!".to_string(),
            Self::ProjectedArray { elem, param, .. } => {
                format!("[{}; T{param}::const]", elem.display_name(structs, enums))
            }
            Self::Array { elem, len } => {
                format!("[{}; {len}]", elem.display_name(structs, enums))
            }
            Self::ThreadHandle(t) => format!("ThreadHandle[{}]", t.display_name(structs, enums)),
            Self::Atomic(i) => format!("Atomic{i:?}"),
            Self::Spsc(r, t, n) => format!("Spsc{r:?}[{}, {n}]", t.display_name(structs, enums)),
            Self::ProcHandle(kind, id) => format!("{kind:?} #{}", id.0),
            Self::NetHandle(kind, id) => format!("{kind:?} #{}", id.0),
            Self::MmapRo(id) => format!("MmapRo #{}", id.0),
            Self::FileHandle(id) => format!("FileHandle #{}", id.0),
            Self::WasiFd(root) => format!("WasiFd[Root({root:?})]"),
            Self::MmioRegion => "MmioRegion".into(),
            Self::Arena { capacity } => format!("Arena[{capacity}]"),
            Self::Slice(elem) => format!("Slice[{}]", elem.display_name(structs, enums)),
            Self::MutSlice(elem) => format!("MutSlice[{}]", elem.display_name(structs, enums)),
            Self::Cap(k) => format!("cap #{}", k.0),
            Self::RootCap => "RootCap".to_string(),
            Self::Struct { id, args } => {
                let name = structs
                    .get(id.0 as usize)
                    .map_or("<struct>", |s| s.name.as_str());
                format_named(name, args, structs, enums)
            }
            Self::Enum { id, args } => {
                let name = enums
                    .get(id.0 as usize)
                    .map_or("<enum>", |e| e.name.as_str());
                format_named(name, args, structs, enums)
            }
            Self::Option(inner) => format!("Option[{}]", inner.display_name(structs, enums)),
            Self::Result { ok, err } => format!(
                "Result[{}, {}]",
                ok.display_name(structs, enums),
                err.display_name(structs, enums)
            ),
            Self::AssocProj {
                receiver, member, ..
            } => format!("{}::{member}", receiver.display_name(structs, enums)),
            Self::TypeParam(idx) => format!("T{idx}"),
            Self::Error => "<error>".to_string(),
        }
    }
}

fn format_named(name: &str, args: &[Ty], structs: &[StructDef], enums: &[EnumDef]) -> String {
    if let Some(key) = name.strip_prefix("$dyn$")
        && let Some((tr, suffix)) = key.split_once('$')
        && let Some((n, _)) = suffix.split_once('$')
        && let Ok(n) = n.parse::<usize>()
        && let Some((params, members)) = args.split_at_checked(n)
    {
        let group = |types: &[Ty]| {
            types
                .iter()
                .map(|t| t.display_name(structs, enums))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let bound = if params.is_empty() {
            tr.into()
        } else {
            format!("{tr}[{}]", group(params))
        };
        return format!("dyn {bound}[{}]", group(members));
    }
    if let Some((shape, source)) = name
        .strip_prefix("silex_const_")
        .and_then(|s| s.split_once('_'))
    {
        let mut types = args.iter();
        let items = shape
            .split('x')
            .map(|part| match part.strip_prefix('n') {
                Some(value) => value.to_owned(),
                None => types
                    .next()
                    .map_or_else(|| "?".into(), |t| t.display_name(structs, enums)),
            })
            .collect::<Vec<_>>();
        format!("{source}[{}]", items.join(", "))
    } else if args.is_empty() {
        name.to_string()
    } else {
        let joined: Vec<String> = args
            .iter()
            .map(|a| a.display_name(structs, enums))
            .collect();
        format!("{name}[{}]", joined.join(", "))
    }
}

/// Join two memory spaces in the v0.1 lattice (`@host ⊑ @enclave`; `@dma_shared` is isolated).
pub const fn join_space(a: MemorySpace, b: MemorySpace) -> MemorySpace {
    match (a, b) {
        (MemorySpace::GpuShared, _) | (_, MemorySpace::GpuShared) => MemorySpace::GpuShared,
        (MemorySpace::Host, other) | (other, MemorySpace::Host) => other,
        (MemorySpace::Gpu, MemorySpace::Enclave) | (MemorySpace::Enclave, MemorySpace::Gpu) => {
            MemorySpace::Enclave
        }
        (MemorySpace::Gpu, _) | (_, MemorySpace::Gpu) => MemorySpace::Gpu,
        (MemorySpace::Enclave, MemorySpace::Enclave) => MemorySpace::Enclave,
        (MemorySpace::DmaShared, _) | (_, MemorySpace::DmaShared) => MemorySpace::DmaShared,
    }
}

/// True iff `actual ⊑ expected` on the CPU-private secrecy lattice.
pub const fn space_subsumes(actual: MemorySpace, expected: MemorySpace) -> bool {
    matches!(
        (actual, expected),
        (MemorySpace::Host, MemorySpace::Host | MemorySpace::Enclave)
            | (MemorySpace::Enclave, MemorySpace::Enclave)
            | (MemorySpace::Gpu, MemorySpace::Gpu)
            | (MemorySpace::DmaShared, MemorySpace::DmaShared)
    )
}

#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent source modifiers"
)]
pub struct StructDef {
    pub id: StructId,
    pub module_path: Vec<String>,
    pub name: String,
    pub is_pub: bool,
    pub is_repr_c: bool,
    pub is_scoped: bool,
    pub alignment: Option<u64>,
    pub is_linear: bool,
    pub type_params: Vec<String>,
    pub fields: Vec<FieldDef>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct FieldDef {
    pub refinement: Option<crate::hir::HirExpr>,
    pub name: String,
    pub is_pub: bool,
    pub ty: SpacedTy,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct EnumDef {
    pub id: EnumId,
    pub module_path: Vec<String>,
    pub name: String,
    pub is_pub: bool,
    pub repr_int: Option<IntPrim>,
    pub is_linear: bool,
    pub type_params: Vec<String>,
    pub variants: Vec<VariantDef>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct VariantDef {
    pub name: String,
    pub fields: Vec<Ty>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ParamDef {
    pub refinement: Option<crate::hir::HirExpr>,
    pub mode: ParamMode,
    pub name: String,
    pub ty: SpacedTy,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct FnSig {
    pub decreases: Option<Box<silex_ast::Expr>>,
    pub return_refinement: Option<Box<silex_ast::Expr>>,
    pub requires: Vec<silex_ast::Expr>,
    pub ensures: Vec<silex_ast::Expr>,
    pub refinement: Option<crate::hir::HirExpr>,
    pub id: FnId,
    pub name: String,
    pub is_pub: bool,
    pub is_kernel: bool,
    pub is_export_c: bool,
    pub type_params: Vec<String>,
    pub params: Vec<ParamDef>,
    pub ret: SpacedTy,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ExternFnDef {
    pub contracts: crate::hir::Contracts,
    pub id: ExternFnId,
    pub name: String,
    pub is_pub: bool,
    pub caps: Vec<CapPolicyId>,
    pub params: Vec<ParamDef>,
    pub ret: SpacedTy,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstVal {
    F32(u32),
    F64(u64),
    Bool(bool),
    Int {
        ty: IntPrim,
        bits: u128,
        negative: bool,
    },
    Unit,
    Array(std::sync::Arc<Vec<ConstVal>>),
    Struct {
        id: StructId,
        fields: std::sync::Arc<Vec<ConstVal>>,
    },
    Enum {
        id: EnumId,
        variant_idx: usize,
        fields: std::sync::Arc<Vec<ConstVal>>,
    },
}

#[derive(Debug, Clone)]
pub struct ConstDef {
    pub id: ConstId,
    pub name: String,
    pub is_pub: bool,
    pub ty: Ty,
    pub value: ConstVal,
    pub span: Span,
}

/// Type-level classification queries over resolved struct/enum tables.
pub struct TypeEnv<'a> {
    pub target_layout: silex_ast::TargetLayout,
    pub structs: &'a [StructDef],
    pub enums: &'a [EnumDef],
}

impl<'a> TypeEnv<'a> {
    pub fn new(structs: &'a [StructDef], enums: &'a [EnumDef]) -> Self {
        Self {
            structs,
            enums,
            target_layout: silex_ast::TargetLayout::host(),
        }
    }

    pub(crate) fn forbidden_array_element(&self, elem: &Ty) -> bool {
        matches!(elem, Ty::Cap(_) | Ty::RootCap) || self.is_linear(elem)
    }

    /// True iff `ty` is linear or transitively contains a linear type.
    pub fn is_linear(&self, ty: &Ty) -> bool {
        self.is_linear_depth(ty, 0)
    }

    fn is_linear_depth(&self, ty: &Ty, depth: usize) -> bool {
        // Unknown ownership must never grant permission to copy or drop.
        if depth > 64 || matches!(ty, Ty::Error) {
            return true;
        }
        match ty {
            Ty::Struct { id, args } => {
                let def = &self.structs[id.0 as usize];
                if def.is_linear {
                    return true;
                }
                def.fields.iter().any(|f| {
                    let concrete = f.ty.ty.substitute(args);
                    self.is_linear_depth(&concrete, depth + 1)
                })
            }
            Ty::Enum { id, args } => {
                let def = &self.enums[id.0 as usize];
                if def.is_linear {
                    return true;
                }
                def.variants.iter().any(|v| {
                    v.fields.iter().any(|ft| {
                        let concrete = ft.substitute(args);
                        self.is_linear_depth(&concrete, depth + 1)
                    })
                })
            }
            Ty::Option(inner) => self.is_linear_depth(inner, depth + 1),
            Ty::Result { ok, err } => {
                self.is_linear_depth(ok, depth + 1) || self.is_linear_depth(err, depth + 1)
            }
            Ty::ProjectedArray { elem, .. } | Ty::Array { elem, .. } => {
                self.is_linear_depth(elem, depth + 1)
            }
            Ty::ThreadHandle(_)
            | Ty::ProcHandle(..)
            | Ty::NetHandle(..)
            | Ty::FileHandle(_)
            | Ty::MmapRo(_)
            | Ty::WasiFd(_) => true,
            Ty::Prim(_)
            | Ty::Unit
            | Ty::Never
            | Ty::Slice(_)
            | Ty::Atomic(_)
            | Ty::Spsc(..)
            | Ty::MmioRegion
            | Ty::Arena { .. }
            | Ty::MutSlice(_)
            | Ty::Cap(_)
            | Ty::RootCap
            | Ty::AssocProj { .. }
            | Ty::TypeParam(_)
            | Ty::Error => false,
        }
    }

    pub(crate) fn os_handle_brands(&self, ty: &Ty) -> std::collections::BTreeSet<CapPolicyId> {
        let ids = std::cell::RefCell::new(std::collections::BTreeSet::new());
        self.contains_storage(ty, 0, |t| {
            if let Ty::ProcHandle(_, id)
            | Ty::FileHandle(id)
            | Ty::MmapRo(id)
            | Ty::NetHandle(_, id) = t
            {
                ids.borrow_mut().insert(*id);
            }
            false
        });
        ids.into_inner()
    }
    pub(crate) fn contains_authority(&self, ty: &Ty) -> bool {
        self.contains_os_handle(ty)
            || self.contains_storage(ty, 0, |t| matches!(t, Ty::Cap(_) | Ty::RootCap))
    }
    pub fn contains_os_handle(&self, ty: &Ty) -> bool {
        self.contains_storage(ty, 0, |t| {
            matches!(
                t,
                Ty::ThreadHandle(_)
                    | Ty::ProcHandle(..)
                    | Ty::NetHandle(..)
                    | Ty::FileHandle(_)
                    | Ty::MmapRo(_)
                    | Ty::WasiFd(_)
            )
        })
    }
    pub fn requires_host(&self, ty: &Ty) -> bool {
        self.contains_storage(ty, 0, |t| {
            matches!(t, Ty::Spsc(..) | Ty::MmioRegion | Ty::MmapRo(_))
                || matches!(t,Ty::Struct{id,..} if self.structs[id.0 as usize].name=="ProcExit")
        })
    }
    pub(crate) fn spsc_element(&self, t: &Ty) -> bool {
        self.is_copy(t)
            && !t.is_second_class(self)
            && !self.requires_host(t)
            && self.inherent_space(t) == MemorySpace::Host
    }
    pub(crate) fn worker_data(&self, t: &Ty, argument: bool) -> bool {
        !self.contains_storage(t, 0, |x| match x {
            Ty::Prim(_)
            | Ty::Unit
            | Ty::Array { .. }
            | Ty::Enum { .. }
            | Ty::Option(_)
            | Ty::Result { .. } => false,
            Ty::Struct { id, .. } => {
                let d = &self.structs[id.0 as usize];
                d.is_scoped
                    || d.fields
                        .iter()
                        .any(|f| f.ty.space != MemorySpace::Host || f.refinement.is_some())
            }
            Ty::Cap(_) => !argument,
            Ty::Spsc(SpscRole::Producer | SpscRole::Consumer, elem, _) => {
                !argument || !self.spsc_element(elem)
            }
            Ty::MmapRo(_)
            | Ty::FileHandle(_)
            | Ty::NetHandle(..)
            | Ty::ProcHandle(..)
            | Ty::ThreadHandle(_)
            | Ty::WasiFd(_)
            | Ty::Spsc(..)
            | Ty::Atomic(_)
            | Ty::Arena { .. }
            | Ty::MmioRegion
            | Ty::RootCap
            | Ty::Never
            | Ty::Error
            | Ty::Slice(_)
            | Ty::MutSlice(_)
            | Ty::ProjectedArray { .. }
            | Ty::AssocProj { .. }
            | Ty::TypeParam(_) => true,
        }) && (argument || self.is_copy(t))
    }
    pub fn contains_mmap_ro(&self, ty: &Ty) -> bool {
        self.contains_storage(ty, 0, |t| matches!(t, Ty::MmapRo(_)))
    }
    pub fn contains_spsc(&self, ty: &Ty) -> bool {
        self.contains_storage(ty, 0, |t| matches!(t, Ty::Spsc(..)))
    }
    pub fn contains_mmio(&self, ty: &Ty) -> bool {
        self.contains_storage(ty, 0, |t| matches!(t, Ty::MmioRegion))
    }
    pub fn contains_atomic(&self, ty: &Ty) -> bool {
        self.contains_storage(ty, 0, |t| matches!(t, Ty::Atomic(_)))
    }

    fn contains_storage(
        &self,
        ty: &Ty,
        depth: usize,
        matches_storage: impl Fn(&Ty) -> bool + Copy,
    ) -> bool {
        if depth > 64 {
            return true;
        }
        let nested = |t: &Ty| self.contains_storage(t, depth + 1, matches_storage);
        match ty {
            Ty::AssocProj { .. } => false, // Symbolic only. Concrete instances must normalize before storage checks.
            t if matches_storage(t) => true,
            Ty::Struct { id, args } => self.structs[id.0 as usize]
                .fields
                .iter()
                .any(|f| nested(&f.ty.ty.substitute(args))),
            Ty::Enum { id, args } => self.enums[id.0 as usize]
                .variants
                .iter()
                .flat_map(|v| &v.fields)
                .any(|t| nested(&t.substitute(args))),
            Ty::ProjectedArray { elem, .. }
            | Ty::Array { elem, .. }
            | Ty::Slice(elem)
            | Ty::MutSlice(elem)
            | Ty::Option(elem) => nested(elem),
            Ty::Result { ok, err } => nested(ok) || nested(err),
            _ => false,
        }
    }

    pub(crate) fn zero_valid(&self, ty: &Ty, module: &[String]) -> bool {
        fn visit(
            env: &TypeEnv<'_>,
            ty: &Ty,
            module: &[String],
            seen: &mut std::collections::HashSet<Ty>,
        ) -> bool {
            match ty {
                Ty::Prim(_) => true,
                Ty::Array { elem, .. } => visit(env, elem, module, seen),
                Ty::Struct { id, args } => {
                    let def = &env.structs[id.0 as usize];
                    !def.is_scoped
                        && !def.is_linear
                        && (def.is_pub || def.module_path == module)
                        && (!seen.insert(ty.clone())
                            || def.fields.iter().all(|f| {
                                (f.is_pub || def.module_path == module)
                                    && f.refinement.is_none()
                                    && visit(env, &f.ty.ty.substitute(args), module, seen)
                            }))
                }
                _ => false,
            }
        }
        visit(self, ty, module, &mut std::collections::HashSet::new())
    }
    pub fn is_copy(&self, ty: &Ty) -> bool {
        self.copy_with(ty, 0, &mut |_| false)
    }

    pub(crate) fn copy_with(
        &self,
        ty: &Ty,
        depth: usize,
        proof: &mut impl FnMut(&Ty) -> bool,
    ) -> bool {
        if depth > 64 {
            return false;
        }
        match ty {
            Ty::Prim(_) | Ty::Unit | Ty::Never => true,
            Ty::ProjectedArray { elem, .. } | Ty::Array { elem, .. } => {
                self.copy_with(elem, depth + 1, proof)
            }
            Ty::Option(inner) => self.copy_with(inner, depth + 1, proof),
            Ty::Result { ok, err } => {
                self.copy_with(ok, depth + 1, proof) && self.copy_with(err, depth + 1, proof)
            }
            Ty::Struct { id, args } => {
                let def = &self.structs[id.0 as usize];
                if def.is_linear || def.is_scoped {
                    return false;
                }
                def.fields.iter().all(|f| {
                    let concrete = f.ty.ty.substitute(args);
                    self.copy_with(&concrete, depth + 1, proof)
                })
            }
            Ty::Enum { id, args } => {
                let def = &self.enums[id.0 as usize];
                if def.is_linear {
                    return false;
                }
                def.variants.iter().all(|v| {
                    v.fields.iter().all(|ft| {
                        let concrete = ft.substitute(args);
                        self.copy_with(&concrete, depth + 1, proof)
                    })
                })
            }
            Ty::Slice(_)
            | Ty::Atomic(_)
            | Ty::Spsc(..)
            | Ty::ThreadHandle(_)
            | Ty::ProcHandle(..)
            | Ty::NetHandle(..)
            | Ty::FileHandle(_)
            | Ty::MmapRo(_)
            | Ty::WasiFd(_)
            | Ty::MmioRegion
            | Ty::Arena { .. }
            | Ty::MutSlice(_)
            | Ty::Cap(_)
            | Ty::RootCap
            | Ty::Error => false,
            Ty::AssocProj { .. } | Ty::TypeParam(_) => proof(ty),
        }
    }

    /// Inherent memory space of a type (join of field/variant spaces).
    pub fn inherent_space(&self, ty: &Ty) -> MemorySpace {
        self.inherent_space_depth(ty, 0)
    }

    fn inherent_space_depth(&self, ty: &Ty, depth: usize) -> MemorySpace {
        if depth > 64 {
            return MemorySpace::Host;
        }
        match ty {
            Ty::Struct { id, args } => {
                let def = &self.structs[id.0 as usize];
                def.fields.iter().fold(MemorySpace::Host, |acc, f| {
                    let concrete = f.ty.ty.substitute(args);
                    let fspace =
                        join_space(f.ty.space, self.inherent_space_depth(&concrete, depth + 1));
                    join_space(acc, fspace)
                })
            }
            Ty::Enum { id, args } => {
                let def = &self.enums[id.0 as usize];
                def.variants.iter().fold(MemorySpace::Host, |acc, v| {
                    v.fields.iter().fold(acc, |inner_acc, ft| {
                        let concrete = ft.substitute(args);
                        join_space(inner_acc, self.inherent_space_depth(&concrete, depth + 1))
                    })
                })
            }
            Ty::ProjectedArray { elem, .. }
            | Ty::Array { elem, .. }
            | Ty::Slice(elem)
            | Ty::MutSlice(elem)
            | Ty::Option(elem) => self.inherent_space_depth(elem, depth + 1),
            Ty::Result { ok, err } => join_space(
                self.inherent_space_depth(ok, depth + 1),
                self.inherent_space_depth(err, depth + 1),
            ),
            Ty::Prim(_)
            | Ty::Unit
            | Ty::Never
            | Ty::Cap(_)
            | Ty::RootCap
            | Ty::AssocProj { .. }
            | Ty::TypeParam(_)
            | Ty::Atomic(_)
            | Ty::Spsc(..)
            | Ty::ThreadHandle(_)
            | Ty::ProcHandle(..)
            | Ty::NetHandle(..)
            | Ty::FileHandle(_)
            | Ty::MmapRo(_)
            | Ty::WasiFd(_)
            | Ty::MmioRegion
            | Ty::Arena { .. }
            | Ty::Error => MemorySpace::Host,
        }
    }
}

/// Bit width of an integer primitive for the selected data model.
pub const fn int_bit_width(int: IntPrim, layout: silex_ast::TargetLayout) -> u32 {
    match int {
        IntPrim::U8 | IntPrim::I8 => 8,
        IntPrim::U16 | IntPrim::I16 => 16,
        IntPrim::U32 | IntPrim::I32 => 32,
        IntPrim::Usize | IntPrim::Isize => layout.pointer_bits(),
        IntPrim::U64 | IntPrim::I64 => 64,
    }
}

/// Check whether an integer literal fits within the target `IntPrim`.
pub fn int_literal_fits(
    value: u128,
    negative: bool,
    target: IntPrim,
    layout: silex_ast::TargetLayout,
) -> bool {
    match target {
        IntPrim::U8 => !negative && value <= u128::from(u8::MAX),
        IntPrim::U16 => !negative && value <= u128::from(u16::MAX),
        IntPrim::U32 => !negative && value <= u128::from(u32::MAX),
        IntPrim::Usize => !negative && value < (1u128 << layout.pointer_bits()),
        IntPrim::Isize => value < (1u128 << (layout.pointer_bits() - 1)) + u128::from(negative),
        IntPrim::U64 => !negative && value <= u128::from(u64::MAX),
        IntPrim::I8 => value <= if negative { 128 } else { 127 },
        IntPrim::I16 => value <= if negative { 32768 } else { 32767 },
        IntPrim::I32 => {
            if negative {
                value <= u128::from(i32::MAX as u32) + 1
            } else {
                value <= u128::from(i32::MAX as u32)
            }
        }
        IntPrim::I64 => {
            if negative {
                value <= u128::from(i64::MAX as u64) + 1
            } else {
                value <= u128::from(i64::MAX as u64)
            }
        }
    }
}

#[test]
fn gpu_join_preserves_enclave() {
    use MemorySpace::{Enclave, Gpu};
    assert_eq!(join_space(Gpu, Enclave), Enclave);
    assert_eq!(join_space(Enclave, Gpu), Enclave);
}

/// IDs are local to a typed program. Coarse policies have stable slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapPolicyId(usize);

impl CapPolicyId {
    pub const NET: Self = Self(0);
    pub const CLOCK: Self = Self(1);
    pub const RNG: Self = Self(2);
    pub const CRYPTO: Self = Self(3);
    pub const GPU: Self = Self(4);
    pub const GPU_CONFIDENTIAL: Self = Self(5);
    pub const ALLOC: Self = Self(6);
    pub const UNSAFE: Self = Self(7);
    pub const DECLASSIFY: Self = Self(8);
    pub const FS_READ: Self = Self(9);
    pub const FS_WRITE: Self = Self(10);
    pub const THREAD: Self = Self(11);
    pub const STDIO: Self = Self(12);
    pub const ARGS: Self = Self(13);
}

#[derive(Debug, Clone)]
pub struct CapPolicyInterner {
    policies: Vec<CapKind>,
    ids: std::collections::HashMap<CapKind, CapPolicyId>,
}

impl Default for CapPolicyInterner {
    fn default() -> Self {
        let mut table = Self {
            policies: Vec::new(),
            ids: std::collections::HashMap::new(),
        };
        for policy in [
            CapKind::Net,
            CapKind::Clock,
            CapKind::Rng,
            CapKind::Crypto,
            CapKind::Gpu,
            CapKind::GpuConfidential,
            CapKind::Alloc,
            CapKind::Unsafe,
            CapKind::Declassify,
            CapKind::Fs {
                mode: silex_ast::FsMode::ReadOnly,
                root: "/".into(),
            },
            CapKind::Fs {
                mode: silex_ast::FsMode::ReadWrite,
                root: "/".into(),
            },
            CapKind::Thread,
            CapKind::Stdio,
            CapKind::Args,
        ] {
            table.intern(&policy);
        }
        table
    }
}

impl CapPolicyInterner {
    pub fn intern(&mut self, policy: &CapKind) -> CapPolicyId {
        if let Some(&id) = self.ids.get(policy) {
            return id;
        }
        let id = CapPolicyId(self.policies.len());
        self.policies.push(policy.clone());
        self.ids.insert(policy.clone(), id);
        id
    }

    pub fn resolve(&self, id: CapPolicyId) -> &CapKind {
        &self.policies[id.0]
    }
}
