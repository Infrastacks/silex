/// Reserve one aligned header so the first payload byte is aligned on every target.
pub const ARENA_BASE_ALIGN: u64 = 16;
type Res<T> = Result<T, Box<dyn std::error::Error>>;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IrType {
    Int(u8),
    F16,
    Bf16,
    F32,
    F64,
    V4F32,
    V8F32,
    V8Bf16,
    V8F16,
    V8I8,
    V16I8,
    V4I32,
}
pub const I8: IrType = IrType::Int(8);
pub const I32: IrType = IrType::Int(32);
pub const I64: IrType = IrType::Int(64);
impl IrType {
    /// Width of a scalar or one vector lane.
    pub fn bits(self) -> u8 {
        match self.element() {
            Self::Int(n) => n,
            t => t.bytes() * 8,
        }
    }
    pub fn vector(self) -> bool {
        self != self.element()
    }
    pub fn memory_align(self) -> u8 {
        if self.vector() {
            self.element().bytes()
        } else {
            1
        }
    }
    pub fn bytes(self) -> u8 {
        match self {
            Self::Int(n) => n / 8,
            Self::F16 | Self::Bf16 => 2,
            Self::F32 => 4,
            Self::F64 | Self::V8I8 => 8,
            Self::V8F32 => 32,
            Self::V4F32 | Self::V8Bf16 | Self::V8F16 | Self::V16I8 | Self::V4I32 => 16,
        }
    }
    #[must_use]
    pub fn element(self) -> Self {
        match self {
            Self::V4F32 | Self::V8F32 => Self::F32,
            Self::V8Bf16 => Self::Bf16,
            Self::V8F16 => Self::F16,
            Self::V8I8 | Self::V16I8 => I8,
            Self::V4I32 => I32,
            Self::Int(_) | Self::F16 | Self::Bf16 | Self::F32 | Self::F64 => self,
        }
    }
    pub fn float(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }
}
impl std::fmt::Display for IrType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Int(n) => write!(f, "i{n}"),
            Self::F16 | Self::Bf16 => f.write_str("i16"),
            Self::F32 => f.write_str("float"),
            Self::F64 => f.write_str("double"),
            v => write!(f, "<{} x {}>", v.bytes() / v.element().bytes(), v.element()),
        }
    }
}
use crate::{
    TypedProgram,
    types::{Ty, int_bit_width},
};
use IrType as Type;
use silex_ast::PrimType;

/// Offsets are relative to the start of the value. The tag is always at
/// offset zero. Each variant has its own list of absolute field offsets.
pub struct Layout {
    pub size: u64,
    pub(crate) nodes: u64,
    pub align: u64,
    pub scalar: Option<Type>,
    pub vector: Option<Type>,
    pub fields: Vec<u64>,
    pub tag: Option<Type>,
    pub variants: Vec<Vec<u64>>,
}
impl Layout {
    fn plain(size: u64, align: u64) -> Self {
        Self {
            nodes: 0,
            size,
            align,
            scalar: None,
            vector: None,
            fields: vec![],
            tag: None,
            variants: vec![],
        }
    }
    pub fn indirect(&self) -> bool {
        self.size != 0 && self.scalar.is_none()
    }
}
pub const THREAD_MAX_TRANSFER: u64 = 65536;
pub const THREAD_MAX_ALIGN: u64 = 4096;
pub fn valid_transfer(size: u64, align: u64) -> bool {
    size <= THREAD_MAX_TRANSFER && align.is_power_of_two() && align <= THREAD_MAX_ALIGN
}
pub fn thread_layout(p: &TypedProgram, worker: &crate::hir::MonoFn) -> Res<(Layout, Layout)> {
    Ok((argument_layout(p, worker, 0)?, layout(p, &worker.ret.ty)?))
}
pub fn par_layout(p: &TypedProgram, worker: &crate::hir::MonoFn) -> Res<Layout> {
    argument_layout(p, worker, 2)
}
fn argument_layout(p: &TypedProgram, worker: &crate::hir::MonoFn, skip: usize) -> Res<Layout> {
    let mut args = Layout::plain(0, 1);
    for id in worker.params.iter().skip(skip) {
        let field = layout(p, &worker.locals[id.0 as usize].ty.ty)?;
        args.align = args.align.max(field.align);
        let off = round(args.size, field.align)?;
        args.fields.push(off);
        args.size = off
            .checked_add(field.size)
            .ok_or("thread argument overflow")?;
    }
    args.size = round(args.size, args.align)?;
    Ok(args)
}
fn round(size: u64, a: u64) -> Res<u64> {
    Ok(size.checked_add(a - 1).ok_or("layout overflow")? & !(a - 1))
}
/// True if the type is linear or contains a linear value.
pub fn is_linear(p: &TypedProgram, ty: &Ty) -> bool {
    p.type_env().is_linear(ty)
}

pub fn layout(p: &TypedProgram, t: &Ty) -> Res<Layout> {
    checked(
        &crate::types::TypeEnv {
            structs: &p.structs,
            enums: &p.enums,
            target_layout: p.target_layout,
        },
        t,
    )
}
pub(crate) fn checked(p: &crate::types::TypeEnv<'_>, t: &Ty) -> Res<Layout> {
    let result = compute(p, t, 0, &mut LayoutCache::new())?;
    if result.size > (1u64 << (p.target_layout.pointer_bits() - 1)) - 1 {
        return Err("layout exceeds the addressable object size".into());
    }
    Ok(result)
}
// Parents need only these three values. Keep depth in the key so a shallow
// cache hit cannot bypass the recursion limit on a longer path.
#[derive(Clone, Copy)]
struct Extent {
    size: u64,
    align: u64,
    nodes: u64,
}
type LayoutCache = std::collections::HashMap<(Ty, u32), Extent>;

fn compute(
    p: &crate::types::TypeEnv<'_>,
    t: &Ty,
    depth: u32,
    cache: &mut LayoutCache,
) -> Res<Layout> {
    if depth > 128 {
        return Err("recursive or excessively deep type".into());
    }
    let mut child = |ty: &Ty| -> Res<Extent> {
        let key = (ty.clone(), depth + 1);
        if let Some(extent) = cache.get(&key) {
            return Ok(*extent);
        }
        let Layout {
            size, align, nodes, ..
        } = compute(p, ty, depth + 1, cache)?;
        let extent = Extent { size, align, nodes };
        cache.insert(key, extent);
        Ok(extent)
    };
    let mut tuple = |fields: Vec<Ty>| -> Res<Layout> {
        let mut result = Layout::plain(0, 1);
        for field in fields {
            let f = child(&field)?;
            result.align = result.align.max(f.align);
            result.nodes = result.nodes.saturating_add(1).saturating_add(f.nodes);
            let off = round(result.size, f.align)?;
            result.fields.push(off);
            result.size = off.checked_add(f.size).ok_or("field overflow")?;
        }
        result.size = round(result.size, result.align)?;
        Ok(result)
    };
    let word = u64::from(p.target_layout.pointer_bytes);
    let align = u64::from(p.target_layout.pointer_align);
    let variants = match t {
        Ty::Spsc(role, t, n) => {
            use crate::types::SpscRole::{Channel, Consumer, Producer, Split};
            let channel = tuple(vec![
                Ty::Atomic(silex_ast::IntPrim::U32),
                Ty::Atomic(silex_ast::IntPrim::U32),
                Ty::Array {
                    elem: t.clone(),
                    len: *n,
                },
            ])?;
            if !p.spsc_element(t) {
                return Err("SPSC requires plain Copy host data".into());
            }
            if channel.size > (1u64 << (p.target_layout.pointer_bits() - 1)) - 1 {
                return Err("channel layout exceeds target".into());
            }
            match role {
                Channel => return Ok(channel),
                Split => {
                    let mut split = Layout::plain(2 * word, align);
                    split.fields = vec![0, word];
                    return Ok(split);
                }
                Producer | Consumer => return Ok(Layout::plain(word, align)),
            }
        }
        Ty::Atomic(i) => {
            let width = u64::from(int_bit_width(*i, p.target_layout) / 8);
            return Ok(Layout::plain(width, width));
        }
        Ty::ThreadHandle(_) | Ty::ProcHandle(silex_ast::ProcHandle::ProcessHandle, _) => {
            let mut h = Layout::plain(8, 8);
            h.scalar = Some(Type::Int(64));
            return Ok(h);
        }
        Ty::ProcHandle(..) | Ty::NetHandle(..) | Ty::FileHandle(_) | Ty::WasiFd(_) => {
            let mut fd = Layout::plain(4, 4);
            fd.scalar = Some(Type::Int(32));
            return Ok(fd);
        }
        Ty::MmioRegion => return Ok(Layout::plain(4 * word, align)),
        Ty::Prim(prim) => {
            if let PrimType::Vector(v) = prim {
                use silex_ast::VectorPrim::{V4F32, V4I32, V8Bf16, V8F16, V8F32, V16I8};
                let t = match v {
                    V4F32 => Type::V4F32,
                    V8F32 => Type::V8F32,
                    V8Bf16 => Type::V8Bf16,
                    V8F16 => Type::V8F16,
                    V16I8 => Type::V16I8,
                    V4I32 => Type::V4I32,
                };
                let mut l = Layout::plain(t.bytes().into(), t.element().bytes().into());
                l.vector = Some(t);
                return Ok(l);
            }
            let bits = match prim {
                PrimType::Vector(_) => unreachable!(),
                PrimType::Float(k) => {
                    use silex_ast::FloatPrim::{Bf16, F16, F32, F64};
                    let t = match k {
                        F16 => Type::F16,
                        Bf16 => Type::Bf16,
                        F32 => Type::F32,
                        F64 => Type::F64,
                    };
                    let mut l = Layout::plain(t.bytes().into(), t.bytes().into());
                    l.scalar = Some(t);
                    return Ok(l);
                }
                PrimType::Bool => 8,
                PrimType::Int(i) => int_bit_width(*i, p.target_layout),
            };
            let size = u64::from(bits / 8);
            let mut result = Layout::plain(size, size);
            result.scalar = Some(Type::Int(bits.try_into()?));
            return Ok(result);
        }
        // Interned policies distinguish static authority only. No ID crosses the ABI.
        Ty::RootCap | Ty::Cap(_) => return Ok(Layout::plain(0, 1)),
        Ty::Unit | Ty::Never | Ty::Array { len: 0, .. } => {
            return Ok(Layout::plain(0, 1));
        }
        Ty::Arena { capacity } => {
            return Ok(Layout::plain(
                capacity
                    .checked_add(ARENA_BASE_ALIGN)
                    .ok_or("arena layout overflow")?,
                ARENA_BASE_ALIGN,
            ));
        }
        Ty::MmapRo(_) | Ty::Slice(_) | Ty::MutSlice(_) => {
            return Ok(Layout::plain(2 * word, align));
        }
        Ty::Array { elem, len } => {
            let e = child(elem)?;
            let mut array = Layout::plain(
                e.size.checked_mul(*len).ok_or("array layout overflow")?,
                e.align,
            );
            array.nodes = e.nodes.saturating_add(1).saturating_mul(*len);
            return Ok(array);
        }
        Ty::Struct { id, args } => {
            let def = &p.structs[id.0 as usize];
            let mut result = tuple(
                def.fields
                    .iter()
                    .map(|f| f.ty.ty.substitute(args))
                    .collect(),
            )?;
            if let Some(alignment) = def.alignment {
                if alignment == 0 || alignment > 4096 || !alignment.is_power_of_two() {
                    return Err("invalid struct alignment".into());
                }
                result.align = result.align.max(alignment);
                result.size = round(result.size, result.align)?;
            }
            return Ok(result);
        }
        Ty::Enum { id, args } => {
            let def = &p.enums[id.0 as usize];
            if let Some(i) = def.repr_int
                && def.variants.iter().all(|v| v.fields.is_empty())
            {
                let mut result = compute(p, &Ty::Prim(PrimType::Int(i)), depth + 1, cache)?;
                result.tag = result.scalar;
                return Ok(result);
            }
            def.variants
                .iter()
                .map(|v| v.fields.iter().map(|t| t.substitute(args)).collect())
                .collect::<Vec<_>>()
        }
        Ty::Option(x) => vec![vec![(**x).clone()], vec![]],
        Ty::Result { ok, err } => vec![vec![(**ok).clone()], vec![(**err).clone()]],
        Ty::Error | Ty::AssocProj { .. } | Ty::ProjectedArray { .. } | Ty::TypeParam(_) => {
            return Err("unresolved type".into());
        }
    };
    let tag = if variants.len() <= 256 { I8 } else { I32 };
    let size = u64::from(tag.bytes());
    let mut result = Layout::plain(size, size);
    result.tag = Some(tag);
    let mut payload = 0;
    for v in variants {
        let f = tuple(v)?;
        result.align = result.align.max(f.align);
        result.nodes = result.nodes.max(f.nodes);
        payload = payload.max(f.size);
        result.variants.push(f.fields);
    }
    let base = round(size, result.align)?;
    result.size = round(
        base.checked_add(payload).ok_or("enum overflow")?,
        result.align,
    )?;
    for off in result.variants.iter_mut().flatten() {
        *off = off.checked_add(base).ok_or("variant offset overflow")?;
    }
    Ok(result)
}

pub(crate) fn is_dma_pod(
    env: &crate::types::TypeEnv<'_>,
    ty: &Ty,
    module: &[String],
) -> Result<(), silex_diag::ErrorCode> {
    // A descriptor can reuse the same nested structure in many fields.
    check_pod(env, ty, module, &mut std::collections::HashSet::new())
}

fn check_pod(
    env: &crate::types::TypeEnv<'_>,
    ty: &Ty,
    module: &[String],
    valid: &mut std::collections::HashSet<Ty>,
) -> Result<(), silex_diag::ErrorCode> {
    use silex_ast::IntPrim::{I8, I16, I32, I64, U8, U16, U32, U64};
    use silex_diag::ErrorCode::{
        E0401_SPACE_MISMATCH, E0602_REPR_C_PADDING as invalid, E0703_REFINEMENT_INVALID_PREDICATE,
    };
    if valid.contains(ty) {
        return Ok(());
    }
    let l = checked(env, ty).map_err(|_| invalid)?;
    match ty {
        Ty::Prim(PrimType::Int(U8 | U16 | U32 | U64 | I8 | I16 | I32 | I64)) => Ok(()),
        Ty::Array { elem, len: 1.. } => check_pod(env, elem, module, valid),
        Ty::Struct { id, args } => {
            let def = &env.structs[id.0 as usize];
            if (!def.is_pub && def.module_path != module)
                || !args.iter().all(|arg| visible_argument(env, arg, module))
            {
                return Err(silex_diag::ErrorCode::E0308_PRIVATE_FIELD);
            }
            let mut bytes = 0;
            for field in &def.fields {
                if !field.is_pub && def.module_path != module {
                    return Err(silex_diag::ErrorCode::E0308_PRIVATE_FIELD);
                }
                if field.ty.space != silex_ast::MemorySpace::Host {
                    return Err(E0401_SPACE_MISMATCH);
                }
                if field.refinement.is_some() {
                    return Err(E0703_REFINEMENT_INVALID_PREDICATE);
                }
                let t = field.ty.ty.substitute(args);
                check_pod(env, &t, module, valid)?;
                bytes += checked(env, &t).map_err(|_| invalid)?.size;
            }
            if def.is_repr_c && !def.is_linear && !def.is_scoped && bytes > 0 && bytes == l.size {
                valid.insert(ty.clone());
                Ok(())
            } else {
                Err(invalid)
            }
        }
        _ => Err(invalid),
    }
}

// Phantom arguments have no storage. Check the names they expose without
// imposing descriptor layout rules on types that are never transferred.
fn visible_argument(env: &crate::types::TypeEnv<'_>, ty: &Ty, module: &[String]) -> bool {
    let visible = |t: &Ty| visible_argument(env, t, module);
    match ty {
        Ty::Struct { id, args } => {
            let def = &env.structs[id.0 as usize];
            (def.is_pub || def.module_path == module) && args.iter().all(visible)
        }
        Ty::Enum { id, args } => {
            let def = &env.enums[id.0 as usize];
            (def.is_pub || def.module_path == module) && args.iter().all(visible)
        }
        Ty::AssocProj { receiver, args, .. } => visible(receiver) && args.iter().all(visible),
        Ty::Result { ok, err } => visible(ok) && visible(err),
        Ty::Array { elem, .. }
        | Ty::ProjectedArray { elem, .. }
        | Ty::Slice(elem)
        | Ty::MutSlice(elem)
        | Ty::Option(elem)
        | Ty::ThreadHandle(elem)
        | Ty::Spsc(_, elem, _) => visible(elem),
        Ty::TypeParam(_)
        | Ty::Prim(_)
        | Ty::Unit
        | Ty::Never
        | Ty::Cap(_)
        | Ty::Atomic(_)
        | Ty::ProcHandle(..)
        | Ty::NetHandle(..)
        | Ty::FileHandle(_)
        | Ty::MmapRo(_)
        | Ty::WasiFd(_)
        | Ty::MmioRegion
        | Ty::Arena { .. }
        | Ty::RootCap
        | Ty::Error => true,
    }
}
