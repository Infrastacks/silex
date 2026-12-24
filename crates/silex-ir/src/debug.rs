//! Source types survive ABI expansion (a slice, for example, has two arguments).
//! Indices refer to the function's type table, including recursive view types.
use crate::{Res, Value, layout};
use silex_ast::{IntPrim, PrimType};
use silex_typeck::{TypedProgram, hir::MonoFn, types::Ty};
use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
pub struct FunctionDebug {
    pub types: Vec<DebugType>,
    pub result: Option<usize>,
    pub variables: Vec<DebugVariable>,
}
#[derive(Clone, Debug)]
pub struct DebugVariable {
    pub name: String,
    pub span: silex_diag::Span,
    pub ty: usize,
    pub arg: Option<usize>,
    pub address: Value,
    pub immutable_scalar: bool,
}
#[derive(Clone, Debug)]
pub struct DebugType {
    pub name: String,
    pub bytes: u64,
    pub kind: DebugKind,
}
#[derive(Clone, Debug)]
pub enum DebugKind {
    Boolean,
    Signed,
    Unsigned,
    Pointer(usize),
    Array(usize, u64),
    Enum(Vec<String>),
    // Name, type index and byte offset. Tagged payloads overlap.
    Record(Vec<(String, usize, u64)>),
}
struct Types<'a> {
    p: &'a TypedProgram,
    seen: HashMap<Ty, usize>,
    nodes: Vec<DebugType>,
}
impl Types<'_> {
    fn insert(&mut self, name: String, bytes: u64, kind: DebugKind) -> usize {
        let id = self.nodes.len();
        self.nodes.push(DebugType { name, bytes, kind });
        id
    }
    fn get(&mut self, t: &Ty, depth: u32) -> Res<usize> {
        // Views can cross an otherwise terminal layout boundary.
        if depth > 128 {
            return Err("excessively deep debug type".into());
        }
        if let Some(&id) = self.seen.get(t) {
            return Ok(id);
        }
        let p = self.p;
        let l = layout(p, t)?;
        let id = self.insert(
            t.display_name(&p.structs, &p.enums),
            l.size,
            DebugKind::Record(vec![]),
        );
        self.seen.insert(t.clone(), id);
        let mut fields = vec![];
        let kind = match t {
            Ty::Prim(PrimType::Bool) => DebugKind::Boolean,
            Ty::Prim(_) if t.is_signed_int() => DebugKind::Signed,
            Ty::Prim(_) => DebugKind::Unsigned,
            Ty::Array { elem, len } if *len > 0 => {
                DebugKind::Array(self.get(elem, depth + 1)?, *len)
            }
            Ty::Slice(elem) | Ty::MutSlice(elem) => {
                let word = u64::from(p.target_layout.pointer_bytes);
                let base = self.get(elem, depth + 1)?;
                let ptr = self.insert("data".into(), word, DebugKind::Pointer(base));
                let len = self.get(&Ty::Prim(PrimType::Int(IntPrim::Usize)), depth + 1)?;
                DebugKind::Record(vec![("data".into(), ptr, 0), ("len".into(), len, word)])
            }
            Ty::Struct { id, args } => {
                for (field, off) in p.structs[id.0 as usize].fields.iter().zip(l.fields) {
                    fields.push((
                        field.name.clone(),
                        self.get(&field.ty.ty.substitute(args), depth + 1)?,
                        off,
                    ));
                }
                DebugKind::Record(fields)
            }
            Ty::Enum { id, .. } if l.scalar.is_some() => DebugKind::Enum(
                p.enums[id.0 as usize]
                    .variants
                    .iter()
                    .map(|v| v.name.clone())
                    .collect(),
            ),
            Ty::Enum { .. } | Ty::Option(_) | Ty::Result { .. } => {
                let variants: Vec<(String, Vec<Ty>)> = match t {
                    Ty::Enum { id, args } => p.enums[id.0 as usize]
                        .variants
                        .iter()
                        .map(|v| {
                            (
                                v.name.clone(),
                                v.fields.iter().map(|t| t.substitute(args)).collect(),
                            )
                        })
                        .collect(),
                    Ty::Option(x) => {
                        vec![("Some".into(), vec![*x.clone()]), ("None".into(), vec![])]
                    }
                    Ty::Result { ok, err } => vec![
                        ("Ok".into(), vec![*ok.clone()]),
                        ("Err".into(), vec![*err.clone()]),
                    ],
                    _ => return Err("invalid variant layout".into()),
                };
                let tag = self.insert(
                    "tag".into(),
                    u64::from(l.tag.ok_or("missing tag")?.bytes()),
                    DebugKind::Enum(variants.iter().map(|v| v.0.clone()).collect()),
                );
                fields.push(("tag".into(), tag, 0));
                for ((name, types), offsets) in variants.into_iter().zip(l.variants) {
                    for (n, (ty, off)) in types.iter().zip(offsets).enumerate() {
                        fields.push((format!("{name}.{n}"), self.get(ty, depth + 1)?, off));
                    }
                }
                DebugKind::Record(fields)
            }
            _ => DebugKind::Record(fields),
        };
        self.nodes[id].kind = kind;
        Ok(id)
    }
}
pub(crate) fn describe(p: &TypedProgram, f: &MonoFn, addresses: &[Value]) -> Res<FunctionDebug> {
    let mut types = Types {
        p,
        seen: HashMap::new(),
        nodes: vec![],
    };
    let result = if matches!(f.ret.ty, Ty::Unit | Ty::Never) {
        None
    } else {
        Some(types.get(&f.ret.ty, 0)?)
    };
    let mut variables = vec![];
    let mut arg = 0;
    for (local, &address) in f.locals.iter().zip(addresses) {
        let ty = types.get(&local.ty.ty, 0)?;
        if types.nodes[ty].bytes == 0 {
            continue;
        }
        variables.push(DebugVariable {
            name: local.name.clone(),
            span: local.span,
            ty,
            arg: local.param_mode.map(|_| {
                arg += 1;
                arg
            }),
            address,
            immutable_scalar: !local.is_mut
                && matches!(
                    types.nodes[ty].kind,
                    DebugKind::Boolean | DebugKind::Signed | DebugKind::Unsigned
                ),
        });
    }
    Ok(FunctionDebug {
        types: types.nodes,
        result,
        variables,
    })
}
pub fn debug_path(path: &str) -> Result<Option<String>, String> {
    if path.contains(['\0', '\\', ':']) {
        return Err("non-portable debug source path".into());
    }
    let mut name = path.to_owned();
    if let Some(core) = name
        .strip_prefix("<core.")
        .and_then(|s| s.strip_suffix('>'))
    {
        name = format!("core/{core}.sx");
    }
    if !std::path::Path::new(&name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("sx"))
        && name != "<input>"
    {
        return Ok(None);
    }
    if std::path::Path::new(&name)
        .components()
        .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err("non-portable debug source path".into());
    }
    Ok(Some(name))
}
