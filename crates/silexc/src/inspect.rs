//! Keep source declarations alongside checked instances. Const expansion removes
//! templates, and imported functions can occur in several lowering units.
use super::{DiagBag, Diagnostic, ErrorCode, Module, SourceMap, Span, TypedProgram};
use silex_ast::TopItem;
use silex_diag::{FileId, json::JsonWriter as W};
use silex_typeck::types::{CapPolicyInterner, Ty, TypeEnv};
use std::collections::{BTreeMap, BTreeSet, HashSet};

#[derive(Default)]
pub struct InspectInfo {
    owners: BTreeMap<FileId, String>,
    modules: Vec<W>,
    traits: Vec<W>,
    impls: Vec<W>,
    types: Vec<W>,
    functions: Vec<W>,
    extern_functions: Vec<W>,
}
fn row(name: &str, module: &str) -> W {
    let mut w = W::new();
    w.begin_object();
    w.field_str("name", name);
    w.field_str("module", module);
    w
}
fn strings(w: &mut W, key: &str, values: impl IntoIterator<Item = impl AsRef<str>>) {
    w.key(key);
    w.begin_array();
    for value in values {
        w.str_val(value.as_ref());
    }
    w.end_array();
}
fn named(name: &str, args: Vec<String>) -> (&str, Vec<String>) {
    if let Some(mut rest) = name.strip_prefix("$method") {
        let mut types = args.into_iter();
        let mut args = Vec::new();
        while !rest.starts_with('$') {
            if let Some(next) = rest.strip_prefix('t') {
                args.push(types.next().unwrap_or_default());
                rest = next;
            } else if let Some((len, tail)) = rest.split_once(':')
                && let Ok(len) = len.parse::<usize>()
                && let Some((number, next)) = tail.split_at_checked(len)
            {
                args.push(number.to_owned());
                rest = next;
            } else {
                break;
            }
        }
        return named(rest, args);
    }
    if (name.starts_with("$impl") || name.starts_with("$default"))
        && let Some((_, method)) = name.rsplit_once('$')
    {
        return named(method, args);
    }
    let Some((shape, base)) = name
        .strip_prefix("silex_const_")
        .and_then(|s| s.split_once('_'))
    else {
        return (name, args);
    };
    let mut types = args.into_iter();
    (
        base,
        shape
            .split('x')
            .map(|slot| {
                slot.strip_prefix('n')
                    .map_or_else(|| types.next().unwrap_or_default(), str::to_owned)
            })
            .collect(),
    )
}

fn display(p: &TypedProgram, t: &Ty) -> String {
    let show = |t: &Ty| display(p, t);
    let (name, args) = match t {
        Ty::Cap(id) => return format!("cap {}", p.policies.resolve(*id).as_str()),
        Ty::Array { elem, len } => return format!("[{}; {len}]", show(elem)),
        Ty::Slice(a) => return format!("Slice[{}]", show(a)),
        Ty::MutSlice(a) => return format!("MutSlice[{}]", show(a)),
        Ty::Option(a) => return format!("Option[{}]", show(a)),
        Ty::Result { ok, err } => return format!("Result[{}, {}]", show(ok), show(err)),
        Ty::Struct { id, args } => (&p.structs[id.0 as usize].name, args),
        Ty::Enum { id, args } => (&p.enums[id.0 as usize].name, args),
        _ => return t.display_name(&p.structs, &p.enums),
    };
    let (name, args) = named(name, args.iter().map(show).collect());
    if name.starts_with("$tuple") {
        format!("({})", args.join(", "))
    } else if args.is_empty() {
        name.into()
    } else {
        format!("{name}[{}]", args.join(", "))
    }
}
fn capabilities(
    env: &TypeEnv<'_>,
    policies: &CapPolicyInterner,
    params: impl Iterator<Item = Ty>,
) -> BTreeSet<String> {
    let mut work: Vec<_> = params.collect();
    let mut caps = BTreeSet::new();
    let mut seen = HashSet::new();
    while let Some(t) = work.pop() {
        if !seen.insert(t.clone()) {
            continue;
        }
        match t {
            Ty::RootCap => {
                caps.insert("RootCap".to_owned());
            }
            Ty::Cap(k) => {
                caps.insert(policies.resolve(k).as_str());
            }
            Ty::Option(t)
            | Ty::Slice(t)
            | Ty::MutSlice(t)
            | Ty::Array { elem: t, .. }
            | Ty::ProjectedArray { elem: t, .. } => work.push(*t),
            Ty::Result { ok, err } => work.extend([*ok, *err]),
            Ty::Struct { id, args } => work.extend(
                env.structs[id.0 as usize]
                    .fields
                    .iter()
                    .map(|f| f.ty.ty.substitute(&args)),
            ),
            Ty::Enum { id, args } => work.extend(
                env.enums[id.0 as usize]
                    .variants
                    .iter()
                    .flat_map(|v| &v.fields)
                    .map(|f| f.substitute(&args)),
            ),
            _ => (),
        }
    }
    caps
}

#[test]
fn nested_capability() {
    // The source checker currently forbids wrapping a capability.
    let mut policies = CapPolicyInterner::default();
    let cap = Ty::Cap(policies.intern(&silex_ast::CapKind::Net));
    assert_eq!(
        capabilities(
            &TypeEnv::new(&[], &[]),
            &policies,
            std::iter::once(Ty::Option(Box::new(cap)))
        ),
        BTreeSet::from(["Net".to_owned()])
    );
}

fn flags(w: &mut W, kind: &str, linear: bool, scoped: bool, repr: bool, align: Option<u64>) {
    w.field_str("kind", kind);
    w.field_bool("is_linear", linear);
    w.field_bool("is_scoped", scoped);
    w.field_bool("repr_c", repr);
    w.key("explicit_align");
    if let Some(a) = align {
        w.u64_val(a);
    } else {
        w.null_val();
    }
}
impl InspectInfo {
    pub fn capture<'a>(
        modules: impl Iterator<Item = &'a Module>,
        programs: &[TypedProgram],
        s: &SourceMap,
    ) -> Self {
        let mut info = Self::default();
        // Resolve each declaration once, even when several programs import it.
        // Unused const templates are removed before resolution.
        let declarations: HashSet<_> = programs
            .iter()
            .flat_map(|p| p.declarations.iter().copied())
            .collect();
        let declared = |span: Span, params: &[silex_ast::GenericParam]| {
            declarations.contains(&span) || params.iter().any(|p| p.is_const)
        };
        let text = |span: Span| {
            s.get(span.file)
                .and_then(|f| f.content.get(span.start as usize..span.end as usize))
                .unwrap_or("")
        };
        for m in modules {
            let module = m
                .path
                .iter()
                .map(|i| i.name.as_str())
                .collect::<Vec<_>>()
                .join(".");
            info.owners.insert(m.span.file, module.clone());
            let path = &s.get(m.span.file).unwrap().path;
            let package = if silex_ast::is_embedded_module(&module) {
                "core"
            } else if programs
                .first()
                .and_then(|p| p.package_policies.get(&silex_typeck::PackageId::Root))
                .and_then(|policy| policy.source_owner(path))
                == Some(m.path[0].name.as_str())
            {
                &m.path[0].name
            } else {
                "root"
            };
            let mut w = W::new();
            w.begin_object();
            w.field_str("name", &module);
            w.field_str("package", package);
            if package == "core" {
                w.field_str(
                    "path",
                    &super::admission::normalize(std::path::Path::new(path), None),
                );
            } else {
                w.field_str("path", path);
            }
            w.end_object();
            info.modules.push(w);
            for item in &m.items {
                let mut w = match item {
                    TopItem::Trait(t) if declared(t.span, &t.type_params) => {
                        let mut w = row(&t.name.name, &module);
                        w.field_bool("is_pub", t.is_pub);
                        strings(&mut w, "type_params", t.type_params.iter().map(|i| &i.name));
                        strings(
                            &mut w,
                            "assoc_consts",
                            t.consts
                                .iter()
                                .map(|i| &i.name.name)
                                .collect::<BTreeSet<_>>(),
                        );
                        strings(
                            &mut w,
                            "methods",
                            t.methods
                                .iter()
                                .map(|i| &i.name.name)
                                .collect::<BTreeSet<_>>(),
                        );
                        if t.methods.iter().any(|m| !m.type_params.is_empty()) {
                            w.key("method_generics");
                            w.begin_object();
                            for method in t.methods.iter().filter(|m| !m.type_params.is_empty()) {
                                w.key(&method.name.name);
                                w.begin_array();
                                for param in &method.type_params {
                                    w.begin_object();
                                    w.field_str("name", &param.name);
                                    if param.is_const {
                                        w.field_str("const_type", "usize");
                                    }
                                    w.key("bounds");
                                    w.begin_array();
                                    for b in &param.bounds {
                                        w.str_val(text(b.span));
                                    }
                                    w.end_array();
                                    w.end_object();
                                }
                                w.end_array();
                            }
                            w.end_object();
                        }
                        w.end_object();
                        info.traits.push(w);
                        continue;
                    }
                    TopItem::Impl(i) if declared(i.span, &i.type_params) => {
                        let mut w = W::new();
                        w.begin_object();
                        if let Some(r) = &i.trait_ref {
                            w.field_str("trait", text(r.span));
                        }
                        w.field_str("target_type", text(i.target.span));
                        w.field_str("module", &module);
                        strings(
                            &mut w,
                            "methods",
                            i.methods
                                .iter()
                                .map(|i| &i.name.name)
                                .collect::<BTreeSet<_>>(),
                        );
                        w.end_object();
                        info.impls.push(w);
                        continue;
                    }
                    TopItem::Struct(t)
                        if !t.type_params.is_empty() && !t.name.name.starts_with("$tuple") =>
                    {
                        let mut w = row(&t.name.name, &module);
                        flags(
                            &mut w,
                            "struct",
                            t.is_linear,
                            t.is_scoped,
                            t.is_repr_c,
                            t.alignment,
                        );
                        w
                    }
                    TopItem::Enum(t) if !t.type_params.is_empty() => {
                        let mut w = row(&t.name.name, &module);
                        flags(&mut w, "enum", t.is_linear, false, false, None);
                        w
                    }
                    _ => continue,
                };
                strings(&mut w, "type_args", std::iter::empty::<&str>());
                w.field_bool("is_generic_template", true);
                w.key("layout");
                w.null_val();
                w.end_object();
                info.types.push(w);
            }
        }
        info
    }

    fn collect_types(&mut self, p: &TypedProgram, d: &mut DiagBag) -> Option<()> {
        let mut work = vec![];
        for t in &p.structs {
            if t.type_params.is_empty() && !t.module_path.is_empty() {
                work.push(Ty::Struct {
                    id: t.id,
                    args: vec![],
                });
            }
        }
        for t in &p.enums {
            if t.type_params.is_empty() && !t.module_path.is_empty() {
                work.push(Ty::Enum {
                    id: t.id,
                    args: vec![],
                });
            }
        }
        work.extend(p.consts.iter().map(|c| c.ty.clone()));
        for f in &p.extern_fns {
            work.push(f.ret.ty.clone());
            work.extend(f.params.iter().map(|a| a.ty.ty.clone()));
        }
        for f in &p.mono_fns {
            work.push(f.ret.ty.clone());
            work.extend(f.type_args.iter().cloned());
            work.extend(f.locals.iter().map(|l| l.ty.ty.clone()));
            f.body.visit(&mut |e| work.push(e.ty.ty.clone()));
        }
        let mut seen = HashSet::new();
        while let Some(t) = work.pop() {
            if t.contains_type_param() || !seen.insert(t.clone()) {
                continue;
            }
            let (mut w, args, span) = match &t {
                Ty::Array { elem, .. }
                | Ty::Slice(elem)
                | Ty::MutSlice(elem)
                | Ty::Option(elem) => {
                    work.push((**elem).clone());
                    continue;
                }
                Ty::Result { ok, err } => {
                    work.extend([(**ok).clone(), (**err).clone()]);
                    continue;
                }
                Ty::Struct { id, args } => {
                    let def = &p.structs[id.0 as usize];
                    let (name, a) = named(&def.name, args.iter().map(|t| display(p, t)).collect());
                    let mut w = row(name, &def.module_path.join("."));
                    flags(
                        &mut w,
                        "struct",
                        def.is_linear,
                        def.is_scoped,
                        def.is_repr_c,
                        def.alignment,
                    );
                    work.extend(args.iter().cloned());
                    work.extend(def.fields.iter().map(|f| f.ty.ty.substitute(args)));
                    if def.name.starts_with("$tuple") {
                        continue;
                    }
                    (w, a, def.span)
                }
                Ty::Enum { id, args } => {
                    let def = &p.enums[id.0 as usize];
                    let (name, a) = named(&def.name, args.iter().map(|t| display(p, t)).collect());
                    let mut w = row(name, &def.module_path.join("."));
                    flags(&mut w, "enum", def.is_linear, false, false, None);
                    work.extend(args.iter().cloned());
                    work.extend(
                        def.variants
                            .iter()
                            .flat_map(|v| &v.fields)
                            .map(|f| f.substitute(args)),
                    );
                    (w, a, def.span)
                }
                _ => continue,
            };
            strings(&mut w, "type_args", args);
            w.field_bool("is_generic_template", false);
            let l = silex_typeck::layout::layout(p, &t)
                .map_err(|_| {
                    d.push(Diagnostic::error(
                        ErrorCode::E0603_CODEGEN_ERROR,
                        span,
                        "cannot compute type layout",
                    ));
                })
                .ok()?;
            w.key("layout");
            w.begin_object();
            w.field_u64("size", l.size);
            w.field_u64("align", l.align);
            match &t {
                Ty::Struct { id, args } => {
                    w.key("fields");
                    w.begin_array();
                    for (f, offset) in p.structs[id.0 as usize].fields.iter().zip(l.fields) {
                        w.begin_object();
                        w.field_str("name", &f.name);
                        w.field_str("type", &display(p, &f.ty.ty.substitute(args)));
                        w.field_u64("offset", offset);
                        w.end_object();
                    }
                    w.end_array();
                }
                Ty::Enum { id, args } => {
                    w.key("variants");
                    w.begin_array();
                    for (v, offsets) in p.enums[id.0 as usize].variants.iter().zip(
                        l.variants
                            .into_iter()
                            .chain(std::iter::repeat_with(Vec::new)),
                    ) {
                        w.begin_object();
                        w.field_str("name", &v.name);
                        w.key("fields");
                        w.begin_array();
                        for (field, offset) in v.fields.iter().zip(offsets) {
                            w.begin_object();
                            w.field_str("type", &display(p, &field.substitute(args)));
                            w.field_u64("offset", offset);
                            w.end_object();
                        }
                        w.end_array();
                        w.end_object();
                    }
                    w.end_array();
                }
                _ => unreachable!(),
            }
            w.end_object();
            w.end_object();
            self.types.push(w);
        }
        Some(())
    }

    pub fn render(
        mut self,
        profile: super::CpuProfile,
        proofs: &[silex_refine::RefinementProofs<'_>],
        d: &mut DiagBag,
    ) -> Option<String> {
        let target = proofs.first()?.program().target_layout;
        for proof in proofs {
            let p = proof.program();
            self.collect_types(p, d)?;
            let ir = silex_ir::lower_checked(p, Some(proof), d)?;
            let report = silex_ir::compute_stack_report(&ir);
            let env = TypeEnv::new(&p.structs, &p.enums);
            for f in &p.extern_fns {
                let module = self
                    .owners
                    .get(&f.span.file)
                    .cloned()
                    .unwrap_or_else(|| p.module_path.join("."));
                let mut w = row(&f.name, &module);
                w.key("params");
                w.begin_array();
                for a in &f.params {
                    w.begin_object();
                    w.field_str("name", &a.name);
                    w.field_str("mode", a.mode.as_str());
                    w.field_str("type", &display(p, &a.ty.ty));
                    w.field_str("space", a.ty.space.as_str());
                    w.end_object();
                }
                w.end_array();
                w.field_str("return_type", &display(p, &f.ret.ty));
                w.field_str("return_space", f.ret.space.as_str());
                let caps = p
                    .policy
                    .ffi_imports
                    .iter()
                    .filter(|i| i.symbol == f.name)
                    .flat_map(|i| &i.caps)
                    .map(silex_ast::CapKind::as_str)
                    .collect::<BTreeSet<_>>();
                strings(&mut w, "capabilities", caps);
                w.end_object();
                self.extern_functions.push(w);
            }
            for (f, stack) in p.mono_fns.iter().zip(&report[p.extern_fns.len()..]) {
                let (name, args) =
                    named(&f.name, f.type_args.iter().map(|t| display(p, t)).collect());
                let mut w = row(
                    name,
                    &self
                        .owners
                        .get(&f.span.file)
                        .cloned()
                        .unwrap_or_else(|| p.module_path.join(".")),
                );
                w.field_bool("is_pub", f.is_pub);
                w.field_bool("is_kernel", f.is_kernel);
                if proof.recursion_descent_proven(f.id) {
                    w.field_bool("recursion_descent_proven", true);
                }
                let ranges = proof.forall_proofs(f.id);
                if !ranges.is_empty() {
                    w.key("forall_proofs");
                    w.begin_array();
                    for record in ranges {
                        w.begin_object();
                        w.field_u64("start", record.span.start.into());
                        w.field_u64("end", record.span.end.into());
                        w.field_str("kind", record.kind);
                        w.field_str("predicate", &record.predicate);
                        w.end_object();
                    }
                    w.end_array();
                }
                let loops = proof.loop_proofs(f.id);
                if !loops.is_empty() {
                    w.key("loop_proofs");
                    w.begin_array();
                    for record in loops {
                        w.begin_object();
                        w.field_u64("start", record.span.start.into());
                        w.field_u64("end", record.span.end.into());
                        w.field_str(
                            "kind",
                            match record.kind {
                                silex_refine::LoopProofKind::BoundedRange => "bounded_range",
                                silex_refine::LoopProofKind::DescentProven => "descent_proven",
                            },
                        );
                        w.end_object();
                    }
                    w.end_array();
                }
                w.field_bool("is_export_c", f.is_export_c);
                strings(&mut w, "type_args", args);
                let caps = capabilities(
                    &env,
                    &p.policies,
                    f.params
                        .iter()
                        .map(|id| f.locals[id.0 as usize].ty.ty.clone()),
                );
                w.key("params");
                w.begin_array();
                for id in &f.params {
                    let a = &f.locals[id.0 as usize];
                    w.begin_object();
                    w.field_str("name", &a.name);
                    w.field_str("mode", a.param_mode.unwrap().as_str());
                    w.field_str("type", &display(p, &a.ty.ty));
                    w.field_str("space", a.ty.space.as_str());
                    w.end_object();
                }
                w.end_array();
                w.field_str("return_type", &display(p, &f.ret.ty));
                w.field_str("return_space", f.ret.space.as_str());
                strings(&mut w, "capabilities", caps);
                for (key, value) in [
                    ("frame_bytes", stack.frame_bytes),
                    ("max_call_chain_bytes", stack.max_call_chain_bytes),
                ] {
                    w.key(key);
                    if let Some(n) = value {
                        w.u64_val(n);
                    } else {
                        w.null_val();
                    }
                }
                w.end_object();
                self.functions.push(w);
            }
        }
        let mut w = W::new();
        w.begin_object();
        w.field_u64("schema_version", 1);
        w.field_str("compiler_version", silex_diag::COMPILER_VERSION);
        w.field_str("cpu_profile", profile.name());
        w.key("target");
        w.begin_object();
        w.field_str("triple", target.triple);
        w.field_u64("pointer_bytes", target.pointer_bytes.into());
        w.field_u64("pointer_align", target.pointer_align.into());
        w.field_str("endian", "little");
        w.end_object();
        for (key, records) in [
            ("modules", self.modules),
            ("traits", self.traits),
            ("impls", self.impls),
            ("types", self.types),
            ("functions", self.functions),
            ("extern_functions", self.extern_functions),
        ] {
            w.key(key);
            w.sorted_array(records, true);
        }
        w.end_object();
        Some(w.finish())
    }
}
