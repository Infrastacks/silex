use crate::Res;
use silex_ast::{FloatPrim, IntPrim, ParamMode, PrimType};
use silex_typeck::{
    TypedProgram,
    types::{EnumId, Ty},
};
use std::{collections::BTreeSet, fmt::Write};

fn integer(i: IntPrim) -> &'static str {
    match i {
        IntPrim::U8 => "uint8_t",
        IntPrim::U16 => "uint16_t",
        IntPrim::U32 => "uint32_t",
        IntPrim::U64 => "uint64_t",
        IntPrim::I8 => "int8_t",
        IntPrim::I16 => "int16_t",
        IntPrim::I32 => "int32_t",
        IntPrim::I64 => "int64_t",
        IntPrim::Isize => "intptr_t",
        IntPrim::Usize => "size_t",
    }
}
fn identifier(name: &str) -> Res<()> {
    const KEYWORDS: &str = "
        alignas alignof and and_eq asm auto bitand bitor bool break case catch char
        char8_t char16_t char32_t class compl concept const consteval constexpr constinit
        const_cast continue co_await co_return co_yield decltype default delete do double
        dynamic_cast else enum explicit export extern false float for friend goto if
        inline int long mutable namespace new noexcept not not_eq nullptr operator or
        or_eq private protected public register reinterpret_cast requires restrict
        return short signed sizeof static static_assert static_cast struct switch
        template this thread_local throw true try typedef typeid typename union
        unsigned using virtual void volatile wchar_t while xor xor_eq";
    if name.contains("__")
        || name
            .strip_prefix('_')
            .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_uppercase()))
        || KEYWORDS.split_ascii_whitespace().any(|k| k == name)
    {
        return Err(format!("reserved C/C++ identifier: {name}").into());
    }
    Ok(())
}

fn c_name(name: &str) -> String {
    let Some((shape, source)) = name
        .strip_prefix("silex_const_")
        .and_then(|s| s.split_once('_'))
    else {
        return name.to_owned();
    };
    let mut result = format!("silex_const_{shape}_");
    for byte in source.bytes() {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

struct Header<'a> {
    p: &'a TypedProgram,
    defs: String,
    seen_structs: BTreeSet<String>,
    seen_enums: BTreeSet<EnumId>,
    globals: BTreeSet<String>,
    macros: BTreeSet<String>,
    fields: BTreeSet<String>,
}
impl Header<'_> {
    fn global(&mut self, name: &str) -> Res<()> {
        identifier(name)?;
        if !self.globals.insert(name.to_owned()) {
            return Err(format!("duplicate C identifier: {name}").into());
        }
        Ok(())
    }
    fn ty(&mut self, t: &Ty) -> Res<String> {
        Ok(match t {
            Ty::Unit => "void".into(),
            Ty::Prim(PrimType::Float(FloatPrim::Bf16)) => "uint16_t".into(),
            Ty::Prim(PrimType::Bool) => "bool".into(),
            Ty::Prim(PrimType::Int(i)) => integer(*i).into(),
            Ty::Enum { id, .. } => {
                let d = &self.p.enums[id.0 as usize];
                let name = c_name(&d.name);
                if self.seen_enums.insert(*id) {
                    self.global(&name)?;
                    writeln!(
                        self.defs,
                        "typedef {} {};",
                        integer(d.repr_int.ok_or("missing enum representation")?),
                        name
                    )?;
                    for (index, v) in d.variants.iter().enumerate() {
                        identifier(&v.name)?;
                        let symbol = format!("{}_{}", name, v.name);
                        self.global(&symbol)?;
                        self.macros.insert(symbol.clone());
                        writeln!(self.defs, "#define {symbol} (({name}){index})")?;
                    }
                }
                name
            }
            Ty::Struct { id, args } => {
                let d = &self.p.structs[id.0 as usize];
                let mut name = c_name(&d.name);
                for arg in args {
                    let spelling = arg.display_name(&self.p.structs, &self.p.enums);
                    write!(name, "_{}", spelling.len())?;
                    for byte in spelling.bytes() {
                        write!(name, "{byte:02x}")?;
                    }
                }
                if self.seen_structs.insert(name.clone()) {
                    self.global(&name)?;
                    let mut body = String::new();
                    for (field_index, f) in d.fields.iter().enumerate() {
                        identifier(&f.name)?;
                        self.fields.insert(f.name.clone());
                        let ty = f.ty.ty.substitute(args);
                        let (base, suffix) = match &ty {
                            Ty::Array { elem, len } => (self.ty(elem)?, format!("[{len}]")),
                            _ => (self.ty(&ty)?, String::new()),
                        };
                        let alignment = if field_index == 0 {
                            if d.alignment.is_some() {
                                let n = silex_typeck::layout::layout(self.p, t)?.align;
                                format!("_Alignas({n}) ")
                            } else {
                                String::new()
                            }
                        } else {
                            String::new()
                        };
                        writeln!(body, "    {alignment}{base} {}{suffix};", f.name)?;
                    }
                    writeln!(self.defs, "typedef struct {name} {{\n{body}}} {name};")?;
                }
                name
            }
            _ => return Err("invalid C type".into()),
        })
    }
}
fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => write!(out, "\\u{:04x}", u32::from(c)).unwrap(),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}
fn header_guard(name: &str) -> String {
    let guard: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("SILEX_{guard}_H")
        .split('_')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("_")
}

pub fn render(p: &TypedProgram, name: &str) -> Res<(String, String)> {
    let guard = header_guard(name);
    let mut h = Header {
        p,
        defs: String::new(),
        seen_structs: BTreeSet::new(),
        seen_enums: BTreeSet::new(),
        globals: [
            "size_t",
            "intptr_t",
            "uintptr_t",
            "intmax_t",
            "uintmax_t",
            "ptrdiff_t",
            "max_align_t",
            "wchar_t",
            "uint8_t",
            "uint16_t",
            "uint32_t",
            "uint64_t",
            "int8_t",
            "int16_t",
            "int32_t",
            "int64_t",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        macros: BTreeSet::from([guard.clone()]),
        fields: BTreeSet::new(),
    };
    for bits in [8, 16, 32, 64] {
        for prefix in ["int_fast", "uint_fast", "int_least", "uint_least"] {
            h.globals.insert(format!("{prefix}{bits}_t"));
        }
    }
    h.global(&guard)?;
    let mut prototypes = String::new();
    let mut entries = vec![];
    let mut details = std::collections::BTreeMap::new();
    let mut record = |policy: &silex_ast::CapPolicy| {
        use silex_ast::CapPolicy;

        let name = policy.as_str();
        let fields = match policy {
            CapPolicy::NetListen(host) => {
                format!(r#""kind": "Net", "listen": {}"#, quote(host))
            }
            CapPolicy::NetAllowHost(host) => {
                format!(r#""kind": "Net", "host": {}"#, quote(host))
            }
            CapPolicy::Fs { mode, root } => format!(
                r#""kind": "Fs", "mode": "{mode:?}", "root": {}"#,
                quote(root)
            ),
            _ => format!(r#""kind": {}"#, quote(&name)),
        };
        details.insert(name.clone(), fields);
        name
    };
    // A dependency has no C exports. Preserve its effects in the existing
    // policy dictionary, including instances compiled only in a consumer.
    if p.has_dependencies() {
        for policy in &p.policy.capabilities {
            record(policy);
        }
        for f in &p.mono_fns {
            f.body.visit(&mut |e| {
                if let Ty::Cap(k) = e.ty.ty {
                    record(p.policies.resolve(k));
                }
            });
            for local in &f.locals {
                if let Ty::Cap(k) = local.ty.ty {
                    record(p.policies.resolve(k));
                }
            }
        }
    }
    let mut exports: Vec<_> = p.mono_fns.iter().filter(|f| f.is_export_c).collect();
    exports.sort_by_key(|f| &f.name);
    for f in exports {
        h.global(&f.name)?;
        let mut params = vec![];
        let mut caps = BTreeSet::new();
        for id in &f.params {
            let a = &f.locals[id.0 as usize];
            let mutable = a.param_mode == Some(ParamMode::Inout);
            let qualifier = if mutable { "" } else { "const " };
            match &a.ty.ty {
                Ty::RootCap if p.test_exports.iter().any(|(_, name)| name == &f.name) => {}
                Ty::Cap(k) => {
                    caps.insert(record(p.policies.resolve(*k)));
                }
                Ty::Slice(e) | Ty::MutSlice(e) => {
                    params.push(format!("{qualifier}{} *", h.ty(e)?));
                    params.push("size_t".into());
                }
                t if mutable || matches!(t, Ty::Struct { .. }) => {
                    params.push(format!("{qualifier}{} *", h.ty(t)?));
                }
                t => params.push(h.ty(t)?),
            }
        }
        if params.is_empty() {
            params.push("void".into());
        }
        let caps: Vec<_> = caps.into_iter().collect();
        if !caps.is_empty() {
            writeln!(
                prototypes,
                "/* cap: {} */",
                caps.join(", ").replace("*/", "* /")
            )?;
        }
        writeln!(
            prototypes,
            "{} {}({});",
            h.ty(&f.ret.ty)?,
            f.name,
            params.join(", ")
        )?;
        let json_caps = caps
            .iter()
            .map(|cap| quote(cap))
            .collect::<Vec<_>>()
            .join(", ");
        entries.push(format!("    {}: [{json_caps}]", quote(&f.name)));
    }
    let gpu_caps: BTreeSet<_> = p
        .gpu_capabilities()
        .into_iter()
        .map(|k| k.as_str())
        .collect();
    let policies = details
        .into_iter()
        .map(|(name, fields)| format!("    {}: {{{fields}}}", quote(&name)))
        .collect::<Vec<_>>()
        .join(",\n");
    let audit = if gpu_caps.is_empty() {
        String::new()
    } else {
        format!(
            "  \"gpu_capabilities\": {:?},\n",
            gpu_caps.into_iter().collect::<Vec<_>>()
        )
    };
    if let Some(name) = h.fields.intersection(&h.macros).next() {
        return Err(format!("C macro conflicts with field: {name}").into());
    }
    Ok((
        format!(
            "#ifndef {guard}\n#define {guard}\n#include <stddef.h>\n#include <stdint.h>\n#include <stdbool.h>\n{}\n#ifdef __cplusplus\nextern \"C\" {{\n#endif\n{prototypes}#ifdef __cplusplus\n}}\n#endif\n#endif\n",
            h.defs
        ),
        format!(
            "{{\n  \"schema_version\": 1,\n  \"module\": {},\n{audit}  \"policies\": {{\n{policies}\n  }},\n  \"exports\": {{\n{}\n  }}\n}}\n",
            quote(name),
            entries.join(",\n")
        ),
    ))
}

fn strip_module_header<'a>(header: &'a str, seen_lines: &mut BTreeSet<String>) -> Vec<&'a str> {
    let lines: Vec<&str> = header.lines().collect();
    let mut start = 0;
    let mut end = lines.len();

    // Strip outer include guard pair (#ifndef X / #define X ... #endif).
    if lines.len() >= 3
        && let Some(guard_name) = lines[0].trim().strip_prefix("#ifndef ")
        && lines[1].trim() == format!("#define {}", guard_name.trim())
        && let Some(last_non_empty) = lines.iter().rposition(|l| !l.trim().is_empty())
        && lines[last_non_empty].trim() == "#endif"
    {
        start = 2;
        end = last_non_empty;
    }

    let mut out = Vec::new();
    let mut in_cpp_guard = false;
    let slice = &lines[start..end];
    let mut idx = 0;
    while idx < slice.len() {
        let line = slice[idx];
        let trimmed = line.trim();
        idx += 1;
        if trimmed.is_empty() {
            continue;
        }
        if matches!(
            trimmed,
            "#include <stddef.h>" | "#include <stdint.h>" | "#include <stdbool.h>"
        ) {
            continue;
        }
        if trimmed == "#ifdef __cplusplus" {
            in_cpp_guard = true;
            continue;
        }
        if in_cpp_guard {
            if trimmed == "#endif" {
                in_cpp_guard = false;
            }
            continue;
        }
        // Deduplicate identical multi-line `typedef struct ... { ... } Name;` blocks across modules.
        if trimmed.starts_with("typedef struct ") && trimmed.ends_with('{') {
            let mut block_lines = vec![line];
            let mut block_key = String::from(trimmed);
            while idx < slice.len() {
                let next = slice[idx];
                idx += 1;
                block_lines.push(next);
                block_key.push('\n');
                block_key.push_str(next.trim());
                if next.trim().starts_with('}') && next.trim().ends_with(';') {
                    break;
                }
            }
            if seen_lines.insert(block_key) {
                out.extend(block_lines);
            }
            continue;
        }
        // Deduplicate identical single-line typedefs and #define lines across modules.
        let is_single_line_typedef =
            trimmed.starts_with("typedef ") && trimmed.ends_with(';') && !trimmed.contains('{');
        let is_define = trimmed.starts_with("#define ");
        if (is_single_line_typedef || is_define) && !seen_lines.insert(trimmed.to_owned()) {
            continue;
        }
        out.push(line);
    }
    out
}

/// Merge multiple module C99 headers into a single guarded header.
pub fn merge_headers(package_name: &str, module_headers: &[(String, String)]) -> String {
    let guard = header_guard(package_name);
    let mut sorted: Vec<_> = module_headers.iter().collect();
    sorted.sort_by(|(a, _), (b, _)| a.cmp(b));

    let mut out = String::new();
    writeln!(out, "#ifndef {guard}").unwrap();
    writeln!(out, "#define {guard}").unwrap();
    writeln!(out, "#include <stddef.h>").unwrap();
    writeln!(out, "#include <stdint.h>").unwrap();
    writeln!(out, "#include <stdbool.h>").unwrap();
    writeln!(out, "#ifdef __cplusplus").unwrap();
    writeln!(out, "extern \"C\" {{").unwrap();
    writeln!(out, "#endif").unwrap();

    let mut seen_lines = BTreeSet::new();
    for (mod_name, header) in sorted {
        let body = strip_module_header(header, &mut seen_lines);
        if body.is_empty() {
            continue;
        }
        writeln!(out, "/* module: {mod_name} */").unwrap();
        for line in body {
            writeln!(out, "{line}").unwrap();
        }
    }

    writeln!(out, "#ifdef __cplusplus").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out, "#endif").unwrap();
    writeln!(out, "#endif").unwrap();
    out
}

/// Merge multiple module capability manifests into a deterministic package manifest JSON.
pub fn merge_caps_json(package_name: &str, module_caps: &[(String, String)]) -> String {
    let mut sorted: Vec<_> = module_caps.iter().collect();
    sorted.sort_by(|(a, _), (b, _)| a.cmp(b));

    let mut entries = Vec::with_capacity(sorted.len());
    for (mod_name, raw_json) in sorted {
        let trimmed = raw_json.trim();
        let manifest = if trimmed.is_empty() {
            "null".to_owned()
        } else {
            let mut indented = String::new();
            for (idx, line) in trimmed.lines().enumerate() {
                if idx > 0 {
                    indented.push('\n');
                    indented.push_str("      ");
                }
                indented.push_str(line);
            }
            indented
        };
        entries.push(format!(
            "    {{\n      \"name\": {},\n      \"manifest\": {manifest}\n    }}",
            quote(mod_name)
        ));
    }

    format!(
        "{{\n  \"schema_version\": 1,\n  \"package\": {},\n  \"modules\": [\n{}\n  ]\n}}\n",
        quote(package_name),
        entries.join(",\n")
    )
}
