//! Attach locations after instruction expansion. One SSA instruction can emit
//! several LLVM lines, including branches, labels and calls to runtime helpers.
use silex_diag::{FileId, SourceMap, Span};
use silex_ir::IrProgram;
use std::{collections::BTreeMap, fmt::Write};

#[derive(Default)]
struct Metadata {
    nodes: Vec<String>,
    flags: Vec<String>,
}
impl Metadata {
    fn add(&mut self, node: String) -> usize {
        let id = self.nodes.len();
        self.nodes.push(node);
        id
    }
    fn flag(&mut self, node: &str) {
        let id = self.add(node.into());
        self.flags.push(format!("!{id}"));
    }
    fn finish(self, text: &mut String) {
        if !self.flags.is_empty() {
            writeln!(text, "!llvm.module.flags = !{{{}}}", self.flags.join(", ")).unwrap();
        }
        for (id, node) in self.nodes.into_iter().enumerate() {
            writeln!(text, "!{id} = {node}").unwrap();
        }
    }
}

impl Metadata {
    fn list(&mut self, items: &[String]) -> usize {
        self.add(format!("!{{{}}}", items.join(", ")))
    }
    fn signature(&mut self, d: &silex_ir::FunctionDebug) -> Result<(usize, Vec<usize>), String> {
        use silex_ir::DebugKind::{Array, Boolean, Enum, Pointer, Record, Signed, Unsigned};
        let ids: Vec<_> = d.types.iter().map(|_| self.add(String::new())).collect();
        let id = |i: usize| ids.get(i).copied().ok_or("invalid debug type");
        let bits = |n: u64| n.checked_mul(8).ok_or("debug size overflow");
        for (t, &index) in d.types.iter().zip(&ids) {
            let name = escape(&t.name);
            let size = bits(t.bytes)?;
            self.nodes[index] = match &t.kind {
                Boolean | Signed | Unsigned => {
                    let encoding = match t.kind {
                        Boolean => "boolean",
                        Signed => "signed",
                        _ => "unsigned",
                    };
                    format!(
                        r#"!DIBasicType(name: "{name}", size: {size}, encoding: DW_ATE_{encoding})"#
                    )
                }
                Pointer(i) => format!(
                    "!DIDerivedType(tag: DW_TAG_pointer_type, baseType: !{}, size: {size})",
                    id(*i)?
                ),
                Array(i, n) => {
                    let range = self.add(format!("!DISubrange(count: {n})"));
                    let list = self.list(&[format!("!{range}")]);
                    format!(
                        "!DICompositeType(tag: DW_TAG_array_type, baseType: !{}, size: {size}, elements: !{list})",
                        id(*i)?
                    )
                }
                Enum(names) => {
                    let mut items = vec![];
                    for (n, name) in names.iter().enumerate() {
                        let e = self.add(format!(
                            r#"!DIEnumerator(name: "{}", value: {n}, isUnsigned: true)"#,
                            escape(name)
                        ));
                        items.push(format!("!{e}"));
                    }
                    let list = self.list(&items);
                    format!(
                        r#"!DICompositeType(tag: DW_TAG_enumeration_type, name: "{name}", size: {size}, elements: !{list})"#
                    )
                }
                Record(fields) => {
                    let mut items = vec![];
                    for (field, i, offset) in fields {
                        let base = id(*i)?;
                        let member = self.add(format!(
                            r#"!DIDerivedType(tag: DW_TAG_member, name: "{}", scope: !{index}, baseType: !{base}, size: {}, offset: {})"#,
                            escape(field), bits(d.types[*i].bytes)?, bits(*offset)?
                        ));
                        items.push(format!("!{member}"));
                    }
                    let list = self.list(&items);
                    format!(
                        r#"distinct !DICompositeType(tag: DW_TAG_structure_type, name: "{name}", size: {size}, elements: !{list})"#
                    )
                }
            };
        }
        let mut signature = vec![match d.result {
            None => "null".into(),
            Some(i) => format!("!{}", id(i)?),
        }];
        for v in &d.variables {
            if v.arg.is_some() {
                signature.push(format!("!{}", id(v.ty)?));
            }
        }
        let list = self.list(&signature);
        Ok((self.add(format!("!DISubroutineType(types: !{list})")), ids))
    }
}

fn escape(name: &str) -> String {
    let mut result = String::new();
    for b in name.bytes() {
        if b.is_ascii_graphic() && !matches!(b, b'"' | b'\\') {
            result.push(char::from(b));
        } else {
            write!(result, "\\{b:02X}").unwrap();
        }
    }
    result
}
pub(super) fn annotate(
    mut text: String,
    ir: &IrProgram,
    sources: Option<&SourceMap>,
    marks: BTreeMap<usize, Span>,
    stores: &BTreeMap<usize, (usize, silex_ir::Value)>,
    riscv: bool,
) -> Result<String, String> {
    let mut md = Metadata::default();
    if riscv {
        md.flag(r#"!{i32 1, !"target-abi", !"ilp32"}"#);
    }
    let Some(sources) = sources else {
        md.finish(&mut text);
        return Ok(text);
    };
    let mut files = BTreeMap::new();
    let mut entry = None;
    for id in (0..).map(FileId) {
        let Some(file) = sources.get(id) else { break };
        let Some(name) = silex_ir::debug_path(&file.path)? else {
            continue;
        };
        if ir.source_file.as_deref() == Some(file.path.as_str()) {
            entry = Some(id);
        }
        files.insert(
            id,
            md.add(format!(
                r#"!DIFile(filename: "{}", directory: "/silex")"#,
                escape(&name)
            )),
        );
    }
    let first = match ir.source_file.as_deref() {
        None | Some("") => files.keys().next().copied(),
        Some(_) => entry,
    }
    .ok_or("missing debug source")?;
    let file = files[&first];
    let cu = md.add(format!(
        r#"distinct !DICompileUnit(language: DW_LANG_C99, file: !{file}, producer: "silexc {}", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug)"#,
        env!("CARGO_PKG_VERSION")
    ));
    md.flag(r#"!{i32 2, !"Debug Info Version", i32 3}"#);
    md.flag(r#"!{i32 2, !"Dwarf Version", i32 4}"#);
    let mut values = BTreeMap::new();
    let mut declarations = String::new();
    let functions: BTreeMap<_, _> = ir.functions.iter().map(|f| (f.name.as_str(), f)).collect();
    let mut output = String::with_capacity(text.len());
    let mut offset = 0;
    let mut scope = None;
    let mut span = Span::new(first, 0, 0);
    let mut marks = marks.into_iter().peekable();
    let mut locations = BTreeMap::new();
    let mut scopes = BTreeMap::new();
    for line in text.split_inclusive('\n') {
        if line.starts_with("define ") {
            let name = line
                .split_once('@')
                .and_then(|(_, s)| s.split_once('('))
                .ok_or("missing LLVM definition name")?
                .0;
            let function = functions.get(name);
            span = function.map_or(Span::new(first, 0, 0), |f| f.span);
            let file = files.get(&span.file).ok_or("unknown function source")?;
            let n = sources.get(span.file).unwrap().line_col(span.start).line;
            let display = escape(function.map_or(name, |f| f.source_name.as_str()));
            let empty = silex_ir::FunctionDebug::default();
            let (ty, ids) = md.signature(function.map_or(&empty, |f| &f.debug))?;
            values.clear();
            let mut retained = vec![];
            let list = md.add(String::new());
            let sub = md.add(format!(
                r#"distinct !DISubprogram(name: "{display}", linkageName: "{}", scope: !{file}, file: !{file}, line: {n}, type: !{ty}, scopeLine: {n}, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !{cu}, retainedNodes: !{list})"#,
                escape(name)
            ));
            scope = Some((sub, span.file));
            if let Some(f) = function {
                for v in &f.debug.variables {
                    let pos = sources
                        .get(v.span.file)
                        .ok_or("unknown local source")?
                        .line_col(v.span.start);
                    let file = files.get(&v.span.file).ok_or("missing local source")?;
                    let arg = v.arg.map_or(String::new(), |n| format!("arg: {n}, "));
                    let ty = ids.get(v.ty).ok_or("invalid local type")?;
                    let var = md.add(format!(
                        r#"!DILocalVariable(name: "{}", {arg}scope: !{sub}, file: !{file}, line: {}, type: !{ty})"#,
                        escape(&v.name), pos.line
                    ));
                    retained.push(format!("!{var}"));
                    if v.immutable_scalar && f.pointers.get(v.address.id) != Some(&true) {
                        values.insert(v.address.id, var);
                        continue;
                    }
                    let loc = md.add(format!(
                        "!DILocation(line: {}, column: {}, scope: !{sub})",
                        pos.line,
                        pos.col.min(65535)
                    ));
                    let ptr = if f.pointers.get(v.address.id) == Some(&true) {
                        format!("%arg{}", v.address.id)
                    } else {
                        format!("{}a", v.address)
                    };
                    writeln!(
                        declarations,
                        "  call void @llvm.dbg.declare(metadata ptr {ptr}, metadata !{var}, metadata !DIExpression()), !dbg !{loc}"
                    ).unwrap();
                }
            }
            md.nodes[list] = format!("!{{{}}}", retained.join(", "));
        }
        let update = stores
            .get(&offset)
            .and_then(|(id, value)| values.get(id).map(|var| (var, value)));
        if let Some((_, s)) = marks.next_if(|(at, _)| *at == offset) {
            span = s;
        }
        offset += line.len();
        let line = line.trim_end();
        if line == "; debug locals" {
            output.push_str(&declarations);
            declarations.clear();
            continue;
        }
        if line == "}" {
            scope = None;
        }
        if let Some((sub, source)) = scope {
            if let Some(header) = line.strip_suffix('{') {
                writeln!(output, "{header} !dbg !{sub} {{").unwrap();
                continue;
            }
            if !line.is_empty()
                && !line.ends_with(':')
                && !line.trim_start().starts_with(';')
                && !line.starts_with("define ")
            {
                let pos = sources
                    .get(span.file)
                    .ok_or("unknown instruction source")?
                    .line_col(span.start);
                let local = if span.file == source {
                    sub
                } else {
                    let file = files.get(&span.file).ok_or("missing debug file")?;
                    *scopes.entry((sub, span.file)).or_insert_with(|| {
                        md.add(format!(
                            "!DILexicalBlockFile(scope: !{sub}, file: !{file}, discriminator: 0)"
                        ))
                    })
                };
                let loc = locations
                    .entry((local, pos.line, pos.col))
                    .or_insert_with(|| {
                        md.add(format!(
                            "!DILocation(line: {}, column: {}, scope: !{local})",
                            pos.line,
                            pos.col.min(65535)
                        ))
                    });
                writeln!(output, "{line}, !dbg !{loc}").unwrap();
                if let Some((var, value)) = update {
                    writeln!(output,
                        "  call void @llvm.dbg.value(metadata {} {value}, metadata !{var}, metadata !DIExpression()), !dbg !{loc}",value.ty
                    ).unwrap();
                }
                continue;
            }
        }
        writeln!(output, "{line}").unwrap();
    }
    output.push_str("declare void @llvm.dbg.value(metadata, metadata, metadata)\n");
    output.push_str("declare void @llvm.dbg.declare(metadata, metadata, metadata)\n");
    writeln!(output, "!llvm.dbg.cu = !{{!{cu}}}").unwrap();
    md.finish(&mut output);
    Ok(output)
}
