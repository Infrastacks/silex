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
        let mut name = file.path.clone();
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
            continue;
        }
        if std::path::Path::new(&name)
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return Err("non-portable debug source path".into());
        }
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
        r#"distinct !DICompileUnit(language: DW_LANG_C99, file: !{file}, producer: "silexc {}", isOptimized: true, runtimeVersion: 0, emissionKind: LineTablesOnly)"#,
        env!("CARGO_PKG_VERSION")
    ));
    md.flag(r#"!{i32 2, !"Debug Info Version", i32 3}"#);
    md.flag(r#"!{i32 2, !"Dwarf Version", i32 4}"#);
    let empty = md.add("!{}".into());
    let ty = md.add(format!("!DISubroutineType(types: !{empty})"));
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
            let sub = md.add(format!(
                r#"distinct !DISubprogram(name: "{display}", linkageName: "{}", scope: !{file}, file: !{file}, line: {n}, type: !{ty}, scopeLine: {n}, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !{cu})"#,
                escape(name)
            ));
            scope = Some((sub, span.file));
        }
        if let Some((_, s)) = marks.next_if(|(at, _)| *at == offset) {
            span = s;
        }
        offset += line.len();
        let line = line.trim_end();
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
                continue;
            }
        }
        writeln!(output, "{line}").unwrap();
    }
    writeln!(output, "!llvm.dbg.cu = !{{!{cu}}}").unwrap();
    md.finish(&mut output);
    Ok(output)
}
