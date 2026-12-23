#![forbid(unsafe_code)]
//! Canonical whitespace over original lexemes. No literal or delimiter is synthesized.
mod equality;
use equality::Walk;
pub use equality::verify_ast_equivalence;
use silex_ast::{ExprKind, Module, TopItem};
use silex_diag::{DiagBag, FileId};
use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq)]
pub enum FmtError {
    NestingLimitExceeded,
    InvalidInput,
    InvalidOutput,
    ChangedAst,
    Unstable,
}

fn parse(source: &str, file: FileId) -> Result<Module, FmtError> {
    u32::try_from(source.len()).map_err(|_| FmtError::InvalidInput)?;
    let mut d = DiagBag::new();
    silex_parser::parse_module(file, source, &mut d).ok_or_else(|| {
        if d.items()
            .iter()
            .any(|x| x.code == silex_diag::ErrorCode::E0113_NESTING_LIMIT_EXCEEDED)
        {
            FmtError::NestingLimitExceeded
        } else {
            FmtError::InvalidInput
        }
    })
}

fn lexemes(source: &str, file: FileId) -> Vec<&str> {
    silex_parser::lexer::lex_with_comments(file, source, &mut DiagBag::new())
        .into_iter()
        .map(|s| &source[s.start as usize..s.end as usize])
        .collect()
}

pub fn format_source(source: &str, file_id: FileId) -> Result<String, FmtError> {
    let original = parse(source, file_id)?;
    let output = render(source, file_id, &original);
    let formatted = parse(&output, file_id).map_err(|_| FmtError::InvalidOutput)?;
    verify_ast_equivalence(&original, &formatted)?;
    if lexemes(source, file_id) != lexemes(&output, file_id) {
        return Err(FmtError::ChangedAst);
    }
    if render(&output, file_id, &formatted) != output {
        return Err(FmtError::Unstable);
    }
    Ok(output)
}

// Estimate flat widths from lexemes alone, independent of input whitespace.
// A trailing comma also requests one list element per line.
fn multiline(tokens: &[&str]) -> BTreeSet<usize> {
    let mut wide = BTreeSet::new();
    let mut stack = Vec::new();
    let mut width = 0;
    for (i, &t) in tokens.iter().enumerate() {
        match t {
            "(" | "[" | "{" => stack.push((i, width, false)),
            "," => {
                if let Some((_, _, comma)) = stack.last_mut() {
                    *comma = true;
                }
            }
            ")" | "]" | "}" => {
                if let Some((start, offset, comma)) = stack.pop()
                    && (t == "}" || comma && (width - offset > 84 || tokens[i - 1] == ","))
                {
                    wide.insert(start);
                }
            }
            _ => {}
        }
        width += t.len() + 1;
    }
    wide
}

fn render(source: &str, file: FileId, module: &Module) -> String {
    let mut starts: BTreeSet<_> = module.imports.iter().map(|x| x.span.start).collect();
    let mut clause_starts = BTreeSet::new();
    let mut measures = Vec::new();
    let mut clauses =
        |pre: &[silex_ast::Expr], post: &[silex_ast::Expr], measure: Option<&silex_ast::Expr>| {
            clause_starts.extend(pre.iter().chain(post).map(|e| e.span.start));
            measures.extend(measure.map(|e| e.span.start));
        };
    for item in &module.items {
        match item {
            TopItem::Fn(f) => clauses(&f.requires, &f.ensures, f.decreases.as_deref()),
            TopItem::ExportFn(f) => clauses(&f.requires, &f.ensures, f.decreases.as_deref()),
            TopItem::Trait(x) => {
                for f in &x.methods {
                    clauses(&f.requires, &f.ensures, None);
                }
            }
            TopItem::Impl(x) => {
                for f in &x.methods {
                    clauses(&f.requires, &f.ensures, f.decreases.as_deref());
                }
            }
            TopItem::ExternBlock(x) => {
                for f in &x.fns {
                    clauses(&f.requires, &f.ensures, None);
                }
            }
            _ => {}
        }
        starts.insert(
            match item {
                TopItem::Trait(x) => x.span,
                TopItem::Impl(x) => x.span,
                TopItem::Struct(x) => x.span,
                TopItem::Enum(x) => x.span,
                TopItem::TypeAlias(x) => x.span,
                TopItem::Const(x) => x.span,
                TopItem::Fn(x) => x.span,
                TopItem::ExportFn(x) => x.span,
                TopItem::Test(x) => x.span,
                TopItem::ExternBlock(x) => x.span,
            }
            .start,
        );
    }
    let mut out = String::new();
    let mut prev = "";
    let mut stack = Vec::new();
    let mut indent = 0usize;
    let mut unary = false;
    let mut after_comment = false;
    let spans = silex_parser::lexer::lex_with_comments(file, source, &mut DiagBag::new());
    let tokens: Vec<_> = spans
        .iter()
        .map(|s| &source[s.start as usize..s.end as usize])
        .collect();
    // The AST records the predicate inside the clause delimiters. Walk
    // back across grouping parentheses and comments to the clause opener.
    let mut mark_clause = |start| {
        let end = spans.partition_point(|s| s.start < start);
        let mut opener = (tokens.get(end) == Some(&"(")).then_some(start);
        for j in (0..end).rev() {
            match tokens[j] {
                "(" => opener = Some(spans[j].start),
                t if t.starts_with("//") || t.starts_with("/*") => (),
                _ => break,
            }
        }
        clause_starts.extend(opener);
    };
    for e in measures {
        mark_clause(e);
    }
    module.expressions(&mut |expr| {
        if let ExprKind::While { invariants, .. } | ExprKind::ForRange { invariants, .. } =
            &expr.kind
        {
            let measure = match &expr.kind {
                ExprKind::While { decreases, .. } => decreases.as_deref(),
                _ => None,
            };
            for predicate in invariants.iter().chain(measure) {
                mark_clause(predicate.span.start);
            }
        }
    });
    let wide = multiline(&tokens);
    for (i, span) in spans.iter().enumerate() {
        let t = tokens[i];
        let expanded = stack.last() == Some(&true);
        let comment = t.starts_with("//") || t.starts_with("/*");
        let closing = matches!(t, "}" | ")" | "]") && expanded;
        if closing {
            indent -= 1;
        }
        let clause = clause_starts.contains(&span.start);
        let boundary = starts.contains(&span.start);
        let new_line = comment
            || after_comment
            || boundary
            || closing && !matches!(prev, "{" | "(" | "[")
            || expanded && matches!(prev, "{" | "(" | "[") && !closing
            || prev == "}" && !matches!(t, "else" | ";" | "," | ")" | "]" | "." | "?" | "::")
            || prev == "," && expanded
            || prev == ";" && (expanded || stack.is_empty());
        if new_line && !out.is_empty() {
            out.push('\n');
            if !after_comment
                && indent == 0
                && (boundary || comment)
                && (prev == "}" || prev != ";" && t != "import" || prev == ";" && t != "const")
            {
                out.push('\n');
            }
            out.push_str(&"    ".repeat(indent));
        } else if !out.is_empty() && !unary && (clause || !tight(prev, t)) {
            out.push(' ');
        }
        out.push_str(t);
        after_comment = comment;
        if comment {
            continue;
        }
        unary = t == "!" && prev != "->"
            || t == "-"
                && (clause
                    || matches!(
                        prev,
                        "(" | "["
                            | "{"
                            | "="
                            | ","
                            | "return"
                            | "=>"
                            | "+"
                            | "-"
                            | "*"
                            | "/"
                            | "%"
                            | "=="
                            | "!="
                            | "<"
                            | ">"
                            | "<="
                            | ">="
                            | ".."
                    ));
        match t {
            "{" | "(" | "[" => {
                stack.push(wide.contains(&i));
                if wide.contains(&i) {
                    indent += 1;
                }
            }
            "}" | ")" | "]" => {
                stack.pop();
            }
            _ => {}
        }
        prev = t;
    }
    out.push('\n');
    out
}
// Contextual old(place) uses the same tight parentheses as an ordinary call.
fn tight(prev: &str, t: &str) -> bool {
    matches!(prev, "(" | "[" | "@" | "::" | "." | "..")
        || matches!(t, ")" | "]" | "," | ";" | ":" | "." | ".." | "::" | "?")
        || t == "@" && !matches!(prev, "pub" | ")")
        || prev == "{" && t == "}"
        || matches!(t, "(" | "[")
            && !matches!(
                prev,
                "if" | "while"
                    | "for"
                    | "return"
                    | "match"
                    | "in"
                    | "where"
                    | "sink"
                    | "let"
                    | "var"
                    | "copy"
                    | "inout"
                    | "="
                    | ":"
                    | "->"
                    | "=>"
                    | ","
                    | ";"
                    | "+"
                    | "-"
                    | "*"
                    | "/"
                    | "%"
                    | "=="
                    | "!="
                    | "<"
                    | ">"
                    | "<="
                    | ">="
                    | "&&"
                    | "||"
                    | "&"
                    | "|"
                    | "^"
                    | "<<"
                    | ">>"
            )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn distinguishes_input_errors() {
        assert_eq!(
            format_source("module x /*", FileId(0)),
            Err(FmtError::InvalidInput)
        );
        let deep = format!(
            "module m fn f(){{{}1{};}}",
            "(".repeat(500),
            ")".repeat(500)
        );
        assert_eq!(
            format_source(&deep, FileId(0)),
            Err(FmtError::NestingLimitExceeded)
        );
    }
    #[test]
    fn round_trip() {
        let s = "module m /*a /*nested*/ b*/ fn f(){let s=b\"//\";// hi\nlet x=(1+2)*3;}";
        let f = format_source(s, FileId(0)).unwrap();
        assert!(
            f.contains("/*a /*nested*/ b*/")
                && f.contains("b\"//\"")
                && f.contains("// hi\n")
                && f.contains("(1 + 2) * 3")
        );
        assert_eq!(format_source(&f, FileId(1)).unwrap(), f);
    }
    #[test]
    fn rejects_semantic_changes() {
        let ast = |s| parse(s, FileId(0)).unwrap();
        let original = ast("module m fn f(copy x:u32)->u32{(x+1)*2}");
        for changed in [
            "module m fn f(copy x:u32)->u32{x+1*2}",
            "module m fn f(let x:u32)->u32{(x+1)*2}",
            "module m fn f(copy x:u32)->u32{(x+1u32)*2}",
        ] {
            assert_eq!(
                verify_ast_equivalence(&original, &ast(changed)),
                Err(FmtError::ChangedAst)
            );
        }
    }
}

#[test]
fn declarations_and_policy_arguments_survive() {
    let source = r#"module demo
 import a.b { Foo, Bar }
 @repr(C) @align(32) pub struct Record[T,const N:usize]{pub data:[T;N],}
 @repr(u8) enum Code{Ok,Err}
 trait Hash{const LEN:usize; fn digest(let x:Self)->[u8;Self::LEN]{[1u8;Self::LEN]}}
 impl Hash for Ticket{const LEN:usize=8usize;}
 struct Output[H:Hash+Other]{bytes:[u8;H::LEN]}
 enum State[H:Hash]{Done(H)}
 linear struct Ticket{n:u64}
 type Count=u64 where self>0;
 const N:usize=4;
 comptime fn size()->usize{N}
 kernel fn read(let a:Slice[u8]@gpu){}
 extern "C" cap(Crypto){fn hash(let x:u8@enclave);}
 export "C" fn f(let n:cap Net[AllowHost("a:443")], let fs:cap Fs[ReadOnly,Root("/data")]){}
 fn move_it(sink t:Ticket, inout r:Record[u8,4]){match t{Ticket{n}=>n,}}
 test "ok"{let x=b"/*";}"#;
    let original = parse(source, FileId(1)).unwrap();
    let canonical = format_source(source, FileId(1)).unwrap();
    assert_eq!(format_source(&canonical, FileId(2)).unwrap(), canonical);
    for (from, to) in [
        ("32", "16"),
        ("Hash+Other", "Hash"),
        ("8usize", "9usize"),
        ("Self::LEN", "Self::SIZE"),
        ("[1u8;", "[2u8;"),
        ("repr(u8)", "repr(u16)"),
        ("self>0", "self>1"),
        ("comptime ", ""),
        ("kernel ", ""),
        ("@gpu", "@host"),
        ("a:443", "b:443"),
        ("ReadOnly", "ReadWrite"),
        ("u8,4", "u8,5"),
        ("sink t", "let t"),
    ] {
        let changed = parse(&source.replace(from, to), FileId(2)).unwrap();
        assert_eq!(
            verify_ast_equivalence(&original, &changed),
            Err(FmtError::ChangedAst),
            "{from}"
        );
    }
}

#[test]
fn associated_types_round_trip() {
    let source = "module test
 trait Decoder{type Output;fn decode[T](let self,let x:T)->Self::Output{return self.value;}} impl Decoder for Frame{type Output=T::Output;}";
    let formatted = format_source(source, FileId(0)).unwrap();
    assert_eq!(format_source(&formatted, FileId(0)).unwrap(), formatted);
}
