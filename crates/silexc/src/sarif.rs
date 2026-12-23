use super::{DiagBag, SourceMap, Span};
use silex_diag::{COMPILER_VERSION, Severity, json::JsonWriter as Writer};
use std::{collections::BTreeMap, fmt::Write as _};

fn uri(path: &str) -> String {
    let mut out = String::new();
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            out.push(char::from(b));
        } else {
            write!(out, "%{b:02X}").unwrap();
        }
    }
    out
}
fn message(w: &mut Writer, key: &str, text: &str) {
    w.key(key);
    w.begin_object();
    w.field_str("text", text);
    w.end_object();
}
fn location(s: &SourceMap, span: Span, label: Option<&str>) -> Option<Writer> {
    let f = s.get(span.file)?;
    // SARIF defaults to UTF-16 code units. v1 diagnostics use byte columns.
    let position = |offset: u32| {
        let mut pos = f.line_col(offset);
        let end = f
            .content
            .floor_char_boundary((offset as usize).min(f.content.len()));
        let line = f.content[..end].rfind('\n').map_or(0, |n| n + 1);
        pos.col =
            u32::try_from(f.content[line..end].encode_utf16().count() + 1).unwrap_or(u32::MAX);
        pos
    };
    let start = position(span.start);
    let end = position(span.end.max(span.start));
    let mut w = Writer::new();
    w.begin_object();
    w.key("physicalLocation");
    w.begin_object();
    w.key("artifactLocation");
    w.begin_object();
    let path = if f.path.starts_with("<core.") {
        super::admission::normalize(std::path::Path::new(&f.path), None)
    } else {
        f.path.clone()
    };
    w.field_str("uri", &uri(&path));
    w.end_object();
    w.key("region");
    w.begin_object();
    for (key, value) in [
        ("startLine", start.line),
        ("startColumn", start.col),
        ("endLine", end.line),
        ("endColumn", end.col),
    ] {
        w.field_u64(key, value.into());
    }
    w.end_object();
    w.end_object();
    if let Some(text) = label {
        message(&mut w, "message", text);
    }
    w.end_object();
    Some(w)
}
pub fn render(bag: &DiagBag, s: &SourceMap) -> String {
    let mut rules = BTreeMap::new();
    let mut results = vec![];
    for d in bag.items() {
        let id = d.code.as_str();
        let level = match d.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        let entry = rules.entry(id).or_insert((d.code, level));
        entry.1 = entry.1.min(level);
        let mut w = Writer::new();
        w.begin_object();
        w.field_str("ruleId", id);
        w.field_str("level", level);
        // Tool failures can include arbitrary child stderr and absolute paths.
        let text = if d.span.is_dummy() && id.starts_with("E06") {
            d.code.explanation()
        } else {
            &d.message
        };
        message(&mut w, "message", text);
        w.key("locations");
        w.sorted_array(location(s, d.span, None).into_iter().collect(), false);
        w.key("relatedLocations");
        w.sorted_array(
            d.labels
                .iter()
                .filter_map(|l| location(s, l.span, Some(&l.message)))
                .collect(),
            false,
        );
        w.key("properties");
        w.begin_object();
        silex_diag::write_properties(&mut w, d);
        w.end_object();
        w.end_object();
        results.push(w);
    }
    let mut w = Writer::new();
    w.begin_object();
    w.field_str("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
    w.field_str("version", "2.1.0");
    w.key("runs");
    w.begin_array();
    w.begin_object();
    w.field_str("columnKind", "utf16CodeUnits");
    w.key("tool");
    w.begin_object();
    w.key("driver");
    w.begin_object();
    w.field_str("name", "silexc");
    w.field_str("version", COMPILER_VERSION);
    w.key("rules");
    w.begin_array();
    for (id, (code, level)) in rules {
        w.begin_object();
        w.field_str("id", id);
        message(
            &mut w,
            "shortDescription",
            code.explanation().lines().next().unwrap_or(id),
        );
        message(&mut w, "fullDescription", code.explanation());
        w.key("defaultConfiguration");
        w.begin_object();
        w.field_str("level", level);
        w.end_object();
        w.end_object();
    }
    w.end_array();
    w.end_object();
    w.end_object();
    w.key("results");
    w.sorted_array(results, false);
    w.end_object();
    w.end_array();
    w.end_object();
    w.finish()
}

#[test]
fn tied_results_labels_utf16_and_control_characters() {
    use silex_diag::{Diagnostic, ErrorCode};
    let mut s = SourceMap::new();
    let id = s.add_file("<core.hash>", "é😀x");
    let span = Span::new(id, 6, 7);
    let mut a = Diagnostic::error(
        ErrorCode::E0102_UNEXPECTED_TOKEN,
        span,
        "bad \"\\\n\r\t\u{1}",
    )
    .with_label(span, "second")
    .with_label(span, "first")
    .with_label(Span::dummy(), "omit")
    .with_suggested_fix("replace");
    a.severity = Severity::Warning;
    let mut b = a.clone();
    b.labels.reverse();
    b.suggested_fix = Some("remove".into());
    let report = |items: [Diagnostic; 2]| {
        let mut bag = DiagBag::new();
        for item in items {
            bag.push(item);
        }
        render(&bag, &s)
    };
    let output = report([a.clone(), b.clone()]);
    assert_eq!(output, report([b, a]));
    for expected in [
        r#""level":"warning""#,
        r#""uri":"core/hash.sx""#,
        r#""startColumn":4,"endLine":1,"endColumn":5"#,
        r#"bad \"\\\n\r\t\u0001"#,
        r#""suggested_fix":"replace""#,
        ErrorCode::E0102_UNEXPECTED_TOKEN.explanation(),
    ] {
        assert!(output.contains(expected), "{output}");
    }
    assert!(!output.contains("omit"));
    assert!(output.find("first").unwrap() < output.find("second").unwrap());
}
