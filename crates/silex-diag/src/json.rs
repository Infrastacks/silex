//! Minimal deterministic RFC 8259 JSON writer (zero external dependencies).

use std::fmt::Write;

/// Streaming deterministic JSON writer.
#[derive(Debug, Default, Clone)]
pub struct JsonWriter {
    buf: String,
    stack: Vec<Container>,
}

#[derive(Debug, Clone, Copy)]
struct Container {
    kind: ContainerKind,
    count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContainerKind {
    Object,
    Array,
}

impl JsonWriter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn finish(self) -> String {
        debug_assert!(self.stack.is_empty(), "unclosed JSON container");
        self.buf
    }

    /// Sort complete records by their encoded bytes, including every tie breaker.
    pub fn sorted_array(&mut self, records: Vec<Self>, unique: bool) {
        let mut rows: Vec<_> = records.into_iter().map(Self::finish).collect();
        rows.sort_unstable();
        if unique {
            rows.dedup();
        }
        self.begin_array();
        for row in rows {
            self.before_value();
            self.buf.push_str(&row);
        }
        self.end_array();
    }

    fn before_value(&mut self) {
        if let Some(top) = self.stack.last_mut() {
            if top.kind == ContainerKind::Array && top.count > 0 {
                self.buf.push(',');
            }
            if top.kind == ContainerKind::Array {
                top.count += 1;
            }
        }
    }

    pub fn begin_object(&mut self) {
        self.before_value();
        self.buf.push('{');
        self.stack.push(Container {
            kind: ContainerKind::Object,
            count: 0,
        });
    }

    pub fn end_object(&mut self) {
        let popped = self.stack.pop();
        debug_assert!(matches!(
            popped,
            Some(Container {
                kind: ContainerKind::Object,
                ..
            })
        ));
        self.buf.push('}');
    }

    pub fn begin_array(&mut self) {
        self.before_value();
        self.buf.push('[');
        self.stack.push(Container {
            kind: ContainerKind::Array,
            count: 0,
        });
    }

    pub fn end_array(&mut self) {
        let popped = self.stack.pop();
        debug_assert!(matches!(
            popped,
            Some(Container {
                kind: ContainerKind::Array,
                ..
            })
        ));
        self.buf.push(']');
    }

    pub fn key(&mut self, name: &str) {
        if let Some(top) = self.stack.last_mut() {
            debug_assert_eq!(top.kind, ContainerKind::Object);
            if top.count > 0 {
                self.buf.push(',');
            }
            top.count += 1;
        }
        self.write_escaped_str(name);
        self.buf.push(':');
    }

    pub fn str_val(&mut self, s: &str) {
        self.before_value();
        self.write_escaped_str(s);
    }

    pub fn bool_val(&mut self, v: bool) {
        self.before_value();
        self.buf.push_str(if v { "true" } else { "false" });
    }

    pub fn null_val(&mut self) {
        self.before_value();
        self.buf.push_str("null");
    }

    pub fn u64_val(&mut self, v: u64) {
        self.before_value();
        let _ = write!(self.buf, "{v}");
    }

    pub fn u128_val(&mut self, v: u128) {
        self.before_value();
        let _ = write!(self.buf, "{v}");
    }

    pub fn usize_val(&mut self, v: usize) {
        self.before_value();
        let _ = write!(self.buf, "{v}");
    }

    pub fn field_str(&mut self, k: &str, v: &str) {
        self.key(k);
        self.str_val(v);
    }

    pub fn field_opt_str(&mut self, k: &str, v: Option<&str>) {
        self.key(k);
        match v {
            Some(s) => self.str_val(s),
            None => self.null_val(),
        }
    }

    pub fn field_bool(&mut self, k: &str, v: bool) {
        self.key(k);
        self.bool_val(v);
    }

    pub fn field_u64(&mut self, k: &str, v: u64) {
        self.key(k);
        self.u64_val(v);
    }

    pub fn field_usize(&mut self, k: &str, v: usize) {
        self.key(k);
        self.usize_val(v);
    }

    fn write_escaped_str(&mut self, s: &str) {
        self.buf.push('"');
        for ch in s.chars() {
            match ch {
                '"' => self.buf.push_str("\\\""),
                '\\' => self.buf.push_str("\\\\"),
                '\n' => self.buf.push_str("\\n"),
                '\r' => self.buf.push_str("\\r"),
                '\t' => self.buf.push_str("\\t"),
                '\u{08}' => self.buf.push_str("\\b"),
                '\u{0C}' => self.buf.push_str("\\f"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.buf, "\\u{:04x}", c as u32);
                }
                c => self.buf.push(c),
            }
        }
        self.buf.push('"');
    }
}
