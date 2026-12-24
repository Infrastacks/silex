//! Closed v1 grammar. The only JSON scalar other than strings is integer 1.
use silex_ast::CapPolicy;
use std::{collections::BTreeMap, io};

type Object = BTreeMap<String, Value>;
enum Value {
    One,
    Text(String),
    List(Vec<Value>),
    Map(Object),
}
impl Value {
    fn object(&self) -> Option<&Object> {
        if let Self::Map(m) = self {
            Some(m)
        } else {
            None
        }
    }
    fn list(&self) -> Option<&[Self]> {
        if let Self::List(v) = self {
            Some(v)
        } else {
            None
        }
    }
    fn text(&self) -> Option<&str> {
        if let Self::Text(s) = self {
            Some(s)
        } else {
            None
        }
    }
}

struct Reader<'a>(&'a str);
impl Reader<'_> {
    fn eat(&mut self, c: char) -> bool {
        self.0 = self.0.trim_start_matches([' ', '\n', '\r', '\t']);
        if let Some(rest) = self.0.strip_prefix(c) {
            self.0 = rest;
            true
        } else {
            false
        }
    }
    fn hex(&mut self) -> Option<u16> {
        let digits = self.0.get(..4)?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        self.0 = &self.0[4..];
        u16::from_str_radix(digits, 16).ok()
    }
    fn character(&mut self) -> Option<char> {
        let c = self.0.chars().next()?;
        self.0 = &self.0[c.len_utf8()..];
        Some(c)
    }
    fn string(&mut self) -> Option<String> {
        self.eat('"').then_some(())?;
        let mut s = String::new();
        loop {
            s.push(match self.character()? {
                '"' => return Some(s),
                '\\' => match self.character()? {
                    c @ ('"' | '\\' | '/') => c,
                    'b' => '\x08',
                    'f' => '\x0c',
                    'r' => '\r',
                    't' => '\t',
                    'n' => '\n',
                    'u' => {
                        let hi = self.hex()?;
                        if (0xd800..=0xdbff).contains(&hi) {
                            self.0 = self.0.strip_prefix("\\u")?;
                            char::decode_utf16([hi, self.hex()?]).next()?.ok()?
                        } else {
                            char::from_u32(hi.into())?
                        }
                    }
                    _ => return None,
                },
                c if c < ' ' => return None,
                c => c,
            });
        }
    }
    fn value(&mut self, depth: u8) -> Option<Value> {
        if self.eat('1') {
            return Some(Value::One);
        }
        if self.eat('{') {
            if depth >= 64 {
                return None;
            }
            let mut map = Object::new();
            if !self.eat('}') {
                loop {
                    let key = self.string()?;
                    self.eat(':').then_some(())?;
                    if map.insert(key, self.value(depth + 1)?).is_some() {
                        return None;
                    }
                    if self.eat('}') {
                        break;
                    }
                    self.eat(',').then_some(())?;
                }
            }
            return Some(Value::Map(map));
        }
        if self.eat('[') {
            if depth >= 64 {
                return None;
            }
            let mut list = Vec::new();
            if !self.eat(']') {
                loop {
                    list.push(self.value(depth + 1)?);
                    if self.eat(']') {
                        break;
                    }
                    self.eat(',').then_some(())?;
                }
            }
            return Some(Value::List(list));
        }
        self.string().map(Value::Text)
    }
}

fn version(obj: &Object) -> Option<()> {
    matches!(obj.get("schema_version")?, Value::One).then_some(())
}
fn module(obj: &Object) -> Option<()> {
    version(obj)?;
    obj.get("module")?.text()?;
    let gpu = obj.get("gpu_capabilities");
    if obj.len() != 4 + usize::from(gpu.is_some()) {
        return None;
    }
    if let Some(gpu) = gpu {
        for item in gpu.list()? {
            match item.text()? {
                "Gpu" | "Gpu[Confidential]" => {}
                _ => return None,
            }
        }
    }
    let policies = obj.get("policies")?.object()?;
    for (name, value) in policies {
        let fields = value.object()?;
        let kind = fields.get("kind")?.text()?;
        let policy = CapPolicy::parse(name)?;
        if policy.as_str() != *name {
            return None;
        }
        let valid = match policy {
            CapPolicy::NetListen(host) => {
                fields.len() == 2 && kind == "Net" && fields.get("listen")?.text()? == host
            }
            CapPolicy::NetAllowHost(host) => {
                fields.len() == 2 && kind == "Net" && fields.get("host")?.text()? == host
            }
            CapPolicy::Fs { mode, root } => {
                fields.len() == 3
                    && kind == "Fs"
                    && fields.get("mode")?.text()? == format!("{mode:?}")
                    && fields.get("root")?.text()? == root
            }
            _ => fields.len() == 1 && kind == name,
        };
        if !valid {
            return None;
        }
    }
    for caps in obj.get("exports")?.object()?.values() {
        for cap in caps.list()? {
            policies.get(cap.text()?)?;
        }
    }
    Some(())
}
fn manifest(input: &str) -> Option<()> {
    if input.len() > 1024 * 1024 {
        return None;
    }
    let mut r = Reader(input);
    let root = r.value(0)?;
    if !r.0.trim_matches([' ', '\n', '\r', '\t']).is_empty() {
        return None;
    }
    let obj = root.object()?;
    if let Some(package) = obj.get("package") {
        version(obj)?;
        package.text()?;
        if obj.len() != 3 {
            return None;
        }
        let mut seen_modules = std::collections::BTreeSet::new();
        for entry in obj.get("modules")?.list()? {
            let entry = entry.object()?;
            if entry.len() != 2 {
                return None;
            }
            let name = entry.get("name")?.text()?;
            if !seen_modules.insert(name) {
                return None;
            }
            let manifest_obj = entry.get("manifest")?.object()?;
            module(manifest_obj)?;
            if manifest_obj.get("module")?.text()? != name {
                return None;
            }
        }
        Some(())
    } else {
        module(obj)
    }
}

/// Validate one module or a merged package, including every embedded manifest.
pub fn validate_caps_json(input: &str) -> io::Result<()> {
    manifest(input).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid or unsupported .caps.json manifest",
        )
    })
}

#[test]
fn closed_schema() {
    let good = r#"{"schema_version":1,"module":"a","policies":{"Net":{"kind":"Net"}},"exports":{"f":["Net"]}}"#;
    let package = crate::merge_caps_json("pkg", &[("a".into(), good.into())]);
    for s in [good, package.as_str()] {
        validate_caps_json(s).unwrap();
    }
    for bad in [
        good.replace("\"schema_version\":1,", ""),
        good.replace('1', "2"),
        good.replace('1', "\"1\""),
        good.replace('1', "1.0"),
        good.replace('1', "1,\"schema_version\":1"),
        good.replace("\"kind\"", r#""k\u0069nd":"Net","kind""#),
        good.replace("Net", "Future"),
        good.replace("kind", "extra"),
        good.replace("\"module\"", "\"extra\":1,\"module\""),
        good.replace("\"Net\"}", "\"Net\",\"extra\":1}"),
        good.replace("[\"Net\"]", "1"),
        good.replace("\"a\"", "[]"),
        format!("{good} false"),
        format!("{}{}", "[".repeat(65), "]".repeat(65)),
        format!("{good}{}", " ".repeat(1024 * 1024)),
        package.replace("\"manifest\"", "\"bad\""),
        package.replace("\"exports\"", "\"other\""),
        package.replace("\"name\"", "\"name\":\"x\",\"name\""),
        crate::merge_caps_json("pkg", &[("mismatch".into(), good.into())]),
        crate::merge_caps_json(
            "pkg",
            &[("a".into(), good.into()), ("a".into(), good.into())],
        ),
    ] {
        assert!(validate_caps_json(&bad).is_err(), "{bad}");
    }
}
