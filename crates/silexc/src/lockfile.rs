//! Offline snapshots. As in fmt, trust processes with the same credentials.
//! Pin each parent before opening its children in this single-threaded CLI.
use super::{BuildPolicy, DiagBag, Diagnostic, ErrorCode, Module, SourceMap, Span, format, sha256};
use silex_ast::TopItem;
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
type Tree = BTreeMap<String, String>;
pub(super) fn read_input(path: &Path) -> io::Result<String> {
    let cwd = env::current_dir()?;
    let result = (|| {
        format::enter(
            path.parent()
                .ok_or_else(|| io::Error::other("missing parent"))?,
        )?;
        read(Path::new(
            path.file_name()
                .ok_or_else(|| io::Error::other("missing filename"))?,
        ))
    })();
    env::set_current_dir(cwd)?;
    result
}
fn read(path: &Path) -> io::Result<String> {
    const LIMIT: u64 = 16 * 1024 * 1024;
    let before = fs::symlink_metadata(path)?;
    if !before.is_file() {
        return Err(io::Error::other("expected regular file"));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(format::NOFOLLOW_NONBLOCK)
        .open(path)?;
    let actual = file.metadata()?;
    if !actual.is_file() || (actual.dev(), actual.ino()) != (before.dev(), before.ino()) {
        return Err(io::Error::other("file changed during open"));
    }
    let mut text = String::new();
    file.take(LIMIT + 1).read_to_string(&mut text)?;
    if text.len() as u64 > LIMIT {
        return Err(io::Error::other(format!(
            "{} exceeds 16 MiB",
            path.display()
        )));
    }
    Ok(text)
}
fn unique_name(seen: &mut BTreeSet<String>, name: &str) -> io::Result<()> {
    if !seen.insert(name.to_ascii_lowercase()) {
        return Err(io::Error::other(format!(
            "duplicate or case-colliding path: {name}"
        )));
    }
    Ok(())
}

#[test]
fn reject_collisions_even_on_case_insensitive_hosts() {
    let mut seen = BTreeSet::new();
    unique_name(&mut seen, "Foo.sx").unwrap();
    assert!(unique_name(&mut seen, "foo.sx").is_err());
    assert!(unique_name(&mut seen, "Foo.sx").is_err());
}

fn tree(dir: &Path) -> io::Result<Tree> {
    format::enter(dir)?;
    let mut files = Tree::new();
    let mut seen = BTreeSet::new();
    for entry in fs::read_dir(".")? {
        let entry = entry?;
        if !fs::symlink_metadata(entry.path())?.is_file() {
            return Err(io::Error::other("expected regular vendor file"));
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| io::Error::other("non-UTF8 file name"))?;
        unique_name(&mut seen, &name)?;
        if name == "silex.toml" || name.to_ascii_lowercase().ends_with(".sx") {
            let text = read(Path::new(&name))?;
            files.insert(name, text);
        }
    }
    if !files.contains_key("silex.toml") {
        return Err(io::Error::other("missing silex.toml"));
    }
    Ok(files)
}
fn digest(files: &Tree) -> String {
    let mut data = b"silex-lock-v1\0".to_vec();
    data.extend((files.len() as u64).to_le_bytes());
    for (path, source) in files {
        for field in [path, source] {
            data.extend((field.len() as u64).to_le_bytes());
            data.extend(field.as_bytes());
        }
    }
    sha256::digest(data)
}
fn write_lock(text: &str) -> io::Result<()> {
    let path = Path::new("silex.lock");
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.is_file()
    {
        return Err(io::Error::other("invalid lock target"));
    }
    let tmp = format!(".silex.lock.{}.tmp", std::process::id());
    let mut file = fs::File::create_new(&tmp)?;
    let result = file
        .write_all(text.as_bytes())
        .and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
pub(super) struct Snapshot {
    key: String,
    path: String,
    hash: String,
    files: Tree,
}
// Parse the canonical subset against the already validated manifest. Consuming
// exactly one record per sorted key rejects duplicates and missing/extra edges.
fn parse_lock(text: &str, policy: &BuildPolicy) -> io::Result<BTreeMap<String, String>> {
    let mut lines = text.lines();
    if lines.next() != Some("schema_version = 1") {
        return Err(io::Error::other("expected silex.lock schema_version = 1"));
    }
    let mut hashes = BTreeMap::new();
    for (key, spec) in &policy.dependencies {
        if lines.next() != Some("")
            || lines.next() != Some("[[package]]")
            || lines.next() != Some(format!("name = \"{key}\"").as_str())
            || lines.next() != Some(format!("path = \"{}\"", spec.path).as_str())
        {
            return Err(io::Error::other(format!(
                "missing or stale silex.lock entry for {key}"
            )));
        }
        let hash = lines
            .next()
            .and_then(|line| line.strip_prefix("sha256 = \"")?.strip_suffix('"'))
            .filter(|h| {
                h.len() == 64
                    && h.bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            })
            .ok_or_else(|| io::Error::other(format!("invalid SHA-256 for {key}")))?;
        hashes.insert(key.clone(), hash.to_owned());
    }
    if lines.next().is_some() {
        return Err(io::Error::other("unexpected data in silex.lock"));
    }
    Ok(hashes)
}
fn snapshots(
    root: &Path,
    policy: &BuildPolicy,
    create: Option<&mut DiagBag>,
) -> io::Result<(Vec<Snapshot>, Option<String>)> {
    let cwd = env::current_dir()?;
    let result = (|| {
        format::enter(root)?;
        let lock = if create.is_some() {
            None
        } else {
            Some(read(Path::new("silex.lock"))?)
        };
        let expected = lock
            .as_deref()
            .map(|text| parse_lock(text, policy))
            .transpose()?;
        let mut text = String::from("schema_version = 1\n");
        let mut packages = vec![];
        for (key, spec) in &policy.dependencies {
            let path = &spec.path;
            let files =
                tree(&root.join(path)).map_err(|e| io::Error::other(format!("{path}: {e}")))?;
            let hash = digest(&files);
            if let Some(hashes) = &expected {
                if hashes[key] != hash {
                    return Err(io::Error::other(format!(
                        "silex.lock digest mismatch for {key}"
                    )));
                }
            } else {
                writeln!(
                    text,
                    "\n[[package]]\nname = \"{key}\"\npath = \"{path}\"\nsha256 = \"{hash}\""
                )
                .unwrap();
            }
            packages.push(Snapshot {
                key: key.clone(),
                path: path.clone(),
                hash,
                files,
            });
        }
        if let Some(d) = create {
            // Initial snapshots may precede semantic admission. Root-only
            // grants must still be rejected before publishing a lockfile.
            for package in &packages {
                let mut checks = DiagBag::new();
                BuildPolicy::parse_dependency(
                    &package.files["silex.toml"],
                    silex_diag::FileId(0),
                    &mut checks,
                );
                for item in checks.items() {
                    if let Some(cap @ ("Sandbox" | "Stdio")) =
                        item.obligation.required_capability.as_deref()
                    {
                        d.push(
                            Diagnostic::error(
                                ErrorCode::E0503_MANIFEST_CAP_DENIED,
                                Span::dummy(),
                                format!("{} cannot declare a root-only capability", package.key),
                            )
                            .with_required_capability(cap),
                        );
                    }
                }
            }
            if d.has_errors() {
                return Ok((packages, lock));
            }
            return Ok((packages, Some(text)));
        }
        Ok((packages, lock))
    })();
    env::set_current_dir(cwd)?;
    result
}
fn invalid(d: &mut DiagBag, msg: impl Into<String>) {
    d.push(Diagnostic::error(
        ErrorCode::E0506_INVALID_MANIFEST,
        Span::dummy(),
        msg.into(),
    ));
}
pub(super) fn prepare_lock(
    root: &Path,
    policy: &BuildPolicy,
    d: &mut DiagBag,
) -> io::Result<String> {
    snapshots(root, policy, Some(d))?
        .1
        .ok_or_else(|| io::Error::other("invalid dependency grants"))
}
pub(super) fn publish_lock(root: &Path, text: &str) -> io::Result<()> {
    let cwd = env::current_dir()?;
    let result = format::enter(root).and_then(|()| write_lock(text));
    env::set_current_dir(cwd)?;
    result
}
pub fn lock(root: &Path, policy: &BuildPolicy, d: &mut DiagBag) {
    if let Err(e) = prepare_lock(root, policy, d).and_then(|text| publish_lock(root, &text))
        && !d.has_errors()
    {
        invalid(d, e.to_string());
    }
}
pub fn verify(
    root: &Path,
    policy: &BuildPolicy,
    cache: &mut super::cache::Cache,
    d: &mut DiagBag,
) -> Option<(Vec<Snapshot>, Option<String>)> {
    let locked = cache.locked;
    if policy.dependencies.is_empty() && !locked {
        if !cache.enabled() {
            return Some((vec![], None));
        }
        let lock = match read_input(&root.join("silex.lock")) {
            Ok(text) => Some(text),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(_) => {
                // An unreadable optional lock must not share the absent-lock key.
                cache.disable();
                None
            }
        };
        return Some((vec![], lock));
    }
    if !locked {
        invalid(d, "dependencies require --locked");
        return None;
    }
    snapshots(root, policy, None)
        .map_err(|e| invalid(d, e.to_string()))
        .ok()
}
pub fn load(
    packages: Vec<Snapshot>,
    policy: &mut BuildPolicy,
    modules: &mut Vec<(String, Module)>,
    inputs: &mut Vec<(String, silex_diag::FileId)>,
    s: &mut SourceMap,
    d: &mut DiagBag,
) -> Option<()> {
    for (_, m) in modules.iter() {
        if policy
            .dependencies
            .keys()
            .any(|k| k.eq_ignore_ascii_case(&m.path[0].name))
        {
            invalid(d, "root module shadows a dependency");
            return None;
        }
    }
    for Snapshot {
        key,
        path,
        hash,
        mut files,
    } in packages
    {
        let manifest = files.remove("silex.toml")?;
        let id = s.add_file(format!("{path}/silex.toml"), manifest);
        inputs.push((format!("{path}/silex.toml"), id));
        let dep = policy.parse_forwarded(&key, &s.get(id)?.content, id, d)?;
        for (name, edge) in &dep.dependencies {
            if policy
                .dependencies
                .get(name)
                .is_none_or(|spec| spec.path != edge.path)
            {
                invalid(d, "dependency edge missing or mismatched in root");
                return None;
            }
        }
        for cap in &dep.capabilities {
            if !policy.dependencies[&key]
                .capabilities
                .iter()
                .any(|grant| silex_ast::policy_subsumes(cap, grant))
            {
                d.push(
                    Diagnostic::error(
                        ErrorCode::E0503_MANIFEST_CAP_DENIED,
                        Span::new(id, 0, 0),
                        format!("root does not grant {} to {key}", cap.as_str()),
                    )
                    .with_required_capability(cap.as_str()),
                );
                return None;
            }
        }
        for (name, text) in files {
            let file = format!("{path}/{name}");
            let id = s.add_file(file.clone(), text);
            inputs.push((file.clone(), id));
            let tokens = silex_parser::lexer::lex(id, &s.get(id)?.content, d);
            let mut m = super::admission::parse(tokens, &dep, d)?;
            if m.path.len() < 2
                || m.path[0].name != key
                || m.imports.iter().any(|i| {
                    let target = &i.path[0].name;
                    !silex_ast::is_embedded_root(target)
                        && target != &key
                        && !dep.dependencies.contains_key(target)
                })
            {
                invalid(
                    d,
                    format!("invalid module namespace or import edge in {file}"),
                );
                return None;
            }

            if m.items
                .iter()
                .any(|i| matches!(i, TopItem::ExternBlock(_) | TopItem::ExportFn(_)))
            {
                d.push(Diagnostic::error(
                    ErrorCode::E0504_UNTRUSTED_FFI,
                    m.span,
                    "C interfaces are root-only",
                ));
                return None;
            }
            m.items.retain(|i| !matches!(i, TopItem::Test(_)));
            modules.push((file, m));
        }
        policy.loaded_dependencies.insert(key, (hash, dep));
    }
    let mut done = BTreeSet::new();
    while done.len() < policy.loaded_dependencies.len() {
        let n = done.len();
        for (key, (_, dep)) in &policy.loaded_dependencies {
            if dep.dependencies.keys().all(|k| done.contains(k)) {
                done.insert(key);
            }
        }
        if n == done.len() {
            invalid(d, "dependency cycle");
            return None;
        }
    }
    Some(())
}
