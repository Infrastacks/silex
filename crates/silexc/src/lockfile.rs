//! Offline snapshots. As in fmt, trust processes with the same credentials.
//! Pin each parent before opening its children in this single-threaded CLI.
use super::{BuildPolicy, DiagBag, Diagnostic, ErrorCode, Module, SourceMap, Span, format, sha256};
use silex_ast::TopItem;
use silex_typeck::DepSource;
use std::rc::Rc;
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
pub(super) type Tree = BTreeMap<String, String>;
pub(super) fn read_input(path: &Path) -> io::Result<String> {
    read_pinned(path, None)
}
pub(super) fn read_pinned(path: &Path, identity: Option<(u64, u64)>) -> io::Result<String> {
    read_limited(path, identity, LIMIT)
}
pub(super) fn read_limited(
    path: &Path,
    identity: Option<(u64, u64)>,
    limit: usize,
) -> io::Result<String> {
    let cwd = env::current_dir()?;
    let result = (|| {
        format::enter(
            path.parent()
                .ok_or_else(|| io::Error::other("missing parent"))?,
        )?;
        if let Some(id) = identity {
            check_identity(id)?;
        }
        bounded(
            Path::new(
                path.file_name()
                    .ok_or_else(|| io::Error::other("missing filename"))?,
            ),
            limit,
        )
    })();
    env::set_current_dir(cwd)?;
    result
}
pub(super) const LIMIT: usize = 16 * 1024 * 1024;
fn bounded(path: &Path, limit: usize) -> io::Result<String> {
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
    file.take(limit as u64 + 1).read_to_string(&mut text)?;
    if text.len() > limit {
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

pub(super) fn tree(
    dir: &Path,
    member: Option<(&str, (u64, u64))>,
    budget: &mut usize,
) -> io::Result<Rc<Tree>> {
    let cwd = env::current_dir()?;
    let result = (|| {
        format::enter(dir)?;
        if let Some((_, id)) = member {
            check_identity(id)?;
        }
        let mut count = 0;
        let mut files = Tree::new();
        let mut seen = BTreeSet::new();
        for entry in fs::read_dir(".")? {
            let entry = entry?;
            let sx = entry
                .path()
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("sx"));
            if member.is_some() && !sx {
                continue;
            }
            if sx {
                count += 1;
                if member.is_some() && count > 256 {
                    return Err(io::Error::other("too many source files"));
                }
            }
            if !fs::symlink_metadata(entry.path())?.is_file() {
                return Err(io::Error::other("expected regular vendor file"));
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| io::Error::other("non-UTF8 file name"))?;
            unique_name(&mut seen, &name)?;
            if name == "silex.toml" || name.to_ascii_lowercase().ends_with(".sx") {
                let text = bounded(Path::new(&name), (*budget).min(LIMIT))?;
                *budget -= text.len();
                files.insert(name, text);
            }
        }
        if let Some((manifest, _)) = member {
            files.insert("silex.toml".into(), manifest.to_owned());
        }
        if !files.contains_key("silex.toml") {
            return Err(io::Error::other("missing silex.toml"));
        }
        Ok(Rc::new(files))
    })();
    env::set_current_dir(cwd)?;
    result
}
fn check_identity(id: (u64, u64)) -> io::Result<()> {
    let meta = fs::metadata(".")?;
    if (meta.dev(), meta.ino()) != id {
        return Err(io::Error::other("member directory changed"));
    }
    Ok(())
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
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(format::NOFOLLOW_NONBLOCK)
        .open(&tmp)?;
    let result = file
        .write_all(text.as_bytes())
        .and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
#[derive(Clone)]
pub(super) struct Snapshot {
    key: String,
    path: String,
    hash: String,
    files: Rc<Tree>,
}

impl Snapshot {
    pub(super) fn new(key: &str, path: String, files: Rc<Tree>) -> Self {
        Self {
            key: key.into(),
            path,
            hash: digest(&files),
            files,
        }
    }
}

pub(super) fn render(packages: &[Snapshot]) -> String {
    let mut text = String::from("schema_version = 1\n");
    for Snapshot {
        key, path, hash, ..
    } in packages
    {
        let lock_path = path
            .strip_prefix("workspace/")
            .map(|rel| format!("workspace:{rel}"));
        let path = lock_path.as_deref().unwrap_or(path);
        writeln!(
            text,
            "\n[[package]]\nname = \"{key}\"\npath = \"{path}\"\nsha256 = \"{hash}\""
        )
        .unwrap();
    }
    text
}

pub(super) fn vendor(
    root: &Path,
    key: &str,
    path: &str,
    budget: &mut usize,
    d: &mut DiagBag,
) -> io::Result<Snapshot> {
    let files = tree(&root.join(path), None, budget)
        .map_err(|e| io::Error::other(format!("{path}: {e}")))?;
    // Preserve initial vendor lock creation before semantic admission, except
    // for root-only grants and attempts to name a workspace from vendor.
    let mut checks = DiagBag::new();
    BuildPolicy::check_vendor_lock(&files["silex.toml"], &mut checks, d);
    for item in checks.items() {
        if let Some(cap @ ("Sandbox" | "Stdio")) = item.obligation.required_capability.as_deref() {
            d.push(
                Diagnostic::error(
                    ErrorCode::E0503_MANIFEST_CAP_DENIED,
                    Span::dummy(),
                    format!("{key} cannot declare a root-only capability"),
                )
                .with_required_capability(cap),
            );
        }
    }
    Ok(Snapshot::new(key, path.into(), files))
}
fn standalone(root: &Path, policy: &BuildPolicy, d: &mut DiagBag) -> io::Result<Vec<Snapshot>> {
    let mut budget = usize::MAX;
    policy
        .dependencies
        .iter()
        .map(|(key, spec)| {
            let DepSource::Vendor(path) = &spec.source else {
                return Err(io::Error::other("workspace required"));
            };
            vendor(root, key, path, &mut budget, d)
        })
        .collect()
}
fn invalid(d: &mut DiagBag, msg: impl Into<String>) {
    d.push(Diagnostic::error(
        ErrorCode::E0506_INVALID_MANIFEST,
        Span::dummy(),
        msg.into(),
    ));
}
pub(super) fn publish_lock(
    root: &Path,
    text: &str,
    identity: Option<(u64, u64)>,
) -> io::Result<()> {
    let cwd = env::current_dir()?;
    let result = format::enter(root).and_then(|()| {
        if let Some(id) = identity {
            check_identity(id)?;
        }
        write_lock(text)
    });
    env::set_current_dir(cwd)?;
    result
}
pub fn lock(root: &Path, policy: &BuildPolicy, d: &mut DiagBag) {
    if let Err(e) = standalone(root, policy, d).and_then(|packages| {
        if d.has_errors() {
            return Ok(());
        }
        publish_lock(root, &render(&packages), None)
    }) && !d.has_errors()
    {
        invalid(d, e.to_string());
    }
}
pub fn verify(
    root: &Path,
    policy: &BuildPolicy,
    member: Option<&super::workspace::Member>,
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
    let lock = read_pinned(&root.join("silex.lock"), member.map(|m| m.identity))
        .map_err(|e| invalid(d, e.to_string()))
        .ok()?;
    let packages = match member {
        Some(m) => m.packages.clone(),
        None => standalone(root, policy, d)
            .map_err(|e| invalid(d, e.to_string()))
            .ok()?,
    };
    // Compare the entire sorted record stream, including names and sources.
    if !lock.lines().eq(render(&packages).lines()) {
        invalid(
            d,
            "missing, unexpected or stale entry or digest mismatch in silex.lock",
        );
        return None;
    }
    Some((packages, Some(lock)))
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
        files,
    } in packages
    {
        let mut files = Rc::unwrap_or_clone(files);
        let manifest = files.remove("silex.toml")?;
        let id = s.add_file(format!("{path}/silex.toml"), manifest);
        inputs.push((format!("{path}/silex.toml"), id));
        let dep = policy.parse_forwarded(&key, &s.get(id)?.content, id, d)?;
        for (name, edge) in &dep.dependencies {
            if policy
                .dependencies
                .get(name)
                .is_none_or(|spec| spec.source != edge.source)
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
