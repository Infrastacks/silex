//! Virtual workspaces never contribute grants. Validate every member first,
//! then dispatch with the exact package policy that passed validation.
use super::{
    BuildPolicy, DiagBag, DiagFormat, Diagnostic, ErrorCode, ExitCode, Path, PathBuf, SourceMap,
    Span, admission, emit_diagnostics, format, fs, lockfile, resolve_package_root, run,
};
use silex_typeck::manifest::workspace_members;
use std::{collections::BTreeSet, os::unix::fs::MetadataExt};

pub struct Member {
    pub name: String,
    pub dir: PathBuf,
    pub manifest: String,
    pub policy: BuildPolicy,
    pub lock: Option<String>,
    pub nested: Vec<PathBuf>,
}

pub fn json(member: Option<&str>, object: &str) {
    if let Some(name) = member {
        // Package names contain only ASCII letters, digits, underscores and hyphens.
        println!(r#"{{"member":"{name}",{}"#, &object[1..]);
    } else {
        println!("{object}");
    }
}
pub fn error(fmt: DiagFormat, msg: &str) -> ExitCode {
    let mut d = DiagBag::new();
    d.push(Diagnostic::error(
        ErrorCode::E0513_INVALID_WORKSPACE,
        Span::dummy(),
        msg,
    ));
    emit_diagnostics(fmt, &d, &SourceMap::new());
    ExitCode::FAILURE
}

fn validate(root: &Path, paths: Vec<String>, create: bool) -> Result<Vec<Member>, String> {
    if root.ancestors().any(|a| {
        a.file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("vendor"))
            && a.parent().is_some_and(|p| p.join("silex.toml").is_file())
    }) {
        return Err("cannot promote a vendored workspace to package authority".into());
    }
    let mut dirs = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut members = Vec::new();
    for path in paths {
        let member = validate_member(root, &path, create, &mut dirs, &mut names)
            .map_err(|e| format!("workspace member {path:?}: {e}"))?;
        members.push(member);
    }
    let roots = members.iter().map(|m| m.dir.clone()).collect::<Vec<_>>();
    for m in &mut members {
        m.nested = roots
            .iter()
            .filter(|dir| **dir != m.dir && dir.starts_with(&m.dir))
            .cloned()
            .collect();
    }
    members.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(members)
}

fn validate_member(
    root: &Path,
    path: &str,
    create: bool,
    dirs: &mut BTreeSet<(u64, u64)>,
    names: &mut BTreeSet<String>,
) -> Result<Member, String> {
    if path.contains(['\\', ':', '*', '?'])
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|s| matches!(s, "" | "." | "..") || s.eq_ignore_ascii_case("vendor"))
    {
        return Err("expected a clean relative member path outside vendor".into());
    }
    let dir = root
        .join(path)
        .canonicalize()
        .map_err(|e| format!("cannot resolve directory: {e}"))?;
    let relative = dir
        .strip_prefix(root)
        .map_err(|_| "member escapes workspace")?;
    let meta = fs::metadata(&dir).map_err(|e| format!("cannot inspect directory: {e}"))?;
    if relative.as_os_str().is_empty() {
        return Err("member resolves to the workspace root".into());
    }
    if relative.iter().any(|s| s.eq_ignore_ascii_case("vendor")) {
        return Err("member resolves inside vendor".into());
    }
    if !meta.is_dir() {
        return Err("expected a directory".into());
    }
    if !dirs.insert((meta.dev(), meta.ino())) {
        return Err("duplicate member directory".into());
    }
    let file = dir.join("silex.toml");
    if file
        .canonicalize()
        .map_err(|e| format!("cannot resolve silex.toml: {e}"))?
        != file
    {
        return Err("invalid member manifest path".into());
    }
    admission::validate_root(&dir, true)
        .map_err(|e| format!("invalid lockfile, vendor or manifest: {e}"))?;
    for entry in fs::read_dir(&dir).map_err(|e| format!("cannot list sources: {e}"))? {
        let entry = entry.map_err(|e| format!("cannot read directory entry: {e}"))?;
        if entry
            .path()
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("sx"))
            && !entry
                .file_type()
                .map_err(|e| format!("{}: {e}", entry.file_name().display()))?
                .is_file()
        {
            return Err(format!(
                "expected regular source file {}",
                entry.file_name().display()
            ));
        }
    }
    let manifest =
        lockfile::read_input(&file).map_err(|e| format!("cannot read silex.toml: {e}"))?;
    let mut d = DiagBag::new();
    let policy = BuildPolicy::parse(&manifest, silex_diag::FileId(0), &mut d)
        .filter(|_| !d.has_errors())
        .ok_or_else(|| {
            d.items()
                .first()
                .map_or_else(|| "invalid member manifest".into(), |e| e.message.clone())
        })?;
    let name = policy.package_name.clone().ok_or("missing package name")?;
    if !admission::valid_package_name(&name) || !names.insert(name.to_ascii_lowercase()) {
        return Err(format!("invalid or duplicate package name {name:?}"));
    }
    // Check all declared trees before selection. Only lock can publish.
    let prepared =
        lockfile::prepare_lock(&dir, &policy, &mut d).map_err(|e| match d.items().first() {
            Some(detail) => format!("invalid dependencies: {e}: {}", detail.message),
            None => format!("invalid dependencies: {e}"),
        })?;
    Ok(Member {
        name,
        dir,
        manifest,
        policy,
        lock: create.then_some(prepared),
        nested: Vec::new(),
    })
}

fn discover(input: &Path) -> Option<(Result<Vec<String>, &'static str>, PathBuf)> {
    let root = resolve_package_root(input)?.canonicalize().ok()?;
    let text = lockfile::read_input(&root.join("silex.toml")).ok()?;
    Some((workspace_members(&text)?, root))
}

pub fn dispatch(
    args: &[String],
    input: &Path,
    selected: Option<&str>,
    fmt: DiagFormat,
) -> Option<ExitCode> {
    let Some((paths, root)) = discover(input) else {
        return selected.map(|_| error(fmt, "package selection requires a workspace"));
    };
    if fmt == DiagFormat::Sarif && selected.is_none() {
        return Some(error(fmt, "workspace SARIF requires -p or --package"));
    }
    let create = args[0] == "lock" && !args.iter().any(|a| a == "--locked");
    let mut members = match paths
        .map_err(String::from)
        .and_then(|paths| validate(&root, paths, create))
    {
        Ok(m) => m,
        Err(e) => return Some(error(fmt, &e)),
    };
    if let Some(name) = selected {
        members.retain(|m| m.name == name);
        if members.is_empty() {
            return Some(error(fmt, &format!("unknown workspace package {name:?}")));
        }
    } else if args[0] == "build" {
        return Some(error(fmt, "workspace build requires -p or --package"));
    }
    let mut result = ExitCode::SUCCESS;
    for m in members {
        if fmt == DiagFormat::Human {
            eprintln!("package {}", m.name);
        }
        if run(args, Some(&m)) != ExitCode::SUCCESS {
            result = ExitCode::FAILURE;
        }
    }
    Some(result)
}

pub fn fmt(args: &[String], member: Option<&Member>) -> ExitCode {
    let diag = if args.iter().any(|s| s == "--diag=json") {
        DiagFormat::Json(None)
    } else {
        DiagFormat::Human
    };
    let mut selected = None;
    let mut inputs = vec![];
    let mut flags = vec![];
    let mut it = args[1..].iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-p" | "--package" => {
                let Some(name) = it
                    .next()
                    .filter(|s| !s.starts_with('-') && selected.is_none())
                else {
                    return error(diag, "expected one package name");
                };
                selected = Some(name.as_str());
            }
            s if s.starts_with('-') => flags.push(arg.clone()),
            _ => inputs.push(arg.clone()),
        }
    }
    if let Some(m) = member {
        return format::command(&flags, Some(m));
    }
    if inputs.len() > 1 && inputs.iter().any(|s| discover(Path::new(s)).is_some()) {
        return error(diag, "a workspace must be the only fmt input");
    }
    if let [input] = inputs.as_slice()
        && let Some(status) = dispatch(args, Path::new(input), selected, diag)
    {
        return status;
    }
    if selected.is_some() {
        return error(diag, "expected one workspace root");
    }
    format::command(&args[1..], None)
}
