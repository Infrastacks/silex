//! Virtual workspaces never contribute grants. Validate every member first,
//! then dispatch with the exact package policy that passed validation.
use super::{
    BuildPolicy, DiagBag, DiagFormat, Diagnostic, ErrorCode, ExitCode, Path, PathBuf, SourceMap,
    Span, admission, emit_diagnostics, format, fs, lockfile, resolve_package_root, run,
};
use silex_typeck::DepSource;
use silex_typeck::manifest::workspace_members;
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::MetadataExt,
    rc::Rc,
};

pub struct Member {
    pub name: String,
    pub dir: PathBuf,
    pub manifest: String,
    pub policy: BuildPolicy,
    pub identity: (u64, u64),
    pub files: Rc<lockfile::Tree>,
    pub packages: Vec<lockfile::Snapshot>,
    relative: String,
    budget: usize,
    source_bytes: usize,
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

fn member_error(d: &mut DiagBag, path: &str, message: &str) -> String {
    let prefix = format!("workspace member {path:?}: ");
    if let Some(mut item) = d.items().first().cloned() {
        item.message.insert_str(0, &prefix);
        *d = DiagBag::new();
        d.push(item);
    }
    format!("{prefix}{message}")
}

fn validate(
    root: &Path,
    paths: Vec<String>,
    selected: Option<&str>,
    cmd: &str,
    d: &mut DiagBag,
) -> Result<Vec<Member>, String> {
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
    let mut edges = 0;
    let mut manifest_budget = lockfile::LIMIT;
    for path in paths {
        let member = validate_member(root, &path, d, &mut dirs, &mut names, &mut manifest_budget)
            .map_err(|e| member_error(d, &path, &e))?;
        edges += member.policy.dependencies.len();
        if edges > 256 {
            return Err("too many workspace dependency edges".into());
        }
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
    let index: BTreeMap<_, _> = members
        .iter()
        .enumerate()
        .map(|(i, m)| (m.name.clone(), i))
        .collect();
    if selected.is_some_and(|key| !index.contains_key(key)) {
        return Err("unknown workspace package".into());
    }
    let root_only: BTreeSet<_> = members
        .iter()
        .filter(|m| {
            silex_typeck::manifest::has_root_tables(&m.manifest)
                || m.policy
                    .dependencies
                    .values()
                    .any(|s| matches!(s.source, DepSource::Vendor(_)))
        })
        .map(|m| m.name.clone())
        .collect();
    let mut done = BTreeSet::new();
    while done.len() < members.len() {
        let before = done.len();
        for m in &members {
            let mut ready = true;
            for spec in m.policy.dependencies.values() {
                let DepSource::Workspace(key) = &spec.source else {
                    continue;
                };
                if !index.contains_key(key) {
                    return Err(format!("unknown workspace dependency {key}"));
                }
                if root_only.contains(key) {
                    return Err(format!(
                        "workspace dependency {key} contains root-only settings or vendor dependencies"
                    ));
                }
                ready &= done.contains(key);
            }
            if ready {
                done.insert(m.name.clone());
            }
        }
        if before == done.len() {
            return Err("workspace dependency cycle".into());
        }
    }
    // Index parsing already checked syntax. Only alias resolution is deferred.
    // Every skipped library must be covered by a consumer's flat closure.
    let targets: BTreeSet<_> = members
        .iter()
        .flat_map(|m| m.policy.dependencies.values())
        .filter_map(|spec| match &spec.source {
            DepSource::Workspace(key) => Some(key.clone()),
            DepSource::Vendor(_) => None,
        })
        .collect();
    let mut skipped = BTreeSet::new();
    for i in 0..members.len() {
        let m = &members[i];
        if selected.is_some_and(|key| key != m.name) || (cmd == "fmt" && selected.is_none()) {
            continue;
        }
        let library = selected.is_none() && targets.contains(&m.name);
        let mut errors = DiagBag::new();
        let Some(policy) = BuildPolicy::parse(&m.manifest, silex_diag::FileId(0), &mut errors)
        else {
            if library {
                skipped.insert(m.name.clone());
                continue;
            }
            d.extend(errors);
            return Err(member_error(d, &m.relative, "invalid member manifest"));
        };
        let incomplete = policy.dependencies.values().any(|spec| {
            let DepSource::Workspace(key) = &spec.source else {
                return false;
            };
            members[index[key]]
                .policy
                .dependencies
                .iter()
                .any(|(k, e)| {
                    policy
                        .dependencies
                        .get(k)
                        .is_none_or(|s| s.source != e.source)
                })
        });
        if incomplete {
            if library {
                skipped.insert(m.name.clone());
                continue;
            }
            return Err(member_error(
                d,
                &m.relative,
                "selected member must declare the full dependency closure",
            ));
        }
        members[i].policy = policy;
    }
    let chosen =
        |m: &Member| selected.is_none_or(|key| key == m.name) && !skipped.contains(&m.name);
    // Charge each file to all selected roots that consume it. Shared members
    // are captured once even when several roots are dispatched.
    for i in 0..members.len() {
        let consumers: Vec<_> = members
            .iter()
            .enumerate()
            .filter(|(j, m)| {
                chosen(m)
                    && (*j == i
                        || matches!(
                            m.policy
                                .dependencies
                                .get(&members[i].name)
                                .map(|s| &s.source),
                            Some(DepSource::Workspace(_))
                        ))
            })
            .map(|(j, _)| j)
            .collect();
        let m = &members[i];
        let Some(mut budget) = consumers.iter().map(|&j| members[j].budget).min() else {
            continue;
        };
        let before = budget;
        budget = budget
            .checked_sub(m.manifest.len())
            .ok_or("workspace closure exceeds 16 MiB")?;
        if cmd == "fmt" {
            budget = budget
                .checked_sub(m.source_bytes)
                .ok_or("workspace closure exceeds 16 MiB")?;
        } else {
            members[i].files = lockfile::tree(&m.dir, Some((&m.manifest, m.identity)), &mut budget)
                .map_err(|e| e.to_string())?;
        }
        for j in consumers {
            members[j].budget -= before - budget;
        }
    }
    for i in 0..members.len() {
        let m = &members[i];
        let mut packages = vec![];
        let mut resolved = BTreeMap::new();
        let mut budget = if chosen(m) { m.budget } else { lockfile::LIMIT };
        for (key, spec) in &m.policy.dependencies {
            match &spec.source {
                DepSource::Vendor(path) => {
                    let package = lockfile::vendor(&m.dir, key, path, &mut budget, d)
                        .map_err(|e| e.to_string())?;
                    if chosen(m) {
                        packages.push(package);
                    }
                    if d.has_errors() {
                        return Err(member_error(d, &m.relative, "invalid vendor manifest"));
                    }
                }
                DepSource::Workspace(_) if chosen(m) => {
                    let child = &members[index[key]];
                    let path = format!("workspace/{}", child.relative);
                    resolved.insert(key.clone(), path.clone());
                    if cmd != "fmt" {
                        packages.push(lockfile::Snapshot::new(key, path, child.files.clone()));
                    }
                }
                DepSource::Workspace(_) => (),
            }
        }
        let m = &mut members[i];
        m.policy.workspace_roots = resolved;
        m.packages = packages;
        if chosen(m) && cmd == "lock" && m.policy.uses_workspace() {
            let mut policy = m.policy.clone();
            let mut modules = vec![];
            lockfile::load(
                m.packages.clone(),
                &mut policy,
                &mut modules,
                &mut vec![],
                &mut SourceMap::new(),
                d,
            )
            .ok_or_else(|| member_error(d, &m.relative, "invalid dependency"))?;
            policy.check_graph(modules.iter().map(|(_, m)| m), Span::dummy(), d);
            if d.has_errors() {
                return Err(member_error(d, &m.relative, "invalid dependency grants"));
            }
        }
    }
    members.retain(chosen);
    Ok(members)
}

fn validate_member(
    root: &Path,
    path: &str,
    d: &mut DiagBag,
    dirs: &mut BTreeSet<(u64, u64)>,
    names: &mut BTreeSet<String>,
    manifest_budget: &mut usize,
) -> Result<Member, String> {
    if path.contains(['\\', ':', '*', '?', '"'])
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|s| matches!(s, "" | "." | "..") || s.eq_ignore_ascii_case("vendor"))
    {
        return Err("expected a clean relative member path outside vendor".into());
    }
    let dir = admission::confined(&root.join(path))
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
    let mut count = 0;
    let mut source_bytes = 0usize;
    for entry in fs::read_dir(&dir).map_err(|e| format!("cannot list sources: {e}"))? {
        let entry = entry.map_err(|e| format!("cannot read directory entry: {e}"))?;
        if entry
            .path()
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("sx"))
        {
            count += 1;
            if count > 256 {
                return Err("too many source files".into());
            }
            let meta = entry.metadata().map_err(|e| e.to_string())?;
            source_bytes =
                source_bytes.saturating_add(usize::try_from(meta.len()).unwrap_or(usize::MAX));
            if !entry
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
    }
    let manifest = lockfile::read_limited(&file, Some((meta.dev(), meta.ino())), *manifest_budget)
        .map_err(|e| format!("cannot read silex.toml: {e}"))?;
    *manifest_budget -= manifest.len();
    let policy = BuildPolicy::workspace_index(&manifest, d)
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
    Ok(Member {
        name,
        dir: dir.clone(),
        manifest,
        policy,
        identity: (meta.dev(), meta.ino()),
        files: Rc::default(),
        packages: vec![],
        budget: lockfile::LIMIT,
        source_bytes,
        relative: relative.to_str().ok_or("invalid member path")?.to_owned(),
        nested: Vec::new(),
    })
}

pub(super) fn resolve(
    input: &Path,
    selected: Option<&str>,
    cmd: &str,
    d: &mut DiagBag,
) -> Option<Result<Vec<Member>, (bool, String)>> {
    let direct = resolve_package_root(input);
    let root = direct.or_else(|| (cmd == "fmt").then(|| input.parent()).flatten())?;
    let file = root.join("silex.toml");
    let file = match admission::confined(&file) {
        Ok(path) => Some(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            // Classify the rejected input only. Never admit a symlink target.
            let virtual_root = file
                .canonicalize()
                .ok()
                .and_then(|p| lockfile::read_input(&p).ok())
                .is_some_and(|text| workspace_members(&text).is_some());
            if cmd == "fmt" && !virtual_root && selected.is_none() {
                return None;
            }
            if !virtual_root && selected.is_none() {
                d.push(Diagnostic::error(
                    ErrorCode::E0506_INVALID_MANIFEST,
                    Span::dummy(),
                    e.to_string(),
                ));
                return Some(Err((false, e.to_string())));
            }
            return Some(Err((true, e.to_string())));
        }
    };
    let paths = file
        .as_deref()
        .and_then(|path| lockfile::read_input(path).ok())
        .and_then(|text| workspace_members(&text));
    let Some(paths) = paths else {
        if cmd == "fmt" {
            let path = admission::confined(input).ok()?;
            let start = if path.is_dir() {
                path.as_path()
            } else {
                path.parent().unwrap_or(path.as_path())
            };
            let manifest = start
                .ancestors()
                .map(|dir| dir.join("silex.toml"))
                .find(|candidate| candidate.exists())?;
            let text = lockfile::read_input(&manifest).ok()?;
            let Some(policy) = BuildPolicy::workspace_index(&text, d).filter(|_| !d.has_errors())
            else {
                return Some(Err((false, "invalid package manifest".into())));
            };
            if policy.uses_workspace() {
                return Some(Err((
                    true,
                    "select this member through its virtual workspace".into(),
                )));
            }
        }
        return None;
    };
    direct?;
    let file = file?;
    if selected.is_none() && matches!(cmd, "build" | "verify" | "inspect") {
        return Some(Err((
            true,
            "workspace command requires -p or --package".into(),
        )));
    }
    let root = file.parent()?;
    Some(
        paths
            .map_err(String::from)
            .and_then(|paths| {
                admission::validate_root(root, true).map_err(|e| e.to_string())?;
                validate(root, paths, selected, cmd, d)
            })
            .map_err(|e| (true, e)),
    )
}

pub fn dispatch(
    args: &[String],
    input: &Path,
    selected: Option<&str>,
    fmt: DiagFormat,
) -> Option<ExitCode> {
    let mut d = DiagBag::new();
    let cmd = if args[0] == "lock" && args.iter().any(|a| a == "--locked") {
        "check"
    } else {
        &args[0]
    };
    let Some(result) = resolve(input, selected, cmd, &mut d) else {
        return selected.map(|_| error(fmt, "package selection requires a workspace"));
    };
    let members = match result {
        Ok(m) => {
            if fmt == DiagFormat::Sarif && selected.is_none() {
                return Some(error(fmt, "workspace SARIF requires -p or --package"));
            }
            m
        }
        Err((is_ws, e)) => {
            if is_ws && fmt == DiagFormat::Sarif && selected.is_none() {
                return Some(error(fmt, "workspace SARIF requires -p or --package"));
            }
            if d.has_errors() {
                emit_diagnostics(fmt, &d, &SourceMap::new());
                return Some(ExitCode::FAILURE);
            }
            return Some(error(fmt, &e));
        }
    };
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
    if inputs.len() > 1
        && inputs.iter().any(|s| {
            matches!(
                resolve(Path::new(s), None, "fmt", &mut DiagBag::new()),
                Some(Ok(_) | Err((true, _)))
            )
        })
    {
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
