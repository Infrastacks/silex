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
    io,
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
    igvm: bool,
) -> Result<Vec<Member>, String> {
    if root.ancestors().any(|a| {
        a.file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("vendor"))
            && a.parent().is_some_and(|p| {
                !matches!(fs::symlink_metadata(p.join("silex.toml")),
                    Err(e) if e.kind() == io::ErrorKind::NotFound)
            })
    }) {
        return Err("cannot promote a vendored workspace to package authority".into());
    }
    let mut dirs = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut members = Vec::new();
    let mut edges = 0;
    let mut manifest_budget = lockfile::LIMIT;
    for path in paths {
        let member = validate_member(
            root,
            &path,
            d,
            &mut dirs,
            &mut names,
            &mut manifest_budget,
            igvm,
        )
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
    // fmt needs every member for preflight, even outside the selected closure.
    if cmd != "fmt" {
        members.retain(chosen);
    }
    Ok(members)
}

fn member_directory(root: &Path, path: &str) -> Result<(PathBuf, fs::Metadata), String> {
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
    Ok((dir, meta))
}

fn validate_member(
    root: &Path,
    path: &str,
    d: &mut DiagBag,
    dirs: &mut BTreeSet<(u64, u64)>,
    names: &mut BTreeSet<String>,
    manifest_budget: &mut usize,
    igvm: bool,
) -> Result<Member, String> {
    let (dir, meta) = member_directory(root, path)?;
    let relative = dir
        .strip_prefix(root)
        .map_err(|_| "member escapes workspace")?;
    if !dirs.insert((meta.dev(), meta.ino())) {
        return Err("duplicate member directory".into());
    }
    let file = dir.join("silex.toml");
    if admission::confined(&file).map_err(|e| format!("cannot resolve silex.toml: {e}"))? != file {
        return Err("invalid member manifest path".into());
    }
    admission::validate_root(&dir, true)
        .map_err(|e| format!("invalid lockfile, vendor or manifest: {e}"))?;
    let mut count = 0;
    let mut source_bytes = 0usize;
    let entries = fs::read_dir(&dir).map_err(|e| format!("cannot list sources: {e}"))?;
    for (index, entry) in entries.enumerate() {
        if index >= format::ENTRY_LIMIT {
            return Err("workspace member directory entry limit exceeded".into());
        }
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
    let policy = BuildPolicy::workspace_index(&manifest, d);
    // Indexing can fail before the selected member reaches admission.
    if igvm && d.has_errors() {
        diagnose_igvm_windows(d, |_| Some(&manifest));
    }
    let policy = policy.filter(|_| !d.has_errors()).ok_or_else(|| {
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

type Failure = (bool, String);
const SELECT_MEMBER: &str = "select this member through its virtual workspace";

fn manifest(dir: &Path) -> io::Result<Option<(PathBuf, String)>> {
    let file = match admission::confined(&dir.join("silex.toml")) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let text = lockfile::read_input(&file)?;
    Ok(Some((file, text)))
}

fn diagnostic(d: &mut DiagBag, code: ErrorCode, message: String) -> Failure {
    d.push(Diagnostic::error(code, Span::dummy(), message.clone()));
    (false, message)
}

pub(super) fn resolve(
    input: &Path,
    selected: Option<&str>,
    cmd: &str,
    d: &mut DiagBag,
) -> Option<Result<Vec<Member>, Failure>> {
    discover(
        input,
        selected,
        cmd,
        d,
        &mut format::Collection::default(),
        false,
    )
    .transpose()
}

fn fmt_root(
    input: &Path,
    source: bool,
    is_manifest: bool,
    selected: Option<&str>,
    d: &mut DiagBag,
) -> Result<PathBuf, Failure> {
    if is_manifest {
        let dir = input
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        return admission::confined(dir).map_err(|e| manifest_error(d, selected, &e));
    }
    let mut io_error = |e: io::Error| {
        diagnostic(
            d,
            ErrorCode::E0903_FMT_IO_ERROR,
            format!("{}: {e}", input.display()),
        )
    };
    // A trailing slash must not turn a bare system alias into a fmt root.
    let meta = if source {
        fs::symlink_metadata(input)
    } else {
        fs::symlink_metadata(input.components().collect::<PathBuf>())
    }
    .map_err(&mut io_error)?;
    if source && !meta.is_file() {
        return Err(io_error(io::Error::other("expected a regular .sx file")));
    }
    let mut path = admission::confined(input).map_err(&mut io_error)?;
    if source {
        path.pop();
    } else if !meta.is_dir() {
        return Err(io_error(io::Error::other("expected a .sx file")));
    }
    Ok(path)
}

fn discover(
    input: &Path,
    selected: Option<&str>,
    cmd: &str,
    d: &mut DiagBag,
    collection: &mut format::Collection,
    igvm: bool,
) -> Result<Option<Vec<Member>>, Failure> {
    let fmt = cmd == "fmt";
    let source = fmt && format::source(input);
    if source && selected.is_some() {
        return Err((true, "package selection requires a workspace".into()));
    }
    let is_manifest = input.file_name().is_some_and(|n| n == "silex.toml");
    let root = if fmt {
        fmt_root(input, source, is_manifest, selected, d)?
    } else if let Some(dir) = resolve_package_root(input) {
        dir.to_owned()
    } else {
        return Ok(None);
    };
    let mut non_member = false;
    let mut package = false;
    let mut workspace = None;
    for dir in root.ancestors() {
        if !fmt && dir != root {
            break;
        }
        let Some((file, text)) = manifest(dir).map_err(|e| manifest_error(d, selected, &e))? else {
            if fmt && is_manifest && dir == root {
                return Err(manifest_error(d, selected, &io::ErrorKind::NotFound.into()));
            }
            continue;
        };
        let Some(paths) = workspace_members(&text) else {
            if !fmt {
                return Ok(None);
            }
            let policy = BuildPolicy::workspace_index(&text, d)
                .filter(|_| !d.has_errors())
                .ok_or_else(|| (false, "invalid package manifest".into()))?;
            if !source && policy.uses_workspace() {
                return Err((true, SELECT_MEMBER.into()));
            }
            package = true;
            continue;
        };
        let paths = paths.map_err(|e| (true, e.into()))?;
        if source || dir != root {
            let relative = root.strip_prefix(dir).unwrap();
            let vendor = relative.iter().any(|s| s.eq_ignore_ascii_case("vendor"));
            if source {
                if vendor {
                    return Err((
                        true,
                        "cannot format vendored source inside a virtual workspace".into(),
                    ));
                }
                continue;
            }
            if is_manifest && workspace.is_some() && !package && !vendor {
                // Only an explicit virtual manifest can cross a disjoint workspace.
                // Check canonical paths in both directions at every outer root.
                for path in paths {
                    let (member, _) = member_directory(dir, &path).map_err(|e| (true, e))?;
                    if member.starts_with(&root) || root.starts_with(&member) {
                        return Err((true, SELECT_MEMBER.into()));
                    }
                }
                continue;
            }
            if package
                || workspace.is_some()
                || is_manifest
                || vendor
                || paths.iter().any(|path| {
                    let member = Path::new(path);
                    member.starts_with(relative) || relative.starts_with(member)
                })
            {
                return Err((true, SELECT_MEMBER.into()));
            }
            non_member = true;
            continue;
        }
        // Defer dispatch until outer virtual workspaces have had a chance
        // to reject a nested workspace inside a member or vendor directory.
        workspace = Some((file, paths));
    }
    if non_member {
        collection
            .preflight(input, &root, None)
            .map_err(|e| (true, e.to_string()))?;
    }
    let Some((file, paths)) = workspace else {
        return Ok(None);
    };
    if selected.is_none() && matches!(cmd, "build" | "verify" | "inspect") {
        return Err((true, "workspace command requires -p or --package".into()));
    }
    let root = file.parent().unwrap();
    admission::validate_root(root, true).map_err(|e| (true, e.to_string()))?;
    let mut members = validate(root, paths, selected, cmd, d, igvm).map_err(|e| (true, e))?;
    if fmt {
        for m in &members {
            format::Collection::default()
                .preflight(input, &m.dir, Some(m))
                .map_err(|e| (true, e.to_string()))?;
        }
        members.retain(|m| selected.is_none_or(|key| key == m.name));
    }
    Ok(Some(members))
}

fn manifest_error(d: &mut DiagBag, selected: Option<&str>, e: &io::Error) -> Failure {
    if selected.is_some() {
        (true, e.to_string())
    } else {
        diagnostic(d, ErrorCode::E0506_INVALID_MANIFEST, e.to_string())
    }
}

fn emit_failure(fmt: DiagFormat, d: &DiagBag) -> ExitCode {
    emit_diagnostics(fmt, d, &SourceMap::new());
    if d.items()
        .iter()
        .any(|item| item.code == ErrorCode::E0903_FMT_IO_ERROR)
    {
        ExitCode::from(2)
    } else {
        ExitCode::FAILURE
    }
}

pub fn dispatch(
    args: &[String],
    input: &Path,
    selected: Option<&str>,
    fmt: DiagFormat,
    igvm: bool,
) -> Option<ExitCode> {
    dispatch_with_inputs(
        args,
        input,
        selected,
        fmt,
        &mut format::Collection::default(),
        igvm,
    )
}

fn dispatch_with_inputs(
    args: &[String],
    input: &Path,
    selected: Option<&str>,
    fmt: DiagFormat,
    collection: &mut format::Collection,
    igvm: bool,
) -> Option<ExitCode> {
    let mut d = DiagBag::new();
    let cmd = if args[0] == "lock" && args.iter().any(|a| a == "--locked") {
        "check"
    } else {
        &args[0]
    };
    let Some(result) = discover(input, selected, cmd, &mut d, collection, igvm).transpose() else {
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
                return Some(emit_failure(fmt, &d));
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
        return format::command(format::Collection::default(), &flags, Some(m));
    }
    let mut collection = format::Collection::default();
    if inputs.len() > 1 {
        if selected.is_some() {
            return error(diag, "expected one workspace root");
        }
        let mut errors = DiagBag::new();
        for input in &inputs {
            let mut d = DiagBag::new();
            let message = match discover(
                Path::new(input),
                None,
                "fmt",
                &mut d,
                &mut collection,
                false,
            ) {
                Ok(Some(_)) => "a workspace must be the only fmt input".into(),
                Err((true, message)) => message,
                Err((false, _)) => {
                    errors.extend(d);
                    continue;
                }
                Ok(None) => continue,
            };
            errors.push(Diagnostic::error(
                ErrorCode::E0513_INVALID_WORKSPACE,
                Span::dummy(),
                message,
            ));
        }
        if errors.has_errors() {
            return emit_failure(diag, &errors);
        }
    }
    if let [input] = inputs.as_slice()
        && let Some(status) = dispatch_with_inputs(
            args,
            Path::new(input),
            selected,
            diag,
            &mut collection,
            false,
        )
    {
        return status;
    }
    if selected.is_some() {
        return error(diag, "expected one workspace root");
    }
    format::command(collection, &args[1..], None)
}

pub fn boot_windows(
    mode: &mut super::BuildMode,
    cli: &[(&str, &str)],
    policy: Option<&BuildPolicy>,
) -> Result<(), Box<Diagnostic>> {
    use silex_typeck::manifest::boot_number;
    let mmio = policy.and_then(|p| p.boot_mmio.as_deref());
    let dma = policy.and_then(|p| p.dma_shared_bytes);
    if cli.is_empty() && mmio.is_none() && dma.is_none() {
        return Ok(());
    }
    if mode.boot.is_none() {
        return Err(Box::new(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            "boot windows require a freestanding x86_64 PVH or Multiboot2 image",
        )));
    }
    let igvm = matches!(
        mode.boot,
        Some(silex_codegen_mlir::boot_image::Format::IgvmSevSnp)
    );
    let invalid = |msg: String| {
        if igvm {
            return Box::new(igvm_windows_error(Span::dummy()));
        }
        Box::new(Diagnostic::error(
            ErrorCode::E0609_BOOT_IMAGE_LINK_FAILED,
            Span::dummy(),
            msg,
        ))
    };
    for &(base, size) in mmio.unwrap_or_default() {
        mode.windows.push(base, size).map_err(invalid)?;
    }
    if let Some(size) = dma {
        mode.windows.set_dma(size).map_err(invalid)?;
    }
    for &(flag, arg) in cli {
        let bad = || invalid(format!("invalid {flag} value"));
        if flag == "--boot-mmio" {
            let (base, size) = arg.split_once(':').ok_or_else(bad)?;
            let base = if base.starts_with("0x") {
                boot_number(base)
            } else {
                u64::from_str_radix(base, 16).ok()
            };
            mode.windows
                .push(base.ok_or_else(bad)?, boot_number(size).ok_or_else(bad)?)
                .map_err(invalid)?;
        } else {
            mode.windows
                .set_dma(boot_number(arg).ok_or_else(bad)?)
                .map_err(invalid)?;
        }
    }
    if igvm && (!mode.windows.regions().is_empty() || mode.windows.dma_bytes().is_some()) {
        return Err(Box::new(igvm_windows_error(Span::dummy())));
    }
    Ok(())
}

fn igvm_windows_error(span: Span) -> Diagnostic {
    Diagnostic::error(
        ErrorCode::E0604_UNSUPPORTED_TARGET,
        span,
        "SEV-SNP IGVM does not support MMIO or shared DMA windows",
    )
}

// The manifest parser accepts windows under [boot] only. Give the same
// target diagnostic for the [build] spelling without accepting new keys.
pub(super) fn diagnose_igvm_windows<'a>(
    d: &mut DiagBag,
    source: impl Fn(silex_diag::FileId) -> Option<&'a str>,
) {
    let mut result = DiagBag::new();
    for item in d.items() {
        let span = item.span;
        if item.message == "unknown build setting"
            && let Some(file) = source(span.file)
            && let Some(line) = file.get(span.start as usize..span.end as usize)
            && let Some((key, _)) = line.split_once('=')
            && matches!(key.trim(), "boot_mmio" | "dma_shared_bytes")
        {
            result.push(igvm_windows_error(span));
        } else {
            result.push(item.clone());
        }
    }
    *d = result;
}
