use super::{
    BuildPolicy, DiagBag, Diagnostic, ErrorCode, Path, PathBuf, SourceMap, Span, TypedProgram,
    core_lib, fs, inspect::InspectInfo, lockfile, resolve_package_root,
};
use std::{io, os::unix::fs::MetadataExt};

pub use silex_typeck::manifest::valid_package_name;

pub fn normalize(file: &Path, root: Option<&Path>) -> String {
    if let Some(path) = file.to_str().and_then(silex_ast::embedded_source_path) {
        return path;
    }
    let relative = || {
        let name = file.file_name()?;
        let Some(root) = root else {
            return Some(PathBuf::from(name));
        };
        let dir = file.parent()?.canonicalize().ok()?;
        Some(dir.strip_prefix(root.canonicalize().ok()?).ok()?.join(name))
    };
    relative()
        .and_then(|p| p.into_os_string().into_string().ok())
        .unwrap_or_else(|| "<input>".into())
}

fn invalid(d: &mut DiagBag, msg: &str) {
    d.push(Diagnostic::error(
        ErrorCode::E0506_INVALID_MANIFEST,
        Span::dummy(),
        msg,
    ));
}

pub(super) fn macos_system_alias(part: &Path, meta: &fs::Metadata) -> Option<&'static Path> {
    #[cfg(target_os = "macos")]
    {
        if !meta.is_symlink() || meta.uid() != 0 {
            return None;
        }
        let expected = Path::new(match part.to_str()? {
            "/tmp" => "/private/tmp",
            "/var" => "/private/var",
            "/etc" => "/private/etc",
            _ => return None,
        });
        let after = fs::symlink_metadata(expected).ok()?;
        (fs::canonicalize(part).ok()? == expected && !after.is_symlink() && after.is_dir())
            .then_some(expected)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (part, meta);
        None
    }
}

pub(super) fn confined(input: &Path) -> io::Result<PathBuf> {
    // A trailing slash or /. makes lstat follow a directory symlink.
    let path: PathBuf = std::path::absolute(input)?.components().collect();
    for part in path.ancestors() {
        let meta = fs::symlink_metadata(part)?;
        if meta.is_symlink() && macos_system_alias(part, &meta).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "symlinked input",
            ));
        }
    }
    // Bind the canonical name to the input we inspected, before switching to
    // pinned-parent reads. Do not follow a replacement symlink at open time.
    let before = fs::symlink_metadata(&path)?;
    let real = path.canonicalize()?;
    let after = fs::symlink_metadata(&real)?;
    let matches = match macos_system_alias(&path, &before) {
        Some(expected) => real == expected && after.is_dir() && !after.is_symlink(),
        None => !before.is_symlink() && (before.dev(), before.ino()) == (after.dev(), after.ino()),
    };
    if !matches {
        return Err(io::Error::other("input changed during discovery"));
    }
    Ok(real)
}

pub(super) fn validate_root(root: &Path, require_lock_target: bool) -> io::Result<()> {
    for (name, dir) in [
        ("vendor", true),
        ("silex.lock", false),
        ("silex.toml", false),
    ] {
        if name == "silex.lock" && !require_lock_target {
            continue;
        }
        match fs::symlink_metadata(root.join(name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Ok(m) if if dir { m.is_dir() } else { m.is_file() } => (),
            _ => return Err(io::Error::other("invalid package entry")),
        }
    }
    Ok(())
}

pub struct Checked {
    pub programs: Vec<TypedProgram>,
    pub info: InspectInfo,
    pub package: Option<PathBuf>,
    pub manifest_name: Option<String>,
}

pub fn bind_settings(policy: &mut BuildPolicy) {
    if policy.config.is_empty() && policy.policy_aliases.is_empty() {
        return;
    }
    let mut bytes = Vec::new();
    for (key, value) in &policy.config {
        super::sha256::field(&mut bytes, "key", key.as_bytes());
        match value {
            silex_ast::Literal::Int { value, .. } => {
                super::sha256::field(&mut bytes, "u64", &value.to_le_bytes());
            }
            silex_ast::Literal::StaticStr(s) | silex_ast::Literal::ByteStr(s) => {
                super::sha256::field(&mut bytes, "string", s);
            }
            silex_ast::Literal::Bool(b) => {
                super::sha256::field(&mut bytes, "bool", &[u8::from(*b)]);
            }
            silex_ast::Literal::Byte(_) => unreachable!(),
        }
    }
    for (key, v) in &policy.policy_aliases {
        super::sha256::field(&mut bytes, "alias", key.as_bytes());
        super::sha256::field(&mut bytes, "value", v.as_bytes());
    }
    policy.config_digest = super::sha256::digest(bytes);
}
pub fn parse(
    tokens: Vec<silex_parser::lexer::Token>,
    policy: &BuildPolicy,
    d: &mut DiagBag,
) -> Option<silex_ast::Module> {
    silex_parser::parser::parse_configured(
        tokens,
        d,
        Some(silex_parser::parser::Settings {
            config: &policy.config,
            aliases: &policy.policy_aliases,
        }),
    )
}
pub fn admit(
    input: &Path,
    (cmd, allowed, member): (&str, Option<&str>, Option<&super::workspace::Member>),
    cache: &mut super::cache::Cache,
    portable: bool,
    layout: silex_ast::TargetLayout,
    s: &mut SourceMap,
    d: &mut DiagBag,
) -> Option<Checked> {
    let locked = cache.locked;
    let path = confined(input)
        .map_err(|e| {
            invalid(
                d,
                match e.kind() {
                    io::ErrorKind::NotFound => "missing input",
                    io::ErrorKind::InvalidInput => "symlinked input",
                    _ => "cannot access input",
                },
            );
        })
        .ok()?;
    let mut package = resolve_package_root(&path);
    let portable = portable || cmd == "inspect";
    let (mut policy, root) = if let Some(m) = member {
        if path != m.dir {
            invalid(d, "workspace directory changed");
            return None;
        }
        s.add_file("silex.toml", m.manifest.clone());
        (m.policy.clone(), Some(path.clone()))
    } else {
        BuildPolicy::discover_with_reader(
            &path,
            s,
            d,
            portable.then_some("silex.toml"),
            lockfile::read_input,
        )?
    };
    if d.has_errors() {
        return None;
    }
    let profile = cache.cli_profile.or(policy.cpu_profile).unwrap_or_default();
    if cmd != "lock"
        && (!profile.supports(layout.triple)
            || (profile != super::CpuProfile::Baseline
                && (cache.mode.freestanding
                    || cache.mode.boot.is_some()
                    || (matches!(cmd, "build" | "test") && !cache.mode.release))))
    {
        d.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            format!(
                "CPU profile {profile} requires a matching hosted release target, got {}",
                layout.triple
            ),
        ));
        return None;
    }
    cache.mode.cpu_profile = profile;
    if member.is_none() && policy.uses_workspace() {
        d.push(Diagnostic::error(
            ErrorCode::E0513_INVALID_WORKSPACE,
            Span::dummy(),
            "select this member through its virtual workspace",
        ));
        return None;
    }
    if root.is_none() && (locked || cmd == "lock") {
        invalid(d, "expected a project with silex.toml");
        return None;
    }
    bind_settings(&mut policy);
    if let Some(list) = allowed {
        let mut caps = std::collections::BTreeSet::new();
        for name in list.split(',') {
            let Some(
                cap @ (silex_ast::CapKind::Thread
                | silex_ast::CapKind::Clock
                | silex_ast::CapKind::Rng),
            ) = silex_ast::CapKind::parse(name)
            else {
                invalid(d, "invalid test capability");
                return None;
            };
            if policy.capabilities.contains(&cap) {
                caps.insert(cap);
            }
        }
        policy.test_caps = Some(caps);
    }
    let dir = package.or_else(|| path.parent())?;
    let base = root.as_deref().unwrap_or(dir);
    if root.is_some() || package.is_some() {
        validate_root(
            base,
            locked || cmd == "lock" || !policy.dependencies.is_empty(),
        )
        .map_err(|_| invalid(d, "invalid vendor directory, manifest or lockfile"))
        .ok()?;
    }
    if !policy.dependencies.is_empty() || cmd == "lock" {
        if dir != base
            || (package.is_none()
                && !path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("sx")))
        {
            invalid(
                d,
                "expected package root or a regular source directly in it",
            );
            return None;
        }
        package = Some(base);
    }
    let files = if let Some(m) = member {
        m.files
            .keys()
            .filter(|n| *n != "silex.toml")
            .map(|name| m.dir.join(name))
            .collect()
    } else if let Some(folder) = package {
        let collect = || -> io::Result<Vec<PathBuf>> {
            let mut paths = vec![];
            for entry in fs::read_dir(folder)? {
                let file = entry?.path();
                if file
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("sx"))
                {
                    if !fs::symlink_metadata(&file)?.is_file() {
                        return Err(io::Error::other("invalid source"));
                    }
                    paths.push(file);
                }
            }
            paths.sort();
            Ok(paths)
        };
        collect()
            .map_err(|_| invalid(d, "expected regular package sources"))
            .ok()?
    } else {
        vec![path.clone()]
    };
    // M19 permits creating the initial vendor digest even for graphs that
    // semantic admission rejects. Verification never takes this branch.
    let creating = cmd == "lock" && !locked;
    if creating {
        if let Some(m) = member {
            if let Err(e) =
                lockfile::publish_lock(base, &lockfile::render(&m.packages), Some(m.identity))
            {
                invalid(d, &e.to_string());
            }
        } else {
            lockfile::lock(base, &policy, d);
        }
        return Some(Checked {
            programs: vec![],
            info: InspectInfo::default(),
            package: None,
            manifest_name: None,
        });
    }
    let (packages, lock) = lockfile::verify(base, &policy, member, cache, d)?;
    if files.is_empty() && cmd != "lock" {
        invalid(d, "no .sx files found");
        return None;
    }
    let mut inputs = vec![];
    let mut parsed = vec![];
    for file in files {
        let text = if let Some(m) = member {
            m.files.get(file.file_name()?.to_str()?)?.clone()
        } else {
            lockfile::read_input(&file)
                .map_err(|_| invalid(d, "cannot read regular source file"))
                .ok()?
        };
        let name = normalize(&file, root.as_deref());
        // Preserve the original diagnostic path contract for existing commands.
        let display = if portable {
            name.clone()
        } else if !policy.dependencies.is_empty() {
            file.display().to_string()
        } else if let Some(folder) = resolve_package_root(input) {
            folder.join(file.file_name()?).display().to_string()
        } else {
            input.display().to_string()
        };
        let id = s.add_file(display, text);
        let tokens = silex_parser::lexer::lex(id, &s.get(id)?.content, d);
        // On WASI, let the parser diagnose bare Fs as E0509. Report
        // target exclusion before policy parsing can mask it on WASM.
        if layout.is_wasm() {
            use silex_parser::lexer::TokenKind;
            for pair in tokens.windows(2) {
                if matches!(pair[0].kind, TokenKind::KwCap)
                    && matches!(&pair[1].kind,TokenKind::Ident(n) if n=="Mmio" || (n=="Fs" && layout.triple!="wasm32-wasip1"))
                {
                    d.push(Diagnostic::error(
                        ErrorCode::E0604_UNSUPPORTED_TARGET,
                        pair[1].span,
                        "unsupported WASM capability",
                    ));
                    return None;
                }
            }
        }
        let module = parse(tokens, &policy, d)?;
        if cmd == "test"
            && allowed.is_none()
            && module
                .items
                .iter()
                .any(|item| matches!(item,silex_ast::TopItem::Test(t) if !t.params.is_empty()))
        {
            d.push(Diagnostic::error(
                ErrorCode::E0503_MANIFEST_CAP_DENIED,
                module.span,
                "test RootCap requires --allow-caps",
            ));
            return None;
        }
        inputs.push((name.clone(), id));
        parsed.push((name, module));
    }
    if d.has_errors() {
        return None;
    }
    lockfile::load(packages, &mut policy, &mut parsed, &mut inputs, s, d)?;
    if d.has_errors() {
        return None;
    }
    if cmd == "check"
        && cache
            .lookup(
                layout,
                package.is_some(),
                root.is_some().then_some(policy.config_digest.as_str()),
                lock.as_deref(),
                &mut inputs,
                s,
            )
            .map_err(|err| d.push(super::cache::directory_error(&err)))
            .ok()?
    {
        return Some(Checked {
            programs: vec![],
            info: InspectInfo::default(),
            package: None,
            manifest_name: None,
        });
    }
    if parsed.is_empty() {
        return Some(Checked {
            programs: vec![],
            info: InspectInfo::default(),
            package: None,
            manifest_name: None,
        });
    }
    // Only the local manifest names the output. A parent may supply policy.
    let manifest_name = policy
        .package_name
        .clone()
        .filter(|_| root.as_deref() == package);
    let (programs, info) = core_lib::check(
        &parsed,
        policy,
        cmd == "test",
        cmd == "inspect",
        layout,
        s,
        d,
    )?;
    if d.has_errors() {
        return None;
    }
    Some(Checked {
        programs,
        info,
        package: package.map(Path::to_owned),
        manifest_name,
    })
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn system_aliases_resolve_as_leaves_and_ancestors() {
        for alias in ["/tmp", "/var", "/etc"] {
            let expected = PathBuf::from(format!("/private{alias}"));
            for path in [alias.to_owned(), format!("{alias}/")] {
                assert_eq!(confined(Path::new(&path)).unwrap(), expected);
            }
        }
        for path in ["/var/log", "/etc/hosts"] {
            assert_eq!(
                confined(Path::new(path)).unwrap(),
                PathBuf::from(format!("/private{path}"))
            );
        }
    }

    #[test]
    fn tmp_descendants_reject_user_symlinks() {
        let dir = PathBuf::from(format!("/tmp/silex-admission-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let link = dir.join("link");
        symlink(".", &link).unwrap();
        let resolved = confined(&dir);
        let results = [link.clone(), link.join(""), link.join("link")].map(|p| confined(&p));
        fs::remove_file(link).unwrap();
        fs::remove_dir(&dir).unwrap();
        assert_eq!(
            resolved.unwrap(),
            Path::new("/private/tmp").join(dir.file_name().unwrap())
        );
        for result in results {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(error.to_string(), "symlinked input");
        }
    }
}
