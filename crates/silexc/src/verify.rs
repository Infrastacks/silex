//! Offline verification reads one snapshot of the image and never runs it.
use super::{
    BuildMode, BuildPolicy, DiagBag, Diagnostic, ErrorCode, ExitCode, Path, SourceMap, Span,
    admission, cache, lockfile, native_verify, sha256,
};
use ErrorCode::{
    E0506_INVALID_MANIFEST as MANIFEST, E0604_UNSUPPORTED_TARGET as TARGET,
    E0607_BINARY_VERIFY_FAILED as BINARY,
};
use native_verify::RuntimeUnits;
use silex_ast::{CapKind, FsMode};
use silex_diag::json::JsonWriter;
use silex_typeck::PackageId;
use std::collections::BTreeMap;

type Policies = BTreeMap<PackageId, BuildPolicy>;
type Failure = (ErrorCode, String);

fn load(path: &Path, selected: Option<&str>, d: &mut DiagBag) -> Option<Policies> {
    let member = match super::workspace::resolve(path, selected, "verify", d) {
        Some(Ok(mut members)) => members.pop(),
        Some(Err((_, e))) => {
            if !d.has_errors() {
                d.push(Diagnostic::error(
                    ErrorCode::E0513_INVALID_WORKSPACE,
                    Span::dummy(),
                    e,
                ));
            }
            return None;
        }
        None if selected.is_some() => {
            d.push(Diagnostic::error(
                ErrorCode::E0513_INVALID_WORKSPACE,
                Span::dummy(),
                "expected workspace",
            ));
            return None;
        }
        None => None,
    };
    let path = admission::confined(path).ok()?;
    if path.file_name()? != "silex.toml" || !path.is_file() {
        return None;
    }
    let mut sources = SourceMap::new();
    let (mut root, dir) = if let Some(m) = &member {
        (m.policy.clone(), Some(m.dir.clone()))
    } else {
        BuildPolicy::discover_with_reader(&path, &mut sources, d, None, lockfile::read_input)?
    };
    if member.is_none() && root.uses_workspace() {
        d.push(Diagnostic::error(
            ErrorCode::E0513_INVALID_WORKSPACE,
            Span::dummy(),
            "expected virtual workspace",
        ));
        return None;
    }
    admission::bind_settings(&mut root);
    let base = member.as_ref().map_or(path.parent()?, |m| m.dir.as_path());
    if dir.as_deref() != Some(base) || d.has_errors() {
        return None;
    }
    let locked = !root.dependencies.is_empty();
    admission::validate_root(base, locked).ok()?;
    root.check_dependencies(Span::dummy(), d);
    if d.has_errors() {
        return None;
    }
    if locked {
        let mut cache = cache::Cache::new(None, true, BuildMode::default());
        let (packages, _) = lockfile::verify(base, &root, member.as_ref(), &mut cache, d)?;
        let mut modules = vec![];
        lockfile::load(
            packages,
            &mut root,
            &mut modules,
            &mut vec![],
            &mut sources,
            d,
        )?;
        root.check_graph(modules.iter().map(|(_, m)| m), Span::dummy(), d);
        if d.has_errors() {
            return None;
        }
    }
    let mut policies = Policies::new();
    for (key, (lock_digest, p)) in std::mem::take(&mut root.loaded_dependencies) {
        policies.insert(PackageId::Dep { key, lock_digest }, p);
    }
    policies.insert(PackageId::Root, root);
    Some(policies)
}

fn authorized(p: &Policies) -> Result<RuntimeUnits, Failure> {
    let mut units = RuntimeUnits::default();
    let mut rw = false;
    for k in p.values().flat_map(|m| &m.capabilities) {
        match k {
            CapKind::Fs { mode, .. } => {
                units.fs = true;
                rw |= *mode == FsMode::ReadWrite;
            }
            CapKind::Net | CapKind::NetListen(_) | CapKind::NetAllowHost(_) => {
                units.net = true;
                units.reactor = true;
            }
            CapKind::ProcExec(_) => units.proc = true,
            CapKind::Args => units.args = true,
            CapKind::Clock => units.clock = true,
            CapKind::Rng => units.rng = true,
            CapKind::Thread => units.thread = true,
            CapKind::Sandbox => units.sandbox = true,
            CapKind::Stdio => units.stdio = true,
            _ => {}
        }
    }
    if (units.proc && rw)
        || (units.sandbox && (units.proc || units.net))
        || (units.stdio && !units.sandbox)
    {
        return Err((TARGET, "incompatible executable grants".into()));
    }
    Ok(units)
}
fn write_units(w: &mut JsonWriter, key: &str, u: RuntimeUnits) {
    w.key(key);
    w.begin_array();
    for (name, enabled) in [
        ("args", u.args),
        ("clock", u.clock),
        ("rng", u.rng),
        ("fs", u.fs),
        ("net", u.net),
        ("proc", u.proc),
        ("reactor", u.reactor),
        ("sandbox", u.sandbox),
        ("stdio", u.stdio),
        ("thread", u.thread),
    ] {
        if enabled {
            w.str_val(name);
        }
    }
    w.end_array();
}
fn verify(args: &[String]) -> Result<String, Failure> {
    let mut exe = None;
    let mut selected = None;
    let mut manifest = None;
    let mut target = None;
    let mut pin = None;
    let mut profile = None;
    let mut it = args.iter().map(String::as_str);
    while let Some(arg) = it.next() {
        if let Some(name) = arg.strip_prefix("--cpu-profile=") {
            if profile.is_some() {
                return Err((TARGET, "duplicate --cpu-profile".into()));
            }
            profile = Some(
                name.parse::<super::CpuProfile>()
                    .map_err(|e| (TARGET, e.into()))?,
            );
            continue;
        }
        let slot = match arg {
            "--no-cache" | "--json" | "--diag=json" => continue,
            "-p" | "--package" => &mut selected,
            "--manifest" => &mut manifest,
            "--target" => &mut target,
            "--expected-sha256" => &mut pin,
            s if !s.starts_with('-') && exe.is_none() => {
                exe = Some(s);
                continue;
            }
            _ => return Err((BINARY, "unexpected verify argument".into())),
        };
        let code = if matches!(arg, "-p" | "--package") {
            ErrorCode::E0513_INVALID_WORKSPACE
        } else if arg == "--manifest" {
            MANIFEST
        } else if arg == "--target" {
            TARGET
        } else {
            BINARY
        };
        if slot.is_some() {
            return Err((code, format!("duplicate {arg}")));
        }
        *slot = Some(
            it.next()
                .filter(|v| !v.starts_with("--"))
                .ok_or_else(|| (code, format!("missing value for {arg}")))?,
        );
    }
    let manifest =
        manifest.ok_or_else(|| (MANIFEST, "verify requires --manifest silex.toml".into()))?;
    let mut d = DiagBag::new();
    let policies = load(Path::new(manifest), selected, &mut d).ok_or_else(|| {
        let code = match d.items().first().map(|item| item.code) {
            Some(ErrorCode::E0513_INVALID_WORKSPACE) => ErrorCode::E0513_INVALID_WORKSPACE,
            Some(TARGET) => TARGET,
            _ => MANIFEST,
        };
        (
            code,
            d.items().first().map_or_else(
                || "invalid manifest or lockfile".into(),
                |item| item.message.clone(),
            ),
        )
    })?;
    let target = target.unwrap_or(silex_ir::HOST);
    if !matches!(
        target,
        "aarch64-apple-darwin" | "aarch64-unknown-linux-gnu" | "x86_64-unknown-linux-gnu"
    ) {
        return Err((
            TARGET,
            "expected a supported hosted executable target".into(),
        ));
    }
    let profile = profile
        .or(policies[&PackageId::Root].cpu_profile)
        .unwrap_or_default();
    if !profile.supports(target) {
        return Err((TARGET, "incompatible CPU profile".into()));
    }
    let units = authorized(&policies)?;
    let policy =
        native_verify::policy_descriptor_from_policies(&policies).map_err(|e| (MANIFEST, e))?;
    let sandbox = native_verify::sandbox_from_policies(&policies).map_err(|e| (MANIFEST, e))?;
    let exe = exe.ok_or_else(|| (BINARY, "missing executable".into()))?;
    let bytes = std::fs::read(exe).map_err(|e| (BINARY, e.to_string()))?;
    let digest = sha256::stream(bytes.as_slice()).map_err(|e| (BINARY, e.to_string()))?;
    if pin.is_some_and(|s| !s.eq_ignore_ascii_case(&digest)) {
        return Err((BINARY, "executable SHA-256 mismatch".into()));
    }
    let (linked, count) =
        native_verify::verify_profile_image(&bytes, target, units, &policy, &sandbox, profile)
            .map_err(|e| (BINARY, e))?;
    let mut w = JsonWriter::new();
    w.begin_object();
    w.field_bool("verified", true);
    w.field_str(
        "assurance",
        if pin.is_some() {
            "digest_pinned_structural"
        } else {
            "structural_trusted_compiler"
        },
    );
    w.field_str("executable", exe);
    w.field_str("sha256", &digest);
    w.field_str("target", target);
    w.field_str("cpu_profile", profile.name());
    w.field_str("manifest", manifest);
    write_units(&mut w, "authorized_units", units);
    write_units(&mut w, "linked_units", linked);
    w.field_str("policy_sha256", &sha256::digest(policy));
    w.field_opt_str(
        "sandbox_policy_sha256",
        units.sandbox.then(|| sha256::digest(sandbox)).as_deref(),
    );
    w.field_usize("import_count", count);
    w.end_object();
    Ok(w.finish())
}
pub fn command(args: &[String]) -> ExitCode {
    let json = args.iter().any(|a| a == "--json");
    match verify(args) {
        Ok(report) => {
            if json {
                println!("{report}");
            } else {
                println!("Verified executable");
            }
            ExitCode::SUCCESS
        }
        Err((code, message)) => {
            if json {
                let mut w = JsonWriter::new();
                w.begin_object();
                w.field_bool("verified", false);
                w.field_str("error_code", &code.as_str()[..5]);
                w.field_str("message", &message);
                w.end_object();
                println!("{}", w.finish());
            } else {
                let mut d = DiagBag::new();
                d.push(Diagnostic::error(code, Span::dummy(), message));
                super::emit_diagnostics(
                    if args.iter().any(|s| s == "--diag=json") {
                        super::DiagFormat::Json(None)
                    } else {
                        super::DiagFormat::Human
                    },
                    &d,
                    &SourceMap::new(),
                );
            }
            ExitCode::FAILURE
        }
    }
}
