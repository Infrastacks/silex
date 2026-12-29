#![forbid(unsafe_code)]
//! `silexc` — Silex v2.16 compiler CLI.

mod admission;
mod cache;
mod core_lib;
mod format;
mod inspect;
mod lockfile;
mod native;
mod sarif;
mod sha256;
mod validators;
mod verify;
mod workspace;
use silex_codegen_cranelift::{
    CodegenOptions, bundle_archive, emit_all_with_proofs, merge_caps_json, merge_headers,
};
use silex_codegen_mlir::native_verify;
use silex_codegen_mlir::{
    CpuProfile, ReleaseArtifacts, ReleaseCodegenOptions, emit_release_with_cache,
};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use silex_ast::Module;
use silex_diag::{DiagBag, Diagnostic, ErrorCode, SourceMap, Span};
use silex_typeck::{BuildPolicy, TypedProgram};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiagFormat<'a> {
    Human,
    Json(Option<&'a str>),
    Sarif,
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> std::io::Result<Self> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = env::temp_dir().join(format!(
            "{prefix}-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    run(&args, None)
}
fn run(args: &[String], member: Option<&workspace::Member>) -> ExitCode {
    let name = member.map(|m| m.name.as_str());
    if args == ["--version"]
        || args == ["--version", "--no-cache"]
        || args == ["--no-cache", "--version"]
    {
        println!("silexc {}", silex_diag::COMPILER_VERSION);
        return ExitCode::SUCCESS;
    }
    if args.first().is_some_and(|a| a == "--version")
        || matches!(args, [a,b,..] if a == "--no-cache" && b == "--version")
    {
        eprintln!("Usage: silexc [--no-cache] --version");
        return ExitCode::from(2);
    }
    if matches!(args, [a, ..] if matches!(a.as_str(), "--help" | "-h") && args.len() > 1 && args[1..].iter().any(|s| s == "--version"))
    {
        eprintln!("Usage: silexc --help");
        return ExitCode::from(2);
    }
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let cmd = args[0].as_str();
    if cmd == "verify" {
        return verify::command(&args[1..]);
    }
    if cmd == "fmt" {
        return workspace::fmt(args, member);
    }
    if cmd == "--explain" || cmd.starts_with("--explain=") {
        let key = match args {
            [_, key] if cmd == "--explain" => key,
            [_] => cmd.strip_prefix("--explain=").unwrap_or(""),
            _ => "",
        };
        for code in ErrorCode::ALL {
            let name = code.as_str();
            if key.eq_ignore_ascii_case(name) || key.eq_ignore_ascii_case(&name[..5]) {
                println!("{name}\n{}", code.explanation());
                return ExitCode::SUCCESS;
            }
        }
        eprintln!("Unknown error code '{key}'. Expected --explain E0412 or a full code name.");
        return ExitCode::from(2);
    }
    let mut cache_dir = None;
    let mut no_cache = false;
    let mut stats = false;
    let mut verbose = false;
    let mut locked = false;
    let mut diag_fmt = if args.iter().any(|a| a == "--diag=sarif") {
        DiagFormat::Sarif
    } else if args.iter().any(|arg| arg == "--diag=json") {
        DiagFormat::Json(name)
    } else {
        DiagFormat::Human
    };
    let mut sources = SourceMap::new();
    let mut diags = DiagBag::new();
    let emit_diagnostics = |fmt, bag: &DiagBag, sources: &SourceMap| {
        render_diagnostics(fmt, cmd == "inspect", bag, sources);
    };
    let initial_format = diag_fmt;
    let usage_error = move |message: &str| {
        if initial_format != DiagFormat::Sarif {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
        // A flag value can contain a host path. Keep the option name in SARIF.
        let message = if message.contains(['/', '\\']) {
            message
                .split_once(": ")
                .map_or(message, |(reason, _)| reason)
        } else {
            message
        };
        let mut errors = DiagBag::new();
        errors.push(Diagnostic::error(
            ErrorCode::E0506_INVALID_MANIFEST,
            Span::dummy(),
            message,
        ));
        emit_diagnostics(initial_format, &errors, &SourceMap::new());
        ExitCode::from(2)
    };
    let mut ast_json = false;
    let mut path: Option<String> = None;
    let mut selected = None;

    let mut sim = false;
    let mut require_wasm = false;
    let mut strict = false;
    let mut gpu_error = None;
    let mut mode = BuildMode::default();
    let mut boot = None;
    let mut tee = None;
    let mut vcpus = None;
    let mut windows = Vec::new();
    let mut debug = false;
    let mut release = false;
    let mut dev = false;
    let mut out = None;
    let mut target = None;
    let mut cli_profile = None;
    let mut allow_caps = None;
    let mut pkg_name_override: Option<String> = None;
    let mut emit = None;
    let mut iter = args[1..].iter();
    while let Some(arg) = iter.next() {
        let (flag, value) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
        if matches!(flag, "--boot-mmio" | "--boot-dma-shared") {
            let value = value
                .or_else(|| iter.next().map(String::as_str))
                .unwrap_or("");
            windows.push((flag, value));
            continue;
        }
        if matches!(flag, "--boot-format" | "--boot-tee" | "--boot-vcpus") {
            let slot = if flag == "--boot-format" {
                &mut boot
            } else if flag == "--boot-vcpus" {
                &mut vcpus
            } else {
                &mut tee
            };
            *slot = Some(if slot.is_some() {
                ""
            } else {
                value.unwrap_or("")
            });
            continue;
        }
        if matches!(cmd, "check" | "build" | "test" | "lock" | "inspect")
            && matches!(arg.as_str(), "-p" | "--package")
        {
            let Some(value) = iter
                .next()
                .filter(|v| !v.starts_with('-') && selected.is_none())
            else {
                return workspace::error(diag_fmt, "expected one package name");
            };
            selected = Some(value.as_str());
            continue;
        }
        if matches!(cmd, "check" | "build" | "test" | "lock" | "inspect") && arg == "--no-cache" {
            no_cache = true;
            continue;
        }
        if matches!(cmd, "check" | "build") {
            match arg.as_str() {
                "--verbose" if cmd == "build" => {
                    verbose = true;
                    continue;
                }
                "--stats" => {
                    stats = true;
                    continue;
                }
                "--cache-dir" => {
                    let Some(dir) = iter
                        .next()
                        .filter(|s| !s.is_empty() && !s.starts_with("--"))
                    else {
                        return usage_error("--cache-dir requires a path");
                    };
                    cache_dir = Some(PathBuf::from(dir));
                    continue;
                }
                _ if arg.starts_with("--cache-dir=") => {
                    let dir = &arg["--cache-dir=".len()..];
                    if dir.is_empty() {
                        return usage_error("--cache-dir requires a path");
                    }
                    cache_dir = Some(PathBuf::from(dir));
                    continue;
                }
                _ => (),
            }
        }
        if matches!(cmd, "build" | "check" | "inspect" | "test")
            && let Some(name) = arg.strip_prefix("--cpu-profile=")
        {
            let Ok(profile) = name.parse::<CpuProfile>() else {
                diags.push(Diagnostic::error(
                    ErrorCode::E0604_UNSUPPORTED_TARGET,
                    Span::dummy(),
                    "unknown CPU profile",
                ));
                emit_diagnostics(diag_fmt, &diags, &sources);
                return ExitCode::FAILURE;
            };
            cli_profile = Some(profile);
            continue;
        }
        if matches!(cmd, "build" | "check" | "inspect") {
            if arg == "--freestanding" {
                mode.freestanding = true;
                continue;
            }
            if arg == "--max-stack-bytes" || arg.starts_with("--max-stack-bytes=") {
                let n = arg
                    .strip_prefix("--max-stack-bytes=")
                    .or_else(|| iter.next().map(String::as_str));
                mode.limit = n.and_then(|s| s.parse::<u64>().ok()).filter(|&n| n > 0);
                if mode.limit.is_none() {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0606_STACK_BUDGET_EXCEEDED,
                        Span::dummy(),
                        "--max-stack-bytes requires a positive integer",
                    ));
                    emit_diagnostics(diag_fmt, &diags, &sources);
                    return ExitCode::from(2);
                }
                continue;
            }
        }
        if matches!(cmd, "check" | "inspect") && (arg == "--target" || arg.starts_with("--target="))
            || cmd == "build"
            || cmd == "test" && (arg == "--emit" || arg.starts_with("--emit="))
        {
            let (key, inline) = arg
                .split_once('=')
                .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
            if matches!(
                key,
                "--out" | "--target" | "--emit" | "--name" | "--pkg-name"
            ) {
                if matches!(key, "--name" | "--pkg-name") {
                    pkg_name_override = Some(
                        inline
                            .or_else(|| iter.next().map(String::as_str))
                            .unwrap_or("")
                            .to_owned(),
                    );
                    continue;
                }
                if key == "--target" {
                    let value = inline
                        .or_else(|| iter.next().map(String::as_str))
                        .unwrap_or("");
                    if silex_ir::validate_target(Some(value), &mut diags).is_none() {
                        emit_diagnostics(diag_fmt, &diags, &sources);
                        return ExitCode::from(2);
                    }
                    target = Some(value.to_owned());
                    continue;
                }
                let Some(value) = inline
                    .or_else(|| {
                        iter.next()
                            .map(String::as_str)
                            .filter(|s| !s.starts_with('-'))
                    })
                    .filter(|s| !s.is_empty() && !s.starts_with("--"))
                else {
                    return usage_error(&format!("missing value for {key}"));
                };
                if key == "--out" {
                    out = Some(PathBuf::from(value));
                } else {
                    if value.split(',').any(|v| {
                        !matches!(
                            v,
                            "obj"
                                | "exe"
                                | "staticlib"
                                | "c-header"
                                | "lib"
                                | "wasm"
                                | "h"
                                | "header"
                                | "caps"
                                | "ir"
                                | "llvm-ir"
                                | "mlir"
                                | "ptx"
                                | "spv"
                                | "spv-bin"
                        )
                    }) {
                        return usage_error(&format!("invalid emission list: {value}"));
                    }
                    if cmd == "test"
                        && value
                            .split(',')
                            .any(|v| !matches!(v, "mlir" | "ptx" | "spv" | "spv-bin"))
                    {
                        gpu_error = Some("test validation supports only mlir,ptx,spv,spv-bin");
                    }
                    emit = Some(value);
                }
                continue;
            }
        }
        match arg.as_str() {
            "--gpu=sim" if cmd == "test" => sim = true,
            a if a.starts_with("--gpu=") => gpu_error = Some("only silexc test supports --gpu=sim"),
            "--require-wasm-tools" if cmd == "build" => require_wasm = true,
            "--require-gpu-tools" if matches!(cmd, "test" | "build") => strict = true,
            "-g" | "--debug-info" => debug = true,
            "--release" if cmd == "build" || cmd == "test" => release = true,
            a if cmd == "test" && a.starts_with("--allow-caps=") => {
                allow_caps = Some(&a["--allow-caps=".len()..]);
            }
            "--dev" if matches!(cmd, "build" | "test") => dev = true,
            "--locked" if matches!(cmd, "check" | "build" | "test" | "inspect" | "lock") => {
                locked = true;
            }
            "--json" if cmd == "inspect" => (),
            "--diag=sarif" if matches!(cmd, "check" | "build" | "lock" | "inspect") => {
                diag_fmt = DiagFormat::Sarif;
            }
            "--diag=json" => diag_fmt = DiagFormat::Json(name),
            "--diag=human" => diag_fmt = DiagFormat::Human,
            "--ast=json" | "--emit=ast-json" if cmd == "parse" => ast_json = true,
            a if a.starts_with('-') => {
                return usage_error(&format!("unknown flag: {a}"));
            }
            _ if path.is_some() => {
                return usage_error("expected one input file");
            }
            a => path = Some(a.to_string()),
        }
    }

    let layout = match silex_ast::TargetLayout::from_triple(target.as_deref()) {
        Ok(layout) => layout,
        Err(e) => {
            diags.push(Diagnostic::error(
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                Span::dummy(),
                e,
            ));
            emit_diagnostics(diag_fmt, &diags, &sources);
            return ExitCode::from(1);
        }
    };
    let normalized = emit
        .unwrap_or(if layout.is_wasm() {
            "wasm,header,caps"
        } else if debug {
            "obj,lib"
        } else if strict {
            "mlir,ptx,spv"
        } else {
            "obj,lib,header,caps"
        })
        .split(',')
        .map(|v| match v {
            "h" | "c-header" => "header",
            "staticlib" => "lib",
            _ => v,
        })
        .collect::<Vec<_>>()
        .join(",");
    let emit = normalized.as_str();
    if boot.is_some() || tee.is_some() || vcpus.is_some() {
        use silex_codegen_mlir::boot_image::Format;
        mode.boot = match (boot, tee) {
            (Some("pvh"), None) => Some(Format::Pvh),
            (Some("multiboot2"), None) => Some(Format::Multiboot2),
            (Some("igvm"), Some("sev-snp")) => Some(Format::IgvmSevSnp),
            (Some("igvm"), Some("tdx")) => Some(Format::IgvmTdx),
            _ => None,
        };
        if let Some(value) = vcpus
            && (boot != Some("igvm")
                || !value.bytes().all(|b| b.is_ascii_digit())
                || !value
                    .parse::<u8>()
                    .is_ok_and(|n| mode.windows.set_vcpus(n).is_ok()))
        {
            diags.push(Diagnostic::error(
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                Span::dummy(),
                "expected one --boot-vcpus=1..64 with --boot-format=igvm",
            ));
            emit_diagnostics(diag_fmt, &diags, &sources);
            return ExitCode::FAILURE;
        }
        if mode.boot.is_none()
            || cmd != "build"
            || !mode.freestanding
            || !release
            || dev
            || debug
            || emit != "exe"
            || layout.triple != "x86_64-unknown-none-elf"
        {
            let message = match (boot, tee) {
                (Some("igvm"), v) if !matches!(v, Some("sev-snp" | "tdx")) => {
                    "--boot-format=igvm requires --boot-tee=sev-snp or --boot-tee=tdx"
                }
                (v, Some(_)) if v != Some("igvm") => {
                    "--boot-tee is only valid with --boot-format=igvm"
                }
                _ => {
                    "--boot-format=pvh|multiboot2|igvm requires build --freestanding --release --emit=exe --target=x86_64-unknown-none-elf"
                }
            };
            diags.push(Diagnostic::error(
                ErrorCode::E0604_UNSUPPORTED_TARGET,
                Span::dummy(),
                message,
            ));
            emit_diagnostics(diag_fmt, &diags, &sources);
            return ExitCode::FAILURE;
        }
    }
    if let Err(e) = workspace::boot_windows(&mut mode, &windows, None) {
        diags.push(*e);
        emit_diagnostics(diag_fmt, &diags, &sources);
        return ExitCode::FAILURE;
    }
    if strict
        && !emit
            .split(',')
            .any(|v| matches!(v, "mlir" | "ptx" | "spv" | "spv-bin"))
    {
        gpu_error = Some("--require-gpu-tools requires mlir, ptx, spv or spv-bin output");
    }
    let Some(input_str) = path else {
        return usage_error("missing input file path");
    };

    if !matches!(
        cmd,
        "parse" | "check" | "build" | "test" | "lock" | "inspect"
    ) {
        return usage_error(&format!("unknown command: {cmd}"));
    }

    if debug
        && (cmd != "build"
            || (!release && emit.split(',').any(|k| k == "llvm-ir"))
            || layout.is_wasm()
            || sim
            || strict
            || emit
                .split(',')
                .any(|k| !matches!(k, "obj" | "lib" | "llvm-ir")))
    {
        gpu_error = Some("-g/--debug-info requires native obj or lib output, or --release llvm-ir");
    }
    if let Some(e) = gpu_error {
        diags.push(Diagnostic::error(
            ErrorCode::E0605_CODEGEN_ERROR,
            Span::dummy(),
            e,
        ));
        emit_diagnostics(diag_fmt, &diags, &sources);
        return ExitCode::from(2);
    }
    if layout.is_wasm()
        && mode
            .limit
            .is_some_and(|n| n > silex_codegen_mlir::MAX_WASM_STACK_BYTES)
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0606_STACK_BUDGET_EXCEEDED,
            Span::dummy(),
            "WASM stack exceeds 256 MiB",
        ));
        emit_diagnostics(diag_fmt, &diags, &sources);
        return ExitCode::from(1);
    }
    let exe = emit.split(',').any(|k| k == "exe");
    if let Some(name) = &mut pkg_name_override {
        if exe {
            if name.is_empty()
                || name == "."
                || name.contains("..")
                || name.eq_ignore_ascii_case("silex.toml")
                || name.eq_ignore_ascii_case("silex.lock")
                || Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("sx"))
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                diags.push(Diagnostic::error(
                    ErrorCode::E0506_INVALID_MANIFEST,
                    Span::dummy(),
                    "invalid executable name",
                ));
                emit_diagnostics(diag_fmt, &diags, &sources);
                return ExitCode::FAILURE;
            }
        } else if !admission::valid_package_name(name) {
            return usage_error("invalid package name");
        } else if emit.split(',').any(|k| matches!(k, "lib" | "header")) {
            *name = sanitize_package_name(name);
        }
    }
    let hosted_exe = exe && mode.boot.is_none();
    let wasm_error = if hosted_exe && (layout.triple != silex_ir::HOST || mode.freestanding) {
        Some("--emit=exe requires the hosted native target")
    } else if exe
        && emit
            .split(',')
            .any(|k| matches!(k, "obj" | "lib" | "header"))
    {
        Some("--emit=exe cannot be combined with obj, lib, or header")
    } else if layout.is_wasm() && dev {
        Some("Cranelift does not support WASM targets")
    } else if layout.is_wasm()
        && emit
            .split(',')
            .any(|k| !matches!(k, "wasm" | "header" | "caps" | "llvm-ir"))
    {
        Some("WASM targets support only --emit=wasm,llvm-ir,header,caps")
    } else if !layout.is_wasm() && emit.split(',').any(|k| k == "wasm") {
        Some("--emit=wasm requires a WASM target")
    } else if require_wasm
        && ["clang", "wasm-ld"].iter().any(|tool| {
            !Command::new(tool)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        })
    {
        Some("--require-wasm-tools requires working clang and wasm-ld executables")
    } else {
        None
    };
    if let Some(reason) = wasm_error {
        diags.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            reason,
        ));
        emit_diagnostics(diag_fmt, &diags, &sources);
        return ExitCode::from(1);
    }
    if layout.is_wasm() {
        release = true;
        mode.freestanding = true;
    }
    if cmd == "build" && mode.freestanding && !release {
        diags.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            "--freestanding requires --release",
        ));
        emit_diagnostics(diag_fmt, &diags, &sources);
        return ExitCode::from(2);
    }
    mode.release = release;
    if cmd == "build" && layout.is_bare_metal() && (!release || dev || !mode.freestanding) {
        diags.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            "bare-metal targets require --release --freestanding",
        ));
        emit_diagnostics(diag_fmt, &diags, &sources);
        return ExitCode::from(2);
    }
    if dev && release {
        diags.push(Diagnostic::error(
            ErrorCode::E0603_CODEGEN_ERROR,
            Span::dummy(),
            "--dev and --release are mutually exclusive",
        ));
        emit_diagnostics(diag_fmt, &diags, &sources);
        return ExitCode::from(2);
    }
    if cmd == "parse" {
        let Ok(source) = fs::read_to_string(&input_str) else {
            eprintln!("failed to read `{input_str}`");
            return ExitCode::from(1);
        };
        let file_id = sources.add_file(&input_str, source);
        let source_ref = sources.get(file_id).expect("file added").content.clone();
        if let Some(module) = silex_parser::parse_module(file_id, &source_ref, &mut diags)
            && !diags.has_errors()
        {
            if ast_json {
                println!("{}", silex_ast::to_json(&module));
            }
            return ExitCode::SUCCESS;
        }
        emit_diagnostics(diag_fmt, &diags, &sources);
        return ExitCode::from(1);
    }

    let input_path = Path::new(&input_str);
    if member.is_none()
        && matches!(cmd, "check" | "build" | "test" | "lock" | "inspect")
        && let Some(status) = workspace::dispatch(args, input_path, selected, diag_fmt)
    {
        return status;
    }
    let input_path = member.map_or(input_path, |m| m.dir.as_path());
    let object_dir = if cmd == "build" && !exe && !no_cache && !locked && mode.release {
        cache_dir.take()
    } else {
        None
    };
    if no_cache || cmd != "check" {
        cache_dir = None;
    } else if cache_dir.is_none() && !locked {
        cache_dir = env::var_os("SILEX_CACHE_DIR")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
    }
    let mut cache = cache::Cache::new(cache_dir, locked, mode);
    cache.cli_profile = cli_profile;
    let checked = admission::admit(
        input_path,
        (cmd, allow_caps, member),
        &mut cache,
        debug || diag_fmt == DiagFormat::Sarif,
        layout,
        &mut sources,
        &mut diags,
    );
    if stats && cmd == "check" {
        eprintln!("cache: {}", cache.status);
    }
    let Some(admission::Checked {
        mut programs,
        info,
        package,
        manifest_name,
    }) = checked
    else {
        emit_diagnostics(diag_fmt, &diags, &sources);
        return ExitCode::FAILURE;
    };
    let root = programs
        .iter()
        .find_map(|p| p.package_policies.get(&silex_typeck::PackageId::Root));
    if cmd == "build"
        && let Err(e) = workspace::boot_windows(&mut mode, &[], root)
    {
        diags.push(*e);
        emit_diagnostics(diag_fmt, &diags, &sources);
        return ExitCode::FAILURE;
    }
    mode.cpu_profile = cache.mode.cpu_profile;
    if verbose {
        eprintln!("cpu_profile: {}", mode.cpu_profile);
    }
    if cache.status == "hit" {
        if diag_fmt != DiagFormat::Human {
            emit_diagnostics(diag_fmt, &diags, &sources);
        }
        return ExitCode::SUCCESS;
    }
    if mode.boot.is_some()
        && let Some(import) = programs.iter().find_map(|p| p.extern_fns.first())
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0609_BOOT_IMAGE_LINK_FAILED,
            import.span,
            format!(
                "boot images cannot import external function {}",
                import.name
            ),
        ));
        emit_diagnostics(diag_fmt, &diags, &sources);
        return ExitCode::FAILURE;
    }
    native::admit(
        &mut programs,
        exe && cmd == "build",
        matches!(cmd, "check" | "inspect") || allow_caps.is_some(),
        cmd == "test",
        mode,
        emit,
        &mut diags,
    );
    if diags.has_errors() {
        emit_diagnostics(diag_fmt, &diags, &sources);
        return ExitCode::FAILURE;
    }
    let Some(proofs) = verify_all(&programs, mode.limit, &mut diags) else {
        emit_diagnostics(diag_fmt, &diags, &sources);
        return ExitCode::FAILURE;
    };
    if !diags.has_errors() {
        match cmd {
            "check" if diags.items().is_empty() => {
                if let Err(err) = cache.publish() {
                    diags.push(cache::directory_error(&err));
                }
            }
            "test" => {
                return run_tests(
                    TestOptions {
                        cpu_profile: mode.cpu_profile,
                        release,
                        sim,
                        strict,
                        emit,
                    },
                    &programs,
                    &proofs,
                    diag_fmt,
                    &mut diags,
                    &sources,
                );
            }
            "inspect" => {
                if let Some(snapshot) = info.render(mode.cpu_profile, &proofs, &mut diags)
                    && !diags.has_errors()
                {
                    if diag_fmt == DiagFormat::Sarif && !args.iter().any(|arg| arg == "--json") {
                        emit_diagnostics(diag_fmt, &diags, &sources);
                    } else {
                        println!("{snapshot}");
                    }
                    return ExitCode::SUCCESS;
                }
                emit_diagnostics(diag_fmt, &diags, &sources);
                return ExitCode::FAILURE;
            }
            "build" => {
                let output = out
                    .as_deref()
                    .or(package.as_deref())
                    .or_else(|| input_path.parent())
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                let output = match std::path::absolute(output) {
                    Ok(path) => path,
                    Err(err) => {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0603_CODEGEN_ERROR,
                            Span::dummy(),
                            format!("cannot resolve output directory: {err}"),
                        ));
                        emit_diagnostics(diag_fmt, &diags, &sources);
                        return ExitCode::FAILURE;
                    }
                };
                let mut objects = cache::Objects::new(object_dir, output.clone());
                if let Some(root) = programs
                    .iter()
                    .find_map(|p| p.package_policies.get(&silex_typeck::PackageId::Root))
                {
                    objects.settings.clone_from(&root.config_digest);
                }
                objects.bind_windows(mode.windows);
                let mode = BuildMode {
                    objects: Some(&objects),
                    sources: debug.then_some(&sources),
                    ..mode
                };
                if package.is_some() || exe {
                    let package_name =
                        pkg_name_override.unwrap_or_else(|| match package.as_deref() {
                            Some(root) => derive_package_name(root, manifest_name.as_deref()),
                            None => input_path
                                .file_stem()
                                .unwrap_or_default()
                                .to_string_lossy()
                                .into_owned(),
                        });
                    if !build_package(
                        &proofs,
                        &package_name,
                        &output,
                        target.as_deref(),
                        emit,
                        (mode, strict),
                        &mut diags,
                    ) {
                        if stats {
                            eprintln!("cache: {}", objects.status.get().unwrap_or("bypassed"));
                        }
                        emit_diagnostics(diag_fmt, &diags, &sources);
                        return ExitCode::FAILURE;
                    }
                    if exe {
                        diags.artifact_path =
                            Some(output.join(&package_name).display().to_string());
                    }
                } else {
                    let stem = input_path
                        .file_stem()
                        .map_or_else(|| "silex".to_owned(), |s| s.to_string_lossy().into_owned());
                    let artifact_stem = pkg_name_override.as_deref().unwrap_or(&stem);
                    let opts = CodegenOptions {
                        debug_info: mode.sources.is_some(),
                        sources: mode.sources,
                        module_name: stem.clone(),
                        target_triple: target,
                    };
                    let mut outputs = StagedOutputs::new(&output);
                    if let Some(mut artifacts) = generate(
                        &programs[0],
                        &proofs[0],
                        &opts,
                        mode,
                        emit,
                        &mut diags,
                        &mut silex_ir::DataBudget::default(),
                    ) && validators::validate(&artifacts, emit, strict, &mut diags)
                        && (!emit.split(',').any(|k| k == "wasm")
                            || stage_wasm(
                                &mut outputs,
                                artifact_stem,
                                &[(stem.clone(), std::mem::take(&mut artifacts.object))],
                                &artifacts.wasm_exports,
                                &artifacts.wasm_imports,
                                mode,
                                &mut diags,
                            ))
                        && let Err(err) = write_artifacts(outputs, artifact_stem, emit, &artifacts)
                    {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0603_CODEGEN_ERROR,
                            Span::dummy(),
                            format!("cannot write artifacts: {err}"),
                        ));
                    }
                }
                if stats {
                    eprintln!("cache: {}", objects.status.get().unwrap_or("bypassed"));
                }
            }
            _ => (),
        }
    }
    if verbose {
        if let Some(path) = &diags.artifact_path {
            eprintln!("executable: {path}");
        }
        for entry in &diags.host_stack {
            let bytes = entry
                .max_call_chain_bytes
                .map_or_else(|| "unbounded".into(), |n| format!("{n} bytes"));
            eprintln!(
                "host stack {} ({}): {bytes}",
                entry.entry,
                if entry.thread { "thread" } else { "main" }
            );
        }
    }
    if cmd == "build"
        && let DiagFormat::Json(name) = diag_fmt
    {
        // The diagnostic crate owns the schema. Add driver metadata only to builds.
        let mut report = diags.render_json(&sources);
        report.insert_str(1, &format!(r#""cpu_profile":"{}", "#, mode.cpu_profile));
        workspace::json(name, &report);
    } else if !diags.items().is_empty() || diag_fmt != DiagFormat::Human {
        emit_diagnostics(diag_fmt, &diags, &sources);
    }
    if diags.has_errors() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn emit_diagnostics(diag_fmt: DiagFormat, diags: &DiagBag, sources: &SourceMap) {
    render_diagnostics(diag_fmt, false, diags, sources);
}

fn render_diagnostics(diag_fmt: DiagFormat, inspect: bool, diags: &DiagBag, sources: &SourceMap) {
    // A malformed manifest can quote an absolute path in a rejected value.
    // Scrub portable output only. Legacy JSON preserves the original message.
    let mut filtered = DiagBag::new();
    let diags = if diag_fmt != DiagFormat::Sarif && !inspect {
        diags
    } else {
        for item in diags.items() {
            let mut diagnostic = item.clone();
            let manifest = sources
                .get(item.span.file)
                .is_some_and(|f| f.path.ends_with("silex.toml"));
            if (manifest || item.span.is_dummy()) && item.message.contains(['/', '\\']) {
                diagnostic.message = item.code.explanation().into();
            }
            filtered.push(diagnostic);
        }
        &filtered
    };
    match diag_fmt {
        DiagFormat::Json(name) => workspace::json(name, &diags.render_json(sources)),
        DiagFormat::Sarif => println!("{}", sarif::render(diags, sources)),
        DiagFormat::Human => eprint!("{}", diags.render_human(sources)),
    }
}

fn resolve_package_root(path: &Path) -> Option<&Path> {
    if path.is_dir() {
        return Some(path);
    }
    if path.file_name().is_some_and(|n| n == "silex.toml") {
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        return Some(parent.unwrap_or(Path::new(".")));
    }
    None
}

fn sanitize_package_name(raw: &str) -> String {
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "silex".to_owned()
    } else {
        sanitized
    }
}

fn derive_package_name(pkg_root: &Path, manifest_name: Option<&str>) -> String {
    if let Some(name) = manifest_name {
        return name.replace('-', "_");
    }
    let resolved = fs::canonicalize(pkg_root).unwrap_or_else(|_| pkg_root.to_path_buf());
    resolved.file_name().map_or_else(
        || "silex".to_owned(),
        |n| sanitize_package_name(&n.to_string_lossy()),
    )
}

fn module_stem(prog: &TypedProgram, idx: usize) -> String {
    if prog.has_dependencies() {
        return prog.module_path.join(".");
    }
    if let Some(src) = prog.source_file.as_deref()
        && let Some(stem) = Path::new(src).file_stem()
    {
        return stem.to_string_lossy().into_owned();
    }
    if let Some(last) = prog.module_path.last() {
        return last.clone();
    }
    format!("module_{idx}")
}

#[derive(Default, Clone, Copy)]
struct BuildMode<'a> {
    cpu_profile: CpuProfile,
    objects: Option<&'a cache::Objects>,
    sources: Option<&'a SourceMap>,
    release: bool,
    freestanding: bool,
    windows: silex_codegen_mlir::boot_image::Windows,
    boot: Option<silex_codegen_mlir::boot_image::Format>,
    limit: Option<u64>,
}
impl BuildMode<'_> {
    fn is_igvm(self) -> bool {
        use silex_codegen_mlir::boot_image::Format;
        matches!(self.boot, Some(Format::IgvmSevSnp | Format::IgvmTdx))
    }
}
struct StagedOutputs<'a> {
    dir: &'a Path,
    pending: std::collections::VecDeque<(PathBuf, PathBuf)>,
}

impl<'a> StagedOutputs<'a> {
    fn new(dir: &'a Path) -> Self {
        Self {
            dir,
            pending: std::collections::VecDeque::new(),
        }
    }

    fn stage(&mut self, name: &str, data: impl AsRef<[u8]>) -> std::io::Result<()> {
        self.stage_mode(name, data, false)
    }
    fn stage_mode(
        &mut self,
        name: &str,
        data: impl AsRef<[u8]>,
        executable: bool,
    ) -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = self.dir;
        fs::create_dir_all(dir)?;
        let dest = dir.join(name);
        // Catch a directory conflict before any rename. Replace symlinks themselves.
        match dest.symlink_metadata() {
            Ok(meta) if meta.is_dir() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::IsADirectory,
                    dest.display().to_string(),
                ));
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let (tmp, mut file) = loop {
            let path = dir.join(format!(
                ".silex-{}-{}.tmp",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(format::NOFOLLOW_NONBLOCK)
                .open(&path)
            {
                Ok(f) => break (path, f),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        };
        self.pending.push_back((tmp, dest));
        file.write_all(data.as_ref())?;
        if executable {
            file.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
        file.sync_all()
    }

    // Each rename is atomic. No destination changes during staging.
    fn publish(mut self) -> std::io::Result<()> {
        while let Some((tmp, dest)) = self.pending.front() {
            fs::rename(tmp, dest)?;
            self.pending.pop_front();
        }
        Ok(())
    }
}

impl Drop for StagedOutputs<'_> {
    fn drop(&mut self) {
        for (tmp, _) in &self.pending {
            let _ = fs::remove_file(tmp);
        }
    }
}

fn stage_wasm(
    outputs: &mut StagedOutputs<'_>,
    stem: &str,
    objects: &[(String, Vec<u8>)],
    exports: &silex_codegen_mlir::wasm_verify::Exports,
    imports: &silex_codegen_mlir::wasm_verify::Imports,
    mode: BuildMode,
    d: &mut DiagBag,
) -> bool {
    let mut stage = || -> std::io::Result<()> {
        let temp = TempDirGuard::create("silex-wasm")?;
        let bytes = silex_codegen_mlir::link_wasm(
            objects,
            exports,
            imports,
            &temp.0,
            mode.limit.unwrap_or(4096),
        )?;
        outputs.stage(&format!("{stem}.wasm"), bytes)
    };
    if let Err(e) = stage() {
        d.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            format!("WASM link or verification failed: {e}"),
        ));
        return false;
    }
    true
}
fn verified(result: Result<(), String>, diags: &mut DiagBag) -> Option<()> {
    result
        .map_err(|reason| {
            diags.push(Diagnostic::error(
                ErrorCode::E0607_BINARY_VERIFY_FAILED,
                Span::dummy(),
                reason,
            ));
        })
        .ok()
}

fn build_package(
    proofs: &[silex_refine::RefinementProofs<'_>],
    package_name: &str,
    out_dir: &Path,
    target_triple: Option<&str>,
    emit: &str,
    (mode, strict): (BuildMode, bool),
    diags: &mut DiagBag,
) -> bool {
    let mut native_expected = native_verify::NativeExpected::default();
    let mut wasm_imports = silex_codegen_mlir::wasm_verify::Imports::new();
    let mut wasm_exports = silex_codegen_mlir::wasm_verify::Exports::new();
    let mut objects = Vec::with_capacity(proofs.len());
    let mut texts = vec![];
    let mut binaries = vec![];
    let mut headers = Vec::with_capacity(proofs.len());
    let mut caps = Vec::with_capacity(proofs.len());

    let device = emit
        .split(',')
        .any(|k| matches!(k, "ptx" | "spv" | "spv-bin"));
    if device
        && !proofs
            .iter()
            .any(|proof| proof.program().mono_fns.iter().any(|f| f.is_kernel))
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0605_CODEGEN_ERROR,
            Span::dummy(),
            "no kernel fn found in package",
        ));
        return false;
    }
    let host_emit = emit
        .split(',')
        .filter(|k| !matches!(*k, "ptx" | "spv" | "spv-bin"))
        .collect::<Vec<_>>()
        .join(",");
    let mut budget = silex_ir::DataBudget::default();
    for (idx, proof) in proofs.iter().enumerate() {
        let prog = proof.program();
        let stem = module_stem(prog, idx);
        let opts = CodegenOptions {
            debug_info: mode.sources.is_some(),
            sources: mode.sources,
            module_name: stem.clone(),
            target_triple: target_triple.map(str::to_owned),
        };
        let module_emit = if prog.mono_fns.iter().any(|f| f.is_kernel) {
            emit
        } else {
            &host_emit
        };
        let Some(artifacts) = generate(prog, proof, &opts, mode, module_emit, diags, &mut budget)
        else {
            return false;
        };
        if !validators::validate(&artifacts, module_emit, strict, diags) {
            return false;
        }
        native_expected.merge(artifacts.native_expected);
        wasm_imports.extend(artifacts.wasm_imports);
        wasm_exports.extend(artifacts.wasm_exports);
        objects.push((format!("{stem}.o"), artifacts.object));
        if let Some(binary) = artifacts.spv_binary {
            binaries.push((stem.clone(), binary));
        }
        texts.push((
            stem.clone(),
            [
                artifacts.ir_text,
                artifacts.llvm_ir,
                artifacts.mlir_text,
                artifacts.ptx,
                artifacts.spv,
                artifacts.gpu_json,
                artifacts.spv_gpu_json,
            ],
        ));
        headers.push((stem.clone(), artifacts.header));
        caps.push((stem, artifacts.caps_json));
    }

    let archive = if emit.split(',').any(|k| k == "lib") {
        let Some(bytes) = bundle_archive(&objects, target_triple, diags) else {
            return false;
        };
        if verified(
            native_verify::verify_native_archive(
                &bytes,
                verification_target(target_triple.unwrap_or(silex_ast::TargetLayout::HOST)),
                &native_expected,
            ),
            diags,
        )
        .is_none()
        {
            return false;
        }
        bytes
    } else {
        Vec::new()
    };

    let merged_caps = if emit.split(',').any(|k| k == "caps") {
        let merged = merge_caps_json(package_name, &caps);
        if let Err(err) = silex_codegen_cranelift::validate_caps_json(&merged) {
            diags.push(Diagnostic::error(
                ErrorCode::E0603_CODEGEN_ERROR,
                Span::dummy(),
                format!("cannot write artifacts: {err}"),
            ));
            return false;
        }
        Some(merged)
    } else {
        None
    };

    let mut outputs = StagedOutputs::new(out_dir);
    if let Some(format) = mode.boot {
        let result = silex_codegen_mlir::boot_image::build_with_windows(
            &objects,
            format,
            mode.limit.unwrap_or(16384),
            mode.windows,
        );
        match result {
            Ok(image) => {
                if let Err(e) = outputs.stage_mode(package_name, image, true) {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0603_CODEGEN_ERROR,
                        Span::dummy(),
                        e.to_string(),
                    ));
                    return false;
                }
            }
            Err(e) => {
                diags.push(Diagnostic::error(
                    ErrorCode::E0609_BOOT_IMAGE_LINK_FAILED,
                    Span::dummy(),
                    e,
                ));
                return false;
            }
        }
    } else if emit.split(',').any(|k| k == "exe")
        && native::stage(
            &mut outputs,
            package_name,
            &objects,
            proofs,
            mode.cpu_profile,
            diags,
        )
        .is_none()
    {
        return false;
    }
    if emit.split(',').any(|k| k == "wasm")
        && !stage_wasm(
            &mut outputs,
            package_name,
            &objects,
            &wasm_exports,
            &wasm_imports,
            mode,
            diags,
        )
    {
        return false;
    }
    let staged = emit.split(',').try_for_each(|kind| match kind {
        "exe" | "wasm" => Ok(()),
        "spv-bin" => binaries
            .iter()
            .try_for_each(|(stem, binary)| stage_spirv_binary(&mut outputs, stem, binary)),
        "ir" | "llvm-ir" | "mlir" | "ptx" | "spv" => texts.iter().try_for_each(|(stem, t)| {
            let (i, ext) = match kind {
                "ir" => (0, "sx.ir"),
                "llvm-ir" => (1, "ll"),
                "ptx" => (3, "ptx"),
                "spv" => (4, "spv.mlir"),
                _ => (2, "mlir"),
            };
            if matches!(kind, "ptx" | "spv") && t[i].is_empty() {
                return Ok(());
            }
            if kind == "ptx" {
                outputs.stage(&format!("{stem}.gpu.json"), &t[5])?;
            } else if kind == "spv" {
                outputs.stage(&format!("{stem}.spv.gpu.json"), &t[6])?;
            }
            outputs.stage(&format!("{stem}.{ext}"), &t[i])
        }),
        "obj" => objects
            .iter()
            .try_for_each(|(stem, obj)| outputs.stage(stem, obj)),
        "lib" => outputs.stage(&format!("lib{package_name}.a"), &archive),
        "header" => {
            let merged = merge_headers(package_name, &headers);
            outputs.stage(&format!("{package_name}.h"), merged)
        }
        "caps" => outputs.stage(
            &format!("{package_name}.caps.json"),
            merged_caps.as_deref().unwrap_or_default(),
        ),
        _ => unreachable!(),
    });
    if let Err(err) = staged.and_then(|()| outputs.publish()) {
        diags.push(Diagnostic::error(
            ErrorCode::E0603_CODEGEN_ERROR,
            Span::dummy(),
            format!("cannot write artifacts: {err}"),
        ));
        return false;
    }

    true
}

struct TestOptions<'a> {
    cpu_profile: CpuProfile,
    release: bool,
    sim: bool,
    strict: bool,
    emit: &'a str,
}
fn run_tests(
    TestOptions {
        cpu_profile,
        release,
        sim,
        strict,
        emit,
    }: TestOptions<'_>,
    programs: &[TypedProgram],
    proofs: &[silex_refine::RefinementProofs<'_>],
    diag_fmt: DiagFormat,
    diags: &mut DiagBag,
    sources: &SourceMap,
) -> ExitCode {
    let mut tests: Vec<(String, String)> = programs
        .iter()
        .flat_map(|p| p.test_exports.iter().cloned())
        .collect();

    if sim && release {
        diags.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            "`--release` is not supported with `--gpu=sim`",
        ));
        emit_diagnostics(diag_fmt, diags, sources);
        return ExitCode::from(1);
    }
    if sim {
        eprintln!(
            "GPU simulation checks workgroup synchronization, byte-level races, bounds and confidentiality."
        );
    }
    let formats = emit
        .split(',')
        .filter(|k| matches!(*k, "mlir" | "ptx" | "spv" | "spv-bin"))
        .collect::<Vec<_>>()
        .join(",");
    let formats = formats.as_str();
    if let Some(f) = programs
        .iter()
        .flat_map(|p| &p.mono_fns)
        .find(|f| f.is_export_c && silex_codegen_mlir::sim::reserved_test_symbol(&f.name))
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0605_CODEGEN_ERROR,
            f.span,
            format!("reserved test runner symbol: {}", f.name),
        ));
        emit_diagnostics(diag_fmt, diags, sources);
        return ExitCode::from(1);
    }
    let host_formats = if formats.split(',').any(|k| k == "mlir") {
        "mlir"
    } else {
        ""
    };
    if formats
        .split(',')
        .any(|k| matches!(k, "ptx" | "spv" | "spv-bin"))
        && !programs
            .iter()
            .any(|p| p.mono_fns.iter().any(|f| f.is_kernel))
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0605_CODEGEN_ERROR,
            Span::dummy(),
            "GPU validation requires a kernel",
        ));
        emit_diagnostics(diag_fmt, diags, sources);
        return ExitCode::from(1);
    }
    let mut validation_budget = silex_ir::DataBudget::default();
    for (_, sym) in &tests {
        if sym.is_empty() || !sym.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            diags.push(Diagnostic::error(
                ErrorCode::E0603_CODEGEN_ERROR,
                Span::dummy(),
                format!("invalid test symbol name: `{sym}`"),
            ));
            emit_diagnostics(diag_fmt, diags, sources);
            return ExitCode::from(1);
        }
    }

    let mut objects = Vec::with_capacity(programs.len());
    let mut budget = silex_ir::DataBudget::default();
    for (idx, prog) in programs.iter().enumerate() {
        let stem = module_stem(prog, idx);
        let opts = CodegenOptions {
            module_name: stem.clone(),
            target_triple: None,
            ..Default::default()
        };
        let formats = if prog.mono_fns.iter().any(|f| f.is_kernel) {
            formats
        } else {
            host_formats
        };
        if !formats.is_empty()
            && !generate(
                prog,
                &proofs[idx],
                &opts,
                BuildMode::default(),
                formats,
                diags,
                &mut validation_budget,
            )
            .is_some_and(|a| validators::validate(&a, formats, strict, diags))
        {
            emit_diagnostics(diag_fmt, diags, sources);
            return ExitCode::from(1);
        }
        if sim {
            let Some(object) = silex_codegen_mlir::sim::test_object(
                &proofs[idx],
                idx,
                &mut tests,
                &mut budget,
                diags,
            ) else {
                emit_diagnostics(diag_fmt, diags, sources);
                return ExitCode::from(1);
            };
            objects.push((format!("{stem}.o"), object));
            continue;
        }
        if tests.is_empty() {
            continue;
        }
        let Some(artifacts) = generate(
            prog,
            &proofs[idx],
            &opts,
            BuildMode {
                cpu_profile,
                release,
                ..BuildMode::default()
            },
            "obj",
            diags,
            &mut budget,
        ) else {
            emit_diagnostics(diag_fmt, diags, sources);
            return ExitCode::from(1);
        };
        objects.push((format!("{stem}.o"), artifacts.object));
    }

    if tests.is_empty() {
        match diag_fmt {
            DiagFormat::Json(name) => {
                workspace::json(
                    name,
                    r#"{"schema_version":1,"passed":0,"failed":0,"tests":[]}"#,
                );
            }
            DiagFormat::Human | DiagFormat::Sarif => println!("0 tests passed"),
        }
        return ExitCode::SUCCESS;
    }

    let Some(archive) = bundle_archive(&objects, None, diags) else {
        emit_diagnostics(diag_fmt, diags, sources);
        return ExitCode::from(1);
    };

    let guard = match TempDirGuard::create("silex_test") {
        Ok(dir) => dir,
        Err(err) => {
            diags.push(Diagnostic::error(
                ErrorCode::E0603_CODEGEN_ERROR,
                Span::dummy(),
                format!("cannot create temporary test directory: {err}"),
            ));
            emit_diagnostics(diag_fmt, diags, sources);
            return ExitCode::from(1);
        }
    };
    let tmp_dir = &guard.0;

    let archive_path = tmp_dir.join("libsilex_tests.a");
    let runner_c_path = tmp_dir.join("runner.c");
    let runner_bin_path = tmp_dir.join("runner");

    let mut units = native::units(programs);
    let root = programs
        .iter()
        .find_map(|p| p.package_policies.get(&silex_typeck::PackageId::Root));
    let allowed = root.and_then(|p| p.test_caps.as_ref());
    // Whole-module objects include ordinary functions. Retain their runtime
    // symbols. The test effect check and child sandbox use only allowed grants.
    units.stdio = false;
    let mut startup = native::guard_call(cpu_profile);
    if units.sandbox {
        let mut policy = BuildPolicy::default();
        policy.capabilities.insert(silex_ast::CapKind::Sandbox);
        if let Some(caps) = allowed {
            policy.capabilities.extend(caps.iter().cloned());
        }
        let data =
            native_verify::sandbox_from_policies([(&silex_typeck::PackageId::Root, &policy)])
                .expect("only test capabilities")
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(",");
        write!(startup,"extern int __silex_sandbox_init(const unsigned char*,size_t); static const unsigned char policy[]={{{data}}}; if(__silex_sandbox_init(policy,sizeof policy)) _exit(126);").unwrap();
    }
    let runner_src = generate_test_runner_c(&tests, sim, &startup);
    if let Err(err) = fs::write(&archive_path, &archive)
        .and_then(|()| fs::write(&runner_c_path, runner_src.as_bytes()))
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0603_CODEGEN_ERROR,
            Span::dummy(),
            format!("cannot write test runner files: {err}"),
        ));
        emit_diagnostics(diag_fmt, diags, sources);
        return ExitCode::from(1);
    }

    let link_error = if units == native_verify::RuntimeUnits::default() {
        ErrorCode::E0603_CODEGEN_ERROR
    } else {
        ErrorCode::E0608_NATIVE_RT_LINK_FAILED
    };
    let compile_out = match silex_codegen_mlir::clang_driver(None).and_then(|mut cmd| {
        native::guard_driver(&mut cmd, tmp_dir, cpu_profile)?;
        native::runtimes(&mut cmd, tmp_dir, units)?;
        if sim {
            cmd.arg("-pthread");
        }
        cmd.args(["-std=c99", "-O0", "-o"])
            .arg(&runner_bin_path)
            .arg(&runner_c_path)
            .arg(&archive_path)
            .output()
    }) {
        Ok(o) => o,
        Err(err) => {
            diags.push(Diagnostic::error(
                link_error,
                Span::dummy(),
                format!("failed to invoke clang: {err}"),
            ));
            emit_diagnostics(diag_fmt, diags, sources);
            return ExitCode::from(1);
        }
    };

    if !compile_out.status.success() {
        let stderr = String::from_utf8_lossy(&compile_out.stderr);
        diags.push(Diagnostic::error(
            link_error,
            Span::dummy(),
            format!("failed to link test runner:\n{}", stderr.trim()),
        ));
        emit_diagnostics(diag_fmt, diags, sources);
        return ExitCode::from(1);
    }

    let run_out = match Command::new(&runner_bin_path).output() {
        Ok(o) => o,
        Err(err) => {
            diags.push(Diagnostic::error(
                ErrorCode::E0603_CODEGEN_ERROR,
                Span::dummy(),
                format!("failed to execute test runner: {err}"),
            ));
            emit_diagnostics(diag_fmt, diags, sources);
            return ExitCode::from(1);
        }
    };

    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let mut results = vec![false; tests.len()];
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("PASS ")
            && let Ok(idx) = rest.trim().parse::<usize>()
            && let Some(slot) = results.get_mut(idx)
        {
            *slot = true;
        }
    }

    let passed = results.iter().filter(|&&ok| ok).count();
    let failed = results.len() - passed;

    match diag_fmt {
        DiagFormat::Json(member) => {
            let mut w = silex_diag::json::JsonWriter::new();
            w.begin_object();
            w.field_u64("schema_version", 1);
            w.field_usize("passed", passed);
            w.field_usize("failed", failed);
            w.key("tests");
            w.begin_array();
            for ((name, _), &ok) in tests.iter().zip(&results) {
                w.begin_object();
                w.field_str("name", name);
                w.field_str("status", if ok { "pass" } else { "fail" });
                w.end_object();
            }
            w.end_array();
            w.end_object();
            workspace::json(member, &w.finish());
        }
        DiagFormat::Human | DiagFormat::Sarif => {
            for ((name, _), &ok) in tests.iter().zip(&results) {
                let status = if ok { "ok" } else { "FAILED" };
                println!("test {name} ... {status}");
            }
            println!("{passed} passed; {failed} failed");
        }
    }

    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn generate_test_runner_c(tests: &[(String, String)], sim: bool, startup: &str) -> String {
    let mut out = String::new();
    out.push_str("#define _POSIX_C_SOURCE 200809L\n");
    out.push_str("#include <stdio.h>\n");
    out.push_str("#include <sys/types.h>\n");
    out.push_str("#include <sys/wait.h>\n");
    out.push_str("#include <unistd.h>\n\n");

    if sim {
        out.push_str(include_str!("../../../include/silex_gpu_rt.h"));
        out.push_str(include_str!("sim.c"));
    }
    for (_, sym) in tests {
        writeln!(out, "extern void {sym}(void);").unwrap();
    }

    out.push_str(
        "\nstatic int silex_run_one(void (*fn)(void)) {\n\
         \tpid_t pid = fork();\n\
         \tif (pid < 0) return -1;\n\
         \tif (pid == 0) {\n\
         ",
    );
    out.push_str(startup);
    out.push_str("fn();\n");
    if sim {
        out.push_str("        silex_sim_teardown();\n");
    }
    out.push_str(
        "\
         \t\t_exit(0);\n\
         \t}\n\
         \tint status = 0;\n\
         \tif (waitpid(pid, &status, 0) < 0) return -1;\n\
         \tif (WIFEXITED(status) && WEXITSTATUS(status) == 0) return 0;\n\
         \treturn 1;\n\
         }\n\n\
         int main(void) {\n\
         \tint failed = 0;\n",
    );

    for (idx, (_, sym)) in tests.iter().enumerate() {
        writeln!(
            out,
            "\tif (silex_run_one({sym}) == 0) {{ printf(\"PASS {idx}\\n\"); }} else {{ printf(\"FAIL {idx}\\n\"); failed++; }}\n\
             \tfflush(stdout);"
        )
        .unwrap();
    }

    out.push_str("\treturn failed == 0 ? 0 : 1;\n}\n");
    out
}

fn print_usage() {
    println!(
        "silexc {} — Silex v2.16 compiler",
        silex_diag::COMPILER_VERSION
    );
    println!("Usage:");
    println!(
        "  Workspace check, test, lock, fmt and build accept -p <name> or --package <name>. Workspace build requires it."
    );
    println!("  silexc --version");
    println!(
        "  silexc verify <executable> --manifest <silex.toml> [-p <member>] [--target <triple>] [--cpu-profile=baseline|x86-64-v3|x86-64-vnni-int8|x86-64-avx512-vnni|armv8-dotprod] [--expected-sha256 <hex>] [--json] [--diag=json]"
    );
    println!("  silexc --explain <CODE>");
    println!(
        "  silexc inspect --json <file.sx|dir|silex.toml> [-p <member>] [--locked] [--target <triple>] [--cpu-profile=baseline|x86-64-v3|x86-64-vnni-int8|x86-64-avx512-vnni|armv8-dotprod] [--freestanding] [--max-stack-bytes <N>] [--diag=human|json|sarif]"
    );
    println!("  silexc lock <dir|silex.toml> [--locked] [--diag=human|json|sarif]");
    println!("  silexc fmt [--check] [--diag=human|json] <path...>");
    println!("  silexc parse <file.sx> [--ast=json|--emit=ast-json] [--diag=human|json]");
    println!(
        "  silexc check <file.sx|dir|silex.toml> [--cache-dir <path>] [--no-cache] [--stats] [--locked] [--target <triple>] [--cpu-profile=baseline|x86-64-v3|x86-64-vnni-int8|x86-64-avx512-vnni|armv8-dotprod] [--freestanding] [--max-stack-bytes <N>] [--diag=human|json|sarif]"
    );
    println!(
        "  silexc build <file.sx|dir|silex.toml> [--verbose] [--cache-dir <path>] [--no-cache] [--stats] [--locked] [--out <dir>] [--name <pkg>|--pkg-name <pkg>] [--target <triple>] [--cpu-profile=baseline|x86-64-v3|x86-64-vnni-int8|x86-64-avx512-vnni|armv8-dotprod] [--freestanding] [--boot-format=pvh|multiboot2|igvm] [--boot-tee=sev-snp|tdx] [--boot-vcpus=<1..64>] [--boot-mmio <hex_base>:<size>]... [--boot-dma-shared <size>] [--max-stack-bytes <N>] [--dev|--release] [-g|--debug-info] [--emit=exe,obj,lib,header,caps,ir,llvm-ir,mlir,ptx,spv,spv-bin,wasm] [--require-wasm-tools] [--diag=human|json|sarif]"
    );
    println!("  IGVM requires --boot-tee=sev-snp or --boot-tee=tdx and rejects port I/O. --boot-dma-shared reserves zeroed RAM for PVH and Multiboot2. For IGVM, the host backs untrusted DMA memory. Before silex_main the guest converts it with SEV-SNP GHCB MSR PSC (0x014/0x015) or Intel TDX MapGPA (0x10001).");
    println!("  Shared-window IGVM images install fail-closed IDT handlers with stack-free bodies for #VC (vector 29) or #VE (vector 20). Freestanding x86-64 TDX guests can use tee_tdx_mmio_{{read,write}}_{{u8,u16,u32,u64}} under cap Unsafe for trapping MMIO.");
    println!("  --boot-vcpus=<1..64> requires the = form and --boot-format=igvm (default 1). Only the BSP runs silex_main. With 2..64 vCPUs, tee_smp_run under cap Unsafe runs one worker on every vCPU and waits for all of them. Each AP has its own private stack. It waits between dispatches, and parks if the program does not use tee_smp_run.");
    println!("  tee_snp_mmio_{{read,write}}_{{u8,u16,u32,u64}} under cap Unsafe request trapping MMIO through the GHCB page of the calling vCPU. The BSP and tee_smp_run workers can use them. They need x86_64-unknown-none-elf --release --freestanding and link only with the Silex IGVM linker for --boot-tee=sev-snp with at least one --boot-mmio window. In --emit=obj and --emit=lib output, __silex_snp_ghcb (the first of N guarded GHCB pages) and __silex_smp_state remain undefined.");
    println!(
        "  silexc test <file.sx|dir|silex.toml> [--cpu-profile=baseline|x86-64-v3|x86-64-vnni-int8|x86-64-avx512-vnni|armv8-dotprod] [--no-cache] [--locked] [--dev|--release] [--allow-caps=Thread,Clock,Rng] [--gpu=sim] [--diag=human|json]"
    );
    println!(
        "  build/test: --require-gpu-tools validates selected GPU outputs (default mlir,ptx,spv). spv-bin always requires mlir-translate and spirv-val"
    );
    println!(
        "  Simulation checks workgroup synchronization, byte-level races, bounds and confidentiality."
    );
}

fn stage_spirv_binary(
    outputs: &mut StagedOutputs<'_>,
    stem: &str,
    (bytes, json): &(Vec<u8>, String),
) -> std::io::Result<()> {
    outputs.stage(&format!("{stem}.spv.bin.gpu.json"), json)?;
    outputs.stage(&format!("{stem}.spv"), bytes)
}

fn write_artifacts(
    mut outputs: StagedOutputs<'_>,
    stem: &str,
    emit: &str,
    a: &ReleaseArtifacts,
) -> std::io::Result<()> {
    if emit.split(',').any(|k| k == "caps") {
        silex_codegen_cranelift::validate_caps_json(&a.caps_json)?;
    }
    for kind in emit.split(',') {
        let (name, data) = match kind {
            "wasm" => continue,
            "ir" => (format!("{stem}.sx.ir"), a.ir_text.as_bytes()),
            "llvm-ir" => (format!("{stem}.ll"), a.llvm_ir.as_bytes()),
            "ptx" => {
                outputs.stage(&format!("{stem}.gpu.json"), &a.gpu_json)?;
                (format!("{stem}.ptx"), a.ptx.as_bytes())
            }
            "spv-bin" => {
                stage_spirv_binary(
                    &mut outputs,
                    stem,
                    a.spv_binary.as_ref().expect("validated binary"),
                )?;
                continue;
            }
            "spv" => {
                outputs.stage(&format!("{stem}.spv.gpu.json"), &a.spv_gpu_json)?;
                (format!("{stem}.spv.mlir"), a.spv.as_bytes())
            }
            "mlir" => (format!("{stem}.mlir"), a.mlir_text.as_bytes()),
            "obj" => (format!("{stem}.o"), a.object.as_slice()),
            "lib" => (format!("lib{stem}.a"), a.archive.as_slice()),
            "header" => (format!("{stem}.h"), a.header.as_bytes()),
            "caps" => (format!("{stem}.caps.json"), a.caps_json.as_bytes()),
            _ => unreachable!(),
        };
        outputs.stage(&name, data)?;
    }
    outputs.publish()
}

fn verify_all<'a>(
    programs: &'a [TypedProgram],
    limit: Option<u64>,
    d: &mut DiagBag,
) -> Option<Vec<silex_refine::RefinementProofs<'a>>> {
    programs
        .iter()
        .map(|p| {
            let proof = silex_refine::verify_program(p, d)?;
            let stack = limit.is_some() || p.target_layout.default_max_stack_bytes().is_some();
            if stack
                || p.mono_fns.iter().any(|f| {
                    use silex_typeck::hir::{Callee, HirExprKind};
                    let mut needs_ir = f.is_kernel;
                    f.body.visit(&mut |e| {
                        needs_ir |= matches!(
                            e.kind,
                            HirExprKind::Call {
                                callee: Callee::ParForChunks(_),
                                ..
                            }
                        );
                    });
                    needs_ir
                })
            {
                let ir = silex_ir::lower_checked(p, Some(&proof), d)?;
                if stack {
                    silex_ir::verify_stack_budget(&ir, limit, d)?;
                }
            }
            Some(proof)
        })
        .collect()
}
// The verifier identifies ELF64 policies by machine, independent of the OS ABI.
fn verification_target(target: &str) -> &str {
    match target {
        "x86_64-unknown-none-elf" => "x86_64-unknown-linux-gnu",
        "aarch64-unknown-none-elf" => "aarch64-unknown-linux-gnu",
        _ => target,
    }
}
fn generate(
    p: &TypedProgram,
    proofs: &silex_refine::RefinementProofs<'_>,
    o: &CodegenOptions,
    mode: BuildMode,
    emit: &str,
    d: &mut DiagBag,
    budget: &mut silex_ir::DataBudget,
) -> Option<ReleaseArtifacts> {
    let wants = |k| emit.split(',').any(|x| x == k);
    if p.target_layout.is_32bit() && (wants("ptx") || wants("spv") || wants("spv-bin")) {
        d.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            "GPU emission requires a 64-bit target",
        ));
        return None;
    }
    let cpu = wants("obj") || wants("lib") || wants("exe");
    let ir = silex_ir::lower_with_budget(p, Some(proofs), d, budget)?;
    native::check_boot_ops(mode, &ir, d)?;
    if p.executable {
        silex_ir::report_host_stack(&ir, d);
    }
    let expected = native_verify::checked_expected(p, &ir, d)?;
    if cpu || wants("llvm-ir") {
        ir.require_cpu_dispatch(d)?;
    }
    let mut fail = |e: String| {
        d.push(Diagnostic::error(
            if e.starts_with("E0604") {
                ErrorCode::E0604_UNSUPPORTED_TARGET
            } else {
                ErrorCode::E0605_CODEGEN_ERROR
            },
            Span::dummy(),
            e,
        ));
    };
    let (ptx, gpu_json) = if wants("ptx") {
        let (ptx, kernels) = silex_codegen_mlir::emit_ptx_with_metadata(&ir)
            .map_err(&mut fail)
            .ok()?;
        let hash = sha256::stream(ptx.as_bytes()).expect("memory read");
        let json = format!(r#"{{"schema_version":2,"ptx_sha256":"{hash}","kernels":{kernels}}}"#);
        (ptx, json)
    } else {
        Default::default()
    };
    let mut spv_binary = None;
    let (spv, spv_gpu_json) = if wants("spv") || wants("spv-bin") {
        let (spv, kernels, records) = silex_codegen_mlir::emit_spirv_mlir_with_metadata(&ir)
            .map_err(&mut fail)
            .ok()?;
        if wants("spv-bin") {
            let bytes = validators::serialize_spirv(&spv, &records)
                .map_err(&mut fail)
                .ok()?;
            let hash = sha256::stream(bytes.as_slice()).expect("memory read");
            let json = format!(
                r#"{{"schema_version":2,"format":"spirv-binary","spirv_version":"1.5","spirv_sha256":"{hash}","required_vulkan_version":"1.2","required_features":["shaderInt8","shaderInt16","shaderInt64","shaderFloat64"],"kernels":{kernels}}}"#
            );
            spv_binary = Some((bytes, json));
        }
        let hash = sha256::stream(spv.as_bytes()).expect("memory read");
        let json = format!(
            r#"{{"schema_version":2,"format":"spirv-mlir","mlir_sha256":"{hash}","kernels":{kernels}}}"#
        );
        (spv, json)
    } else {
        Default::default()
    };
    let mut pending = None;
    let mut result = if !cpu {
        let (header, caps_json) = silex_codegen_cranelift::render_interface(p, &o.module_name)
            .map_err(|e| {
                d.push(Diagnostic::error(
                    ErrorCode::E0603_CODEGEN_ERROR,
                    Span::dummy(),
                    e.to_string(),
                ));
            })
            .ok()?;
        ReleaseArtifacts {
            header,
            caps_json,
            ..Default::default()
        }
    } else if mode.release {
        emit_release_with_cache(
            p,
            &ReleaseCodegenOptions {
                cpu_profile: mode.cpu_profile,
                target_triple: o.target_triple.clone(),
                freestanding: mode.freestanding,
                max_stack_bytes: mode.limit,
                module_name: o.module_name.clone(),
                ..Default::default()
            },
            d,
            Some(proofs),
            mode.sources,
            |call, run| match mode.objects {
                Some(cache) => cache.compile(&call, run, &mut pending),
                None => run(),
            },
        )?
    } else {
        let a = emit_all_with_proofs(p, o, d, Some(proofs))?;
        ReleaseArtifacts {
            object: a.object,
            archive: a.archive,
            header: a.header,
            caps_json: a.caps_json,
            ..Default::default()
        }
    };
    if cpu {
        let target = verification_target(ir.target_layout.triple);
        let verification = native_verify::verify_native_object(&result.object, target, &expected);
        if mode.boot.is_some() {
            verification
                .map_err(|reason| {
                    d.push(Diagnostic::error(
                        ErrorCode::E0609_BOOT_IMAGE_LINK_FAILED,
                        Span::dummy(),
                        format!("{}.o: {reason}", o.module_name),
                    ));
                })
                .ok()?;
        } else {
            verified(verification, d)?;
        }
        if wants("lib") {
            verified(
                native_verify::verify_native_archive(&result.archive, target, &expected),
                d,
            )?;
        }
        if let Some(entry) = pending
            && let Err(err) = entry.publish(&result.object)
        {
            d.push(cache::directory_error(&err));
            return None;
        }
        result.native_expected = expected;
    }
    result.ptx = ptx;
    result.gpu_json = gpu_json;
    result.spv_binary = spv_binary;
    result.spv = spv;
    result.spv_gpu_json = spv_gpu_json;
    if wants("ir") {
        result.ir_text = ir.to_text();
    }
    if p.target_layout.is_wasm() && (wants("llvm-ir") || wants("wasm")) {
        result.wasm_imports = silex_codegen_mlir::checked_wasm_imports(p, &ir, d)?;
    }
    if (wants("llvm-ir") || wants("wasm")) && result.llvm_ir.is_empty() {
        result.llvm_ir = silex_codegen_mlir::emit_profile_llvm_ir_with_mode(
            &ir,
            o.target_triple.as_deref(),
            mode.cpu_profile,
            mode.sources,
            mode.freestanding,
        )
        .map_err(|e| {
            d.push(Diagnostic::error(
                if p.target_layout.is_wasm() {
                    ErrorCode::E0604_UNSUPPORTED_TARGET
                } else {
                    ErrorCode::E0603_CODEGEN_ERROR
                },
                Span::dummy(),
                e,
            ));
        })
        .ok()?;
    }
    if wants("wasm") {
        result.wasm_exports = silex_codegen_mlir::wasm_verify::expected_exports(&ir);
        result.object = silex_codegen_mlir::wasm_object(&ir, &result.llvm_ir)
            .map_err(|e| {
                d.push(Diagnostic::error(
                    ErrorCode::E0604_UNSUPPORTED_TARGET,
                    Span::dummy(),
                    format!("WASM clang: {e}"),
                ));
            })
            .ok()?;
    }
    if wants("mlir") {
        result.mlir_text = silex_codegen_mlir::try_emit_mlir_with_mode(&ir, mode.freestanding)
            .map_err(|e| {
                d.push(Diagnostic::error(
                    if ir.target_layout.triple.starts_with("wasm32") {
                        ErrorCode::E0604_UNSUPPORTED_TARGET
                    } else {
                        ErrorCode::E0603_CODEGEN_ERROR
                    },
                    Span::dummy(),
                    e,
                ));
            })
            .ok()?;
    }
    Some(result)
}

#[cfg(all(test, unix))]
#[test]
fn private_temp_directories() {
    use std::os::unix::fs::PermissionsExt;
    let first = TempDirGuard::create("silex_test").unwrap();
    let second = TempDirGuard::create("silex_test").unwrap();
    assert_ne!(first.0, second.0);
    for dir in [first, second] {
        assert_eq!(
            fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
