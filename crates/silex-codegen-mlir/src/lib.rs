#![forbid(unsafe_code)]
//! Text backends for Silex SSA. Clang receives IR on stdin and returns an object on stdout.
pub mod boot_image;
mod gpu;
pub mod native_verify;
pub const THREAD_RUNTIME: &str = include_str!("silex_rt_thread.c");
pub const PROC_RUNTIME: &str = concat!(
    include_str!("silex_rt_os.h"),
    include_str!("silex_rt_proc.c")
);
pub const SANDBOX_RUNTIME: &str = concat!(
    include_str!("silex_rt_os.h"),
    include_str!("silex_rt_sandbox.c")
);
pub const NET_RUNTIME: &str = include_str!("silex_rt_net.c");
pub const REACTOR_RUNTIME: &str = include_str!("silex_rt_reactor.c");
pub const CLOCK_RUNTIME: &str = include_str!("silex_rt_clock.c");
pub const ARGS_RUNTIME: &str = concat!(
    "#define SILEX_ARGS_ONLY 1\n",
    include_str!("silex_rt_os.h"),
    include_str!("silex_rt_args.c")
);
pub const RNG_RUNTIME: &str = include_str!("silex_rt_rng.c");
pub const FS_RUNTIME: &str = include_str!("silex_rt_fs.c");
pub mod sim;
pub mod wasm_verify;
pub use gpu::{
    SpirvKernelAbiRecord, emit_ptx, emit_ptx_with_metadata, emit_spirv_mlir,
    emit_spirv_mlir_with_metadata,
};
mod debug;
mod llvm_ir;
mod mlir;
pub use llvm_ir::emit_llvm_ir;
pub use silex_typeck::manifest::CpuProfile;
pub const CPU_RUNTIME: &str = include_str!("silex_rt_cpu.c");
pub fn entry_startup(profile: CpuProfile, target: &str, copy_args: &str, init: &str) -> String {
    let guard = native_verify::cpu_guard(profile, target).map_or_else(String::new, |name| {
        format!("extern void {name}(void); {name}();")
    });
    format!("{guard}{copy_args}{init}")
}
pub fn startup_flags(profile: CpuProfile) -> &'static [&'static str] {
    match profile {
        CpuProfile::Baseline => &[],
        CpuProfile::X86_64V3 => &[
            "-march=x86-64",
            "-mno-avx",
            "-mno-avx2",
            "-mno-avx512f",
            "-DSILEX_CPU_GUARD_X86_64_V3",
        ],
        CpuProfile::X86_64VnniInt8 => &[
            "-march=x86-64",
            "-mno-avx",
            "-mno-avx2",
            "-mno-avx512f",
            "-DSILEX_CPU_GUARD_X86_64_VNNI_INT8",
        ],
        CpuProfile::X86_64Avx512Vnni => &[
            "-march=x86-64",
            "-mno-avx",
            "-mno-avx2",
            "-mno-avx512f",
            "-DSILEX_CPU_GUARD_X86_64_AVX512_VNNI",
        ],
        CpuProfile::Armv8Dotprod => &["-march=armv8-a", "-DSILEX_CPU_GUARD_ARMV8_DOTPROD"],
    }
}
pub fn emit_profile_llvm_ir(
    ir: &silex_ir::IrProgram,
    target: Option<&str>,
    profile: CpuProfile,
    sources: Option<&silex_diag::SourceMap>,
) -> Result<String, String> {
    emit_profile_llvm_ir_with_mode(ir, target, profile, sources, false)
}
pub fn emit_profile_llvm_ir_with_mode(
    ir: &silex_ir::IrProgram,
    target: Option<&str>,
    profile: CpuProfile,
    sources: Option<&silex_diag::SourceMap>,
    freestanding: bool,
) -> Result<String, String> {
    llvm_ir::emit(ir, target, None, profile, sources, freestanding)
}
pub use mlir::{emit_mlir, emit_mlir_with_mode, try_emit_mlir, try_emit_mlir_with_mode};
pub fn emit_debug_llvm_ir(
    ir: &silex_ir::IrProgram,
    target: Option<&str>,
    sources: &silex_diag::SourceMap,
) -> Result<String, String> {
    llvm_ir::emit(ir, target, None, CpuProfile::Baseline, Some(sources), false)
}
pub fn emit_llvm_ir_with_mode(
    ir: &silex_ir::IrProgram,
    target: Option<&str>,
    freestanding: bool,
) -> Result<String, String> {
    llvm_ir::emit(ir, target, None, CpuProfile::Baseline, None, freestanding)
}
use silex_diag::{DiagBag, Diagnostic, ErrorCode, Span};
use silex_typeck::TypedProgram;
use std::{
    io::Write,
    process::{Command, Stdio},
};
#[derive(Debug, Default, Clone, Copy)]
pub enum OptLevel {
    O0,
    O1,
    O2,
    #[default]
    O3,
}
#[derive(Debug, Clone)]
pub struct ReleaseCodegenOptions {
    pub cpu_profile: CpuProfile,
    pub freestanding: bool,
    pub max_stack_bytes: Option<u64>,
    pub target_triple: Option<String>,
    pub module_name: String,
    pub opt_level: OptLevel,
}
impl Default for ReleaseCodegenOptions {
    fn default() -> Self {
        Self {
            target_triple: None,
            cpu_profile: CpuProfile::Baseline,
            freestanding: false,
            max_stack_bytes: None,
            module_name: "silex".into(),
            opt_level: OptLevel::O3,
        }
    }
}
#[derive(Debug, Default)]
pub struct ReleaseArtifacts {
    pub native_expected: native_verify::NativeExpected,
    pub wasm_imports: wasm_verify::Imports,
    pub wasm_exports: wasm_verify::Exports,
    pub object: Vec<u8>,
    pub archive: Vec<u8>,
    pub header: String,
    pub caps_json: String,
    pub ir_text: String,
    pub llvm_ir: String,
    /// Populated on demand via [`try_emit_mlir_with_mode`]; left empty by release object emission.
    pub mlir_text: String,
    pub ptx: String,
    pub gpu_json: String,
    pub spv: String,
    pub spv_gpu_json: String,
    /// Validated SPIR-V binary and its matching GPU metadata.
    pub spv_binary: Option<(Vec<u8>, String)>,
}
fn driver() -> Command {
    let mut cmd = Command::new("clang");
    cmd.env_clear();
    for key in ["PATH", "TMPDIR", "HOME"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd
}

fn check_version(version: &str, arch: &str, profile: CpuProfile) -> std::io::Result<u32> {
    let (vendor, number) = version
        .lines()
        .next()
        .and_then(|line| line.split_once("clang version "))
        .ok_or_else(|| std::io::Error::other("unknown clang version"))?;
    let major = number
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| std::io::Error::other("invalid clang version"))?;
    let minimum = match profile {
        CpuProfile::X86_64VnniInt8 => 16,
        CpuProfile::X86_64Avx512Vnni => 18,
        _ => 0,
    };
    if major < minimum {
        return Err(std::io::Error::other(format!(
            "E0603_CODEGEN_ERROR: {profile} requires clang {minimum} or later, found {major}"
        )));
    }
    let required = if vendor.trim() == "Apple" {
        16
    } else if arch == "x86_64" {
        11
    } else {
        18
    };
    if major < required {
        return Err(std::io::Error::other(format!(
            "inline stack probes require clang {required} or later for {arch}, found {major}"
        )));
    }
    Ok(major)
}

/// Use the same driver configuration for LLVM objects and the C test runner.
pub fn clang_driver(target: Option<&str>) -> std::io::Result<Command> {
    let mut cmd = versioned_driver(target, CpuProfile::Baseline)?.0;
    if cfg!(target_os = "macos") {
        let sdk = Command::new("/usr/bin/xcrun")
            .env_clear()
            .args(["--sdk", "macosx", "--show-sdk-path"])
            .output()?;
        let path = std::str::from_utf8(&sdk.stdout).unwrap_or("").trim();
        if !sdk.status.success() || !std::path::Path::new(path).is_absolute() {
            return Err(std::io::Error::other("missing macOS SDK"));
        }
        cmd.args(["-isysroot", path]);
    }
    cmd.args(["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0"]);
    Ok(cmd)
}

fn versioned_driver(
    target: Option<&str>,
    profile: CpuProfile,
) -> std::io::Result<(Command, Vec<u8>)> {
    let layout = silex_ast::TargetLayout::from_triple(target).map_err(std::io::Error::other)?;
    let arch = target
        .and_then(|t| t.split('-').next())
        .unwrap_or(std::env::consts::ARCH);
    let mut cmd = driver();
    let mut version = driver()
        .args(["--no-default-config", "--version"])
        .output()?;
    let config_disabled = version.status.success();
    if config_disabled {
        cmd.arg("--no-default-config");
    } else if String::from_utf8_lossy(&version.stderr)
        .lines()
        .any(|line| line.ends_with("error: unknown argument: '--no-default-config'"))
    {
        version = driver().arg("--version").output()?;
    }
    if !version.status.success() {
        return Err(std::io::Error::other(String::from_utf8_lossy(
            &version.stderr,
        )));
    }
    let major = if layout.is_32bit() {
        0
    } else {
        check_version(&String::from_utf8_lossy(&version.stdout), arch, profile)?
    };
    // Only legacy x86 drivers may lack the default-config switch.
    if !config_disabled && major >= 16 {
        return Err(std::io::Error::other(
            "clang cannot disable default configuration",
        ));
    }
    // Canonical Darwin uses the same deployment floor as the dev backend.
    let selected = layout.triple;
    // Clang takes the RV32 extensions in -march, separately from the triple.
    if selected == "riscv32imac-unknown-none-elf" {
        cmd.args([
            "-target",
            "riscv32-unknown-none-elf",
            "-march=rv32imac",
            "-mabi=ilp32",
        ]);
        return Ok((cmd, version.stdout));
    }
    cmd.args([
        "-target",
        if selected == "aarch64-apple-darwin" {
            "arm64-apple-macosx13.0.0"
        } else {
            selected
        },
    ]);
    Ok((cmd, version.stdout))
}

/// Exact native compilation inputs after driver configuration.
pub struct ClangInvocation<'a> {
    pub cpu_profile: CpuProfile,
    pub program: std::ffi::OsString,
    pub argv: Vec<std::ffi::OsString>,
    pub version: &'a [u8],
    pub llvm_ir: &'a [u8],
    pub debug: bool,
}
fn clang(ll: &str, o: &ReleaseCodegenOptions, debug: bool) -> std::io::Result<Vec<u8>> {
    clang_with_cache(ll, o, debug, |_, run| run())
}
fn measure_stack(o: &ReleaseCodegenOptions) -> bool {
    silex_ast::TargetLayout::from_triple(o.target_triple.as_deref())
        .is_ok_and(|t| t.is_bare_metal() || (o.freestanding && t.triple.ends_with("-linux-gnu")))
}
fn clang_with_cache(
    ll: &str,
    o: &ReleaseCodegenOptions,
    debug: bool,
    compile: impl FnOnce(
        ClangInvocation<'_>,
        &mut dyn FnMut() -> std::io::Result<Vec<u8>>,
    ) -> std::io::Result<Vec<u8>>,
) -> std::io::Result<Vec<u8>> {
    let free = o.freestanding
        || silex_ast::TargetLayout::from_triple(o.target_triple.as_deref())
            .is_ok_and(silex_ast::TargetLayout::is_32bit);
    let (mut cmd, version) = versioned_driver(o.target_triple.as_deref(), o.cpu_profile)?;
    if matches!(
        o.target_triple
            .as_deref()
            .unwrap_or(silex_ast::TargetLayout::HOST),
        "aarch64-unknown-linux-gnu" | "aarch64-unknown-none-elf"
    ) {
        cmd.arg("-mno-outline-atomics");
    }
    match o.cpu_profile {
        CpuProfile::Baseline => (),
        CpuProfile::X86_64V3 => {
            cmd.arg("-march=x86-64-v3");
        }
        CpuProfile::X86_64VnniInt8 => {
            cmd.args(["-march=x86-64-v3", "-mavxvnniint8"]);
        }
        CpuProfile::X86_64Avx512Vnni => {
            cmd.args([
                "-march=x86-64-v3",
                "-mavx512f",
                "-mavx512dq",
                "-mavx512bw",
                "-mavx512vl",
                "-mavx512vnni",
            ]);
        }
        CpuProfile::Armv8Dotprod => {
            cmd.arg("-march=armv8-a+dotprod");
        }
    }
    if measure_stack(o) {
        cmd.arg("-fstack-size-section");
    }
    cmd.arg(if free { "-ffreestanding" } else { "-fPIC" });
    if silex_ast::TargetLayout::from_triple(o.target_triple.as_deref())
        .is_ok_and(silex_ast::TargetLayout::is_wasm)
    {
        cmd.args(["-mcpu=mvp", "-mbulk-memory"]);
    }
    cmd.arg(format!("-{:?}", o.opt_level)).args([
        "-ffp-contract=off",
        "-c",
        "-x",
        "ir",
        "-Wno-override-module",
        "-",
        "-o",
        "-",
    ]);
    let program = cmd.get_program().to_owned();
    let args = cmd.get_args().map(ToOwned::to_owned).collect::<Vec<_>>();
    let invocation = ClangInvocation {
        cpu_profile: o.cpu_profile,
        program,
        argv: args,
        version: &version,
        llvm_ir: ll.as_bytes(),
        debug,
    };
    compile(invocation, &mut || {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut input = child.stdin.take().unwrap();
        std::thread::scope(|scope| {
            let writer = scope.spawn(move || input.write_all(ll.as_bytes()));
            let out = child.wait_with_output()?;
            let written = writer.join().unwrap();
            if !out.status.success() || ((debug || measure_stack(o)) && !out.stderr.is_empty()) {
                return Err(std::io::Error::other(String::from_utf8_lossy(&out.stderr)));
            }
            written?;
            Ok(out.stdout)
        })
    })
}
/// Reject unauthorized lowering before the linker can combine units' grants.
pub fn checked_wasm_imports(
    p: &TypedProgram,
    ir: &silex_ir::IrProgram,
    d: &mut DiagBag,
) -> Option<wasm_verify::Imports> {
    let imports = wasm_verify::authorized_imports(p, ir);
    if imports.is_none() {
        d.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            "unauthorized WASI operation in this compilation unit",
        ));
    }
    imports
}

pub fn wasm_object(ir: &silex_ir::IrProgram, ll: &str) -> std::io::Result<Vec<u8>> {
    if !ir.target_layout.is_wasm() {
        return Err(std::io::Error::other("expected WASM target"));
    }
    clang(
        ll,
        &ReleaseCodegenOptions {
            target_triple: Some(ir.target_layout.triple.into()),
            ..Default::default()
        },
        false,
    )
}

pub const MAX_WASM_STACK_BYTES: u64 = 1 << 28;

pub fn link_wasm(
    objects: &[(String, Vec<u8>)],
    exports: &wasm_verify::Exports,
    imports: &wasm_verify::Imports,
    dir: &std::path::Path,
    budget: u64,
) -> std::io::Result<Vec<u8>> {
    use std::{fs, io::Error};
    let stack = budget
        .max(65536)
        .checked_next_multiple_of(16)
        .filter(|&n| n <= MAX_WASM_STACK_BYTES)
        .ok_or_else(|| Error::other("E0606_STACK_BUDGET_EXCEEDED: WASM stack exceeds 256 MiB"))?;
    let mut cmd = Command::new("wasm-ld");
    // A path in the first stack local can end exactly at the memory
    // boundary. Leave room for WASI hosts that inspect a trailing byte.
    if imports.contains("path_open") && stack.is_multiple_of(65536) {
        cmd.arg("--initial-heap=65536");
    }
    cmd.args([
        "--no-entry",
        "--stack-first",
        "-z",
        &format!("stack-size={stack}"),
    ]);
    for (i, (_, object)) in objects.iter().enumerate() {
        let path = dir.join(format!("{i}.o"));
        fs::write(&path, object)?;
        cmd.arg(path);
    }
    let path = dir.join("linked.wasm");
    let output = cmd.arg("-o").arg(&path).output()?;
    if !output.status.success() {
        return Err(Error::other(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }
    let bytes = fs::read(path)?;
    wasm_verify::verify_with_imports(&bytes, exports, imports).map_err(Error::other)?;
    Ok(bytes)
}

pub fn emit_all_release(
    p: &TypedProgram,
    o: &ReleaseCodegenOptions,
    d: &mut DiagBag,
) -> Option<ReleaseArtifacts> {
    emit_all_release_with_proofs(p, o, d, None)
}
pub fn emit_all_release_with_proofs(
    p: &TypedProgram,
    o: &ReleaseCodegenOptions,
    d: &mut DiagBag,
    proofs: Option<&silex_refine::RefinementProofs<'_>>,
) -> Option<ReleaseArtifacts> {
    emit_release_with_sources(p, o, d, proofs, None)
}
pub fn emit_release_with_sources(
    p: &TypedProgram,
    o: &ReleaseCodegenOptions,
    d: &mut DiagBag,
    proofs: Option<&silex_refine::RefinementProofs<'_>>,
    sources: Option<&silex_diag::SourceMap>,
) -> Option<ReleaseArtifacts> {
    emit_release_with_cache(p, o, d, proofs, sources, |_, run| run())
}
/// Only the LLVM IR to object step can be replaced. The caller must verify the result.
pub fn emit_release_with_cache(
    p: &TypedProgram,
    o: &ReleaseCodegenOptions,
    d: &mut DiagBag,
    proofs: Option<&silex_refine::RefinementProofs<'_>>,
    sources: Option<&silex_diag::SourceMap>,
    compile: impl FnOnce(
        ClangInvocation<'_>,
        &mut dyn FnMut() -> std::io::Result<Vec<u8>>,
    ) -> std::io::Result<Vec<u8>>,
) -> Option<ReleaseArtifacts> {
    silex_ir::check_target(p, o.target_triple.as_deref(), false, d)?;
    if !o.cpu_profile.supports(p.target_layout.triple)
        || (o.freestanding && o.cpu_profile != CpuProfile::Baseline)
    {
        d.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            "unsupported CPU profile for release target",
        ));
        return None;
    }
    if p.target_layout.is_wasm() {
        d.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            "use verified WASM emission instead of object or archive output",
        ));
        return None;
    }
    let ir = silex_ir::lower_checked(p, proofs, d)?;
    if native_verify::uses_smp(&ir) && !o.freestanding {
        d.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            "tee_smp_run requires freestanding release code",
        ));
        return None;
    }
    let limit = o
        .max_stack_bytes
        .or_else(|| ir.target_layout.default_max_stack_bytes())
        .or_else(|| measure_stack(o).then_some(16384));
    silex_ir::verify_stack_budget(&ir, limit, d)?;
    ir.require_cpu_dispatch(d)?;
    let target = o.target_triple.as_deref();
    let mut fail = |e: String| {
        d.push(Diagnostic::error(
            ErrorCode::E0603_CODEGEN_ERROR,
            Span::dummy(),
            e,
        ));
    };
    let (header, caps_json) = silex_codegen_cranelift::render_interface(p, &o.module_name)
        .map_err(|e| fail(e.to_string()))
        .ok()?;
    let llvm_ir = llvm_ir::emit(&ir, target, None, o.cpu_profile, sources, o.freestanding)
        .map_err(&mut fail)
        .ok()?;
    let object = clang_with_cache(&llvm_ir, o, sources.is_some(), compile)
        .map_err(|e| fail(format!("clang: {e}")))
        .ok()?;
    if measure_stack(o) {
        let frames = native_verify::stack_sizes::parse(&object)
            .and_then(|frames| {
                // parse already requires a record for every defined function.
                // Only eliminated helpers may disappear from both tables.
                for id in ir.smp_workers() {
                    let f = &ir.functions[id];
                    if !frames.contains_key(f.name.as_str()) {
                        return Err(format!(
                            "missing .stack_sizes for SMP worker {}",
                            f.source_name
                        ));
                    }
                }
                Ok(frames)
            })
            .map_err(|e| {
                if native_verify::uses_smp(&ir) {
                    d.push(Diagnostic::error(
                        ErrorCode::E0606_STACK_BUDGET_EXCEEDED,
                        Span::dummy(),
                        e,
                    ));
                } else {
                    d.push(Diagnostic::error(
                        ErrorCode::E0603_CODEGEN_ERROR,
                        Span::dummy(),
                        format!("invalid .stack_sizes: {e}"),
                    ));
                }
            })
            .ok()?;
        let budget = limit?;
        for (name, size) in &frames {
            if *size > budget {
                let f = ir.functions.iter().find(|f| f.name == *name);
                let display = f.map_or(*name, |f| &f.source_name);
                d.push(Diagnostic::error(
                    ErrorCode::E0606_STACK_BUDGET_EXCEEDED,
                    f.map_or(Span::dummy(), |f| f.span),
                    format!("{display}: measured post-codegen frame {size} bytes exceeds budget {budget} bytes"),
                ));
                return None;
            }
        }
        for f in &ir.functions {
            if f.linkage == silex_ir::Linkage::ExportC && !frames.contains_key(f.name.as_str()) {
                d.push(Diagnostic::error(
                    ErrorCode::E0603_CODEGEN_ERROR,
                    f.span,
                    format!("missing .stack_sizes for {}", f.name),
                ));
                return None;
            }
        }
        let measured = frames
            .into_iter()
            .map(|(name, size)| (name.to_owned(), size))
            .collect();
        silex_ir::verify_measured_stack_budget(&ir, limit, &measured, d)?;
    }
    let archive = silex_codegen_cranelift::bundle_archive(
        &[(o.module_name.clone(), object.clone())],
        target,
        d,
    )?;
    Some(ReleaseArtifacts {
        object,
        archive,
        header,
        caps_json,
        ir_text: ir.to_text(),
        llvm_ir,
        mlir_text: String::new(),
        ..Default::default()
    })
}

#[test]
fn stack_probe_versions() {
    for (vendor, arch, min) in [
        ("Apple ", "arm64", 16),
        ("", "aarch64", 18),
        ("", "x86_64", 11),
    ] {
        let check = |n| {
            check_version(
                &format!("{vendor}clang version {n}.0.0"),
                arch,
                CpuProfile::Baseline,
            )
        };
        assert!(check(min - 1).is_err());
        assert!(check(min).is_ok());
    }
    assert!(check_version("unknown", "x86_64", CpuProfile::Baseline).is_err());
}

fn llvm_triple(target: &str) -> &str {
    if target == "riscv32imac-unknown-none-elf" {
        "riscv32-unknown-none-elf"
    } else {
        target
    }
}

fn data_layout(triple: &str) -> Option<&'static str> {
    match triple {
        "wasm32-unknown-unknown" | "wasm32-wasip1" => {
            Some("e-m:e-p:32:32-p10:8:8-p20:8:8-i64:64-n32:64-S128-ni:1:10:20")
        }
        "thumbv7em-none-eabihf" => Some("e-m:e-p:32:32-Fi8-i64:64-v128:64:128-a:0:32-n32-S64"),
        "riscv32imac-unknown-none-elf" => Some("e-m:e-p:32:32-i64:64-n32-S128"),
        _ => None,
    }
}

#[test]
fn vnni_clang_versions() {
    let check = |n| {
        check_version(
            &format!("clang version {n}.0.0"),
            "x86_64",
            CpuProfile::X86_64VnniInt8,
        )
    };
    assert!(
        check(15)
            .unwrap_err()
            .to_string()
            .starts_with("E0603_CODEGEN_ERROR")
    );
    for n in [16, 21] {
        assert_eq!(check(n).unwrap(), n);
    }
}

#[test]
fn avx512_vnni_clang_versions() {
    let check = |n| {
        check_version(
            &format!("clang version {n}.0.0"),
            "x86_64",
            CpuProfile::X86_64Avx512Vnni,
        )
    };
    assert!(
        check(17)
            .unwrap_err()
            .to_string()
            .contains("requires clang 18")
    );
    for n in 18..=21 {
        assert_eq!(check(n).unwrap(), n);
    }
}
