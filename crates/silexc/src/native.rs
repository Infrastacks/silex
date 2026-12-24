use super::{
    BuildMode, Command, DiagBag, Diagnostic, ErrorCode, Path, PathBuf, Span, StagedOutputs,
    TempDirGuard, TypedProgram, env, fs, native_verify, verified,
};
use silex_typeck::{
    hir::{Callee, HirExprKind},
    intrinsics::IntrinsicKind,
    types::Ty,
};
use std::io;

use native_verify::RuntimeUnits;
pub fn units<'a>(programs: impl IntoIterator<Item = &'a TypedProgram>) -> RuntimeUnits {
    let mut units = RuntimeUnits::default();
    for p in programs {
        for f in &p.mono_fns {
            f.body.visit(&mut |e| {
                if let HirExprKind::Call {
                    callee: Callee::Intrinsic(k),
                    ..
                } = e.kind
                {
                    match k {
                        IntrinsicKind::Fs(_) => units.fs = true,
                        IntrinsicKind::Net(op) if op.reactor() => units.reactor = true,
                        IntrinsicKind::Net(_) => units.net = true,
                        _ => {}
                    }
                }
            });
        }
    }
    units
}

pub fn admit(programs: &mut [TypedProgram], exe: bool, mode: BuildMode, d: &mut DiagBag) {
    let units = units(programs.iter());
    let any = units != RuntimeUnits::default();
    let mut error = |code, msg| d.push(Diagnostic::error(code, Span::dummy(), msg));
    if any && mode.freestanding {
        error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            "native I/O requires a hosted target",
        );
    }
    if any && mode.limit.is_some() {
        error(
            ErrorCode::E0606_STACK_BUDGET_EXCEEDED,
            "cannot bound external native I/O frames",
        );
    }
    let mut entries = 0;
    for p in programs {
        p.executable = exe;
        if exe && !p.extern_fns.is_empty() {
            error(
                ErrorCode::E0607_BINARY_VERIFY_FAILED,
                "executable cannot import user C functions",
            );
        }
        for f in &p.mono_fns {
            if f.is_export_c
                && ((units.fs && native_verify::fs_import(&f.name))
                    || (units.net && native_verify::net_import(&f.name))
                    || (units.reactor && native_verify::reactor_import(&f.name))
                    || (exe && matches!(f.name.as_str(), "main" | "silex_main")))
            {
                error(
                    ErrorCode::E0505_FFI_SYMBOL_COLLISION,
                    "reserved runtime symbol",
                );
            }
            if exe && f.name == "main" && f.defining_package == silex_typeck::PackageId::Root {
                entries += 1;
                let root = match f.params.as_slice() {
                    [id] => {
                        let param = &f.locals[id.0 as usize];
                        param.ty == silex_typeck::types::SpacedTy::host(Ty::RootCap)
                            && param.param_mode == Some(silex_ast::ParamMode::Sink)
                    }
                    _ => false,
                };
                let valid = root
                    && !f.is_kernel
                    && !f.is_export_c
                    && f.type_args.is_empty()
                    && f.ret.space == silex_ast::MemorySpace::Host
                    && matches!(
                        f.ret.ty,
                        Ty::Unit | Ty::Prim(silex_ast::PrimType::Int(silex_ast::IntPrim::I32))
                    );
                if !f.contracts.requires.is_empty() {
                    error(
                        ErrorCode::E0704_CONTRACT_BOUNDARY_FORBIDDEN,
                        "requires contract forbidden on native main entry point",
                    );
                }
                if !valid {
                    error(
                        ErrorCode::E0607_BINARY_VERIFY_FAILED,
                        "expected fn main(sink root: RootCap) returning i32 or ()",
                    );
                }
            }
        }
    }
    if exe && entries != 1 {
        error(
            ErrorCode::E0607_BINARY_VERIFY_FAILED,
            "expected one native main",
        );
    }
}

fn run(cmd: &mut Command) -> io::Result<()> {
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(io::Error::other(String::from_utf8_lossy(&output.stderr)));
    }
    Ok(())
}

pub fn runtimes(cmd: &mut Command, dir: &Path, units: RuntimeUnits) -> io::Result<()> {
    use silex_codegen_mlir::{FS_RUNTIME, NET_RUNTIME, REACTOR_RUNTIME};
    for (needed, name, source) in [
        (units.fs, "fs", FS_RUNTIME),
        (units.net, "net", NET_RUNTIME),
        (units.reactor, "reactor", REACTOR_RUNTIME),
    ] {
        if needed {
            cmd.arg(runtime(dir, name, source)?);
        }
    }
    Ok(())
}
fn runtime(dir: &Path, name: &str, text: &str) -> io::Result<PathBuf> {
    let source = dir.join(format!("silex_rt_{name}.c"));
    let object = dir.join(format!("silex_rt_{name}.o"));
    fs::write(&source, text)?;
    let mut cmd = silex_codegen_mlir::clang_driver(None)?;
    cmd.args([
        "-std=c11",
        "-O2",
        "-fPIE",
        "-fno-strict-aliasing",
        "-fstack-protector-strong",
        "-Wall",
        "-Wextra",
        "-Werror",
    ]);
    if cfg!(target_os = "macos") {
        cmd.arg("-D_DARWIN_C_SOURCE");
    } else {
        // Exclude the driver's default local include directory.
        let resource = silex_codegen_mlir::clang_driver(None)?
            .arg("-print-resource-dir")
            .output()?;
        let path = PathBuf::from(String::from_utf8_lossy(&resource.stdout).trim());
        if !resource.status.success() || !path.is_absolute() {
            return Err(io::Error::other("missing clang resource directory"));
        }
        cmd.args(["-D_GNU_SOURCE", "-nostdinc", "-isystem"])
            .arg(path.join("include"))
            .arg("-isystem")
            .arg(format!("/usr/include/{}-linux-gnu", env::consts::ARCH))
            .args(["-isystem", "/usr/include"]);
    }
    run(cmd.arg("-c").arg(source).arg("-o").arg(&object))?;
    Ok(object)
}

fn link(objects: &[(String, Vec<u8>)], units: RuntimeUnits, unit: bool) -> io::Result<Vec<u8>> {
    let dir = TempDirGuard::create("silex-exe")?;
    let entry = dir.0.join("entry.c");
    fs::write(
        &entry,
        if unit {
            "extern void silex_main(void); int main(void){silex_main();return 0;}"
        } else {
            "extern int silex_main(void); int main(void){return silex_main();}"
        },
    )?;
    let mut cmd = silex_codegen_mlir::clang_driver(None)?;
    cmd.args(["-std=c11", "-fPIE", "-O2"]).arg(entry);
    if cfg!(target_os = "macos") {
        cmd.arg("-Wl,-exported_symbol,_main");
    } else {
        let script = dir.0.join("local.map");
        fs::write(&script, "{ global: main; local: *; };")?;
        cmd.args([
            "-pie",
            "-Wl,--hash-style=sysv",
            "-Xlinker",
            "--version-script",
            "-Xlinker",
        ])
        .arg(script);
    }
    for (i, (_, bytes)) in objects.iter().enumerate() {
        let path = dir.0.join(format!("module{i}.o"));
        fs::write(&path, bytes)?;
        cmd.arg(path);
    }
    runtimes(&mut cmd, &dir.0, units)?;
    let exe = dir.0.join("program");
    run(cmd.arg("-o").arg(&exe))?;
    fs::read(exe)
}

pub fn stage(
    outputs: &mut StagedOutputs<'_>,
    name: &str,
    objects: &[(String, Vec<u8>)],
    proofs: &[silex_refine::RefinementProofs<'_>],
    d: &mut DiagBag,
) -> Option<()> {
    let units = units(proofs.iter().map(silex_refine::RefinementProofs::program));
    let unit = proofs.iter().flat_map(|p| &p.program().mono_fns).any(|f| {
        f.name == "main"
            && f.defining_package == silex_typeck::PackageId::Root
            && f.ret.ty == Ty::Unit
    });
    let fail = |e: io::Error| {
        Diagnostic::error(
            ErrorCode::E0608_NATIVE_RT_LINK_FAILED,
            Span::dummy(),
            e.to_string(),
        )
    };
    let bytes = link(objects, units, unit)
        .map_err(|e| d.push(fail(e)))
        .ok()?;
    verified(
        native_verify::verify_executable_units(&bytes, silex_ir::HOST, units),
        d,
    )?;
    outputs
        .stage_mode(name, bytes, true)
        .map_err(|e| d.push(fail(e)))
        .ok()
}
