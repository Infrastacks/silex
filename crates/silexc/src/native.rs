use super::{
    BuildMode, Command, DiagBag, Diagnostic, ErrorCode, Path, PathBuf, Span, StagedOutputs,
    TempDirGuard, TypedProgram, env, fs, native_verify, verified,
};
use silex_ast::{CapKind, FsMode};
use silex_codegen_mlir::boot_image::Format;
use silex_typeck::{
    hir::{Callee, HirExprKind},
    intrinsics::IntrinsicKind,
    types::Ty,
};
use std::{fmt::Write as _, io};

use super::CpuProfile;
use native_verify::RuntimeUnits;

pub fn guard_call(profile: CpuProfile) -> String {
    silex_codegen_mlir::entry_startup(profile, silex_ir::HOST, "", "")
}

pub fn guard_driver(cmd: &mut Command, dir: &Path, profile: CpuProfile) -> io::Result<()> {
    if native_verify::cpu_guard(profile, silex_ir::HOST).is_some() {
        // Only the entry and the guard are C inputs. The module is already an object.
        let source = dir.join("cpu.c");
        fs::write(&source, silex_codegen_mlir::CPU_RUNTIME)?;
        cmd.args(silex_codegen_mlir::startup_flags(profile))
            .arg(source);
    }
    Ok(())
}
pub fn units<'a>(programs: impl IntoIterator<Item = &'a TypedProgram>) -> RuntimeUnits {
    let mut units = RuntimeUnits::default();
    for p in programs {
        if !p.target_layout.is_wasm() && !p.target_layout.is_bare_metal() {
            for m in p.package_policies.values() {
                units.clock |= m.capabilities.contains(&CapKind::Clock);
                units.rng |= m.capabilities.contains(&CapKind::Rng);
            }
        }
        units.args |= p
            .package_policies
            .values()
            .any(|m| m.capabilities.contains(&CapKind::Args));
        units.stdio |= p
            .package_policies
            .values()
            .any(|m| m.capabilities.contains(&CapKind::Stdio));
        units.thread |= p
            .package_policies
            .values()
            .any(|m| m.capabilities.contains(&CapKind::Thread));
        units.sandbox |= p
            .package_policies
            .get(&silex_typeck::PackageId::Root)
            .is_some_and(|m| m.capabilities.contains(&silex_ast::CapKind::Sandbox));
        for f in &p.mono_fns {
            f.body.visit(&mut |e| {
                if let HirExprKind::Call {
                    callee: Callee::Intrinsic(k),
                    ..
                } = e.kind
                {
                    match k {
                        IntrinsicKind::Proc(op) if op.stdio() => units.stdio = true,
                        IntrinsicKind::Proc(_) => units.proc = true,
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

// Check each module after lowering, before object generation or cache lookup.
pub(super) fn check_boot_ops(
    mode: BuildMode,
    ir: &silex_ir::IrProgram,
    d: &mut DiagBag,
) -> Option<()> {
    if ir.smp_workers().next().is_some()
        && (!mode.freestanding || !mode.release || mode.boot.is_some() && !mode.is_igvm())
    {
        d.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            Span::dummy(),
            "tee_smp_run requires freestanding release code and IGVM for boot images",
        ));
        return None;
    }
    if mode.is_igvm()
        && let Some(op) = ir
            .functions
            .iter()
            .flat_map(|f| &f.blocks)
            .flat_map(|b| &b.insts)
            .find(|i| {
                matches!(
                    i.kind,
                    silex_ir::IrInst::PioIn(..) | silex_ir::IrInst::PioOut(..)
                )
            })
    {
        d.push(Diagnostic::error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            op.span,
            "IGVM does not support port I/O",
        ));
        return None;
    }
    Some(())
}

pub fn admit(
    programs: &mut [TypedProgram],
    exe: bool,
    check: bool,
    testing: bool,
    mode: BuildMode,
    emit: &str,
    d: &mut DiagBag,
) {
    let units = units(programs.iter());
    let any = units != RuntimeUnits::default();
    let mut error = |code, msg| d.push(Diagnostic::error(code, Span::dummy(), msg));
    let caps = programs
        .iter()
        .flat_map(|p| p.package_policies.values())
        .flat_map(|m| &m.capabilities)
        .collect::<std::collections::BTreeSet<_>>();
    let proc = units.proc || caps.iter().any(|k| matches!(k, CapKind::ProcExec(_)));
    let net = caps.iter().any(|k| {
        matches!(
            k,
            CapKind::Net | CapKind::NetListen(_) | CapKind::NetAllowHost(_)
        )
    });
    let rw = caps.iter().any(|k| {
        matches!(
            k,
            CapKind::Fs {
                mode: FsMode::ReadWrite,
                ..
            }
        )
    });
    if ((units.args && !testing) || proc || units.sandbox || units.thread)
        && ((!exe && !check)
            || mode.freestanding
            || programs
                .iter()
                .any(|p| p.target_layout.is_wasm() || p.target_layout.is_bare_metal()))
    {
        error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            "Args, Proc, Thread and Sandbox require a hosted executable",
        );
    }
    if units.stdio && !units.sandbox {
        error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            "Stdio requires Sandbox",
        );
    }
    if (proc && rw) || (units.sandbox && (proc || net)) {
        error(
            ErrorCode::E0604_UNSUPPORTED_TARGET,
            "incompatible process, filesystem, sandbox or network grants across packages",
        );
    }
    // A borrowed descriptor alone does not link the Fs runtime.
    if mode.freestanding
        && (any
            || programs.iter().any(|p| {
                let env = silex_typeck::types::TypeEnv::new(&p.structs, &p.enums);
                p.mono_fns.iter().any(|f| {
                    env.contains_mmap_ro(&f.ret.ty)
                        || f.locals.iter().any(|l| env.contains_mmap_ro(&l.ty.ty))
                })
            }))
    {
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
    let cpu_io = mode.freestanding
        && !emit
            .split(',')
            .any(|kind| matches!(kind, "ptx" | "spv" | "spv-bin"));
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
            let triple = p.target_layout.triple;
            if !cpu_io || triple != "x86_64-unknown-none-elf" {
                f.body.visit(&mut |e| {
                    if matches!(
                        e.kind,
                        HirExprKind::Call {
                            callee: Callee::TeeSmpRun(_),
                            ..
                        }
                    ) {
                        error(
                            ErrorCode::E0604_UNSUPPORTED_TARGET,
                            "tee_smp_run requires freestanding x86-64 CPU emission",
                        );
                    }
                    if let HirExprKind::Call {
                        callee: Callee::Intrinsic(kind),
                        ..
                    } = &e.kind
                    {
                        match kind {
                            k if k.tee() => error(
                                ErrorCode::E0604_UNSUPPORTED_TARGET,
                                "TEE operations require freestanding x86_64-unknown-none-elf",
                            ),
                            IntrinsicKind::PioIn(_) | IntrinsicKind::PioOut(_)
                                if !cpu_io || !triple.starts_with("x86_64-") =>
                            {
                                error(
                                    ErrorCode::E0604_UNSUPPORTED_TARGET,
                                    "port I/O requires freestanding x86_64",
                                );
                            }
                            _ => {}
                        }
                    }
                });
            }
            if f.is_export_c
                && (((exe || testing)
                    && native_verify::guard_import(
                        mode.cpu_profile,
                        p.target_layout.triple,
                        &f.name,
                    ))
                    || (units.args && native_verify::args_import(&f.name))
                    || (units.clock && native_verify::clock_import(&f.name))
                    || (units.rng && native_verify::rng_import(&f.name, p.target_layout.triple))
                    || (units.fs && native_verify::fs_import(&f.name))
                    || (units.net && native_verify::net_import(&f.name))
                    || (units.reactor && native_verify::reactor_import(&f.name))
                    || (units.proc && native_verify::proc_import(&f.name, p.target_layout.triple))
                    || (units.thread
                        && (native_verify::thread_import(&f.name)
                            || f.name == "__silex_par_for_chunks"
                            || f.name.starts_with("__silex_par_trampoline_")))
                    || (units.sandbox
                        && native_verify::sandbox_import(&f.name, p.target_layout.triple))
                    || (units.stdio && native_verify::stdio_import(&f.name))
                    || (exe
                        && matches!(
                            f.name.as_str(),
                            "main" | "silex_main" | "silex_policy" | "silex_sandbox_policy"
                        )))
            {
                error(
                    ErrorCode::E0505_FFI_SYMBOL_COLLISION,
                    "reserved runtime symbol",
                );
            }
            if exe && f.name == "main" && f.defining_package == silex_typeck::PackageId::Root {
                use silex_ast::{IntPrim, MemorySpace, ParamMode, PrimType};
                use silex_typeck::types::SpacedTy;
                entries += 1;
                let int = |i| Ty::Prim(PrimType::Int(i));
                let mut expected = vec![(ParamMode::Sink, SpacedTy::host(Ty::RootCap))];
                if mode.windows.dma_bytes().is_some() {
                    expected.push((
                        ParamMode::Inout,
                        SpacedTy {
                            ty: Ty::MutSlice(Box::new(int(IntPrim::U8))),
                            space: MemorySpace::DmaShared,
                        },
                    ));
                    expected.push((ParamMode::Copy, SpacedTy::host(int(IntPrim::U64))));
                }
                let root = f.params.len() == expected.len()
                    && f.params.iter().zip(expected).all(|(id, (mode, ty))| {
                        let param = &f.locals[id.0 as usize];
                        param.refinement.is_none()
                            && param.ty == ty
                            && param.param_mode == Some(mode)
                    });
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
                // Without a DMA window, entry validation runs before the linker.
                // Preserve the format-specific link diagnostic only when the
                // signature would otherwise be valid with a DMA window.
                let mut missing_window = None;
                if !valid
                    && matches!(mode.boot, Some(Format::IgvmTdx | Format::IgvmSevSnp))
                    && f.contracts.requires.is_empty()
                    && mode.windows.dma_bytes().is_none()
                    && !f.is_kernel
                    && !f.is_export_c
                    && f.type_args.is_empty()
                    && f.ret.space == silex_ast::MemorySpace::Host
                    && matches!(
                        f.ret.ty,
                        Ty::Unit | Ty::Prim(silex_ast::PrimType::Int(silex_ast::IntPrim::I32))
                    )
                {
                    let dma_expected = [
                        (ParamMode::Sink, SpacedTy::host(Ty::RootCap)),
                        (
                            ParamMode::Inout,
                            SpacedTy {
                                ty: Ty::MutSlice(Box::new(int(IntPrim::U8))),
                                space: MemorySpace::DmaShared,
                            },
                        ),
                        (ParamMode::Copy, SpacedTy::host(int(IntPrim::U64))),
                    ];
                    let dma_root = f.params.len() == dma_expected.len()
                        && f.params.iter().zip(dma_expected).all(|(id, (mode, ty))| {
                            let param = &f.locals[id.0 as usize];
                            param.refinement.is_none()
                                && param.ty == ty
                                && param.param_mode == Some(mode)
                        });
                    if dma_root {
                        for function in &p.mono_fns {
                            function.body.visit(&mut |e| {
                                if let HirExprKind::Call { callee: Callee::Intrinsic(k), .. } = &e.kind {
                                    match (mode.boot, k) {
                                        (Some(Format::IgvmTdx), IntrinsicKind::TeeTdxGetQuote) => missing_window = Some("__silex_tdx_get_quote: undefined external symbol without --boot-dma-shared"),
                                        (Some(Format::IgvmSevSnp), IntrinsicKind::TeeSnpExtendedGuestRequest) => missing_window = Some("__silex_snp_guest_req: undefined external symbol without --boot-dma-shared"),
                                        _ => {}
                                    }
                                }
                            });
                        }
                    }
                }
                if let Some(message) = missing_window {
                    error(ErrorCode::E0609_BOOT_IMAGE_LINK_FAILED, message);
                } else if !valid {
                    error(
                        ErrorCode::E0607_BINARY_VERIFY_FAILED,
                        if mode.windows.dma_bytes().is_some() {
                            "expected fn main(sink root: RootCap, inout dma: MutSlice[u8]@dma_shared, copy dma_phys: u64) returning i32 or ()"
                        } else {
                            "expected fn main(sink root: RootCap) returning i32 or ()"
                        },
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
    use silex_codegen_mlir::{
        FS_RUNTIME, NET_RUNTIME, PROC_RUNTIME, REACTOR_RUNTIME, SANDBOX_RUNTIME, THREAD_RUNTIME,
    };
    if units.thread && cfg!(target_os = "linux") {
        cmd.arg("-pthread");
    }
    for (needed, name, source) in [
        (units.thread, "thread", THREAD_RUNTIME),
        (units.proc, "proc", PROC_RUNTIME),
        (
            units.sandbox,
            if units.stdio { "stdio" } else { "sandbox" },
            SANDBOX_RUNTIME,
        ),
        (units.args, "args", silex_codegen_mlir::ARGS_RUNTIME),
        (units.clock, "clock", silex_codegen_mlir::CLOCK_RUNTIME),
        (units.rng, "rng", silex_codegen_mlir::RNG_RUNTIME),
        (units.fs, "fs", FS_RUNTIME),
        (units.net, "net", NET_RUNTIME),
        (units.reactor, "reactor", REACTOR_RUNTIME),
    ] {
        if needed {
            cmd.arg(runtime(dir, name, source, units.net)?);
        }
    }
    Ok(())
}
fn runtime(dir: &Path, name: &str, text: &str, net: bool) -> io::Result<PathBuf> {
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
    if name == "reactor" && !net {
        cmd.arg("-DSILEX_REACTOR_ONLY");
    }
    if name == "stdio" {
        cmd.arg("-DSILEX_STDIO");
    }
    if cfg!(target_os = "macos") {
        cmd.arg("-D_DARWIN_C_SOURCE");
    } else {
        if cfg!(target_arch = "aarch64") {
            cmd.arg("-mno-outline-atomics");
        }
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
    if matches!(
        name,
        "args" | "clock" | "rng" | "fs" | "proc" | "sandbox" | "stdio" | "thread"
    ) {
        native_verify::verify_runtime_imports(&fs::read(&object)?, silex_ir::HOST, name)
            .map_err(io::Error::other)?;
    }
    Ok(object)
}

fn link(
    objects: &[(String, Vec<u8>)],
    units: RuntimeUnits,
    unit: bool,
    descriptor: &[u8],
    policy: &[u8],
    profile: CpuProfile,
) -> io::Result<Vec<u8>> {
    let dir = TempDirGuard::create("silex-exe")?;
    let entry = dir.0.join("entry.c");
    let mut source = String::from(
        "#define _POSIX_C_SOURCE 200809L\n#include <stdint.h>\n#include <unistd.h>\n#include <signal.h>\n",
    );
    // Named, allocated sections survive strip. The unit record also reserves
    // four addresses for the ELF startup functions checked by the verifier.
    source.push_str(
        r#"
#ifdef __APPLE__
#define SX_SECTION(n) __attribute__((used, section("__TEXT," n)))
#else
#define SX_SECTION(n) __attribute__((used, section(n)))
#endif
"#,
    );
    let flags = units.flags() | native_verify::profile_flags(profile);
    writeln!(
        source,
        r#"SX_SECTION("__sx_units") static const uint64_t silex_units[5] = {{{flags},0,0,0,0}};"#
    )
    .unwrap();
    let data = policy
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    writeln!(
        source,
        "SX_SECTION(\"__sx_policy\") static const uint8_t silex_policy[] = {{{data}}};"
    )
    .unwrap();
    let (params, copy_args) = if units.args {
        source.push_str("extern void __silex_args_init(int,char **);");
        ("int argc,char **argv", "__silex_args_init(argc,argv);")
    } else {
        ("void", "")
    };
    let mut init = "";
    if units.sandbox {
        let data = descriptor
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",");
        writeln!(source,"extern int __silex_sandbox_init(const uint8_t*,size_t); SX_SECTION(\"__sx_sandbox\") static const uint8_t silex_sandbox_policy[] = {{{data}}};").unwrap();
        init = "if (__silex_sandbox_init(silex_sandbox_policy, sizeof(silex_sandbox_policy)) != 0) _exit(126);";
    } else if units.proc && cfg!(target_os = "linux") {
        init = "struct sigaction a={0}; a.sa_handler=SIG_IGN; if(sigemptyset(&a.sa_mask)||sigaction(SIGPIPE,&a,0)) _exit(126);";
    }
    let startup = silex_codegen_mlir::entry_startup(profile, silex_ir::HOST, copy_args, init);
    let (ret, call) = if unit {
        ("void", "silex_main();return 0;")
    } else {
        ("int", "return silex_main();")
    };
    write!(
        source,
        "extern {ret} silex_main(void); int main({params}){{{startup}{call}}}"
    )
    .unwrap();
    fs::write(&entry, source)?;
    let mut cmd = silex_codegen_mlir::clang_driver(None)?;
    guard_driver(&mut cmd, &dir.0, profile)?;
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
    let mut bytes = fs::read(exe)?;
    if cfg!(target_os = "linux") {
        native_verify::record_elf_startup(&mut bytes, silex_ir::HOST).map_err(io::Error::other)?;
    }
    Ok(bytes)
}

pub fn stage(
    outputs: &mut StagedOutputs<'_>,
    name: &str,
    objects: &[(String, Vec<u8>)],
    proofs: &[silex_refine::RefinementProofs<'_>],
    profile: CpuProfile,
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
    let descriptor = native_verify::sandbox_descriptor(
        proofs.iter().map(silex_refine::RefinementProofs::program),
    )
    .map_err(|e| {
        d.push(Diagnostic::error(
            ErrorCode::E0607_BINARY_VERIFY_FAILED,
            Span::dummy(),
            e,
        ));
    })
    .ok()?;
    let policy = native_verify::policy_descriptor_from_policies(
        proofs.iter().flat_map(|p| &p.program().package_policies),
    )
    .map_err(|e| {
        d.push(Diagnostic::error(
            ErrorCode::E0607_BINARY_VERIFY_FAILED,
            Span::dummy(),
            e,
        ));
    })
    .ok()?;
    let bytes = link(objects, units, unit, &descriptor, &policy, profile)
        .map_err(|e| d.push(fail(e)))
        .ok()?;
    verified(
        native_verify::verify_profile_image(
            &bytes,
            silex_ir::HOST,
            units,
            &policy,
            &descriptor,
            profile,
        )
        .and_then(|(linked, _)| {
            if linked == units {
                Ok(())
            } else {
                Err("missing runtime unit".into())
            }
        }),
        d,
    )?;
    outputs
        .stage_mode(name, bytes, true)
        .map_err(|e| d.push(fail(e)))
        .ok()
}
