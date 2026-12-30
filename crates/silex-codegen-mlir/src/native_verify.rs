#![forbid(unsafe_code)]
//! Verify the interface and framing of trusted backend output. This does not
//! inspect instructions or constrain a downstream linker or runtime.
use silex_ir::{IrProgram, Linkage};
use std::collections::{BTreeMap, BTreeSet};
mod executable;
pub use executable::{
    record_elf_startup, verify_executable_units, verify_linked_program, verify_native_executable,
    verify_policy_image, verify_profile_image,
};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one independent link flag per runtime translation unit"
)]
pub struct RuntimeUnits {
    pub args: bool,
    pub clock: bool,
    pub rng: bool,
    pub fs: bool,
    pub net: bool,
    pub reactor: bool,
    pub proc: bool,
    pub sandbox: bool,
    pub thread: bool,
    pub stdio: bool,
}

impl RuntimeUnits {
    pub fn flags(self) -> u64 {
        let Self {
            args,
            clock,
            rng,
            fs,
            net,
            reactor,
            proc,
            sandbox,
            thread,
            stdio,
        } = self;
        [
            args, clock, rng, fs, net, reactor, proc, sandbox, thread, stdio,
        ]
        .into_iter()
        .enumerate()
        .fold(0, |bits, (i, on)| bits | (u64::from(on) << i))
    }
    fn from_flags(bits: usize) -> Check<Self> {
        let flag = |i: usize| bits & (1usize << i) != 0;
        let units = Self {
            args: flag(0),
            clock: flag(1),
            rng: flag(2),
            fs: flag(3),
            net: flag(4),
            reactor: flag(5),
            proc: flag(6),
            sandbox: flag(7),
            thread: flag(8),
            stdio: flag(9),
        };
        require(
            u64::try_from(bits) == Ok(units.flags()),
            "unknown runtime flags",
        )?;
        Ok(units)
    }
}
fn ct_helper(name: &str) -> bool {
    matches!(
        name,
        "__silex_ct_eq_u64"
            | "__silex_ct_eq_bytes"
            | "__silex_ct_barrier_u64"
            | "__silex_ct_select_u64"
    )
}
pub fn cpu_guard(profile: crate::CpuProfile, target: &str) -> Option<&'static str> {
    match (profile, target) {
        (crate::CpuProfile::X86_64V3, "x86_64-unknown-linux-gnu") => {
            Some("__silex_cpu_guard_x86_64_v3")
        }
        (crate::CpuProfile::X86_64VnniInt8, "x86_64-unknown-linux-gnu") => {
            Some("__silex_cpu_guard_x86_64_vnni_int8")
        }
        (crate::CpuProfile::X86_64Avx512Vnni, "x86_64-unknown-linux-gnu") => {
            Some("__silex_cpu_guard_x86_64_avx512_vnni")
        }
        (crate::CpuProfile::Armv8Dotprod, "aarch64-unknown-linux-gnu") => {
            Some("__silex_cpu_guard_armv8_dotprod")
        }
        (
            crate::CpuProfile::Baseline
            | crate::CpuProfile::X86_64V3
            | crate::CpuProfile::X86_64VnniInt8
            | crate::CpuProfile::X86_64Avx512Vnni
            | crate::CpuProfile::Armv8Dotprod,
            _,
        ) => None,
    }
}
#[test]
fn linux_profiles_have_guards() {
    use crate::CpuProfile::*;
    for (profile, target) in [
        (X86_64V3, "x86_64-unknown-linux-gnu"),
        (X86_64VnniInt8, "x86_64-unknown-linux-gnu"),
        (X86_64Avx512Vnni, "x86_64-unknown-linux-gnu"),
        (Armv8Dotprod, "aarch64-unknown-linux-gnu"),
    ] {
        assert!(
            cpu_guard(profile, target)
                .and_then(|s| s.strip_prefix("__silex_cpu_guard_"))
                .is_some_and(|s| !s.is_empty())
        );
    }
}
pub fn guard_import(profile: crate::CpuProfile, target: &str, name: &str) -> bool {
    cpu_guard(profile, target).is_some()
        && (matches!(name, "write" | "_exit")
            || (profile == crate::CpuProfile::Armv8Dotprod && name == "getauxval"))
}
// Bits 0..9 encode runtime units. Preserve the profile across strip.
pub fn profile_flags(profile: crate::CpuProfile) -> u64 {
    match profile {
        crate::CpuProfile::Baseline => 0,
        crate::CpuProfile::X86_64V3 => 1 << 10,
        crate::CpuProfile::Armv8Dotprod => 1 << 11,
        crate::CpuProfile::X86_64VnniInt8 => 1 << 12,
        crate::CpuProfile::X86_64Avx512Vnni => 1 << 13,
    }
}
fn check_import(name: &str) -> Check<()> {
    if name.starts_with("llvm.") || name.starts_with("_llvm.") {
        return Err(format!("undefined LLVM intrinsic {name}"));
    }
    Ok(())
}
fn par_symbol(name: &str) -> bool {
    name.strip_prefix("__silex_par_trampoline_")
        .is_some_and(|n| n.parse::<usize>().is_ok_and(|i| i.to_string() == n))
}
pub const SNP_SECRETS: &str = "__silex_snp_secrets";
pub(super) fn uses_snp_secrets(ir: &IrProgram) -> bool {
    ir.target_layout.triple == "x86_64-unknown-none-elf" && ir.functions.iter().any(takes_vmpck)
}
pub(super) fn takes_vmpck(f: &silex_ir::IrFunction) -> bool {
    f.blocks
        .iter()
        .flat_map(|b| &b.insts)
        .any(|i| matches!(i.kind, silex_ir::IrInst::TeeSnpTakeVmpck(..)))
}
pub(super) fn extended_request(f: &silex_ir::IrFunction) -> bool {
    f.blocks
        .iter()
        .flat_map(|b| &b.insts)
        .any(|i| matches!(i.kind, silex_ir::IrInst::TeeSnpExtendedGuestRequest(..)))
}
pub(super) const SNP_GUEST_REQ: &str = "__silex_snp_guest_req";
pub(super) fn uses_snp_guest_req(ir: &IrProgram) -> bool {
    ir.target_layout.triple == "x86_64-unknown-none-elf"
        && ir
            .functions
            .iter()
            .flat_map(|f| &f.blocks)
            .flat_map(|b| &b.insts)
            .any(|i| {
                matches!(
                    i.kind,
                    silex_ir::IrInst::TeeSnpGuestRequest(..)
                        | silex_ir::IrInst::TeeSnpExtendedGuestRequest(..)
                )
            })
}
pub const TDX_GET_QUOTE: &str = "__silex_tdx_get_quote";
pub(super) fn uses_tdx_get_quote(ir: &IrProgram) -> bool {
    ir.target_layout.triple == "x86_64-unknown-none-elf"
        && ir
            .functions
            .iter()
            .flat_map(|f| &f.blocks)
            .flat_map(|b| &b.insts)
            .any(|i| matches!(i.kind, silex_ir::IrInst::TeeTdxGetQuote(..)))
}
pub(super) const TDX_REPORT: &str = "__silex_tdx_report";
pub(super) fn uses_tdx_report(ir: &IrProgram) -> bool {
    ir.target_layout.triple == "x86_64-unknown-none-elf"
        && ir
            .functions
            .iter()
            .flat_map(|f| &f.blocks)
            .flat_map(|b| &b.insts)
            .any(|i| matches!(i.kind, silex_ir::IrInst::TeeTdxGetReport(..)))
}
pub(super) const SMP: &str = "__silex_smp_state";
pub(super) fn uses_smp(ir: &IrProgram) -> bool {
    ir.target_layout.triple == "x86_64-unknown-none-elf" && ir.smp_workers().next().is_some()
}
pub(super) const GHCB: &str = "__silex_snp_ghcb";

pub(super) fn uses_ghcb(ir: &IrProgram) -> bool {
    use silex_ir::IrInst::{TeeSnpMmioRead, TeeSnpMmioWrite};
    ir.target_layout.triple == "x86_64-unknown-none-elf"
        && ir
            .functions
            .iter()
            .flat_map(|f| &f.blocks)
            .flat_map(|b| &b.insts)
            .any(|i| matches!(i.kind, TeeSnpMmioRead { .. } | TeeSnpMmioWrite { .. }))
}

fn check_symbol(name: &str, data_import: bool) -> Check<()> {
    if data_import
        && matches!(
            name,
            GHCB | SMP | SNP_SECRETS | SNP_GUEST_REQ | TDX_REPORT | TDX_GET_QUOTE
        )
    {
        return Ok(());
    }
    if name.starts_with("__silex_") && !ct_helper(name) {
        static KNOWN: std::sync::LazyLock<BTreeSet<&'static str>> =
            std::sync::LazyLock::new(|| {
                executable::runtime_symbols(RuntimeUnits {
                    args: true,
                    clock: true,
                    rng: true,
                    fs: true,
                    net: true,
                    reactor: true,
                    proc: true,
                    sandbox: true,
                    thread: true,
                    stdio: true,
                })
            });
        require(KNOWN.contains(name), "unknown reserved native helper")?;
    }
    Ok(())
}
fn common_import(name: &str) -> bool {
    matches!(
        name,
        "__error"
            | "__errno_location"
            | "__stack_chk_fail"
            | "__stack_chk_guard"
            | "__chkstk_darwin"
            | "close"
            | "fcntl"
            | "memset"
            | "memcpy"
    )
}
pub fn args_import(name: &str) -> bool {
    matches!(
        name,
        "_exit" | "memcpy" | "__stack_chk_fail" | "__stack_chk_guard"
    )
}
pub fn clock_import(name: &str) -> bool {
    matches!(
        name,
        "clock_gettime" | "__error" | "__errno_location" | "__stack_chk_fail" | "__stack_chk_guard"
    )
}
pub fn rng_import(name: &str, target: &str) -> bool {
    matches!(
        name,
        "__error" | "__errno_location" | "__stack_chk_fail" | "__stack_chk_guard"
    ) || name
        == if target.ends_with("darwin") {
            "getentropy"
        } else {
            "getrandom"
        }
}
pub fn net_import(name: &str) -> bool {
    common_import(name)
        || name == "clock_gettime"
        || matches!(
            name,
            "socket"
                | "shutdown"
                | "bind"
                | "connect"
                | "listen"
                | "accept"
                | "accept4"
                | "poll"
                | "getsockopt"
                | "setsockopt"
                | "getaddrinfo"
                | "freeaddrinfo"
                | "recv"
                | "recvfrom"
                | "send"
                | "memcmp"
                | "bcmp"
        )
}
pub fn reactor_import(name: &str) -> bool {
    common_import(name)
        || name == "clock_gettime"
        || matches!(
            name,
            "epoll_create1" | "epoll_ctl" | "epoll_wait" | "kqueue" | "kevent"
        )
}

pub fn proc_import(name: &str, target: &str) -> bool {
    common_import(name)
        || name == "clock_gettime"
        || matches!(
            name,
            "poll"
                | "pread"
                | "fstat"
                | "read"
                | "write"
                | "dup2"
                | "waitpid"
                | "kill"
                | "sigaction"
                | "sigemptyset"
                | "geteuid"
                | "_exit"
                | "memchr"
                | "memcmp"
                | "bcmp"
                | "strlen"
        )
        || if target.ends_with("darwin") {
            matches!(
                name,
                "openat"
                    | "pipe"
                    | "posix_spawn"
                    | "posix_spawn_file_actions_init"
                    | "posix_spawn_file_actions_destroy"
                    | "posix_spawn_file_actions_adddup2"
                    | "posix_spawnattr_init"
                    | "posix_spawnattr_destroy"
                    | "posix_spawnattr_setflags"
                    | "posix_spawnattr_setsigdefault"
                    | "posix_spawnattr_setsigmask"
            )
        } else {
            matches!(name, "pipe2" | "fork" | "fexecve" | "sigprocmask" | "prctl")
        }
}
pub fn thread_import(name: &str) -> bool {
    common_import(name)
        || matches!(
            name,
            "pthread_create"
                | "pthread_setcancelstate"
                | "pthread_join"
                | "pthread_attr_init"
                | "pthread_attr_setstacksize"
                | "pthread_attr_destroy"
                | "pthread_mutex_lock"
                | "pthread_mutex_unlock"
                | "posix_memalign"
                | "free"
                | "_exit"
        )
}
pub fn stdio_import(name: &str) -> bool {
    matches!(name, "read" | "write" | "sigaction" | "sigemptyset")
}
pub fn sandbox_import(name: &str, target: &str) -> bool {
    common_import(name)
        || matches!(
            name,
            "fstat"
                | "setrlimit"
                | "dup2"
                | "_exit"
                | "write"
                | "poll"
                | "sigaction"
                | "sigemptyset"
                | "sigaddset"
                | "sigprocmask"
                | "alarm"
        )
        || target.ends_with("linux-gnu") && name == "prctl"
        || target.ends_with("darwin")
            && matches!(
                name,
                "open" | "sandbox_init" | "sandbox_free_error" | "proc_pidinfo" | "getpid"
            )
}
pub fn verify_runtime_imports(bytes: &[u8], target: &str, unit: &str) -> Check<()> {
    let mut symbols = Symbols::default();
    symbols.object(Reader(bytes), target, 0)?;
    for name in symbols.imports {
        if !match unit {
            "fs" => fs_import(name),
            "args" => args_import(name),
            "clock" => clock_import(name),
            "rng" => rng_import(name, target),
            "proc" => proc_import(name, target),
            "thread" => thread_import(name),
            "sandbox" => sandbox_import(name, target),
            "stdio" => sandbox_import(name, target) || stdio_import(name),
            _ => false,
        } {
            return Err(format!("unauthorized {unit} import {name}"));
        }
    }
    Ok(())
}

/// Encode only verified package grants, in deterministic policy order.
pub fn sandbox_descriptor<'a>(
    programs: impl IntoIterator<Item = &'a silex_typeck::TypedProgram>,
) -> Check<Vec<u8>> {
    sandbox_from_policies(programs.into_iter().flat_map(|p| &p.package_policies))
}

type Grant<'a> = (&'a silex_typeck::PackageId, &'a silex_typeck::BuildPolicy);
pub fn policy_descriptor_from_policies<'a>(
    policies: impl IntoIterator<Item = Grant<'a>>,
) -> Check<Vec<u8>> {
    use silex_ast::CapKind as C;
    use silex_typeck::PackageId;
    let mut records = BTreeSet::new();
    for (owner, m) in policies {
        let (key, digest) = match owner {
            PackageId::Root => ("$root", ""),
            PackageId::Core => ("$core", ""),
            PackageId::Dep { key, lock_digest } => (key.as_str(), lock_digest.as_str()),
        };
        if *owner == PackageId::Root && !m.config_digest.is_empty() {
            records.insert((key, m.config_digest.as_str(), "$settings".to_owned()));
        }
        for cap in &m.capabilities {
            let name = match cap {
                C::Fs { .. }
                | C::Net
                | C::NetListen(_)
                | C::NetAllowHost(_)
                | C::ProcExec(_)
                | C::Sandbox
                | C::Thread
                | C::Stdio
                | C::Declassify
                | C::Args
                | C::Clock
                | C::Rng
                | C::Crypto
                | C::Gpu
                | C::GpuConfidential
                | C::Alloc
                | C::Unsafe => cap.as_str(),
            };
            records.insert((key, digest, name));
        }
    }
    let mut bytes = b"SILEX-POLICY\x01".to_vec();
    bytes.extend(
        u32::try_from(records.len())
            .map_err(|_| "too many grants")?
            .to_le_bytes(),
    );
    for (key, digest, name) in records {
        for field in [key, digest, &name] {
            bytes.extend(
                u32::try_from(field.len())
                    .map_err(|_| "oversized policy field")?
                    .to_le_bytes(),
            );
            bytes.extend(field.as_bytes());
        }
    }
    Ok(bytes)
}

pub fn sandbox_from_policies<'a>(policies: impl IntoIterator<Item = Grant<'a>>) -> Check<Vec<u8>> {
    use silex_ast::{CapKind, FsMode};
    use silex_typeck::PackageId;
    let mut roots = BTreeSet::new();
    let mut sandbox = false;
    let mut thread = false;
    let mut incompatible = false;
    let mut stdio = false;
    let mut rng = false;
    for (owner, m) in policies {
        for cap in &m.capabilities {
            match cap {
                CapKind::Rng => rng = true,
                CapKind::Thread => thread = true,
                CapKind::Stdio => {
                    require(*owner == PackageId::Root, "dependency stdio")?;
                    stdio = true;
                }
                CapKind::Sandbox => {
                    require(*owner == PackageId::Root, "dependency sandbox")?;
                    sandbox = true;
                }
                CapKind::Fs { mode, root } => {
                    roots.insert((*mode, root));
                }
                CapKind::ProcExec(_)
                | CapKind::Net
                | CapKind::NetListen(_)
                | CapKind::NetAllowHost(_) => incompatible = true,
                _ => {}
            }
        }
    }
    require(!stdio || sandbox, "Stdio requires Sandbox")?;
    if !sandbox {
        return Ok(vec![]);
    }
    require(!incompatible && roots.len() <= 64, "invalid sandbox grants")?;
    let mut data = vec![
        if rng { 2 } else { 1 },
        u8::from(thread) | (u8::from(stdio) << 1) | (u8::from(rng) << 2),
    ];
    data.extend(u16::try_from(roots.len()).unwrap().to_le_bytes());
    for (mode, root) in roots {
        require(silex_ast::valid_fs_root(root), "invalid sandbox root")?;
        data.push(if mode == FsMode::ReadOnly { 1 } else { 2 });
        data.extend(u16::try_from(root.len()).unwrap().to_le_bytes());
        data.extend(root.as_bytes());
    }
    Ok(data)
}

fn policy_granted(
    p: &silex_typeck::TypedProgram,
    f: &silex_typeck::hir::MonoFn,
    policy: &silex_ast::CapKind,
) -> bool {
    use silex_typeck::PackageId;
    let allows = |caps: &BTreeSet<_>| caps.iter().any(|g| silex_ast::policy_subsumes(policy, g));
    std::iter::once(&f.defining_package)
        .chain(&f.impl_package)
        .all(|owner| {
            p.package_policies
                .get(owner)
                .is_some_and(|m| allows(&m.capabilities))
                && match owner {
                    PackageId::Dep { key, .. } => p
                        .package_policies
                        .get(&PackageId::Root)
                        .and_then(|m| m.dependencies.get(key))
                        .is_some_and(|e| allows(&e.capabilities)),
                    _ => true,
                }
        })
}

/// All platform spellings used by the pinned Fs translation unit.
pub fn fs_import(name: &str) -> bool {
    matches!(
        name,
        "geteuid"
            | "mmap"
            | "munmap"
            | "mprotect"
            | "_exit"
            | "open"
            | "openat"
            | "read"
            | "write"
            | "pread"
            | "pwrite"
            | "close"
            | "fcntl"
            | "fsync"
            | "ftruncate"
            | "fstat"
            | "fstatat"
            | "__fxstat"
            | "__fxstatat"
            | "__error"
            | "__errno_location"
            | "__chkstk_darwin"
            | "__stack_chk_fail"
            | "__stack_chk_guard"
            | "strchr"
            | "strrchr"
            | "memcpy"
            | "memset"
    )
}

pub fn checked_expected(
    p: &silex_typeck::TypedProgram,
    ir: &IrProgram,
    d: &mut silex_diag::DiagBag,
) -> Option<NativeExpected> {
    checked(authorized_expected(p, ir), d)
}

fn checked<T>(result: Check<T>, d: &mut silex_diag::DiagBag) -> Option<T> {
    result
        .map_err(|msg| {
            d.push(silex_diag::Diagnostic::error(
                silex_diag::ErrorCode::E0607_BINARY_VERIFY_FAILED,
                silex_diag::Span::dummy(),
                msg,
            ));
        })
        .ok()
}

fn authorized_process<'a>(
    p: &'a silex_typeck::TypedProgram,
    f: &silex_typeck::hir::MonoFn,
    op: silex_typeck::intrinsics::ProcOp,
    args: &[silex_typeck::hir::HirCallArg],
    result: &silex_typeck::types::SpacedTy,
) -> Option<&'a silex_ast::CapKind> {
    use silex_ast::{MemorySpace::Host, ProcHandle as H};
    use silex_typeck::intrinsics::{IntrinsicKind, ProcOp, intrinsic_sig};
    use silex_typeck::types::Ty;
    let (Ty::Cap(id) | Ty::ProcHandle(_, id)) = args.first()?.expr.ty.ty else {
        return None;
    };
    let policy = p.policies.resolve(id);
    let sig = intrinsic_sig(IntrinsicKind::Proc(op), p.target_layout);
    if !p.executable
        || !(if op.stdio() {
            *policy == silex_ast::CapKind::Stdio
                && f.defining_package == silex_typeck::PackageId::Root
        } else {
            matches!(policy,silex_ast::CapKind::ProcExec(path) if silex_ast::valid_exec_path(path))
        })
        || !policy_granted(p, f, policy)
        || args.len() != sig.params.len()
    {
        return None;
    }
    for (a, param) in args.iter().zip(sig.params) {
        let expected = match param.ty.ty {
            Ty::Cap(_) => Ty::Cap(id),
            Ty::ProcHandle(k, _) => Ty::ProcHandle(k, id),
            t => t,
        };
        if a.expr.ty.space != Host || a.mode != param.mode || a.expr.ty.ty != expected {
            return None;
        }
    }
    let Ty::Result { ok, err } = &result.ty else {
        return None;
    };
    let Ty::Result {
        ok: generic,
        err: error,
    } = sig.ret.ty
    else {
        return None;
    };
    let valid = match op {
        ProcOp::Spawn | ProcOp::SpawnIo => **ok == Ty::ProcHandle(H::ProcessHandle, id),
        ProcOp::StdioTake | ProcOp::Pipe | ProcOp::Wait | ProcOp::WaitTimeout | ProcOp::Kill => {
            let Ty::Struct { id: sid, args } = ok.as_ref() else {
                return None;
            };
            let s = p.structs.get(sid.0 as usize)?;
            s.module_path == ["$native"]
                && if op == ProcOp::StdioTake {
                    s.name == "StdioPair" && args.is_empty()
                } else if op == ProcOp::Pipe {
                    s.name == "PipePair"
                        && args
                            == &[
                                Ty::ProcHandle(H::PipeRead, id),
                                Ty::ProcHandle(H::PipeWrite, id),
                            ]
                } else {
                    s.name == "ProcExit" && args.is_empty()
                }
        }
        _ => *ok == generic,
    };
    (valid && *err == error && result.space == Host).then_some(policy)
}

/// Match the lowered operations to their own source function before combining units.
pub fn authorized_expected(
    p: &silex_typeck::TypedProgram,
    ir: &IrProgram,
) -> Check<NativeExpected> {
    use silex_ir::IrInst;
    use silex_typeck::{
        hir::{Callee, HirExprKind},
        intrinsics::{FsOp, IntrinsicKind},
        types::Ty,
    };
    require(p.target_layout == ir.target_layout, "wrong native target")?;
    if p.executable {
        sandbox_descriptor([p])?;
    }
    let mut trampolines = BTreeSet::new();
    for (index, f) in ir.functions.iter().enumerate() {
        require(
            f.source_name != SNP_GUEST_REQ,
            "reserved SNP guest request symbol",
        )?;
        require(f.source_name != SNP_SECRETS, "reserved SNP secrets symbol")?;
        require(f.source_name != TDX_REPORT, "reserved TDX report symbol")?;
        require(
            f.source_name != TDX_GET_QUOTE,
            "reserved TDX GetQuote symbol",
        )?;
        require(f.source_name != SMP, "reserved SMP state symbol")?;
        if par_symbol(&f.name) {
            trampolines.insert(index);
        } else {
            check_symbol(&f.name, false)?;
        }
    }
    let mut expected = expected_from_ir(ir);
    require(
        !p.executable || (p.extern_fns.is_empty() && expected.externs.is_empty()),
        "executable cannot import user C functions",
    )?;
    require(
        !expected
            .externs
            .iter()
            .any(|s| s == "syscall" || s.starts_with("__silex_")),
        "forbidden native import",
    )?;
    // The driver normalizes bare-metal triples to the Linux ELF container
    // format. Authorize the data import here, while the real target is known.
    if uses_ghcb(ir)
        || uses_smp(ir)
        || uses_snp_guest_req(ir)
        || uses_snp_secrets(ir)
        || uses_tdx_report(ir)
        || uses_tdx_get_quote(ir)
    {
        silex_ir::verify_ir(ir).map_err(|errors| errors.join("\n"))?;
        expected.ghcb = GhcbAuthorization(uses_ghcb(ir));
        expected.snp_guest_req = SnpGuestReqAuthorization(uses_snp_guest_req(ir));
        expected.snp_secrets = SnpSecretsAuthorization(uses_snp_secrets(ir));
        expected.tdx_report = TdxReportAuthorization(uses_tdx_report(ir));
        expected.tdx_get_quote = TdxGetQuoteAuthorization(uses_tdx_get_quote(ir));
        expected.smp = SmpAuthorization(uses_smp(ir));
    }
    for (index, function) in ir.functions.iter().enumerate() {
        let insts = || function.blocks.iter().flat_map(|b| &b.insts);
        if !insts().any(|i| {
            i.kind.native_call().is_some()
                || matches!(
                    i.kind,
                    IrInst::TeeSmpRun { .. }
                        | IrInst::ParForChunks { .. }
                        | IrInst::ThreadSpawn { .. }
                        | IrInst::ThreadJoin { .. }
                )
        }) {
            continue;
        }
        let f = index
            .checked_sub(p.extern_fns.len())
            .and_then(|i| p.mono_fns.get(i))
            .ok_or("missing native function")?;
        require(
            function.source_name == f.name && function.span == f.span,
            "native function mismatch",
        )?;
        let mut smp = std::collections::HashSet::new();
        let mut parallel = std::collections::HashSet::new();
        let mut workers = std::collections::HashSet::new();
        let mut joins = std::collections::HashSet::new();
        let mut process = std::collections::HashSet::new();
        let mut network = std::collections::HashSet::new();
        let mut hosted = std::collections::HashSet::new();
        let mut admitted = std::collections::HashSet::new();
        f.body.visit(&mut |e| {
            if let HirExprKind::Call { callee: Callee::TeeSmpRun(id), args } = &e.kind
                && policy_granted(p, f, &silex_ast::CapKind::Unsafe)
                && let [cap, input, output] = args.as_slice()
                && cap.expr.ty.ty == Ty::Cap(silex_typeck::types::CapPolicyId::UNSAFE)
                && !input.is_inout && output.is_inout
            {
                smp.insert((e.span, p.extern_fns.len() + id.0 as usize));
            }
            if let HirExprKind::Call { callee, args } = &e.kind
                && policy_granted(p, f, &silex_ast::CapKind::Thread)
            {
                let thread = args.first().is_some_and(|a| {
                    a.expr.ty == silex_typeck::types::SpacedTy::host(Ty::Cap(
                        silex_typeck::types::CapPolicyId::THREAD,
                    ))
                });
                match callee {
                    Callee::ParForChunks(id)
                        if thread
                            && let Some(out) = args.get(3)
                            && out.is_inout
                            && let Ty::MutSlice(u) = &out.expr.ty.ty
                            && let Ok(l) = silex_ir::layout(p, u)
                            && l.size > 0 =>
                    {
                        parallel.insert((e.span, p.extern_fns.len() + id.0 as usize, l.size));
                    }
                    Callee::ThreadSpawn(id) if thread => {
                        workers.insert((e.span, p.extern_fns.len() + id.0 as usize));
                    }
                    Callee::ThreadJoin if let Ok(l) = silex_ir::layout(p, &e.ty.ty) => {
                        joins.insert((e.span, l.size, l.align));
                    }
                    _ => {}
                }
            }
            if let HirExprKind::Call {
                callee: Callee::Intrinsic(IntrinsicKind::Proc(op)),
                args,
            } = &e.kind
            {
                if let Some(policy) = authorized_process(p, f, *op, args, &e.ty) {
                    process.insert((*op, policy));
                }
                return;
            }
            if let HirExprKind::Call {
                callee: Callee::Intrinsic(IntrinsicKind::Net(op)),
                args,
            } = &e.kind
            {
                if args
                    .iter()
                    .any(|a| a.expr.ty.space != silex_ast::MemorySpace::Host)
                {
                    return;
                }
                let id = match (op.receiver(), args.first().map(|a| &a.expr.ty.ty)) {
                    (None, Some(Ty::Cap(id))) => *id,
                    (Some(k), Some(Ty::NetHandle(actual, id))) if k == *actual => *id,
                    _ => return,
                };
                if let Some(k) = op.output()
                    && !matches!(&e.ty.ty,Ty::Result{ok,..} if **ok==Ty::NetHandle(k,id))
                {
                    return;
                }
                let policy = p.policies.resolve(id);
                if !op.accepts(policy) || !policy_granted(p, f, policy) {
                    return;
                }
                let socket = if let Some(k) = op.socket() {
                    let Some(Ty::NetHandle(actual, id)) = args.get(1).map(|a| &a.expr.ty.ty) else {
                        return;
                    };
                    let q = p.policies.resolve(*id);
                    if k != *actual || q.native_net().is_none() || !policy_granted(p, f, q) {
                        return;
                    }
                    Some(q)
                } else {
                    None
                };
                network.insert((*op, policy, socket));
                return;
            }
            if let HirExprKind::Call {
                callee: Callee::Intrinsic(IntrinsicKind::Host(op)),
                args,
            } = &e.kind
            {
                let sig = silex_typeck::intrinsics::intrinsic_sig(
                    IntrinsicKind::Host(*op),
                    p.target_layout,
                );
                if args.len() == sig.params.len()
                    && args.iter().zip(sig.params).all(|(a, b)| a.expr.ty == b.ty)
                    && e.ty == sig.ret
                    && policy_granted(p, f, p.policies.resolve(op.token()))
                {
                    hosted.insert(*op);
                }
                return;
            }
            let HirExprKind::Call {
                callee: Callee::Intrinsic(IntrinsicKind::Fs(op)),
                args,
            } = &e.kind
            else {
                return;
            };
            if args.iter().enumerate().any(|(i, a)| {
                let space = if op.enclave_dst() && i == 1 {
                    silex_ast::MemorySpace::Enclave
                } else {
                    silex_ast::MemorySpace::Host
                };
                a.expr.ty.space != space
            }) {
                return;
            }
            let id = match (op, args.first().map(|a| &a.expr.ty.ty)) {
                (FsOp::Open, Some(Ty::Cap(id)))
                    if matches!(
                        &e.ty.ty, Ty::Result { ok, .. } if **ok == Ty::FileHandle(*id)
                    ) =>
                {
                    *id
                }
                (FsOp::MmapRo | FsOp::MmapRoStrict, Some(Ty::FileHandle(id)))
                    if matches!(&e.ty.ty, Ty::Result { ok, .. } if **ok == Ty::MmapRo(*id)) => *id,
                (FsOp::MmapClose, Some(Ty::MmapRo(id))) |
                (FsOp::Read | FsOp::ReadEnclave | FsOp::ReadEnclaveStrict | FsOp::Write | FsOp::Pread
                    | FsOp::Pwrite | FsOp::Sync | FsOp::Close, Some(Ty::FileHandle(id))) => *id,
                _ => return,
            };
            let policy = p.policies.resolve(id);
            let silex_ast::CapKind::Fs { mode, .. } = policy else {
                return;
            };
            if op.allows_mode(*mode)
                && silex_ir::fs_anchor(p, f, policy).is_some()
            {
                admitted.insert((*op, policy));
            }
        });
        let defs: BTreeMap<_, _> = insts()
            .filter_map(|i| Some((i.outputs.first()?.id, &i.kind)))
            .collect();
        let transfer_slot = |ptr: &silex_ir::Value, size: u64, align: u64| {
            ptr.space == silex_ir::MemorySpace::Host
                && if size == 0 {
                    matches!(defs.get(&ptr.id), Some(IrInst::Const(0)))
                } else {
                    function
                        .locals
                        .iter()
                        .any(|slot| slot.ptr == *ptr && slot.size == size && slot.align == align)
                }
        };
        for inst in insts() {
            if let IrInst::TeeSmpRun { worker_idx, .. } = inst.kind {
                require(
                    smp.contains(&(inst.span, worker_idx)),
                    "unauthorized SMP worker",
                )?;
                continue;
            }
            if let IrInst::ParForChunks {
                trampoline_idx,
                worker_idx,
                args,
                elem_size,
            } = &inst.kind
            {
                require(
                    parallel.contains(&(inst.span, *worker_idx, *elem_size))
                        && *trampoline_idx >= p.extern_fns.len() + p.mono_fns.len(),
                    "unauthorized parallel worker",
                )?;
                let worker = p
                    .mono_fns
                    .get(*worker_idx - p.extern_fns.len())
                    .ok_or("missing parallel worker")?;
                let layout =
                    silex_typeck::layout::par_layout(p, worker).map_err(|e| e.to_string())?;
                require(
                    transfer_slot(&args[4], layout.size, layout.align),
                    "invalid parallel context",
                )?;
                let tr = ir
                    .functions
                    .get(*trampoline_idx)
                    .ok_or("missing parallel trampoline")?;
                let canonical =
                    silex_ir::par_trampoline(p, *worker_idx).map_err(|e| e.to_string())?;
                require(
                    tr.linkage == Linkage::InternalC
                        && tr.name == canonical.name
                        && tr.params == canonical.params
                        && tr.pointers == canonical.pointers
                        && tr.ret.is_none()
                        && tr.sret.is_none()
                        && tr.locals == canonical.locals
                        && tr.blocks == canonical.blocks,
                    "invalid parallel trampoline",
                )?;
                trampolines.remove(trampoline_idx);
                expected.externs.insert("__silex_par_for_chunks".into());
                continue;
            }
            if let IrInst::ThreadSpawn {
                arg_ptr,
                trampoline_idx,
                worker_idx,
                arg_size,
                arg_align,
                ret_size,
                ret_align,
                ..
            } = &inst.kind
            {
                require(
                    workers.contains(&(inst.span, *worker_idx))
                        && *trampoline_idx >= p.extern_fns.len() + p.mono_fns.len(),
                    "unauthorized worker",
                )?;
                let worker = p
                    .mono_fns
                    .get(*worker_idx - p.extern_fns.len())
                    .ok_or("missing worker")?;
                let (a, r) =
                    silex_typeck::layout::thread_layout(p, worker).map_err(|e| e.to_string())?;
                require(
                    (*arg_size, *arg_align, *ret_size, *ret_align)
                        == (a.size, a.align, r.size, r.align)
                        && [&a, &r]
                            .iter()
                            .all(|l| silex_typeck::layout::valid_transfer(l.size, l.align))
                        && transfer_slot(arg_ptr, a.size, a.align),
                    "thread layout mismatch",
                )?;
                let tr = ir
                    .functions
                    .get(*trampoline_idx)
                    .ok_or("missing trampoline")?;
                let canonical =
                    silex_ir::thread_trampoline(p, *worker_idx).map_err(|e| e.to_string())?;
                require(
                    tr.linkage == Linkage::InternalC
                        && tr.name == canonical.name
                        && tr.params == canonical.params
                        && tr.pointers == canonical.pointers
                        && tr.ret.is_none()
                        && tr.sret.is_none()
                        && tr.locals.is_empty()
                        && tr.blocks == canonical.blocks,
                    "invalid trampoline",
                )?;
                expected.externs.insert("__silex_thread_spawn".into());
                continue;
            }
            if let IrInst::ThreadJoin {
                ret_ptr,
                ret_size,
                ret_align,
                ..
            } = &inst.kind
            {
                require(
                    joins.contains(&(inst.span, *ret_size, *ret_align))
                        && silex_typeck::layout::valid_transfer(*ret_size, *ret_align)
                        && transfer_slot(ret_ptr, *ret_size, *ret_align),
                    "unauthorized thread join",
                )?;
                expected.externs.insert("__silex_thread_join".into());
                continue;
            }
            if let IrInst::Proc(op, policy, args) = &inst.kind {
                require(
                    process.contains(&(*op, policy)),
                    "unauthorized process operation",
                )?;
                if op.spawns() {
                    let silex_ast::CapKind::ProcExec(path) = policy else {
                        return Err("invalid process grant".into());
                    };
                    require(
                        matches!(args.first().and_then(|a|defs.get(&a.id)),Some(IrInst::Bytes(i)) if ir.rodata.get(*i).is_some_and(|b|b.strip_suffix(&[0])==Some(path.as_bytes()))),
                        "invalid executable path",
                    )?;
                }
                expected.externs.insert(op.symbol().into());
                continue;
            }
            if let IrInst::Net(op, policy, socket, args) = &inst.kind {
                require(
                    network.contains(&(*op, policy, socket.as_ref())),
                    "unauthorized native networking operation",
                )?;
                if op.endpoint() {
                    let (tag, endpoint) = policy.native_net().ok_or("missing network policy")?;
                    let def = |n: usize| args.get(n).and_then(|v| defs.get(&v.id).copied());
                    require(
                        matches!(def(0),Some(IrInst::Const(v)) if *v==tag)
                            && matches!(def(1),Some(IrInst::Bytes(index)) if ir.rodata.get(*index).is_some_and(|b|b==endpoint.as_bytes()))
                            && matches!(def(2),Some(IrInst::Const(len)) if usize::try_from(*len)==Ok(endpoint.len())),
                        "invalid network policy tag or endpoint",
                    )?;
                }
                expected.externs.insert(op.symbol().into());
                continue;
            }
            if let IrInst::Host(op, _) = &inst.kind {
                require(hosted.contains(op), "unauthorized hosted operation")?;
                expected.externs.insert(op.symbol().into());
                continue;
            }
            let IrInst::Fs(op, policy, args) = &inst.kind else {
                continue;
            };
            require(
                admitted.contains(&(*op, policy)),
                "unauthorized native filesystem operation",
            )?;
            if *op == FsOp::Open {
                let (tag, base, sub) =
                    silex_ir::fs_anchor(p, f, policy).ok_or("missing root grant")?;
                let def = |n: usize| args.get(n).and_then(|v| defs.get(&v.id).copied());
                let exact = |n, path: &str| {
                    matches!(def(n),Some(IrInst::Bytes(id)) if ir.rodata.get(*id).is_some_and(|b|b==path.as_bytes()))
                        && matches!(def(n+1),Some(IrInst::Const(len)) if usize::try_from(*len)==Ok(path.len()))
                };
                require(
                    matches!(def(0),Some(IrInst::Const(value)) if *value==tag)
                        && exact(1, base)
                        && exact(3, sub),
                    "invalid filesystem anchor or mode",
                )?;
            }
            expected.externs.insert(op.symbol().into());
        }
    }
    require(trampolines.is_empty(), "orphan parallel trampoline")?;
    Ok(expected)
}

/// Separate from the user-controlled extern-name set. Only checked bare-metal
/// IR can grant access to the linker-owned data page.
#[derive(Debug, Default)]
pub struct GhcbAuthorization(bool);

#[derive(Debug, Default)]
pub struct SmpAuthorization(bool);
#[derive(Debug, Default)]
pub struct SnpGuestReqAuthorization(bool);
#[derive(Debug, Default)]
pub struct SnpSecretsAuthorization(bool);
#[derive(Debug, Default)]
pub struct TdxReportAuthorization(bool);
#[derive(Debug, Default)]
pub struct TdxGetQuoteAuthorization(bool);

#[derive(Debug, Default)]
pub struct NativeExpected {
    pub ghcb: GhcbAuthorization,
    pub smp: SmpAuthorization,
    pub snp_guest_req: SnpGuestReqAuthorization,
    pub snp_secrets: SnpSecretsAuthorization,
    pub tdx_report: TdxReportAuthorization,
    pub tdx_get_quote: TdxGetQuoteAuthorization,
    pub exports: BTreeSet<String>,
    pub externs: BTreeSet<String>,
}

impl NativeExpected {
    fn allows_data_import(&self, name: &str) -> bool {
        match name {
            GHCB => self.ghcb.0,
            SNP_GUEST_REQ => self.snp_guest_req.0,
            SNP_SECRETS => self.snp_secrets.0,
            TDX_REPORT => self.tdx_report.0,
            TDX_GET_QUOTE => self.tdx_get_quote.0,
            SMP => self.smp.0,
            _ => false,
        }
    }

    pub fn merge(&mut self, other: Self) {
        self.ghcb.0 |= other.ghcb.0;
        self.snp_guest_req.0 |= other.snp_guest_req.0;
        self.snp_secrets.0 |= other.snp_secrets.0;
        self.tdx_report.0 |= other.tdx_report.0;
        self.tdx_get_quote.0 |= other.tdx_get_quote.0;
        self.smp.0 |= other.smp.0;
        self.exports.extend(other.exports);
        self.externs.extend(other.externs);
    }
}

pub fn expected_from_ir(ir: &IrProgram) -> NativeExpected {
    let mut expected = NativeExpected::default();
    for f in &ir.functions {
        match f.linkage {
            Linkage::Entry | Linkage::ExportC => {
                expected.exports.insert(f.name.clone());
            }
            Linkage::ExternC => {
                expected.externs.insert(f.name.clone());
            }
            _ => {}
        }
    }
    expected
}

type Check<T> = Result<T, String>;
fn require(ok: bool, reason: &str) -> Check<()> {
    if ok { Ok(()) } else { Err(reason.into()) }
}

#[derive(Clone, Copy)]
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn slice(self, offset: usize, size: usize) -> Check<Self> {
        let end = offset.checked_add(size).ok_or("offset overflow")?;
        self.0
            .get(offset..end)
            .map(Self)
            .ok_or_else(|| "truncated native binary".into())
    }
    fn take(&mut self, n: usize) -> Check<Self> {
        let (head, tail) = self.0.split_at_checked(n).ok_or("truncated table")?;
        self.0 = tail;
        Ok(Self(head))
    }
    fn array<const N: usize>(self, offset: usize) -> Check<[u8; N]> {
        self.slice(offset, N)?
            .0
            .try_into()
            .map_err(|_| "invalid field".into())
    }
    fn short(self, at: usize) -> Check<usize> {
        Ok(u16::from_le_bytes(self.array(at)?) as usize)
    }
    fn uint(self, at: usize) -> Check<usize> {
        Ok(u32::from_le_bytes(self.array(at)?) as usize)
    }
    fn word(self, at: usize, wide: bool) -> Check<usize> {
        if !wide {
            return self.uint(at);
        }
        usize::try_from(u64::from_le_bytes(self.array(at)?)).map_err(|_| "oversized field".into())
    }
    fn table(self, at: usize, count: usize, stride: usize) -> Check<impl Iterator<Item = Self>> {
        let bytes = self.slice(at, count.checked_mul(stride).ok_or("table overflow")?)?;
        Ok(bytes.0.chunks_exact(stride).map(Self))
    }
    fn name(self, at: usize) -> Check<&'a str> {
        let tail = self.0.get(at..).ok_or("bad string offset")?;
        let end = tail
            .iter()
            .position(|&b| b == 0)
            .ok_or("unterminated name")?;
        ascii(&tail[..end])
    }
}
fn ascii(bytes: &[u8]) -> Check<&str> {
    std::str::from_utf8(bytes).map_err(|_| "invalid name".into())
}

#[derive(Default)]
struct Symbols<'a> {
    authorization: Option<&'a NativeExpected>,
    definitions: BTreeMap<&'a str, usize>,
    imports: BTreeSet<&'a str>,
}
impl<'a> Symbols<'a> {
    fn define(&mut self, name: &'a str, member: usize) -> Check<()> {
        if name.is_empty() || self.definitions.insert(name, member).is_some() {
            return Err(format!("empty or duplicate export {name}"));
        }
        Ok(())
    }
    fn object(&mut self, r: Reader<'a>, target: &str, member: usize) -> Check<()> {
        match target {
            "aarch64-apple-darwin" => self.macho(r, member),
            "x86_64-unknown-linux-gnu" | "x86_64-unknown-none-elf" => self.elf(r, member, true, 62),
            "aarch64-unknown-linux-gnu" => self.elf(r, member, true, 183),
            "thumbv7em-none-eabihf" => self.elf(r, member, false, 40),
            "riscv32imac-unknown-none-elf" => self.elf(r, member, false, 243),
            _ => Err("unsupported native target".into()),
        }
    }
    fn check(&self, target: &str, expected: &NativeExpected, archive: bool) -> Check<()> {
        for name in &expected.exports {
            if !self.definitions.contains_key(name.as_str()) {
                return Err(format!("missing export {name}"));
            }
        }
        for &name in self.definitions.keys() {
            if !expected.exports.contains(name) {
                return Err(format!("unexpected export {name}"));
            }
        }
        for &name in &self.imports {
            require(name != "syscall", "forbidden syscall import")?;
            if !(expected.allows_data_import(name)
                || expected.externs.contains(name)
                || archive && self.definitions.contains_key(name)
                || silex_ast::compiler_runtime_helpers(target).any(|s| s == name))
            {
                return Err(format!("undeclared import {name}"));
            }
        }
        Ok(())
    }

    fn elf(&mut self, r: Reader<'a>, member: usize, wide: bool, machine: usize) -> Check<()> {
        let (header, stride, symbol) = if wide { (64, 64, 24) } else { (52, 40, 16) };
        require(
            r.array::<4>(0)? == *b"\x7fELF"
                && r.array::<3>(4)? == [if wide { 2 } else { 1 }, 1, 1]
                && r.short(16)? == 1
                && r.short(18)? == machine
                && r.uint(20)? == 1,
            "wrong ELF target or type",
        )?;
        let flags = r.uint(header - 16)?;
        require(
            match machine {
                243 => flags == 1,
                // EABI5 relocatables normally omit the float ABI bit. Only
                // an explicit hard-float marker is compatible with eabihf.
                40 => matches!(flags, 0x0500_0000 | 0x0500_0400),
                _ => true,
            },
            "wrong ELF flags",
        )?;
        require(
            r.short(header - 12)? == header && r.short(header - 6)? == stride,
            "invalid ELF header sizes",
        )?;
        let count = r.short(header - 4)?;
        require(count < 0xff00, "reserved ELF section count")?;
        let sections: Vec<_> = r
            .table(r.word(if wide { 40 } else { 32 }, wide)?, count, stride)?
            .collect();
        let section = |idx: usize| sections.get(idx).copied().ok_or("invalid section index");
        let data = |s: Reader<'a>| {
            let offset = s.word(if wide { 24 } else { 16 }, wide)?;
            let size = s.word(if wide { 32 } else { 20 }, wide)?;
            r.slice(offset, if s.uint(4)? == 8 { 0 } else { size })
        };
        let strings = |idx| -> Check<Reader<'a>> {
            let s = section(idx)?;
            require(s.uint(4)? == 3, "expected ELF string table")?;
            let table = data(s)?;
            require(
                table.0.first() == Some(&0) && table.0.last() == Some(&0),
                "invalid string table",
            )?;
            Ok(table)
        };
        require(
            section(0)?.0.iter().all(|&b| b == 0),
            "invalid null section",
        )?;
        let names = strings(r.short(header - 2)?)?;
        let mut found = false;
        for s in sections.iter().copied() {
            let kind = s.uint(4)?;
            let name = names.name(s.uint(0)?)?;
            require(
                !matches!(kind, 14..=16 | 0x6fff_4c01 | 0x6fff_4c04 | 11),
                "forbidden ELF section type",
            )?;
            require(
                !matches!(name, ".init" | ".fini" | ".ctors" | ".dtors")
                    && ![
                        ".ctors.",
                        ".dtors.",
                        ".init_array",
                        ".fini_array",
                        ".preinit_array",
                    ]
                    .iter()
                    .any(|p| name.starts_with(p)),
                "forbidden ELF section name",
            )?;
            let bytes = data(s)?;
            let link = s.uint(if wide { 40 } else { 24 })?;
            let linked = section(link)?;
            let entry = s.word(stride - if wide { 8 } else { 4 }, wide)?;
            require(
                entry == 0 || bytes.0.len().is_multiple_of(entry),
                "bad section entry size",
            )?;
            if matches!(kind, 4 | 9) {
                let size = if wide { 8 } else { 4 } * if kind == 4 { 3 } else { 2 };
                require(
                    entry == size
                        && linked.uint(4)? == 2
                        && s.uint(if wide { 44 } else { 28 })? < count,
                    "invalid relocation section",
                )?;
            }
            if kind != 2 {
                continue;
            }
            require(
                !found && entry == symbol && bytes.0.len() >= symbol,
                "invalid ELF symbol table",
            )?;
            found = true;
            let strtab = strings(link)?;
            let first_global = s.uint(if wide { 44 } else { 28 })?;
            require(
                (1..=bytes.0.len() / symbol).contains(&first_global),
                "bad symbol boundary",
            )?;
            for (i, b) in bytes.0.chunks_exact(symbol).enumerate() {
                let sym = Reader(b);
                let name = strtab.name(sym.uint(0)?)?;
                if !par_symbol(name) {
                    check_symbol(
                        name,
                        self.authorization
                            .is_some_and(|auth| auth.allows_data_import(name))
                            && machine == 62
                            && b[4] == 16
                            && sym.short(6)? == 0,
                    )?;
                }
                let at = if wide { 4 } else { 12 };
                let bind = b[at] >> 4;
                let ty = b[at] & 15;
                let idx = sym.short(at + 2)?;
                if par_symbol(name) {
                    require(
                        bind == 0
                            && ty == 2
                            && idx != 0
                            && idx < count
                            && section(idx)?.word(8, wide)? & 4 != 0,
                        "invalid local trampoline",
                    )?;
                }
                require(
                    ty != 10 && idx != 0xfff2 && (bind == 0) == (i < first_global),
                    "invalid ELF symbol",
                )?;
                if i == 0 {
                    require(b.iter().all(|&v| v == 0), "invalid null symbol")?;
                    continue;
                }
                require(
                    idx == 0 || !matches!(name, "_init" | "_fini"),
                    "forbidden ELF definition",
                )?;
                if idx == 0 {
                    require(
                        matches!(bind, 1 | 2) && !name.is_empty(),
                        "invalid undefined symbol",
                    )?;
                    check_import(name)?;
                    self.imports.insert(name);
                } else if bind == 0 {
                    require(idx < count || idx == 0xfff1, "invalid local section")?;
                } else {
                    require(
                        bind == 1
                            && ty == 2
                            && b[at + 1].trailing_zeros() >= 2
                            && section(idx)?.uint(4)? == 1
                            // Require ALLOC and EXECINSTR, forbid EXCLUDE and GROUP.
                            && section(idx)?.word(8, wide)? & (0x8000_0000 | 0x200 | 6) == 6,
                        "invalid public ELF function",
                    )?;
                    self.define(name, member)?;
                }
            }
        }
        require(found, "missing ELF symbol table")
    }

    fn macho(&mut self, r: Reader<'a>, member: usize) -> Check<()> {
        require(
            r.uint(0)? == 0xfeed_facf
                && r.uint(4)? == 0x0100_000c
                // CPU_SUBTYPE_ARM64_ALL, excluding the high capability byte.
                && r.array::<3>(8)? == [0; 3]
                && r.uint(12)? == 1,
            "wrong Mach-O target or type",
        )?;
        let mut cmds = r.slice(32, r.uint(20)?)?;
        let mut code = Vec::new();
        let mut symtab = None;
        for _ in 0..r.uint(16)? {
            let size = cmds.uint(4)?;
            require(size >= 8 && size % 8 == 0, "invalid load command size")?;
            let cmd = cmds.take(size)?;
            match cmd.uint(0)? {
                0x2d => return Err("forbidden LC_LINKER_OPTION".into()),
                2 => require(
                    size == 24 && symtab.replace(cmd).is_none(),
                    "invalid LC_SYMTAB",
                )?,
                0x19 => {
                    let count = cmd.uint(64)?;
                    require(
                        size >= 72 && (size - 72) % 80 == 0 && count == (size - 72) / 80,
                        "invalid segment",
                    )?;
                    r.slice(cmd.word(40, true)?, cmd.word(48, true)?)?;
                    for s in cmd.table(72, count, 80)? {
                        let name = s.0[..16].split(|&b| b == 0).next().ok_or("missing name")?;
                        let flags = s.uint(64)?;
                        require(
                            !matches!(flags & 0xff, 9 | 10 | 0x15 | 0x16)
                                && !matches!(
                                    name,
                                    b"__mod_init_func" | b"__mod_term_func" | b"__init_offsets"
                                ),
                            "forbidden Mach-O section",
                        )?;
                        let backed = !matches!(flags & 0xff, 1 | 12 | 18);
                        if backed {
                            r.slice(s.uint(48)?, s.word(40, true)?)?;
                        }
                        let _relocations = r.table(s.uint(56)?, s.uint(60)?, 8)?;
                        code.push(backed && (flags & 0x8000_0000 != 0 || name == b"__text"));
                    }
                }
                _ => {}
            }
        }
        require(cmds.0.is_empty(), "unconsumed load commands")?;
        let cmd = symtab.ok_or("missing LC_SYMTAB")?;
        let string_offset = cmd.uint(16)?;
        let strings = r.slice(string_offset, cmd.uint(20)?)?;
        // Both supported writers end the Mach-O object with its string table.
        // The checked slice above proves this sum fits in the file.
        let tail = &r.0[string_offset + strings.0.len()..];
        require(
            tail.is_empty() || member != 0 && tail.len() <= 7 && tail.iter().all(|&b| b == b'\n'),
            "invalid Mach-O member padding",
        )?;
        for sym in r.table(cmd.uint(8)?, cmd.uint(12)?, 16)? {
            let raw = strings.name(sym.uint(0)?)?;
            let local = raw.strip_prefix('_').unwrap_or(raw);
            if !par_symbol(local) {
                check_symbol(local, false)?;
            }
            let ty = sym.0[4];
            let idx = usize::from(sym.0[5]);
            require(ty & 0xf0 == 0, "private or debug Mach-O symbol")?;
            if ty & 0x0e != 0 {
                require(
                    sym.short(6)? & 0x0100 == 0,
                    "Mach-O symbol resolver is forbidden",
                )?;
            }
            if ty & 0x0e == 0x0e {
                require(idx > 0 && idx <= code.len(), "invalid Mach-O section")?;
            }
            if par_symbol(local) {
                require(ty == 14 && code[idx - 1], "invalid Mach-O trampoline")?;
            }
            if ty & 1 == 0 {
                require(matches!(ty, 14 | 2), "invalid local symbol")?;
                continue;
            }
            let name = raw
                .strip_prefix('_')
                .filter(|s| !s.is_empty())
                .ok_or("missing Mach-O prefix")?;
            match ty {
                1 if idx == 0 && sym.word(8, true)? == 0 => {
                    check_import(name)?;
                    self.imports.insert(name);
                }
                15 if code[idx - 1] && sym.short(6)? & 0x80 == 0 => self.define(name, member)?,
                _ => return Err(format!("invalid public Mach-O symbol {raw}")),
            }
        }
        Ok(())
    }
}

pub fn verify_native_object(
    bytes: &[u8],
    target: &str,
    expected: &NativeExpected,
) -> Result<(), String> {
    let mut symbols = Symbols {
        authorization: Some(expected),
        ..Default::default()
    };
    symbols.object(Reader(bytes), target, 0)?;
    symbols.check(target, expected, false)
}

fn decimal(s: &str) -> Check<usize> {
    require(
        s.bytes().all(|b| b.is_ascii_digit()),
        "invalid archive number",
    )?;
    s.parse().map_err(|_| "bad archive size or offset".into())
}

fn archive_index<'a>(
    mut r: Reader<'a>,
    name: &str,
    target: &str,
) -> Check<BTreeMap<&'a str, usize>> {
    let mut index = BTreeMap::new();
    let mut record = |raw: &'a str, offset| -> Check<()> {
        let key = if target == "aarch64-apple-darwin" {
            raw.strip_prefix('_').ok_or("invalid index prefix")?
        } else {
            raw
        };
        require(
            !key.is_empty() && index.insert(key, offset).is_none(),
            "invalid or duplicate archive index entry",
        )
    };
    if name == "/" {
        let count = u32::from_be_bytes(r.take(4)?.array(0)?) as usize;
        let offsets = r.take(count.checked_mul(4).ok_or("index overflow")?)?;
        for entry in offsets.table(0, count, 4)? {
            let key = r.name(0)?;
            r.take(key.len() + 1)?;
            record(key, u32::from_be_bytes(entry.array(0)?) as usize)?;
        }
    } else {
        let wide = name.starts_with("__.SYMDEF_64");
        let width = if wide { 8 } else { 4 };
        let size = r.take(width)?.word(0, wide)?;
        require(size % (2 * width) == 0, "invalid ranlib size")?;
        let entries = r.take(size)?;
        let len = r.take(width)?.word(0, wide)?;
        let strings = r.take(len)?;
        for entry in entries.table(0, size / (2 * width), 2 * width)? {
            record(
                strings.name(entry.word(0, wide)?)?,
                entry.word(width, wide)?,
            )?;
        }
    }
    require(
        r.0.len() <= 7 && r.0.iter().all(|&b| matches!(b, 0 | b'\n')),
        "invalid archive index padding",
    )?;
    Ok(index)
}

pub fn verify_native_archive(
    bytes: &[u8],
    target: &str,
    expected: &NativeExpected,
) -> Result<(), String> {
    let mut r = Reader(bytes);
    require(r.take(8)?.0 == b"!<arch>\n", "bad archive magic")?;
    let mut symbols = Symbols {
        authorization: Some(expected),
        ..Default::default()
    };
    let mut names = None;
    let mut index = None;
    let mut objects = 0;
    while !r.0.is_empty() {
        let offset = bytes.len() - r.0.len();
        let header = r.take(60)?;
        require(&header.0[58..] == b"`\n", "invalid archive header")?;
        for field in [
            &header.0[16..28],
            &header.0[28..34],
            &header.0[34..40],
            &header.0[40..48],
        ] {
            require(
                field.iter().all(|b| b.is_ascii_digit() || *b == b' '),
                "invalid archive metadata",
            )?;
        }
        let size = decimal(ascii(&header.0[48..58])?.trim_end_matches(' '))?;
        let mut body = r.take(size)?;
        if size % 2 == 1 {
            require(r.take(1)?.0 == b"\n", "invalid archive padding")?;
        }
        let field = ascii(&header.0[..16])?.trim_end_matches(' ');
        if field == "//" {
            require(names.replace(body.0).is_none(), "duplicate GNU name table")?;
            continue;
        }
        let name = if let Some(n) = field.strip_prefix("#1/") {
            ascii(body.take(decimal(n)?)?.0)?.trim_end_matches('\0')
        } else if field == "/" {
            field
        } else if let Some(n) = field.strip_prefix('/') {
            let table = names.ok_or("missing GNU names")?;
            let at = decimal(n)?;
            let tail = table.get(at..).ok_or("bad GNU name offset")?;
            require(at == 0 || table[at - 1] == b'\n', "invalid name boundary")?;
            let end = tail
                .windows(2)
                .position(|s| s == b"/\n")
                .ok_or("unterminated GNU name")?;
            ascii(&tail[..end])?
        } else {
            field.strip_suffix('/').unwrap_or(field)
        };
        require(
            !name.is_empty() && !name.contains(['\0', '\n']),
            "invalid archive name",
        )?;
        if matches!(
            name,
            "/" | "__.SYMDEF" | "__.SYMDEF SORTED" | "__.SYMDEF_64" | "__.SYMDEF_64 SORTED"
        ) {
            require(index.is_none(), "duplicate archive index")?;
            require(offset == 8, "archive index must be first")?;
            require(
                if target == "aarch64-apple-darwin" {
                    name.starts_with("__.SYMDEF")
                } else {
                    field == "/"
                },
                "wrong archive index format",
            )?;
            index = Some(archive_index(body, name, target)?);
        } else {
            // Darwin includes alignment newlines in the member size. Section
            // offsets remain relative to the object after the extended name.
            symbols
                .object(body, target, offset)
                .map_err(|e| format!("{name}: {e}"))?;
            objects += 1;
        }
    }
    require(objects != 0, "empty archive")?;
    symbols.check(target, expected, true)?;
    require(
        symbols.definitions.is_empty() || index.is_some(),
        "missing archive index",
    )?;
    if let Some(index) = index {
        require(
            index == symbols.definitions,
            "archive index does not match defining members",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const ELF: &str = "x86_64-unknown-linux-gnu";
    const MAC: &str = "aarch64-apple-darwin";
    const RV: &str = "riscv32imac-unknown-none-elf";
    #[test]
    fn unknown_native_helper_fails_verification() {
        use silex_diag::{DiagBag, ErrorCode, FileId};
        let mut d = DiagBag::new();
        let module = silex_parser::parse_module(FileId(0), "module m fn f() {}", &mut d).unwrap();
        let p = silex_typeck::check_package_for_target(
            &[("m.sx".into(), module)],
            silex_typeck::BuildPolicy::default(),
            false,
            silex_ast::TargetLayout::default(),
            &mut d,
        )
        .unwrap()
        .pop()
        .unwrap();
        let mut ir = silex_ir::lower_program(&p, &mut d).unwrap();
        ir.functions[0].name = "__silex_unknown_helper".into();
        for linkage in [Linkage::ExternC, Linkage::ExportC] {
            ir.functions[0].linkage = linkage;
            let mut d = DiagBag::new();
            assert!(checked_expected(&p, &ir, &mut d).is_none());
            assert_eq!(d.items()[0].code, ErrorCode::E0607_BINARY_VERIFY_FAILED);
            assert!(d.items()[0].message.contains("unknown reserved"));
        }
    }
    #[test]
    fn compiled_unknown_helper_fails_verification() {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let mut clang = Command::new("clang")
            .args(["-target", ELF, "-x", "c", "-c", "-o", "-", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        clang
            .stdin
            .take()
            .unwrap()
            .write_all(b"void __silex_unknown_helper(void) {}")
            .unwrap();
        let object = clang.wait_with_output().unwrap();
        assert!(object.status.success());
        let mut d = silex_diag::DiagBag::new();
        let result = verify_native_object(&object.stdout, ELF, &NativeExpected::default());
        assert!(checked(result, &mut d).is_none());
        assert_eq!(
            d.items()[0].code,
            silex_diag::ErrorCode::E0607_BINARY_VERIFY_FAILED
        );
        assert!(
            d.items()[0].message.contains("unknown reserved"),
            "{:?}",
            d.items()
        );
    }

    fn rejects(result: Check<()>, reason: &str) {
        let error = result.unwrap_err();
        assert!(error.contains(reason), "expected {reason:?}, got {error:?}");
    }
    fn expected() -> NativeExpected {
        NativeExpected {
            exports: ["demo".into()].into(),
            ..Default::default()
        }
    }
    fn put(b: &mut [u8], at: usize, n: u32) {
        b[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }
    // Shared section/symbol strings, executable text and two non-null symbols.
    const TEXT: usize = 128;
    const STR: usize = 192;
    const SYM: usize = 256;
    const EXPORT: usize = 344;
    const IMPORT: usize = 368;
    fn elf() -> Vec<u8> {
        let mut b = vec![0; 400];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        b[16] = 1;
        b[18] = 62;
        b[20] = 1;
        b[40] = 64;
        b[52] = 64;
        b[58] = 64;
        b[60] = 4;
        b[62] = 2;
        b[TEXT] = 1;
        b[TEXT + 4] = 1;
        b[TEXT + 8] = 6;
        put(&mut b, TEXT + 24, 392);
        b[TEXT + 32] = 1;
        b[STR + 4] = 3;
        put(&mut b, STR + 24, 400);
        b[SYM + 4] = 2;
        put(&mut b, SYM + 24, 320);
        b[SYM + 32] = 72;
        b[SYM + 40] = 2;
        b[SYM + 44] = 1;
        b[SYM + 56] = 24;
        b[EXPORT] = 17;
        b[EXPORT + 4] = 0x12;
        b[EXPORT + 6] = 1;
        b[IMPORT] = 22;
        b[IMPORT + 4] = 0x10;
        let names = b"\0.text\0          demo\0memcpy\0";
        b[STR + 32] = u8::try_from(names.len()).unwrap();
        b.extend(names);
        b
    }
    #[test]
    fn undefined_intrinsics_are_never_ffi() {
        for name in ["llvm.bad", "_llvm.bad"] {
            let mut object = elf();
            object.truncate(422);
            object.extend(name.as_bytes());
            object.push(0);
            object[STR + 32] = u8::try_from(object.len() - 400).unwrap();
            let mut allowed = expected();
            allowed.externs.insert(name.into());
            rejects(
                verify_native_object(&object, ELF, &allowed),
                "undefined LLVM intrinsic",
            );
        }
    }
    #[test]
    fn elf_policy() {
        let good = elf();
        let verify = |b: &[u8]| verify_native_object(b, ELF, &expected());
        verify(&good).unwrap();
        for end in 0..good.len() {
            rejects(verify(&good[..end]), "truncated native binary");
        }
        for (at, value, reason) in [
            (18, 183, "wrong ELF target or type"),
            (58, 1, "invalid ELF header sizes"),
            (TEXT + 8, 2, "invalid public ELF function"),
            (TEXT + 8, 4, "invalid public ELF function"),
            (SYM + 40, 1, "expected ELF string table"),
            (SYM + 56, 8, "invalid ELF symbol table"),
            (EXPORT + 5, 2, "invalid public ELF function"),
            (EXPORT + 4, 0x22, "invalid public ELF function"),
            (EXPORT + 4, 0x1a, "invalid ELF symbol"),
            (EXPORT + 6, 2, "invalid public ELF function"),
            (EXPORT + 6, 0, "missing export demo"),
            (IMPORT + 4, 0x1a, "invalid ELF symbol"),
        ] {
            let mut bad = good.clone();
            bad[at] = value;
            rejects(verify(&bad), reason);
        }
        for (at, value, reason) in [
            (40, u32::MAX, "truncated native binary"),
            (STR + 24, u32::MAX, "truncated native binary"),
            (EXPORT, u32::MAX, "bad string offset"),
            (EXPORT + 6, 0xfff2, "invalid ELF symbol"),
            (TEXT + 8, 0x206, "invalid public ELF function"),
            (TEXT + 8, 0x8000_0006, "invalid public ELF function"),
        ] {
            let mut bad = good.clone();
            put(&mut bad, at, value);
            rejects(verify(&bad), reason);
        }
        let mut reserved = good.clone();
        reserved[61] = 0xff;
        reserved[60] = 0;
        rejects(verify(&reserved), "reserved ELF section count");
        // Relocate the section table so the extra entry cannot overlap any data.
        let mut extended = good.clone();
        extended.resize(432, 0);
        extended.extend_from_slice(&good[64..320]);
        extended.extend([0; 64]);
        put(&mut extended, 40, 432);
        extended[60] = 5;
        put(&mut extended, 432 + 256 + 4, 1);
        verify(&extended).unwrap();
        for kind in [14, 15, 16, 0x6fff_4c01, 0x6fff_4c04] {
            put(&mut extended, 432 + 256 + 4, kind);
            rejects(verify(&extended), "forbidden ELF section type");
        }
        for name in ["_init", "_fini"] {
            let mut bad = good.clone();
            bad[EXPORT] = 10;
            bad[410..415].copy_from_slice(name.as_bytes());
            bad[415] = 0;
            rejects(verify(&bad), "forbidden ELF definition");
            bad[EXPORT + 4] = 2;
            bad[SYM + 44] = 2;
            rejects(verify(&bad), "forbidden ELF definition");
        }
        for name in [
            ".init_array.100",
            ".ctors.100",
            ".dtors.100",
            ".init",
            ".fini",
            ".preinit_array",
            ".fini_array",
        ] {
            let mut bad = good.clone();
            bad[401..417].fill(0);
            bad[401..401 + name.len()].copy_from_slice(name.as_bytes());
            rejects(verify(&bad), "forbidden ELF section name");
        }
        for binding in [0x10, 0x20] {
            let mut bad = good.clone();
            bad[IMPORT + 4] = binding;
            verify(&bad).unwrap();
            bad[422..428].copy_from_slice(b"malloc");
            rejects(verify(&bad), "undeclared import malloc");
            let mut explicit = expected();
            explicit.externs.insert("malloc".into());
            verify_native_object(&bad, ELF, &explicit).unwrap();
        }
        rejects(
            verify_native_object(&good, ELF, &NativeExpected::default()),
            "unexpected export demo",
        );
        let mut extra = expected();
        extra.exports.insert("other".into());
        rejects(
            verify_native_object(&good, ELF, &extra),
            "missing export other",
        );
    }

    #[test]
    fn elf32_flags() {
        let mut b = vec![0; 190];
        b[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        b[16] = 1;
        b[18] = 243;
        b[20] = 1;
        b[32] = 52;
        b[36] = 1;
        b[40] = 52;
        b[46] = 40;
        b[48] = 3;
        b[50] = 1;
        b[96] = 3;
        b[108] = 188;
        b[112] = 2;
        b[136] = 2;
        b[148] = 172;
        b[152] = 16;
        b[156] = 1;
        b[160] = 1;
        b[168] = 16;
        for (target, machine, flags) in [(RV, 243, 1), ("thumbv7em-none-eabihf", 40, 0x0500_0000)] {
            b[18] = machine;
            put(&mut b, 36, flags);
            verify_native_object(&b, target, &NativeExpected::default()).unwrap();
            if machine == 40 {
                put(&mut b, 36, flags | 0x200);
                rejects(
                    verify_native_object(&b, target, &NativeExpected::default()),
                    "wrong ELF flags",
                );
            }
            put(&mut b, 36, 0);
            rejects(
                verify_native_object(&b, target, &NativeExpected::default()),
                "wrong ELF flags",
            );
        }
    }

    fn member(a: &mut Vec<u8>, name: &str, data: &[u8]) {
        a.extend(
            format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                0,
                0,
                0,
                644,
                data.len()
            )
            .as_bytes(),
        );
        a.extend(data);
        if a.len() % 2 == 1 {
            a.push(b'\n');
        }
    }
    fn darwin(obj: &[u8]) -> Vec<u8> {
        let mut a = b"!<arch>\n".to_vec();
        let mut index = b"__.SYMDEF_64".to_vec();
        for n in [16u64, 0, 120, 6] {
            index.extend(n.to_le_bytes());
        }
        index.extend(b"_demo\0\0\0");
        member(&mut a, "#1/12", &index);
        let mut body = b"file".to_vec();
        body.extend(obj);
        while body.len() % 8 != 4 {
            body.push(b'\n');
        }
        member(&mut a, "#1/4", &body);
        a
    }
    fn macho() -> Vec<u8> {
        let mut b = vec![0; 236];
        put(&mut b, 0, 0xfeed_facf);
        put(&mut b, 4, 0x0100_000c);
        b[12] = 1;
        b[16] = 2;
        b[20] = 176;
        b[32] = 0x19;
        b[36] = 152;
        b[72] = 208;
        b[80] = 4;
        b[96] = 1;
        b[104..110].copy_from_slice(b"__text");
        b[144] = 4;
        b[152] = 208;
        b[171] = 128;
        b[184] = 2;
        b[188] = 24;
        b[192] = 212;
        b[196] = 1;
        b[200] = 228;
        b[204] = 8;
        b[212] = 1;
        b[216] = 15;
        b[217] = 1;
        b[229..234].copy_from_slice(b"_demo");
        b
    }
    #[test]
    fn mach_resolver() {
        for ty in [15, 14, 2] {
            let mut b = macho();
            b[216] = ty;
            b[219] = 1;
            assert_eq!(
                verify_native_object(&b, MAC, &expected()).unwrap_err(),
                "Mach-O symbol resolver is forbidden"
            );
        }
    }

    #[test]
    fn mach_policy_and_darwin64() {
        let b = macho();
        let object = |obj: &[u8]| verify_native_object(obj, MAC, &expected());
        let archive = |a: &[u8]| verify_native_archive(a, MAC, &expected());
        object(&b).unwrap();
        archive(&darwin(&b)).unwrap();
        for (at, value, reason) in [
            (168, 9, "forbidden Mach-O section"),
            (168, 10, "forbidden Mach-O section"),
            (168, 0x15, "forbidden Mach-O section"),
            (168, 0x16, "forbidden Mach-O section"),
            (216, 0x1f, "private or debug Mach-O symbol"),
            (218, 0x80, "invalid public Mach-O symbol _demo"),
            (200, 255, "truncated native binary"),
            (192, 255, "truncated native binary"),
            (217, 0, "invalid Mach-O section"),
            (4, 7, "wrong Mach-O target or type"),
            (8, 2, "wrong Mach-O target or type"),
        ] {
            let mut bad = b.clone();
            bad[at] = value;
            rejects(object(&bad), reason);
            rejects(archive(&darwin(&bad)), reason);
        }
        for name in ["__mod_init_func", "__mod_term_func", "__init_offsets"] {
            let mut bad = b.clone();
            bad[104..104 + name.len()].copy_from_slice(name.as_bytes());
            rejects(object(&bad), "forbidden Mach-O section");
        }
        let mut option = b.clone();
        option.splice(208..208, [0; 16]);
        option[16] = 3;
        for at in [20, 72, 152, 192, 200] {
            option[at] += 16;
        }
        option[212] = 16;
        option[216] = 1;
        option[220..223].copy_from_slice(b"-lx");
        object(&option).unwrap();
        option[208] = 0x2d;
        rejects(object(&option), "LC_LINKER_OPTION");
        let mut import = b.clone();
        import.splice(228..228, [0; 16]);
        import[196] = 2;
        import[200] += 16;
        import[204] += 8;
        import[228] = 8;
        import[232] = 1;
        import.extend(b"_malloc\0");
        rejects(object(&import), "undeclared import malloc");
        import[236] = 1;
        rejects(object(&import), "invalid public Mach-O symbol _malloc");
        let mut data = b.clone();
        data[104..110].copy_from_slice(b"__data");
        data[171] = 0;
        rejects(object(&data), "invalid public Mach-O symbol _demo");
        let mut padded = darwin(&b);
        *padded.last_mut().unwrap() = 0;
        rejects(archive(&padded), "invalid Mach-O member padding");
        let mut a = darwin(&b);
        a[96] += 1;
        rejects(archive(&a), "archive index does not match");
    }

    #[test]
    fn archive_resolves_only_defined_siblings() {
        let mut caller = elf();
        caller[422..429].copy_from_slice(b"work\0\0\0");
        let mut worker = elf();
        worker[417..422].copy_from_slice(b"work\0");

        rejects(
            verify_native_object(&caller, ELF, &expected()),
            "undeclared import work",
        );
        let mut combined = expected();
        combined.exports.insert("work".into());
        let mut a = b"!<arch>\n".to_vec();
        // Index size 22. Each object occupies 490 bytes including header and padding.
        member(&mut a, "/", b"\0\0\0\x02\0\0\0\x5a\0\0\x02\x44demo\0work\0");
        member(&mut a, "caller/", &caller);
        member(&mut a, "callee/", &worker);
        verify_native_archive(&a, ELF, &combined).unwrap();
        a[90 + 60 + 422] = b'x';
        rejects(
            verify_native_archive(&a, ELF, &combined),
            "undeclared import xork",
        );
    }

    #[test]
    fn gnu_index_and_members() {
        let mut a = b"!<arch>\n".to_vec();
        member(&mut a, "/", b"\0\0\0\x01\0\0\0\x52demo\0\0");
        member(&mut a, "data/", &elf());
        let verify = |a: &[u8]| verify_native_archive(a, ELF, &expected());
        verify(&a).unwrap();
        for end in 0..a.len() {
            let reason = match end {
                8 | 82 => "empty archive",
                _ => "truncated table",
            };
            rejects(verify(&a[..end]), reason);
        }
        let mut bad = a.clone();
        bad[75] += 1;
        rejects(verify(&bad), "archive index does not match");
        let mut bad = a.clone();
        bad[..8].copy_from_slice(b"!<thin>\n");
        rejects(verify(&bad), "bad archive magic");
        for (body, reason) in [
            (&elf()[..], "duplicate export demo"),
            (&a[..], "wrong ELF target or type"),
            (b"garbage", "wrong ELF target or type"),
        ] {
            let mut bad = a.clone();
            member(&mut bad, "other/ ", body);
            rejects(verify(&bad), reason);
        }
        let mut missing = b"!<arch>\n".to_vec();
        member(&mut missing, "file/", &elf());
        rejects(verify(&missing), "missing archive index");
        member(&mut missing, "/", &[]);
        rejects(verify(&missing), "archive index must be first");
        rejects(verify(&darwin(&macho())), "wrong archive index format");
        rejects(
            verify_native_archive(&a, MAC, &expected()),
            "wrong archive index format",
        );
        let mut long = b"!<arch>\n".to_vec();
        member(&mut long, "/", b"\0\0\0\x01\0\0\0\xa6demo\0\0");
        member(&mut long, "//", b"very_long_filename.txt/\n");
        member(&mut long, "/0", &elf());
        verify(&long).unwrap();
    }
}

pub(crate) mod stack_sizes;
