//! Check the linked image independently of the relocatable object format.
use super::{Check, Reader, RuntimeUnits, fs_import, net_import, reactor_import, require};
use crate::CpuProfile;
use silex_typeck::intrinsics::FsOp::{Close, Open, Pread, Pwrite, Read, Sync, Write};
use std::collections::{BTreeMap, BTreeSet};

struct Mapping<'a> {
    base: usize,
    memory_size: usize,
    data: Reader<'a>,
    readonly: bool,
    writable_data: bool,
    fixups: bool,
}

#[derive(Default)]
struct Image<'a> {
    sections: BTreeMap<&'a str, (usize, usize, Reader<'a>)>,
    stripped: bool,
    defined: BTreeMap<&'a str, usize>,
    mappings: Vec<Mapping<'a>>,
    imports: BTreeSet<&'a str>,
}

const STARTUP: [&str; 4] = ["_init", "_fini", "frame_dummy", "__do_global_dtors_aux"];

/// Preserve the original CRT targets before strip removes the local ELF
/// symbol table. The final image is verified again after this write.
pub fn record_elf_startup(bytes: &mut [u8], target: &str) -> Check<()> {
    let image = match target {
        "aarch64-unknown-linux-gnu" => elf(Reader(bytes), 183, "/lib/ld-linux-aarch64.so.1")?,
        "x86_64-unknown-linux-gnu" => elf(Reader(bytes), 62, "/lib64/ld-linux-x86-64.so.2")?,
        _ => return Err("unsupported ELF target".into()),
    };
    let (_, offset, data) = image
        .sections
        .get("__sx_units")
        .ok_or("missing runtime index")?;
    require(
        !image.stripped && data.0.len() == 40,
        "invalid runtime index",
    )?;
    let at = *offset;
    let values = STARTUP.map(|name| image.defined.get(name).copied().unwrap_or(0));
    for (dst, value) in bytes[at + 8..at + 40].chunks_exact_mut(8).zip(values) {
        dst.copy_from_slice(
            &u64::try_from(value)
                .map_err(|_| "invalid startup address")?
                .to_le_bytes(),
        );
    }
    Ok(())
}

pub fn verify_native_executable(bytes: &[u8], target: &str, fs: bool) -> Check<()> {
    verify_executable_units(
        bytes,
        target,
        RuntimeUnits {
            fs,
            ..Default::default()
        },
    )
}
pub fn verify_executable_units(bytes: &[u8], target: &str, units: RuntimeUnits) -> Check<()> {
    verify_image(bytes, target, units, None, None, CpuProfile::Baseline).map(|_| ())
}

pub fn verify_linked_program(
    bytes: &[u8],
    target: &str,
    units: RuntimeUnits,
    descriptor: &[u8],
) -> Check<()> {
    require(
        units.sandbox != descriptor.is_empty(),
        "sandbox descriptor mismatch",
    )?;
    verify_image(
        bytes,
        target,
        units,
        None,
        units.sandbox.then_some(descriptor),
        CpuProfile::Baseline,
    )
    .map(|_| ())
}

pub fn verify_policy_image(
    bytes: &[u8],
    target: &str,
    authorized: RuntimeUnits,
    policy: &[u8],
    sandbox: &[u8],
) -> Check<(RuntimeUnits, usize)> {
    verify_profile_image(
        bytes,
        target,
        authorized,
        policy,
        sandbox,
        CpuProfile::Baseline,
    )
}
pub fn verify_profile_image(
    bytes: &[u8],
    target: &str,
    authorized: RuntimeUnits,
    policy: &[u8],
    sandbox: &[u8],
    profile: CpuProfile,
) -> Check<(RuntimeUnits, usize)> {
    require(profile.supports(target), "unsupported CPU profile")?;
    require(
        !policy.is_empty() && authorized.sandbox != sandbox.is_empty(),
        "invalid descriptors",
    )?;
    verify_image(
        bytes,
        target,
        authorized,
        Some(policy),
        authorized.sandbox.then_some(sandbox),
        profile,
    )
}

pub(super) fn runtime_symbols(units: RuntimeUnits) -> BTreeSet<&'static str> {
    let RuntimeUnits {
        args,
        clock,
        rng,
        fs,
        net,
        reactor,
        proc,
        thread,
        sandbox,
        stdio,
    } = units;
    let mut expected = if fs {
        [
            Open,
            silex_typeck::intrinsics::FsOp::MmapRo,
            silex_typeck::intrinsics::FsOp::MmapRoStrict,
            silex_typeck::intrinsics::FsOp::MmapClose,
            Read,
            silex_typeck::intrinsics::FsOp::ReadEnclave,
            silex_typeck::intrinsics::FsOp::ReadEnclaveStrict,
            Write,
            Pread,
            Pwrite,
            Sync,
            Close,
        ]
        .map(silex_typeck::intrinsics::FsOp::symbol)
        .into_iter()
        .collect()
    } else {
        BTreeSet::new()
    };
    for op in silex_typeck::intrinsics::NetOp::ALL {
        if if op.reactor() { reactor } else { net } {
            expected.insert(op.symbol());
        }
    }
    if net {
        expected.extend(["__silex_net_stream_acquire", "__silex_net_stream_release"]);
    }
    if proc {
        expected.extend(
            silex_typeck::intrinsics::ProcOp::ALL.map(silex_typeck::intrinsics::ProcOp::symbol),
        );
    }
    if args {
        expected.extend([
            "__silex_args_count",
            "__silex_args_copy",
            "__silex_args_init",
        ]);
    }
    if clock {
        expected.extend(["__silex_clock_monotonic_ns", "__silex_clock_utc_secs"]);
    }
    if rng {
        expected.extend(["__silex_rng_fill", "__silex_rng_fill_enclave"]);
    }
    if stdio {
        expected.extend(
            silex_typeck::intrinsics::ProcOp::STDIO.map(silex_typeck::intrinsics::ProcOp::symbol),
        );
    }
    if thread {
        expected.extend([
            "__silex_thread_spawn",
            "__silex_thread_join",
            "__silex_par_for_chunks",
        ]);
    }
    if sandbox {
        expected.insert("__silex_sandbox_init");
    }
    expected
}

fn verify_image(
    bytes: &[u8],
    target: &str,
    authorized: RuntimeUnits,
    policy: Option<&[u8]>,
    descriptor: Option<&[u8]>,
    profile: CpuProfile,
) -> Check<(RuntimeUnits, usize)> {
    if let Some(data) = descriptor {
        let [version, flags, lo, hi, entries @ ..] = data else {
            return Err("short sandbox header".into());
        };
        require(
            matches!((*version, *flags), (1, 0..=3) | (2, 0..=7))
                && (*flags & 4 != 0) == authorized.rng
                && (*flags & 1 != 0) == authorized.thread
                && (*flags & 2 != 0) == authorized.stdio,
            "invalid sandbox flags",
        )?;
        let count = u16::from_le_bytes([*lo, *hi]);
        require(count <= 64, "too many sandbox roots")?;
        let mut tail = entries;
        for _ in 0..count {
            let [1 | 2, a, b, rest @ ..] = tail else {
                return Err("invalid sandbox entry".into());
            };
            let len = usize::from(u16::from_le_bytes([*a, *b]));
            tail = rest.get(len..).ok_or("short sandbox root")?;
            require(
                std::str::from_utf8(&rest[..len]).is_ok_and(silex_ast::valid_fs_root),
                "invalid sandbox root",
            )?;
        }
        require(tail.is_empty(), "trailing sandbox data")?;
    }
    let r = Reader(bytes);
    let mut image = match target {
        "aarch64-apple-darwin" => macho(r)?,
        "aarch64-unknown-linux-gnu" => elf(r, 183, "/lib/ld-linux-aarch64.so.1")?,
        "x86_64-unknown-linux-gnu" => elf(r, 62, "/lib64/ld-linux-x86-64.so.2")?,
        _ => return Err("unsupported executable target".into()),
    };
    if policy.is_some() {
        require(
            bytes
                .windows(13)
                .filter(|w| *w == b"SILEX-POLICY\x01")
                .take(2)
                .count()
                == 1,
            "missing or duplicate policy descriptor",
        )?;
    }
    let index = image.sections.get("__sx_units").map(|entry| entry.2);
    let indexed = if let Some(data) = index {
        const PROFILE_MASK: usize = 0xF << 10;
        require(data.0.len() == 40, "invalid runtime index")?;
        for (i, name) in STARTUP.iter().enumerate() {
            require(
                data.word(8 + i * 8, true)? == image.defined.get(name).copied().unwrap_or(0),
                "incorrect startup index",
            )?;
        }
        let flags = data.word(0, true)?;
        require(
            (flags & PROFILE_MASK) as u64 == super::profile_flags(profile),
            "incorrect CPU profile",
        )?;
        Some(RuntimeUnits::from_flags(flags & !PROFILE_MASK)?)
    } else {
        None
    };
    require(
        profile == CpuProfile::Baseline || indexed.is_some(),
        "missing CPU profile index",
    )?;
    if image.stripped {
        require(
            indexed.is_some() && policy.is_some(),
            "missing stripped image index",
        )?;
    }
    for (section, name, expected) in [
        ("__sx_policy", "silex_policy", policy),
        ("__sx_sandbox", "silex_sandbox_policy", descriptor),
        ("__sx_units", "silex_units", index.map(|r| r.0)),
    ] {
        if let Some(&(address, _, data)) = image.sections.get(section) {
            require(
                expected.is_none_or(|e| e == data.0),
                "incorrect descriptor section",
            )?;
            if image.stripped {
                image.defined.insert(name, address);
            } else {
                require(
                    image.defined.get(name) == Some(&address),
                    "descriptor symbol mismatch",
                )?;
            }
        } else if indexed.is_some() && expected.is_some() {
            return Err("missing descriptor section".into());
        }
    }
    require(
        image.defined.contains_key("silex_sandbox_policy") == authorized.sandbox,
        "unexpected or missing sandbox descriptor",
    )?;
    for (name, expected) in [
        ("silex_units", index.map(|r| r.0)),
        ("silex_policy", policy),
        ("silex_sandbox_policy", descriptor),
    ] {
        let Some(expected) = expected else { continue };
        let addr = *image
            .defined
            .get(name)
            .ok_or_else(|| format!("missing {name}"))?;
        // Every page touched by the descriptor must belong to one
        // file-backed, read-only mapping. Include zero-fill tails and
        // partial pages when checking for a second mapping.
        // Each target page is a union of aligned 4096-byte pages.
        // Testing this larger interval also rejects every 4 KiB alias.
        let page = match target {
            "aarch64-apple-darwin" => 16384,
            "aarch64-unknown-linux-gnu" => 65536,
            _ => 4096,
        };
        let end = addr
            .checked_add(expected.len() - 1)
            .ok_or("descriptor overflow")?;
        let mut found = false;
        for mapping in &image.mappings {
            let base = mapping.base;
            require(
                mapping.memory_size >= mapping.data.0.len(),
                "invalid load size",
            )?;
            if mapping.memory_size == 0 {
                continue;
            }
            let last = base
                .checked_add(mapping.memory_size - 1)
                .ok_or("load overflow")?;
            if last / page < addr / page || base / page > end / page {
                continue;
            }
            require(
                !found && mapping.readonly && !mapping.fixups,
                "conflicting or relocated policy mapping",
            )?;
            let offset = addr.checked_sub(base).ok_or("descriptor outside mapping")?;
            require(
                mapping.data.slice(offset, expected.len())?.0 == expected,
                "policy descriptor differs from manifest",
            )?;
            found = true;
        }
        require(found, "unmapped policy descriptor")?;
    }
    for name in ["main", "silex_main"] {
        require(
            image.stripped || image.defined.contains_key(name),
            "missing entry symbol",
        )?;
    }
    let mut shims = BTreeSet::new();
    for name in image.defined.keys() {
        if super::par_symbol(name) {
            require(authorized.thread, "parallel trampoline without Thread")?;
        } else if name.starts_with("__silex_") && !super::ct_helper(name) {
            shims.insert(*name);
        }
    }
    let has = |prefix: &str| shims.iter().any(|name| name.starts_with(prefix));
    let observed = RuntimeUnits {
        args: has("__silex_args_"),
        clock: has("__silex_clock_"),
        rng: has("__silex_rng_"),
        fs: has("__silex_fs_"),
        net: has("__silex_net_"),
        reactor: has("__silex_reactor_"),
        proc: has("__silex_proc_"),
        thread: has("__silex_thread_"),
        sandbox: has("__silex_sandbox_"),
        stdio: has("__silex_stdio_"),
    };
    let linked = indexed.unwrap_or(observed);
    require(
        image.stripped || linked == observed,
        "runtime index differs from symbols",
    )?;
    let RuntimeUnits {
        args,
        clock,
        rng,
        fs,
        net,
        reactor,
        proc,
        thread,
        sandbox,
        stdio,
    } = linked;
    require(
        args == authorized.args
            && clock == authorized.clock
            && rng == authorized.rng
            && (!fs || authorized.fs)
            && (!net || authorized.net)
            && (!reactor || authorized.reactor)
            && (!proc || authorized.proc)
            && thread == authorized.thread
            && sandbox == authorized.sandbox
            && stdio == authorized.stdio
            && (!stdio || sandbox),
        "unauthorized or missing runtime unit",
    )?;
    if policy.is_none() {
        require(linked == authorized, "incorrect linked units")?;
    }
    let mut expected = runtime_symbols(linked);
    let guard = super::cpu_guard(profile, target);
    expected.extend(guard);
    require(
        if image.stripped {
            shims.is_subset(&expected)
        } else {
            shims == expected
        },
        "incorrect native runtime units",
    )?;
    let count = image.imports.len();
    for name in image.imports {
        super::check_import(name)?;
        let crt = if target.ends_with("darwin") {
            name == "dyld_stub_binder"
        } else {
            (target.starts_with("aarch64-") && name == "abort")
                || matches!(
                    name,
                    "__libc_start_main"
                        | "__cxa_finalize"
                        | "__gmon_start__"
                        | "_ITM_deregisterTMCloneTable"
                        | "_ITM_registerTMCloneTable"
                )
        };
        let platform_import = if target.ends_with("darwin") {
            !matches!(
                name,
                "accept4"
                    | "epoll_wait"
                    | "epoll_create1"
                    | "epoll_ctl"
                    | "fsync"
                    | "__errno_location"
                    | "__fxstat"
                    | "__fxstatat"
            )
        } else {
            !matches!(
                name,
                "accept"
                    | "kevent"
                    | "kqueue"
                    | "open"
                    | "openat"
                    | "strchr"
                    | "__error"
                    | "__chkstk_darwin"
            )
        };
        let guard_import = super::guard_import(profile, target, name);
        if !(crt
            || guard_import
            || platform_import
                && (args && super::args_import(name)
                    || clock && super::clock_import(name)
                    || rng && super::rng_import(name, target)
                    || fs && fs_import(name)
                    || net && net_import(name)
                    || reactor && reactor_import(name)
                    || proc && super::proc_import(name, target)
                    || thread && super::thread_import(name)
                    || sandbox && super::sandbox_import(name, target)
                    || stdio && super::stdio_import(name))
            || silex_ast::compiler_runtime_helpers(target).any(|s| s == name))
        {
            return Err(format!("unauthorized dynamic import {name}"));
        }
    }
    Ok((linked, count))
}

fn macho(r: Reader<'_>) -> Check<Image<'_>> {
    require(
        r.uint(0)? == 0xfeed_facf
            && r.uint(4)? == 0x0100_000c
            && r.uint(12)? == 2
            && r.uint(24)? & 0x0020_0000 != 0,
        "expected arm64 MH_EXECUTE PIE",
    )?;
    let mut image = Image::default();
    let mut commands = r.slice(32, r.uint(20)?)?;
    let mut counts = [0; 4];
    let mut starts = None;
    for _ in 0..r.uint(16)? {
        let size = commands.uint(4)?;
        require(size >= 8 && size % 8 == 0, "invalid Mach-O command")?;
        let c = commands.take(size)?;
        match c.uint(0)? {
            0x19 => {
                image.mappings.push(Mapping {
                    base: c.word(24, true)?,
                    memory_size: c.word(32, true)?,
                    data: r.slice(c.word(40, true)?, c.word(48, true)?)?,
                    readonly: c.uint(60)? & 3 == 1 && c.uint(56)? & 2 == 0,
                    writable_data: false,
                    fixups: false,
                });
                for s in c.table(72, c.uint(64)?, 80)? {
                    if s.0.starts_with(b"__sx_") {
                        let name = s.slice(0, 16)?.name(0)?;
                        let offset = s.uint(48)?;
                        let data = r.slice(offset, s.word(40, true)?)?;
                        require(
                            image
                                .sections
                                .insert(name, (s.word(32, true)?, offset, data))
                                .is_none(),
                            "duplicate descriptor section",
                        )?;
                    }
                    require(
                        !matches!(s.uint(64)? & 255, 9 | 10 | 0x15 | 0x16),
                        "unexpected Mach-O initializer",
                    )?;
                }
            }
            2 => {
                counts[0] += 1;
                let strings = r.slice(c.uint(16)?, c.uint(20)?)?;
                for sym in r.table(c.uint(8)?, c.uint(12)?, 16)? {
                    let raw = strings.name(sym.uint(0)?)?;
                    let name = raw.strip_prefix('_').unwrap_or(raw);
                    // Apple strip leaves this STAB marker in the local symbol table.
                    if sym.0[4] == 0x3c && raw == "radr://5614542" {
                        continue;
                    }
                    if super::par_symbol(name) {
                        require(sym.0[4] == 14, "nonlocal parallel trampoline")?;
                    }
                    match sym.0[4] & 0xe {
                        0 => {
                            image.imports.insert(name);
                        }
                        14 => {
                            let old = image.defined.insert(name, sym.word(8, true)?);
                            require(
                                old.is_none()
                                    || !matches!(name, "silex_policy" | "silex_sandbox_policy"),
                                "duplicate policy symbol",
                            )?;
                        }
                        _ => return Err("invalid Mach-O symbol".into()),
                    }
                }
            }
            0xc => {
                counts[1] += 1;
                require(
                    c.name(c.uint(8)?)? == "/usr/lib/libSystem.B.dylib",
                    "unexpected dylib",
                )?;
            }
            0xe => {
                counts[2] += 1;
                require(c.name(c.uint(8)?)? == "/usr/lib/dyld", "unexpected dyld")?;
            }
            0x8000_0028 => counts[3] += 1,
            0x8000_0034 => {
                // dyld uses the chained import names, independently of LC_SYMTAB.
                let fix = r.slice(c.uint(8)?, c.uint(12)?)?;
                require(
                    fix.uint(0)? == 0 && fix.uint(24)? == 0,
                    "unsupported chained fixups",
                )?;
                let at = fix.uint(4)?;
                require(
                    at >= 28
                        && starts
                            .replace(fix.slice(at, fix.0.len().saturating_sub(at))?)
                            .is_none(),
                    "duplicate or invalid chained fixups",
                )?;
                let stride = match fix.uint(20)? {
                    1 => 4,
                    2 => 8,
                    3 => 16,
                    _ => return Err("unknown chained import format".into()),
                };
                let pool = fix.uint(12)?;
                for entry in fix.table(fix.uint(8)?, fix.uint(16)?, stride)? {
                    let off = if stride == 16 {
                        entry.uint(4)?
                    } else {
                        entry.uint(0)? >> 9
                    };
                    let name = fix.name(pool.checked_add(off).ok_or("bad chained name")?)?;
                    image.imports.insert(name.strip_prefix('_').unwrap_or(name));
                }
            }
            0xb | 0x1b | 0x1d | 0x26 | 0x29 | 0x2a | 0x32 | 0x8000_0033 => {}
            _ => return Err("forbidden Mach-O load command".into()),
        }
    }
    require(
        commands.0.is_empty() && counts == [1; 4],
        "missing or duplicate Mach-O commands",
    )?;
    if let Some(starts) = starts {
        let count = starts.uint(0)?;
        require(count <= image.mappings.len(), "bad chained segment count")?;
        for (index, segment) in image.mappings.iter_mut().enumerate() {
            segment.fixups = index >= count || starts.uint(4 + 4 * index)? != 0;
        }
    }
    image.stripped = image.defined.keys().all(|n| *n == "main");
    Ok(image)
}

fn check_startup_address(loads: &[(usize, Reader<'_>, bool)], addr: usize) -> Check<()> {
    require(
        loads.iter().any(|(base, data, executable)| {
            *executable
                && addr
                    .checked_sub(*base)
                    .is_some_and(|off| off < data.0.len())
        }),
        "ELF startup address outside executable mapping",
    )
}

#[test]
fn stripped_startup_requires_file_backed_executable_bytes() {
    let loads = [(16, Reader(&[0; 4]), false), (32, Reader(&[0; 4]), true)];
    for addr in [15, 16, 19, 31, 36, usize::MAX] {
        assert!(check_startup_address(&loads, addr).is_err());
    }
    for addr in [32, 35] {
        check_startup_address(&loads, addr).unwrap();
    }
}

fn elf<'a>(r: Reader<'a>, machine: usize, interp: &str) -> Check<Image<'a>> {
    require(
        r.array::<7>(0)? == *b"\x7fELF\x02\x01\x01"
            && r.short(16)? == 3
            && r.short(18)? == machine
            && r.short(54)? == 56
            && r.short(58)? == 64,
        "expected ELF64 ET_DYN",
    )?;
    let mut image = Image::default();
    let mut dynamic = None;
    let mut loader = false;
    let mut loads = vec![];
    for ph in r.table(r.word(32, true)?, r.short(56)?, 56)? {
        let data = r.slice(ph.word(8, true)?, ph.word(32, true)?)?;
        match ph.uint(0)? {
            1 => {
                let addr = ph.word(16, true)?;
                let size = ph.word(40, true)?;
                require(size >= data.0.len(), "invalid ELF load size")?;
                if size != 0 {
                    let start = addr & !4095;
                    let end = addr
                        .checked_add(size)
                        .and_then(|end| end.checked_next_multiple_of(4096))
                        .ok_or("ELF load overflow")?;
                    // The new range is page-aligned, so compare it to prior byte ranges.
                    require(
                        image.mappings.iter().all(|m| {
                            m.memory_size == 0 || end <= m.base || start >= m.base + m.memory_size
                        }),
                        "overlapping ELF load pages",
                    )?;
                }
                loads.push((addr, data, ph.uint(4)? & 1 != 0));
                image.mappings.push(Mapping {
                    base: addr,
                    memory_size: size,
                    data,
                    readonly: ph.uint(4)? & 6 == 4,
                    writable_data: ph.uint(4)? & 3 == 2,
                    fixups: false,
                });
            }
            2 => require(
                dynamic.replace((ph, data)).is_none(),
                "duplicate PT_DYNAMIC",
            )?,
            3 => {
                require(
                    !loader && data.name(0)? == interp && data.0.len() == interp.len() + 1,
                    "unexpected interpreter",
                )?;
                loader = true;
            }
            _ => {}
        }
    }
    let mapped = |addr: usize, size: usize| {
        loads
            .iter()
            .find_map(|(start, data, _)| data.slice(addr.checked_sub(*start)?, size).ok())
            .ok_or("unmapped ELF address")
    };
    let (ph, dynamic) = dynamic.ok_or("missing PT_DYNAMIC")?;
    let mapped_dynamic = mapped(ph.word(16, true)?, ph.word(40, true)?)?;
    require(
        std::ptr::eq(mapped_dynamic.0, dynamic.0) && dynamic.0.len() % 16 == 0,
        "PT_DYNAMIC mapping mismatch",
    )?;
    let mut tags = BTreeMap::new();
    let mut needed = vec![];
    let mut terminated = false;
    for pair in dynamic.table(0, dynamic.0.len() / 16, 16)? {
        let (tag, value) = (pair.word(0, true)?, pair.word(8, true)?);
        match tag {
            0 => {
                terminated = true;
                break;
            }
            1 => needed.push(value),
            30 if value & 4 != 0 => return Err("DF_TEXTREL".into()),
            15 | 17 | 18 | 19 | 22 | 29 | 32 | 33 | 35 | 36 | 37 | 0x6fff_fef5 | 0x6fff_fefb
            | 0x6fff_fefc | 0x7fff_fffd | 0x7fff_ffff => {
                return Err("forbidden dynamic loader directive".into());
            }
            _ => require(tags.insert(tag, value).is_none(), "duplicate dynamic tag")?,
        }
    }
    let tag = |key| tags.get(&key).copied().ok_or("missing ELF dynamic tag");
    require(
        loader && terminated && tag(0x6fff_fffb)? & 0x0800_0000 != 0,
        "missing PIE flags",
    )?;
    let strings = mapped(tag(5)?, tag(10)?)?;
    let libs = needed
        .iter()
        .map(|off| strings.name(*off))
        .collect::<Check<Vec<_>>>()?;
    require(
        libs.contains(&"libc.so.6")
            && libs
                .iter()
                .all(|s| *s == "libc.so.6" || machine == 183 && *s == "ld-linux-aarch64.so.1")
            && libs.iter().collect::<BTreeSet<_>>().len() == libs.len(),
        "unexpected DT_NEEDED",
    )?;
    let sections = r
        .table(r.word(40, true)?, r.short(60)?, 64)?
        .collect::<Vec<_>>();
    // The link uses a SysV hash table. Its chain count is the loader's
    // dynamic symbol count, independent of the optional section headers.
    let hash = mapped(tag(4)?, 8)?;
    let count = hash.uint(4)?;
    let buckets = hash.uint(0)?;
    require(count > 0 && buckets > 0, "empty dynamic hash")?;
    let hash = mapped(tag(4)?, 8 + 4 * (count + buckets))?;
    for index in hash.table(8, count + buckets, 4)? {
        require(index.uint(0)? < count, "invalid dynamic hash index")?;
    }
    let mut dynsym = false;
    image.stripped = true;
    let strings_index = r.short(62)?;
    if strings_index != 0 {
        let sh = sections.get(strings_index).ok_or("missing section names")?;
        let names = r.slice(sh.word(24, true)?, sh.word(32, true)?)?;
        for sh in &sections {
            let name = names.name(sh.uint(0)?)?;
            if name.starts_with("__sx_") {
                let offset = sh.word(24, true)?;
                let data = r.slice(offset, sh.word(32, true)?)?;
                require(
                    image
                        .sections
                        .insert(name, (sh.word(16, true)?, offset, data))
                        .is_none(),
                    "duplicate descriptor section",
                )?;
            }
        }
    }
    for sh in &sections {
        let kind = sh.uint(4)?;
        if kind == 2 {
            image.stripped = false;
        }
        if !matches!(kind, 2 | 11) {
            continue;
        }
        let size = sh.word(32, true)?;
        let symbols = r.slice(sh.word(24, true)?, size)?;
        let names = sections.get(sh.uint(40)?).ok_or("bad string table")?;
        let names = r.slice(names.word(24, true)?, names.word(32, true)?)?;
        require(
            sh.word(56, true)? == 24 && size % 24 == 0,
            "invalid ELF symbols",
        )?;
        if kind == 11 {
            require(
                !dynsym
                    && size / 24 == count
                    && tag(11)? == 24
                    && mapped(tag(6)?, size)?.0 == symbols.0
                    && names.0 == strings.0,
                "wrong dynamic symbol table",
            )?;
            dynsym = true;
        }
        for sym in symbols.table(0, size / 24, 24)? {
            require(sym.0[4] & 15 != 10, "ELF resolver symbol")?;
            let name = names.name(sym.uint(0)?)?;
            if name.is_empty() {
                continue;
            }
            if super::par_symbol(name) {
                require(
                    kind == 2 && sym.0[4] == 2 && sym.short(6)? != 0,
                    "nonlocal parallel trampoline",
                )?;
            }
            if sym.short(6)? == 0 {
                super::check_import(name)?;
                if kind == 11 || name.starts_with("__silex_") {
                    image.imports.insert(name);
                }
            } else if name.starts_with("__silex_")
                || kind == 2
                    && (sym.0[4] & 15 == 2
                        || matches!(
                            name,
                            "silex_units" | "silex_policy" | "silex_sandbox_policy"
                        ))
            {
                let old = image.defined.insert(name, sym.word(8, true)?);
                require(
                    old.is_none() || !matches!(name, "silex_policy" | "silex_sandbox_policy"),
                    "duplicate policy symbol",
                )?;
            }
        }
    }
    require(dynsym, "missing ELF dynamic symbols")?;
    if image.stripped {
        let index = image
            .sections
            .get("__sx_units")
            .ok_or("missing ELF startup index")?
            .2;
        for (i, name) in STARTUP.into_iter().enumerate() {
            let addr = index.word(8 + i * 8, true)?;
            if addr != 0 {
                check_startup_address(&loads, addr)?;
                image.defined.insert(name, addr);
            }
        }
    }
    // Only RELA and PLT RELA tables from the pinned link are permitted.
    // Validate every loader relocation, including those outside init arrays.
    let mut destinations = BTreeSet::new();
    let mut relative = BTreeMap::new();
    for (addr, size, plt) in [(7, 8, false), (23, 2, true)] {
        if !(tags.contains_key(&addr) || tags.contains_key(&size)) {
            continue;
        }
        require(
            if plt { tag(20)? == 7 } else { tag(9)? == 24 },
            "invalid relocation format",
        )?;
        let table = mapped(tag(addr)?, tag(size)?)?;
        require(table.0.len() % 24 == 0, "truncated RELA")?;
        for rel in table.table(0, table.0.len() / 24, 24)? {
            let destination = rel.word(0, true)?;
            require(
                destination % 8 == 0 && destinations.insert(destination),
                "overlapping dynamic relocations",
            )?;
            let end = destination.checked_add(8).ok_or("relocation overflow")?;
            require(
                image.mappings.iter().any(|m| {
                    m.writable_data && destination >= m.base && end <= m.base + m.memory_size
                }),
                "relocation outside writable data",
            )?;
            let kind = rel.uint(8)?;
            let symbol = rel.uint(12)?;
            require(symbol < count, "invalid relocation symbol index")?;
            let (glob, jump, local) = if machine == 183 {
                (1025, 1026, 1027)
            } else {
                (6, 7, 8)
            };
            if !plt && kind == local && symbol == 0 {
                relative.insert(destination, rel.word(16, true)?);
            } else {
                require(
                    symbol != 0 && kind == if plt { jump } else { glob },
                    "unexpected dynamic relocation",
                )?;
            }
        }
    }
    for (key, name) in [(12, "_init"), (13, "_fini")] {
        if let Some(addr) = tags.get(&key) {
            require(
                image.defined.get(name) == Some(addr),
                "unexpected ELF init/fini",
            )?;
        }
    }
    for (ptr, len, name) in [(25, 27, "frame_dummy"), (26, 28, "__do_global_dtors_aux")] {
        if tags.contains_key(&ptr) || tags.contains_key(&len) {
            let addr = tag(ptr)?;
            require(tag(len)? == 8, "unexpected constructor count")?;
            mapped(addr, 8)?;
            let value = *relative.get(&addr).ok_or("missing CRT relocation")?;
            require(
                image.defined.get(name) == Some(&value),
                "unexpected ELF constructor",
            )?;
        }
    }
    Ok(image)
}
