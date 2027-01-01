// Shared multi-vCPU IGVM checks for the M134 and M135 suites.
const X86: &str = "x86_64-unknown-none-elf";
const TEES: [&str; 2] = ["--boot-tee=sev-snp", "--boot-tee=tdx"];

fn check_invalid_counts() {
    let d = wasi::temp();
    d.source("fn main(sink root:RootCap){}");
    let reject = |flags: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .args([
                "build",
                "m.sx",
                "--emit=exe",
                "--diag=json",
                "--target",
                X86,
            ])
            .args(flags)
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.code(), Some(1), "{flags:?} {text}");
        assert!(text.contains("E0604_UNSUPPORTED_TARGET"), "{text}");
        assert!(!d.0.join("m").exists());
    };
    for value in [
        "0",
        "65",
        "abc",
        "+2",
        "-1",
        "",
        "18446744073709551616",
        "0x2",
        " 2",
    ] {
        reject(&[
            "--release",
            "--freestanding",
            "--boot-format=igvm",
            TEES[0],
            &format!("--boot-vcpus={value}"),
        ]);
    }
    let n = "--boot-vcpus=2";
    for format in ["pvh", "multiboot2"] {
        reject(&[
            "--release",
            "--freestanding",
            &format!("--boot-format={format}"),
            n,
        ]);
    }
    reject(&["--release", "--freestanding", n]);
    reject(&[
        "--release",
        "--freestanding",
        "--boot-format=pvh",
        "--boot-vcpus=1",
    ]);
    reject(&[
        "--release",
        "--freestanding",
        "--boot-format=igvm",
        TEES[0],
        "--boot-vcpus",
    ]);
    reject(&[
        "--release",
        "--freestanding",
        "--boot-format=igvm",
        TEES[1],
        n,
        n,
    ]);
    reject(&["--release", "--boot-format=igvm", TEES[1], n]);
    reject(&["--freestanding", "--boot-format=igvm", TEES[1], n]);
}

use machine::{
    P, TOP,
    snp::{Guest, Stop, VpInfo},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};
use tee_abi_ref::*;
const BASE: u64 = 0x10_0000;
const C: u64 = 1 << 51;
const NX: u64 = 1 << 63;
const BFV: u64 = 0xffff_f000;
const SHARED: u64 = 1 << 47;
const DMA: u64 = 512 * P;
#[allow(dead_code)]
mod legacy {
    use super::*;
    use machine::{Event::*, TAG, info, run};
    const START: u64 = TOP + P;
    const MSR: u64 = MSR_AMD64_SEV_ES_GHCB as u64;
    include!("igvm_guest.rs");
    pub(super) fn image(d: &wasi::Temp, src: &str, flags: &[&str]) -> Vec<u8> {
        build(d, src, flags)
    }
    pub(super) fn baselines() {
        private_baselines();
    }
}
#[allow(dead_code)]
mod walk {
    use super::*;
    include!("igvm_walk.rs");

    pub(super) fn check_variable_directives() {
        let mut bytes = vec![];
        let lens = [8usize, 16, 17, 33, 20, 24];
        for n in lens {
            bytes.extend(IGVM_VHT_PAGE_DATA.to_le_bytes());
            bytes.extend(u32::try_from(n).unwrap().to_le_bytes());
            bytes.resize(bytes.len() + n.next_multiple_of(8), 0);
        }
        assert!(
            directives(&bytes)
                .map(<[u8]>::len)
                .eq(lens.map(igvm_vht_aligned_size))
        );
    }

    pub(super) fn inspect_multi(b: &[u8], tdx: bool, n: u32, shared: bool) -> (u64, usize) {
        let (pages, contexts) = parse_all(b, tdx);
        assert_eq!(contexts.len(), if tdx { 0 } else { n as usize });
        let mut code_offset = None;
        for h in directives(&b[72..24 + dword(b, 12) as usize]) {
            match dword(h, 0) {
                IGVM_VHT_VP_CONTEXT => {
                    assert_eq!(q(h, 8), SEV_SNP_INITIAL_VMSA_GPA);
                    assert_eq!(dword(h, 4), IGVM_VHT_VP_CONTEXT_PAYLOAD_LEN);
                }
                IGVM_VHT_PAGE_DATA => {
                    if q(h, 8) == BASE {
                        code_offset = Some(dword(h, 20) as usize);
                    }
                }
                IGVM_VHT_PARAMETER_AREA
                | IGVM_VHT_PARAMETER_INSERT
                | IGVM_VHT_VP_COUNT_PARAMETER => panic!("host parameter"),
                _ => panic!("unknown directive"),
            }
        }
        let code = pages[&BASE].unwrap();
        let (root, idt, private) = if tdx {
            assert!(pages[&BFV].is_some());
            (
                u64::from(dword(code, 19)),
                u64::from(dword(code, 58)) - 544,
                0,
            )
        } else {
            assert!(!pages.contains_key(&BFV));
            (q(contexts[0], 0x150) ^ C, q(contexts[0], 0x88), C)
        };
        let mut walk = Walk::default();
        walk.visit(&pages, root, 39, 0, private);
        assert_eq!(walk.tables, (root..idt).step_by(4096).collect());
        assert!(walk.tables.len() <= 64);
        // M1: Decode all 32 IDT gates and verify exact handler targets & opcodes.
        let desc = pages[&idt].unwrap();
        if tdx {
            assert_eq!(q(desc, 546), idt);
        }
        let mut base_target = None;
        let mut special_target = None;
        for (vector, gate) in desc[..512].chunks_exact(16).enumerate() {
            let target = (q(gate, 0) & 65535) | (q(gate, 0) >> 48) << 16 | q(gate, 8) << 32;
            assert_eq!(&gate[2..6], &[8, 0, 0, 0x8e]);
            let is_special = shared && ((tdx && vector == 20) || (!tdx && vector == 29));
            if is_special {
                special_target = Some(target);
            } else if let Some(b) = base_target {
                assert_eq!(target, b, "vector {vector}");
            } else {
                base_target = Some(target);
            }
        }
        let base_t = base_target.unwrap();
        let base_off = usize::try_from(base_t - BASE).unwrap();
        if tdx {
            assert_eq!(
                &code[base_off..base_off + 7],
                &[0x31, 0xc0, 0xb9, 0x00, 0x1c, 0x00, 0x00]
            );
            assert!(
                code[base_off..base_off + 26]
                    .windows(4)
                    .any(|w| w == [0x66, 0x0f, 0x01, 0xcc])
            );
            if shared {
                let spec_off = usize::try_from(special_target.unwrap() - BASE).unwrap();
                assert!(spec_off > base_off);
                assert_eq!(
                    &code[spec_off..spec_off + 7],
                    &[0x31, 0xc0, 0xb9, 0x00, 0x1c, 0x00, 0x00]
                );
                assert!(
                    code[spec_off..spec_off + 33]
                        .windows(8)
                        .any(|w| w == (20u64 << 32).to_le_bytes())
                );
                assert!(
                    code[spec_off..spec_off + 33]
                        .windows(4)
                        .any(|w| w == [0x66, 0x0f, 0x01, 0xcc])
                );
            }
        } else {
            assert_eq!(
                &code[base_off..base_off + 10],
                &[0xb9, 0x30, 0x01, 0x01, 0xc0, 0xb8, 0x00, 0x01, 0x00, 0x00]
            );
            assert!(
                code[base_off..base_off + 20]
                    .windows(4)
                    .any(|w| w == [0xf3, 0x0f, 0x01, 0xd9])
            );
            if shared {
                let spec_off = usize::try_from(special_target.unwrap() - BASE).unwrap();
                assert!(spec_off > base_off);
                assert_eq!(
                    &code[spec_off..spec_off + 10],
                    &[0xb9, 0x30, 0x01, 0x01, 0xc0, 0xb8, 0x00, 0x21, 0x1d, 0x00]
                );
                assert!(
                    code[spec_off..spec_off + 20]
                        .windows(4)
                        .any(|w| w == [0xf3, 0x0f, 0x01, 0xd9])
                );
            }
        }
        let state = root - (1 + 5 * u64::from(n - 1)) * P;
        let zero = |a| {
            assert_eq!(pages[&a], None);
            assert_eq!(walk.leaves[&a], a | private | NX | 3);
        };
        for addr in (BASE + 3 * P..TOP).step_by(4096) {
            zero(addr);
        }
        assert!(state >= TOP);
        let mut expected_measured = std::collections::BTreeSet::new();
        let mut expected_leaves = std::collections::BTreeMap::new();
        for addr in (BASE..TOP).step_by(4096).filter(|&a| a != BASE + 2 * P) {
            let flags = if addr == BASE {
                1
            } else if addr == BASE + P {
                NX | 1
            } else {
                NX | 3
            };
            expected_measured.insert(addr);
            expected_leaves.insert(addr, addr | private | flags);
        }
        for addr in (root..=idt + if tdx { 0 } else { 2 * P }).step_by(4096) {
            expected_measured.insert(addr);
            expected_leaves.insert(addr, addr | private | NX | 1);
        }
        if tdx {
            expected_measured.insert(BFV);
        }
        if shared {
            let start = state - DMA - P;
            let tag = if tdx { SHARED } else { 0 };
            for addr in (start..start + DMA).step_by(4096) {
                assert_eq!(walk.leaves[&addr], addr | tag | NX | 3);
                assert!(!pages.contains_key(&addr));
                expected_leaves.insert(addr, addr | tag | NX | 3);
            }
            for addr in [start - P, state - P] {
                assert!(!walk.leaves.contains_key(&addr));
            }
            if !tdx {
                for i in 0..u64::from(n) {
                    let g = start - (3 + 2 * i) * P;
                    assert!(g > TOP);
                    assert_eq!(walk.leaves[&g], g | NX | 3);
                    assert!(!pages.contains_key(&g));
                    expected_leaves.insert(g, g | NX | 3);
                    for addr in [g - P, g + P] {
                        assert!(!walk.leaves.contains_key(&addr));
                    }
                }
            }
            // Any BSS pages between TOP and first guard/state are private RW|NX measured.
            let bss_end = if tdx {
                start - P
            } else {
                start - (2 * u64::from(n) + 2) * P
            };
            for addr in (TOP..bss_end).step_by(4096) {
                expected_measured.insert(addr);
                expected_leaves.insert(addr, addr | private | NX | 3);
            }
        } else {
            for addr in (TOP..state).step_by(4096) {
                expected_measured.insert(addr);
                expected_leaves.insert(addr, addr | private | NX | 3);
            }
        }
        zero(state);
        expected_measured.insert(state);
        expected_leaves.insert(state, state | private | NX | 3);
        let slots = state + P;
        for i in 1..u64::from(n) {
            let guard = slots + (i - 1) * 5 * P;
            assert!(!walk.leaves.contains_key(&guard) && !pages.contains_key(&guard));
            for j in 1..5 {
                zero(guard + j * P);
                expected_measured.insert(guard + j * P);
                expected_leaves.insert(guard + j * P, (guard + j * P) | private | NX | 3);
            }
        }
        if shared {
            for i in 1..=8 {
                let a = i << 39;
                expected_leaves.insert(a, a | if tdx { SHARED } else { 0 } | NX | 0x1b);
            }
        }
        assert!(pages.keys().copied().eq(expected_measured));
        assert_eq!(walk.leaves, expected_leaves);
        for (i, v) in contexts.iter().enumerate() {
            let bsp = contexts[0];
            assert_eq!(q(v, 0x3b0), 1);
            assert_eq!(
                q(v, 0x58),
                if shared {
                    idt + 1024 + 32 * i as u64
                } else {
                    0
                }
            );
            if i == 0 {
                assert_eq!((q(v, 0x178), q(v, 0x1d8)), (BASE, TOP));
            } else {
                let mut pos = usize::try_from(q(v, 0x178) - BASE).unwrap();
                if shared {
                    assert_eq!(
                        &code[pos..pos + 9],
                        &[0x65, 0x48, 0x8b, 0x1c, 0x25, 0, 0, 0, 0]
                    );
                    assert_eq!(code[pos + 16], 0xe8);
                    pos += 21;
                }
                assert_eq!(&code[pos..pos + 4], &[0xf3, 0x90, 0xeb, 0xfc]);
                assert_eq!(q(v, 0x1d8), slots + i as u64 * 5 * P);
                let mut expected = bsp.to_vec();
                if shared {
                    expected[0x58..0x60]
                        .copy_from_slice(&(idt + 1024 + 32 * i as u64).to_le_bytes());
                }
                for off in [0x178, 0x1d8] {
                    expected[off..off + 8].copy_from_slice(&v[off..off + 8]);
                }
                assert_eq!(*v, expected);
            }
        }
        let end = code[..1024].iter().rposition(|&x| x != 0).unwrap() + 1;
        if shared {
            assert_eq!(end, if tdx { 540 } else { 569 });
        }
        assert!(end <= 1024);
        assert!(code[..end].ends_with(&[0xeb, 0xfe]) || code[..end].ends_with(&[0xeb, 0xfc]));
        if shared {
            for i in 1..=8 {
                let a = i << 39;
                assert_eq!(
                    walk.leaves[&a],
                    a | if tdx { SHARED } else { 0 } | NX | 0x1b
                );
            }
            eprintln!("tdx={tdx} N={n} stub={end} tables={}", walk.tables.len());
        }
        (state, code_offset.unwrap())
    }
}

fn fixture(tdx: bool, n: u32, shared: bool) -> Vec<u8> {
    let d = wasi::temp();
    let count = format!("--boot-vcpus={n}");
    let mut flags = vec!["--boot-format=igvm", TEES[usize::from(tdx)], &count];
    let windows: Vec<_> = (1u64..=8)
        .map(|i| format!("--boot-mmio={:#x}:4096", i << 39))
        .collect();
    if shared {
        flags.extend(windows.iter().map(String::as_str));
        flags.push("--boot-dma-shared=2097152");
        d.grant("\"Unsafe\"");
        let body = if tdx {
            ""
        } else {
            "
            let u=cap_unsafe(root);
            let r=mmio_region(0x8000000000u64,4096u64,ReadWrite,u32);
            var words=[0u64;2];let dst:MutSlice[u64]=words[..];
            tee_snp_mmio_read_u32(r,0usize,inout dst);"
        };
        d.source(&format!("fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){{{body}}}"));
    } else {
        d.source("fn main(sink root:RootCap){}");
    }
    let image = legacy::image(&d, "m.sx", &flags);
    if n == 1 {
        flags.remove(2);
        assert_eq!(image, legacy::image(&d, "m.sx", &flags));
    }
    image
}

fn vp(count: u32, index: u32) -> VpInfo {
    VpInfo {
        count,
        index,
        status: 0,
        rcx: 48,
        rdx: 1 << 28,
    }
}
fn locked(g: &Guest, state: u64, previous: bool) {
    assert_eq!(g.claims.len(), 1);
    let claim = g.claims[0];
    assert!(claim.has_lock_prefix, "missing LOCK prefix");
    assert_eq!(
        (claim.target, claim.bit, claim.previous),
        (state, 0, previous)
    );
    assert_eq!(g.writes[0], (state, 8, 1));
}

fn check_launch(tdx: bool, n: u32, shared: bool, seeds: &[u64]) {
    let image = fixture(tdx, n, shared);
    let (state, _) = walk::inspect_multi(&image, tdx, n, shared);
    let vps: Vec<_> = (0..n).map(|i| vp(n, i)).collect();
    for &seed in seeds {
        for (i, (g, stop)) in Guest::interleave(&image, &vps, seed)
            .into_iter()
            .enumerate()
        {
            assert_eq!(g.info_calls, usize::from(tdx));
            if i == 0 {
                assert_eq!(stop, Stop::Main);
                locked(&g, state, false);
                assert_eq!(g.r[4], TOP - 8);
                assert!(
                    matches!(g.ip.wrapping_sub(BASE), 0x446 | 0x448 | 0x450),
                    "unexpected silex_main ip {:#x}",
                    g.ip
                );
                if shared {
                    let start = state - P - DMA;
                    assert_eq!((g.r[7], g.r[6], g.r[2]), (start, DMA, start));
                    if tdx {
                        assert_eq!(g.maps, [(start, DMA)]);
                    } else {
                        assert_eq!(g.registered, Some(start - (2 * u64::from(n) + 1) * P));
                        assert_eq!(g.requests.len(), 516);
                    }
                }
            } else {
                assert_eq!((stop, g.pauses), (Stop::Park, 2));
                assert_eq!(g.r[4], state + P + i as u64 * 5 * P);
                if shared && !tdx {
                    let page = state - DMA - (2 * u64::from(n) + 2 - 2 * i as u64) * P;
                    assert_eq!(g.registered, Some(page));
                    assert_eq!(g.requests, [2, 0x80, 2 << 52 | page | 0x14, page | 0x12]);
                    assert_eq!(
                        g.msr_writes,
                        [2, 0x80, 2 << 52 | page | 0x14, page | 0x12, page]
                    );
                    assert_eq!(g.reads, [(g.gs, 8)]);
                    assert_eq!(g.writes.len(), 513);
                    assert_eq!(g.writes[0].0, g.r[4] - 8);
                    for j in 0..512 {
                        assert_eq!(g.writes[j + 1], (page + 8 * j as u64, 8, 0));
                    }
                    assert!(g.claims.is_empty() && g.maps.is_empty() && g.fatal.is_none());
                    continue;
                }
                assert!(g.writes.is_empty() && g.reads.is_empty() && g.claims.is_empty());
                assert!(
                    g.requests.is_empty()
                        && g.msr_writes.is_empty()
                        && g.maps.is_empty()
                        && g.fatal.is_none()
                );
            }
        }
    }
}
