#![forbid(unsafe_code)]
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

const X86: &str = "x86_64-unknown-none-elf";
const TEES: [&str; 2] = ["--boot-tee=sev-snp", "--boot-tee=tdx"];

#[test]
fn reject_invalid_counts() {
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

#[allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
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
    include!("common/igvm_guest.rs");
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
    include!("common/igvm_walk.rs");

    #[test]
    fn variable_directives() {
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
            assert_eq!(&code[base_off..base_off + 7], &[0x31, 0xc0, 0xb9, 0x00, 0x1c, 0x00, 0x00]);
            assert!(code[base_off..base_off + 26].windows(4).any(|w| w == [0x66, 0x0f, 0x01, 0xcc]));
            if shared {
                let spec_off = usize::try_from(special_target.unwrap() - BASE).unwrap();
                assert!(spec_off > base_off);
                assert_eq!(&code[spec_off..spec_off + 7], &[0x31, 0xc0, 0xb9, 0x00, 0x1c, 0x00, 0x00]);
                assert!(code[spec_off..spec_off + 33].windows(8).any(|w| w == (20u64 << 32).to_le_bytes()));
                assert!(code[spec_off..spec_off + 33].windows(4).any(|w| w == [0x66, 0x0f, 0x01, 0xcc]));
            }
        } else {
            assert_eq!(&code[base_off..base_off + 10], &[0xb9, 0x30, 0x01, 0x01, 0xc0, 0xb8, 0x00, 0x01, 0x00, 0x00]);
            assert!(code[base_off..base_off + 20].windows(4).any(|w| w == [0xf3, 0x0f, 0x01, 0xd9]));
            if shared {
                let spec_off = usize::try_from(special_target.unwrap() - BASE).unwrap();
                assert!(spec_off > base_off);
                assert_eq!(&code[spec_off..spec_off + 10], &[0xb9, 0x30, 0x01, 0x01, 0xc0, 0xb8, 0x00, 0x21, 0x1d, 0x00]);
                assert!(code[spec_off..spec_off + 20].windows(4).any(|w| w == [0xf3, 0x0f, 0x01, 0xd9]));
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
                let g = start - 3 * P;
                assert!(g > TOP);
                assert_eq!(walk.leaves[&g], g | NX | 3);
                assert!(!pages.contains_key(&g));
                expected_leaves.insert(g, g | NX | 3);
                for addr in [g - P, g + P] {
                    assert!(!walk.leaves.contains_key(&addr));
                }
            }
            // Any BSS pages between TOP and first guard/state are private RW|NX measured.
            let bss_end = if tdx { start - P } else { start - 4 * P };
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
            if i == 0 {
                assert_eq!((q(v, 0x178), q(v, 0x1d8)), (BASE, TOP));
            } else {
                let pos = usize::try_from(q(v, 0x178) - BASE).unwrap();
                assert_eq!(&code[pos..pos + 4], &[0xf3, 0x90, 0xeb, 0xfc]);
                assert_eq!(q(v, 0x1d8), slots + i as u64 * 5 * P);
                let mut expected = bsp.to_vec();
                for off in [0x178, 0x1d8] {
                    expected[off..off + 8].copy_from_slice(&v[off..off + 8]);
                }
                assert_eq!(*v, expected);
            }
        }
        let end = code[..1024].iter().rposition(|&x| x != 0).unwrap() + 1;
        if shared {
            assert_eq!(end, if tdx { 540 } else { 523 });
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

#[test]
fn single_vp_identity() {
    legacy::baselines();
    let src = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/freestanding_vm/main.sx"
    );
    for tee in TEES {
        let d = wasi::temp();
        let omitted = legacy::image(&d, src, &["--boot-format=igvm", tee]);
        let one = legacy::image(&d, src, &["--boot-format=igvm", tee, "--boot-vcpus=1"]);
        assert_eq!(one, omitted);
        fixture(tee == TEES[1], 1, true);
    }
}

#[test]
fn reset_page_overlap_and_ap_overflow_leave_no_image() {
    let d = wasi::temp();
    d.source("fn main(sink root:RootCap){}");
    d.run(
        &[
            "build",
            "m.sx",
            "--freestanding",
            "--release",
            "--emit=exe",
            "--boot-format=igvm",
            TEES[1],
            "--boot-vcpus=64",
            "--boot-mmio=0xfffff000:4096",
        ],
        X86,
        Some("E0609_BOOT_IMAGE_LINK_FAILED"),
    );
    assert!(!d.0.join("m").exists());

    // M2: AP-caused 16 MiB layout overflow: N=1 builds, N=64 fails with E0609 and leaves no image.
    for tee in TEES {
        let ok = wasi::temp();
        ok.source("fn main(sink root:RootCap){}");
        ok.run(
            &[
                "build",
                "m.sx",
                "--freestanding",
                "--release",
                "--emit=exe",
                "--boot-format=igvm",
                tee,
                "--max-stack-bytes=14680064",
                "--boot-vcpus=1",
            ],
            X86,
            None,
        );
        assert!(ok.0.join("m").exists());

        let fail = wasi::temp();
        fail.source("fn main(sink root:RootCap){}");
        fail.run(
            &[
                "build",
                "m.sx",
                "--freestanding",
                "--release",
                "--emit=exe",
                "--boot-format=igvm",
                tee,
                "--max-stack-bytes=14680064",
                "--boot-vcpus=64",
            ],
            X86,
            Some("E0609_BOOT_IMAGE_LINK_FAILED"),
        );
        assert!(!fail.0.join("m").exists());
    }
}

#[test]
fn n2_window_mixes() {
    // L3: Exercise MMIO-only, DMA-only, and SNP MMIO+DMA without GHCB at N=2.
    for (tdx, has_dma, extra) in [
        (false, false, vec!["--boot-mmio=0x8000000000:4096"]),
        (false, true, vec!["--boot-dma-shared=4096"]),
        (false, true, vec!["--boot-mmio=0x8000000000:4096", "--boot-dma-shared=4096"]),
        (true, false, vec!["--boot-mmio=0x8000000000:4096"]),
        (true, true, vec!["--boot-dma-shared=4096"]),
    ] {
        let d = wasi::temp();
        if has_dma {
            d.source("fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy phys:u64){}");
        } else {
            d.source("fn main(sink root:RootCap){}");
        }
        let mut flags = vec![
            "build",
            "m.sx",
            "--freestanding",
            "--release",
            "--emit=exe",
            "--boot-format=igvm",
            TEES[usize::from(tdx)],
            "--boot-vcpus=2",
        ];
        flags.extend(extra);
        d.run(&flags, X86, None);
        let image = std::fs::read(d.0.join("m")).unwrap();
        let vps = [vp(2, 0), vp(2, 1)];
        let res = Guest::interleave(&image, &vps, 7);
        assert_eq!(res[0].1, Stop::Main);
        assert!(res[0].0.claims[0].has_lock_prefix);
        assert_eq!((res[1].1, res[1].0.pauses), (Stop::Park, 2));
        assert!(res[1].0.writes.is_empty() && res[1].0.claims.is_empty());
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

#[test]
fn launch() {
    for tdx in [false, true] {
        for (n, shared) in [(2, false), (4, false), (64, false), (64, true)] {
            let image = fixture(tdx, n, shared);
            let (state, _) = walk::inspect_multi(&image, tdx, n, shared);
            let vps: Vec<_> = (0..n).map(|i| vp(n, i)).collect();
            for seed in [134, 0xdead_beef] {
                for (i, (g, stop)) in Guest::interleave(&image, &vps, seed)
                    .into_iter()
                    .enumerate()
                {
                    assert_eq!(g.info_calls, usize::from(tdx));
                    if i == 0 {
                        assert_eq!(stop, Stop::Main);
                        locked(&g, state, false);
                        assert_eq!(g.r[4], TOP - 8);
                        assert_eq!(g.ip, BASE + machine::MAIN as u64);
                        if shared {
                            let start = state - P - DMA;
                            assert_eq!((g.r[7], g.r[6], g.r[2]), (start, DMA, start));
                            if tdx {
                                assert_eq!(g.maps, [(start, DMA)]);
                            } else {
                                assert_eq!(g.registered, Some(start - 3 * P));
                                assert_eq!(g.requests.len(), 516);
                            }
                        }
                    } else {
                        assert_eq!((stop, g.pauses), (Stop::Park, 2));
                        assert_eq!(g.r[4], state + P + i as u64 * 5 * P);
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
    }
}

#[test]
fn duplicate_and_unlocked_mutant() {
    for tdx in [false, true] {
        let mut image = fixture(tdx, 64, true);
        let (state, off) = walk::inspect_multi(&image, tdx, 64, true);
        let mut pair = Guest::interleave(&image, &[vp(64, 0); 2], 42);
        pair.sort_by_key(|(g, _)| g.claims[0].previous);
        let [(winner, Stop::Main), (loser, Stop::Park)] = &pair[..] else {
            panic!("duplicate accepted")
        };
        locked(winner, state, false);
        locked(loser, state, true);
        assert_eq!(loser.writes.len(), 1);
        assert!(loser.maps.is_empty() && loser.reads.is_empty() && loser.registered.is_none());
        if tdx {
            assert_eq!(loser.fatal, Some(31 << 32));
        } else {
            assert_eq!(loser.requests, [GHCB_TERM_DUP_BSP]);
        }
        let pos = image[off..off + 1024]
            .windows(5)
            .position(|x| x == [0xf0, 0x48, 15, 0xba, 0x2d])
            .unwrap();
        image[off + pos] = 0x90;
        let (mutant, stop) = Guest::interleave(&image, &[vp(64, 0)], 42).pop().unwrap();
        assert_eq!(stop, Stop::Main);
        assert!(!mutant.claims[0].has_lock_prefix);
        let err = std::panic::catch_unwind(|| locked(&mutant, state, false)).unwrap_err();
        let msg = err
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| err.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("");
        assert!(msg.contains("missing LOCK prefix"), "unexpected panic: {msg}");
    }
}

#[test]
fn bad_info() {
    let image = fixture(true, 4, false);
    let good = vp(4, 0);
    for info in [
        VpInfo {
            status: 1 << 32,
            ..good
        },
        vp(3, 1),
        VpInfo {
            status: 1,
            ..vp(4, 1)
        },
        vp(3, 0),
        vp(5, 0),
        vp(4, 4),
        vp(4, u32::MAX),
        VpInfo { rcx: 52, ..good },
        VpInfo {
            rdx: 1 << 28 | 1,
            ..good
        },
        VpInfo { rdx: 0, ..good },
        VpInfo {
            rcx: 52,
            ..vp(4, 1)
        },
        VpInfo {
            rdx: 1 << 28 | 1,
            ..vp(4, 1)
        },
        VpInfo { rdx: 0, ..vp(4, 1) },
    ] {
        let (g, stop) = Guest::interleave(&image, &[info], 9).pop().unwrap();
        assert_eq!((stop, g.fatal, g.r[4]), (Stop::Park, Some(0), u64::MAX));
        assert!(
            g.claims.is_empty() && g.writes.is_empty() && g.reads.is_empty() && g.maps.is_empty()
        );
    }
}
