#![forbid(unsafe_code)]
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

#[allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
include!("common/igvm_multi.rs");

#[test]
fn reject_invalid_counts() {
    check_invalid_counts();
}

#[test]
fn variable_directives() {
    walk::check_variable_directives();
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

#[test]
fn launch() {
    for tdx in [false, true] {
        for (n, shared) in [(2, false), (4, false), (64, false), (64, true)] {
            check_launch(tdx, n, shared, &[134, 0xdead_beef]);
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
