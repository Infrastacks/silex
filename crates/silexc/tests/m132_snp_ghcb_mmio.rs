#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
#[allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
include!("common/snp_mmio.rs");

#[test]
fn baseline() {
    check_baseline();
}
#[test]
fn private_images() {
    check_private_images();
}
#[test]
fn all_widths() {
    check_all_widths();
}
#[test]
fn negotiation_fails_closed() {
    check_negotiation_fails_closed();
}
#[test]
fn reject_hosted_ir() {
    check_reject_hosted_ir();
}
#[test]
fn guards() {
    check_guards();
}
#[test]
fn authority_and_targets() {
    check_authority_and_targets();
}
#[test]
fn fail_closed_links() {
    check_fail_closed_links();
}
#[test]
fn dma_psc_failure_after_registration_is_fatal() {
    let mut m = guest(32, false, true);
    m.psc_replies = [GHCB_MSR_PSC_RESP, GHCB_MSR_PSC_RESP | (1 << 32)].into();
    assert_eq!(m.run(), Stop::Park);
    assert!(m.pvalidates.is_empty());
    let g = m.registered.unwrap();
    let dma = g + 3 * P;
    assert_eq!(m.rmp[&g], Rmp::Shared);
    assert_eq!(m.rmp[&dma], Rmp::UnvalidatedPrivate);
    assert_eq!(
        m.requests,
        [
            GHCB_MSR_SEV_INFO_REQ,
            GHCB_MSR_HV_FT_REQ,
            2 << 52 | g | GHCB_MSR_PSC_REQ,
            g | GHCB_MSR_REG_GPA_REQ,
            2 << 52 | dma | GHCB_MSR_PSC_REQ,
            GHCB_MSR_TERM_REQ,
        ]
    );
    assert_eq!(m.msr, GHCB_MSR_TERM_REQ);
}

#[test]
fn both_emitters() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    d.source(&both_ops());
    d.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--freestanding",
            "--no-cache",
            "--emit=llvm-ir,mlir",
        ],
        X86,
        None,
    );
    for ext in ["mlir", "ll"] {
        let text = fs::read_to_string(d.0.join(format!("m.{ext}"))).unwrap();
        for s in [
            "2147483649",
            "2147483650",
            "1022",
            "wrmsr; .byte 0xf3, 0x0f, 0x01, 0xd9",
            "__silex_snp_ghcb",
            "~{rax},~{rcx},~{rdx}",
            "~{memory}",
        ] {
            assert!(text.contains(s), "{ext} lacks {s}");
        }
        assert!(!text.contains("rdmsr"));
        if ext == "mlir" {
            let global = "  llvm.mlir.global external @__silex_snp_ghcb() {alignment = 4096 : i64, dso_local} : !llvm.array<4096 x i8>";
            assert!(text.lines().any(|line| line == global), "missing {global}");
            assert!(!text.contains("external dso_local @"));
            for pattern in [
                "arith.constant 2147483649 : i64",
                "arith.constant 2147483650 : i64",
                "page[1022]",
                "arith.constant 60 : i8",
            ] {
                assert!(text.contains(pattern), "{pattern}");
            }
            for tool in ["mlir-opt", "/opt/homebrew/opt/llvm/bin/mlir-opt"] {
                let result = std::process::Command::new(tool)
                    .arg(d.0.join("m.mlir"))
                    .output();
                match result {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => panic!("{tool}: {e}"),
                    Ok(out) => {
                        assert!(
                            out.status.success(),
                            "{tool}: {}",
                            String::from_utf8_lossy(&out.stderr)
                        );
                        break;
                    }
                }
            }
        } else {
            assert!(
                text.contains(
                    "@__silex_snp_ghcb = external dso_local global [4096 x i8], align 4096"
                )
            );
            assert_eq!(
                text.lines()
                    .filter(
                        |line| line.trim_start().starts_with("store volatile i8 60, ptr %")
                            && line.ends_with("p1022")
                    )
                    .count(),
                2
            );
        }
    }
}
