#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::fs;
const X86: &str = "x86_64-unknown-none-elf";
const SNP: &[&str] = &[
    "--boot-format=igvm",
    "--boot-tee=sev-snp",
    "--boot-mmio=0xfeb00000:4096",
];
fn image(d: &wasi::Temp, flags: &[&str]) -> Vec<u8> {
    let mut args = vec![
        "build",
        "m.sx",
        "--release",
        "--freestanding",
        "--emit=exe",
        "--no-cache",
    ];
    args.extend(flags);
    d.run(&args, X86, None);
    fs::read(d.0.join("m")).unwrap()
}
#[test]
fn baseline() {
    let d = wasi::temp();
    // M129 SNP shared windows without GHCB, from v2.14.0 (2f21684).
    d.source("fn main(sink root:RootCap){}");
    assert_eq!(
        sha256::digest(image(&d, SNP)),
        "b0568b1b6e1cfd859f2b0079505ffef94e126500d4a3cab0c11f7f8993d44068"
    );
    d.source("fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){}");
    let mut flags = SNP.to_vec();
    flags.push("--boot-dma-shared=8192");
    assert_eq!(
        sha256::digest(image(&d, &flags)),
        "bfc3d326acd316253e954015d2d58bfe2d0c2e74c7e661afb670cad6c6e86f14"
    );
}
#[test]
fn private_images() {
    legacy::baselines();
}
#[allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
use machine::{
    P,
    snp::{Guest, Rmp, Stop},
};
use tee_abi_ref::*;
#[allow(dead_code)]
mod legacy {
    use super::*;
    use machine::{Event::*, TAG, TOP, info, run};
    const START: u64 = TOP + P;
    const LEN: u64 = 4 * P;
    const MSR: u64 = MSR_AMD64_SEV_ES_GHCB as u64;
    const TEES: [&str; 2] = ["--boot-tee=sev-snp", "--boot-tee=tdx"];
    include!("common/igvm_guest.rs");
    pub fn baselines() {
        private_baselines();
    }
}
const DEVICE: u64 = 0xfeb0_0000;
fn main_src(bits: u32, write: bool, dma: bool) -> String {
    let extra = if dma {
        ",inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64"
    } else {
        ""
    };
    let (op, value) = if write {
        ("write", format!("171u{bits},"))
    } else {
        ("read", String::new())
    };
    format!(
        "fn main(sink root:RootCap{extra}){{
 let u=cap_unsafe(root);
 let r=mmio_region(0xfeb00000u64,4096u64,ReadWrite,u{bits});
 var words=[0u64;2];let dst:MutSlice[u64]=words[..];
 tee_vmgexit(2u64);
 tee_snp_mmio_{op}_u{bits}(r,0usize,{value}inout dst);}}"
    )
}
fn guest(bits: u32, write: bool, dma: bool) -> Guest {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    d.source(&main_src(bits, write, dma));
    let mut flags = SNP.to_vec();
    if dma {
        flags.push("--boot-dma-shared=8192");
    }
    Guest::new(&image(&d, &flags))
}
fn boot(m: &mut Guest, dma: bool) -> u64 {
    let launch = m.clone();
    assert_eq!(m.run(), Stop::Main);
    assert!(m.pvalidates.is_empty());
    let g = m.registered.unwrap();
    assert_eq!(launch.rmp[&g], Rmp::UnvalidatedPrivate);
    assert!(launch.clone().pvalidate_rescind(g));
    assert_eq!(launch.translate(g, true, false), None);
    assert_eq!(m.leaves[&g], g | 3 | (1 << 63));
    for a in [g - P, g + P] {
        assert!(!m.leaves.contains_key(&a));
    }
    assert_eq!(m.rmp[&g], Rmp::Shared);
    assert_eq!(m.translate(g, true, false), Some(g));
    assert_eq!(m.translate(g, false, true), None);
    assert_eq!(m.msr, g);
    let mut expected = vec![
        GHCB_MSR_SEV_INFO_REQ,
        GHCB_MSR_HV_FT_REQ,
        2 << 52 | g | GHCB_MSR_PSC_REQ,
        g | GHCB_MSR_REG_GPA_REQ,
    ];
    if dma {
        assert_eq!((m.r[7], m.r[6], m.r[2]), (g + 3 * P, 2 * P, g + 3 * P));
        for i in 3..5 {
            expected.push(2 << 52 | (g + i * P) | GHCB_MSR_PSC_REQ);
        }
    }
    assert_eq!(m.requests, expected);
    assert_eq!(m.writes.len(), 513);
    for i in 0..512 {
        assert_eq!(m.writes[i], (g + 8 * i as u64, 8, 0));
    }
    expected.push(g);
    assert_eq!(m.msr_writes, expected);
    m.msr_writes.clear();
    m.requests.clear();
    m.writes.clear();
    g
}
#[test]
fn all_widths() {
    for bits in [8, 16, 32, 64] {
        for write in [false, true] {
            for dma in [false, true] {
                let mut m = guest(bits, write, dma);
                m.info = if write {
                    GHCB_MSR_SEV_INFO_POS_V2_2_CBIT51
                } else {
                    GHCB_MSR_SEV_INFO_POS_V1_2_CBIT51
                };
                let g = boot(&mut m, dma);
                for status in [0, 0x0001_0000_0001] {
                    let mut m = m.clone();
                    let raw = 0xfedc_ba98_7654_3210;
                    m.response = [status, 0x0001_2345_6789, raw];
                    assert_eq!(m.run(), Stop::Returned);
                    assert_eq!(m.requests, [2, g]);
                    assert_eq!(m.msr_writes, [2, g]);
                    let code = if write {
                        SVM_VMGEXIT_MMIO_WRITE
                    } else {
                        SVM_VMGEXIT_MMIO_READ
                    };
                    assert_eq!(
                        m.calls,
                        [[
                            code,
                            DEVICE,
                            u64::from(bits / 8),
                            g + GHCB_OFF_SHARED_BUFFER as u64,
                            if write { 171 } else { 0 }
                        ]]
                    );
                    // Check the entire guest store sequence independently of host
                    // mutations. Both scrubs must precede publication to the caller.
                    let buffer = g + GHCB_OFF_SHARED_BUFFER as u64;
                    let bitmap = g + GHCB_OFF_VALID_BITMAP as u64;
                    let scrub = [(buffer, 8, 0), (bitmap, 8, 0), (bitmap + 8, 8, 0)];
                    let mut stores = scrub.to_vec();
                    stores.extend([
                        (g + GHCB_OFF_PROTOCOL_VERSION as u64, 2, 2),
                        (g + GHCB_OFF_USAGE as u64, 4, 0),
                    ]);
                    if write {
                        stores.push((buffer, 8, 171));
                    }
                    stores.extend([
                        (g + GHCB_OFF_SW_EXIT_CODE as u64, 8, code),
                        (g + GHCB_OFF_SW_EXIT_INFO_1 as u64, 8, DEVICE),
                        (g + GHCB_OFF_SW_EXIT_INFO_2 as u64, 8, u64::from(bits / 8)),
                        (g + GHCB_OFF_SW_SCRATCH as u64, 8, buffer),
                        (
                            g + GHCB_OFF_VALID_BITMAP_BYTE14 as u64,
                            1,
                            u64::from(GHCB_VALID_BITMAP_MMIO_BYTE14),
                        ),
                    ]);
                    stores.extend(scrub);
                    assert_eq!(&m.writes[2..m.writes.len() - 2], stores);
                    let second = if status != 0 {
                        m.response[1]
                    } else if write {
                        0
                    } else {
                        raw & (u64::MAX >> (64 - bits))
                    };
                    let out = m
                        .writes
                        .iter()
                        .filter(|(a, _, _)| *a < g)
                        .copied()
                        .collect::<Vec<_>>();
                    assert_eq!(out.len(), 4);
                    let base = out[0].0;
                    assert_eq!(&out[2..], &[(base, 8, status), (base + 8, 8, second)]);
                    let mut reads = vec![(g + 0x398, 8), (g + 0x3a0, 8)];
                    if !write && status == 0 {
                        reads.push((g + 0x800, 8));
                    }
                    assert_eq!(m.reads, reads);
                    for off in [0x800, 0x3f0, 0x3f8] {
                        assert_eq!(m.load(g + off, 8), 0);
                    }
                    assert_eq!(m.run(), Stop::Park);
                    assert_eq!(m.msr, GHCB_MSR_TERM_REQ);
                }
            }
        }
    }
}
#[test]
fn negotiation_fails_closed() {
    let launch = guest(32, false, false);
    for (info, features, psc, echo) in [
        (0x0002_0001_3300_0002, 0x1081, 0x15, 0),
        (0x0003_0003_3300_0001, 0x1081, 0x15, 0),
        (0x0001_0001_3300_0001, 0x1081, 0x15, 0),
        (0x0002_0001_3200_0001, 0x1081, 0x15, 0),
        (launch.info, 0x81, 0x15, 0),
        (launch.info, 0x1082, 0x15, 0),
        (launch.info, 0x1081, 0x1015, 0),
        (launch.info, 0x1081, 0x0001_0000_0015, 0),
        (launch.info, 0x1081, 0x15, P),
        (launch.info, 0x1081, 0x15, 1 << 32),
        (launch.info, 0x1081, 0x15, 1),
    ] {
        let mut m = launch.clone();
        m.info = info;
        m.features = features;
        m.psc_replies.push_back(psc);
        m.echo_xor = echo;
        assert_eq!(m.run(), Stop::Park);
        assert!(m.pvalidates.is_empty());
        assert_eq!(m.msr, GHCB_TERM_BOOT_NEG);
        assert_eq!(m.writes.len(), if echo == 0 { 0 } else { 512 });
    }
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

const PROBE: &str = "fn probe(let r:MmioRegion,copy off:usize,inout dst:MutSlice[u64]@host,let u:cap Unsafe)->u64{tee_snp_mmio_read_u32(r,off,inout dst)}";

fn both_ops() -> String {
    format!(
        "{PROBE} fn send(let r:MmioRegion,copy off:usize,inout dst:MutSlice[u64]@host,let u:cap Unsafe)->u64{{tee_snp_mmio_write_u32(r,off,42u32,inout dst)}}"
    )
}

fn lower(src: &str) -> (silex_typeck::TypedProgram, silex_ir::IrProgram) {
    let mut diag = silex_diag::DiagBag::new();
    let module =
        silex_parser::parse_module(silex_diag::FileId(0), &format!("module m {src}"), &mut diag)
            .unwrap();
    let mut policy = silex_typeck::BuildPolicy::default();
    policy.capabilities.insert(silex_ast::CapKind::Unsafe);
    let layout = silex_ast::TargetLayout::from_triple(Some(X86)).unwrap();
    let p = silex_typeck::check_package_with_core(
        &[("m.sx".into(), module)],
        &[],
        policy,
        false,
        layout,
        &mut diag,
    )
    .unwrap()
    .remove(0);
    let ir = silex_ir::lower_program(&p, &mut diag).unwrap();
    (p, ir)
}

#[test]
fn reject_hosted_ir() {
    use silex_codegen_mlir::native_verify::checked_expected;
    let (p, ir) = lower(&both_ops());
    let hosted = silex_ast::TargetLayout::from_triple(Some("x86_64-unknown-linux-gnu")).unwrap();
    silex_ir::verify_ir(&ir).unwrap();
    assert!(checked_expected(&p, &ir, &mut silex_diag::DiagBag::new()).is_some());
    for (source, layout) in [(true, true), (true, false), (false, true)] {
        let mut bad = ir.clone();
        if source {
            bad.source_triple = hosted.triple;
        }
        if layout {
            bad.target_layout = hosted;
        }
        let errors = silex_ir::verify_ir(&bad).unwrap_err();
        assert!(
            errors[0].starts_with("E0604_UNSUPPORTED_TARGET"),
            "{errors:?}"
        );
        assert!(checked_expected(&p, &bad, &mut silex_diag::DiagBag::new()).is_none());
    }
}

// Export after lowering to exercise the intrinsic with malformed slices.
// The normal C entry checks would reject them before the intrinsic executes.
fn probe() -> Guest {
    use silex_codegen_mlir::{boot_image::*, native_verify::*};
    let d = wasi::temp();
    let mut diag = silex_diag::DiagBag::new();
    let (p, mut ir) = lower(PROBE);
    ir.functions[0].linkage = silex_ir::Linkage::ExportC;
    ir.functions[0].name = "silex_main".into();
    let ll = silex_codegen_mlir::emit_llvm_ir_with_mode(&ir, Some(X86), true).unwrap();
    assert!(ll.contains("@__silex_snp_ghcb = external dso_local") && !ll.contains("rdmsr"));
    fs::write(d.0.join("probe.ll"), ll).unwrap();
    let output = std::process::Command::new("clang")
        .current_dir(&d.0)
        .args([
            "-target",
            X86,
            "-O2",
            "-ffreestanding",
            "-c",
            "probe.ll",
            "-o",
            "probe.o",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let obj = fs::read(d.0.join("probe.o")).unwrap();
    let expected = checked_expected(&p, &ir, &mut diag).unwrap();
    verify_native_object(&obj, X86, &expected).unwrap();
    let mut bare = expected_from_ir(&ir);
    assert!(
        verify_native_object(&obj, X86, &bare)
            .unwrap_err()
            .contains("reserved")
    );
    bare.externs.insert("__silex_snp_ghcb".into());
    for target in [X86, "x86_64-unknown-linux-gnu"] {
        assert!(
            verify_native_object(&obj, target, &bare)
                .unwrap_err()
                .contains("reserved")
        );
    }
    assert!(verify_native_object(&obj, "aarch64-unknown-linux-gnu", &expected).is_err());
    let mut w = Windows::default();
    w.push(DEVICE, P).unwrap();
    let image = build_with_windows(&[("probe".into(), obj)], Format::IgvmSevSnp, 16384, w).unwrap();
    let mut m = Guest::new(&image);
    boot(&mut m, false);
    m
}
#[test]
fn guards() {
    let entry = probe();
    let g = entry.registered.unwrap();
    let out = entry.r[4] - 512;
    for status in [0, 7] {
        let mut m = entry.clone();
        let r = out - 128;
        for (i, v) in [DEVICE, 4096, 3, 1].into_iter().enumerate() {
            m.store(r + 8 * i as u64, 8, v);
        }
        m.r[7] = r;
        m.r[6] = 4;
        m.r[2] = out;
        m.r[1] = 2;
        m.response = [status, 42, u64::MAX];
        assert_eq!(m.run(), Stop::Returned);
        assert_eq!(m.r[0], 0);
        assert_eq!(m.load(out, 8), status);
        assert_eq!(
            m.load(out + 8, 8),
            if status == 0 { 0xffff_ffff } else { 42 }
        );
        assert_eq!(m.calls[0][1], DEVICE + 4);
    }
    let invoke = |region: [u64; 4], off: u64, ptr: u64, len: u64, stop: Stop| {
        let mut m = entry.clone();
        let r = out - 128;
        for (i, v) in region.into_iter().enumerate() {
            m.store(r + 8 * i as u64, 8, v);
        }
        m.store(out, 8, 111);
        m.store(out + 8, 8, 222);
        m.writes.clear();
        m.r[7] = r;
        m.r[6] = off;
        m.r[2] = ptr;
        m.r[1] = len;
        assert_eq!(m.run(), stop);
        if stop == Stop::Returned {
            assert_eq!(m.r[0], u64::MAX);
        }
        assert!(m.requests.is_empty());
        assert!(m.msr_writes.is_empty());
        assert_eq!(m.msr, g);
        m.writes
    };
    let valid = [DEVICE, 4096, 3, 1];
    for (ptr, len) in [
        (g, 1),
        (g, 2),
        (g + P - 8, 1),
        (g - 8, 2),
        (g - 16, 3),
        (out, 1 << 61),
        (u64::MAX - 7, 2),
        (out, 0),
    ] {
        assert!(invoke(valid, 0, ptr, len, Stop::Returned).is_empty());
    }
    assert_eq!(invoke(valid, 0, out, 1, Stop::Returned), [(out, 8, 0)]);
    for a in [1 << 51, g, g + P - 4] {
        assert_eq!(
            invoke([a, 4096, 3, 1], 0, out, 2, Stop::Returned),
            [(out, 8, 0), (out + 8, 8, 0)]
        );
    }
    for (region, off) in [
        (valid, 1),
        (valid, 4096),
        ([DEVICE, 4096, 2, 1], 0),
        ([DEVICE, 4096, 3, 2], 0),
        ([0, 4096, 3, 1], 0),
        ([DEVICE + 1, 4096, 3, 1], 0),
        ([u64::MAX - 3, 8, 3, 1], 4),
        ([u64::MAX - 3, 8, 3, 1], 0),
    ] {
        assert!(invoke(region, off, out, 2, Stop::Trap).is_empty());
    }
}

#[test]
fn authority_and_targets() {
    let d = wasi::temp();
    let check = ["check", "m.sx", "--no-cache", "--freestanding"];
    d.source(PROBE);
    d.grant("");
    d.run(&check, X86, Some("E0503_MANIFEST_CAP_DENIED"));
    d.grant("\"Unsafe\"");
    d.source(&PROBE.replace(",let u:cap Unsafe", ""));
    d.run(&check, X86, Some("E0502_MISSING_CAP"));
    for space in ["enclave", "dma_shared", "gpu"] {
        d.source(&PROBE.replace("@host", &format!("@{space}")));
        d.run(&check, X86, Some("E0401_SPACE_MISMATCH"));
    }
    d.source(PROBE);
    for (target, mode, free) in [
        (X86, "--dev", true),
        (X86, "--release", false),
        ("x86_64-unknown-linux-gnu", "--release", false),
        ("aarch64-unknown-none-elf", "--release", true),
        ("wasm32-wasip1", "--release", false),
        ("riscv32imac-unknown-none-elf", "--release", true),
        ("thumbv7em-none-eabihf", "--release", true),
    ] {
        let mut args = vec!["build", "m.sx", "--no-cache", mode, "--emit=llvm-ir"];
        if free {
            args.push("--freestanding");
        }
        d.run(&args, target, Some("E0604_UNSUPPORTED_TARGET"));
    }
    d.run(
        &["test", "m.sx", "--no-cache", "--gpu=sim"],
        "",
        Some("E0604_UNSUPPORTED_TARGET"),
    );
}
#[test]
fn fail_closed_links() {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    for flags in [
        &SNP[..2],
        &["--boot-format=igvm", "--boot-tee=tdx", SNP[2]],
        &["--boot-format=pvh", SNP[2]],
        &["--boot-format=multiboot2", SNP[2]],
        &["--boot-format=igvm", SNP[1], "--boot-dma-shared=8192"],
    ] {
        d.source(&main_src(
            32,
            false,
            flags.last() == Some(&"--boot-dma-shared=8192"),
        ));
        let mut args = vec![
            "build",
            "m.sx",
            "--no-cache",
            "--release",
            "--freestanding",
            "--emit=exe",
        ];
        args.extend(flags);
        let msg = d.run(&args, X86, Some("E0609_BOOT_IMAGE_LINK_FAILED"));
        assert!(
            msg.contains("__silex_snp_ghcb: undefined external symbol"),
            "{msg}"
        );
    }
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
