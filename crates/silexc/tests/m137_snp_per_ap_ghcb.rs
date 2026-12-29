#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
#[allow(dead_code)]
mod fixtures {
    use super::{machine, sha256, tee_abi_ref, wasi};
    include!("common/snp_mmio.rs");

    use machine::snp::VpInfo;
    use std::fmt::Write;
    const BASE: u64 = 0x10_0000;
    fn source(dma: bool) -> String {
        let mut ops = String::new();
        for bits in [8, 16, 32, 64] {
            write!(
                ops,
                "let r{bits}=mmio_region(0xfeb00000u64,4096u64,ReadWrite,u{bits});
        tee_snp_mmio_read_u{bits}(r{bits},0usize,inout dst);
        tee_snp_mmio_write_u{bits}(r{bits},0usize,171u{bits},inout dst);"
            )
            .unwrap();
        }
        let args = if dma {
            ",inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64"
        } else {
            ""
        };
        format!("fn worker(let u:cap Unsafe,copy id:u32,copy n:u32,let input:Slice[u8]@host,inout chunk:MutSlice[u8]@host){{
    var words=[0u64;2];let dst:MutSlice[u64]=words[..];{ops}}}
    fn main(sink root:RootCap{args}){{let u=cap_unsafe(root);let a=[1u8;2];var b=[0u8;64];let input:Slice[u8]=a[..];let out:MutSlice[u8]=b[..];tee_smp_run(u,input,inout out,worker);}}")
    }
    fn launch(n: u32, dma: bool) -> Vec<u8> {
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        d.source(&source(dma));
        let mut flags = if dma { SNP[..2].to_vec() } else { SNP.to_vec() };
        let count = format!("--boot-vcpus={n}");
        flags.push(&count);
        let windows: Vec<_> = (1u64..=8)
            .map(|i| format!("--boot-mmio={:#x}:262144", i << 39))
            .collect();
        if dma {
            flags.push("--boot-dma-shared=2097152");
            flags.extend(windows.iter().map(String::as_str));
        }
        image(&d, &flags)
    }
    fn vp(bytes: &[u8], count: u32, index: u32) -> Guest {
        Guest::vp(
            bytes,
            VpInfo {
                index,
                count,
                status: 0,
                rcx: 48,
                rdx: 1 << 28,
            },
        )
    }

    #[test]
    fn single_cpu_without_dispatch() {
        check_all_widths();
        check_negotiation_fails_closed();
    }

    #[test]
    fn dispatch_mmio() {
        for n in [2, 4, 64] {
            let bytes = launch(n, false);
            let mut bsp = vp(&bytes, n, 0);
            let mut aps: Vec<_> = (1..n).map(|i| vp(&bytes, n, i)).collect();
            assert_eq!(bsp.run(), Stop::Main);
            let base = bsp.registered.unwrap();
            let state = bsp.claims[0].target;
            let count = u64::from(n);
            for i in 0..count {
                let page = base + 2 * i * P;
                let v = &bytes[bytes.len() - usize::try_from(count - i).unwrap() * 4096..];
                let gs = bsp.idtr + 1024 + i * 32;
                assert_eq!(
                    &v[VMSA_OFF_GS_BASE..VMSA_OFF_GS_BASE + 8],
                    &gs.to_le_bytes()
                );
                assert_eq!(&v[VMSA_OFF_LDTR..VMSA_OFF_LDTR_END], &[0; 16]);
                assert_eq!(bsp.translate(gs, true, false), None);
                assert_eq!(bsp.translate(gs, false, true), None);
                assert_eq!(
                    [0, 8, 16, 24].map(|off| bsp.load(gs + off, 8)),
                    [i * 2 * P, (2 * count - 1) * P, i, count]
                );
                assert_eq!(bsp.leaves[&page], page | 3 | 1 << 63);
                for guard in [page - P, page + P] {
                    assert!(!bsp.leaves.contains_key(&guard));
                }
                assert_eq!(aps[0].rmp[&page], Rmp::UnvalidatedPrivate);
            }
            // Round-robin one instruction at a time on one physical memory and RMP.
            bsp.response = [0, 42, u64::MAX];
            for ap in &mut aps {
                ap.response = [7, 42, u64::MAX];
            }
            for _ in 0..5000 {
                if let Some(stop) = bsp.step() {
                    assert_eq!(stop, Stop::Returned);
                    break;
                }
                for ap in &mut aps {
                    ap.share_memory(&mut bsp);
                    assert_eq!(ap.step(), None);
                    ap.share_memory(&mut bsp);
                }
            }
            assert_eq!(bsp.load(state, 8), 1);
            assert_eq!(bsp.load(state + 8, 8), 1);
            for (index, cpu) in std::iter::once(&bsp).chain(&aps).enumerate() {
                let i = index as u64;
                let page = base + 2 * i * P;
                assert_eq!(cpu.gs, bsp.gs + 32 * i);
                assert_eq!(cpu.registered, Some(page));
                assert_eq!(bsp.rmp[&page], Rmp::Shared);
                assert!(cpu.pvalidates.is_empty());
                let mut requests = vec![2, 0x80, 2 << 52 | page | 0x14, page | 0x12];
                requests.extend([page; 8]);
                assert_eq!(cpu.requests, requests);
                requests.push(page);
                assert_eq!(cpu.msr_writes, requests);
                assert_eq!(cpu.calls.len(), 8);
                if i != 0 {
                    assert_eq!(cpu.worker_calls.len(), 1);
                    assert_eq!(bsp.load(state + 512 + 8 * i, 8), 1);
                }
                let mut stores = cpu
                    .writes
                    .iter()
                    .copied()
                    .filter(|(a, _, _)| (base - P..base + 2 * count * P).contains(a));
                for j in 0..512 {
                    assert_eq!(stores.next(), Some((page + 8 * j, 8, 0)));
                }
                let scrub = [
                    (page + 0x800, 8, 0),
                    (page + 0x3f0, 8, 0),
                    (page + 0x3f8, 8, 0),
                ];
                for (j, call) in cpu.calls.iter().enumerate() {
                    let write = j % 2 == 1;
                    let width = 1 << (j / 2);
                    let code = if write {
                        SVM_VMGEXIT_MMIO_WRITE
                    } else {
                        SVM_VMGEXIT_MMIO_READ
                    };
                    assert_eq!(
                        *call,
                        [
                            code,
                            DEVICE,
                            width,
                            page + 0x800,
                            if write { 171 } else { 0 }
                        ]
                    );
                    let mut expected = scrub.to_vec();
                    expected.extend([(page + 0xffa, 2, 2), (page + 0xffc, 4, 0)]);
                    if write {
                        expected.push((page + 0x800, 8, 171));
                    }
                    expected.extend([
                        (page + 0x390, 8, code),
                        (page + 0x398, 8, DEVICE),
                        (page + 0x3a0, 8, width),
                        (page + 0x3a8, 8, page + 0x800),
                        (page + 0x3fe, 1, 60),
                    ]);
                    expected.extend(scrub);
                    for store in expected {
                        assert_eq!(stores.next(), Some(store));
                    }
                }
                assert_eq!(stores.next(), None);
                let publications: Vec<_> =
                    cpu.writes.windows(5).filter(|w| w[..3] == scrub).collect();
                assert_eq!(publications.len(), 16);
                for (j, w) in publications.iter().skip(1).step_by(2).enumerate() {
                    let out = w[3].0;
                    let value = if i != 0 {
                        42
                    } else if j % 2 == 1 {
                        0
                    } else {
                        u64::MAX >> (64 - 8 * (1 << (j / 2)))
                    };
                    assert_eq!(&w[3..], &[(out, 8, cpu.response[0]), (out + 8, 8, value)]);
                }
            }
            assert_eq!(bsp.run(), Stop::Park);
            assert_eq!(bsp.load(state + 8, 8), u64::MAX);
        }
    }

    #[test]
    fn failed_ap_cannot_complete() {
        let bytes = launch(2, false);
        let mut bsp = vp(&bytes, 2, 0);
        let mut wrong = bsp.clone();
        wrong.gs += 32;
        assert_eq!(wrong.run(), Stop::Park);
        assert_eq!(wrong.requests, [GHCB_TERM_DUP_BSP]);
        assert!(wrong.writes.is_empty());
        assert_eq!(bsp.run(), Stop::Main);
        let state = bsp.claims[0].target;
        for _ in 0..1500 {
            assert_eq!(bsp.step(), None);
        }
        assert_eq!(bsp.calls.len(), 8);
        for fault in 0..4 {
            let mut host = bsp.clone();
            let mut ap = vp(&bytes, 2, 1);
            ap.share_memory(&mut host);
            match fault {
                0 => ap.info = 0,
                1 => ap.features = 0x81,
                2 => ap.psc_replies.push_back(0x1015),
                _ => ap.echo_xor = 1 << 32,
            }
            assert_eq!(ap.run(), Stop::Park);
            assert_eq!(ap.msr, GHCB_TERM_BOOT_NEG);
            assert_eq!(ap.load(ap.ip - 1, 3), 0x00fe_ebfa);
            let ip = ap.ip;
            for _ in 0..8 {
                assert_eq!(ap.step(), Some(Stop::Park));
                assert_eq!(ap.ip, ip);
            }
            assert!(ap.worker_calls.is_empty() && ap.calls.is_empty());
            assert_eq!(ap.writes.len(), if fault == 3 { 513 } else { 1 });
            assert!(
                ap.writes
                    .iter()
                    .all(|(a, _, _)| !(state..state + P).contains(a))
            );
            ap.share_memory(&mut host);
            for _ in 0..1000 {
                assert_eq!(host.step(), None);
            }
            assert_eq!(host.load(state + 520, 8), 0);
            assert_eq!(host.load(state, 8), 3);
            assert_eq!(host.load(state + 8, 8), 1);
        }
    }

    #[test]
    fn entire_envelope_is_reserved() {
        for bits in [8, 16, 32, 64] {
            let bytes = probe_image(bits, false, |ir| ir, 4);
            let mut entry = vp(&bytes, 4, 0);
            assert_eq!(entry.run(), Stop::Main);
            let g = entry.registered.unwrap();
            let (lo, hi) = (g - P, g + 8 * P);
            let out = entry.r[4] - 512;
            let region = out - 128;
            let width = u64::from(bits / 8);
            let invoke = |ptr, len, addr| {
                let mut m = entry.clone();
                for (j, v) in [addr, P, 3, 15].into_iter().enumerate() {
                    m.store(region + 8 * j as u64, 8, v);
                }
                m.writes.clear();
                m.requests.clear();
                m.msr_writes.clear();
                m.r[7] = region;
                m.r[6] = 0;
                m.r[2] = ptr;
                m.r[1] = len;
                assert_eq!(m.run(), Stop::Returned);
                m
            };
            let reject = |m: Guest, clear: bool| {
                assert_eq!(m.r[0], u64::MAX);
                assert!(m.requests.is_empty() && m.msr_writes.is_empty() && m.calls.is_empty());
                let frame = entry.r[4] - 64..entry.r[4];
                let stores: Vec<_> = m
                    .writes
                    .into_iter()
                    .filter(|(a, _, _)| !frame.contains(a))
                    .collect();
                if clear {
                    assert_eq!(stores, [(out, 8, 0), (out + 8, 8, 0)]);
                } else {
                    assert!(stores.is_empty());
                }
            };
            for ptr in [
                lo - 8,
                lo,
                g - 8,
                g,
                hi - 2 * P,
                hi - 8,
                u64::MAX - 15,
                u64::MAX - 7,
            ] {
                for len in [1, 2] {
                    reject(invoke(ptr, len, DEVICE), false);
                }
            }
            for start in (lo..hi).step_by(4096) {
                for addr in [start, start + P - width] {
                    reject(invoke(out, 2, addr), true);
                }
            }
            for addr in [lo - width, hi] {
                let m = invoke(out, 2, addr);
                assert_eq!(m.r[0], 0);
                assert_eq!(m.requests, [g]);
            }
        }
    }

    #[test]
    fn combined_budget() {
        let bytes = launch(64, true);
        let mut bsp = vp(&bytes, 64, 0);
        let tables = (bsp.idtr - (bsp.cr3 & !(1 << 51))) / P;
        let end = bsp.idtr + 3 * P;
        let stub = (0..1024)
            .rev()
            .find(|&i| bsp.load(BASE + i, 1) != 0)
            .unwrap()
            + 1;
        eprintln!(
            "64 vCPUs: stub={stub} tables={tables} end={end:#x} RAM={}",
            end - BASE
        );
        assert_eq!(stub, 761);
        assert!(stub <= 1024 && tables <= 64 && end < 16 * 1024 * 1024);
        assert_eq!(bsp.run(), Stop::Main);
        let g = bsp.registered.unwrap();
        assert_eq!(bsp.msr, g);
        assert_eq!(bsp.r[7], g + 129 * P);
        assert_eq!(bsp.r[6], 512 * P);
        assert_eq!(bsp.requests.len(), 516);
    }

    #[test]
    fn optimized_descriptor_loads() {
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        d.source(&source(false));
        d.run(
            &[
                "build",
                "m.sx",
                "--freestanding",
                "--release",
                "--emit=obj,llvm-ir,mlir",
                "--no-cache",
            ],
            X86,
            None,
        );
        let asm = std::process::Command::new("objdump")
            .arg("-dr")
            .arg(d.0.join("m.o"))
            .output()
            .unwrap();
        assert!(asm.status.success());
        let text = String::from_utf8(asm.stdout).unwrap();
        for off in [0, 8] {
            assert!(text.lines().any(|line| gs_load(line, off)), "{text}");
        }
        let ml = fs::read_to_string(d.0.join("m.mlir")).unwrap();
        for pat in [
            "llvm.mlir.zero : !llvm.ptr<256>",
            "eight : i64 to !llvm.ptr<256>",
            "offp {alignment = 8 : i64} : !llvm.ptr<256> -> i64",
            "spanp {alignment = 8 : i64} : !llvm.ptr<256> -> i64",
            "off] : (!llvm.ptr, i64) -> !llvm.ptr, i8",
        ] {
            assert_eq!(ml.matches(pat).count(), 8, "{pat}");
        }
        for tool in [
            "mlir-opt",
            "mlir-opt-18",
            "/opt/homebrew/opt/llvm/bin/mlir-opt",
        ] {
            match std::process::Command::new(tool)
                .arg(d.0.join("m.mlir"))
                .output()
            {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => panic!("{tool}: {e}"),
                Ok(out) => {
                    assert!(
                        out.status.success(),
                        "{}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                    break;
                }
            }
        }
    }

    // GNU objdump infers operand size from the destination. LLVM prints a suffix.
    fn gs_load(line: &str, off: u64) -> bool {
        let Some((prefix, operands)) = line.split_once("%gs:") else {
            return false;
        };
        let Some((disp, reg)) = operands.split_once(',') else {
            return false;
        };
        matches!(prefix.split_whitespace().last(), Some("mov" | "movq"))
            && (disp == off.to_string() || disp == format!("{off:#x}"))
            && matches!(
                reg.trim(),
                "%rax"
                    | "%rbx"
                    | "%rcx"
                    | "%rdx"
                    | "%rsi"
                    | "%rdi"
                    | "%rbp"
                    | "%rsp"
                    | "%r8"
                    | "%r9"
                    | "%r10"
                    | "%r11"
                    | "%r12"
                    | "%r13"
                    | "%r14"
                    | "%r15"
            )
    }
    #[test]
    fn disassembler_syntax() {
        assert!(gs_load("mov %gs:0x0,%r9", 0));
        assert!(gs_load("movq %gs:8, %rax", 8));
        assert!(!gs_load("mov %gs:0x80,%r9", 8));
        assert!(!gs_load("mov %gs:0x8,%r9d", 8));
        assert!(!gs_load("addq %gs:8, %rax", 8));
    }

    #[test]
    fn frozen_non_ghcb_images() {
        check_baseline();
        let d = wasi::temp();
        d.source(M134_BASELINE_SOURCE);
        for (tee, n, len, hash) in [
            (
                "sev-snp",
                2,
                M134_BASELINE_SNP_V2_LEN,
                M134_BASELINE_SNP_V2_SHA256,
            ),
            (
                "sev-snp",
                64,
                M134_BASELINE_SNP_V64_LEN,
                M134_BASELINE_SNP_V64_SHA256,
            ),
            (
                "tdx",
                2,
                M134_BASELINE_TDX_V2_LEN,
                M134_BASELINE_TDX_V2_SHA256,
            ),
            (
                "tdx",
                64,
                M134_BASELINE_TDX_V64_LEN,
                M134_BASELINE_TDX_V64_SHA256,
            ),
        ] {
            let bytes = image(
                &d,
                &[
                    "--boot-format=igvm",
                    &format!("--boot-tee={tee}"),
                    &format!("--boot-vcpus={n}"),
                ],
            );
            assert_eq!(bytes.len(), len);
            assert_eq!(sha256::digest(bytes), hash);
        }
    }
}
