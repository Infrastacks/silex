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
    const TAKE: &str = "fn take(copy id:u8,inout dst:MutSlice[u8]@enclave,let u:cap Unsafe)->bool{tee_snp_take_vmpck(id,inout dst)}";
    #[test]
    fn signature() {
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        d.source(TAKE);
        d.run(
            &["check", "m.sx", "--freestanding", "--no-cache"],
            X86,
            None,
        );
    }
    fn object(src: &str) -> Vec<u8> {
        use silex_codegen_mlir::native_verify::*;
        let (p, mut ir) = lower(src);
        ir.functions[0].linkage = silex_ir::Linkage::ExportC;
        ir.functions[0].name = "silex_main".into();
        let ll = silex_codegen_mlir::emit_llvm_ir_with_mode(&ir, Some(X86), true).unwrap();
        let ml = silex_codegen_mlir::emit_mlir_with_mode(&ir, true);
        parity(&ll, &ml);
        let d = wasi::temp();
        fs::write(d.0.join("m.ll"), ll).unwrap();
        assert!(
            std::process::Command::new("clang")
                .current_dir(&d.0)
                .args([
                    "-target",
                    X86,
                    "-O2",
                    "-ffreestanding",
                    "-c",
                    "m.ll",
                    "-o",
                    "m.o"
                ])
                .status()
                .unwrap()
                .success()
        );
        let obj = fs::read(d.0.join("m.o")).unwrap();
        let expected = checked_expected(&p, &ir, &mut silex_diag::DiagBag::new()).unwrap();
        verify_native_object(&obj, X86, &expected).unwrap();
        let mut bare = expected_from_ir(&ir);
        bare.externs.insert(SNP_SECRETS.into());
        assert!(
            verify_native_object(&obj, X86, &bare)
                .unwrap_err()
                .contains("reserved")
        );
        obj
    }

    #[test]
    fn embedded_firewall() {
        use silex_diag::{DiagBag, ErrorCode, FileId};
        let mut d = DiagBag::new();
        let core = silex_parser::parse_module(
            FileId(0),
            "module core.extra fn f(){tee_snp_take_vmpck();}",
            &mut d,
        )
        .unwrap();
        let user = silex_parser::parse_module(FileId(1), "module user fn f(){}", &mut d).unwrap();
        silex_typeck::check_package_with_core(
            &[("user.sx".into(), user)],
            &[core],
            silex_typeck::BuildPolicy::default(),
            false,
            silex_ast::TargetLayout::from_triple(Some(X86)).unwrap(),
            &mut d,
        );
        assert!(
            d.items()
                .iter()
                .any(|e| e.code == ErrorCode::E0503_MANIFEST_CAP_DENIED)
        );
    }

    #[test]
    fn worker_effect() {
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        let take = "var key:[u8;32]@enclave=[0u8;32];tee_snp_take_vmpck(0u8,inout key[..]);";
        for body in [take, "helper(u);"] {
            d.source(&format!("fn helper(let u:cap Unsafe){{{take}}}
                fn worker(let u:cap Unsafe,copy id:u32,copy n:u32,let input:Slice[u8]@host,inout chunk:MutSlice[u8]@host){{{body}}}
                fn dispatch(let u:cap Unsafe,let input:Slice[u8],inout chunk:MutSlice[u8]){{tee_smp_run(u,input,inout chunk,worker);}}"));
            let msg = d.run(
                &[
                    "build",
                    "m.sx",
                    "--freestanding",
                    "--release",
                    "--emit=obj",
                    "--no-cache",
                ],
                X86,
                Some("E0604"),
            );
            assert!(msg.contains("worker effect"), "{msg}");
        }
        // Also exercise the public IR gate independently of source checking.
        let src=format!("{TAKE} fn helper(let u:cap Unsafe){{tee_vmgexit(2u64);}}
        fn worker(let u:cap Unsafe,copy id:u32,copy n:u32,let input:Slice[u8]@host,inout chunk:MutSlice[u8]@host){{helper(u);}}
        fn dispatch(let u:cap Unsafe,let input:Slice[u8],inout chunk:MutSlice[u8]){{tee_smp_run(u,input,inout chunk,worker);}}");
        let (_, ir) = lower(&src);
        silex_ir::verify_ir(&ir).unwrap();
        let request = ir
            .functions
            .iter()
            .flat_map(|f| &f.blocks)
            .flat_map(|b| &b.insts)
            .find(|i| matches!(i.kind, silex_ir::IrInst::TeeSnpTakeVmpck(..)))
            .unwrap();
        for name in ["worker", "helper"] {
            let mut bad = ir.clone();
            bad.functions
                .iter_mut()
                .find(|f| f.source_name == name)
                .unwrap()
                .blocks[0]
                .insts
                .push(request.clone());
            let msg = silex_ir::verify_ir(&bad).unwrap_err().join(" ");
            assert!(
                msg.contains("E0604") && msg.contains("worker effect"),
                "{msg}"
            );
        }
    }
    fn parity(ll: &str, ml: &str) {
        for (text, anchor, branch) in [
            (
                ll,
                r#"asm sideeffect "", "r"(ptr @__silex_snp_secrets)"#,
                "br i1",
            ),
            (
                ml,
                r#"llvm.inline_asm has_side_effects "", "r" %secrets"#,
                "scf.if",
            ),
        ] {
            let (_, body) = text.split_once(anchor).unwrap();
            let (guard, rest) = body.split_once(branch).unwrap();
            assert!(guard.contains("nowrap") && guard.contains("apart") && guard.contains("size"));
            assert!(!guard.contains("load volatile") && !guard.contains("store volatile"));
            assert_eq!(rest.matches("load volatile").count(), 6);
            // MLIR has separate invalid-header and empty-slot regions. LLVM shares the wipe block.
            assert_eq!(
                rest.matches("store volatile").count(),
                if text == ll { 12 } else { 16 }
            );
            let loads: Vec<_> = rest
                .lines()
                .filter(|l| l.contains("load volatile"))
                .collect();
            for (i, line) in loads.iter().enumerate() {
                let (ty, alignment) = if i < 2 { ("i32", 4) } else { ("i64", 8) };
                assert!(
                    line.contains(ty)
                        && (line.contains(&format!("align {alignment}"))
                            || line.contains(&format!("alignment = {alignment} :"))),
                    "{line}"
                );
            }
            let copy = rest.split_once("nonzero").unwrap().1;
            for offset in [0, 8, 16, 24] {
                let store = |part: &str, align: usize| {
                    copy.lines().any(|l| {
                        l.contains("store volatile")
                            && l.contains(part)
                            && (l.contains(&format!("align {align}"))
                                || l.contains(&format!("alignment = {align} :")))
                    })
                };
                assert!(store(&format!("w{offset},"), 1));
                assert!(store(&format!("s{offset} "), 8) || store(&format!("s{offset},"), 8));
            }
            assert!(rest.contains("~{memory}"));
        }
        // Verify exact MLIR constants, predicates, operand wiring, and yields (not just SSA names).
        for required in [
            "no = arith.constant 0 : i8",
            "yes = arith.constant 1 : i8",
            "last = arith.constant 3 : i8",
            "bytes = arith.constant 32 : i64",
            "page = arith.constant 4096 : i64",
            "size = arith.cmpi eq,",
            "nowrap = arith.cmpi uge,",
            "before = arith.cmpi ule,",
            "after = arith.cmpi uge,",
            "apart = arith.ori",
            "range = arith.andi",
            "safe = arith.andi",
            "validid = arith.cmpi ule,",
            "c2 = arith.constant 2 : i32",
            "c5 = arith.constant 5 : i32",
            "min = arith.cmpi uge,",
            "max = arith.cmpi ule,",
            "supported = arith.andi",
            "bit = arith.andi",
            "disabled = arith.cmpi eq,",
            "allowed = arith.andi",
            "valid = arith.andi",
            "yes : i8",
            "no : i8",
            "status : i8",
            "taken : i8",
        ] {
            assert!(ml.contains(required), "missing MLIR clause `{required}`:\n{ml}");
        }
        let probe = wasi::temp();
        std::fs::write(probe.0.join("m144.mlir"), ml).unwrap();
        for tool in [
            "mlir-opt",
            "mlir-opt-20",
            "mlir-opt-19",
            "mlir-opt-18",
            "/opt/homebrew/opt/llvm/bin/mlir-opt",
        ] {
            match std::process::Command::new(tool)
                .arg(probe.0.join("m144.mlir"))
                .output()
            {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => panic!("{tool}: {e}"),
                Ok(o) => {
                    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
                    break;
                }
            }
        }
        check_ssa(ml);
    }

    // Track definitions per SCF region. An if result becomes available only
    // after both branches have yielded, and a sibling cannot use branch locals.
    fn check_ssa(ml: &str) {
        use std::collections::BTreeSet;
        let mut scopes = vec![(BTreeSet::new(), None)];
        for line in ml.lines().map(str::trim) {
            let values = |line: &str| {
                line.split('%')
                    .skip(1)
                    .map(|v| {
                        v.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                            .next()
                            .unwrap()
                            .to_owned()
                    })
                    .collect::<Vec<_>>()
            };
            if line.starts_with("func.func ") {
                scopes[0].0.extend(values(line));
                continue;
            }
            if line == "} else {" {
                scopes.last_mut().unwrap().0.clear();
                continue;
            }
            if line == "}" {
                if scopes.len() > 1
                    && let Some(result) = scopes.pop().unwrap().1
                {
                    assert!(scopes.last_mut().unwrap().0.insert(result));
                }
                continue;
            }
            let (def, rhs) = if let Some((lhs, rhs)) = line.split_once(" = ")
                && lhs.starts_with('%')
            {
                (Some(lhs[1..].to_owned()), rhs)
            } else {
                (None, line)
            };
            for name in values(rhs) {
                assert!(
                    scopes.iter().any(|(defs, _)| defs.contains(&name)),
                    "undefined %{name} in {line}"
                );
            }
            if rhs.starts_with("scf.if ") {
                scopes.push((BTreeSet::new(), def));
            } else if let Some(name) = def {
                assert!(scopes.last_mut().unwrap().0.insert(name), "{line}");
            }
        }
        assert_eq!(scopes.len(), 1);
        for edge in [
            "lo = arith.ori ",
            "hi = arith.ori ",
            "bits = arith.ori ",
            "nonzero = arith.cmpi ne, ",
        ] {
            assert_eq!(ml.matches(edge).count(), 1);
        }
    }
    fn probe_bytes() -> Vec<u8> {
        use silex_codegen_mlir::boot_image::*;
        build(&[("take".into(), object(TAKE))], Format::IgvmSevSnp, 16384).unwrap()
    }
    const OFF: [usize; 4] = [
        SNP_SECRETS_OFF_VMPCK0,
        SNP_SECRETS_OFF_VMPCK1,
        SNP_SECRETS_OFF_VMPCK2,
        SNP_SECRETS_OFF_VMPCK3,
    ];
    type Page = [u8; SNP_SECRETS_PAGE_SIZE];
    fn page(version: u32, imi: u32) -> Page {
        let mut p = [0xa5; SNP_SECRETS_PAGE_SIZE];
        for (o, v) in [
            (SNP_SECRETS_OFF_VERSION, version),
            (SNP_SECRETS_OFF_IMI_EN, imi),
        ] {
            p[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        for o in OFF {
            for i in 0..SNP_VMPCK_LEN {
                p[o + i] = u8::try_from(o + i).unwrap();
            }
        }
        p
    }
    fn bytes<const N: usize>(m: &Guest, a: u64) -> [u8; N] {
        std::array::from_fn(|i| u8::try_from(m.load(a + i as u64, 1)).unwrap())
    }
    fn entry(image: &[u8], p: &Page) -> (Guest, u64, u64) {
        let mut m = Guest::with_secrets(image, p);
        let sec = m.secrets.unwrap();
        assert_eq!(m.run(), Stop::Main);
        let dst = m.r[4] - 513;
        (m, sec, dst)
    }
    fn invoke(mut m: Guest, id: u8, dst: u64, len: u64) -> Guest {
        m.r[7] = id.into();
        m.r[6] = dst;
        m.r[2] = len;
        m.writes.clear();
        m.reads.clear();
        assert_eq!(m.run(), Stop::Returned);
        m
    }
    fn canary(m: &mut Guest, dst: u64) {
        for i in 0..34 {
            m.store(dst - 1 + i, 1, 0xcc);
        }
    }
    #[test]
    fn take_once() {
        let image = probe_bytes();
        for version in SNP_SECRETS_VERSION_MIN..=SNP_SECRETS_VERSION_MAX {
            for (id, o) in OFF.into_iter().enumerate() {
                let mut p = page(version, 2);
                let (mut start, sec, dst) = entry(&image, &p);
                canary(&mut start, dst);
                let mut m = invoke(start.clone(), u8::try_from(id).unwrap(), dst, 32);
                assert_eq!(m.r[0] & 0xff, 1);
                assert_eq!(bytes::<32>(&m, dst), p[o..o + 32]);
                p[o..o + 32].fill(0);
                assert_eq!(bytes::<4096>(&m, sec), p);
                assert_eq!((m.load(dst - 1, 1), m.load(dst + 32, 1)), (0xcc, 0xcc));
                start.share_memory(&mut m);
                canary(&mut start, dst);
                let m = invoke(start, u8::try_from(id).unwrap(), dst, 32);
                assert_eq!(m.r[0] & 0xff, 0);
                assert_eq!(bytes::<32>(&m, dst), [0; 32]);
                assert_eq!(bytes::<4096>(&m, sec), p);
            }
        }
    }
    #[test]
    fn reject_output_before_access() {
        let p = page(2, 0);
        let (mut start, sec, dst) = entry(&probe_bytes(), &p);
        canary(&mut start, dst);
        for (out, len) in [
            (dst, 0),
            (dst, 31),
            (dst, 33),
            (sec - 31, 32),
            (sec, 32),
            (sec + 2048, 32),
            (sec + 4095, 32),
            (u64::MAX - 31, 32),
        ] {
            let m = invoke(start.clone(), 0, out, len);
            assert_eq!(m.r[0] & 0xff, 0);
            assert!(
                !m.reads
                    .iter()
                    .any(|&(a, n)| a < sec + P && a + n as u64 > sec)
            );
            assert!(!m.writes.iter().any(|&(a,n,_)|a<sec+P && a+n as u64>sec || a.wrapping_sub(out)<32));
            assert_eq!(bytes::<34>(&m, dst - 1), [0xcc; 34]);
            assert_eq!(bytes::<4096>(&m, sec), p);
        }
    }
    #[test]
    fn reject_and_scrub() {
        let image = probe_bytes();
        for (id, v, imi) in [
            (4, 2, 0),
            (255, 2, 0),
            (0, 0, 0),
            (0, 1, 0),
            (0, 6, 0),
            (0, u32::MAX, 0),
            (0, 2, 1),
            (0, 2, 3),
            (1, 2, 0),
        ] {
            let mut p = page(v, imi);
            if id == 1 {
                p[OFF[1]..OFF[1] + 32].fill(0);
            }
            let (mut start, sec, dst) = entry(&image, &p);
            canary(&mut start, dst);
            let m = invoke(start, id, dst, 32);
            assert_eq!(m.r[0] & 0xff, 0);
            assert_eq!(bytes::<32>(&m, dst), [0; 32]);
            assert_eq!((m.load(dst - 1, 1), m.load(dst + 32, 1)), (0xcc, 0xcc));
            assert_eq!(bytes::<4096>(&m, sec), p);
            assert!(
                !m.writes
                    .iter()
                    .any(|&(a, _, _)| (sec..sec + P).contains(&a))
            );
        }
    }

    #[test]
    fn authority_spaces_and_targets() {
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        for (src, code) in [
            (TAKE.replace(",let u:cap Unsafe", ""), "E0502"),
            (TAKE.replace("id:u8", "id:u8@enclave"), "E0401"),
            (TAKE.replace("id:u8", "id:u32"), "E0202"),
            (TAKE.replace("@enclave", "@host"), "E0401"),
            (TAKE.replace("@enclave", "@dma_shared"), "E0401"),
            (TAKE.replace("@enclave", "@gpu"), "E0401"),
            (TAKE.replace("@enclave", "@gpu_shared"), "E0401"),
            (
                "kernel fn k(inout dst:MutSlice[u8]@gpu){tee_snp_take_vmpck(0u8,inout dst);}"
                    .into(),
                "E0604",
            ),
        ] {
            d.source(&src);
            d.run(
                &["check", "m.sx", "--freestanding", "--no-cache"],
                X86,
                Some(code),
            );
        }
        d.source(TAKE);
        for (mode, target) in [
            ("--dev", X86),
            ("--release", "x86_64-unknown-linux-gnu"),
            ("--release", "riscv32imac-unknown-none-elf"),
            ("--release", "wasm32-wasip1"),
        ] {
            let mut args = vec!["build", "m.sx", mode, "--no-cache", "--emit=obj"];
            if target.ends_with("none-elf") {
                args.push("--freestanding");
            }
            d.run(&args, target, Some("E0604"));
        }
    }

    #[test]
    fn extraction_dirties_a_previously_wiped_slot() {
        use silex_ir::IrInst;
        let (_, mut ir) = lower(
            "fn take(let u:cap Unsafe){var key:[u8;32]@enclave=[0u8;32];tee_snp_take_vmpck(0u8,inout key[..]);}",
        );
        silex_ir::verify_ir(&ir).unwrap();
        let insts = &mut ir.functions[0]
            .blocks
            .iter_mut()
            .find(|b| {
                b.insts
                    .iter()
                    .any(|i| matches!(i.kind, IrInst::TeeSnpTakeVmpck(_)))
            })
            .unwrap()
            .insts;
        let take = insts
            .iter()
            .position(|i| matches!(i.kind, IrInst::TeeSnpTakeVmpck(_)))
            .unwrap();
        let end = insts
            .iter()
            .rposition(|i| matches!(i.kind, IrInst::VolatileZeroize { len: 32, .. }))
            .unwrap();
        assert!(end > take);
        let wipe = insts.remove(end);
        insts.insert(take, wipe);
        assert!(
            silex_ir::verify_ir(&ir)
                .unwrap_err()
                .join(" ")
                .contains("unwiped enclave slot")
        );
    }

    #[test]
    fn forged_spaces_and_reserved_symbol() {
        use silex_codegen_mlir::native_verify::*;
        use silex_ir::MemorySpace::*;
        let (p, ir) = lower(
            "fn take(copy id:u8,inout dst:MutSlice[u8]@enclave,let u:cap Unsafe){tee_snp_take_vmpck(id,inout dst);}",
        );
        silex_ir::verify_ir(&ir).unwrap();
        for i in 0..4 {
            for space in [Host, Enclave, DmaShared, Gpu] {
                if space == [Host, Enclave, Enclave, Host][i] {
                    continue;
                }
                let mut bad = ir.clone();
                let insts = &mut bad.functions[0].blocks[0].insts;
                let pos = insts
                    .iter()
                    .position(|x| matches!(x.kind, silex_ir::IrInst::TeeSnpTakeVmpck(_)))
                    .unwrap();
                let (defs, uses) = insts.split_at_mut(pos);
                let inst = &mut uses[0];
                let silex_ir::IrInst::TeeSnpTakeVmpck(args) = &mut inst.kind else {
                    unreachable!()
                };
                if i == 3 {
                    inst.outputs[0].space = space;
                } else {
                    let arg = &mut args[i];
                    // Give the forged operand a matching definition without an earlier
                    // enclave load that would itself trigger the downgrade check.
                    let def = defs.iter_mut().find(|x| x.outputs == [*arg]).unwrap();
                    def.kind = silex_ir::IrInst::Const(0);
                    def.outputs[0].space = space;
                    *arg = def.outputs[0];
                }
                let msg = silex_ir::verify_ir(&bad).unwrap_err().join(" ");
                assert!(
                    msg.contains("invalid GPU operation or memory space"),
                    "{i} {space:?} {msg}"
                );
            }
        }
        for linkage in [silex_ir::Linkage::ExternC, silex_ir::Linkage::ExportC] {
            let mut bad = ir.clone();
            let f = &mut bad.functions[0];
            f.source_name = SNP_SECRETS.into();
            f.name = SNP_SECRETS.into();
            f.linkage = linkage;
            if linkage == silex_ir::Linkage::ExternC {
                f.blocks.clear();
            }
            let mut diag = silex_diag::DiagBag::new();
            assert!(checked_expected(&p, &bad, &mut diag).is_none());
            assert!(
                diag.items().iter().any(|x| x.message.contains("reserved")),
                "{:?}",
                diag.items()
            );
        }
    }

    #[test]
    fn link_permissions_and_baselines() {
        check_baseline();
        check_private_images();
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        d.source(M134_BASELINE_SOURCE);
        let unused = image(&d, &SNP[..2]);
        let stub = |img: &[u8]| {
            let m = Guest::new(img);
            bytes::<1024>(&m, m.ip)
        };
        let check = |img: &[u8], writable: bool| {
            let m = Guest::new(img);
            let sec = m.secrets.unwrap();
            let private = (1 << 63) | (1 << SEV_SNP_CBIT_POS);
            assert_eq!(m.leaves[&sec], private | sec | if writable { 3 } else { 1 });
            assert_eq!(m.leaves[&(sec + P)], private | (sec + P) | 1);
            assert_eq!(m.translate(sec, true, false), writable.then_some(sec));
            assert_eq!(m.translate(sec + P, true, false), None);
            assert_eq!(m.translate(sec, false, true), None);
            assert_eq!(stub(img), stub(&unused));
        };
        check(&unused, false);
        check(&probe_bytes(), true);
        // Multi-vCPU + DMA + MMIO layout exercises dynamic page-table counts alongside Secrets RW.
        d.source("fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){let u=cap_unsafe(root);var key:[u8;32]@enclave=[0u8;32];let ok=tee_snp_take_vmpck(1u8,inout key[..]);if !ok{trap();}}");
        let windowed = image(
            &d,
            &[
                "--boot-format=igvm",
                "--boot-tee=sev-snp",
                "--boot-vcpus=2",
                "--boot-dma-shared=8192",
                "--boot-mmio=0xfeb00000:4096",
            ],
        );
        {
            let m = Guest::vp(
                &windowed,
                machine::snp::VpInfo {
                    status: 0,
                    rcx: 0,
                    rdx: 0,
                    count: 2,
                    index: 0,
                },
            );
            let sec = m.secrets.unwrap();
            let private = (1 << 63) | (1 << SEV_SNP_CBIT_POS);
            assert_eq!(m.leaves[&sec], private | sec | 3);
            assert_eq!(m.leaves[&(sec + P)], private | (sec + P) | 1);
            assert_eq!(m.translate(sec, true, false), Some(sec));
            assert_eq!(m.translate(sec + P, true, false), None);
        }
        for branch in ["true", "false"] {
            d.source(&format!("fn main(sink root:RootCap){{let u=cap_unsafe(root);var key:[u8;32]@enclave=[0u8;32];if {branch}{{tee_snp_take_vmpck(0u8,inout key[..]);}}}}"));
            check(&image(&d, &SNP[..2]), true);
            for format in ["pvh", "multiboot2", "igvm"] {
                let flag = format!("--boot-format={format}");
                let mut args = vec![
                    "build",
                    "m.sx",
                    "--release",
                    "--freestanding",
                    "--emit=exe",
                    "--no-cache",
                    &flag,
                ];
                if format == "igvm" {
                    args.push("--boot-tee=tdx");
                }
                let msg = d.run(&args, X86, Some("E0609_BOOT_IMAGE_LINK_FAILED"));
                assert!(
                    msg.contains("__silex_snp_secrets: undefined external symbol"),
                    "{msg}"
                );
            }
        }
    }

    #[test]
    fn extracted_key_opens_report() {
        let mut p = page(5, 0);
        p[OFF[2]..OFF[2] + 32].fill(7);
        let (start, _, dst) = entry(&probe_bytes(), &p);
        let m = invoke(start, 2, dst, 32);
        assert_eq!(m.r[0] & 0xff, 1);
        let key = bytes::<32>(&m, dst).map(|x| format!("{x}u8")).join(",");
        let d = wasi::temp();
        d.grant("\"Declassify\",\"Sandbox\"");
        d.source(&r"
import std.tee {SnpGuestChannel,snp_channel,snp_channel_init,snp_channel_seal_report_request,snp_channel_open_report_response,snp_channel_drop};
import std.crypto.aead {aes256_gcm_seal};
import std.crypto.hash {ct_is_zero_enclave};
fn main(sink root:RootCap)->i32{
let d=cap_declassify(root);
var ch:SnpGuestChannel@enclave=snp_channel();
var key:[u8;32]@enclave=[EXTRACTED];
let data=[8u8;64];
var page=[0u8;4096];
if !snp_channel_init(inout ch,inout key[..],2u8,1u32,d) || !ct_is_zero_enclave(key[..],d){trap();}
if !snp_channel_seal_report_request(inout ch,data[..],0u32,inout page[..],d) || page[32]!=1u8 || page[52]!=5u8 || page[60]!=2u8{trap();}
let firmware:[u8;32]@enclave=[7u8;32];
var nonce=[0u8;12];nonce[0]=2u8;
var aad=[0u8;48];aad[0]=1u8;aad[1]=1u8;aad[2]=96u8;aad[4]=6u8;aad[5]=1u8;aad[6]=192u8;aad[7]=4u8;aad[12]=2u8;
var plain=[0u8;1216];plain[4]=160u8;plain[5]=4u8;plain[32]=5u8;
for i in 0..64{plain[112+i]=data[i];}
var tag=[0u8;16];
secure_zero(inout page[..]);
if !aes256_gcm_seal(firmware[..],nonce[..],aad[..],plain[..],inout page[96..1312],inout tag[..],d){trap();}
for i in 0..16{page[i]=tag[i];}
page[32]=2u8;
for i in 0..48{page[48+i]=aad[i];}
var report=[0u8;1184];
let ok=snp_channel_open_report_response(inout ch,page[..],inout report[..],d);
snp_channel_drop(sink ch);
if ok && ct_eq_bytes(report[..],plain[32..])==1u8{0i32}else{1i32}
}".replace("EXTRACTED",&key));
        for mode in ["--dev", "--release"] {
            d.run(
                &["build", "m.sx", mode, "--emit=exe", "--no-cache"],
                "",
                None,
            );
            assert!(
                std::process::Command::new(d.0.join("m"))
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
}
