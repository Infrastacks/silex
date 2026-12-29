#![forbid(unsafe_code)]
//! Replay any lane with `SILEX_SIM_SEED` (decimal or hexadecimal).
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

struct Seed(u64);
impl Seed {
    fn new() -> Self {
        let seed = std::env::var("SILEX_SIM_SEED").map_or(0x511e_7214, |v| {
            let s = v.replace('_', "");
            s.strip_prefix("0x")
                .map_or_else(|| s.parse(), |h| u64::from_str_radix(h, 16))
                .expect("SILEX_SIM_SEED must be a decimal or hexadecimal u64")
        });
        eprintln!("SILEX_SIM_SEED={seed}");
        Self(seed)
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

mod strict {
    use super::{Seed, wasi};
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        process::Command,
        time::{Duration, Instant},
    };
    const GRANT: &str = r#""Fs[ReadOnly, Root(\"/\")]""#;
    include!("common/strict_read.rs");

    // The marker separates open from read. Report the entire destination,
    // including untouched sentinel bytes, independently of the exit status.
    const PROBE: &str = r#"
fn main(sink root:RootCap)->i32{
 let c:cap Fs[ReadOnly,Root("ROOT")]=cap_fs(root);
 let sync:cap Fs[ReadWrite,Root("ROOT/sync")]=cap_fs(root);
 let d=cap_declassify(root);
 let path=b"secret";
 let opened=fs_open(c,path[..],FS_OPEN_READ);
 var h=match sink opened{Ok(x)=>sink x,Err(_)=>return 101i32};
 let ready=b"ready";
 let signal=fs_open(sync,ready[..],FS_OPEN_CREATE|FS_OPEN_WRITE);
 match sink signal{Ok(x)=>{let _=fs_close(sink x);},Err(_)=>{let _=fs_close(sink h);return 102i32;}}
 let go=b"go";
 var waiting=true;
 while waiting {
    let gate=fs_open(sync,go[..],FS_OPEN_READ);
    match sink gate{Ok(x)=>{let _=fs_close(sink x);waiting=false;},Err(_)=>{}}
 }
 var a:[u8;8]@enclave=[165u8;8];
 let status=match fs_read_enclave_strict(inout h,inout a[..]){
    Ok(n)=>100i32+(n as i32),Err(e)=>e
 };
 let z=match fs_read_enclave_strict(inout h,inout a[0usize..0usize]){Ok(_)=>0i32,Err(e)=>e};
 let _=fs_close(sink h);
 var report=[0u8;9];
 for i in 0usize..8usize {report[i]=declassify(a[i],d);}
 report[8usize]=z as u8;
 let name=b"report";
 let opened_report=fs_open(sync,name[..],FS_OPEN_CREATE|FS_OPEN_WRITE);
 var output=match sink opened_report{Ok(x)=>sink x,Err(_)=>return 120i32};
 let _=fs_write(inout output,report[..]);
 let _=fs_close(sink output);
 status
}"#;
    fn files(seed: &mut Seed) {
        let d = wasi::temp();
        let root = d.0.canonicalize().unwrap();
        let root = root.to_str().unwrap();
        fs::create_dir(d.0.join("sync")).unwrap();
        d.grant(&format!(
            r#"{},{},"Declassify""#,
            GRANT.replace('/', root),
            wasi::RW.replace('/', &format!("{root}/sync"))
        ));
        d.source(&PROBE.replace("ROOT", root));
        for backend in ["dev", "release"] {
            d.run(
                &[
                    "build",
                    "m.sx",
                    &format!("--{backend}"),
                    "--no-cache",
                    "--emit=exe",
                    "--out",
                    backend,
                ],
                "",
                None,
            );
            assert!(
                d.run(
                    &[
                        "verify",
                        &format!("{backend}/m"),
                        "--manifest",
                        "silex.toml",
                        "--json"
                    ],
                    "",
                    None
                )
                .contains(r#""verified":true"#)
            );
        }
        let trial = |data: &[u8], mode, after: Option<u32>, link: bool, error: i32| {
            let path = d.0.join("secret");
            let alias = d.0.join("alias");
            let ready = d.0.join("sync/ready");
            let go = d.0.join("sync/go");
            fs::write(&path, data).unwrap();
            let file = fs::File::open(&path).unwrap();
            if link {
                fs::hard_link(&path, &alias).unwrap();
            }
            let run = |backend: &str| {
                file.set_permissions(fs::Permissions::from_mode(mode))
                    .unwrap();
                let mut child = Command::new(d.0.join(backend).join("m"))
                    .current_dir(&d.0)
                    .spawn()
                    .unwrap();
                let start = Instant::now();
                while !ready.exists() {
                    assert_eq!(
                        child.try_wait().unwrap(),
                        None,
                        "open failed {backend} {mode:o}"
                    );
                    if start.elapsed() > Duration::from_secs(10) {
                        child.kill().unwrap();
                        child.wait().unwrap();
                        panic!("open timed out");
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                if let Some(new) = after {
                    file.set_permissions(fs::Permissions::from_mode(new))
                        .unwrap();
                }
                fs::write(&go, []).unwrap();
                let status = child.wait().unwrap();
                let report = d.0.join("sync/report");
                let bytes = fs::read(&report).unwrap();
                fs::remove_file(report).unwrap();
                for p in [&go, &ready] {
                    fs::remove_file(p).unwrap();
                }
                (status.code(), bytes)
            };
            let dev = run("dev");
            assert_eq!(dev, run("release"));
            let mut expected = vec![0; 9];
            expected[8] = if error == 0 {
                27
            } else {
                u8::try_from(error).unwrap()
            };
            if error == 0 {
                expected[..data.len()].copy_from_slice(data);
            }
            assert_eq!(
                dev,
                (
                    Some(if error == 0 {
                        100 + i32::try_from(data.len()).unwrap()
                    } else {
                        error
                    }),
                    expected
                ),
                "{mode:o} {after:?} {link} {data:?}"
            );
            fs::remove_file(path).unwrap();
            if link {
                fs::remove_file(alias).unwrap();
            }
        };
        let matrix = |bytes: &[u8]| {
            for mode in [0o600, 0o400] {
                trial(bytes, mode, None, false, 0);
            }
            for mode in [0o640, 0o604, 0o700] {
                trial(bytes, mode, None, false, 1);
            }
            trial(bytes, 0o600, None, true, 1);
            trial(bytes, 0o600, Some(0o640), false, 1);
            trial(&[], 0o600, None, false, 22);
            trial(&[bytes, &[0xff; 8]].concat(), 0o600, None, false, 27);
        };
        matrix(b"abc");
        trial(&[0xff; 8], 0o400, None, false, 0);
        for _ in 0..4 {
            let bytes = seed.next().to_le_bytes();
            matrix(&bytes[..=(seed.next() % 8) as usize]);
        }
    }
    #[test]
    fn enclave_reads() {
        let mut seed = Seed::new();
        dirty_slot();
        let runtime = silex_codegen_mlir::FS_RUNTIME;
        let src = fault_source(runtime);
        let good = run_faults(&src);
        assert!(good.status.success(), "{good:?}");
        let wipe = "wipe_enclave_bytes(buf, len);";
        let (before, body) = runtime
            .split_once("int __silex_fs_read_enclave_strict(")
            .unwrap();
        assert_eq!(body.matches(wipe).count(), 1);
        let bad = format!(
            "{before}int __silex_fs_read_enclave_strict({}",
            body.replacen(wipe, "", 1)
        );
        let mutant = run_faults(&fault_source(&bad));
        assert!(
            !mutant.status.success()
                && String::from_utf8_lossy(&mutant.stderr).contains("dst[i]==0"),
            "{mutant:?}"
        );
        let seeded = run_faults(&format!("#define TRIAL_SEED {}ULL\n{src}", seed.0));
        assert!(seeded.status.success(), "{seeded:?}");
        files(&mut seed);
    }
}

mod guest {
    use super::{Seed, machine, sha256, wasi};
    use machine::{Event::*, P, TAG, TOP, info, run};
    use std::{
        collections::{BTreeMap, BTreeSet},
        fs,
        panic::catch_unwind,
    };
    const BASE: u64 = 0x10_0000;
    const START: u64 = TOP + P;
    const MSR: u64 = 0xc001_0130;
    const X86: &str = "x86_64-unknown-none-elf";
    const TEES: [&str; 2] = ["--boot-tee=sev-snp", "--boot-tee=tdx"];
    const C: u64 = 1 << 51;
    const NX: u64 = 1 << 63;
    const BFV: u64 = 0xffff_f000;
    const SHARED: u64 = 1 << 47;
    include!("common/igvm_walk.rs");
    include!("common/igvm_guest.rs");

    fn mutation(stub: &[u8], tdx: bool, len: u64) {
        assert!(
            catch_unwind(|| run(&[0x90], None, |_, _| unreachable!())).is_err(),
            "decoder must reject unexpected NOP"
        );
        let mut bad = stub.to_vec();
        if tdx {
            // Zeroing the JNE displacement after TEST R11D,0xfff disables the
            // alignment rejection branch without introducing new opcodes.
            let test = [0x41, 0xf7, 0xc3, 0xff, 15, 0, 0, 15, 0x85];
            let at = bad.windows(test.len()).position(|w| w == test).unwrap() + 7;
            bad[at + 2..at + 6].fill(0);
            run(&bad, None, |_, _| unreachable!());
            let check = |code: &[u8]| {
                let mut calls = 0;
                run(code, Some(0), |event, r| match event {
                    Info => info(r),
                    Map => {
                        calls += 1;
                        r[0] = 0;
                        r[10] = 1;
                        r[11] = TAG | (START + 1);
                    }
                    Fatal | Park => (),
                    _ => panic!("unexpected {event:?}"),
                });
                assert_eq!(calls, 1, "misaligned retry");
            };
            check(stub);
            let err = catch_unwind(|| check(&bad)).unwrap_err();
            assert!(
                err.downcast_ref::<String>()
                    .unwrap()
                    .contains("misaligned retry")
            );
        } else {
            let op = [0x81, 0xca, 0, 0, 0x20, 0];
            let at = bad.windows(op.len()).position(|w| w == op).unwrap();
            bad[at + 2..at + 6].copy_from_slice(&(1u32 << 20).to_le_bytes());
            run(&bad, None, |_, _| unreachable!());
            psc(stub, 0x15, len);
            let err = catch_unwind(|| psc(&bad, 0x15, len)).unwrap_err();
            // The failed comparison must show the private page operation in EDX.
            assert!(
                err.downcast_ref::<String>()
                    .unwrap()
                    .contains(&format!(", {})", 1 << 20)),
                "unexpected failure"
            );
        }
    }

    fn image(tee: &str, dma: u64, regions: &[(u64, u64)], control: bool) {
        let dir = wasi::temp();
        let mut flags = vec!["--boot-format=igvm".to_owned(), tee.to_owned()];
        if dma != 0 {
            dir.source(
                "fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){}",
            );
            flags.push(format!("--boot-dma-shared={dma}"));
        } else {
            dir.source("fn main(sink root:RootCap){}");
        }
        for (base, len) in regions {
            flags.push(format!("--boot-mmio={base:#x}:{len}"));
        }
        let bytes = build(
            &dir,
            "m.sx",
            &flags.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        inspect(&bytes, tee, dma, regions);
        let tdx = tee == TEES[1];
        let (pages, vp) = parse(&bytes, tdx);
        let code = pages[&BASE].unwrap();
        let (_, _, default) = entry(code, vp, dma);
        let special = default + if tdx { 26 } else { 20 };
        let end = special + if tdx { 33 } else { 21 };
        assert!(end <= 1024 && code[end..1024].iter().all(|&b| b == 0));
        let stub = &code[..end];
        // The decoder accepts no HLT opcode (immediates can contain f4).
        run(stub, None, |_, _| unreachable!());
        fault(stub, default, tdx, false);
        fault(stub, special, tdx, true);
        if tdx {
            check_info(stub);
        }
        if dma == 0 {
            let mut events = vec![];
            run(stub, Some(0), |e, r| {
                if e == Info {
                    info(r);
                }
                events.push(e);
            });
            assert_eq!(events, if tdx { vec![Info, Main] } else { vec![Main] });
        } else {
            if tdx {
                map_cases(stub, dma);
            } else {
                for response in [0x15, 0x16, 0x1015, 1 << 32 | 0x15, 1 << 63 | 0x15] {
                    psc(stub, response, dma);
                }
            }
            if control {
                mutation(stub, tdx, dma);
            }
        }
    }
    #[test]
    fn conversion() {
        let mut seed = Seed::new();
        private_baselines();
        let matrix = |dma, mmio: &[(u64, u64)], control| {
            for tee in TEES {
                image(tee, dma, &[], control);
                image(tee, 0, mmio, false);
                image(tee, dma, mmio, false);
            }
        };
        matrix(4 * P, &[(0xfeb0_0000, P)], true);
        for _ in 0..2 {
            let base = 0x100_0000 + (seed.next() % 1024) * (2 << 20);
            matrix(
                (5 + seed.next() % 508) * P,
                &[(base, (1 + seed.next() % 64) * P), (base + (2 << 20), P)],
                false,
            );
        }
    }
}

mod mmio {
    use super::{Seed, wasi};
    include!("common/tdx_mmio.rs");

    fn clobber_control(llvm: &str, write: bool, constraints: &str) {
        let verify = |ir: &str| {
            let call = ir
                .lines()
                .find(|line| {
                    line.contains("asm sideeffect") && line.contains("0x66, 0x0f, 0x01, 0xcc")
                })
                .unwrap();
            assert!(
                call.contains(&format!(
                    "\"{constraints}~{{dirflag}},~{{fpsr}},~{{flags}},~{{memory}}\""
                )),
                "missing exposed register"
            );
        };
        verify(llvm);
        let drop = if write { "={r15}," } else { "={r14}," };
        let mutant = llvm.replacen(constraints, &constraints.replace(drop, ""), 1);
        assert_ne!(mutant, llvm);
        let err = std::panic::catch_unwind(|| verify(&mutant)).unwrap_err();
        assert_eq!(
            err.downcast_ref::<&str>(),
            Some(&"missing exposed register")
        );
    }

    #[test]
    fn trapping_mmio() {
        let mut seed = Seed::new();
        let samples: Vec<_> = (0..32)
            .map(|_| Sample {
                base: (1 + seed.next() % ((1 << 34) - 1)) * 4096,
                off: seed.next() % 4096,
                payload: seed.next(),
                response: seed.next(),
                clobber: seed.next(),
            })
            .collect();
        check_objects(&samples, clobber_control);
        check_authority_and_targets();
        check_embedded_firewall();
    }

    #[test]
    fn release_sizes() {
        Seed::new();
        let lock = include_str!("../../../Cargo.lock");
        assert_eq!(lock.matches("[[package]]").count(), 54);
        assert_eq!(
            lock.lines().filter(|l| l.starts_with("source = ")).count(),
            44
        );
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let d = wasi::temp();
        d.run(
            &[
                "build",
                root.join("benchmarks/par_q4_matmul").to_str().unwrap(),
                "--release",
                "--no-cache",
                "--emit=exe",
                "--out",
                "out",
            ],
            "",
            None,
        );
        let size = fs::metadata(d.0.join("out/par_q4_matmul")).unwrap().len();
        eprintln!("par_q4_matmul {size} B");
        // ELF and Mach-O use different linkers and alignment.
        if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            assert_eq!(size, 70_392);
        }
        d.source("import std.tls {TlsWireBuf} fn main(sink root:RootCap)->i32{if size_of[TlsWireBuf]()!=108416usize{return 1i32;}0i32}");
        for mode in ["--dev", "--release"] {
            d.run(
                &[
                    "build",
                    "m.sx",
                    mode,
                    "--no-cache",
                    "--emit=exe",
                    "--out",
                    "out",
                ],
                "",
                None,
            );
            assert!(Command::new(d.0.join("out/m")).status().unwrap().success());
            for (limit, error) in [
                ("57728", None),
                ("57727", Some("E0606_STACK_BUDGET_EXCEEDED")),
            ] {
                let result = d.run(
                    &[
                        "build",
                        root.join("runtime/silex_gpu_cc_verifier.sx")
                            .to_str()
                            .unwrap(),
                        mode,
                        "--emit=obj,header",
                        "--no-cache",
                        &format!("--max-stack-bytes={limit}"),
                        "--out",
                        "out",
                    ],
                    "",
                    error,
                );
                if error.is_some() {
                    assert!(result.contains("requires 57728 bytes"), "{result}");
                }
            }
        }
    }
}
