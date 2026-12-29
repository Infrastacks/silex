#![forbid(unsafe_code)]
#[path = "common/tee_abi_ref.rs"]
mod abi;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
const X86: &str = "x86_64-unknown-none-elf";
const SRC: &str = "fn worker(let u:cap Unsafe,copy id:u32,copy n:u32,let input:Slice[u8]@host,inout chunk:MutSlice[u8]@host){if chunk.len()>0usize {chunk[0usize]=1u8;}}
fn main(sink root:RootCap){let u=cap_unsafe(root);let a=[1u8;2];var b=[0u8;9];let input:Slice[u8]=a[..];let out:MutSlice[u8]=b[..];tee_smp_run(u,input,inout out,worker);}";
fn guest(src: &str) -> wasi::Temp {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    d.source(src);
    d
}
#[allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
use abi::*;
use machine::snp::{Guest, Stop, VpInfo};
use std::fs;

fn image(src: &str, tee: &str, n: u32) -> Vec<u8> {
    let d = guest(src);
    d.run(
        &[
            "build",
            "m.sx",
            "--freestanding",
            "--release",
            "--emit=exe",
            "--boot-format=igvm",
            &format!("--boot-tee={tee}"),
            &format!("--boot-vcpus={n}"),
            "--no-cache",
        ],
        X86,
        None,
    );
    fs::read(d.0.join("m")).unwrap()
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
fn boot(bytes: &[u8], n: u32) -> Guest {
    let mut g = Guest::vp(bytes, vp(n, 0));
    assert_eq!(g.run(), Stop::Main);
    assert_eq!(g.gs, g.idtr + DESCRIPTORS_VCPU_TABLE_OFF as u64);
    assert_eq!(g.translate(g.gs, true, false), None);
    assert_eq!(g.translate(g.gs, false, true), None);
    for i in 0..u64::from(n) {
        let a = g.gs + i * DESCRIPTORS_VCPU_STRIDE as u64;
        assert_eq!(
            [0, 8, 16, 24].map(|k| g.load(a + k, 8)),
            [0, 0, i, n.into()]
        );
    }
    let state = g.claims[0].target;
    assert!(g.claims[0].has_lock_prefix);
    assert_eq!(state % 4096, 0);
    assert_eq!(g.translate(state, true, false), Some(state));
    assert_eq!(g.translate(state, false, true), None);
    assert_eq!(g.load(state, 8), SMP_FLAG_BSP_CLAIMED);
    for off in (8..4096).step_by(8) {
        assert_eq!(g.load(state + off, 8), 0);
    }
    g
}
fn until(g: &mut Guest, addr: u64, expected: u64) {
    for _ in 0..5000 {
        if g.load(addr, 8) == expected {
            return;
        }
        assert_eq!(g.step(), None, "ip={:x}", g.ip);
    }
    panic!("no publication at {addr:x}, ip={:x}", g.ip)
}
fn dispatch(tee: &str, n: u32, size: u64) {
    let call = "tee_smp_run(u,input,inout out,worker);";
    let bytes = image(
        &SRC.replace(call, &call.repeat(2))
            .replace("[0u8;9]", &format!("[0u8;{size}]")),
        tee,
        n,
    );
    let mut g = boot(&bytes, n);
    let state = g.claims[0].target;
    let epoch = state + SMP_STATE_OFF_EPOCH as u64;
    if tee == "sev-snp" {
        for i in 0..n as usize {
            let v = &bytes[bytes.len() - (n as usize - i) * 4096..];
            assert_eq!(&v[VMSA_OFF_LDTR..VMSA_OFF_LDTR_END], &[0; 16]);
            assert_eq!(
                u64::from_le_bytes(
                    v[VMSA_OFF_GS_BASE..VMSA_OFF_GS_BASE + 8]
                        .try_into()
                        .unwrap()
                ),
                g.gs + 32 * i as u64
            );
        }
    }
    let mut aps: Vec<_> = (1..n).map(|i| Guest::vp(&bytes, vp(n, i))).collect();
    if n > 1 {
        for e in 1..=2 {
            until(&mut g, epoch, e);
            assert_eq!(g.load(state, 8), 3);
            let out = g.load(state + 48, 8);
            // Withhold AP progress until the BSP has entered its join loop.
            for _ in 0..100 {
                assert_eq!(g.step(), None);
            }
            assert_eq!(g.load(state, 8), 3);
            assert_eq!(g.load(epoch, 8), e);
            assert_eq!(g.load(out, 1), 1);
            assert_eq!(g.load(state + 56, 8), size);
            let src = g.load(state + 32, 8);
            for (j, ap) in aps.iter_mut().enumerate() {
                let i = j as u64 + 1;
                let done = state + SMP_STATE_OFF_DONE_EPOCH as u64 + i * 8;
                ap.share_memory(&mut g);
                until(ap, done, e);
                assert_eq!(ap.gs, g.gs + i * 32);
                assert_eq!(ap.r[4], state + 4096 + i * (4096 + SMP_AP_STACK_SIZE));
                assert_eq!(
                    ap.translate(ap.r[4] - SMP_AP_STACK_SIZE - 1, false, false),
                    None
                );
                assert_eq!([0, 1, 2, 6, 7, 8, 9, 10, 11].map(|r| ap.r[r]), [0; 9]);
                let n = u64::from(n);
                let len = size / n + u64::from(i < size % n);
                let ptr = if len == 0 {
                    1
                } else {
                    out + i * (size / n) + i.min(size % n)
                };
                assert_eq!(ap.worker_calls.len(), usize::try_from(e).unwrap());
                assert_eq!(ap.worker_calls.last(), Some(&[i, n, src, 2, ptr, len]));
                if len > 0 {
                    assert_eq!(ap.load(ptr, 1), 1);
                }
                ap.share_memory(&mut g);
            }
        }
    }
    assert_eq!(g.run(), Stop::Returned);
    assert_eq!(g.load(state, 8), 1);
    assert_eq!(g.load(epoch, 8), if n == 1 { 0 } else { 2 });
    assert_eq!(g.run(), Stop::Park);
    if n > 1 {
        assert_eq!(g.load(epoch, 8), u64::MAX);
        let mut late = Guest::vp(&bytes, vp(n, 1));
        late.share_memory(&mut g);
        assert_eq!(late.run(), Stop::Park);
        assert!(late.worker_calls.is_empty());
    }
}
#[test]
fn snp_dispatch() {
    for n in [1, 2, 4, 8, 64] {
        dispatch("sev-snp", n, 9);
    }
}
#[test]
fn tdx_dispatch() {
    for n in [1, 2, 4, 8, 64] {
        dispatch("tdx", n, 9);
    }
}
#[test]
fn frozen_images() {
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
        let b = image(M134_BASELINE_SOURCE, tee, n);
        assert_eq!(b.len(), len);
        assert_eq!(sha256::digest(b), hash);
    }
}

const BUILD: &[&str] = &[
    "build",
    "m.sx",
    "--freestanding",
    "--release",
    "--emit=obj",
    "--no-cache",
    "--max-stack-bytes=1048576",
];
fn reject(src: &str, code: &str) {
    guest(src).run(BUILD, X86, Some(code));
}
#[test]
fn signatures_and_authority() {
    for (from, to) in [
        ("copy n:u32", "copy n:u64"),
        ("copy id:u32", "let id:u32"),
        ("let u:cap Unsafe", "let u:cap Thread"),
        ("out,worker", "out,1u32"),
        ("fn worker(", "fn worker[T]("),
        ("fn worker(", "export \"C\" fn worker("),
        ("@host){if", "@host) requires n>0u32 {if"),
        ("input:Slice[u8]@host", "input:Slice[u8]@enclave"),
        ("out,worker", "out,input"),
        ("copy n:u32", "copy n:u32,let extra:cap Unsafe"),
        ("@host){if", "@host) ensures true {if"),
        ("copy n:u32", "let n:AtomicU32"),
        ("copy n:u32", "copy n:Positive"),
    ] {
        let src = SRC.replace(from, to);
        let src = if to.contains("Positive") {
            format!("type Positive=u32 where self>0; {src}")
        } else {
            src
        };
        reject(&src, "E0202");
    }
    let main = SRC.split_once("fn main").unwrap().1;
    // Use a valid kernel declaration so resolution reaches the worker check.
    reject(&format!("kernel fn worker(){{}} fn main{main}"), "E0202");
    reject(
        &format!(r#"extern "C" cap(Unsafe) {{ fn worker(); }} fn main{main}"#),
        "E0202",
    );
    reject(&SRC.replace("tee_smp_run(u,", "tee_smp_run("), "E0502");
    reject(&SRC.replace("tee_smp_run(u,", "tee_smp_run(root,"), "E0502");
    reject(&SRC.replace("worker", "__silex_smp_state"), "E0607");
    let d = guest(SRC);
    d.grant("");
    d.run(BUILD, X86, Some("E0503"));
}
#[test]
fn spaces_and_aliases() {
    let worker = SRC.split("fn main").next().unwrap();
    for (params, body, code) in [
        (
            "let input:Slice[u8]@enclave,inout out:MutSlice[u8]",
            "tee_smp_run(u,input,inout out,worker);",
            "E0401",
        ),
        (
            "let input:Slice[u8],inout out:MutSlice[u8]@dma_shared",
            "tee_smp_run(u,input,inout out,worker);",
            "E0414",
        ),
        (
            "let input:Slice[u8],inout out:MutSlice[u8],copy flag:bool@enclave",
            "if flag {tee_smp_run(u,input,inout out,worker);}",
            "E0412",
        ),
        (
            "inout out:MutSlice[u8]",
            "tee_smp_run(u,out[..],inout out,worker);",
            "E0203",
        ),
    ] {
        reject(
            &format!("{worker} fn f(let u:cap Unsafe,{params}){{{body}}}"),
            code,
        );
    }
    reject(
        &format!(
            "{} fn f(let u:cap Unsafe,let dma:Slice[u8]@dma_shared)->u8@enclave{{
        let a=[dma_read_u32(dma,0usize) as u8;2];var b=[0u8;2];
        tee_smp_run(u,a[..],inout b[..],worker);b[0]}}",
            worker.replace("=1u8;", "=input[0];")
        ),
        "E0401",
    );
}
#[test]
fn worker_effects_and_stack() {
    for body in [
        "pio_out_u8(1u16,2u8);",
        "dma_fence();",
        "let a=atomic_u32_new(0u32);",
        "helper(u);",
    ] {
        reject(
            &format!(
                "fn helper(let u:cap Unsafe){{{body}}} {}",
                SRC.replace("if chunk", "helper(u);if chunk")
            ),
            "E0604",
        );
    }
    reject(
        &SRC.replace(
            "if chunk",
            "tee_smp_run(u,input,inout chunk,worker);if chunk",
        ),
        "E0604",
    );
    reject(
        &SRC.replace("if chunk", "var large=[0u8;13000];large[0]=1u8;if chunk"),
        "E0606",
    );
}
#[test]
fn targets() {
    let d = guest(SRC);
    for format in ["pvh", "multiboot2"] {
        d.run(
            &[
                "build",
                "m.sx",
                "--freestanding",
                "--release",
                "--emit=exe",
                &format!("--boot-format={format}"),
            ],
            X86,
            Some("E0604"),
        );
    }
    for target in [
        "x86_64-unknown-linux-gnu",
        "wasm32-wasip1",
        "aarch64-unknown-none-elf",
    ] {
        d.run(
            &["build", "m.sx", "--release", "--emit=llvm-ir"],
            target,
            Some("E0604"),
        );
    }
    d.run(&["test", "m.sx", "--gpu=sim"], "", Some("E0604"));
    d.run(
        &["build", "m.sx", "--dev", "--freestanding", "--emit=obj"],
        X86,
        Some("E0604"),
    );
    for emit in ["ptx", "spv"] {
        d.run(
            &[
                "build",
                "m.sx",
                "--release",
                "--freestanding",
                &format!("--emit={emit}"),
            ],
            X86,
            Some("E0604"),
        );
    }
}
#[test]
fn runtime_guards_and_faults() {
    for tee in ["sev-snp", "tdx"] {
        let bytes = image(SRC, tee, 2);
        let g = boot(&bytes, 2);
        let state = g.claims[0].target;
        for case in 0..4 {
            let mut vp = g.clone();
            match case {
                0 => vp.gs += 32,
                1 => vp.store(state, 8, 3),
                2 => vp.store(state + 8, 8, u64::MAX - 1),
                _ => vp.gs += 64,
            }
            assert_eq!(vp.run(), Stop::Trap);
            if case == 0 {
                assert_eq!(vp.load(state, 8), 1);
            }
        }
        let handler = g.load(g.idtr, 2) | (g.load(g.idtr + 6, 2) << 16);
        let ret = g.load(g.r[4], 8);
        assert_eq!(handler, ret + 11);
        assert_eq!(g.load(ret, 3), 0x0005_c748);
        let mut fault = g.clone();
        fault.ip = handler;
        assert_eq!(fault.run(), Stop::Park);
        assert_eq!(fault.load(state + 8, 8), 0);
        if tee == "tdx" {
            let mut bad = Guest::vp(&bytes, vp(3, 0));
            assert_eq!(bad.run(), Stop::Park);
            assert_eq!(bad.gs, 0);
            assert_eq!(bad.load(state + 8, 8), 0);
        }
    }
}
#[test]
fn release_ordering_and_linker() {
    use silex_codegen_mlir::boot_image::{Format, build};
    let d = guest(SRC);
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
    let ll = fs::read_to_string(d.0.join("m.ll")).unwrap();
    let ml = fs::read_to_string(d.0.join("m.mlir")).unwrap();
    for (text, pairs) in [
        (
            &ll,
            [
                ("atomicrmw or", "2 acquire"),
                ("load atomic", "monotonic"),
                ("store atomic", "release"),
                ("load atomic", "acquire"),
                ("atomicrmw and", "-3 release"),
            ],
        ),
            (
                &ml,
                [
                    ("llvm.atomicrmw _or", "acquire"),
                    ("llvm.load", "atomic monotonic"),
                    ("llvm.store", "atomic release"),
                    ("llvm.load", "atomic acquire"),
                    ("llvm.atomicrmw _and", "release"),
                ],
            ),
    ] {
        let mut lines = text.lines();
        for (op, order) in pairs {
            assert!(
                lines.any(|l| l.contains(op) && l.contains(order)),
                "{op} {order}"
            );
        }
        assert!(text.contains("pause"));
    }
    assert!(ml.contains("func.constant @sx.") && !ml.contains("llvm.mlir.addressof @sx."));
    for tool in ["mlir-opt", "/opt/homebrew/opt/llvm/bin/mlir-opt"] {
        match std::process::Command::new(tool)
            .arg(d.0.join("m.mlir"))
            .output()
        {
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
    let obj = d.0.join("m.o");
    let asm = std::process::Command::new("objdump")
        .arg("-dr")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(asm.status.success());
    let text = String::from_utf8(asm.stdout).unwrap();
    assert!(
        text.matches("lock").count() >= 2 && text.contains("pause") && text.contains("ud2"),
        "{text}"
    );
    for (hex, dec) in [("0x10", "16"), ("0x18", "24")] {
        assert!(text.contains(&format!("%gs:{hex}")) || text.contains(&format!("%gs:{dec}")));
    }
    let msg = silex_codegen_mlir::native_verify::verify_native_object(
        &fs::read(&obj).unwrap(),
        "x86_64-unknown-linux-gnu",
        &silex_codegen_mlir::native_verify::NativeExpected::default(),
    )
    .unwrap_err();
    assert!(msg.contains("reserved"), "{msg}");
    for format in [Format::Pvh, Format::Multiboot2] {
        let err = build(&[("m".into(), fs::read(&obj).unwrap())], format, 16384).unwrap_err();
        assert!(err.contains("__silex_smp_state"), "{err}");
    }
}

#[test]
fn embedded_firewall() {
    use silex_diag::{DiagBag, ErrorCode, FileId};
    let mut d = DiagBag::new();
    let core = silex_parser::parse_module(
        FileId(0),
        "module core.extra fn f(){tee_smp_run();}",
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
fn measured_frames_fail_closed() {
    use silex_codegen_mlir::{ReleaseCodegenOptions, emit_release_with_cache};
    use silex_diag::{DiagBag, ErrorCode, FileId};
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut d = DiagBag::new();
    let src = format!(
        "module m {} fn helper(){{}}",
        SRC.replace("if chunk", "helper();if chunk")
    );
    let m = silex_parser::parse_module(FileId(0), &src, &mut d).unwrap();
    let mut policy = silex_typeck::BuildPolicy::default();
    policy.capabilities.insert(silex_ast::CapKind::Unsafe);
    let layout = silex_ast::TargetLayout::from_triple(Some(X86)).unwrap();
    let p = silex_typeck::check_package_with_core(
        &[("m.sx".into(), m)],
        &[],
        policy,
        false,
        layout,
        &mut d,
    )
    .unwrap()
    .remove(0);
    let options = ReleaseCodegenOptions {
        target_triple: Some(X86.into()),
        freestanding: true,
        max_stack_bytes: Some(1 << 20),
        ..Default::default()
    };
    let ir = silex_ir::lower_program(&p, &mut d).unwrap();
    let worker = &ir.functions[ir.smp_workers().next().unwrap()].name;
    let helper = &ir
        .functions
        .iter()
        .find(|f| f.source_name == "helper")
        .unwrap()
        .name;
    for case in [
        "inlined",
        "large worker",
        "large helper",
        "missing worker",
        "missing records",
    ] {
        let mut d = DiagBag::new();
        let result = emit_release_with_cache(&p, &options, &mut d, None, None, |inv, run| {
            if case == "inlined" {
                return run();
            }
            // Inject independent native measurements after the real IR estimate passes.
            let mut cmd = Command::new(inv.program);
            cmd.args(
                inv.argv
                    .iter()
                    .filter(|a| case != "missing records" || *a != "-fstack-size-section"),
            );
            let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
            let mut stdin = child.stdin.take().unwrap();
            for name in [worker, helper] {
                if case == "missing worker" && name == worker {
                    continue;
                }
                let size = if case == "large worker" && name == worker
                    || case == "large helper" && name == helper
                {
                    13000
                } else {
                    8
                };
                writeln!(
                    stdin,
                    "define ptr @{name}() noredzone {{ %p = alloca [{size} x i8]\n ret ptr %p }}"
                )?;
            }
            drop(stdin);
            let out = child.wait_with_output()?;
            assert!(out.status.success());
            Ok(out.stdout)
        });
        assert_eq!(
            result.is_some(),
            case == "inlined",
            "{case} {:?}",
            d.items()
        );
        if case != "inlined" {
            assert!(
                d.items()
                    .iter()
                    .any(|e| e.code == ErrorCode::E0606_STACK_BUDGET_EXCEEDED),
                "{case} {:?}",
                d.items()
            );
        }
    }
}

#[test]
fn empty_and_large_partitions() {
    for tee in ["sev-snp", "tdx"] {
        let bytes = image(
            &SRC.replace("a[..]", "a[0..0]").replace("b[..]", "b[0..0]"),
            tee,
            4,
        );
        let mut g = boot(&bytes, 4);
        let state = g.claims[0].target;
        until(&mut g, state + 8, 1);
        assert_eq!(
            (
                g.load(state + 32, 8),
                g.load(state + 40, 8),
                g.load(state + 56, 8)
            ),
            (1, 0, 0)
        );
        for i in 1..4 {
            let mut ap = Guest::vp(&bytes, vp(4, i));
            ap.share_memory(&mut g);
            let done = state + 512 + 8 * u64::from(i);
            until(&mut ap, done, 1);
            assert_eq!(ap.worker_calls[0], [u64::from(i), 4, 1, 0, 1, 0]);
            ap.share_memory(&mut g);
        }
        assert_eq!(g.run(), Stop::Returned);
        dispatch(tee, 4, 4099);
        // Exercise the full 64-bit AP division with a non-dereferencing worker.
        let bytes = image(
            &SRC.replace("if chunk.len()>0usize {chunk[0usize]=1u8;}", ""),
            tee,
            4,
        );
        let mut g = boot(&bytes, 4);
        let state = g.claims[0].target;
        until(&mut g, state + 8, 1);
        let len = (1u64 << 42) + 3;
        g.store(state + 56, 8, len);
        let mut ap = Guest::vp(&bytes, vp(4, 3));
        ap.share_memory(&mut g);
        until(&mut ap, state + 536, 1);
        assert_eq!(
            ap.worker_calls[0][4],
            ap.load(state + 48, 8) + 3 * (len / 4) + 3
        );
        assert_eq!(ap.worker_calls[0][5], len / 4);
    }
}

#[test]
fn failed_dma_conversion_never_publishes_shutdown() {
    for tee in ["sev-snp", "tdx"] {
        let d = guest(&SRC.replace(
            "sink root:RootCap",
            "sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64",
        ));
        d.run(
            &[
                "build",
                "m.sx",
                "--release",
                "--freestanding",
                "--emit=exe",
                "--boot-format=igvm",
                &format!("--boot-tee={tee}"),
                "--boot-vcpus=2",
                "--boot-dma-shared=4096",
                "--no-cache",
            ],
            X86,
            None,
        );
        let mut g = Guest::vp(&fs::read(d.0.join("m")).unwrap(), vp(2, 0));
        if tee == "sev-snp" {
            g.psc_replies.push_back(0);
        } else {
            for _ in 0..256 {
                assert_eq!(g.step(), None);
                if !g.maps.is_empty() {
                    break;
                }
            }
            assert_eq!(g.maps.len(), 1);
            g.r[0] = 1; // Inject MapGPA failure before its status check.
        }
        assert_eq!(g.run(), Stop::Park);
        assert_eq!(g.load(g.claims[0].target + 8, 8), 0);
    }
}
